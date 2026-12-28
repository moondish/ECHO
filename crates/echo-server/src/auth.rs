//! Server-side OPAQUE zero-knowledge authentication, zero-retention in-memory email OTP,
//! and PreKey / DeviceCertificate registry (`#![forbid(unsafe_code)]`).

use std::collections::{HashMap, HashSet};

use echo_crypto::combiner::{hybrid_sig_verify, HybridDualSignature, HybridSigPublicKey};
use echo_crypto::enclave::{csprng_bytes_32, SecretBytes32};
use echo_crypto::opaque::{
    opaque_server_challenge, opaque_server_verify, OpaqueLoginChallenge, OpaqueLoginFinish,
    OpaqueLoginStart, OpaqueRegistrationRecord, OpaqueServerState,
};
use echo_crypto::policy::ResolvedSuite;
use echo_crypto::ratchet::PreKeyBundle;
use subtle::ConstantTimeEq;
use thiserror::Error;

/// TTL for ephemeral in-memory email OTP challenges (5 minutes per `PLAN_v2.1.md` §3.2).
pub const EMAIL_OTP_TTL_MS: u64 = 5 * 60 * 1000;

/// Errors returned by `echo-server` subsystems.
#[derive(Debug, Error)]
pub enum ServerError {
    /// Invalid request or unknown account.
    #[error("invalid server request: {0}")]
    InvalidRequest(String),

    /// Authentication, capability token, or signature verification failed.
    #[error("unauthorized: {0}")]
    Unauthorized(String),

    /// Quota or rate limit exceeded.
    #[error("quota exceeded: {0}")]
    QuotaExceeded(String),

    /// Conflict such as duplicate account or already-revoked device.
    #[error("conflict: {0}")]
    Conflict(String),

    /// Persistence or hot-store error.
    #[error("storage error: {0}")]
    Storage(String),

    /// Underlying crypto error.
    #[error("crypto error: {0}")]
    Crypto(#[from] echo_crypto::CryptoError),
}

/// Maximum failed OTP verification attempts before an ephemeral OTP entry is burned (`WP-15`).
pub const MAX_OTP_ATTEMPTS: u32 = 5;

struct OtpEntry {
    otp_hash: [u8; 32],
    expires_at_ms: u64,
    failed_attempts: u32,
}

/// Zero-retention in-memory email OTP anti-abuse store (`PLAN_v2.1.md` §3.2).
///
/// - Never persists emails to disk or logs.
/// - Keys entries solely by `BLAKE3-keyed(ephemeral_boot_secret, canonical_email)`.
/// - Immediately deletes the RAM entry upon successful verification and issues a single-use
///   anonymous blinded registration ticket.
pub struct EphemeralEmailOtpStore {
    boot_secret: SecretBytes32,
    pending: HashMap<[u8; 32], OtpEntry>,
    valid_tickets: HashSet<[u8; 32]>,
}

impl std::fmt::Debug for EphemeralEmailOtpStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EphemeralEmailOtpStore")
            .field("pending_count", &self.pending.len())
            .finish()
    }
}

impl EphemeralEmailOtpStore {
    /// Creates a new in-memory OTP store with a fresh CSPRNG boot secret.
    pub fn new() -> Result<Self, ServerError> {
        Ok(Self {
            boot_secret: csprng_bytes_32()?,
            pending: HashMap::new(),
            valid_tickets: HashSet::new(),
        })
    }

    /// Issues an OTP challenge for `email` at `now_ms`, storing ONLY keyed hashes in RAM.
    pub fn issue_otp(&mut self, email: &str, otp_code: &str, now_ms: u64) {
        self.purge_expired(now_ms);
        let email_key = self.hash_email(email);
        let otp_hash = self.hash_otp(&email_key, otp_code);
        self.pending.insert(
            email_key,
            OtpEntry {
                otp_hash,
                expires_at_ms: now_ms.saturating_add(EMAIL_OTP_TTL_MS),
                failed_attempts: 0,
            },
        );
    }

    /// Verifies `otp_code` in constant time, **immediately destroys the RAM entry**, and returns
    /// a single-use anonymous registration ticket.
    pub fn verify_and_destroy(
        &mut self,
        email: &str,
        otp_code: &str,
        now_ms: u64,
    ) -> Result<[u8; 32], ServerError> {
        self.purge_expired(now_ms);
        let email_key = self.hash_email(email);
        let presented_hash = self.hash_otp(&email_key, otp_code);
        let Some(entry) = self.pending.get_mut(&email_key) else {
            return Err(ServerError::Unauthorized("OTP not found or expired".into()));
        };
        if now_ms > entry.expires_at_ms {
            self.pending.remove(&email_key);
            return Err(ServerError::Unauthorized("OTP expired".into()));
        }
        if !bool::from(entry.otp_hash.ct_eq(&presented_hash)) {
            entry.failed_attempts = entry.failed_attempts.saturating_add(1);
            if entry.failed_attempts >= MAX_OTP_ATTEMPTS {
                self.pending.remove(&email_key);
                return Err(ServerError::QuotaExceeded(
                    "OTP locked out after too many failed attempts".into(),
                ));
            }
            return Err(ServerError::Unauthorized("OTP mismatch".into()));
        }

        // Destroy email hash & OTP immediately after verification (zero retention).
        self.pending.remove(&email_key);

        let ticket = *csprng_bytes_32()?.as_bytes();
        self.valid_tickets.insert(ticket);
        Ok(ticket)
    }

    /// Consumes a single-use anonymous registration ticket.
    pub fn consume_ticket(&mut self, ticket: &[u8; 32]) -> Result<(), ServerError> {
        if self.valid_tickets.remove(ticket) {
            Ok(())
        } else {
            Err(ServerError::Unauthorized(
                "invalid or already-consumed registration ticket".into(),
            ))
        }
    }

    fn purge_expired(&mut self, now_ms: u64) {
        self.pending.retain(|_, v| v.expires_at_ms >= now_ms);
    }

    fn hash_email(&self, email: &str) -> [u8; 32] {
        let canonical = email.trim().to_ascii_lowercase();
        let mut h = blake3::Hasher::new_keyed(self.boot_secret.as_bytes());
        h.update(b"ECHO-v2-OTP-EMAIL");
        h.update(canonical.as_bytes());
        *h.finalize().as_bytes()
    }

    fn hash_otp(&self, email_key: &[u8; 32], otp_code: &str) -> [u8; 32] {
        let mut h = blake3::Hasher::new_keyed(self.boot_secret.as_bytes());
        h.update(b"ECHO-v2-OTP-CODE");
        h.update(email_key);
        h.update(otp_code.trim().as_bytes());
        *h.finalize().as_bytes()
    }
}

/// Account record held by the node's OPAQUE & device directory.
#[derive(Debug)]
pub struct AccountEntry {
    /// OPAQUE public verifier record.
    pub opaque_record: OpaqueRegistrationRecord,
    /// Account root public verification key (`Ed25519 + ML-DSA`).
    pub root_sig_pk: HybridSigPublicKey,
    /// Policy suite for verifying root signatures.
    pub suite: ResolvedSuite,
    /// Active devices mapped by `device_id` -> `PreKeyBundle`.
    pub active_devices: HashMap<String, PreKeyBundle>,
    /// Revoked device IDs (cannot re-register or receive new fan-out messages).
    pub revoked_devices: HashSet<String>,
}

/// Node authentication & PreKey directory service.
#[derive(Debug, Default)]
pub struct AuthDirectory {
    accounts: HashMap<String, AccountEntry>,
    inflight_logins: HashMap<String, OpaqueServerState>,
}

impl AuthDirectory {
    /// Registers a new global federated account (`uid@node_host`).
    pub fn register_account(
        &mut self,
        account_id: impl Into<String>,
        opaque_record: OpaqueRegistrationRecord,
        root_sig_pk: HybridSigPublicKey,
        suite: ResolvedSuite,
    ) -> Result<(), ServerError> {
        let id = account_id.into();
        if self.accounts.contains_key(&id) {
            return Err(ServerError::InvalidRequest("account already exists".into()));
        }
        self.accounts.insert(
            id,
            AccountEntry {
                opaque_record,
                root_sig_pk,
                suite,
                active_devices: HashMap::new(),
                revoked_devices: HashSet::new(),
            },
        );
        Ok(())
    }

    /// OPAQUE login step 2: produces server challenge.
    pub fn login_challenge(
        &mut self,
        start: &OpaqueLoginStart,
    ) -> Result<OpaqueLoginChallenge, ServerError> {
        let entry = self
            .accounts
            .get(&start.account_id)
            .ok_or_else(|| ServerError::Unauthorized("unknown account".into()))?;
        let (state, challenge) = opaque_server_challenge(&entry.opaque_record, start)?;
        self.inflight_logins.insert(start.account_id.clone(), state);
        Ok(challenge)
    }

    /// OPAQUE login step 4: verifies client zero-knowledge MAC and returns session key.
    pub fn login_verify(
        &mut self,
        account_id: &str,
        finish: &OpaqueLoginFinish,
    ) -> Result<SecretBytes32, ServerError> {
        let state = self
            .inflight_logins
            .remove(account_id)
            .ok_or_else(|| ServerError::Unauthorized("no pending login challenge".into()))?;
        opaque_server_verify(state, finish).map_err(|_| ServerError::Unauthorized("login failed".into()))
    }

    /// Activates a device PreKey bundle after verifying the `AccountRootKey` dual signature.
    pub fn register_device(
        &mut self,
        account_id: &str,
        device_id: &str,
        bundle: PreKeyBundle,
        root_sig: &HybridDualSignature,
    ) -> Result<(), ServerError> {
        let entry = self
            .accounts
            .get_mut(account_id)
            .ok_or_else(|| ServerError::Unauthorized("unknown account".into()))?;
        if entry.revoked_devices.contains(device_id) {
            return Err(ServerError::Unauthorized("device has been revoked".into()));
        }
        let cert_msg = format!("ECHO-v2-DEV-CERT|{account_id}|{device_id}");
        hybrid_sig_verify(
            &entry.suite,
            &entry.root_sig_pk,
            b"device-cert",
            cert_msg.as_bytes(),
            root_sig,
        )?;
        entry.active_devices.insert(device_id.to_owned(), bundle);
        Ok(())
    }

    /// Revokes a device after verifying the `AccountRootKey` dual signature.
    pub fn revoke_device(
        &mut self,
        account_id: &str,
        device_id: &str,
        root_sig: &HybridDualSignature,
    ) -> Result<(), ServerError> {
        let entry = self
            .accounts
            .get_mut(account_id)
            .ok_or_else(|| ServerError::Unauthorized("unknown account".into()))?;
        let revoke_msg = format!("ECHO-v2-DEV-REVOKE|{account_id}|{device_id}");
        hybrid_sig_verify(
            &entry.suite,
            &entry.root_sig_pk,
            b"device-revoke",
            revoke_msg.as_bytes(),
            root_sig,
        )?;
        entry.active_devices.remove(device_id);
        entry.revoked_devices.insert(device_id.to_owned());
        Ok(())
    }
}
