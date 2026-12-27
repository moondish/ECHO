//! Server-issued BLAKE3 Proof-of-Work (PoW) anti-abuse challenge engine for account
//! registration and login, independently configurable by the node operator.
//!
//! Security properties:
//! - Single-use CSPRNG challenges (`challenge_id` + `seed`) consumed atomically on verification
//!   so solutions can never be replayed.
//! - Challenges are cryptographically bound to `(PowAction, exact_case_sensitive_uid,
//!   challenge_id, seed, nonce)`.
//! - Time-bounded (`POW_CHALLENGE_TTL_MS = 120s`) and memory-bounded (`MAX_PENDING_CHALLENGES`)
//!   to resist challenge-table flooding.
//! - Operator-configurable per action (`"off"`, `"auto"`, `"always"`) plus adjustable
//!   `pow_difficulty_bits` (`0..=28`, default `18`).

use std::collections::HashMap;
use std::sync::Mutex;

use echo_crypto::enclave::csprng_bytes_32;
use serde::{Deserialize, Serialize};

use crate::auth::ServerError;
use crate::store::{current_unix_ms, encode_hex, extract_uid_local_part, AuthStoreConfig, HotStore};

/// Lifetime of an issued PoW challenge before expiry (120 seconds).
pub const POW_CHALLENGE_TTL_MS: u64 = 120_000;

/// Maximum concurrent unconsumed challenges kept in memory to resist RAM DoS.
const MAX_PENDING_CHALLENGES: usize = 65_536;

/// Active pending challenge threshold above which `"auto"` mode escalates difficulty by +2 bits.
const AUTO_ESCALATION_THRESHOLD: usize = 256;

/// Authentication action protected by Proof-of-Work.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PowAction {
    /// New account registration (`AccountBootstrap`).
    Register,
    /// Existing account login (`VerifyLoginPow`).
    Login,
}

impl PowAction {
    /// Domain-separation tag included in the BLAKE3 PoW transcript.
    pub fn as_tag(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Login => "login",
        }
    }
}

/// Parsed operator PoW policy mode for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowPolicyMode {
    /// PoW disabled by the node operator for this action.
    Off,
    /// PoW enabled at `pow_difficulty_bits`, auto-escalating under burst load.
    Auto,
    /// PoW strictly required at `pow_difficulty_bits`.
    Always,
}

impl PowPolicyMode {
    /// Parses `"off"`, `"auto"`, or `"always"` (defaults unknown strings safely to `Auto`).
    pub fn from_config_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => Self::Off,
            "always" => Self::Always,
            _ => Self::Auto,
        }
    }
}

/// Server-issued Proof-of-Work challenge returned by `RequestPowChallenge`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowChallenge {
    /// Whether the node operator requires a PoW solution for this action.
    pub required: bool,
    /// Protected action (`Register` or `Login`).
    pub action: PowAction,
    /// Unique 16-byte single-use challenge identifier.
    pub challenge_id: [u8; 16],
    /// 32-byte server CSPRNG challenge seed.
    pub seed: [u8; 32],
    /// Required leading zero bits in the BLAKE3 digest (`0` when `required == false`).
    pub difficulty_bits: u8,
    /// Challenge expiration timestamp in Unix milliseconds (`0` when `required == false`).
    pub expires_at_ms: u64,
}

/// Client-submitted Proof-of-Work solution attached to `AccountBootstrap` or `VerifyLoginPow`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSolution {
    /// Identifier of the server-issued challenge being solved.
    pub challenge_id: [u8; 16],
    /// 64-bit nonce satisfying `leading_zero_bits(digest) >= difficulty_bits`.
    pub nonce: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingChallenge {
    action: PowAction,
    uid: String,
    seed: [u8; 32],
    difficulty_bits: u8,
    expires_at_ms: u64,
}

/// Stateful, concurrency-safe PoW challenge issuer & single-use verifier.
#[derive(Debug)]
pub struct PowChallengeEngine {
    config: AuthStoreConfig,
    pending: Mutex<HashMap<[u8; 16], PendingChallenge>>,
}

impl PowChallengeEngine {
    /// Creates a new PoW engine honoring the operator's [`AuthStoreConfig`].
    pub fn new(config: AuthStoreConfig) -> Self {
        Self {
            config,
            pending: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the active authentication configuration.
    pub fn config(&self) -> &AuthStoreConfig {
        &self.config
    }

    /// Returns the effective [`PowPolicyMode`] for `action`.
    pub fn policy_for(&self, action: PowAction) -> PowPolicyMode {
        match action {
            PowAction::Register => PowPolicyMode::from_config_str(&self.config.registration_pow),
            PowAction::Login => PowPolicyMode::from_config_str(&self.config.login_pow),
        }
    }

    /// Returns the operator-configured base difficulty bits for `action`.
    pub fn base_bits_for(&self, action: PowAction) -> u8 {
        match action {
            PowAction::Register => self.config.effective_registration_pow_bits(),
            PowAction::Login => self.config.effective_login_pow_bits(),
        }
    }

    /// Returns `true` if the node operator requires PoW for `action`.
    pub fn is_required(&self, action: PowAction) -> bool {
        self.policy_for(action) != PowPolicyMode::Off && self.base_bits_for(action) > 0
    }

    /// Issues a fresh single-use PoW challenge bound to `(action, exact_uid)`.
    ///
    /// If the node operator disabled PoW for `action` (`"off"`), returns a challenge with
    /// `required: false` and `difficulty_bits: 0`.
    pub fn issue_challenge(
        &self,
        action: PowAction,
        uid: &str,
    ) -> Result<PowChallenge, ServerError> {
        let _ = extract_uid_local_part(uid)?;
        let mode = self.policy_for(action);
        let base_bits = self.base_bits_for(action);
        if mode == PowPolicyMode::Off || base_bits == 0 {
            return Ok(PowChallenge {
                required: false,
                action,
                challenge_id: [0u8; 16],
                seed: [0u8; 32],
                difficulty_bits: 0,
                expires_at_ms: 0,
            });
        }

        let now = current_unix_ms();
        let rand_id_full = csprng_bytes_32()?;
        let mut challenge_id = [0u8; 16];
        challenge_id.copy_from_slice(&rand_id_full.as_bytes()[..16]);
        let seed = *csprng_bytes_32()?.as_bytes();

        let mut table = self
            .pending
            .lock()
            .map_err(|_| ServerError::Storage("pow challenge lock poisoned".into()))?;
        table.retain(|_, entry| entry.expires_at_ms >= now);

        if table.len() >= MAX_PENDING_CHALLENGES {
            return Err(ServerError::QuotaExceeded(
                "too many active proof-of-work challenges; retry shortly".into(),
            ));
        }

        let escalation: u8 = if mode != PowPolicyMode::Auto {
            0
        } else if table.len() >= 16_384 {
            6
        } else if table.len() >= 2_048 {
            4
        } else if table.len() >= AUTO_ESCALATION_THRESHOLD {
            2
        } else {
            0
        };
        let difficulty_bits = base_bits
            .saturating_add(escalation)
            .min(crate::store::MAX_POW_DIFFICULTY_BITS);
        let expires_at_ms = now.saturating_add(POW_CHALLENGE_TTL_MS);

        table.insert(
            challenge_id,
            PendingChallenge {
                action,
                uid: uid.to_owned(),
                seed,
                difficulty_bits,
                expires_at_ms,
            },
        );

        Ok(PowChallenge {
            required: true,
            action,
            challenge_id,
            seed,
            difficulty_bits,
            expires_at_ms,
        })
    }

    /// Verifies and atomically consumes a single-use PoW solution for `(action, exact_uid)`.
    ///
    /// Returns:
    /// - `Ok(None)` when PoW is disabled (`"off"`) by the node operator for `action`.
    /// - `Ok(Some(difficulty_bits))` when PoW was required and verified successfully.
    /// - `Err(ServerError::Unauthorized(_))` when PoW is missing, expired, replayed, bound to a
    ///   different action/UID (strictly case-sensitive), or does not meet `difficulty_bits`.
    pub fn verify_and_consume(
        &self,
        action: PowAction,
        uid: &str,
        solution: Option<&PowSolution>,
    ) -> Result<Option<u8>, ServerError> {
        if !self.is_required(action) {
            return Ok(None);
        }

        let Some(sol) = solution else {
            return Err(ServerError::Unauthorized(format!(
                "proof-of-work required for '{}' on this node; call RequestPowChallenge first",
                action.as_tag()
            )));
        };

        let now = current_unix_ms();
        let entry = {
            let mut table = self
                .pending
                .lock()
                .map_err(|_| ServerError::Storage("pow challenge lock poisoned".into()))?;
            table.retain(|_, e| e.expires_at_ms >= now);
            table.remove(&sol.challenge_id)
        };

        let Some(pending) = entry else {
            return Err(ServerError::Unauthorized(
                "invalid, expired, or already-consumed proof-of-work challenge".into(),
            ));
        };

        if pending.expires_at_ms < now {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge expired".into(),
            ));
        }
        if pending.action != action {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge action mismatch".into(),
            ));
        }
        if pending.uid != uid {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge UID mismatch (strictly case-sensitive)".into(),
            ));
        }

        let digest = compute_pow_digest(action, uid, &sol.challenge_id, &pending.seed, sol.nonce);
        let zeros = leading_zero_bits(&digest);
        if zeros < pending.difficulty_bits {
            return Err(ServerError::Unauthorized(format!(
                "insufficient proof-of-work: got {zeros} leading zero bits, required {}",
                pending.difficulty_bits
            )));
        }

        Ok(Some(pending.difficulty_bits))
    }

    /// Multi-instance safe variant: stores the single-use challenge in [`HotStore`] (`pow:<hex>`).
    pub fn issue_challenge_in_hot(
        &self,
        hot: &dyn HotStore,
        action: PowAction,
        uid: &str,
    ) -> Result<PowChallenge, ServerError> {
        let _ = extract_uid_local_part(uid)?;
        let mode = self.policy_for(action);
        let base_bits = self.base_bits_for(action);
        if mode == PowPolicyMode::Off || base_bits == 0 {
            return Ok(PowChallenge {
                required: false,
                action,
                challenge_id: [0u8; 16],
                seed: [0u8; 32],
                difficulty_bits: 0,
                expires_at_ms: 0,
            });
        }
        let now = current_unix_ms();
        let rand_id_full = csprng_bytes_32()?;
        let mut challenge_id = [0u8; 16];
        challenge_id.copy_from_slice(&rand_id_full.as_bytes()[..16]);
        let seed = *csprng_bytes_32()?.as_bytes();
        let difficulty_bits = base_bits.min(crate::store::MAX_POW_DIFFICULTY_BITS);
        let expires_at_ms = now.saturating_add(POW_CHALLENGE_TTL_MS);

        let entry = PendingChallenge {
            action,
            uid: uid.to_owned(),
            seed,
            difficulty_bits,
            expires_at_ms,
        };
        let encoded = serde_json::to_vec(&entry)
            .map_err(|e| ServerError::Storage(format!("encode pow challenge failed: {e}")))?;
        let key = format!("pow:{}", encode_hex(&challenge_id));
        hot.set_ephemeral(&key, encoded, POW_CHALLENGE_TTL_MS / 1000)?;

        Ok(PowChallenge {
            required: true,
            action,
            challenge_id,
            seed,
            difficulty_bits,
            expires_at_ms,
        })
    }

    /// Multi-instance safe variant: atomically consumes and verifies a challenge from [`HotStore`].
    pub fn verify_and_consume_in_hot(
        &self,
        hot: &dyn HotStore,
        action: PowAction,
        uid: &str,
        solution: Option<&PowSolution>,
    ) -> Result<Option<u8>, ServerError> {
        if !self.is_required(action) {
            return Ok(None);
        }
        let Some(sol) = solution else {
            return Err(ServerError::Unauthorized(format!(
                "proof-of-work required for '{}' on this node; call RequestPowChallenge first",
                action.as_tag()
            )));
        };
        let key = format!("pow:{}", encode_hex(&sol.challenge_id));
        let Some(raw) = hot.take_ephemeral(&key)? else {
            return Err(ServerError::Unauthorized(
                "invalid, expired, or already-consumed proof-of-work challenge".into(),
            ));
        };
        let pending: PendingChallenge = serde_json::from_slice(&raw)
            .map_err(|_| ServerError::Unauthorized("corrupt proof-of-work challenge".into()))?;
        let now = current_unix_ms();
        if pending.expires_at_ms < now {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge expired".into(),
            ));
        }
        if pending.action != action {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge action mismatch".into(),
            ));
        }
        if pending.uid != uid {
            return Err(ServerError::Unauthorized(
                "proof-of-work challenge UID mismatch (strictly case-sensitive)".into(),
            ));
        }
        let digest = compute_pow_digest(action, uid, &sol.challenge_id, &pending.seed, sol.nonce);
        let zeros = leading_zero_bits(&digest);
        if zeros < pending.difficulty_bits {
            return Err(ServerError::Unauthorized(format!(
                "insufficient proof-of-work: got {zeros} leading zero bits, required {}",
                pending.difficulty_bits
            )));
        }
        Ok(Some(pending.difficulty_bits))
    }
}

/// Computes the deterministic BLAKE3 digest for a PoW attempt.
pub fn compute_pow_digest(
    action: PowAction,
    uid: &str,
    challenge_id: &[u8; 16],
    seed: &[u8; 32],
    nonce: u64,
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-POW-V1|");
    h.update(action.as_tag().as_bytes());
    h.update(b"|");
    h.update(uid.as_bytes());
    h.update(b"|");
    h.update(challenge_id);
    h.update(b"|");
    h.update(seed);
    h.update(b"|");
    h.update(&nonce.to_be_bytes());
    *h.finalize().as_bytes()
}

/// Counts the number of leading zero bits in a 32-byte digest.
pub fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut total: u8 = 0;
    for &byte in digest {
        if byte == 0 {
            total = total.saturating_add(8);
        } else {
            total = total.saturating_add(byte.leading_zeros() as u8);
            break;
        }
    }
    total
}

/// Solves a server-issued [`PowChallenge`] for `uid`, returning `None` if `challenge.required` is `false`.
pub fn solve_pow_challenge(uid: &str, challenge: &PowChallenge) -> Option<PowSolution> {
    if !challenge.required || challenge.difficulty_bits == 0 {
        return None;
    }
    let mut nonce: u64 = 0;
    loop {
        let digest = compute_pow_digest(
            challenge.action,
            uid,
            &challenge.challenge_id,
            &challenge.seed,
            nonce,
        );
        if leading_zero_bits(&digest) >= challenge.difficulty_bits {
            return Some(PowSolution {
                challenge_id: challenge.challenge_id,
                nonce,
            });
        }
        nonce = nonce.wrapping_add(1);
    }
}
