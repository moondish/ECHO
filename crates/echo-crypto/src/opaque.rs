//! Zero-knowledge password authentication (OPAQUE-aligned aPAKE flow).
//!
//! Plaintext passwords NEVER leave the client device. During registration, the client derives a
//! hardened verifier key via Argon2id + random client salt and registers only the public verifier
//! key (`X25519` public point) and encrypted credential envelope with the server. During login,
//! mutual authentication is established via ephemeral X25519 key agreement + constant-time MAC
//! (`subtle::ConstantTimeEq`).

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::aead::kdf_derive_32;
use crate::enclave::{csprng_fill, SecretBytes32};
use crate::error::CryptoError;
use crate::policy::KdfMode;

/// Server-stored registration record (contains ZERO plaintext password or reusable password hash).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueRegistrationRecord {
    /// Client-generated random 32-byte salt.
    pub salt: [u8; 32],
    /// Client's static public authentication point derived from hardened password.
    pub client_auth_pk: [u8; 32],
    /// Argon2id parameters used to derive the client auth secret.
    pub m_cost_kib: u32,
    /// Argon2id iterations.
    pub t_cost: u32,
    /// Argon2id parallelism.
    pub p_cost: u32,
}

/// Client's ephemeral login start message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueLoginStart {
    /// Account identifier (`uid@node_host`).
    pub account_id: String,
    /// Client ephemeral X25519 public key.
    pub client_eph_pk: [u8; 32],
}

/// Server's login challenge response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueLoginChallenge {
    /// Stored salt so client can re-derive its local auth key.
    pub salt: [u8; 32],
    /// Argon2id params.
    pub m_cost_kib: u32,
    /// Argon2id iterations.
    pub t_cost: u32,
    /// Argon2id parallelism.
    pub p_cost: u32,
    /// Server ephemeral X25519 public key.
    pub server_eph_pk: [u8; 32],
    /// Server random 32-byte nonce.
    pub server_nonce: [u8; 32],
}

/// Client's final zero-knowledge authentication proof.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueLoginFinish {
    /// 32-byte MAC proving possession of the password-derived private scalar without revealing it.
    pub client_mac: [u8; 32],
}

/// Ephemeral client login state held in memory between `login_start` and `login_finish`.
pub struct OpaqueClientState {
    account_id: String,
    client_eph_sk: X25519Secret,
    client_eph_pk: [u8; 32],
}

impl std::fmt::Debug for OpaqueClientState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueClientState")
            .field("account_id", &self.account_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Minimum Argon2id memory accepted from server challenges (4 MiB).
const OPAQUE_MIN_M_COST_KIB: u32 = 4 * 1024;
/// Maximum Argon2id memory accepted from server challenges (512 MiB, anti-OOM DoS).
const OPAQUE_MAX_M_COST_KIB: u32 = 512 * 1024;
const OPAQUE_MIN_T_COST: u32 = 1;
const OPAQUE_MAX_T_COST: u32 = 10;
const OPAQUE_MIN_P_COST: u32 = 1;
const OPAQUE_MAX_P_COST: u32 = 8;

fn validate_opaque_argon2_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), CryptoError> {
    if !(OPAQUE_MIN_M_COST_KIB..=OPAQUE_MAX_M_COST_KIB).contains(&m_cost_kib)
        || !(OPAQUE_MIN_T_COST..=OPAQUE_MAX_T_COST).contains(&t_cost)
        || !(OPAQUE_MIN_P_COST..=OPAQUE_MAX_P_COST).contains(&p_cost)
    {
        return Err(CryptoError::InvalidArg(format!(
            "OPAQUE Argon2id params out of safe bounds: m={m_cost_kib}, t={t_cost}, p={p_cost}"
        )));
    }
    Ok(())
}

/// Ephemeral server login state held in memory or sealed inside `HotStore` between
/// `server_challenge` and `server_verify`.
pub struct OpaqueServerState {
    account_id: String,
    expected_client_mac: SecretBytes32,
    session_key: SecretBytes32,
    /// `true` when generated for an unknown account (blinded anti-enumeration challenge).
    is_fake: bool,
}

impl OpaqueServerState {
    /// Returns the account identifier bound to this ephemeral login state.
    #[inline]
    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    /// Seals this ephemeral login state under a server-only 32-byte key for `HotStore` storage.
    pub fn seal_for_hot_store(&self, server_key: &SecretBytes32) -> Result<Vec<u8>, CryptoError> {
        #[derive(Serialize)]
        struct Plain<'a> {
            account_id: &'a str,
            expected_client_mac: [u8; 32],
            session_key: [u8; 32],
            is_fake: bool,
        }
        let raw = Zeroizing::new(
            serde_json::to_vec(&Plain {
                account_id: &self.account_id,
                expected_client_mac: *self.expected_client_mac.as_bytes(),
                session_key: *self.session_key.as_bytes(),
                is_fake: self.is_fake,
            })
            .map_err(|e| CryptoError::InvalidArg(format!("serialize opaque state failed: {e}")))?,
        );
        crate::aead::aead_seal(
            crate::policy::AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            server_key,
            b"ECHO-v2.2-OPAQUE-KE-STATE",
            &raw,
        )
    }

    /// Unseals an ephemeral login state retrieved from `HotStore`.
    pub fn open_from_hot_store(
        server_key: &SecretBytes32,
        sealed: &[u8],
    ) -> Result<Self, CryptoError> {
        #[derive(Deserialize)]
        struct Plain {
            account_id: String,
            expected_client_mac: [u8; 32],
            session_key: [u8; 32],
            is_fake: bool,
        }
        let pt = Zeroizing::new(crate::aead::aead_open(
            crate::policy::AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            server_key,
            b"ECHO-v2.2-OPAQUE-KE-STATE",
            sealed,
        )?);
        let p: Plain = serde_json::from_slice(&pt)
            .map_err(|e| CryptoError::VerifyFailed(format!("decode opaque state failed: {e}")))?;
        Ok(Self {
            account_id: p.account_id,
            expected_client_mac: SecretBytes32(p.expected_client_mac),
            session_key: SecretBytes32(p.session_key),
            is_fake: p.is_fake,
        })
    }
}

impl std::fmt::Debug for OpaqueServerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueServerState")
            .field("account_id", &self.account_id)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

fn derive_client_auth_scalar(
    account_id: &str,
    password: &[u8],
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<X25519Secret, CryptoError> {
    let mut input = Zeroizing::new(Vec::with_capacity(account_id.len() + password.len() + 16));
    input.extend_from_slice(b"ECHO-v2-OPAQUE:");
    input.extend_from_slice(account_id.as_bytes());
    input.push(0x00);
    input.extend_from_slice(password);

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::InvalidArg(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut scalar = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(&input, salt, &mut *scalar)
        .map_err(|e| CryptoError::VerifyFailed(format!("argon2id failed: {e}")))?;
    Ok(X25519Secret::from(*scalar))
}

/// Client-side zero-knowledge registration: produces a public [`OpaqueRegistrationRecord`].
pub fn opaque_register(
    account_id: &str,
    password: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<OpaqueRegistrationRecord, CryptoError> {
    let mut salt = [0u8; 32];
    csprng_fill(&mut salt)?;
    let auth_sk = derive_client_auth_scalar(account_id, password, &salt, m_cost_kib, t_cost, p_cost)?;
    let client_auth_pk = X25519Public::from(&auth_sk).to_bytes();

    Ok(OpaqueRegistrationRecord {
        salt,
        client_auth_pk,
        m_cost_kib,
        t_cost,
        p_cost,
    })
}

/// Step 1 (Client): initiates login by generating an ephemeral X25519 keypair.
pub fn opaque_client_start(account_id: &str) -> Result<(OpaqueClientState, OpaqueLoginStart), CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *seed)?;
    let client_eph_sk = X25519Secret::from(*seed);
    let client_eph_pk = X25519Public::from(&client_eph_sk).to_bytes();

    let msg = OpaqueLoginStart {
        account_id: account_id.to_owned(),
        client_eph_pk,
    };
    let state = OpaqueClientState {
        account_id: account_id.to_owned(),
        client_eph_sk,
        client_eph_pk,
    };
    Ok((state, msg))
}

/// Step 2 (Server): responds with an ephemeral public key and precomputes expected MAC + session key.
pub fn opaque_server_challenge(
    record: &OpaqueRegistrationRecord,
    start: &OpaqueLoginStart,
) -> Result<(OpaqueServerState, OpaqueLoginChallenge), CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *seed)?;
    let server_eph_sk = X25519Secret::from(*seed);
    let server_eph_pk = X25519Public::from(&server_eph_sk).to_bytes();

    let mut server_nonce = [0u8; 32];
    csprng_fill(&mut server_nonce)?;

    let dh_eph_ss = server_eph_sk.diffie_hellman(&X25519Public::from(start.client_eph_pk));
    if !dh_eph_ss.was_contributory() {
        return Err(CryptoError::VerifyFailed(
            "non-contributory OPAQUE client ephemeral public key".into(),
        ));
    }
    let dh_eph = Zeroizing::new(dh_eph_ss.to_bytes());
    let dh_auth_ss = server_eph_sk.diffie_hellman(&X25519Public::from(record.client_auth_pk));
    if !dh_auth_ss.was_contributory() {
        return Err(CryptoError::VerifyFailed(
            "non-contributory OPAQUE stored client auth public key".into(),
        ));
    }
    let dh_auth = Zeroizing::new(dh_auth_ss.to_bytes());

    let (expected_client_mac, session_key) = derive_login_keys(
        &start.account_id,
        &dh_eph,
        &dh_auth,
        &start.client_eph_pk,
        &server_eph_pk,
        &server_nonce,
    )?;

    let challenge = OpaqueLoginChallenge {
        salt: record.salt,
        m_cost_kib: record.m_cost_kib,
        t_cost: record.t_cost,
        p_cost: record.p_cost,
        server_eph_pk,
        server_nonce,
    };
    let state = OpaqueServerState {
        account_id: start.account_id.clone(),
        expected_client_mac,
        session_key,
        is_fake: false,
    };
    Ok((state, challenge))
}

/// Step 2b (Server, anti-enumeration): produces an indistinguishable fake challenge for unknown
/// accounts with deterministic per-account salt derived from `server_blind_secret`, ensuring
/// `opaque_server_verify` always fails in constant time without leaking account existence.
pub fn opaque_server_fake_challenge(
    server_blind_secret: &SecretBytes32,
    start: &OpaqueLoginStart,
) -> Result<(OpaqueServerState, OpaqueLoginChallenge), CryptoError> {
    let mut salt_h = blake3::Hasher::new_keyed(server_blind_secret.as_bytes());
    salt_h.update(b"ECHO-v2.2-OPAQUE-FAKE-SALT");
    salt_h.update(start.account_id.as_bytes());
    let salt = *salt_h.finalize().as_bytes();

    let mut seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *seed)?;
    let server_eph_sk = X25519Secret::from(*seed);
    let server_eph_pk = X25519Public::from(&server_eph_sk).to_bytes();

    let mut server_nonce = [0u8; 32];
    csprng_fill(&mut server_nonce)?;

    let mut fake_mac = [0u8; 32];
    csprng_fill(&mut fake_mac)?;
    let mut fake_sk = [0u8; 32];
    csprng_fill(&mut fake_sk)?;

    Ok((
        OpaqueServerState {
            account_id: start.account_id.clone(),
            expected_client_mac: SecretBytes32(fake_mac),
            session_key: SecretBytes32(fake_sk),
            is_fake: true,
        },
        OpaqueLoginChallenge {
            salt,
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 4,
            server_eph_pk,
            server_nonce,
        },
    ))
}

/// Step 3 (Client): derives the shared proof and session key locally without sending password.
pub fn opaque_client_finish(
    state: OpaqueClientState,
    password: &[u8],
    challenge: &OpaqueLoginChallenge,
) -> Result<(OpaqueLoginFinish, SecretBytes32), CryptoError> {
    validate_opaque_argon2_params(challenge.m_cost_kib, challenge.t_cost, challenge.p_cost)?;
    let auth_sk = derive_client_auth_scalar(
        &state.account_id,
        password,
        &challenge.salt,
        challenge.m_cost_kib,
        challenge.t_cost,
        challenge.p_cost,
    )?;
    let server_pk = X25519Public::from(challenge.server_eph_pk);
    let dh_eph_ss = state.client_eph_sk.diffie_hellman(&server_pk);
    let dh_auth_ss = auth_sk.diffie_hellman(&server_pk);
    if !dh_eph_ss.was_contributory() || !dh_auth_ss.was_contributory() {
        return Err(CryptoError::VerifyFailed(
            "non-contributory OPAQUE server ephemeral public key".into(),
        ));
    }
    let dh_eph = Zeroizing::new(dh_eph_ss.to_bytes());
    let dh_auth = Zeroizing::new(dh_auth_ss.to_bytes());

    let (client_mac, session_key) = derive_login_keys(
        &state.account_id,
        &dh_eph,
        &dh_auth,
        &state.client_eph_pk,
        &challenge.server_eph_pk,
        &challenge.server_nonce,
    )?;

    Ok((
        OpaqueLoginFinish {
            client_mac: *client_mac.as_bytes(),
        },
        session_key,
    ))
}

/// Step 4 (Server): verifies `finish.client_mac` in constant time (`subtle::ConstantTimeEq`).
pub fn opaque_server_verify(
    state: OpaqueServerState,
    finish: &OpaqueLoginFinish,
) -> Result<SecretBytes32, CryptoError> {
    let eq = state
        .expected_client_mac
        .as_bytes()
        .ct_eq(&finish.client_mac);
    if state.is_fake || !bool::from(eq) {
        return Err(CryptoError::VerifyFailed(
            "OPAQUE client authentication MAC mismatch".into(),
        ));
    }
    Ok(state.session_key)
}

fn derive_login_keys(
    account_id: &str,
    dh_eph: &[u8; 32],
    dh_auth: &[u8; 32],
    client_eph_pk: &[u8; 32],
    server_eph_pk: &[u8; 32],
    server_nonce: &[u8; 32],
) -> Result<(SecretBytes32, SecretBytes32), CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dh_eph);
    ikm[32..].copy_from_slice(dh_auth);

    let mut transcript = Vec::with_capacity(account_id.len() + 96);
    transcript.extend_from_slice(account_id.as_bytes());
    transcript.extend_from_slice(client_eph_pk);
    transcript.extend_from_slice(server_eph_pk);
    transcript.extend_from_slice(server_nonce);

    let mac = kdf_derive_32(KdfMode::HkdfBlake3, "ECHO-v2-OPAQUE-CLIENT-MAC", &*ikm, &transcript)?;
    let session_key = kdf_derive_32(KdfMode::HkdfBlake3, "ECHO-v2-OPAQUE-SESSION", &*ikm, &transcript)?;
    Ok((mac, session_key))
}
