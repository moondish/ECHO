//! Zero-knowledge recovery vault: 24-word BIP-39 recovery mnemonic + `Argon2id (m=64MiB, t=3, p=4)`
//! with OS CSPRNG salt deriving `VaultMasterKey` to encrypt/decrypt `AccountRootKey` backups.

use argon2::{Algorithm, Argon2, Params, Version};
use bip39::{Language, Mnemonic};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{aead_open, aead_seal};
use crate::enclave::{csprng_fill, SecretBytes32};
use crate::error::CryptoError;
use crate::policy::{AeadMode, KdfMode};

/// Production Argon2id parameters per `PLAN_v2.1.md` §3.1: `m = 64 MiB, t = 3, p = 4`.
pub const ARGON2_M_COST_KIB: u32 = 64 * 1024;
/// Argon2id iteration count.
pub const ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism lanes.
pub const ARGON2_P_COST: u32 = 4;

/// Minimum allowed Argon2id memory cost (4 MiB) to prevent trivial parameter downgrade.
pub const ARGON2_MIN_M_COST_KIB: u32 = 4 * 1024;
/// Maximum allowed Argon2id memory cost (512 MiB) to prevent untrusted backup OOM DoS.
pub const ARGON2_MAX_M_COST_KIB: u32 = 512 * 1024;
/// Minimum allowed Argon2id iterations.
pub const ARGON2_MIN_T_COST: u32 = 1;
/// Maximum allowed Argon2id iterations (CPU DoS cap).
pub const ARGON2_MAX_T_COST: u32 = 16;
/// Minimum allowed Argon2id parallelism lanes.
pub const ARGON2_MIN_P_COST: u32 = 1;
/// Maximum allowed Argon2id parallelism lanes.
pub const ARGON2_MAX_P_COST: u32 = 16;

fn validate_argon2_bounds(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), CryptoError> {
    if !(ARGON2_MIN_M_COST_KIB..=ARGON2_MAX_M_COST_KIB).contains(&m_cost_kib) {
        return Err(CryptoError::InvalidArg(format!(
            "argon2 m_cost_kib {m_cost_kib} out of allowed range [{ARGON2_MIN_M_COST_KIB}, {ARGON2_MAX_M_COST_KIB}]"
        )));
    }
    if !(ARGON2_MIN_T_COST..=ARGON2_MAX_T_COST).contains(&t_cost) {
        return Err(CryptoError::InvalidArg(format!(
            "argon2 t_cost {t_cost} out of allowed range [{ARGON2_MIN_T_COST}, {ARGON2_MAX_T_COST}]"
        )));
    }
    if !(ARGON2_MIN_P_COST..=ARGON2_MAX_P_COST).contains(&p_cost) {
        return Err(CryptoError::InvalidArg(format!(
            "argon2 p_cost {p_cost} out of allowed range [{ARGON2_MIN_P_COST}, {ARGON2_MAX_P_COST}]"
        )));
    }
    Ok(())
}

fn build_vault_aad_v3(
    account_id: &str,
    version: u32,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: &[u8; 32],
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(64 + account_id.len());
    aad.extend_from_slice(b"ECHO-v2.2-VAULT-BACKUP|");
    aad.extend_from_slice(&version.to_be_bytes());
    aad.extend_from_slice(&m_cost_kib.to_be_bytes());
    aad.extend_from_slice(&t_cost.to_be_bytes());
    aad.extend_from_slice(&p_cost.to_be_bytes());
    aad.extend_from_slice(salt);
    aad.extend_from_slice(&(account_id.len() as u32).to_be_bytes());
    aad.extend_from_slice(account_id.as_bytes());
    aad
}

/// Encrypted root key backup blob safe to store on an untrusted node server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedVaultBackup {
    /// Vault schema version.
    pub version: u32,
    /// Argon2id memory cost in KiB.
    pub m_cost_kib: u32,
    /// Argon2id iterations.
    pub t_cost: u32,
    /// Argon2id parallelism.
    pub p_cost: u32,
    /// Random 32-byte CSPRNG salt (NEVER derived from password!).
    pub salt: [u8; 32],
    /// Cascaded AEAD ciphertext of the account root key material.
    pub ciphertext: Vec<u8>,
}

/// Generates a cryptographically secure 24-word BIP-39 recovery mnemonic (256 bits of CSPRNG entropy).
pub fn generate_recovery_mnemonic_24() -> Result<Zeroizing<String>, CryptoError> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *entropy)?;
    let mnemonic = Mnemonic::from_entropy_in(Language::English, &*entropy)
        .map_err(|e| CryptoError::RngFailed(e.to_string()))?;
    Ok(Zeroizing::new(mnemonic.to_string()))
}

/// Validates a 24-word BIP-39 mnemonic phrase and returns its 64-byte seed.
pub fn mnemonic_to_seed(phrase: &str, passphrase: &str) -> Result<Zeroizing<[u8; 64]>, CryptoError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, phrase)
        .map_err(|e| CryptoError::InvalidArg(format!("invalid BIP-39 mnemonic: {e}")))?;
    Ok(Zeroizing::new(mnemonic.to_seed_normalized(passphrase)))
}

/// Derives `VaultMasterKey` from user password + 24-word mnemonic + random salt using Argon2id.
pub fn derive_vault_master_key(
    password: &[u8],
    mnemonic_phrase: &str,
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<SecretBytes32, CryptoError> {
    validate_argon2_bounds(m_cost_kib, t_cost, p_cost)?;
    let mnemonic_seed = mnemonic_to_seed(mnemonic_phrase, "")?;
    let mut combined_secret = Zeroizing::new(Vec::with_capacity(password.len() + 64 + 16));
    combined_secret.extend_from_slice(b"ECHO-v2-VAULT:");
    combined_secret.extend_from_slice(password);
    combined_secret.extend_from_slice(&*mnemonic_seed);

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::InvalidArg(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = [0u8; 32];
    argon2
        .hash_password_into(&combined_secret, salt, &mut key)
        .map_err(|e| CryptoError::VerifyFailed(format!("argon2id derivation failed: {e}")))?;
    Ok(SecretBytes32(key))
}

/// Derives a 32-byte wrapping key from `(domain, account_id, password, salt)` using memory-hard Argon2id.
///
/// Used to seal local `vault_key`s and `.echobak` snapshots where no 24-word mnemonic is provided.
pub fn derive_password_wrap_key_argon2id(
    domain: &[u8],
    account_id: &str,
    password: &[u8],
    salt: &[u8; 32],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<SecretBytes32, CryptoError> {
    validate_argon2_bounds(m_cost_kib, t_cost, p_cost)?;
    let mut combined = Zeroizing::new(Vec::with_capacity(
        domain.len() + account_id.len() + password.len() + 4,
    ));
    combined.extend_from_slice(domain);
    combined.push(b'|');
    combined.extend_from_slice(account_id.as_bytes());
    combined.push(0);
    combined.extend_from_slice(password);

    let params = Params::new(m_cost_kib, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::InvalidArg(format!("invalid argon2 params: {e}")))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = [0u8; 32];
    argon2
        .hash_password_into(&combined, salt, &mut key)
        .map_err(|e| CryptoError::VerifyFailed(format!("argon2id derivation failed: {e}")))?;
    Ok(SecretBytes32(key))
}

/// Seals `root_key_material` into an [`EncryptedVaultBackup`] using production Argon2id parameters
/// and Cascaded AEAD (`AES-256-GCM o XChaCha20-Poly1305`).
pub fn seal_vault_backup(
    account_id: &str,
    password: &[u8],
    mnemonic_phrase: &str,
    root_key_material: &[u8],
) -> Result<EncryptedVaultBackup, CryptoError> {
    seal_vault_backup_with_params(
        account_id,
        password,
        mnemonic_phrase,
        root_key_material,
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )
}

/// Parameterized variant of [`seal_vault_backup`] (useful for fast unit tests).
pub fn seal_vault_backup_with_params(
    account_id: &str,
    password: &[u8],
    mnemonic_phrase: &str,
    root_key_material: &[u8],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<EncryptedVaultBackup, CryptoError> {
    validate_argon2_bounds(m_cost_kib, t_cost, p_cost)?;
    let mut salt = [0u8; 32];
    csprng_fill(&mut salt)?;
    let master_key = derive_vault_master_key(
        password,
        mnemonic_phrase,
        &salt,
        m_cost_kib,
        t_cost,
        p_cost,
    )?;

    let version = 3u32;
    let aad = build_vault_aad_v3(account_id, version, m_cost_kib, t_cost, p_cost, &salt);
    let ciphertext = aead_seal(
        AeadMode::CascadedAes256GcmXChaCha20,
        KdfMode::HkdfSha3_512,
        &master_key,
        &aad,
        root_key_material,
    )?;

    Ok(EncryptedVaultBackup {
        version,
        m_cost_kib,
        t_cost,
        p_cost,
        salt,
        ciphertext,
    })
}

/// Opens an [`EncryptedVaultBackup`] locally using password + 24-word mnemonic.
pub fn open_vault_backup(
    account_id: &str,
    password: &[u8],
    mnemonic_phrase: &str,
    backup: &EncryptedVaultBackup,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if backup.version != 2 && backup.version != 3 {
        return Err(CryptoError::Unsupported(format!(
            "unsupported vault backup version {}",
            backup.version
        )));
    }
    validate_argon2_bounds(backup.m_cost_kib, backup.t_cost, backup.p_cost)?;
    let master_key = derive_vault_master_key(
        password,
        mnemonic_phrase,
        &backup.salt,
        backup.m_cost_kib,
        backup.t_cost,
        backup.p_cost,
    )?;
    let aad = if backup.version == 3 {
        build_vault_aad_v3(
            account_id,
            backup.version,
            backup.m_cost_kib,
            backup.t_cost,
            backup.p_cost,
            &backup.salt,
        )
    } else {
        format!("ECHO-v2-VAULT-BACKUP|v2|{account_id}").into_bytes()
    };
    let plaintext = aead_open(
        AeadMode::CascadedAes256GcmXChaCha20,
        KdfMode::HkdfSha3_512,
        &master_key,
        &aad,
        &backup.ciphertext,
    )?;
    Ok(Zeroizing::new(plaintext))
}
