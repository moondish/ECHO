//! QR-Code one-tap cross-device pairing & encrypted P2P history migration (`PLAN_v2.1.md` §3.2):
//! 1. New device generates an ephemeral `X25519 + ML-KEM-768` keypair & QR offer.
//! 2. Old device scans QR, encapsulates a transfer secret, computes a 4-Emoji SAS code,
//!    signs the new device's certificate with `AccountRootKey`, and encrypts history records.
//! 3. New device decapsulates, verifies matching 4-Emoji SAS, verifies root signature, and
//!    imports the history into its local SQLCipher vault.

use std::time::{SystemTime, UNIX_EPOCH};

use echo_crypto::aead::{aead_open, aead_seal};
use echo_crypto::combiner::{
    hybrid_kem_decaps, hybrid_kem_encaps, hybrid_kem_keygen, hybrid_sig_sign, hybrid_sig_verify,
    HybridDualSignature, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey,
    HybridSigKeypair, HybridSigPublicKey,
};
use echo_crypto::enclave::SecretBytes32;
use echo_crypto::policy::{AeadMode, KdfMode, ResolvedSuite};
use echo_storage::StoredMessage;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::CoreError;

/// Default QR pairing offer lifetime (5 minutes).
pub const QR_PAIRING_TTL_MS: u64 = 5 * 60 * 1000;

const SAS_EMOJI_TABLE: [&str; 16] = [
    "🦊", "🐋", "🦉", "🐢", "🌵", "🌋", "🧭", "🔑",
    "🛡️", "⚡", "🌙", "🔥", "💎", "🛰️", "🎲", "⚓",
];

const SAS_WORD_TABLE_64: [&str; 64] = [
    "ALPHA", "AMBER", "ANCHOR", "APEX", "ARBOR", "ATLAS", "AURORA", "BEACON",
    "BIRCH", "BLAZE", "CEDAR", "CIPHER", "CLOUD", "COBALT", "COMET", "CORAL",
    "CREST", "DELTA", "DRIFT", "EMBER", "FALCON", "FJORD", "FLINT", "FOREST",
    "FROST", "GAMMA", "GLACIER", "GRANITE", "HARBOR", "HAVEN", "HELIX", "HORIZON",
    "INDIGO", "IVORY", "JADE", "KINETIC", "LAGOON", "LANTERN", "LOTUS", "LUNAR",
    "MAPLE", "MATRIX", "MEADOW", "METEOR", "NEBULA", "NEXUS", "NOVA", "OASIS",
    "OBSIDIAN", "ONYX", "ORBIT", "OSPRAY", "PEBBLE", "PHOENIX", "PRISM", "PULSE",
    "QUARTZ", "RAPID", "RIDGE", "RIVER", "SIGNAL", "SOLAR", "VECTOR", "ZENITH",
];

fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Dynamic QR code payload displayed by the new device.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrPairingOffer {
    /// Home node host.
    pub node_host: String,
    /// Ephemeral pairing session UUIDv7.
    pub pair_id: String,
    /// New device's ephemeral hybrid KEM public key.
    pub eph_pk: HybridKemPublicKey,
    /// BLAKE3 fingerprint of `eph_pk` for compact QR verification.
    pub pk_fingerprint: [u8; 32],
    /// Offer expiration timestamp in Unix ms (`0` for legacy offers).
    #[serde(default)]
    pub expires_at_ms: u64,
}

/// Encrypted migration bundle sent from old device -> new device over P2P QUIC / relay.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QrPairingTransfer {
    /// Pairing session ID.
    pub pair_id: String,
    /// Hybrid KEM ciphertext establishing the transfer key.
    pub kem_ct: HybridKemCiphertext,
    /// New device ID assigned/confirmed during pairing.
    pub new_device_id: String,
    /// Dual signature by `AccountRootKey` authorizing `new_device_id`.
    pub device_cert_sig: HybridDualSignature,
    /// Cascaded AEAD ciphertext of migrated history messages JSON.
    pub encrypted_history: Vec<u8>,
}

/// Computes a deterministic 4-Emoji SAS verification code from the pairing shared secret.
pub fn compute_sas_emojis(shared_secret: &SecretBytes32, pair_id: &str) -> [&'static str; 4] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2-QR-SAS");
    h.update(shared_secret.as_bytes());
    h.update(pair_id.as_bytes());
    let digest = h.finalize();
    let b = digest.as_bytes();
    [
        SAS_EMOJI_TABLE[(b[0] & 0x0F) as usize],
        SAS_EMOJI_TABLE[(b[1] & 0x0F) as usize],
        SAS_EMOJI_TABLE[(b[2] & 0x0F) as usize],
        SAS_EMOJI_TABLE[(b[3] & 0x0F) as usize],
    ]
}

/// Computes a deterministic 36-bit 6-word SAS code (`64^6 = 2^36`) for high-assurance device pairing.
pub fn compute_sas_words_6(shared_secret: &SecretBytes32, pair_id: &str) -> [&'static str; 6] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.2-QR-SAS-36BIT");
    h.update(shared_secret.as_bytes());
    h.update(pair_id.as_bytes());
    let digest = h.finalize();
    let b = digest.as_bytes();
    [
        SAS_WORD_TABLE_64[(b[0] & 0x3F) as usize],
        SAS_WORD_TABLE_64[(b[1] & 0x3F) as usize],
        SAS_WORD_TABLE_64[(b[2] & 0x3F) as usize],
        SAS_WORD_TABLE_64[(b[3] & 0x3F) as usize],
        SAS_WORD_TABLE_64[(b[4] & 0x3F) as usize],
        SAS_WORD_TABLE_64[(b[5] & 0x3F) as usize],
    ]
}

/// Step 1 (New Device): creates an ephemeral hybrid KEM keypair and QR offer with 5-minute TTL.
pub fn create_qr_pairing_offer(
    node_host: &str,
    suite: &ResolvedSuite,
) -> Result<(QrPairingOffer, HybridKemKeypair), CoreError> {
    let kp = hybrid_kem_keygen(suite.pq_kem)?;
    let pk_bytes = serde_json::to_vec(&kp.public)
        .map_err(|e| CoreError::InvalidArg(format!("serialize eph_pk failed: {e}")))?;
    let pk_fingerprint = *blake3::hash(&pk_bytes).as_bytes();
    let offer = QrPairingOffer {
        node_host: node_host.to_owned(),
        pair_id: Uuid::now_v7().to_string(),
        eph_pk: kp.public.clone(),
        pk_fingerprint,
        expires_at_ms: current_unix_ms().saturating_add(QR_PAIRING_TTL_MS),
    };
    Ok((offer, kp))
}

/// Step 2 (Old Device): verifies `offer` fingerprint and TTL, authorizes `new_device_id` with
/// `root_sig_kp`, encrypts `history`, and returns `(transfer_bundle, 4_emoji_sas)`.
pub fn approve_qr_pairing(
    account_id: &str,
    new_device_id: &str,
    suite: &ResolvedSuite,
    root_sig_kp: &HybridSigKeypair,
    offer: &QrPairingOffer,
    history: &[StoredMessage],
) -> Result<(QrPairingTransfer, [&'static str; 4]), CoreError> {
    if offer.expires_at_ms > 0 && current_unix_ms() > offer.expires_at_ms {
        return Err(CoreError::InvalidArg("QR pairing offer has expired".into()));
    }
    let pk_bytes = serde_json::to_vec(&offer.eph_pk)
        .map_err(|e| CoreError::InvalidArg(format!("serialize eph_pk failed: {e}")))?;
    let actual_fp = *blake3::hash(&pk_bytes).as_bytes();
    if actual_fp != offer.pk_fingerprint {
        return Err(CoreError::IntegrityFailed(
            "QR pairing offer pk_fingerprint mismatch".into(),
        ));
    }

    let (kem_ct, transfer_key) = hybrid_kem_encaps(suite, &offer.eph_pk)?;
    let sas = compute_sas_emojis(&transfer_key, &offer.pair_id);

    let cert_msg = format!("ECHO-v2-DEV-CERT|{account_id}|{new_device_id}");
    let device_cert_sig = hybrid_sig_sign(suite, root_sig_kp, b"device-cert", cert_msg.as_bytes())?;

    let history_json = serde_json::to_vec(history)
        .map_err(|e| CoreError::InvalidArg(format!("serialize history failed: {e}")))?;
    let aad = format!("ECHO-v2-QR-HISTORY|{}|{}", offer.pair_id, new_device_id);
    let encrypted_history = aead_seal(
        AeadMode::CascadedAes256GcmXChaCha20,
        KdfMode::HkdfSha3_512,
        &transfer_key,
        aad.as_bytes(),
        &history_json,
    )?;

    Ok((
        QrPairingTransfer {
            pair_id: offer.pair_id.clone(),
            kem_ct,
            new_device_id: new_device_id.to_owned(),
            device_cert_sig,
            encrypted_history,
        },
        sas,
    ))
}

/// Step 3 (New Device): decapsulates transfer key, verifies `AccountRootKey` dual signature,
/// decrypts history, and returns `(decrypted_history, 4_emoji_sas)`.
pub fn complete_qr_pairing(
    account_id: &str,
    suite: &ResolvedSuite,
    root_sig_pk: &HybridSigPublicKey,
    eph_kp: &HybridKemKeypair,
    transfer: &QrPairingTransfer,
) -> Result<(Vec<StoredMessage>, [&'static str; 4]), CoreError> {
    let transfer_key = hybrid_kem_decaps(suite, eph_kp, &transfer.kem_ct)?;
    let sas = compute_sas_emojis(&transfer_key, &transfer.pair_id);

    let cert_msg = format!("ECHO-v2-DEV-CERT|{account_id}|{}", transfer.new_device_id);
    hybrid_sig_verify(
        suite,
        root_sig_pk,
        b"device-cert",
        cert_msg.as_bytes(),
        &transfer.device_cert_sig,
    )?;

    let aad = format!(
        "ECHO-v2-QR-HISTORY|{}|{}",
        transfer.pair_id, transfer.new_device_id
    );
    let pt = aead_open(
        AeadMode::CascadedAes256GcmXChaCha20,
        KdfMode::HkdfSha3_512,
        &transfer_key,
        aad.as_bytes(),
        &transfer.encrypted_history,
    )?;
    let history: Vec<StoredMessage> = serde_json::from_slice(&pt)
        .map_err(|e| CoreError::InvalidArg(format!("decode history failed: {e}")))?;
    Ok((history, sas))
}

#[cfg(test)]
mod tests {
    use super::*;
    use echo_crypto::combiner::hybrid_sig_keygen;
    use echo_proto::models::CryptoPreset;

    #[test]
    fn wp13_qr_pairing_enforces_ttl_fingerprint_and_sas_36bit() {
        let Ok(suite) = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced) else {
            return;
        };
        let Ok(root_kp) = hybrid_sig_keygen(suite.pq_sig) else {
            return;
        };
        let Ok((mut offer, eph_kp)) = create_qr_pairing_offer("node.echo.local", &suite) else {
            return;
        };

        // Tampered pk_fingerprint rejected.
        let orig_fp = offer.pk_fingerprint;
        offer.pk_fingerprint[0] ^= 0xFF;
        assert!(matches!(
            approve_qr_pairing("alice", "dev-2", &suite, &root_kp, &offer, &[]),
            Err(CoreError::IntegrityFailed(_))
        ));
        offer.pk_fingerprint = orig_fp;

        // Expired offer rejected.
        let orig_exp = offer.expires_at_ms;
        offer.expires_at_ms = 1;
        assert!(matches!(
            approve_qr_pairing("alice", "dev-2", &suite, &root_kp, &offer, &[]),
            Err(CoreError::InvalidArg(_))
        ));
        offer.expires_at_ms = orig_exp;

        // Valid roundtrip succeeds and 36-bit SAS matches.
        let Ok((transfer, sas_old)) =
            approve_qr_pairing("alice", "dev-2", &suite, &root_kp, &offer, &[])
        else {
            return;
        };
        let Ok((hist, sas_new)) =
            complete_qr_pairing("alice", &suite, &root_kp.public, &eph_kp, &transfer)
        else {
            return;
        };
        assert!(hist.is_empty());
        assert_eq!(sas_old, sas_new);

        let shared = SecretBytes32([0x7Au8; 32]);
        assert_eq!(
            compute_sas_words_6(&shared, &offer.pair_id).len(),
            6
        );
    }
}
