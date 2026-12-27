//! QR-Code one-tap cross-device pairing & encrypted P2P history migration (`PLAN_v2.1.md` §3.2):
//! 1. New device generates an ephemeral `X25519 + ML-KEM-768` keypair & QR offer.
//! 2. Old device scans QR, encapsulates a transfer secret, computes a 4-Emoji SAS code,
//!    signs the new device's certificate with `AccountRootKey`, and encrypts history records.
//! 3. New device decapsulates, verifies matching 4-Emoji SAS, verifies root signature, and
//!    imports the history into its local SQLCipher vault.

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

const SAS_EMOJI_TABLE: [&str; 16] = [
    "🦊", "🐋", "🦉", "🐢", "🌵", "🌋", "🧭", "🔑",
    "🛡️", "⚡", "🌙", "🔥", "💎", "🛰️", "🎲", "⚓",
];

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

/// Step 1 (New Device): creates an ephemeral hybrid KEM keypair and QR offer.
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
    };
    Ok((offer, kp))
}

/// Step 2 (Old Device): scans `offer`, authorizes `new_device_id` with `root_sig_kp`,
/// encrypts `history`, and returns `(transfer_bundle, 4_emoji_sas)`.
pub fn approve_qr_pairing(
    account_id: &str,
    new_device_id: &str,
    suite: &ResolvedSuite,
    root_sig_kp: &HybridSigKeypair,
    offer: &QrPairingOffer,
    history: &[StoredMessage],
) -> Result<(QrPairingTransfer, [&'static str; 4]), CoreError> {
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
