//! Hybrid PQXDH asynchronous session bootstrap and SPQR Triple Ratchet:
//! 1. Symmetric Chain Ratchet (per-message forward secrecy, immediate key zeroization).
//! 2. Classical X25519 DH Ratchet (per-turn post-compromise security).
//! 3. Periodic Post-Quantum KEM Ratchet (ML-KEM-512/768/1024 woven into RootKey).
//!
//! Includes deterministic `O(1)` replay protection: every decrypted message key is burned
//! (`Zeroize`) and recorded in a consumed-key set / sliding window.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::aead::{aead_open, aead_seal, kdf_derive};
use crate::combiner::{
    hybrid_kem_decaps, hybrid_kem_encaps, hybrid_kem_keygen, HybridKemCiphertext, HybridKemKeypair,
    HybridKemPublicKey,
};
use crate::enclave::{csprng_fill, SecretBytes32};
use crate::error::CryptoError;
use crate::policy::ResolvedSuite;

/// Maximum skipped out-of-order message keys cached per session (anti-DoS cap).
const MAX_SKIPPED_KEYS: usize = 256;

/// Maximum consumed message identifiers retained for O(1) replay rejection (FIFO bounded).
const MAX_CONSUMED_IDS: usize = 8192;

type SkippedKeyId = ([u8; 32], u32, u32);

/// Number of DH turns between PQ-KEM ratchet weaves.
const PQ_RATCHET_INTERVAL: u32 = 4;

/// Public PreKey bundle published to the node directory for offline PQXDH initiation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreKeyBundle {
    /// Negotiated or preferred suite.
    pub suite: ResolvedSuite,
    /// Recipient's signed hybrid PreKey public half.
    pub signed_prekey_pk: HybridKemPublicKey,
    /// Recipient's initial classical DH ratchet public key.
    pub ratchet_dh_pk: [u8; 32],
}

/// Private PreKey secrets held inside the recipient's enclave.
pub struct PreKeySecrets {
    /// Suite bound to this PreKey.
    pub suite: ResolvedSuite,
    /// Hybrid KEM keypair for PQXDH.
    pub signed_prekey: HybridKemKeypair,
    /// Initial DH ratchet private key.
    pub ratchet_dh_sk: X25519Secret,
    /// Initial DH ratchet public key.
    pub ratchet_dh_pk: [u8; 32],
}

impl fmt::Debug for PreKeySecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreKeySecrets")
            .field("suite", &self.suite)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

/// Initial PQXDH handshake header sent with the initiator's first message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PqxdhInitMessage {
    /// Suite policy hash.
    pub policy_hash: [u8; 32],
    /// Hybrid KEM ciphertext encapsulated to recipient's signed PreKey.
    pub kem_ct: HybridKemCiphertext,
    /// Initiator's first ratchet packet.
    pub first_packet: RatchetPacket,
}

/// Wire packet for a single SPQR Triple Ratchet message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RatchetPacket {
    /// Sender's current classical X25519 ratchet public key.
    pub dh_pub: [u8; 32],
    /// Monotonic PQ ratchet epoch counter.
    pub pq_epoch: u32,
    /// Message index within the current sending chain.
    pub chain_index: u32,
    /// Length of the previous sending chain (for out-of-order skipped key calculation).
    pub prev_chain_len: u32,
    /// Optional PQ-KEM ciphertext when advancing `pq_epoch`.
    pub pq_ct: Option<HybridKemCiphertext>,
    /// Optional next PQ-KEM public key advertised by sender for peer's next PQ ratchet step.
    pub next_pq_pk: Option<HybridKemPublicKey>,
    /// AEAD ciphertext (padded to 256B boundary before encryption).
    pub ciphertext: Vec<u8>,
}

/// Active SPQR Triple Ratchet session state (lives strictly inside `libecho_crypto`).
pub struct SpqrSession {
    suite: ResolvedSuite,
    root_key: SecretBytes32,
    dh_local_sk: X25519Secret,
    dh_local_pk: [u8; 32],
    dh_remote_pk: [u8; 32],
    send_chain_key: Option<SecretBytes32>,
    recv_chain_key: Option<SecretBytes32>,
    send_index: u32,
    recv_index: u32,
    prev_send_len: u32,
    pq_epoch: u32,
    turns_since_pq: u32,
    local_pq_kem: HybridKemKeypair,
    remote_pq_pk: Option<HybridKemPublicKey>,
    /// Skipped out-of-order message keys keyed by `(dh_pub, pq_epoch, chain_index)`.
    skipped_keys: HashMap<([u8; 32], u32, u32), SecretBytes32>,
    /// Consumed message identifiers for deterministic `O(1)` replay rejection.
    consumed_ids: HashSet<([u8; 32], u32, u32)>,
    consumed_order: VecDeque<([u8; 32], u32, u32)>,
}

impl fmt::Debug for SpqrSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SpqrSession")
            .field("pq_epoch", &self.pq_epoch)
            .field("send_index", &self.send_index)
            .field("recv_index", &self.recv_index)
            .field("keys", &"[REDACTED]")
            .finish()
    }
}

/// Generates a recipient PreKey bundle & enclave secrets for asynchronous PQXDH.
pub fn generate_prekey_bundle(suite: ResolvedSuite) -> Result<(PreKeyBundle, PreKeySecrets), CryptoError> {
    let signed_prekey = hybrid_kem_keygen(suite.pq_kem)?;
    let mut dh_seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *dh_seed)?;
    let ratchet_dh_sk = X25519Secret::from(*dh_seed);
    let ratchet_dh_pk = X25519Public::from(&ratchet_dh_sk).to_bytes();

    let bundle = PreKeyBundle {
        suite,
        signed_prekey_pk: signed_prekey.public.clone(),
        ratchet_dh_pk,
    };
    let secrets = PreKeySecrets {
        suite,
        signed_prekey,
        ratchet_dh_sk,
        ratchet_dh_pk,
    };
    Ok((bundle, secrets))
}

impl SpqrSession {
    /// Initiator-side PQXDH bootstrap: establishes a session and encrypts the first message
    /// immediately even if the recipient is offline.
    pub fn initiate_pqxdh(
        peer_bundle: &PreKeyBundle,
        first_plaintext: &[u8],
        aad: &[u8],
    ) -> Result<(Self, PqxdhInitMessage), CryptoError> {
        let suite = peer_bundle.suite;
        let (kem_ct, initial_root) = hybrid_kem_encaps(&suite, &peer_bundle.signed_prekey_pk)?;

        let mut dh_seed = Zeroizing::new([0u8; 32]);
        csprng_fill(&mut *dh_seed)?;
        let dh_local_sk = X25519Secret::from(*dh_seed);
        let dh_local_pk = X25519Public::from(&dh_local_sk).to_bytes();

        let dh_shared = dh_local_sk.diffie_hellman(&X25519Public::from(peer_bundle.ratchet_dh_pk));
        if !dh_shared.was_contributory() {
            return Err(CryptoError::InvalidArg(
                "non-contributory peer ratchet DH public key".into(),
            ));
        }
        let dh_out = Zeroizing::new(dh_shared.to_bytes());
        let (root_key, send_chain_key) = kdf_rk(&suite, &initial_root, &*dh_out)?;
        let local_pq_kem = hybrid_kem_keygen(suite.pq_kem)?;

        let mut session = Self {
            suite,
            root_key,
            dh_local_sk,
            dh_local_pk,
            dh_remote_pk: peer_bundle.ratchet_dh_pk,
            send_chain_key: Some(send_chain_key),
            recv_chain_key: None,
            send_index: 0,
            recv_index: 0,
            prev_send_len: 0,
            pq_epoch: 0,
            turns_since_pq: 0,
            local_pq_kem,
            remote_pq_pk: Some(peer_bundle.signed_prekey_pk.clone()),
            skipped_keys: HashMap::new(),
            consumed_ids: HashSet::new(),
            consumed_order: VecDeque::new(),
        };

        let first_packet = session.encrypt(first_plaintext, aad)?;
        let init_msg = PqxdhInitMessage {
            policy_hash: suite.policy_hash,
            kem_ct,
            first_packet,
        };
        Ok((session, init_msg))
    }

    /// Responder-side PQXDH bootstrap: decapsulates `init_msg`, initializes the SPQR session,
    /// and decrypts the initiator's first message.
    pub fn respond_pqxdh(
        local_secrets: &PreKeySecrets,
        init_msg: &PqxdhInitMessage,
        aad: &[u8],
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        let suite = local_secrets.suite;
        if init_msg.policy_hash != suite.policy_hash {
            return Err(CryptoError::VerifyFailed(
                "PQXDH policy_hash mismatch".into(),
            ));
        }

        let initial_root = hybrid_kem_decaps(&suite, &local_secrets.signed_prekey, &init_msg.kem_ct)?;
        let mut dh_clone_seed = Zeroizing::new(local_secrets.ratchet_dh_sk.to_bytes());
        let dh_local_sk = X25519Secret::from(*dh_clone_seed);
        dh_clone_seed.iter_mut().for_each(|b| *b = 0);

        let local_pq_kem = hybrid_kem_keygen(suite.pq_kem)?;

        let mut session = Self {
            suite,
            root_key: initial_root,
            dh_local_sk,
            dh_local_pk: local_secrets.ratchet_dh_pk,
            dh_remote_pk: [0u8; 32],
            send_chain_key: None,
            recv_chain_key: None,
            send_index: 0,
            recv_index: 0,
            prev_send_len: 0,
            pq_epoch: 0,
            turns_since_pq: 0,
            local_pq_kem,
            remote_pq_pk: None,
            skipped_keys: HashMap::new(),
            consumed_ids: HashSet::new(),
            consumed_order: VecDeque::new(),
        };

        let plaintext = session.decrypt(&init_msg.first_packet, aad)?;
        Ok((session, plaintext))
    }

    /// Encrypts `plaintext` with the next one-time SPQR message key and binds `aad` + full header metadata.
    pub fn encrypt(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<RatchetPacket, CryptoError> {
        // Perform PQ-KEM ratchet weave periodically when peer PQ public key is available.
        let mut pq_ct = None;
        if self.turns_since_pq >= PQ_RATCHET_INTERVAL {
            if let Some(peer_pq_pk) = self.remote_pq_pk.clone() {
                let next_epoch = self
                    .pq_epoch
                    .checked_add(1)
                    .ok_or_else(|| CryptoError::InvalidArg("SPQR pq_epoch overflow".into()))?;
                let (ct, pq_ss) = hybrid_kem_encaps(&self.suite, &peer_pq_pk)?;
                let (new_rk, new_ck) = kdf_rk(&self.suite, &self.root_key, pq_ss.as_bytes())?;
                self.root_key = new_rk;
                self.send_chain_key = Some(new_ck);
                self.prev_send_len = self.send_index;
                self.send_index = 0;
                self.pq_epoch = next_epoch;
                self.turns_since_pq = 0;
                pq_ct = Some(ct);
            }
        }

        if self.send_chain_key.is_none() {
            // Fresh DH ratchet step on sending turn.
            let mut dh_seed = Zeroizing::new([0u8; 32]);
            csprng_fill(&mut *dh_seed)?;
            let new_dh_sk = X25519Secret::from(*dh_seed);
            let new_dh_pk = X25519Public::from(&new_dh_sk).to_bytes();
            let dh_shared = new_dh_sk.diffie_hellman(&X25519Public::from(self.dh_remote_pk));
            if !dh_shared.was_contributory() {
                return Err(CryptoError::InvalidArg(
                    "non-contributory peer ratchet DH public key".into(),
                ));
            }
            let dh_out = Zeroizing::new(dh_shared.to_bytes());
            let (new_rk, new_send_ck) = kdf_rk(&self.suite, &self.root_key, &*dh_out)?;
            self.dh_local_sk = new_dh_sk;
            self.dh_local_pk = new_dh_pk;
            self.root_key = new_rk;
            self.send_chain_key = Some(new_send_ck);
            self.prev_send_len = self.send_index;
            self.send_index = 0;
            self.turns_since_pq = self.turns_since_pq.saturating_add(1);
        }

        let ck = self
            .send_chain_key
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidArg("missing send chain key".into()))?;
        let (next_ck, msg_key) = kdf_ck(&self.suite, ck)?;

        let chain_index = self.send_index;
        let next_send_index = self
            .send_index
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("SPQR send_index overflow".into()))?;

        let next_pq_pk = if chain_index == 0 {
            Some(self.local_pq_kem.public.clone())
        } else {
            None
        };

        let full_aad = build_ratchet_aad(
            aad,
            &self.dh_local_pk,
            self.pq_epoch,
            chain_index,
            self.prev_send_len,
            pq_ct.as_ref(),
            next_pq_pk.as_ref(),
        );
        let ciphertext = aead_seal(self.suite.aead, self.suite.kdf, &msg_key, &full_aad, plaintext)?;
        // `msg_key` is automatically zeroized on drop here!
        self.send_chain_key = Some(next_ck);
        self.send_index = next_send_index;

        Ok(RatchetPacket {
            dh_pub: self.dh_local_pk,
            pq_epoch: self.pq_epoch,
            chain_index,
            prev_chain_len: self.prev_send_len,
            pq_ct,
            next_pq_pk,
            ciphertext,
        })
    }

    fn record_consumed(&mut self, msg_id: ([u8; 32], u32, u32)) {
        if self.consumed_ids.insert(msg_id) {
            self.consumed_order.push_back(msg_id);
            while self.consumed_order.len() > MAX_CONSUMED_IDS {
                if let Some(old) = self.consumed_order.pop_front() {
                    self.consumed_ids.remove(&old);
                }
            }
        }
    }

    /// Decrypts `packet` using a one-time message key, committing state mutations STRICTLY AFTER
    /// AEAD authentication succeeds so forged/corrupt packets can never corrupt session state.
    pub fn decrypt(&mut self, packet: &RatchetPacket, aad: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let msg_id = (packet.dh_pub, packet.pq_epoch, packet.chain_index);
        if self.consumed_ids.contains(&msg_id) {
            return Err(CryptoError::ReplayDetected);
        }

        let full_aad = build_ratchet_aad(
            aad,
            &packet.dh_pub,
            packet.pq_epoch,
            packet.chain_index,
            packet.prev_chain_len,
            packet.pq_ct.as_ref(),
            packet.next_pq_pk.as_ref(),
        );

        // 1. Check skipped out-of-order key cache first (DO NOT remove before AEAD succeeds).
        if let Some(skipped_key) = self.skipped_keys.get(&msg_id) {
            let pt = aead_open(
                self.suite.aead,
                self.suite.kdf,
                skipped_key,
                &full_aad,
                &packet.ciphertext,
            )?;
            self.skipped_keys.remove(&msg_id);
            self.record_consumed(msg_id);
            return Ok(pt);
        }

        // Compute candidate state purely on copies so any verification failure leaves `self` intact.
        let mut cand_root = self.root_key.clone();
        let mut cand_dh_remote = self.dh_remote_pk;
        let mut cand_recv_ck = self.recv_chain_key.clone();
        let mut cand_send_ck = self.send_chain_key.clone();
        let mut cand_recv_index = self.recv_index;
        let mut cand_pq_epoch = self.pq_epoch;
        let mut cand_skipped: Vec<(SkippedKeyId, SecretBytes32)> = Vec::new();
        let mut rotated_pq = false;

        // 2. Advance DH ratchet on candidate state if peer rotated `dh_pub`.
        if packet.dh_pub != cand_dh_remote {
            collect_skipped_keys(
                &self.suite,
                cand_dh_remote,
                cand_pq_epoch,
                &mut cand_recv_ck,
                &mut cand_recv_index,
                packet.prev_chain_len,
                self.skipped_keys.len(),
                &mut cand_skipped,
            )?;
            cand_dh_remote = packet.dh_pub;
            let dh_shared = self
                .dh_local_sk
                .diffie_hellman(&X25519Public::from(cand_dh_remote));
            if !dh_shared.was_contributory() {
                return Err(CryptoError::VerifyFailed(
                    "non-contributory peer ratchet DH public key".into(),
                ));
            }
            let dh_out = Zeroizing::new(dh_shared.to_bytes());
            let (new_rk, new_recv_ck) = kdf_rk(&self.suite, &cand_root, &*dh_out)?;
            cand_root = new_rk;
            cand_recv_ck = Some(new_recv_ck);
            cand_recv_index = 0;
            cand_send_ck = None;
        }

        // 3. Advance PQ-KEM ratchet on candidate state if packet carries a PQ ciphertext.
        if let Some(ref pq_ct) = packet.pq_ct {
            collect_skipped_keys(
                &self.suite,
                cand_dh_remote,
                cand_pq_epoch,
                &mut cand_recv_ck,
                &mut cand_recv_index,
                packet.prev_chain_len,
                self.skipped_keys.len(),
                &mut cand_skipped,
            )?;
            let pq_ss = hybrid_kem_decaps(&self.suite, &self.local_pq_kem, pq_ct)?;
            let (new_rk, new_recv_ck) = kdf_rk(&self.suite, &cand_root, pq_ss.as_bytes())?;
            cand_root = new_rk;
            cand_recv_ck = Some(new_recv_ck);
            cand_recv_index = 0;
            cand_pq_epoch = packet.pq_epoch;
            rotated_pq = true;
        }

        // 4. Skip intermediate keys if messages arrived out-of-order.
        if packet.chain_index < cand_recv_index {
            return Err(CryptoError::ReplayDetected);
        }
        collect_skipped_keys(
            &self.suite,
            cand_dh_remote,
            cand_pq_epoch,
            &mut cand_recv_ck,
            &mut cand_recv_index,
            packet.chain_index,
            self.skipped_keys.len(),
            &mut cand_skipped,
        )?;

        let ck = cand_recv_ck
            .take()
            .ok_or_else(|| CryptoError::VerifyFailed("missing receive chain key".into()))?;
        let (next_ck, msg_key) = kdf_ck(&self.suite, &ck)?;
        let next_recv_index = cand_recv_index
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("SPQR recv_index overflow".into()))?;

        // 5. Authenticate & decrypt BEFORE committing any candidate state mutation!
        let plaintext = aead_open(
            self.suite.aead,
            self.suite.kdf,
            &msg_key,
            &full_aad,
            &packet.ciphertext,
        )?;

        // 6. Commit authenticated state transition atomically.
        if rotated_pq {
            self.local_pq_kem = hybrid_kem_keygen(self.suite.pq_kem)?;
        }
        if let Some(ref peer_pq) = packet.next_pq_pk {
            self.remote_pq_pk = Some(peer_pq.clone());
        }
        self.root_key = cand_root;
        self.dh_remote_pk = cand_dh_remote;
        self.recv_chain_key = Some(next_ck);
        self.send_chain_key = cand_send_ck;
        self.recv_index = next_recv_index;
        self.pq_epoch = cand_pq_epoch;
        for (k, v) in cand_skipped {
            self.skipped_keys.insert(k, v);
        }
        self.record_consumed(msg_id);
        Ok(plaintext)
    }

    /// Seals this entire [`SpqrSession`] under `wrap_key` using a fresh 32-byte CSPRNG salt +
    /// `XChaCha20-Poly1305` (`ESP2` format) so active sessions persist safely across restarts (`WP-14`).
    pub fn seal_to_bytes(&self, wrap_key: &SecretBytes32) -> Result<Vec<u8>, CryptoError> {
        #[derive(Serialize)]
        struct SealedSpqr<'a> {
            suite: ResolvedSuite,
            root_key: [u8; 32],
            dh_local_sk: [u8; 32],
            dh_local_pk: [u8; 32],
            dh_remote_pk: [u8; 32],
            send_chain_key: Option<[u8; 32]>,
            recv_chain_key: Option<[u8; 32]>,
            send_index: u32,
            recv_index: u32,
            prev_send_len: u32,
            pq_epoch: u32,
            turns_since_pq: u32,
            local_pq_pk: &'a HybridKemPublicKey,
            local_pq_classical_sk: [u8; 32],
            local_pq_sk: &'a [u8],
            remote_pq_pk: &'a Option<HybridKemPublicKey>,
            skipped_keys: Vec<(SkippedKeyId, [u8; 32])>,
            consumed_order: Vec<SkippedKeyId>,
        }

        let (local_pq_classical_sk, local_pq_sk) = self.local_pq_kem.export_secret_parts();
        let payload = SealedSpqr {
            suite: self.suite,
            root_key: *self.root_key.as_bytes(),
            dh_local_sk: self.dh_local_sk.to_bytes(),
            dh_local_pk: self.dh_local_pk,
            dh_remote_pk: self.dh_remote_pk,
            send_chain_key: self.send_chain_key.as_ref().map(|k| *k.as_bytes()),
            recv_chain_key: self.recv_chain_key.as_ref().map(|k| *k.as_bytes()),
            send_index: self.send_index,
            recv_index: self.recv_index,
            prev_send_len: self.prev_send_len,
            pq_epoch: self.pq_epoch,
            turns_since_pq: self.turns_since_pq,
            local_pq_pk: &self.local_pq_kem.public,
            local_pq_classical_sk,
            local_pq_sk,
            remote_pq_pk: &self.remote_pq_pk,
            skipped_keys: self
                .skipped_keys
                .iter()
                .map(|(&k, v)| (k, *v.as_bytes()))
                .collect(),
            consumed_order: self.consumed_order.iter().copied().collect(),
        };
        let raw = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| CryptoError::InvalidArg(format!("serialize SPQR session failed: {e}")))?,
        );
        let mut salt = [0u8; 32];
        csprng_fill(&mut salt)?;
        let derived_key = crate::aead::kdf_derive_32(
            crate::policy::KdfMode::HkdfBlake3,
            "ECHO-v2.2-SPQR-SEAL",
            wrap_key.as_bytes(),
            &salt,
        )?;
        let ct = aead_seal(
            crate::policy::AeadMode::XChaCha20Poly1305,
            crate::policy::KdfMode::HkdfBlake3,
            &derived_key,
            &salt,
            &raw,
        )?;
        let mut out = Vec::with_capacity(4 + 32 + ct.len());
        out.extend_from_slice(b"ESP2");
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Restores a sealed [`SpqrSession`] created by [`Self::seal_to_bytes`].
    pub fn open_from_bytes(wrap_key: &SecretBytes32, blob: &[u8]) -> Result<Self, CryptoError> {
        #[derive(Deserialize)]
        struct SealedSpqrOwned {
            suite: ResolvedSuite,
            root_key: [u8; 32],
            dh_local_sk: [u8; 32],
            dh_local_pk: [u8; 32],
            dh_remote_pk: [u8; 32],
            send_chain_key: Option<[u8; 32]>,
            recv_chain_key: Option<[u8; 32]>,
            send_index: u32,
            recv_index: u32,
            prev_send_len: u32,
            pq_epoch: u32,
            turns_since_pq: u32,
            local_pq_pk: HybridKemPublicKey,
            local_pq_classical_sk: [u8; 32],
            local_pq_sk: Vec<u8>,
            remote_pq_pk: Option<HybridKemPublicKey>,
            skipped_keys: Vec<(SkippedKeyId, [u8; 32])>,
            consumed_order: Vec<SkippedKeyId>,
        }

        if blob.len() < 36 || &blob[..4] != b"ESP2" {
            return Err(CryptoError::VerifyFailed("invalid ESP2 sealed SPQR header".into()));
        }
        let salt = &blob[4..36];
        let ct = &blob[36..];
        let derived_key = crate::aead::kdf_derive_32(
            crate::policy::KdfMode::HkdfBlake3,
            "ECHO-v2.2-SPQR-SEAL",
            wrap_key.as_bytes(),
            salt,
        )?;
        let pt = Zeroizing::new(aead_open(
            crate::policy::AeadMode::XChaCha20Poly1305,
            crate::policy::KdfMode::HkdfBlake3,
            &derived_key,
            salt,
            ct,
        )?);
        let s: SealedSpqrOwned = serde_json::from_slice(&pt)
            .map_err(|e| CryptoError::VerifyFailed(format!("decode SPQR session failed: {e}")))?;
        let mut skipped_keys = HashMap::with_capacity(s.skipped_keys.len());
        for (k, v) in s.skipped_keys {
            skipped_keys.insert(k, SecretBytes32(v));
        }
        let mut consumed_ids = HashSet::with_capacity(s.consumed_order.len());
        let mut consumed_order = VecDeque::with_capacity(s.consumed_order.len());
        for id in s.consumed_order {
            if consumed_ids.insert(id) {
                consumed_order.push_back(id);
            }
        }
        Ok(Self {
            suite: s.suite,
            root_key: SecretBytes32(s.root_key),
            dh_local_sk: X25519Secret::from(s.dh_local_sk),
            dh_local_pk: s.dh_local_pk,
            dh_remote_pk: s.dh_remote_pk,
            send_chain_key: s.send_chain_key.map(SecretBytes32),
            recv_chain_key: s.recv_chain_key.map(SecretBytes32),
            send_index: s.send_index,
            recv_index: s.recv_index,
            prev_send_len: s.prev_send_len,
            pq_epoch: s.pq_epoch,
            turns_since_pq: s.turns_since_pq,
            local_pq_kem: HybridKemKeypair::from_secret_parts(
                s.local_pq_pk,
                s.local_pq_classical_sk,
                s.local_pq_sk,
            ),
            remote_pq_pk: s.remote_pq_pk,
            skipped_keys,
            consumed_ids,
            consumed_order,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_skipped_keys(
    suite: &ResolvedSuite,
    dh_remote: [u8; 32],
    pq_epoch: u32,
    recv_chain_key: &mut Option<SecretBytes32>,
    recv_index: &mut u32,
    until_index: u32,
    existing_skipped: usize,
    out_skipped: &mut Vec<(SkippedKeyId, SecretBytes32)>,
) -> Result<(), CryptoError> {
    if recv_chain_key.is_none() || until_index <= *recv_index {
        return Ok(());
    }
    let delta = (until_index - *recv_index) as usize;
    if existing_skipped + out_skipped.len() + delta > MAX_SKIPPED_KEYS {
        return Err(CryptoError::InvalidArg("too many skipped ratchet keys".into()));
    }
    while *recv_index < until_index {
        let ck = recv_chain_key
            .take()
            .ok_or_else(|| CryptoError::VerifyFailed("missing receive chain key".into()))?;
        let (next_ck, mk) = kdf_ck(suite, &ck)?;
        *recv_chain_key = Some(next_ck);
        out_skipped.push(((dh_remote, pq_epoch, *recv_index), mk));
        *recv_index = recv_index
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("SPQR recv_index overflow".into()))?;
    }
    Ok(())
}

fn kdf_rk(
    suite: &ResolvedSuite,
    root_key: &SecretBytes32,
    input: &[u8],
) -> Result<(SecretBytes32, SecretBytes32), CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 + input.len()));
    ikm.extend_from_slice(root_key.as_bytes());
    ikm.extend_from_slice(input);

    let mut out = Zeroizing::new([0u8; 64]);
    kdf_derive(suite.kdf, "ECHO-v2-SPQR-RK", &ikm, &suite.policy_hash, &mut *out)?;

    let mut rk = [0u8; 32];
    let mut ck = [0u8; 32];
    rk.copy_from_slice(&out[..32]);
    ck.copy_from_slice(&out[32..]);
    Ok((SecretBytes32(rk), SecretBytes32(ck)))
}

fn kdf_ck(
    suite: &ResolvedSuite,
    chain_key: &SecretBytes32,
) -> Result<(SecretBytes32, SecretBytes32), CryptoError> {
    let mut out = Zeroizing::new([0u8; 64]);
    kdf_derive(
        suite.kdf,
        "ECHO-v2-SPQR-CK",
        chain_key.as_bytes(),
        &suite.policy_hash,
        &mut *out,
    )?;
    let mut next_ck = [0u8; 32];
    let mut msg_key = [0u8; 32];
    next_ck.copy_from_slice(&out[..32]);
    msg_key.copy_from_slice(&out[32..]);
    Ok((SecretBytes32(next_ck), SecretBytes32(msg_key)))
}

fn build_ratchet_aad(
    aad: &[u8],
    dh_pub: &[u8; 32],
    pq_epoch: u32,
    chain_index: u32,
    prev_chain_len: u32,
    pq_ct: Option<&HybridKemCiphertext>,
    next_pq_pk: Option<&HybridKemPublicKey>,
) -> Vec<u8> {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.2-SPQR-AAD");
    h.update(dh_pub);
    h.update(&pq_epoch.to_be_bytes());
    h.update(&chain_index.to_be_bytes());
    h.update(&prev_chain_len.to_be_bytes());
    match pq_ct {
        Some(ct) => {
            h.update(&[1u8]);
            h.update(&ct.classical_ct);
            h.update(&(ct.pq_ct.len() as u32).to_be_bytes());
            h.update(&ct.pq_ct);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    match next_pq_pk {
        Some(pk) => {
            h.update(&[1u8]);
            h.update(&pk.classical_pk);
            h.update(&(pk.pq_pk.len() as u32).to_be_bytes());
            h.update(&pk.pq_pk);
        }
        None => {
            h.update(&[0u8]);
        }
    }
    h.update(&(aad.len() as u32).to_be_bytes());
    h.update(aad);
    h.finalize().as_bytes().to_vec()
}
