//! Modular Componentized KeyPool & Multi-Select Handshake Negotiation (`WP-10B`).
//!
//! Devices publish per-algorithm component public keys keyed by `alg_id` so peers can freely
//! select any combination of `1..=4` KEMs and `1..=4` signature algorithms and assemble offline
//! PQXDH handshakes on demand, or automatically intersect capabilities when preferences differ.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use echo_proto::models::{ComponentKeyEntry, MultiHello};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::aead::{aead_open, aead_seal, kdf_derive_32};
use crate::enclave::{csprng_fill, SecretBytes32};
use crate::error::CryptoError;
use crate::multi_select::{
    component_kem_keygen, component_sig_keygen, multi_kem_decaps, multi_kem_encaps,
    multi_sig_sign, multi_sig_verify, AeadAlg, ComponentKemCiphertext, ComponentKemKeypair,
    ComponentKemPublicKey, ComponentSigKeypair, ComponentSigPublicKey, KdfAlg, KemAlg,
    MultiSelectPolicy, MultiSelectRatchetSession, SigAlg, MAX_ALGS_PER_DIMENSION,
};
use crate::policy::{AeadMode, KdfMode};

/// Public componentized key directory entry published by a device to its home node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicComponentKeyPool {
    /// Owning device identifier.
    pub device_id: String,
    /// Pre-published KEM public keys indexed by [`KemAlg`].
    pub kem_pks: BTreeMap<KemAlg, (u32, ComponentKemPublicKey)>,
    /// Pre-published signature verification public keys indexed by [`SigAlg`].
    pub sig_pks: BTreeMap<SigAlg, (u32, ComponentSigPublicKey)>,
    /// Full set of supported algorithms advertised by this device.
    pub capabilities: PeerCapabilities,
}

/// Advertised algorithm capabilities and minimum security floor for multi-select negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerCapabilities {
    /// User's preferred multi-select checkbox policy.
    pub preferred: MultiSelectPolicy,
    /// All KEM algorithms supported by this device.
    pub supported_kems: Vec<KemAlg>,
    /// All signature algorithms supported by this device.
    pub supported_sigs: Vec<SigAlg>,
    /// All AEAD algorithms supported by this device.
    pub supported_aeads: Vec<AeadAlg>,
    /// All KDF algorithms supported by this device.
    pub supported_kdfs: Vec<KdfAlg>,
    /// Security floor: require at least 1 post-quantum KEM and 1 post-quantum signature.
    pub require_pqc_floor: bool,
}

impl PeerCapabilities {
    /// Creates default capabilities reflecting all algorithms compiled into this build.
    pub fn default_for_build(preferred: MultiSelectPolicy, require_pqc_floor: bool) -> Self {
        Self {
            preferred,
            supported_kems: KemAlg::build_supported().to_vec(),
            supported_sigs: SigAlg::build_supported().to_vec(),
            supported_aeads: AeadAlg::build_supported().to_vec(),
            supported_kdfs: KdfAlg::build_supported().to_vec(),
            require_pqc_floor,
        }
    }

    /// Exports as a wire [`MultiHello`] message.
    pub fn to_multi_hello(&self) -> MultiHello {
        MultiHello {
            preferred_policy: Some(self.preferred.to_wire()),
            supported_kems: self.supported_kems.iter().map(|a| a.id()).collect(),
            supported_sigs: self.supported_sigs.iter().map(|a| a.id()).collect(),
            supported_aeads: self.supported_aeads.iter().map(|a| a.id()).collect(),
            supported_kdfs: self.supported_kdfs.iter().map(|a| a.id()).collect(),
            require_pqc_floor: self.require_pqc_floor,
        }
    }
}

/// Private componentized keypool held strictly inside `libecho_crypto`.
pub struct ComponentKeyPool {
    device_id: String,
    next_key_id: u32,
    kem_keys: BTreeMap<KemAlg, (u32, ComponentKemKeypair)>,
    sig_keys: BTreeMap<SigAlg, (u32, ComponentSigKeypair)>,
    /// One-time single-use KEM PreKeys (`one_time: true`), keyed by `(alg, key_id)`.
    one_time_kems: BTreeMap<(KemAlg, u32), ComponentKemKeypair>,
    capabilities: PeerCapabilities,
}

impl fmt::Debug for ComponentKeyPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentKeyPool")
            .field("device_id", &self.device_id)
            .field("kem_count", &self.kem_keys.len())
            .field("sig_count", &self.sig_keys.len())
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl ComponentKeyPool {
    /// Generates component keypairs for all build-supported KEMs and signature algorithms.
    pub fn generate_full_for_build(
        device_id: impl Into<String>,
        preferred: MultiSelectPolicy,
        require_pqc_floor: bool,
    ) -> Result<Self, CryptoError> {
        let mut next_key_id = 1u32;
        let mut kem_keys = BTreeMap::new();
        for &alg in KemAlg::build_supported() {
            let kp = component_kem_keygen(alg)?;
            kem_keys.insert(alg, (next_key_id, kp));
            next_key_id = next_key_id.saturating_add(1);
        }
        let mut sig_keys = BTreeMap::new();
        for &alg in SigAlg::build_supported() {
            let kp = component_sig_keygen(alg)?;
            sig_keys.insert(alg, (next_key_id, kp));
            next_key_id = next_key_id.saturating_add(1);
        }

        Ok(Self {
            device_id: device_id.into(),
            next_key_id,
            kem_keys,
            sig_keys,
            one_time_kems: BTreeMap::new(),
            capabilities: PeerCapabilities::default_for_build(preferred, require_pqc_floor),
        })
    }

    /// Exports only the public component keys for upload to the home node directory.
    pub fn export_public(&self) -> PublicComponentKeyPool {
        PublicComponentKeyPool {
            device_id: self.device_id.clone(),
            kem_pks: self
                .kem_keys
                .iter()
                .map(|(&alg, (kid, kp))| (alg, (*kid, kp.public.clone())))
                .collect(),
            sig_pks: self
                .sig_keys
                .iter()
                .map(|(&alg, (kid, kp))| (alg, (*kid, kp.public.clone())))
                .collect(),
            capabilities: self.capabilities.clone(),
        }
    }

    /// Exports wire [`ComponentKeyEntry`] records for database storage (`prekeys.alg_id`).
    pub fn export_wire_entries(&self) -> Vec<ComponentKeyEntry> {
        let mut out = Vec::with_capacity(self.kem_keys.len() + self.sig_keys.len());
        for (&alg, (kid, kp)) in &self.kem_keys {
            out.push(ComponentKeyEntry {
                alg_id: alg.id(),
                key_id: *kid,
                pubkey: kp.public.pk.clone(),
            });
        }
        for (&alg, (kid, kp)) in &self.sig_keys {
            out.push(ComponentKeyEntry {
                alg_id: alg.id(),
                key_id: *kid,
                pubkey: kp.public.pk.clone(),
            });
        }
        out
    }

    /// Returns the next monotonic key ID (useful when rotating/replenishing one-time PreKeys).
    pub fn next_key_id(&self) -> u32 {
        self.next_key_id
    }

    /// Generates a batch of single-use (`one_time: true`) KEM PreKeys for `alg` (capped at 64)
    /// and returns their public wire [`ComponentKeyEntry`] records for server upload (`WP-14`).
    pub fn generate_one_time_kem_batch(
        &mut self,
        alg: KemAlg,
        count: usize,
    ) -> Result<Vec<ComponentKeyEntry>, CryptoError> {
        let count = count.clamp(1, 64);
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kid = self.next_key_id;
            self.next_key_id = self
                .next_key_id
                .checked_add(1)
                .ok_or_else(|| CryptoError::InvalidArg("keypool key_id overflow".into()))?;
            let kp = component_kem_keygen(alg)?;
            entries.push(ComponentKeyEntry {
                alg_id: alg.id(),
                key_id: kid,
                pubkey: kp.public.pk.clone(),
            });
            self.one_time_kems.insert((alg, kid), kp);
        }
        Ok(entries)
    }

    /// Consumes a single-use KEM PreKey by `(alg, key_id)` and immediately deletes it from the pool
    /// (preventing reuse across two handshakes).
    pub fn consume_one_time_kem(
        &mut self,
        alg: KemAlg,
        key_id: u32,
    ) -> Result<ComponentKemKeypair, CryptoError> {
        self.one_time_kems.remove(&(alg, key_id)).ok_or_else(|| {
            CryptoError::InvalidArg(format!(
                "one-time PreKey ({alg:?}, key_id={key_id}) missing or already consumed"
            ))
        })
    }

    /// Returns the number of remaining unconsumed one-time KEM PreKeys for `alg`.
    pub fn one_time_kem_count(&self, alg: KemAlg) -> usize {
        self.one_time_kems.keys().filter(|(a, _)| *a == alg).count()
    }

    /// Assembles fresh ephemeral ratchet keypairs for all KEMs in `policy` and initiates an
    /// offline multi-select PQXDH handshake to `peer_pool`, returning the initiator session +
    /// initial handshake message.
    pub fn initiate_multi_pqxdh(
        &self,
        policy: &MultiSelectPolicy,
        peer_pool: &PublicComponentKeyPool,
        first_plaintext: &[u8],
        aad_context: &[u8],
    ) -> Result<(MultiSelectRatchetSession, MultiPqxdhInitMessage), CryptoError> {
        policy.ensure_all_implemented()?;
        let assembled = peer_pool.assemble_for_policy(policy)?;
        if !assembled.missing_on_demand_kems.is_empty() {
            return Err(CryptoError::Unsupported(format!(
                "on-demand KEM exchange required for {:?}",
                assembled.missing_on_demand_kems
            )));
        }
        let (kem_ciphertexts, ss_combined) = multi_kem_encaps(policy, &assembled.kem_pks)?;

        let mut init_ratchet_kps = Vec::with_capacity(policy.kem_algs.len());
        let mut init_ratchet_pks = Vec::with_capacity(policy.kem_algs.len());
        for &alg in &policy.kem_algs {
            let kp = component_kem_keygen(alg)?;
            init_ratchet_pks.push(kp.public.clone());
            init_ratchet_kps.push(kp);
        }

        let mut session = MultiSelectRatchetSession::from_shared_secret(
            policy.clone(),
            ss_combined,
            true,
            init_ratchet_kps,
            assembled.kem_pks,
        )?;
        let first_packet = session.encrypt(first_plaintext, aad_context)?;

        Ok((
            session,
            MultiPqxdhInitMessage {
                policy: policy.clone(),
                kem_ciphertexts,
                initiator_ratchet_pks: init_ratchet_pks,
                first_packet,
            },
        ))
    }

    /// Completes an incoming [`MultiPqxdhInitMessage`] as responder using this pool's private KEM
    /// keys, moving those KEM keypairs into the session as initial ratchet decapsulation keys
    /// (and replenishing the pool with fresh keypairs for forward secrecy), returning the responder
    /// session and decrypted first message.
    pub fn respond_multi_pqxdh(
        &mut self,
        init: &MultiPqxdhInitMessage,
        aad_context: &[u8],
    ) -> Result<(MultiSelectRatchetSession, Vec<u8>), CryptoError> {
        init.policy.ensure_all_implemented()?;
        let mut owned_kps = Vec::with_capacity(init.policy.kem_algs.len());
        let mut meta = Vec::with_capacity(init.policy.kem_algs.len());
        for &alg in &init.policy.kem_algs {
            let (kid, kp) = self.kem_keys.remove(&alg).ok_or_else(|| {
                CryptoError::InvalidArg(format!("responder keypool missing KEM {alg:?}"))
            })?;
            meta.push((alg, kid));
            owned_kps.push(kp);
        }

        let decaps_res = multi_kem_decaps(&init.policy, &owned_kps, &init.kem_ciphertexts);
        let ss_combined = match decaps_res {
            Ok(ss) => ss,
            Err(e) => {
                // Restore original keys on decapsulation failure
                for ((alg, kid), kp) in meta.into_iter().zip(owned_kps) {
                    self.kem_keys.insert(alg, (kid, kp));
                }
                return Err(e);
            }
        };

        let mut session = match MultiSelectRatchetSession::from_shared_secret(
            init.policy.clone(),
            ss_combined,
            false,
            owned_kps,
            init.initiator_ratchet_pks.clone(),
        ) {
            Ok(s) => s,
            Err(e) => {
                // owned_kps already consumed; cannot fail after ensure_all_implemented except KDF error
                return Err(e);
            }
        };

        // Authenticate & decrypt the first packet BEFORE replenishing/replacing our published
        // PreKeys — prevents an unauthenticated bogus init packet from wiping our PreKey pool!
        let first_pt = match session.decrypt(&init.first_packet, aad_context) {
            Ok(pt) => pt,
            Err(e) => {
                let mut restored = session.into_local_ratchet_kps();
                for (alg, kid) in meta {
                    if let Some(kp) = restored.remove(&alg) {
                        self.kem_keys.insert(alg, (kid, kp));
                    }
                }
                return Err(e);
            }
        };

        // Replenish pool ONLY after AEAD authentication succeeds.
        for (alg, _) in meta {
            let fresh = component_kem_keygen(alg)?;
            let kid = self.next_key_id;
            self.next_key_id = self.next_key_id.saturating_add(1);
            self.kem_keys.insert(alg, (kid, fresh));
        }

        Ok((session, first_pt))
    }

    /// Signs a policy change or handshake transcript using this pool's signing keys for `policy`.
    pub fn sign_transcript(
        &mut self,
        policy: &MultiSelectPolicy,
        context_tag: &[u8],
        message: &[u8],
    ) -> Result<echo_proto::models::MultiSignature, CryptoError> {
        let mut owned_kps = Vec::with_capacity(policy.sig_algs.len());
        let mut meta = Vec::with_capacity(policy.sig_algs.len());
        for &alg in &policy.sig_algs {
            let (kid, kp) = self.sig_keys.remove(&alg).ok_or_else(|| {
                CryptoError::InvalidArg(format!("keypool missing signing key {alg:?}"))
            })?;
            meta.push((alg, kid));
            owned_kps.push(kp);
        }
        let sig_res = multi_sig_sign(policy, &owned_kps, context_tag, message);
        for ((alg, kid), kp) in meta.into_iter().zip(owned_kps) {
            self.sig_keys.insert(alg, (kid, kp));
        }
        sig_res
    }

    /// Decapsulates incoming multi-select KEM ciphertexts using this pool's KEM keypairs
    /// non-destructively (preserving reusable PreKey pairs across incoming envelopes).
    pub fn decaps_for_policy(
        &mut self,
        policy: &MultiSelectPolicy,
        ciphertexts: &[ComponentKemCiphertext],
    ) -> Result<SecretBytes32, CryptoError> {
        policy.ensure_all_implemented()?;
        let mut owned_kps = Vec::with_capacity(policy.kem_algs.len());
        let mut meta = Vec::with_capacity(policy.kem_algs.len());
        for &alg in &policy.kem_algs {
            let (kid, kp) = self.kem_keys.remove(&alg).ok_or_else(|| {
                CryptoError::InvalidArg(format!("keypool missing KEM key {alg:?}"))
            })?;
            meta.push((alg, kid));
            owned_kps.push(kp);
        }
        let res = multi_kem_decaps(policy, &owned_kps, ciphertexts);
        for ((alg, kid), kp) in meta.into_iter().zip(owned_kps) {
            self.kem_keys.insert(alg, (kid, kp));
        }
        res
    }

    /// Seals this entire private [`ComponentKeyPool`] under `wrap_key` (XChaCha20-Poly1305)
    /// so it can be persisted encrypted on disk without ever exposing plaintext secret keys.
    pub fn seal_to_bytes(&self, wrap_key: &SecretBytes32) -> Result<Vec<u8>, CryptoError> {
        #[derive(Serialize)]
        struct SealedKeyPoolPayload<'a> {
            device_id: &'a str,
            next_key_id: u32,
            kem_keys: Vec<(KemAlg, u32, &'a ComponentKemPublicKey, &'a [u8])>,
            sig_keys: Vec<(SigAlg, u32, &'a ComponentSigPublicKey, &'a [u8])>,
            one_time_kems: Vec<(KemAlg, u32, &'a ComponentKemPublicKey, &'a [u8])>,
            capabilities: &'a PeerCapabilities,
        }

        let payload = SealedKeyPoolPayload {
            device_id: &self.device_id,
            next_key_id: self.next_key_id,
            kem_keys: self
                .kem_keys
                .iter()
                .map(|(&alg, (kid, kp))| (alg, *kid, &kp.public, kp.secret_bytes()))
                .collect(),
            sig_keys: self
                .sig_keys
                .iter()
                .map(|(&alg, (kid, kp))| (alg, *kid, &kp.public, kp.secret_bytes()))
                .collect(),
            one_time_kems: self
                .one_time_kems
                .iter()
                .map(|(&(alg, kid), kp)| (alg, kid, &kp.public, kp.secret_bytes()))
                .collect(),
            capabilities: &self.capabilities,
        };
        let encoded = Zeroizing::new(
            serde_json::to_vec(&payload)
                .map_err(|e| CryptoError::InvalidArg(format!("serialize keypool failed: {e}")))?,
        );
        // v2.2 salted format: `b"EKP2" || salt[32] || ciphertext` guarantees a unique
        // `(key, nonce)` per seal even when re-sealing an updated pool under the same `wrap_key`.
        let mut salt = [0u8; 32];
        csprng_fill(&mut salt)?;
        let per_seal_key = kdf_derive_32(
            KdfMode::HkdfBlake3,
            "ECHO-v2.2-SEALED-KEYPOOL-KEY",
            wrap_key.as_bytes(),
            &salt,
        )?;
        let mut aad = Vec::with_capacity(64);
        aad.extend_from_slice(b"ECHO-v2.2-SEALED-KEYPOOL|");
        aad.extend_from_slice(&salt);
        let ct = aead_seal(
            AeadMode::XChaCha20Poly1305,
            KdfMode::HkdfBlake3,
            &per_seal_key,
            &aad,
            &encoded,
        )?;
        let mut out = Vec::with_capacity(4 + 32 + ct.len());
        out.extend_from_slice(b"EKP2");
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Opens a previously sealed [`ComponentKeyPool`] using `wrap_key`.
    /// Supports both v2.2 salted (`EKP2`) and legacy v2.1 blobs for seamless migration.
    pub fn open_from_bytes(sealed: &[u8], wrap_key: &SecretBytes32) -> Result<Self, CryptoError> {
        #[derive(Deserialize)]
        struct OwnedKeyPoolPayload {
            device_id: String,
            next_key_id: u32,
            kem_keys: Vec<(KemAlg, u32, ComponentKemPublicKey, Vec<u8>)>,
            sig_keys: Vec<(SigAlg, u32, ComponentSigPublicKey, Vec<u8>)>,
            #[serde(default)]
            one_time_kems: Vec<(KemAlg, u32, ComponentKemPublicKey, Vec<u8>)>,
            capabilities: PeerCapabilities,
        }

        let pt = if sealed.len() > 36 && &sealed[..4] == b"EKP2" {
            let salt = &sealed[4..36];
            let ct = &sealed[36..];
            let per_seal_key = kdf_derive_32(
                KdfMode::HkdfBlake3,
                "ECHO-v2.2-SEALED-KEYPOOL-KEY",
                wrap_key.as_bytes(),
                salt,
            )?;
            let mut aad = Vec::with_capacity(64);
            aad.extend_from_slice(b"ECHO-v2.2-SEALED-KEYPOOL|");
            aad.extend_from_slice(salt);
            Zeroizing::new(aead_open(
                AeadMode::XChaCha20Poly1305,
                KdfMode::HkdfBlake3,
                &per_seal_key,
                &aad,
                ct,
            )?)
        } else {
            Zeroizing::new(aead_open(
                AeadMode::XChaCha20Poly1305,
                KdfMode::HkdfBlake3,
                wrap_key,
                b"ECHO-v2.1-SEALED-KEYPOOL",
                sealed,
            )?)
        };
        let parsed: OwnedKeyPoolPayload = serde_json::from_slice(&pt)
            .map_err(|e| CryptoError::InvalidArg(format!("parse sealed keypool failed: {e}")))?;

        let mut kem_keys = BTreeMap::new();
        for (alg, kid, pubk, sk) in parsed.kem_keys {
            kem_keys.insert(alg, (kid, ComponentKemKeypair::from_raw(pubk, sk)));
        }
        let mut sig_keys = BTreeMap::new();
        for (alg, kid, pubk, sk) in parsed.sig_keys {
            sig_keys.insert(alg, (kid, ComponentSigKeypair::from_raw(pubk, sk)));
        }
        let mut one_time_kems = BTreeMap::new();
        for (alg, kid, pubk, sk) in parsed.one_time_kems {
            one_time_kems.insert((alg, kid), ComponentKemKeypair::from_raw(pubk, sk));
        }
        Ok(Self {
            device_id: parsed.device_id,
            next_key_id: parsed.next_key_id,
            kem_keys,
            sig_keys,
            one_time_kems,
            capabilities: parsed.capabilities,
        })
    }
}

/// Assembled subset of a peer's [`PublicComponentKeyPool`] for a given [`MultiSelectPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssembledPeerKeys {
    /// Available pre-published KEM public keys matching `policy.kem_algs`.
    pub kem_pks: Vec<ComponentKemPublicKey>,
    /// Available pre-published signature verification keys matching `policy.sig_algs`.
    pub sig_pks: Vec<ComponentSigPublicKey>,
    /// Large/rare KEMs requested by `policy` that are not pre-published and need online exchange.
    pub missing_on_demand_kems: Vec<KemAlg>,
}

impl PublicComponentKeyPool {
    /// Extracts the exact component public keys required by `policy`.
    pub fn assemble_for_policy(
        &self,
        policy: &MultiSelectPolicy,
    ) -> Result<AssembledPeerKeys, CryptoError> {
        let mut kem_pks = Vec::with_capacity(policy.kem_algs.len());
        let mut missing_on_demand_kems = Vec::new();
        for &alg in &policy.kem_algs {
            if let Some((_, pk)) = self.kem_pks.get(&alg) {
                kem_pks.push(pk.clone());
            } else if alg.is_large_on_demand_pk()
                && self.capabilities.supported_kems.contains(&alg)
            {
                missing_on_demand_kems.push(alg);
            } else {
                return Err(CryptoError::Unsupported(format!(
                    "peer {} does not publish KEM {alg:?}",
                    self.device_id
                )));
            }
        }

        let mut sig_pks = Vec::with_capacity(policy.sig_algs.len());
        for &alg in &policy.sig_algs {
            let (_, pk) = self.sig_pks.get(&alg).ok_or_else(|| {
                CryptoError::Unsupported(format!(
                    "peer {} does not publish SIG {alg:?}",
                    self.device_id
                ))
            })?;
            sig_pks.push(pk.clone());
        }

        Ok(AssembledPeerKeys {
            kem_pks,
            sig_pks,
            missing_on_demand_kems,
        })
    }

    /// Verifies an `m-of-m` signature produced by this peer under `policy`.
    pub fn verify_transcript(
        &self,
        policy: &MultiSelectPolicy,
        context_tag: &[u8],
        message: &[u8],
        sig: &echo_proto::models::MultiSignature,
    ) -> Result<(), CryptoError> {
        let assembled = self.assemble_for_policy(policy)?;
        multi_sig_verify(policy, &assembled.sig_pks, context_tag, message, sig)
    }
}

/// Offline initial handshake message for multi-select PQXDH.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiPqxdhInitMessage {
    /// Locked four-dimensional policy.
    pub policy: MultiSelectPolicy,
    /// Parallel `N`-way KEM ciphertexts.
    pub kem_ciphertexts: Vec<ComponentKemCiphertext>,
    /// Initiator's initial ratchet public keys for subsequent interleaved PQC turns.
    pub initiator_ratchet_pks: Vec<ComponentKemPublicKey>,
    /// First encrypted chat/control packet.
    pub first_packet: crate::multi_select::MultiSelectRatchetPacket,
}

/// Result of negotiating two peers' multi-select checkbox capabilities (PLAN §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegotiationOutcome {
    /// Policy accepted by both sides and satisfies responder's minimum security floor.
    Locked(MultiSelectPolicy),
    /// Intersection succeeded, but falls below the responder's PQC security floor and requires
    /// either checking a PQC algorithm or dual-signed explicit exception approval.
    RequiresFloorException {
        /// Intersected candidate policy.
        proposed: MultiSelectPolicy,
        /// Human-readable reason.
        reason: String,
    },
}

/// Negotiates a locked [`MultiSelectPolicy`] between `initiator` and `responder` per PLAN §4.3:
/// 1. If responder supports ALL of initiator's preferred checkboxes -> adopt initiator's preference.
/// 2. Otherwise intersect both peers' supported sets per dimension, preserving the union of their
///    preferences (capped at `MAX_ALGS_PER_DIMENSION = 4`).
/// 3. If any dimension intersection is empty -> reject with `CryptoError::Unsupported`.
/// 4. Enforce `require_pqc_floor` (either side requiring PQC).
pub fn negotiate_multi_select_policy(
    initiator: &PeerCapabilities,
    responder: &PeerCapabilities,
) -> Result<NegotiationOutcome, CryptoError> {
    let resp_kems: BTreeSet<KemAlg> = responder.supported_kems.iter().copied().collect();
    let resp_sigs: BTreeSet<SigAlg> = responder.supported_sigs.iter().copied().collect();
    let resp_aeads: BTreeSet<AeadAlg> = responder.supported_aeads.iter().copied().collect();
    let resp_kdfs: BTreeSet<KdfAlg> = responder.supported_kdfs.iter().copied().collect();

    let fully_supported = initiator
        .preferred
        .kem_algs
        .iter()
        .all(|a| resp_kems.contains(a))
        && initiator
            .preferred
            .sig_algs
            .iter()
            .all(|a| resp_sigs.contains(a))
        && initiator
            .preferred
            .aead_algs
            .iter()
            .all(|a| resp_aeads.contains(a))
        && initiator
            .preferred
            .kdf_algs
            .iter()
            .all(|a| resp_kdfs.contains(a));

    let candidate = if fully_supported {
        initiator.preferred.clone()
    } else {
        let kems = intersect_dimension(
            "kem_algs",
            &initiator.preferred.kem_algs,
            &responder.preferred.kem_algs,
            &initiator.supported_kems,
            &responder.supported_kems,
        )?;
        let sigs = intersect_dimension(
            "sig_algs",
            &initiator.preferred.sig_algs,
            &responder.preferred.sig_algs,
            &initiator.supported_sigs,
            &responder.supported_sigs,
        )?;
        let aeads = intersect_dimension(
            "aead_algs",
            &initiator.preferred.aead_algs,
            &responder.preferred.aead_algs,
            &initiator.supported_aeads,
            &responder.supported_aeads,
        )?;
        let kdfs = intersect_dimension(
            "kdf_algs",
            &initiator.preferred.kdf_algs,
            &responder.preferred.kdf_algs,
            &initiator.supported_kdfs,
            &responder.supported_kdfs,
        )?;
        MultiSelectPolicy::new(kems, sigs, aeads, kdfs)?
    };

    let floor_required = initiator.require_pqc_floor || responder.require_pqc_floor;
    if floor_required && (!candidate.has_pqc_kem() || !candidate.has_pqc_sig()) {
        return Ok(NegotiationOutcome::RequiresFloorException {
            proposed: candidate,
            reason: "minimum PQC floor requires at least 1 PQC KEM and 1 PQC signature".into(),
        });
    }

    Ok(NegotiationOutcome::Locked(candidate))
}

fn intersect_dimension<T: Copy + Ord>(
    dim_name: &str,
    init_pref: &[T],
    resp_pref: &[T],
    init_sup: &[T],
    resp_sup: &[T],
) -> Result<Vec<T>, CryptoError> {
    let init_set: BTreeSet<T> = init_sup.iter().copied().collect();
    let resp_set: BTreeSet<T> = resp_sup.iter().copied().collect();
    let common: BTreeSet<T> = init_set.intersection(&resp_set).copied().collect();
    if common.is_empty() {
        return Err(CryptoError::Unsupported(format!(
            "empty algorithm intersection for {dim_name}"
        )));
    }

    // Preserve union of preferences that lie within the common supported set (up to 4)
    let mut chosen = Vec::new();
    for &a in init_pref.iter().chain(resp_pref.iter()) {
        if common.contains(&a) && !chosen.contains(&a) {
            chosen.push(a);
            if chosen.len() == MAX_ALGS_PER_DIMENSION {
                break;
            }
        }
    }
    if chosen.is_empty() {
        if let Some(&first) = common.iter().next() {
            chosen.push(first);
        }
    }
    Ok(chosen)
}
