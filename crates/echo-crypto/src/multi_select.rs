//! ECHO v2.1 Four-Dimensional Multi-Select Cryptographic Engine (`WP-10A`).
//!
//! Unlike fixed cipher-suite presets, every session configures four independent multi-select
//! dimensions (`1..=4` algorithms per dimension):
//! 1. **KEM** (`N`-way IND-CCA2 parallel combiner: `1-out-of-N` security)
//! 2. **Signature** (`m`-of-`m` all-must-pass EUF-CMA combiner: zero downgrade stripping)
//! 3. **AEAD** (`p`-layer cascaded onion encryption with independent per-layer keys/nonces)
//! 4. **KDF** (`q`-way chained multi-PRF cascade)
//!
//! Presets (`Compact`, `Balanced`, `Fortress`, `Heterogeneous`) are strictly UI/API shortcut
//! templates that pre-fill the four checkbox lists.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;

use aes_gcm::{aead::Aead, aead::Payload, Aes256Gcm, KeyInit, Nonce as AesNonce};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce, XChaCha20Poly1305, XNonce};
use echo_proto::models::{
    aead_alg_id, kdf_alg_id, kem_alg_id, sig_alg_id, AlgSignatureEntry,
    MultiSelectCryptoPolicy as WireMultiSelectPolicy, MultiSignature as WireMultiSignature,
};
use echo_proto::{pad_256, unpad_256};
use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey, VerifyingKey};
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_1024, ml_kem_512, ml_kem_768};
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha3::digest::{ExtendableOutput, Update, XofReader};
use sha3::{Sha3_512, Shake256};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::enclave::{csprng_fill, LockedSecretBuf, SecretBytes32};
use crate::error::CryptoError;

/// Maximum number of algorithms selectable in any single dimension.
pub const MAX_ALGS_PER_DIMENSION: usize = 4;

/// Mathematical hardness family used to calculate heterogeneous security diversity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum MathFamily {
    /// Classical elliptic-curve discrete log (Curve25519 / Curve448).
    EllipticCurve,
    /// Structured lattice (Module-LWE / Module-SIS: ML-KEM / ML-DSA).
    ModuleLattice,
    /// Unstructured conservative lattice (FrodoKEM).
    PlainLattice,
    /// Error-correcting codes (HQC / Classic McEliece).
    CodeBased,
    /// Stateless hash-based signatures (SLH-DSA).
    HashBased,
}

/// KEM algorithm choices (Question Group A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum KemAlg {
    /// Curve25519 ECDH (classical).
    X25519 = kem_alg_id::X25519,
    /// Curve448 ECDH (classical high-strength; optional build feature).
    X448 = kem_alg_id::X448,
    /// NIST FIPS 203 ML-KEM-512 (Level 1 lattice).
    MlKem512 = kem_alg_id::ML_KEM_512,
    /// NIST FIPS 203 ML-KEM-768 (Level 3 lattice).
    MlKem768 = kem_alg_id::ML_KEM_768,
    /// NIST FIPS 203 ML-KEM-1024 (Level 5 lattice).
    MlKem1024 = kem_alg_id::ML_KEM_1024,
    /// HQC-192 (code-based PQC; optional build feature).
    Hqc192 = kem_alg_id::HQC_192,
    /// HQC-256 (code-based PQC; optional build feature).
    Hqc256 = kem_alg_id::HQC_256,
    /// FrodoKEM-976 (unstructured lattice; optional build feature).
    FrodoKem976 = kem_alg_id::FRODOKEM_976,
    /// Classic McEliece (large public key code-based; optional build feature).
    ClassicMcEliece = kem_alg_id::CLASSIC_MCELIECE,
}

impl KemAlg {
    /// Parses a wire `u32` algorithm ID.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            kem_alg_id::X25519 => Some(Self::X25519),
            kem_alg_id::X448 => Some(Self::X448),
            kem_alg_id::ML_KEM_512 => Some(Self::MlKem512),
            kem_alg_id::ML_KEM_768 => Some(Self::MlKem768),
            kem_alg_id::ML_KEM_1024 => Some(Self::MlKem1024),
            kem_alg_id::HQC_192 => Some(Self::Hqc192),
            kem_alg_id::HQC_256 => Some(Self::Hqc256),
            kem_alg_id::FRODOKEM_976 => Some(Self::FrodoKem976),
            kem_alg_id::CLASSIC_MCELIECE => Some(Self::ClassicMcEliece),
            _ => None,
        }
    }

    /// Returns the wire `u32` ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns `true` if this algorithm is post-quantum secure.
    pub const fn is_pqc(self) -> bool {
        !matches!(self, Self::X25519 | Self::X448)
    }

    /// Returns `true` if this algorithm has a full native implementation in this build.
    pub const fn is_implemented_in_build(self) -> bool {
        matches!(
            self,
            Self::X25519 | Self::MlKem512 | Self::MlKem768 | Self::MlKem1024
        )
    }

    /// Returns all KEM algorithms natively compiled into this build.
    pub const fn build_supported() -> &'static [Self] {
        &[
            Self::X25519,
            Self::MlKem512,
            Self::MlKem768,
            Self::MlKem1024,
        ]
    }

    /// Returns the underlying mathematical hardness family.
    pub const fn math_family(self) -> MathFamily {
        match self {
            Self::X25519 | Self::X448 => MathFamily::EllipticCurve,
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => MathFamily::ModuleLattice,
            Self::Hqc192 | Self::Hqc256 | Self::ClassicMcEliece => MathFamily::CodeBased,
            Self::FrodoKem976 => MathFamily::PlainLattice,
        }
    }

    /// Estimated handshake size contribution `(pk_bytes + ct_bytes)`.
    pub const fn estimated_handshake_bytes(self) -> usize {
        match self {
            Self::X25519 => 64,
            Self::X448 => 112,
            Self::MlKem512 => 800 + 768,
            Self::MlKem768 => 1184 + 1088,
            Self::MlKem1024 => 1568 + 1568,
            Self::Hqc192 => 4522 + 9026,
            Self::Hqc256 => 7245 + 14469,
            Self::FrodoKem976 => 15632 + 15744,
            Self::ClassicMcEliece => 261120 + 96,
        }
    }

    /// Returns `true` if the algorithm has a large public key that should be exchanged on-demand.
    pub const fn is_large_on_demand_pk(self) -> bool {
        matches!(self, Self::ClassicMcEliece | Self::FrodoKem976)
    }
}

/// Digital signature algorithm choices (Question Group B).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum SigAlg {
    /// Ed25519 (RFC 8032, classical).
    Ed25519 = sig_alg_id::ED25519,
    /// Ed448 (optional build feature).
    Ed448 = sig_alg_id::ED448,
    /// NIST FIPS 204 ML-DSA-44 (Level 2 lattice).
    MlDsa44 = sig_alg_id::ML_DSA_44,
    /// NIST FIPS 204 ML-DSA-65 (Level 3 lattice).
    MlDsa65 = sig_alg_id::ML_DSA_65,
    /// NIST FIPS 204 ML-DSA-87 (Level 5 lattice).
    MlDsa87 = sig_alg_id::ML_DSA_87,
    /// SLH-DSA-SHAKE-128f (stateless hash-based; optional build feature).
    SlhDsaShake128f = sig_alg_id::SLH_DSA_SHAKE_128F,
    /// SLH-DSA-SHAKE-192f (stateless hash-based; optional build feature).
    SlhDsaShake192f = sig_alg_id::SLH_DSA_SHAKE_192F,
    /// SLH-DSA-SHAKE-256s (stateless hash-based; optional build feature).
    SlhDsaShake256s = sig_alg_id::SLH_DSA_SHAKE_256S,
}

impl SigAlg {
    /// Parses a wire `u32` algorithm ID.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            sig_alg_id::ED25519 => Some(Self::Ed25519),
            sig_alg_id::ED448 => Some(Self::Ed448),
            sig_alg_id::ML_DSA_44 => Some(Self::MlDsa44),
            sig_alg_id::ML_DSA_65 => Some(Self::MlDsa65),
            sig_alg_id::ML_DSA_87 => Some(Self::MlDsa87),
            sig_alg_id::SLH_DSA_SHAKE_128F => Some(Self::SlhDsaShake128f),
            sig_alg_id::SLH_DSA_SHAKE_192F => Some(Self::SlhDsaShake192f),
            sig_alg_id::SLH_DSA_SHAKE_256S => Some(Self::SlhDsaShake256s),
            _ => None,
        }
    }

    /// Returns the wire `u32` ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns `true` if this algorithm is post-quantum secure.
    pub const fn is_pqc(self) -> bool {
        !matches!(self, Self::Ed25519 | Self::Ed448)
    }

    /// Returns `true` if this algorithm is natively implemented in this build.
    pub const fn is_implemented_in_build(self) -> bool {
        matches!(
            self,
            Self::Ed25519 | Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87
        )
    }

    /// Returns all signature algorithms natively compiled into this build.
    pub const fn build_supported() -> &'static [Self] {
        &[Self::Ed25519, Self::MlDsa44, Self::MlDsa65, Self::MlDsa87]
    }

    /// Returns the underlying mathematical hardness family.
    pub const fn math_family(self) -> MathFamily {
        match self {
            Self::Ed25519 | Self::Ed448 => MathFamily::EllipticCurve,
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => MathFamily::ModuleLattice,
            Self::SlhDsaShake128f | Self::SlhDsaShake192f | Self::SlhDsaShake256s => {
                MathFamily::HashBased
            }
        }
    }

    /// Estimated handshake size contribution `(pk_bytes + sig_bytes)`.
    pub const fn estimated_handshake_bytes(self) -> usize {
        match self {
            Self::Ed25519 => 32 + 64,
            Self::Ed448 => 57 + 114,
            Self::MlDsa44 => 1312 + 2420,
            Self::MlDsa65 => 1952 + 3309,
            Self::MlDsa87 => 2592 + 4627,
            Self::SlhDsaShake128f => 32 + 17088,
            Self::SlhDsaShake192f => 48 + 35664,
            Self::SlhDsaShake256s => 64 + 29792,
        }
    }
}

/// Symmetric AEAD algorithm choices (Question Group C, ordered inner -> outer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum AeadAlg {
    /// XChaCha20-Poly1305 (stream cipher, 192-bit nonce).
    XChaCha20Poly1305 = aead_alg_id::XCHACHA20_POLY1305,
    /// AES-256-GCM (block cipher, 96-bit nonce).
    Aes256Gcm = aead_alg_id::AES_256_GCM,
    /// ChaCha20-Poly1305 (stream cipher, 96-bit nonce).
    ChaCha20Poly1305 = aead_alg_id::CHACHA20_POLY1305,
    /// AEGIS-256 (optional build feature).
    Aegis256 = aead_alg_id::AEGIS_256,
    /// AES-256-GCM-SIV (optional build feature).
    Aes256GcmSiv = aead_alg_id::AES_256_GCM_SIV,
}

impl AeadAlg {
    /// Parses a wire `u32` algorithm ID.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            aead_alg_id::XCHACHA20_POLY1305 => Some(Self::XChaCha20Poly1305),
            aead_alg_id::AES_256_GCM => Some(Self::Aes256Gcm),
            aead_alg_id::CHACHA20_POLY1305 => Some(Self::ChaCha20Poly1305),
            aead_alg_id::AEGIS_256 => Some(Self::Aegis256),
            aead_alg_id::AES_256_GCM_SIV => Some(Self::Aes256GcmSiv),
            _ => None,
        }
    }

    /// Returns the wire `u32` ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns `true` if natively implemented in this build.
    pub const fn is_implemented_in_build(self) -> bool {
        matches!(
            self,
            Self::XChaCha20Poly1305 | Self::Aes256Gcm | Self::ChaCha20Poly1305
        )
    }

    /// Returns all AEAD algorithms natively compiled into this build.
    pub const fn build_supported() -> &'static [Self] {
        &[
            Self::XChaCha20Poly1305,
            Self::Aes256Gcm,
            Self::ChaCha20Poly1305,
        ]
    }

    /// Tag expansion bytes added per message layer.
    pub const fn tag_overhead_bytes(self) -> usize {
        16
    }
}

/// Key derivation function choices (Question Group D, chained in user-selected order).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum KdfAlg {
    /// BLAKE3 derive_key XOF KDF.
    HkdfBlake3 = kdf_alg_id::HKDF_BLAKE3,
    /// HKDF-SHA3-512.
    HkdfSha3_512 = kdf_alg_id::HKDF_SHA3_512,
    /// SHAKE256 extendable-output function KDF.
    Shake256 = kdf_alg_id::SHAKE256,
}

impl KdfAlg {
    /// Parses a wire `u32` algorithm ID.
    pub const fn from_id(id: u32) -> Option<Self> {
        match id {
            kdf_alg_id::HKDF_BLAKE3 => Some(Self::HkdfBlake3),
            kdf_alg_id::HKDF_SHA3_512 => Some(Self::HkdfSha3_512),
            kdf_alg_id::SHAKE256 => Some(Self::Shake256),
            _ => None,
        }
    }

    /// Returns the wire `u32` ID.
    pub const fn id(self) -> u32 {
        self as u32
    }

    /// Returns `true` if natively implemented in this build.
    pub const fn is_implemented_in_build(self) -> bool {
        true
    }

    /// Returns all KDF algorithms natively compiled into this build.
    pub const fn build_supported() -> &'static [Self] {
        &[Self::HkdfBlake3, Self::HkdfSha3_512, Self::Shake256]
    }
}

/// Shortcut checkbox template presets (UI convenience only; wire protocol always transmits
/// [`MultiSelectPolicy`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PolicyTemplate {
    /// Fast single/compact selection.
    Compact,
    /// Default balanced hybrid PQC (`X25519 + ML-KEM-768`, `Ed25519 + ML-DSA-65`, `XChaCha20-Poly1305`, `HKDF-BLAKE3`).
    Balanced,
    /// High-security Level 5 hybrid + double onion AEAD + dual KDF.
    Fortress,
    /// Multi-algorithm heterogeneous selection (`3-KEM · 2-SIG · 2-AEAD · 2-KDF`).
    Heterogeneous,
}

/// Security coverage indicator computed dynamically from a [`MultiSelectPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SecurityTier {
    /// Classical-only selection (no post-quantum KEM or signature).
    ClassicalOnly = 1,
    /// Standard post-quantum / hybrid selection.
    StandardPqcHybrid = 2,
    /// Multi-algorithm heterogeneous post-quantum selection (multiple PQC algorithms or cascaded AEAD + Level 5 PQC).
    MultiHeterogeneousPqc = 3,
}

/// Real-time overhead and security estimate displayed by the Flutter multi-select crypto quiz UI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicyCostEstimate {
    /// Estimated total handshake byte payload (public keys + ciphertexts + signatures).
    pub handshake_bytes: usize,
    /// Per-message AEAD tag overhead in bytes (`16 * aead_algs.len()`).
    pub message_overhead_bytes: usize,
    /// Estimated single-message encrypt+decrypt latency in milliseconds.
    pub estimated_msg_ms: f32,
    /// Computed security coverage tier.
    pub security_tier: SecurityTier,
    /// Distinct mathematical hardness families covered across KEM + SIG.
    pub math_families_count: usize,
    /// Short human-readable badge summary (e.g. `2-KEM · 2-SIG · 2-AEAD`).
    pub badge_summary: String,
}

/// Validated four-dimensional multi-select cryptographic policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSelectPolicy {
    /// Sorted unique KEM algorithms (`1..=4`).
    pub kem_algs: Vec<KemAlg>,
    /// Sorted unique signature algorithms (`1..=4`).
    pub sig_algs: Vec<SigAlg>,
    /// Ordered unique AEAD algorithms (`1..=4`; index 0 is innermost layer).
    pub aead_algs: Vec<AeadAlg>,
    /// Ordered unique KDF algorithms (`1..=4`; chained in order).
    pub kdf_algs: Vec<KdfAlg>,
    /// Canonical `BLAKE3("ECHO-v2.1-POLICY" || canonical_bytes)` digest.
    pub policy_hash: [u8; 32],
}

impl MultiSelectPolicy {
    /// Creates and validates a [`MultiSelectPolicy`].
    ///
    /// - Rejects empty lists, lists longer than 4, or duplicate algorithm IDs in any dimension.
    /// - Canonicalizes `kem_algs` and `sig_algs` by ascending `alg_id`.
    /// - Preserves exact user-selected order for `aead_algs` (inner -> outer) and `kdf_algs`.
    pub fn new(
        mut kem_algs: Vec<KemAlg>,
        mut sig_algs: Vec<SigAlg>,
        aead_algs: Vec<AeadAlg>,
        kdf_algs: Vec<KdfAlg>,
    ) -> Result<Self, CryptoError> {
        validate_dim_len("kem_algs", kem_algs.len())?;
        validate_dim_len("sig_algs", sig_algs.len())?;
        validate_dim_len("aead_algs", aead_algs.len())?;
        validate_dim_len("kdf_algs", kdf_algs.len())?;

        check_unique("kem_algs", &kem_algs)?;
        check_unique("sig_algs", &sig_algs)?;
        check_unique("aead_algs", &aead_algs)?;
        check_unique("kdf_algs", &kdf_algs)?;

        kem_algs.sort_by_key(|a| a.id());
        sig_algs.sort_by_key(|a| a.id());

        let policy_hash = compute_v21_policy_hash(&kem_algs, &sig_algs, &aead_algs, &kdf_algs);
        Ok(Self {
            kem_algs,
            sig_algs,
            aead_algs,
            kdf_algs,
            policy_hash,
        })
    }

    /// Builds one of the 4 built-in shortcut templates (all natively executable in this build).
    pub fn from_template(template: PolicyTemplate) -> Result<Self, CryptoError> {
        match template {
            PolicyTemplate::Compact => Self::new(
                vec![KemAlg::X25519, KemAlg::MlKem512],
                vec![SigAlg::Ed25519, SigAlg::MlDsa44],
                vec![AeadAlg::ChaCha20Poly1305],
                vec![KdfAlg::HkdfBlake3],
            ),
            PolicyTemplate::Balanced => Self::new(
                vec![KemAlg::X25519, KemAlg::MlKem768],
                vec![SigAlg::Ed25519, SigAlg::MlDsa65],
                vec![AeadAlg::XChaCha20Poly1305],
                vec![KdfAlg::HkdfBlake3],
            ),
            PolicyTemplate::Fortress => Self::new(
                vec![KemAlg::X25519, KemAlg::MlKem1024],
                vec![SigAlg::Ed25519, SigAlg::MlDsa87],
                vec![AeadAlg::XChaCha20Poly1305, AeadAlg::Aes256Gcm],
                vec![KdfAlg::HkdfBlake3, KdfAlg::HkdfSha3_512],
            ),
            PolicyTemplate::Heterogeneous => Self::new(
                vec![KemAlg::X25519, KemAlg::MlKem768, KemAlg::MlKem1024],
                vec![SigAlg::Ed25519, SigAlg::MlDsa65, SigAlg::MlDsa87],
                vec![
                    AeadAlg::XChaCha20Poly1305,
                    AeadAlg::Aes256Gcm,
                    AeadAlg::ChaCha20Poly1305,
                ],
                vec![KdfAlg::HkdfBlake3, KdfAlg::HkdfSha3_512, KdfAlg::Shake256],
            ),
        }
    }

    /// Parses and validates a wire Protobuf [`WireMultiSelectPolicy`].
    pub fn from_wire(wire: &WireMultiSelectPolicy) -> Result<Self, CryptoError> {
        let mut kems = Vec::with_capacity(wire.kem_algs.len());
        for &id in &wire.kem_algs {
            kems.push(
                KemAlg::from_id(id)
                    .ok_or_else(|| CryptoError::InvalidArg(format!("unknown kem_alg id: {id:#x}")))?,
            );
        }
        let mut sigs = Vec::with_capacity(wire.sig_algs.len());
        for &id in &wire.sig_algs {
            sigs.push(
                SigAlg::from_id(id)
                    .ok_or_else(|| CryptoError::InvalidArg(format!("unknown sig_alg id: {id:#x}")))?,
            );
        }
        let mut aeads = Vec::with_capacity(wire.aead_algs.len());
        for &id in &wire.aead_algs {
            aeads.push(AeadAlg::from_id(id).ok_or_else(|| {
                CryptoError::InvalidArg(format!("unknown aead_alg id: {id:#x}"))
            })?);
        }
        let mut kdfs = Vec::with_capacity(wire.kdf_algs.len());
        for &id in &wire.kdf_algs {
            kdfs.push(
                KdfAlg::from_id(id)
                    .ok_or_else(|| CryptoError::InvalidArg(format!("unknown kdf_alg id: {id:#x}")))?,
            );
        }
        Self::new(kems, sigs, aeads, kdfs)
    }

    /// Exports this policy to its canonical wire Protobuf representation.
    pub fn to_wire(&self) -> WireMultiSelectPolicy {
        WireMultiSelectPolicy {
            kem_algs: self.kem_algs.iter().map(|a| a.id()).collect(),
            sig_algs: self.sig_algs.iter().map(|a| a.id()).collect(),
            aead_algs: self.aead_algs.iter().map(|a| a.id()).collect(),
            kdf_algs: self.kdf_algs.iter().map(|a| a.id()).collect(),
        }
    }

    /// Verifies that every selected algorithm is natively executable in this build.
    pub fn ensure_all_implemented(&self) -> Result<(), CryptoError> {
        for &k in &self.kem_algs {
            if !k.is_implemented_in_build() {
                return Err(CryptoError::Unsupported(format!("KEM {k:?} not enabled in this build")));
            }
        }
        for &s in &self.sig_algs {
            if !s.is_implemented_in_build() {
                return Err(CryptoError::Unsupported(format!("SIG {s:?} not enabled in this build")));
            }
        }
        for &a in &self.aead_algs {
            if !a.is_implemented_in_build() {
                return Err(CryptoError::Unsupported(format!("AEAD {a:?} not enabled in this build")));
            }
        }
        for &d in &self.kdf_algs {
            if !d.is_implemented_in_build() {
                return Err(CryptoError::Unsupported(format!("KDF {d:?} not enabled in this build")));
            }
        }
        Ok(())
    }

    /// Returns `true` if at least one post-quantum KEM is selected.
    pub fn has_pqc_kem(&self) -> bool {
        self.kem_algs.iter().any(|k| k.is_pqc())
    }

    /// Returns `true` if at least one post-quantum signature algorithm is selected.
    pub fn has_pqc_sig(&self) -> bool {
        self.sig_algs.iter().any(|s| s.is_pqc())
    }

    /// Computes the live security tier indicator.
    pub fn security_tier(&self) -> SecurityTier {
        if !self.has_pqc_kem() || !self.has_pqc_sig() {
            return SecurityTier::ClassicalOnly;
        }
        let pqc_kem_count = self.kem_algs.iter().filter(|k| k.is_pqc()).count();
        let pqc_sig_count = self.sig_algs.iter().filter(|s| s.is_pqc()).count();
        let distinct_families = self.distinct_math_families().len();
        let has_level5 = self.kem_algs.contains(&KemAlg::MlKem1024)
            && self.sig_algs.contains(&SigAlg::MlDsa87);

        if pqc_kem_count >= 2
            || pqc_sig_count >= 2
            || distinct_families >= 3
            || (has_level5 && self.aead_algs.len() >= 2)
        {
            SecurityTier::MultiHeterogeneousPqc
        } else {
            SecurityTier::StandardPqcHybrid
        }
    }

    /// Returns the set of distinct mathematical hardness families covered.
    pub fn distinct_math_families(&self) -> BTreeSet<MathFamily> {
        let mut set = BTreeSet::new();
        for k in &self.kem_algs {
            set.insert(k.math_family());
        }
        for s in &self.sig_algs {
            set.insert(s.math_family());
        }
        set
    }

    /// Computes the live handshake/message overhead & security dashboard metrics.
    pub fn estimate_cost(&self) -> PolicyCostEstimate {
        let kem_bytes: usize = self
            .kem_algs
            .iter()
            .map(|k| k.estimated_handshake_bytes())
            .sum();
        let sig_bytes: usize = self
            .sig_algs
            .iter()
            .map(|s| s.estimated_handshake_bytes())
            .sum();
        let message_overhead_bytes: usize = self
            .aead_algs
            .iter()
            .map(|a| a.tag_overhead_bytes())
            .sum();
        let estimated_msg_ms =
            0.08 * (self.aead_algs.len() as f32) + 0.04 * (self.kdf_algs.len() as f32);
        let security_tier = self.security_tier();
        let badge_summary = format!(
            "{}-KEM · {}-SIG · {}-AEAD",
            self.kem_algs.len(),
            self.sig_algs.len(),
            self.aead_algs.len()
        );
        PolicyCostEstimate {
            handshake_bytes: kem_bytes + sig_bytes,
            message_overhead_bytes,
            estimated_msg_ms,
            security_tier,
            math_families_count: self.distinct_math_families().len(),
            badge_summary,
        }
    }

    /// Returns `true` if transitioning from `self` to `next` removes any algorithm or reduces
    /// the [`SecurityTier`], thereby requiring dual-party ALL-MUST-PASS signatures under `self`.
    pub fn is_downgrade_to(&self, next: &Self) -> bool {
        if next.security_tier() < self.security_tier() {
            return true;
        }
        let next_kems: HashSet<KemAlg> = next.kem_algs.iter().copied().collect();
        if self.kem_algs.iter().any(|k| !next_kems.contains(k)) {
            return true;
        }
        let next_sigs: HashSet<SigAlg> = next.sig_algs.iter().copied().collect();
        if self.sig_algs.iter().any(|s| !next_sigs.contains(s)) {
            return true;
        }
        let next_aeads: HashSet<AeadAlg> = next.aead_algs.iter().copied().collect();
        if self.aead_algs.iter().any(|a| !next_aeads.contains(a)) {
            return true;
        }
        let next_kdfs: HashSet<KdfAlg> = next.kdf_algs.iter().copied().collect();
        self.kdf_algs.iter().any(|d| !next_kdfs.contains(d))
    }
}

fn validate_dim_len(name: &str, len: usize) -> Result<(), CryptoError> {
    if len == 0 || len > MAX_ALGS_PER_DIMENSION {
        return Err(CryptoError::InvalidArg(format!(
            "{name} must contain 1..={MAX_ALGS_PER_DIMENSION} algorithms, got {len}"
        )));
    }
    Ok(())
}

fn check_unique<T: Eq + std::hash::Hash + fmt::Debug>(name: &str, items: &[T]) -> Result<(), CryptoError> {
    let mut seen = HashSet::with_capacity(items.len());
    for item in items {
        if !seen.insert(item) {
            return Err(CryptoError::InvalidArg(format!(
                "duplicate algorithm {item:?} in {name}"
            )));
        }
    }
    Ok(())
}

fn compute_v21_policy_hash(
    kems: &[KemAlg],
    sigs: &[SigAlg],
    aeads: &[AeadAlg],
    kdfs: &[KdfAlg],
) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-POLICY");
    h.update(&(kems.len() as u32).to_be_bytes());
    for k in kems {
        h.update(&k.id().to_be_bytes());
    }
    h.update(&(sigs.len() as u32).to_be_bytes());
    for s in sigs {
        h.update(&s.id().to_be_bytes());
    }
    h.update(&(aeads.len() as u32).to_be_bytes());
    for a in aeads {
        h.update(&a.id().to_be_bytes());
    }
    h.update(&(kdfs.len() as u32).to_be_bytes());
    for d in kdfs {
        h.update(&d.id().to_be_bytes());
    }
    *h.finalize().as_bytes()
}

// ============================================================================
// 1. q-Way Chained Multi-PRF KDF (CPHelp v2.1 §2.3)
// ============================================================================

fn single_kdf_derive(
    alg: KdfAlg,
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    match alg {
        KdfAlg::HkdfBlake3 => {
            let mut hasher = blake3::Hasher::new_derive_key("ECHO-v2.1-KDF-BLAKE3");
            hasher.update(&(salt.len() as u64).to_be_bytes());
            hasher.update(salt);
            hasher.update(&(ikm.len() as u64).to_be_bytes());
            hasher.update(ikm);
            hasher.update(&(info.len() as u64).to_be_bytes());
            hasher.update(info);
            hasher.finalize_xof().fill(out);
            Ok(())
        }
        KdfAlg::HkdfSha3_512 => {
            let hk = Hkdf::<Sha3_512>::new(Some(salt), ikm);
            hk.expand(info, out)
                .map_err(|_| CryptoError::InvalidArg("HKDF-SHA3-512 output length too large".into()))
        }
        KdfAlg::Shake256 => {
            let mut hasher = Shake256::default();
            hasher.update(b"ECHO-v2.1-KDF-SHAKE256");
            hasher.update(&(salt.len() as u64).to_be_bytes());
            hasher.update(salt);
            hasher.update(&(ikm.len() as u64).to_be_bytes());
            hasher.update(ikm);
            hasher.update(&(info.len() as u64).to_be_bytes());
            hasher.update(info);
            let mut reader = hasher.finalize_xof();
            reader.read(out);
            Ok(())
        }
    }
}

/// Derives `out.len()` bytes using the `q`-way chained multi-PRF cascade:
/// - `q == 1`: `KDF_1(salt, ikm, info)`
/// - `q >= 2`: `acc_1 = KDF_1(salt, ikm, info)`, `acc_j = acc_{j-1} XOR KDF_j(salt = acc_{j-1}, ikm, info)`
pub fn kdf_chain_derive(
    kdfs: &[KdfAlg],
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if kdfs.is_empty() {
        return Err(CryptoError::InvalidArg("kdfs must not be empty".into()));
    }
    single_kdf_derive(kdfs[0], salt, ikm, info, out)?;
    if kdfs.len() == 1 {
        return Ok(());
    }
    let mut step_buf = Zeroizing::new(vec![0u8; out.len()]);
    let mut prev_salt = Zeroizing::new(vec![0u8; out.len()]);
    for &alg in &kdfs[1..] {
        prev_salt.copy_from_slice(out);
        single_kdf_derive(alg, &prev_salt, ikm, info, &mut step_buf)?;
        for (dst, &src) in out.iter_mut().zip(step_buf.iter()) {
            *dst ^= src;
        }
    }
    Ok(())
}

/// Convenience helper deriving a 32-byte [`SecretBytes32`] via [`kdf_chain_derive`].
pub fn kdf_chain_derive_32(
    kdfs: &[KdfAlg],
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Result<SecretBytes32, CryptoError> {
    let mut out = [0u8; 32];
    kdf_chain_derive(kdfs, salt, ikm, info, &mut out)?;
    Ok(SecretBytes32(out))
}

// ============================================================================
// 2. p-Layer Cascaded Onion AEAD (CPHelp v2.1 §2.3)
// ============================================================================

/// Pads `plaintext` to 256B ISO/IEC 7816-4 boundary and seals it through `p` ordered AEAD layers
/// (`policy.aead_algs[0]` innermost -> `policy.aead_algs[p-1]` outermost), deriving completely
/// independent `(K_i, N_i)` per layer via `policy.kdf_algs`.
pub fn cascaded_aead_seal(
    policy: &MultiSelectPolicy,
    msg_key: &SecretBytes32,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    policy.ensure_all_implemented()?;
    let mut current = Zeroizing::new(pad_256(plaintext)?);

    for (idx, &alg) in policy.aead_algs.iter().enumerate() {
        let mut layer_info = Vec::with_capacity(32 + 8 + aad.len());
        layer_info.extend_from_slice(&policy.policy_hash);
        layer_info.extend_from_slice(&(idx as u32).to_be_bytes());
        layer_info.extend_from_slice(&alg.id().to_be_bytes());
        layer_info.extend_from_slice(aad);

        let ct = match alg {
            AeadAlg::XChaCha20Poly1305 => {
                let mut km = Zeroizing::new([0u8; 56]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = XChaCha20Poly1305::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid XChaCha20 key".into()))?;
                let nonce = XNonce::from_slice(&km[32..56]);
                cipher
                    .encrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| CryptoError::VerifyFailed("XChaCha20-Poly1305 seal failed".into()))?
            }
            AeadAlg::Aes256Gcm => {
                let mut km = Zeroizing::new([0u8; 44]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = Aes256Gcm::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid AES-256-GCM key".into()))?;
                let nonce = AesNonce::from_slice(&km[32..44]);
                cipher
                    .encrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| CryptoError::VerifyFailed("AES-256-GCM seal failed".into()))?
            }
            AeadAlg::ChaCha20Poly1305 => {
                let mut km = Zeroizing::new([0u8; 44]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = ChaCha20Poly1305::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid ChaCha20 key".into()))?;
                let nonce = ChaChaNonce::from_slice(&km[32..44]);
                cipher
                    .encrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| CryptoError::VerifyFailed("ChaCha20-Poly1305 seal failed".into()))?
            }
            other => {
                return Err(CryptoError::Unsupported(format!(
                    "AEAD {other:?} not enabled in this build"
                )));
            }
        };
        current = Zeroizing::new(ct);
    }

    Ok(current.to_vec())
}

/// Peels `p` cascaded AEAD layers in strict reverse order (`p-1 -> 0`). Any layer tag mismatch
/// immediately wipes intermediate buffers and returns [`CryptoError::VerifyFailed`].
pub fn cascaded_aead_open(
    policy: &MultiSelectPolicy,
    msg_key: &SecretBytes32,
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    policy.ensure_all_implemented()?;
    let mut current = Zeroizing::new(ciphertext.to_vec());

    for (idx, &alg) in policy.aead_algs.iter().enumerate().rev() {
        let mut layer_info = Vec::with_capacity(32 + 8 + aad.len());
        layer_info.extend_from_slice(&policy.policy_hash);
        layer_info.extend_from_slice(&(idx as u32).to_be_bytes());
        layer_info.extend_from_slice(&alg.id().to_be_bytes());
        layer_info.extend_from_slice(aad);

        let pt = match alg {
            AeadAlg::XChaCha20Poly1305 => {
                let mut km = Zeroizing::new([0u8; 56]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = XChaCha20Poly1305::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid XChaCha20 key".into()))?;
                let nonce = XNonce::from_slice(&km[32..56]);
                cipher
                    .decrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| {
                        CryptoError::VerifyFailed(format!(
                            "layer {idx} XChaCha20-Poly1305 tag mismatch"
                        ))
                    })?
            }
            AeadAlg::Aes256Gcm => {
                let mut km = Zeroizing::new([0u8; 44]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = Aes256Gcm::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid AES-256-GCM key".into()))?;
                let nonce = AesNonce::from_slice(&km[32..44]);
                cipher
                    .decrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| {
                        CryptoError::VerifyFailed(format!("layer {idx} AES-256-GCM tag mismatch"))
                    })?
            }
            AeadAlg::ChaCha20Poly1305 => {
                let mut km = Zeroizing::new([0u8; 44]);
                kdf_chain_derive(
                    &policy.kdf_algs,
                    b"ECHO-v2.1-AEAD-LAYER",
                    msg_key.as_bytes(),
                    &layer_info,
                    &mut *km,
                )?;
                let cipher = ChaCha20Poly1305::new_from_slice(&km[..32])
                    .map_err(|_| CryptoError::InvalidArg("invalid ChaCha20 key".into()))?;
                let nonce = ChaChaNonce::from_slice(&km[32..44]);
                cipher
                    .decrypt(nonce, Payload { msg: &current, aad })
                    .map_err(|_| {
                        CryptoError::VerifyFailed(format!(
                            "layer {idx} ChaCha20-Poly1305 tag mismatch"
                        ))
                    })?
            }
            other => {
                return Err(CryptoError::Unsupported(format!(
                    "AEAD {other:?} not enabled in this build"
                )));
            }
        };
        current = Zeroizing::new(pt);
    }

    Ok(unpad_256(&current)?.to_vec())
}

// ============================================================================
// 3. N-Way Parallel IND-CCA2 KEM Combiner (CPHelp v2.1 §2.3)
// ============================================================================

/// Single KEM public key tagged by its [`KemAlg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentKemPublicKey {
    /// KEM algorithm identifier.
    pub alg: KemAlg,
    /// Public encapsulation key bytes.
    pub pk: Vec<u8>,
}

/// Single KEM secret key held strictly inside `libecho_crypto`.
pub struct ComponentKemKeypair {
    /// Public half.
    pub public: ComponentKemPublicKey,
    secret: LockedSecretBuf,
}

impl ComponentKemKeypair {
    pub(crate) fn secret_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    pub(crate) fn from_raw(public: ComponentKemPublicKey, secret: Vec<u8>) -> Self {
        Self {
            public,
            secret: LockedSecretBuf::new(secret),
        }
    }
}

impl fmt::Debug for ComponentKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentKemKeypair")
            .field("alg", &self.public.alg)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Single KEM ciphertext tagged by its [`KemAlg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentKemCiphertext {
    /// KEM algorithm identifier.
    pub alg: KemAlg,
    /// Ciphertext bytes.
    pub ct: Vec<u8>,
}

/// Generates a single component KEM keypair.
pub fn component_kem_keygen(alg: KemAlg) -> Result<ComponentKemKeypair, CryptoError> {
    let (pk, sk) = match alg {
        KemAlg::X25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            csprng_fill(&mut *seed)?;
            let sk = X25519Secret::from(*seed);
            let pk = X25519Public::from(&sk).to_bytes().to_vec();
            (pk, LockedSecretBuf::new(seed.to_vec()))
        }
        KemAlg::MlKem512 => {
            let (ek, dk) = ml_kem_512::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-512 keygen failed".into()))?;
            (
                ek.into_bytes().to_vec(),
                LockedSecretBuf::new(dk.into_bytes().to_vec()),
            )
        }
        KemAlg::MlKem768 => {
            let (ek, dk) = ml_kem_768::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-768 keygen failed".into()))?;
            (
                ek.into_bytes().to_vec(),
                LockedSecretBuf::new(dk.into_bytes().to_vec()),
            )
        }
        KemAlg::MlKem1024 => {
            let (ek, dk) = ml_kem_1024::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-1024 keygen failed".into()))?;
            (
                ek.into_bytes().to_vec(),
                LockedSecretBuf::new(dk.into_bytes().to_vec()),
            )
        }
        other => {
            return Err(CryptoError::Unsupported(format!(
                "KEM {other:?} not enabled in this build"
            )));
        }
    };
    Ok(ComponentKemKeypair {
        public: ComponentKemPublicKey { alg, pk },
        secret: sk,
    })
}

fn component_kem_encaps_raw(
    pk: &ComponentKemPublicKey,
) -> Result<(ComponentKemCiphertext, Zeroizing<Vec<u8>>), CryptoError> {
    let (ct, ss) = match pk.alg {
        KemAlg::X25519 => {
            let peer_arr: [u8; 32] = pk
                .pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid X25519 pk len".into()))?;
            let mut eph_seed = Zeroizing::new([0u8; 32]);
            csprng_fill(&mut *eph_seed)?;
            let eph_sk = X25519Secret::from(*eph_seed);
            let ct = X25519Public::from(&eph_sk).to_bytes().to_vec();
            let shared = eph_sk.diffie_hellman(&X25519Public::from(peer_arr));
            if !shared.was_contributory() {
                return Err(CryptoError::InvalidArg(
                    "non-contributory X25519 public key".into(),
                ));
            }
            let ss = shared.to_bytes().to_vec();
            (ct, Zeroizing::new(ss))
        }
        KemAlg::MlKem512 => {
            let arr: [u8; ml_kem_512::EK_LEN] = pk
                .pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 pk len".into()))?;
            let ek = ml_kem_512::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-512 encaps failed".into()))?;
            (ct.into_bytes().to_vec(), Zeroizing::new(ss.into_bytes().to_vec()))
        }
        KemAlg::MlKem768 => {
            let arr: [u8; ml_kem_768::EK_LEN] = pk
                .pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 pk len".into()))?;
            let ek = ml_kem_768::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-768 encaps failed".into()))?;
            (ct.into_bytes().to_vec(), Zeroizing::new(ss.into_bytes().to_vec()))
        }
        KemAlg::MlKem1024 => {
            let arr: [u8; ml_kem_1024::EK_LEN] = pk
                .pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 pk len".into()))?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-1024 encaps failed".into()))?;
            (ct.into_bytes().to_vec(), Zeroizing::new(ss.into_bytes().to_vec()))
        }
        other => {
            return Err(CryptoError::Unsupported(format!(
                "KEM {other:?} not enabled in this build"
            )));
        }
    };
    Ok((ComponentKemCiphertext { alg: pk.alg, ct }, ss))
}

fn component_kem_decaps_raw(
    kp: &ComponentKemKeypair,
    ct: &ComponentKemCiphertext,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if kp.public.alg != ct.alg {
        return Err(CryptoError::InvalidArg(format!(
            "KEM algorithm mismatch: expected {:?}, got {:?}",
            kp.public.alg, ct.alg
        )));
    }
    match kp.public.alg {
        KemAlg::X25519 => {
            let sk_arr = Zeroizing::new(
                <[u8; 32]>::try_from(kp.secret.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt X25519 sk".into()))?,
            );
            let ct_arr: [u8; 32] = ct
                .ct
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid X25519 ct len".into()))?;
            let sk = X25519Secret::from(*sk_arr);
            let shared = sk.diffie_hellman(&X25519Public::from(ct_arr));
            if !shared.was_contributory() {
                return Err(CryptoError::VerifyFailed(
                    "non-contributory X25519 ciphertext".into(),
                ));
            }
            let ss = shared.to_bytes().to_vec();
            Ok(Zeroizing::new(ss))
        }
        KemAlg::MlKem512 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_512::DK_LEN]>::try_from(kp.secret.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-512 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_512::CT_LEN] = ct
                .ct
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 ct len".into()))?;
            let dk = ml_kem_512::DecapsKey::try_from_bytes(*dk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 dk".into()))?;
            let ct_obj = ml_kem_512::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 ct".into()))?;
            let ss = dk
                .try_decaps(&ct_obj)
                .map_err(|_| CryptoError::VerifyFailed("ML-KEM-512 decaps failed".into()))?;
            Ok(Zeroizing::new(ss.into_bytes().to_vec()))
        }
        KemAlg::MlKem768 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_768::DK_LEN]>::try_from(kp.secret.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-768 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
                .ct
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 ct len".into()))?;
            let dk = ml_kem_768::DecapsKey::try_from_bytes(*dk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 dk".into()))?;
            let ct_obj = ml_kem_768::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 ct".into()))?;
            let ss = dk
                .try_decaps(&ct_obj)
                .map_err(|_| CryptoError::VerifyFailed("ML-KEM-768 decaps failed".into()))?;
            Ok(Zeroizing::new(ss.into_bytes().to_vec()))
        }
        KemAlg::MlKem1024 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_1024::DK_LEN]>::try_from(kp.secret.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-1024 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct
                .ct
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 ct len".into()))?;
            let dk = ml_kem_1024::DecapsKey::try_from_bytes(*dk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 dk".into()))?;
            let ct_obj = ml_kem_1024::CipherText::try_from_bytes(ct_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 ct".into()))?;
            let ss = dk
                .try_decaps(&ct_obj)
                .map_err(|_| CryptoError::VerifyFailed("ML-KEM-1024 decaps failed".into()))?;
            Ok(Zeroizing::new(ss.into_bytes().to_vec()))
        }
        other => Err(CryptoError::Unsupported(format!(
            "KEM {other:?} not enabled in this build"
        ))),
    }
}

/// Encapsulates across ALL `k` selected KEMs in `policy.kem_algs` in parallel and combines them
/// via the IND-CCA2 `N`-way combiner (`ECHO-v2.1-KEM-N-COMBINER`).
pub fn multi_kem_encaps(
    policy: &MultiSelectPolicy,
    recipient_pks: &[ComponentKemPublicKey],
) -> Result<(Vec<ComponentKemCiphertext>, SecretBytes32), CryptoError> {
    policy.ensure_all_implemented()?;
    let pk_map: BTreeMap<KemAlg, &ComponentKemPublicKey> =
        recipient_pks.iter().map(|p| (p.alg, p)).collect();

    let mut ciphertexts = Vec::with_capacity(policy.kem_algs.len());
    let mut shared_secrets = Vec::with_capacity(policy.kem_algs.len());
    let mut ordered_pks = Vec::with_capacity(policy.kem_algs.len());

    for &alg in &policy.kem_algs {
        let pk = pk_map.get(&alg).ok_or_else(|| {
            CryptoError::InvalidArg(format!("missing recipient KEM public key for {alg:?}"))
        })?;
        let (ct, ss) = component_kem_encaps_raw(pk)?;
        ciphertexts.push(ct);
        shared_secrets.push(ss);
        ordered_pks.push(*pk);
    }

    let combined = combine_n_kem_secrets(policy, &shared_secrets, &ciphertexts, &ordered_pks)?;
    Ok((ciphertexts, combined))
}

/// Decapsulates ALL `k` ciphertexts in `policy.kem_algs` and reconstructs `ss_combined`.
pub fn multi_kem_decaps(
    policy: &MultiSelectPolicy,
    keypairs: &[ComponentKemKeypair],
    ciphertexts: &[ComponentKemCiphertext],
) -> Result<SecretBytes32, CryptoError> {
    policy.ensure_all_implemented()?;
    if ciphertexts.len() != policy.kem_algs.len() {
        return Err(CryptoError::InvalidArg(format!(
            "expected {} KEM ciphertexts, got {}",
            policy.kem_algs.len(),
            ciphertexts.len()
        )));
    }
    let kp_map: BTreeMap<KemAlg, &ComponentKemKeypair> =
        keypairs.iter().map(|k| (k.public.alg, k)).collect();
    let ct_map: BTreeMap<KemAlg, &ComponentKemCiphertext> =
        ciphertexts.iter().map(|c| (c.alg, c)).collect();

    let mut shared_secrets = Vec::with_capacity(policy.kem_algs.len());
    let mut ordered_cts = Vec::with_capacity(policy.kem_algs.len());
    let mut ordered_pks = Vec::with_capacity(policy.kem_algs.len());

    for &alg in &policy.kem_algs {
        let kp = kp_map.get(&alg).ok_or_else(|| {
            CryptoError::InvalidArg(format!("missing local KEM keypair for {alg:?}"))
        })?;
        let ct = ct_map.get(&alg).ok_or_else(|| {
            CryptoError::InvalidArg(format!("missing KEM ciphertext for {alg:?}"))
        })?;
        let ss = component_kem_decaps_raw(kp, ct)?;
        shared_secrets.push(ss);
        ordered_cts.push((*ct).clone());
        ordered_pks.push(&kp.public);
    }

    combine_n_kem_secrets(policy, &shared_secrets, &ordered_cts, &ordered_pks)
}

fn combine_n_kem_secrets(
    policy: &MultiSelectPolicy,
    shared_secrets: &[Zeroizing<Vec<u8>>],
    cts: &[ComponentKemCiphertext],
    pks: &[&ComponentKemPublicKey],
) -> Result<SecretBytes32, CryptoError> {
    let mut ikm = Zeroizing::new(Vec::new());
    for ss in shared_secrets {
        ikm.extend_from_slice(&(ss.len() as u32).to_be_bytes());
        ikm.extend_from_slice(ss);
    }

    let mut info = Vec::new();
    info.extend_from_slice(&policy.policy_hash);
    for (ct, pk) in cts.iter().zip(pks.iter()) {
        info.extend_from_slice(&ct.alg.id().to_be_bytes());
        info.extend_from_slice(&(ct.ct.len() as u32).to_be_bytes());
        info.extend_from_slice(&ct.ct);
        info.extend_from_slice(&(pk.pk.len() as u32).to_be_bytes());
        info.extend_from_slice(&pk.pk);
    }

    kdf_chain_derive_32(&policy.kdf_algs, b"ECHO-v2.1-KEM-N-COMBINER", &ikm, &info)
}

// ============================================================================
// 4. m-of-m ALL-MUST-PASS Signature Combiner (CPHelp v2.1 §2.3)
// ============================================================================

/// Single signature public verification key tagged by [`SigAlg`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentSigPublicKey {
    /// Signature algorithm identifier.
    pub alg: SigAlg,
    /// Public verification key bytes.
    pub pk: Vec<u8>,
}

/// Single signature private key held strictly inside `libecho_crypto`.
pub struct ComponentSigKeypair {
    /// Public verification key.
    pub public: ComponentSigPublicKey,
    secret: LockedSecretBuf,
}

impl ComponentSigKeypair {
    pub(crate) fn secret_bytes(&self) -> &[u8] {
        self.secret.as_slice()
    }

    pub(crate) fn from_raw(public: ComponentSigPublicKey, secret: Vec<u8>) -> Self {
        Self {
            public,
            secret: LockedSecretBuf::new(secret),
        }
    }
}

impl fmt::Debug for ComponentSigKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ComponentSigKeypair")
            .field("alg", &self.public.alg)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Generates a single component signature keypair.
pub fn component_sig_keygen(alg: SigAlg) -> Result<ComponentSigKeypair, CryptoError> {
    let (pk, sk) = match alg {
        SigAlg::Ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            csprng_fill(&mut *seed)?;
            let sk = SigningKey::from_bytes(&seed);
            let pk = sk.verifying_key().to_bytes().to_vec();
            (pk, LockedSecretBuf::new(seed.to_vec()))
        }
        SigAlg::MlDsa44 => {
            let (pk, sk) = ml_dsa_44::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-44 keygen failed".into()))?;
            (
                pk.into_bytes().to_vec(),
                LockedSecretBuf::new(sk.into_bytes().to_vec()),
            )
        }
        SigAlg::MlDsa65 => {
            let (pk, sk) = ml_dsa_65::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-65 keygen failed".into()))?;
            (
                pk.into_bytes().to_vec(),
                LockedSecretBuf::new(sk.into_bytes().to_vec()),
            )
        }
        SigAlg::MlDsa87 => {
            let (pk, sk) = ml_dsa_87::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-87 keygen failed".into()))?;
            (
                pk.into_bytes().to_vec(),
                LockedSecretBuf::new(sk.into_bytes().to_vec()),
            )
        }
        other => {
            return Err(CryptoError::Unsupported(format!(
                "SIG {other:?} not enabled in this build"
            )));
        }
    };
    Ok(ComponentSigKeypair {
        public: ComponentSigPublicKey { alg, pk },
        secret: sk,
    })
}

fn build_v21_sig_transcript(
    policy: &MultiSelectPolicy,
    context_tag: &[u8],
    message: &[u8],
) -> [u8; 32] {
    let msg_digest = blake3::hash(message);
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-SIG");
    h.update(&policy.policy_hash);
    h.update(&(context_tag.len() as u32).to_be_bytes());
    h.update(context_tag);
    h.update(msg_digest.as_bytes());
    *h.finalize().as_bytes()
}

/// Signs `message` with ALL `m` signature algorithms in `policy.sig_algs`.
pub fn multi_sig_sign(
    policy: &MultiSelectPolicy,
    keypairs: &[ComponentSigKeypair],
    context_tag: &[u8],
    message: &[u8],
) -> Result<WireMultiSignature, CryptoError> {
    policy.ensure_all_implemented()?;
    let transcript = build_v21_sig_transcript(policy, context_tag, message);
    let kp_map: BTreeMap<SigAlg, &ComponentSigKeypair> =
        keypairs.iter().map(|k| (k.public.alg, k)).collect();

    let mut entries = Vec::with_capacity(policy.sig_algs.len());
    for &alg in &policy.sig_algs {
        let kp = kp_map.get(&alg).ok_or_else(|| {
            CryptoError::InvalidArg(format!("missing local signing key for {alg:?}"))
        })?;
        let sig_bytes = match alg {
            SigAlg::Ed25519 => {
                let seed = Zeroizing::new(
                    <[u8; 32]>::try_from(kp.secret.as_slice())
                        .map_err(|_| CryptoError::InvalidArg("corrupt Ed25519 sk".into()))?,
                );
                let sk = SigningKey::from_bytes(&seed);
                sk.sign(&transcript).to_bytes().to_vec()
            }
            SigAlg::MlDsa44 => {
                let arr = Zeroizing::new(
                    <[u8; ml_dsa_44::SK_LEN]>::try_from(kp.secret.as_slice())
                        .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-44 sk".into()))?,
                );
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 sk".into()))?;
                sk.try_sign(&transcript, b"ECHO-v2.1")
                    .map_err(|_| CryptoError::VerifyFailed("ML-DSA-44 sign failed".into()))?
                    .to_vec()
            }
            SigAlg::MlDsa65 => {
                let arr = Zeroizing::new(
                    <[u8; ml_dsa_65::SK_LEN]>::try_from(kp.secret.as_slice())
                        .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-65 sk".into()))?,
                );
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 sk".into()))?;
                sk.try_sign(&transcript, b"ECHO-v2.1")
                    .map_err(|_| CryptoError::VerifyFailed("ML-DSA-65 sign failed".into()))?
                    .to_vec()
            }
            SigAlg::MlDsa87 => {
                let arr = Zeroizing::new(
                    <[u8; ml_dsa_87::SK_LEN]>::try_from(kp.secret.as_slice())
                        .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-87 sk".into()))?,
                );
                let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 sk".into()))?;
                sk.try_sign(&transcript, b"ECHO-v2.1")
                    .map_err(|_| CryptoError::VerifyFailed("ML-DSA-87 sign failed".into()))?
                    .to_vec()
            }
            other => {
                return Err(CryptoError::Unsupported(format!(
                    "SIG {other:?} not enabled in this build"
                )));
            }
        };
        entries.push(AlgSignatureEntry {
            alg_id: alg.id(),
            signature: sig_bytes,
        });
    }

    Ok(WireMultiSignature {
        policy_hash: policy.policy_hash.to_vec(),
        entries,
    })
}

/// Verifies an `m-of-m` ALL-MUST-PASS [`WireMultiSignature`].
///
/// Rejects immediately if:
/// - `policy_hash` does not match `policy.policy_hash`,
/// - `entries.len() != policy.sig_algs.len()` (stripped signature),
/// - duplicate/unexpected algorithm IDs exist, or
/// - ANY individual signature fails verification.
pub fn multi_sig_verify(
    policy: &MultiSelectPolicy,
    public_keys: &[ComponentSigPublicKey],
    context_tag: &[u8],
    message: &[u8],
    sig: &WireMultiSignature,
) -> Result<(), CryptoError> {
    use subtle::ConstantTimeEq;

    policy.ensure_all_implemented()?;
    if sig.policy_hash.len() != 32
        || !bool::from(sig.policy_hash.as_slice().ct_eq(&policy.policy_hash))
    {
        return Err(CryptoError::VerifyFailed(
            "multi-signature policy_hash mismatch".into(),
        ));
    }
    if sig.entries.len() != policy.sig_algs.len() {
        return Err(CryptoError::VerifyFailed(format!(
            "multi-signature count mismatch: expected {}, got {} (possible downgrade strip)",
            policy.sig_algs.len(),
            sig.entries.len()
        )));
    }

    let pk_map: BTreeMap<SigAlg, &ComponentSigPublicKey> =
        public_keys.iter().map(|p| (p.alg, p)).collect();
    let mut entry_map: BTreeMap<u32, &[u8]> = BTreeMap::new();
    for entry in &sig.entries {
        if entry_map.insert(entry.alg_id, &entry.signature).is_some() {
            return Err(CryptoError::VerifyFailed(
                "duplicate signature entry in multi-signature".into(),
            ));
        }
    }

    let transcript = build_v21_sig_transcript(policy, context_tag, message);

    for &alg in &policy.sig_algs {
        let pk = pk_map.get(&alg).ok_or_else(|| {
            CryptoError::InvalidArg(format!("missing verification key for {alg:?}"))
        })?;
        let raw_sig = entry_map.get(&alg.id()).ok_or_else(|| {
            CryptoError::VerifyFailed(format!("missing signature for required alg {alg:?}"))
        })?;

        let ok = match alg {
            SigAlg::Ed25519 => {
                let pk_arr: [u8; 32] = pk
                    .pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidArg("invalid Ed25519 pk len".into()))?;
                let sig_arr: [u8; 64] = (*raw_sig)
                    .try_into()
                    .map_err(|_| CryptoError::VerifyFailed("invalid Ed25519 sig len".into()))?;
                let vk = VerifyingKey::from_bytes(&pk_arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid Ed25519 pk".into()))?;
                vk.verify_strict(&transcript, &EdSig::from_bytes(&sig_arr))
                    .is_ok()
            }
            SigAlg::MlDsa44 => {
                let pk_arr: [u8; ml_dsa_44::PK_LEN] = pk
                    .pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_44::SIG_LEN] = (*raw_sig)
                    .try_into()
                    .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-44 sig len".into()))?;
                let vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 pk".into()))?;
                vk.verify(&transcript, &sig_arr, b"ECHO-v2.1")
            }
            SigAlg::MlDsa65 => {
                let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk
                    .pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_65::SIG_LEN] = (*raw_sig)
                    .try_into()
                    .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-65 sig len".into()))?;
                let vk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 pk".into()))?;
                vk.verify(&transcript, &sig_arr, b"ECHO-v2.1")
            }
            SigAlg::MlDsa87 => {
                let pk_arr: [u8; ml_dsa_87::PK_LEN] = pk
                    .pk
                    .as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 pk len".into()))?;
                let sig_arr: [u8; ml_dsa_87::SIG_LEN] = (*raw_sig)
                    .try_into()
                    .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-87 sig len".into()))?;
                let vk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                    .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 pk".into()))?;
                vk.verify(&transcript, &sig_arr, b"ECHO-v2.1")
            }
            other => {
                return Err(CryptoError::Unsupported(format!(
                    "SIG {other:?} not enabled in this build"
                )));
            }
        };

        if !ok {
            return Err(CryptoError::VerifyFailed(format!(
                "signature verification failed for {alg:?}"
            )));
        }
    }

    Ok(())
}

// ============================================================================
// 5. Multi-Select PQXDH + Interleaved Multi-PQC Ratchet (PLAN §4.4)
// ============================================================================

/// Wire message packet encrypted under a [`MultiSelectRatchetSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiSelectRatchetPacket {
    /// Policy hash active when this packet was encrypted.
    pub policy_hash: [u8; 32],
    /// Monotonic ratchet epoch counter.
    pub epoch: u64,
    /// Per-epoch message sequence number.
    pub msg_num: u64,
    /// Optional rotated PQC/classical KEM ciphertext injected on this turn (interleaved rotation).
    pub ratchet_kem_ct: Option<ComponentKemCiphertext>,
    /// Sender's next KEM public key advertised for the peer's next interleaved rotation step.
    pub next_ratchet_pk: Option<ComponentKemPublicKey>,
    /// Cascaded onion AEAD ciphertext.
    pub ciphertext: Vec<u8>,
}

/// Multi-select session state supporting interleaved multi-PQC KEM rotation, one-time message
/// key zeroization, `O(1)` replay detection, and signed policy renegotiation.
pub struct MultiSelectRatchetSession {
    policy: MultiSelectPolicy,
    is_initiator: bool,
    root_key: SecretBytes32,
    send_chain_key: SecretBytes32,
    recv_chain_key: SecretBytes32,
    epoch: u64,
    send_msg_num: u64,
    pqc_rotation_cursor: usize,
    peer_ratchet_pks: BTreeMap<KemAlg, ComponentKemPublicKey>,
    local_ratchet_kps: BTreeMap<KemAlg, ComponentKemKeypair>,
    consumed_keys: HashSet<(u64, u64)>,
}

impl fmt::Debug for MultiSelectRatchetSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MultiSelectRatchetSession")
            .field("policy_hash", &self.policy.policy_hash)
            .field("epoch", &self.epoch)
            .field("send_msg_num", &self.send_msg_num)
            .field("secrets", &"[REDACTED]")
            .finish()
    }
}

impl MultiSelectRatchetSession {
    /// Initializes a session pair side from a shared N-way KEM root secret and peer ratchet PKs.
    pub fn from_shared_secret(
        policy: MultiSelectPolicy,
        shared_secret: SecretBytes32,
        is_initiator: bool,
        local_ratchet_kps: Vec<ComponentKemKeypair>,
        peer_ratchet_pks: Vec<ComponentKemPublicKey>,
    ) -> Result<Self, CryptoError> {
        policy.ensure_all_implemented()?;
        let (send_label, recv_label): (&[u8], &[u8]) = if is_initiator {
            (b"ECHO-v2.1-INIT-SEND", b"ECHO-v2.1-RESP-SEND")
        } else {
            (b"ECHO-v2.1-RESP-SEND", b"ECHO-v2.1-INIT-SEND")
        };
        let send_chain_key = kdf_chain_derive_32(
            &policy.kdf_algs,
            send_label,
            shared_secret.as_bytes(),
            &policy.policy_hash,
        )?;
        let recv_chain_key = kdf_chain_derive_32(
            &policy.kdf_algs,
            recv_label,
            shared_secret.as_bytes(),
            &policy.policy_hash,
        )?;

        Ok(Self {
            policy,
            is_initiator,
            root_key: shared_secret,
            send_chain_key,
            recv_chain_key,
            epoch: 0,
            send_msg_num: 0,
            pqc_rotation_cursor: 0,
            peer_ratchet_pks: peer_ratchet_pks.into_iter().map(|p| (p.alg, p)).collect(),
            local_ratchet_kps: local_ratchet_kps
                .into_iter()
                .map(|k| (k.public.alg, k))
                .collect(),
            consumed_keys: HashSet::new(),
        })
    }

    /// Returns the active [`MultiSelectPolicy`].
    pub fn policy(&self) -> &MultiSelectPolicy {
        &self.policy
    }

    /// Extracts local ratchet keypairs on handshake rollback (used when initial packet AEAD fails).
    pub(crate) fn into_local_ratchet_kps(self) -> BTreeMap<KemAlg, ComponentKemKeypair> {
        self.local_ratchet_kps
    }

    /// Encrypts `plaintext`, optionally interleaving the next KEM algorithm in `policy.kem_algs`
    /// every 4 messages (amortizing large PQC ciphertexts across turns per PLAN §4.4).
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        aad_context: &[u8],
    ) -> Result<MultiSelectRatchetPacket, CryptoError> {
        let mut ratchet_kem_ct = None;
        let mut next_ratchet_pk = None;

        // Every 4th message on a turn, rotate the next KEM algorithm round-robin
        if self.send_msg_num > 0 && self.send_msg_num % 4 == 0 && !self.policy.kem_algs.is_empty() {
            let alg = self.policy.kem_algs[self.pqc_rotation_cursor % self.policy.kem_algs.len()];
            self.pqc_rotation_cursor = self.pqc_rotation_cursor.wrapping_add(1);
            if let Some(peer_pk) = self.peer_ratchet_pks.get(&alg).cloned() {
                let next_epoch = self
                    .epoch
                    .checked_add(1)
                    .ok_or_else(|| CryptoError::InvalidArg("ratchet epoch overflow".into()))?;
                let (ct, ss) = component_kem_encaps_raw(&peer_pk)?;
                let mut ikm = Zeroizing::new(Vec::with_capacity(32 + ss.len()));
                ikm.extend_from_slice(self.root_key.as_bytes());
                ikm.extend_from_slice(&ss);

                let new_root = kdf_chain_derive_32(
                    &self.policy.kdf_algs,
                    b"ECHO-v2.1-RATCHET-ROOT",
                    &ikm,
                    &ct.ct,
                )?;
                let new_send_chain = kdf_chain_derive_32(
                    &self.policy.kdf_algs,
                    b"ECHO-v2.1-RATCHET-CHAIN",
                    new_root.as_bytes(),
                    &self.policy.policy_hash,
                )?;
                let fresh_kp = component_kem_keygen(alg)?;
                self.send_chain_key = new_send_chain;
                self.root_key = new_root;
                self.epoch = next_epoch;
                self.send_msg_num = 0;

                // Advertise fresh local keypair for this rotated algorithm
                next_ratchet_pk = Some(fresh_kp.public.clone());
                self.local_ratchet_kps.insert(alg, fresh_kp);
                ratchet_kem_ct = Some(ct);
            }
        }

        let msg_num = self.send_msg_num;
        let next_send_num = self
            .send_msg_num
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("ratchet send_msg_num overflow".into()))?;
        let (msg_key, next_chain) = self.advance_chain(&self.send_chain_key, msg_num)?;
        let full_aad = self.build_packet_aad(
            aad_context,
            self.epoch,
            msg_num,
            ratchet_kem_ct.as_ref(),
            next_ratchet_pk.as_ref(),
        );
        let ciphertext = cascaded_aead_seal(&self.policy, &msg_key, &full_aad, plaintext)?;
        drop(msg_key);

        self.send_chain_key = next_chain;
        self.send_msg_num = next_send_num;

        Ok(MultiSelectRatchetPacket {
            policy_hash: self.policy.policy_hash,
            epoch: self.epoch,
            msg_num,
            ratchet_kem_ct,
            next_ratchet_pk,
            ciphertext,
        })
    }

    /// Decrypts a [`MultiSelectRatchetPacket`], enforcing `O(1)` replay rejection and applying any
    /// interleaved KEM ratchet step strictly AFTER AEAD authentication succeeds.
    pub fn decrypt(
        &mut self,
        pkt: &MultiSelectRatchetPacket,
        aad_context: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        use subtle::ConstantTimeEq;

        if !bool::from(pkt.policy_hash.ct_eq(&self.policy.policy_hash)) {
            return Err(CryptoError::VerifyFailed(
                "packet policy_hash mismatch".into(),
            ));
        }
        if self.consumed_keys.contains(&(pkt.epoch, pkt.msg_num)) {
            return Err(CryptoError::ReplayDetected);
        }

        let mut candidate_root = self.root_key.clone();
        let mut candidate_recv_chain = self.recv_chain_key.clone();

        if let Some(ref kem_ct) = pkt.ratchet_kem_ct {
            let local_kp = self.local_ratchet_kps.get(&kem_ct.alg).ok_or_else(|| {
                CryptoError::InvalidArg(format!("missing local ratchet key for {:?}", kem_ct.alg))
            })?;
            let ss = component_kem_decaps_raw(local_kp, kem_ct)?;
            let mut ikm = Zeroizing::new(Vec::with_capacity(32 + ss.len()));
            ikm.extend_from_slice(candidate_root.as_bytes());
            ikm.extend_from_slice(&ss);
            candidate_root = kdf_chain_derive_32(
                &self.policy.kdf_algs,
                b"ECHO-v2.1-RATCHET-ROOT",
                &ikm,
                &kem_ct.ct,
            )?;
            candidate_recv_chain = kdf_chain_derive_32(
                &self.policy.kdf_algs,
                b"ECHO-v2.1-RATCHET-CHAIN",
                candidate_root.as_bytes(),
                &self.policy.policy_hash,
            )?;
        }

        let (msg_key, next_recv_chain) = self.advance_chain(&candidate_recv_chain, pkt.msg_num)?;
        let full_aad = self.build_packet_aad(
            aad_context,
            pkt.epoch,
            pkt.msg_num,
            pkt.ratchet_kem_ct.as_ref(),
            pkt.next_ratchet_pk.as_ref(),
        );
        let plaintext = cascaded_aead_open(&self.policy, &msg_key, &full_aad, &pkt.ciphertext)?;
        drop(msg_key);

        // Commit state updates ONLY after AEAD authentication succeeds
        self.root_key = candidate_root;
        self.recv_chain_key = next_recv_chain;
        self.epoch = pkt.epoch;
        if self.consumed_keys.len() >= 8192 {
            let keep_min_epoch = pkt.epoch.saturating_sub(2);
            self.consumed_keys.retain(|(e, _)| *e >= keep_min_epoch);
        }
        self.consumed_keys.insert((pkt.epoch, pkt.msg_num));
        if let Some(ref next_pk) = pkt.next_ratchet_pk {
            self.peer_ratchet_pks.insert(next_pk.alg, next_pk.clone());
        }

        Ok(plaintext)
    }

    /// Re-negotiates the active session policy mid-conversation.
    ///
    /// If `next` removes any algorithm or lowers [`SecurityTier`], BOTH `alice_sig` and `bob_sig`
    /// MUST be valid ALL-MUST-PASS signatures created under the **previous** policy.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_policy_change(
        &mut self,
        next: MultiSelectPolicy,
        local_sig_pks: &[ComponentSigPublicKey],
        peer_sig_pks: &[ComponentSigPublicKey],
        local_approval: Option<&WireMultiSignature>,
        peer_approval: Option<&WireMultiSignature>,
    ) -> Result<(), CryptoError> {
        next.ensure_all_implemented()?;
        if self.policy.is_downgrade_to(&next) {
            let local_sig = local_approval.ok_or_else(|| {
                CryptoError::PolicyDowngrade(
                    "downgrade requires local ALL-MUST-PASS signature under previous policy".into(),
                )
            })?;
            let peer_sig = peer_approval.ok_or_else(|| {
                CryptoError::PolicyDowngrade(
                    "downgrade requires peer ALL-MUST-PASS signature under previous policy".into(),
                )
            })?;
            multi_sig_verify(
                &self.policy,
                local_sig_pks,
                b"ECHO-v2.1-POLICY-CHANGE",
                &next.policy_hash,
                local_sig,
            )?;
            multi_sig_verify(
                &self.policy,
                peer_sig_pks,
                b"ECHO-v2.1-POLICY-CHANGE",
                &next.policy_hash,
                peer_sig,
            )?;
        }

        // Re-key chains cleanly under the new policy (preserving directional symmetry)
        let (send_label, recv_label): (&[u8], &[u8]) = if self.is_initiator {
            (b"ECHO-v2.1-POLICY-INIT-SEND", b"ECHO-v2.1-POLICY-RESP-SEND")
        } else {
            (b"ECHO-v2.1-POLICY-RESP-SEND", b"ECHO-v2.1-POLICY-INIT-SEND")
        };
        self.root_key = kdf_chain_derive_32(
            &next.kdf_algs,
            b"ECHO-v2.1-POLICY-REKEY",
            self.root_key.as_bytes(),
            &next.policy_hash,
        )?;
        self.send_chain_key = kdf_chain_derive_32(
            &next.kdf_algs,
            send_label,
            self.root_key.as_bytes(),
            &next.policy_hash,
        )?;
        self.recv_chain_key = kdf_chain_derive_32(
            &next.kdf_algs,
            recv_label,
            self.root_key.as_bytes(),
            &next.policy_hash,
        )?;
        self.policy = next;
        self.epoch = self
            .epoch
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidArg("ratchet epoch overflow".into()))?;
        self.send_msg_num = 0;
        Ok(())
    }

    fn advance_chain(
        &self,
        chain_key: &SecretBytes32,
        msg_num: u64,
    ) -> Result<(SecretBytes32, SecretBytes32), CryptoError> {
        let mut info = Vec::with_capacity(40);
        info.extend_from_slice(&self.policy.policy_hash);
        info.extend_from_slice(&msg_num.to_be_bytes());
        let msg_key = kdf_chain_derive_32(
            &self.policy.kdf_algs,
            b"ECHO-v2.1-MSG-KEY",
            chain_key.as_bytes(),
            &info,
        )?;
        let next_chain = kdf_chain_derive_32(
            &self.policy.kdf_algs,
            b"ECHO-v2.1-NEXT-CHAIN",
            chain_key.as_bytes(),
            &info,
        )?;
        Ok((msg_key, next_chain))
    }

    fn build_packet_aad(
        &self,
        aad_context: &[u8],
        epoch: u64,
        msg_num: u64,
        ratchet_kem_ct: Option<&ComponentKemCiphertext>,
        next_ratchet_pk: Option<&ComponentKemPublicKey>,
    ) -> Vec<u8> {
        let mut h = blake3::Hasher::new();
        h.update(b"ECHO-v2.2-MS-PKT-AAD");
        h.update(&self.policy.policy_hash);
        h.update(&epoch.to_be_bytes());
        h.update(&msg_num.to_be_bytes());
        match ratchet_kem_ct {
            Some(ct) => {
                h.update(&[1u8]);
                h.update(&ct.alg.id().to_be_bytes());
                h.update(&(ct.ct.len() as u32).to_be_bytes());
                h.update(&ct.ct);
            }
            None => {
                h.update(&[0u8]);
            }
        }
        match next_ratchet_pk {
            Some(pk) => {
                h.update(&[1u8]);
                h.update(&pk.alg.id().to_be_bytes());
                h.update(&(pk.pk.len() as u32).to_be_bytes());
                h.update(&pk.pk);
            }
            None => {
                h.update(&[0u8]);
            }
        }
        h.update(&(aad_context.len() as u32).to_be_bytes());
        h.update(aad_context);
        h.finalize().as_bytes().to_vec()
    }
}
