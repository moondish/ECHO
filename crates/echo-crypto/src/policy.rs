//! Pluggable Hybrid PQC Suite Policy (`Echo-Balanced`, `Echo-Fortress`, `Echo-Heterogeneous`,
//! `Echo-Compact`, and `CustomMixSpec`) with canonical BLAKE3 policy hashing and anti-downgrade
//! strength ordering.

use echo_proto::models::{CryptoPreset, CryptoSuitePolicy, CustomMixSpec};
use serde::{Deserialize, Serialize};

use crate::error::CryptoError;

/// Supported classical KEM algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassicalKem {
    /// Curve25519 ECDH (RFC 7748).
    X25519,
}

/// Supported post-quantum KEM algorithms (NIST FIPS 203 ML-KEM).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqKem {
    /// NIST Level 1 ML-KEM-512 (Compact preset).
    MlKem512,
    /// NIST Level 3 ML-KEM-768 (Balanced default).
    MlKem768,
    /// NIST Level 5 ML-KEM-1024 (Fortress / Heterogeneous high-security).
    MlKem1024,
}

/// Supported classical signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClassicalSig {
    /// Ed25519 (RFC 8032).
    Ed25519,
}

/// Supported post-quantum signature algorithms (NIST FIPS 204 ML-DSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PqSig {
    /// NIST Level 2 ML-DSA-44 (Compact preset).
    MlDsa44,
    /// NIST Level 3 ML-DSA-65 (Balanced default).
    MlDsa65,
    /// NIST Level 5 ML-DSA-87 (Fortress / Heterogeneous high-security).
    MlDsa87,
}

/// Supported AEAD modes (single or cascaded heterogeneous AEAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AeadMode {
    /// `ChaCha20-Poly1305` (Compact).
    ChaCha20Poly1305,
    /// `XChaCha20-Poly1305` (Balanced default).
    XChaCha20Poly1305,
    /// Cascaded `AES-256-GCM o XChaCha20-Poly1305` with independent HKDF keys/nonces.
    CascadedAes256GcmXChaCha20,
}

/// Supported KDF / Hash functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KdfMode {
    /// BLAKE3 keyed / derive_key KDF (fast, Balanced / Compact).
    HkdfBlake3,
    /// HKDF-SHA3-512 (Fortress / Heterogeneous).
    HkdfSha3_512,
}

/// Resolved concrete cryptographic suite derived from a [`CryptoSuitePolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedSuite {
    /// Preset identifier.
    pub preset: i32,
    /// Classical KEM.
    pub classical_kem: ClassicalKem,
    /// Post-quantum KEM.
    pub pq_kem: PqKem,
    /// Classical signature.
    pub classical_sig: ClassicalSig,
    /// Post-quantum signature.
    pub pq_sig: PqSig,
    /// AEAD mode (single or cascaded).
    pub aead: AeadMode,
    /// KDF mode.
    pub kdf: KdfMode,
    /// Canonical 32-byte BLAKE3 digest of this policy.
    pub policy_hash: [u8; 32],
    /// Monotonic security strength tier (1=Compact, 2=Balanced, 3=Fortress/Heterogeneous).
    pub security_level: u8,
}

impl ResolvedSuite {
    /// Builds the canonical [`ResolvedSuite`] for one of the 4 built-in presets.
    pub fn from_preset(preset: CryptoPreset) -> Result<Self, CryptoError> {
        let (classical_kem, pq_kem, classical_sig, pq_sig, aead, kdf, security_level) = match preset
        {
            CryptoPreset::EchoBalanced => (
                ClassicalKem::X25519,
                PqKem::MlKem768,
                ClassicalSig::Ed25519,
                PqSig::MlDsa65,
                AeadMode::XChaCha20Poly1305,
                KdfMode::HkdfBlake3,
                2,
            ),
            CryptoPreset::EchoFortress => (
                ClassicalKem::X25519,
                PqKem::MlKem1024,
                ClassicalSig::Ed25519,
                PqSig::MlDsa87,
                AeadMode::CascadedAes256GcmXChaCha20,
                KdfMode::HkdfSha3_512,
                3,
            ),
            CryptoPreset::EchoHeterogeneous => (
                ClassicalKem::X25519,
                PqKem::MlKem1024,
                ClassicalSig::Ed25519,
                PqSig::MlDsa87,
                AeadMode::CascadedAes256GcmXChaCha20,
                KdfMode::HkdfSha3_512,
                3,
            ),
            CryptoPreset::EchoCompact => (
                ClassicalKem::X25519,
                PqKem::MlKem512,
                ClassicalSig::Ed25519,
                PqSig::MlDsa44,
                AeadMode::ChaCha20Poly1305,
                KdfMode::HkdfBlake3,
                1,
            ),
            CryptoPreset::CustomMix | CryptoPreset::Unspecified => {
                return Err(CryptoError::InvalidArg(
                    "use resolve_policy() with CustomMixSpec for custom policies".into(),
                ));
            }
        };

        let mut suite = Self {
            preset: preset as i32,
            classical_kem,
            pq_kem,
            classical_sig,
            pq_sig,
            aead,
            kdf,
            policy_hash: [0u8; 32],
            security_level,
        };
        suite.policy_hash = compute_policy_hash(&suite);
        Ok(suite)
    }

    /// Resolves a wire [`CryptoSuitePolicy`] (preset or `CustomMixSpec`) into a validated [`ResolvedSuite`].
    pub fn resolve(policy: &CryptoSuitePolicy) -> Result<Self, CryptoError> {
        let preset = CryptoPreset::try_from(policy.preset)
            .map_err(|_| CryptoError::InvalidArg(format!("unknown preset: {}", policy.preset)))?;

        if preset != CryptoPreset::CustomMix {
            return Self::from_preset(preset);
        }

        let spec = policy
            .custom_mix
            .as_ref()
            .ok_or_else(|| CryptoError::InvalidArg("CustomMix requires custom_mix spec".into()))?;
        Self::from_custom_mix(spec)
    }

    /// Validates and resolves a [`CustomMixSpec`].
    pub fn from_custom_mix(spec: &CustomMixSpec) -> Result<Self, CryptoError> {
        let classical_kem = match spec.classical_kem.as_str() {
            "X25519" => ClassicalKem::X25519,
            other => return Err(CryptoError::Unsupported(format!("classical_kem: {other}"))),
        };

        let first_pq = spec
            .pq_kems
            .first()
            .ok_or_else(|| CryptoError::InvalidArg("pq_kems must specify at least 1 PQC KEM".into()))?;
        if spec.pq_kems.len() > 1 {
            return Err(CryptoError::Unsupported(format!(
                "multiple pq_kems {:?} require MultiSelectPolicy instead of single-KEM CustomMix",
                spec.pq_kems
            )));
        }
        let pq_kem = match first_pq.as_str() {
            "ML-KEM-512" => PqKem::MlKem512,
            "ML-KEM-768" => PqKem::MlKem768,
            "ML-KEM-1024" => PqKem::MlKem1024,
            other => return Err(CryptoError::Unsupported(format!("pq_kem: {other}"))),
        };

        let classical_sig = match spec.classical_sig.as_str() {
            "Ed25519" => ClassicalSig::Ed25519,
            other => return Err(CryptoError::Unsupported(format!("classical_sig: {other}"))),
        };

        let pq_sig = match spec.pq_sig.as_str() {
            "ML-DSA-44" => PqSig::MlDsa44,
            "ML-DSA-65" => PqSig::MlDsa65,
            "ML-DSA-87" => PqSig::MlDsa87,
            other => return Err(CryptoError::Unsupported(format!("pq_sig: {other}"))),
        };

        let aead = match spec.aead_chain.as_slice() {
            [a] if a == "ChaCha20-Poly1305" => AeadMode::ChaCha20Poly1305,
            [a] if a == "XChaCha20-Poly1305" => AeadMode::XChaCha20Poly1305,
            [a, b]
                if (a == "AES-256-GCM" && b == "XChaCha20-Poly1305")
                    || (a == "XChaCha20-Poly1305" && b == "AES-256-GCM") =>
            {
                AeadMode::CascadedAes256GcmXChaCha20
            }
            _ => {
                return Err(CryptoError::Unsupported(format!(
                    "aead_chain: {:?}",
                    spec.aead_chain
                )))
            }
        };

        let kdf = match spec.kdf.as_str() {
            "HKDF-BLAKE3" => KdfMode::HkdfBlake3,
            "HKDF-SHA3-512" => KdfMode::HkdfSha3_512,
            other => return Err(CryptoError::Unsupported(format!("kdf: {other}"))),
        };

        let security_level = match pq_kem {
            PqKem::MlKem512 => 1,
            PqKem::MlKem768 => 2,
            PqKem::MlKem1024 => 3,
        };

        let mut suite = Self {
            preset: CryptoPreset::CustomMix as i32,
            classical_kem,
            pq_kem,
            classical_sig,
            pq_sig,
            aead,
            kdf,
            policy_hash: [0u8; 32],
            security_level,
        };
        suite.policy_hash = compute_policy_hash(&suite);
        Ok(suite)
    }

    /// Exports this resolved suite as a wire [`CryptoSuitePolicy`].
    pub fn to_wire_policy(&self) -> CryptoSuitePolicy {
        CryptoSuitePolicy {
            policy_version: 2,
            preset: self.preset,
            custom_mix: None,
            policy_hash: self.policy_hash.to_vec(),
        }
    }

    /// Enforces anti-downgrade rules: transitioning to a lower `security_level` requires
    /// explicit dual-signed approval (`dual_signed_approved == true`).
    pub fn check_transition(&self, next: &Self, dual_signed_approved: bool) -> Result<(), CryptoError> {
        if next.security_level < self.security_level && !dual_signed_approved {
            return Err(CryptoError::PolicyDowngrade(format!(
                "downgrade from level {} to level {} requires dual-signed approval",
                self.security_level, next.security_level
            )));
        }
        Ok(())
    }
}

/// Computes the deterministic domain-separated BLAKE3 policy hash bound into all KEM combiners
/// and dual-signature transcripts.
fn compute_policy_hash(suite: &ResolvedSuite) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"ECHO-v2-POLICY-HASH");
    hasher.update(&suite.preset.to_be_bytes());
    hasher.update(&[
        suite.classical_kem as u8,
        suite.pq_kem as u8,
        suite.classical_sig as u8,
        suite.pq_sig as u8,
        suite.aead as u8,
        suite.kdf as u8,
    ]);
    *hasher.finalize().as_bytes()
}
