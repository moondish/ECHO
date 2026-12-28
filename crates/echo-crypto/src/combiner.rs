//! IND-CCA2 Hybrid KEM Combiner (`X25519 + ML-KEM-{512,768,1024}`) and
//! EUF-CMA Dual Signature Combiner (`Ed25519 + ML-DSA-{44,65,87}`).

use std::fmt;

use ed25519_dalek::{Signature as EdSig, Signer as EdSigner, SigningKey, VerifyingKey};
use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
use fips203::{ml_kem_1024, ml_kem_512, ml_kem_768};
use fips204::traits::{SerDes as DsaSerDes, Signer as DsaSigner, Verifier as DsaVerifier};
use fips204::{ml_dsa_44, ml_dsa_65, ml_dsa_87};
use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey as X25519Public, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

use crate::aead::kdf_derive_32;
use crate::enclave::{csprng_fill, LockedSecretBuf, SecretBytes32};
use crate::error::CryptoError;
use crate::policy::{PqKem, PqSig, ResolvedSuite};

// ============================================================================
// 1. IND-CCA2 Hybrid KEM Combiner
// ============================================================================

/// Public encapsulation keys for a hybrid classical + post-quantum KEM keypair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    /// X25519 public key (32 bytes).
    pub classical_pk: [u8; 32],
    /// Post-quantum KEM encapsulation key bytes (ML-KEM-512/768/1024).
    pub pq_pk: Vec<u8>,
    /// Selected PQ KEM algorithm.
    pub pq_algo: PqKem,
}

/// Private decapsulation keys held strictly inside `libecho_crypto`.
pub struct HybridKemKeypair {
    /// Public half.
    pub public: HybridKemPublicKey,
    classical_sk: X25519Secret,
    pq_sk: LockedSecretBuf,
}

impl HybridKemKeypair {
    pub(crate) fn export_secret_parts(&self) -> ([u8; 32], &[u8]) {
        (self.classical_sk.to_bytes(), self.pq_sk.as_slice())
    }

    pub(crate) fn from_secret_parts(
        public: HybridKemPublicKey,
        classical_sk: [u8; 32],
        pq_sk: Vec<u8>,
    ) -> Self {
        Self {
            public,
            classical_sk: X25519Secret::from(classical_sk),
            pq_sk: LockedSecretBuf::new(pq_sk),
        }
    }
}

impl fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("pq_algo", &self.public.pq_algo)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Hybrid ciphertext produced by [`hybrid_kem_encaps`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    /// Ephemeral X25519 public key (32 bytes).
    pub classical_ct: [u8; 32],
    /// ML-KEM ciphertext bytes.
    pub pq_ct: Vec<u8>,
}

/// Generates a fresh hybrid `X25519 + ML-KEM` keypair using the OS CSPRNG.
pub fn hybrid_kem_keygen(pq_algo: PqKem) -> Result<HybridKemKeypair, CryptoError> {
    let mut c_seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *c_seed)?;
    let classical_sk = X25519Secret::from(*c_seed);
    let classical_pk = X25519Public::from(&classical_sk).to_bytes();

    let (pq_pk, pq_sk) = match pq_algo {
        PqKem::MlKem512 => {
            let (ek, dk) = ml_kem_512::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-512 keygen failed".into()))?;
            (ek.into_bytes().to_vec(), LockedSecretBuf::new(dk.into_bytes().to_vec()))
        }
        PqKem::MlKem768 => {
            let (ek, dk) = ml_kem_768::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-768 keygen failed".into()))?;
            (ek.into_bytes().to_vec(), LockedSecretBuf::new(dk.into_bytes().to_vec()))
        }
        PqKem::MlKem1024 => {
            let (ek, dk) = ml_kem_1024::KG::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-1024 keygen failed".into()))?;
            (ek.into_bytes().to_vec(), LockedSecretBuf::new(dk.into_bytes().to_vec()))
        }
    };

    Ok(HybridKemKeypair {
        public: HybridKemPublicKey {
            classical_pk,
            pq_pk,
            pq_algo,
        },
        classical_sk,
        pq_sk,
    })
}

/// Encapsulates a hybrid shared secret to `recipient_pk`, binding both ciphertexts, public keys,
/// and `suite.policy_hash` into the IND-CCA2 combiner.
pub fn hybrid_kem_encaps(
    suite: &ResolvedSuite,
    recipient_pk: &HybridKemPublicKey,
) -> Result<(HybridKemCiphertext, SecretBytes32), CryptoError> {
    let mut eph_seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *eph_seed)?;
    let eph_sk = X25519Secret::from(*eph_seed);
    let classical_ct = X25519Public::from(&eph_sk).to_bytes();
    let peer_c_pk = X25519Public::from(recipient_pk.classical_pk);
    let shared = eph_sk.diffie_hellman(&peer_c_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::InvalidArg("non-contributory X25519 public key".into()));
    }
    let ss_classical = Zeroizing::new(shared.to_bytes());

    let (ss_pq, pq_ct) = match recipient_pk.pq_algo {
        PqKem::MlKem512 => {
            let arr: [u8; ml_kem_512::EK_LEN] = recipient_pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 pk len".into()))?;
            let ek = ml_kem_512::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-512 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-512 encaps failed".into()))?;
            (Zeroizing::new(ss.into_bytes().to_vec()), ct.into_bytes().to_vec())
        }
        PqKem::MlKem768 => {
            let arr: [u8; ml_kem_768::EK_LEN] = recipient_pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 pk len".into()))?;
            let ek = ml_kem_768::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-768 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-768 encaps failed".into()))?;
            (Zeroizing::new(ss.into_bytes().to_vec()), ct.into_bytes().to_vec())
        }
        PqKem::MlKem1024 => {
            let arr: [u8; ml_kem_1024::EK_LEN] = recipient_pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 pk len".into()))?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-KEM-1024 pk".into()))?;
            let (ss, ct) = ek
                .try_encaps()
                .map_err(|_| CryptoError::RngFailed("ML-KEM-1024 encaps failed".into()))?;
            (Zeroizing::new(ss.into_bytes().to_vec()), ct.into_bytes().to_vec())
        }
    };

    let ct = HybridKemCiphertext {
        classical_ct,
        pq_ct,
    };
    let combined = combine_kem_secrets(suite, &*ss_classical, &ss_pq, &ct, recipient_pk)?;
    Ok((ct, combined))
}

/// Decapsulates a hybrid ciphertext using `keypair`.
pub fn hybrid_kem_decaps(
    suite: &ResolvedSuite,
    keypair: &HybridKemKeypair,
    ct: &HybridKemCiphertext,
) -> Result<SecretBytes32, CryptoError> {
    let eph_pk = X25519Public::from(ct.classical_ct);
    let shared = keypair.classical_sk.diffie_hellman(&eph_pk);
    if !shared.was_contributory() {
        return Err(CryptoError::VerifyFailed("non-contributory X25519 ciphertext".into()));
    }
    let ss_classical = Zeroizing::new(shared.to_bytes());

    let ss_pq = match keypair.public.pq_algo {
        PqKem::MlKem512 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_512::DK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-512 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_512::CT_LEN] = ct
                .pq_ct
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
            Zeroizing::new(ss.into_bytes().to_vec())
        }
        PqKem::MlKem768 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_768::DK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-768 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_768::CT_LEN] = ct
                .pq_ct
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
            Zeroizing::new(ss.into_bytes().to_vec())
        }
        PqKem::MlKem1024 => {
            let dk_arr = Zeroizing::new(
                <[u8; ml_kem_1024::DK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-KEM-1024 dk".into()))?,
            );
            let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct
                .pq_ct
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
            Zeroizing::new(ss.into_bytes().to_vec())
        }
    };

    combine_kem_secrets(suite, &*ss_classical, &ss_pq, ct, &keypair.public)
}

/// IND-CCA2 KEM Combiner per `PLAN_v2.1.md` §2.2:
/// `KDF("ECHO-v2-KEM-COMBINER", len_prefix(ss_c) || len_prefix(ss_pq), policy_hash || ct_c || pk_c || ct_pq || pk_pq)`.
fn combine_kem_secrets(
    suite: &ResolvedSuite,
    ss_classical: &[u8],
    ss_pq: &[u8],
    ct: &HybridKemCiphertext,
    pk: &HybridKemPublicKey,
) -> Result<SecretBytes32, CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(8 + ss_classical.len() + ss_pq.len()));
    ikm.extend_from_slice(&(ss_classical.len() as u32).to_be_bytes());
    ikm.extend_from_slice(ss_classical);
    ikm.extend_from_slice(&(ss_pq.len() as u32).to_be_bytes());
    ikm.extend_from_slice(ss_pq);

    let mut info = Vec::with_capacity(
        32 + ct.classical_ct.len() + pk.classical_pk.len() + ct.pq_ct.len() + pk.pq_pk.len(),
    );
    info.extend_from_slice(&suite.policy_hash);
    info.extend_from_slice(&ct.classical_ct);
    info.extend_from_slice(&pk.classical_pk);
    info.extend_from_slice(&ct.pq_ct);
    info.extend_from_slice(&pk.pq_pk);

    kdf_derive_32(suite.kdf, "ECHO-v2-KEM-COMBINER", &ikm, &info)
}

// ============================================================================
// 2. EUF-CMA Dual Signature Combiner (`Ed25519 + ML-DSA-{44,65,87}`)
// ============================================================================

/// Public verification keys for a hybrid dual-signature identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSigPublicKey {
    /// Ed25519 verifying key (32 bytes).
    pub classical_pk: [u8; 32],
    /// ML-DSA public key bytes.
    pub pq_pk: Vec<u8>,
    /// Selected PQ signature algorithm.
    pub pq_algo: PqSig,
}

/// Private signing keys held strictly inside `libecho_crypto`.
pub struct HybridSigKeypair {
    /// Public verification keys.
    pub public: HybridSigPublicKey,
    classical_sk: SigningKey,
    pq_sk: LockedSecretBuf,
}

impl fmt::Debug for HybridSigKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSigKeypair")
            .field("pq_algo", &self.public.pq_algo)
            .field("secret", &"[REDACTED]")
            .finish()
    }
}

/// Dual signature output requiring BOTH classical and PQ verification to succeed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridDualSignature {
    /// Ed25519 signature (64 bytes).
    pub classical_sig: Vec<u8>,
    /// ML-DSA signature bytes.
    pub pq_sig: Vec<u8>,
}

/// Generates a fresh hybrid `Ed25519 + ML-DSA` signing keypair.
pub fn hybrid_sig_keygen(pq_algo: PqSig) -> Result<HybridSigKeypair, CryptoError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    csprng_fill(&mut *seed)?;
    let classical_sk = SigningKey::from_bytes(&seed);
    let classical_pk = classical_sk.verifying_key().to_bytes();

    let (pq_pk, pq_sk) = match pq_algo {
        PqSig::MlDsa44 => {
            let (pk, sk) = ml_dsa_44::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-44 keygen failed".into()))?;
            (pk.into_bytes().to_vec(), LockedSecretBuf::new(sk.into_bytes().to_vec()))
        }
        PqSig::MlDsa65 => {
            let (pk, sk) = ml_dsa_65::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-65 keygen failed".into()))?;
            (pk.into_bytes().to_vec(), LockedSecretBuf::new(sk.into_bytes().to_vec()))
        }
        PqSig::MlDsa87 => {
            let (pk, sk) = ml_dsa_87::try_keygen()
                .map_err(|_| CryptoError::RngFailed("ML-DSA-87 keygen failed".into()))?;
            (pk.into_bytes().to_vec(), LockedSecretBuf::new(sk.into_bytes().to_vec()))
        }
    };

    Ok(HybridSigKeypair {
        public: HybridSigPublicKey {
            classical_pk,
            pq_pk,
            pq_algo,
        },
        classical_sk,
        pq_sk,
    })
}

/// Computes the domain-separated signing transcript:
/// `ECHO-v2-SIG || policy_hash || context_tag || BLAKE3(message)`.
fn build_sig_transcript(suite: &ResolvedSuite, context_tag: &[u8], message: &[u8]) -> [u8; 32] {
    let msg_digest = blake3::hash(message);
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2-SIG");
    h.update(&suite.policy_hash);
    h.update(&(context_tag.len() as u32).to_be_bytes());
    h.update(context_tag);
    h.update(msg_digest.as_bytes());
    *h.finalize().as_bytes()
}

/// Signs `message` with BOTH Ed25519 and ML-DSA over the domain-separated transcript.
pub fn hybrid_sig_sign(
    suite: &ResolvedSuite,
    keypair: &HybridSigKeypair,
    context_tag: &[u8],
    message: &[u8],
) -> Result<HybridDualSignature, CryptoError> {
    let transcript = build_sig_transcript(suite, context_tag, message);
    let classical_sig = keypair.classical_sk.sign(&transcript).to_bytes().to_vec();

    let pq_sig = match keypair.public.pq_algo {
        PqSig::MlDsa44 => {
            let arr = Zeroizing::new(
                <[u8; ml_dsa_44::SK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-44 sk".into()))?,
            );
            let sk = ml_dsa_44::PrivateKey::try_from_bytes(*arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 sk".into()))?;
            sk.try_sign(&transcript, b"ECHO-v2")
                .map_err(|_| CryptoError::VerifyFailed("ML-DSA-44 sign failed".into()))?
                .to_vec()
        }
        PqSig::MlDsa65 => {
            let arr = Zeroizing::new(
                <[u8; ml_dsa_65::SK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-65 sk".into()))?,
            );
            let sk = ml_dsa_65::PrivateKey::try_from_bytes(*arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 sk".into()))?;
            sk.try_sign(&transcript, b"ECHO-v2")
                .map_err(|_| CryptoError::VerifyFailed("ML-DSA-65 sign failed".into()))?
                .to_vec()
        }
        PqSig::MlDsa87 => {
            let arr = Zeroizing::new(
                <[u8; ml_dsa_87::SK_LEN]>::try_from(keypair.pq_sk.as_slice())
                    .map_err(|_| CryptoError::InvalidArg("corrupt ML-DSA-87 sk".into()))?,
            );
            let sk = ml_dsa_87::PrivateKey::try_from_bytes(*arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 sk".into()))?;
            sk.try_sign(&transcript, b"ECHO-v2")
                .map_err(|_| CryptoError::VerifyFailed("ML-DSA-87 sign failed".into()))?
                .to_vec()
        }
    };

    Ok(HybridDualSignature {
        classical_sig,
        pq_sig,
    })
}

/// Verifies a [`HybridDualSignature`]. **MANDATORY**: BOTH Ed25519 AND ML-DSA must verify;
/// single-signature downgrade is strictly forbidden.
pub fn hybrid_sig_verify(
    suite: &ResolvedSuite,
    pk: &HybridSigPublicKey,
    context_tag: &[u8],
    message: &[u8],
    sig: &HybridDualSignature,
) -> Result<(), CryptoError> {
    let transcript = build_sig_transcript(suite, context_tag, message);

    // 1. Classical Ed25519 verification
    let vk = VerifyingKey::from_bytes(&pk.classical_pk)
        .map_err(|_| CryptoError::InvalidArg("invalid Ed25519 pk".into()))?;
    let c_sig_arr: [u8; 64] = sig
        .classical_sig
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::VerifyFailed("invalid Ed25519 sig len".into()))?;
    let c_sig = EdSig::from_bytes(&c_sig_arr);
    vk.verify_strict(&transcript, &c_sig)
        .map_err(|_| CryptoError::VerifyFailed("Ed25519 signature verification failed".into()))?;

    // 2. Post-Quantum ML-DSA verification
    let pq_ok = match pk.pq_algo {
        PqSig::MlDsa44 => {
            let pk_arr: [u8; ml_dsa_44::PK_LEN] = pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 pk len".into()))?;
            let sig_arr: [u8; ml_dsa_44::SIG_LEN] = sig
                .pq_sig
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-44 sig len".into()))?;
            let pq_vk = ml_dsa_44::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-44 pk".into()))?;
            pq_vk.verify(&transcript, &sig_arr, b"ECHO-v2")
        }
        PqSig::MlDsa65 => {
            let pk_arr: [u8; ml_dsa_65::PK_LEN] = pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 pk len".into()))?;
            let sig_arr: [u8; ml_dsa_65::SIG_LEN] = sig
                .pq_sig
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-65 sig len".into()))?;
            let pq_vk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-65 pk".into()))?;
            pq_vk.verify(&transcript, &sig_arr, b"ECHO-v2")
        }
        PqSig::MlDsa87 => {
            let pk_arr: [u8; ml_dsa_87::PK_LEN] = pk
                .pq_pk
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 pk len".into()))?;
            let sig_arr: [u8; ml_dsa_87::SIG_LEN] = sig
                .pq_sig
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::VerifyFailed("invalid ML-DSA-87 sig len".into()))?;
            let pq_vk = ml_dsa_87::PublicKey::try_from_bytes(pk_arr)
                .map_err(|_| CryptoError::InvalidArg("invalid ML-DSA-87 pk".into()))?;
            pq_vk.verify(&transcript, &sig_arr, b"ECHO-v2")
        }
    };

    if !pq_ok {
        return Err(CryptoError::VerifyFailed(
            "ML-DSA post-quantum signature verification failed".into(),
        ));
    }

    Ok(())
}
