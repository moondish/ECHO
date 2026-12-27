//! `libecho_crypto` — Isolated Hybrid PQC & Private Key Enclave dynamic library (WP-1A).
//!
//! Provides:
//! - 4 built-in presets (`Echo-Balanced`, `Echo-Fortress`, `Echo-Heterogeneous`, `Echo-Compact`)
//!   plus `CustomMixSpec` hybrid policy resolution and anti-downgrade guard.
//! - IND-CCA2 Hybrid KEM Combiner (`X25519 + ML-KEM-{512,768,1024}`).
//! - EUF-CMA Dual Signature Combiner (`Ed25519 + ML-DSA-{44,65,87}`).
//! - Single & Cascaded AEAD (`XChaCha20-Poly1305` / `AES-256-GCM o XChaCha20-Poly1305`) with
//!   256-byte ISO/IEC 7816-4 traffic padding.
//! - 24-word BIP-39 recovery vault (`Argon2id`) and OPAQUE-aligned zero-knowledge password auth.
//! - PQXDH + SPQR Triple Ratchet with one-time key zeroization and `O(1)` replay rejection.
//! - `mlock` + `PR_SET_DUMPABLE=0` private key enclave and C-ABI exports.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod aead;
pub mod combiner;
pub mod enclave;
pub mod error;
pub mod ffi;
pub mod keypool;
pub mod mls;
pub mod multi_select;
pub mod opaque;
pub mod policy;
pub mod pool;
pub mod ratchet;
pub mod vault;

pub use error::CryptoError;
pub use ffi::CRYPTO_CAPABILITIES;
pub use multi_select::{
    AeadAlg, KdfAlg, KemAlg, MultiSelectPolicy, PolicyCostEstimate, PolicyTemplate, SecurityTier,
    SigAlg,
};
pub use policy::ResolvedSuite;

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use echo_ffi_abi::{EchoByteView, EchoHandle, EchoOwnedBytes, EchoStatus};
    use echo_proto::models::{CryptoPreset, CustomMixSpec};

    use crate::aead::{aead_open, aead_seal};
    use crate::combiner::{
        hybrid_kem_decaps, hybrid_kem_encaps, hybrid_kem_keygen, hybrid_sig_keygen,
        hybrid_sig_sign, hybrid_sig_verify,
    };
    use crate::enclave::csprng_bytes_32;
    use crate::opaque::{
        opaque_client_finish, opaque_client_start, opaque_register, opaque_server_challenge,
        opaque_server_verify,
    };
    use crate::policy::{AeadMode, KdfMode, ResolvedSuite};
    use crate::pool::CryptoComputePool;
    use crate::ratchet::{generate_prekey_bundle, SpqrSession};
    use crate::vault::{
        generate_recovery_mnemonic_24, open_vault_backup, seal_vault_backup_with_params,
    };

    #[test]
    fn hybrid_kem_and_dual_signature_tamper_rejection() {
        for preset in [
            CryptoPreset::EchoBalanced,
            CryptoPreset::EchoFortress,
            CryptoPreset::EchoCompact,
        ] {
            let suite = ResolvedSuite::from_preset(preset).ok();
            assert!(suite.is_some());
            let Some(suite) = suite else { return };

            // 1. Hybrid KEM roundtrip
            let kp = hybrid_kem_keygen(suite.pq_kem).ok();
            assert!(kp.is_some());
            let Some(kp) = kp else { return };
            let enc = hybrid_kem_encaps(&suite, &kp.public).ok();
            assert!(enc.is_some());
            let Some((mut ct, ss_enc)) = enc else { return };
            let ss_dec = hybrid_kem_decaps(&suite, &kp, &ct).ok();
            assert!(ss_dec.is_some());
            if let Some(ss_dec) = ss_dec {
                assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
            }

            // Tamper PQ ciphertext -> derived secret MUST diverge (IND-CCA2 combiner)
            ct.pq_ct[0] ^= 0xFF;
            if let Ok(ss_tampered) = hybrid_kem_decaps(&suite, &kp, &ct) {
                assert_ne!(ss_enc.as_bytes(), ss_tampered.as_bytes());
            }

            // 2. Dual signature roundtrip + classical/PQ tamper rejection
            let sig_kp = hybrid_sig_keygen(suite.pq_sig).ok();
            assert!(sig_kp.is_some());
            let Some(sig_kp) = sig_kp else { return };
            let sig = hybrid_sig_sign(&suite, &sig_kp, b"device-cert", b"hello pqc").ok();
            assert!(sig.is_some());
            let Some(sig) = sig else { return };
            assert!(hybrid_sig_verify(&suite, &sig_kp.public, b"device-cert", b"hello pqc", &sig).is_ok());

            // Tamper classical signature -> MUST fail
            let mut bad_c = sig.clone();
            bad_c.classical_sig[0] ^= 0x01;
            assert!(hybrid_sig_verify(&suite, &sig_kp.public, b"device-cert", b"hello pqc", &bad_c).is_err());

            // Tamper PQ signature -> MUST fail (no classical-only downgrade!)
            let mut bad_pq = sig.clone();
            bad_pq.pq_sig[0] ^= 0x01;
            assert!(hybrid_sig_verify(&suite, &sig_kp.public, b"device-cert", b"hello pqc", &bad_pq).is_err());
        }
    }

    #[test]
    fn custom_mix_and_anti_downgrade_guard() {
        let spec = CustomMixSpec {
            classical_kem: "X25519".into(),
            pq_kems: vec!["ML-KEM-1024".into()],
            classical_sig: "Ed25519".into(),
            pq_sig: "ML-DSA-87".into(),
            aead_chain: vec!["AES-256-GCM".into(), "XChaCha20-Poly1305".into()],
            kdf: "HKDF-SHA3-512".into(),
        };
        let fortress = ResolvedSuite::from_custom_mix(&spec).ok();
        let compact = ResolvedSuite::from_preset(CryptoPreset::EchoCompact).ok();
        assert!(fortress.is_some() && compact.is_some());
        if let (Some(f), Some(c)) = (fortress, compact) {
            assert!(f.check_transition(&c, false).is_err());
            assert!(f.check_transition(&c, true).is_ok());
            assert!(c.check_transition(&f, false).is_ok());
        }
    }

    #[test]
    fn cascaded_aead_roundtrip_and_aad_tamper_rejection() {
        let key = csprng_bytes_32().ok();
        assert!(key.is_some());
        let Some(key) = key else { return };
        let ct = aead_seal(
            AeadMode::CascadedAes256GcmXChaCha20,
            KdfMode::HkdfSha3_512,
            &key,
            b"msg-id-123",
            b"secret message",
        )
        .ok();
        assert!(ct.is_some());
        let Some(ct) = ct else { return };
        let pt = aead_open(
            AeadMode::CascadedAes256GcmXChaCha20,
            KdfMode::HkdfSha3_512,
            &key,
            b"msg-id-123",
            &ct,
        )
        .ok();
        assert_eq!(pt.as_deref(), Some(b"secret message".as_slice()));
        assert!(aead_open(
            AeadMode::CascadedAes256GcmXChaCha20,
            KdfMode::HkdfSha3_512,
            &key,
            b"wrong-aad",
            &ct
        )
        .is_err());
    }

    #[test]
    fn bip39_vault_and_opaque_zero_knowledge_auth() {
        let mnemonic = generate_recovery_mnemonic_24().ok();
        assert!(mnemonic.is_some());
        let Some(mnemonic) = mnemonic else { return };
        assert_eq!(mnemonic.split_whitespace().count(), 24);

        let backup = seal_vault_backup_with_params(
            "alice@echo.example",
            b"correct horse battery staple",
            &mnemonic,
            b"ACCOUNT_ROOT_SECRET_KEY_BYTES",
            4096,
            1,
            1,
        )
        .ok();
        assert!(backup.is_some());
        let Some(backup) = backup else { return };

        let recovered = open_vault_backup(
            "alice@echo.example",
            b"correct horse battery staple",
            &mnemonic,
            &backup,
        )
        .ok();
        assert_eq!(
            recovered.as_deref().map(Vec::as_slice),
            Some(b"ACCOUNT_ROOT_SECRET_KEY_BYTES".as_slice())
        );
        assert!(open_vault_backup("alice@echo.example", b"wrong password", &mnemonic, &backup).is_err());

        // OPAQUE zero-knowledge login
        let record = opaque_register("alice@echo.example", b"s3cr3t-pass", 4096, 1, 1).ok();
        assert!(record.is_some());
        let Some(record) = record else { return };
        let start = opaque_client_start("alice@echo.example").ok();
        assert!(start.is_some());
        let Some((c_state, start_msg)) = start else { return };
        let chal = opaque_server_challenge(&record, &start_msg).ok();
        assert!(chal.is_some());
        let Some((s_state, chal_msg)) = chal else { return };
        let fin = opaque_client_finish(c_state, b"s3cr3t-pass", &chal_msg).ok();
        assert!(fin.is_some());
        let Some((fin_msg, client_sk)) = fin else { return };
        let server_sk = opaque_server_verify(s_state, &fin_msg).ok();
        assert!(server_sk.is_some());
        if let Some(server_sk) = server_sk {
            assert_eq!(client_sk.as_bytes(), server_sk.as_bytes());
        }
    }

    #[test]
    fn pqxdh_spqr_triple_ratchet_replay_rejection_and_perf() {
        let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced).ok();
        assert!(suite.is_some());
        let Some(suite) = suite else { return };

        let prekey = generate_prekey_bundle(suite).ok();
        assert!(prekey.is_some());
        let Some((bob_bundle, bob_secrets)) = prekey else { return };

        let init = SpqrSession::initiate_pqxdh(&bob_bundle, b"hello bob offline!", b"conv-1").ok();
        assert!(init.is_some());
        let Some((mut alice, init_msg)) = init else { return };

        let resp = SpqrSession::respond_pqxdh(&bob_secrets, &init_msg, b"conv-1").ok();
        assert!(resp.is_some());
        let Some((mut bob, first_pt)) = resp else { return };
        assert_eq!(first_pt, b"hello bob offline!");

        // Replay of initial packet MUST be rejected with ErrReplayDetected
        let replay = bob.decrypt(&init_msg.first_packet, b"conv-1");
        assert!(matches!(replay, Err(crate::CryptoError::ReplayDetected)));

        // Multi-turn bidirectional exchange triggering DH + PQ-KEM ratchet epochs
        for turn in 0..6u32 {
            let msg_b = format!("bob turn {turn}");
            let pkt_b = bob.encrypt(msg_b.as_bytes(), b"conv-1").ok();
            assert!(pkt_b.is_some());
            if let Some(pkt_b) = pkt_b {
                let dec_a = alice.decrypt(&pkt_b, b"conv-1").ok();
                assert_eq!(dec_a.as_deref(), Some(msg_b.as_bytes()));
                assert!(matches!(
                    alice.decrypt(&pkt_b, b"conv-1"),
                    Err(crate::CryptoError::ReplayDetected)
                ));
            }

            let msg_a = format!("alice turn {turn}");
            let pkt_a = alice.encrypt(msg_a.as_bytes(), b"conv-1").ok();
            assert!(pkt_a.is_some());
            if let Some(pkt_a) = pkt_a {
                let dec_b = bob.decrypt(&pkt_a, b"conv-1").ok();
                assert_eq!(dec_b.as_deref(), Some(msg_a.as_bytes()));
            }
        }

        // Release-mode latency benchmark assertion (< 0.8ms per Echo-Balanced ratchet msg)
        let iters = 100usize;
        let start = Instant::now();
        for _ in 0..iters {
            if let Ok(pkt) = alice.encrypt(b"benchmark short chat message", b"conv-1") {
                let _ = bob.decrypt(&pkt, b"conv-1");
            }
        }
        let avg_us = start.elapsed().as_micros() / (iters as u128);
        #[cfg(not(debug_assertions))]
        assert!(
            avg_us < 800,
            "Echo-Balanced ratchet encrypt+decrypt avg {avg_us}us exceeded 800us SLO"
        );
        let _ = avg_us;
    }

    #[test]
    fn ffi_enclave_handles_and_compute_pool() {
        assert_eq!(crate::ffi::echo_crypto_init(), EchoStatus::Ok);

        let mut sig_h = EchoHandle::INVALID;
        let mut pk_bytes = EchoOwnedBytes::EMPTY;
        // SAFETY: Valid local pointers for FFI roundtrip test.
        let st = unsafe {
            crate::ffi::echo_crypto_sig_keygen(
                CryptoPreset::EchoBalanced as i32,
                &mut sig_h,
                &mut pk_bytes,
            )
        };
        assert_eq!(st, EchoStatus::Ok);
        assert!(!sig_h.is_invalid());

        let mut sig_bytes = EchoOwnedBytes::EMPTY;
        // SAFETY: Valid local pointers and views.
        let st = unsafe {
            crate::ffi::echo_crypto_sig_sign(
                sig_h,
                EchoByteView::from_slice(b"ctx"),
                EchoByteView::from_slice(b"payload"),
                &mut sig_bytes,
            )
        };
        assert_eq!(st, EchoStatus::Ok);

        // SAFETY: Valid local views.
        let st = unsafe {
            crate::ffi::echo_crypto_sig_verify(
                CryptoPreset::EchoBalanced as i32,
                EchoByteView::from_slice(pk_bytes.as_slice()),
                EchoByteView::from_slice(b"ctx"),
                EchoByteView::from_slice(b"payload"),
                EchoByteView::from_slice(sig_bytes.as_slice()),
            )
        };
        assert_eq!(st, EchoStatus::Ok);

        assert_eq!(crate::ffi::echo_crypto_wipe_all(), EchoStatus::Ok);

        // Compute pool sanity test
        let pool = CryptoComputePool::new(2, 8).ok();
        assert!(pool.is_some());
        if let Some(pool) = pool {
            let val = pool.execute(|| 21 * 2).ok();
            assert_eq!(val, Some(42));
        }
    }

    #[test]
    fn wp10a_multi_select_four_combiners_single_dual_and_four_way() {
        use crate::multi_select::{
            cascaded_aead_open, cascaded_aead_seal, component_kem_keygen, component_sig_keygen,
            kdf_chain_derive, multi_kem_decaps, multi_kem_encaps, multi_sig_sign, multi_sig_verify,
            AeadAlg, KdfAlg, KemAlg, MultiSelectPolicy, PolicyTemplate, SecurityTier, SigAlg,
        };

        // 1. Order sensitivity: AEAD & KDF order changes policy_hash; KEM/SIG auto-sort canonically
        let p_order_a = MultiSelectPolicy::new(
            vec![KemAlg::MlKem768, KemAlg::X25519],
            vec![SigAlg::MlDsa65, SigAlg::Ed25519],
            vec![AeadAlg::XChaCha20Poly1305, AeadAlg::Aes256Gcm],
            vec![KdfAlg::HkdfBlake3, KdfAlg::Shake256],
        );
        let p_order_b = MultiSelectPolicy::new(
            vec![KemAlg::X25519, KemAlg::MlKem768],
            vec![SigAlg::Ed25519, SigAlg::MlDsa65],
            vec![AeadAlg::Aes256Gcm, AeadAlg::XChaCha20Poly1305],
            vec![KdfAlg::HkdfBlake3, KdfAlg::Shake256],
        );
        assert!(p_order_a.is_ok() && p_order_b.is_ok());
        if let (Ok(a), Ok(b)) = (p_order_a, p_order_b) {
            assert_eq!(a.kem_algs, b.kem_algs);
            assert_eq!(a.sig_algs, b.sig_algs);
            assert_ne!(a.policy_hash, b.policy_hash);
        }

        // Validation: empty / >4 / duplicates MUST fail
        assert!(MultiSelectPolicy::new(
            vec![],
            vec![SigAlg::Ed25519],
            vec![AeadAlg::XChaCha20Poly1305],
            vec![KdfAlg::HkdfBlake3],
        )
        .is_err());
        assert!(MultiSelectPolicy::new(
            vec![KemAlg::X25519, KemAlg::X25519],
            vec![SigAlg::Ed25519],
            vec![AeadAlg::XChaCha20Poly1305],
            vec![KdfAlg::HkdfBlake3],
        )
        .is_err());

        // 2. Test pure classical (1-select), Balanced (2-select), and 4-KEM / 4-SIG / 3-AEAD / 3-KDF!
        let pure_classical = MultiSelectPolicy::new(
            vec![KemAlg::X25519],
            vec![SigAlg::Ed25519],
            vec![AeadAlg::ChaCha20Poly1305],
            vec![KdfAlg::Shake256],
        );
        let max_4way = MultiSelectPolicy::new(
            vec![
                KemAlg::X25519,
                KemAlg::MlKem512,
                KemAlg::MlKem768,
                KemAlg::MlKem1024,
            ],
            vec![
                SigAlg::Ed25519,
                SigAlg::MlDsa44,
                SigAlg::MlDsa65,
                SigAlg::MlDsa87,
            ],
            vec![
                AeadAlg::XChaCha20Poly1305,
                AeadAlg::Aes256Gcm,
                AeadAlg::ChaCha20Poly1305,
            ],
            vec![KdfAlg::HkdfBlake3, KdfAlg::HkdfSha3_512, KdfAlg::Shake256],
        );
        let balanced = MultiSelectPolicy::from_template(PolicyTemplate::Balanced);
        assert!(pure_classical.is_ok() && max_4way.is_ok() && balanced.is_ok());
        let (Ok(pure_c), Ok(max_4), Ok(bal)) = (pure_classical, max_4way, balanced) else {
            return;
        };
        assert_eq!(pure_c.security_tier(), SecurityTier::ClassicalOnly);
        assert_eq!(bal.security_tier(), SecurityTier::StandardPqcHybrid);
        assert_eq!(max_4.security_tier(), SecurityTier::MultiHeterogeneousPqc);

        for policy in [pure_c, bal, max_4] {
            // N-way KEM roundtrip + tamper divergence
            let mut kem_kps = Vec::new();
            let mut kem_pks = Vec::new();
            for &alg in &policy.kem_algs {
                if let Ok(kp) = component_kem_keygen(alg) {
                    kem_pks.push(kp.public.clone());
                    kem_kps.push(kp);
                }
            }
            let enc = multi_kem_encaps(&policy, &kem_pks).ok();
            assert!(enc.is_some());
            if let Some((mut cts, ss_enc)) = enc {
                let ss_dec = multi_kem_decaps(&policy, &kem_kps, &cts).ok();
                assert_eq!(
                    ss_dec.as_ref().map(|s| s.as_bytes()),
                    Some(ss_enc.as_bytes())
                );
                // Tamper last ciphertext -> combined secret diverges
                if let Some(last) = cts.last_mut() {
                    last.ct[0] ^= 0xAA;
                    if let Ok(bad_ss) = multi_kem_decaps(&policy, &kem_kps, &cts) {
                        assert_ne!(bad_ss.as_bytes(), ss_enc.as_bytes());
                    }
                }
            }

            // m-of-m ALL-MUST-PASS signature roundtrip + strip & tamper rejection
            let mut sig_kps = Vec::new();
            let mut sig_pks = Vec::new();
            for &alg in &policy.sig_algs {
                if let Ok(kp) = component_sig_keygen(alg) {
                    sig_pks.push(kp.public.clone());
                    sig_kps.push(kp);
                }
            }
            let sig = multi_sig_sign(&policy, &sig_kps, b"v21-test", b"hello multi-sig").ok();
            assert!(sig.is_some());
            if let Some(sig) = sig {
                assert!(multi_sig_verify(
                    &policy,
                    &sig_pks,
                    b"v21-test",
                    b"hello multi-sig",
                    &sig
                )
                .is_ok());

                // Strip 1 signature -> MUST fail
                if sig.entries.len() > 1 {
                    let mut stripped = sig.clone();
                    stripped.entries.pop();
                    assert!(multi_sig_verify(
                        &policy,
                        &sig_pks,
                        b"v21-test",
                        b"hello multi-sig",
                        &stripped
                    )
                    .is_err());
                }

                // Tamper last signature -> MUST fail
                let mut tampered = sig.clone();
                if let Some(last) = tampered.entries.last_mut() {
                    last.signature[0] ^= 0x01;
                }
                assert!(multi_sig_verify(
                    &policy,
                    &sig_pks,
                    b"v21-test",
                    b"hello multi-sig",
                    &tampered
                )
                .is_err());
            }

            // p-layer cascaded onion AEAD roundtrip + bit-flip tamper rejection
            let key = csprng_bytes_32().ok();
            assert!(key.is_some());
            if let Some(key) = key {
                let ct = cascaded_aead_seal(&policy, &key, b"aad-v21", b"onion secret").ok();
                assert!(ct.is_some());
                if let Some(mut ct) = ct {
                    let pt = cascaded_aead_open(&policy, &key, b"aad-v21", &ct).ok();
                    assert_eq!(pt.as_deref(), Some(b"onion secret".as_slice()));

                    // Flip final byte (outer tag) -> MUST fail
                    if let Some(last) = ct.last_mut() {
                        *last ^= 0x80;
                    }
                    assert!(cascaded_aead_open(&policy, &key, b"aad-v21", &ct).is_err());
                }
            }

            // q-way chained KDF determinism & order sensitivity
            let mut k1 = [0u8; 32];
            let mut k2 = [0u8; 32];
            assert!(kdf_chain_derive(&policy.kdf_algs, b"salt", b"ikm", b"info", &mut k1).is_ok());
            assert!(kdf_chain_derive(&policy.kdf_algs, b"salt", b"ikm", b"info", &mut k2).is_ok());
            assert_eq!(k1, k2);
        }
    }

    #[test]
    fn wp10b_component_keypool_negotiation_ratchet_and_downgrade_gate() {
        use crate::keypool::{
            negotiate_multi_select_policy, ComponentKeyPool, NegotiationOutcome, PeerCapabilities,
        };
        use crate::multi_select::{
            AeadAlg, KdfAlg, KemAlg, MultiSelectPolicy, PolicyTemplate, SigAlg,
        };

        let het = MultiSelectPolicy::from_template(PolicyTemplate::Heterogeneous).ok();
        let classical = MultiSelectPolicy::new(
            vec![KemAlg::X25519],
            vec![SigAlg::Ed25519],
            vec![AeadAlg::ChaCha20Poly1305],
            vec![KdfAlg::HkdfBlake3],
        )
        .ok();
        assert!(het.is_some() && classical.is_some());
        let (Some(het), Some(classical)) = (het, classical) else {
            return;
        };

        // 1. Negotiation: initiator prefers HQC-192 (unsupported) + ML-KEM-768, responder supports build set
        let init_with_hqc = MultiSelectPolicy::new(
            vec![KemAlg::X25519, KemAlg::MlKem768, KemAlg::Hqc192],
            vec![SigAlg::Ed25519, SigAlg::MlDsa65],
            vec![AeadAlg::XChaCha20Poly1305, AeadAlg::Aes256Gcm],
            vec![KdfAlg::HkdfBlake3],
        )
        .ok();
        assert!(init_with_hqc.is_some());
        let Some(init_with_hqc) = init_with_hqc else {
            return;
        };

        let alice_caps = PeerCapabilities {
            preferred: init_with_hqc,
            supported_kems: vec![KemAlg::X25519, KemAlg::MlKem768, KemAlg::Hqc192],
            supported_sigs: vec![SigAlg::Ed25519, SigAlg::MlDsa65],
            supported_aeads: vec![AeadAlg::XChaCha20Poly1305, AeadAlg::Aes256Gcm],
            supported_kdfs: vec![KdfAlg::HkdfBlake3],
            require_pqc_floor: true,
        };
        let bob_caps = PeerCapabilities::default_for_build(het.clone(), true);
        let outcome = negotiate_multi_select_policy(&alice_caps, &bob_caps).ok();
        assert!(matches!(outcome, Some(NegotiationOutcome::Locked(_))));
        if let Some(NegotiationOutcome::Locked(locked)) = outcome {
            assert!(!locked.kem_algs.contains(&KemAlg::Hqc192));
            assert!(locked.kem_algs.contains(&KemAlg::MlKem768));
            assert!(locked.has_pqc_kem() && locked.has_pqc_sig());
        }

        // Classical-only against PQC floor -> RequiresFloorException
        let classical_caps = PeerCapabilities {
            preferred: classical.clone(),
            supported_kems: vec![KemAlg::X25519],
            supported_sigs: vec![SigAlg::Ed25519],
            supported_aeads: vec![AeadAlg::ChaCha20Poly1305],
            supported_kdfs: vec![KdfAlg::HkdfBlake3],
            require_pqc_floor: false,
        };
        let floor_res = negotiate_multi_select_policy(&classical_caps, &bob_caps).ok();
        assert!(matches!(
            floor_res,
            Some(NegotiationOutcome::RequiresFloorException { .. })
        ));

        // 2. Full componentized KeyPool handshake (3-KEM + 3-SIG + 3-AEAD + 3-KDF) + interleaved ratchet
        let alice_pool = ComponentKeyPool::generate_full_for_build("alice-dev", het.clone(), true).ok();
        let bob_pool = ComponentKeyPool::generate_full_for_build("bob-dev", het.clone(), true).ok();
        assert!(alice_pool.is_some() && bob_pool.is_some());
        let (Some(mut alice_pool), Some(mut bob_pool)) = (alice_pool, bob_pool) else {
            return;
        };

        let alice_pub = alice_pool.export_public();
        let bob_pub = bob_pool.export_public();

        let init = alice_pool
            .initiate_multi_pqxdh(&het, &bob_pub, b"hello heterogeneous world!", b"conv-het")
            .ok();
        assert!(init.is_some());
        let Some((mut alice_sess, init_msg)) = init else {
            return;
        };
        let resp = bob_pool.respond_multi_pqxdh(&init_msg, b"conv-het").ok();
        assert!(resp.is_some());
        let Some((mut bob_sess, first_pt)) = resp else {
            return;
        };
        assert_eq!(first_pt, b"hello heterogeneous world!");

        // Send 9 messages to trigger multiple interleaved KEM rotation steps across X25519/ML-KEM-768/ML-KEM-1024
        let mut saw_rotation = 0usize;
        for i in 0..9u32 {
            let msg = format!("hetero-msg-{i}");
            let pkt = alice_sess.encrypt(msg.as_bytes(), b"conv-het").ok();
            assert!(pkt.is_some());
            if let Some(pkt) = pkt {
                if pkt.ratchet_kem_ct.is_some() {
                    saw_rotation += 1;
                }
                let dec = bob_sess.decrypt(&pkt, b"conv-het").ok();
                assert_eq!(dec.as_deref(), Some(msg.as_bytes()));
                assert!(matches!(
                    bob_sess.decrypt(&pkt, b"conv-het"),
                    Err(crate::CryptoError::ReplayDetected)
                ));
            }
        }
        assert!(saw_rotation >= 2, "expected interleaved KEM rotations");

        // 3. Anti-downgrade gate: Het -> Classical without dual ALL-MUST-PASS signatures MUST fail
        let a_sig_pks = alice_pub
            .assemble_for_policy(&het)
            .map(|a| a.sig_pks)
            .unwrap_or_default();
        let b_sig_pks = bob_pub
            .assemble_for_policy(&het)
            .map(|a| a.sig_pks)
            .unwrap_or_default();

        assert!(alice_sess
            .apply_policy_change(classical.clone(), &a_sig_pks, &b_sig_pks, None, None)
            .is_err());

        // With dual ALL-MUST-PASS signatures under OLD policy (het) -> succeeds & continues messaging!
        let a_sig = alice_pool
            .sign_transcript(&het, b"ECHO-v2.1-POLICY-CHANGE", &classical.policy_hash)
            .ok();
        let b_sig = bob_pool
            .sign_transcript(&het, b"ECHO-v2.1-POLICY-CHANGE", &classical.policy_hash)
            .ok();
        assert!(a_sig.is_some() && b_sig.is_some());
        if let (Some(a_sig), Some(b_sig)) = (a_sig, b_sig) {
            assert!(alice_sess
                .apply_policy_change(
                    classical.clone(),
                    &a_sig_pks,
                    &b_sig_pks,
                    Some(&a_sig),
                    Some(&b_sig)
                )
                .is_ok());
            assert!(bob_sess
                .apply_policy_change(
                    classical,
                    &b_sig_pks,
                    &a_sig_pks,
                    Some(&b_sig),
                    Some(&a_sig)
                )
                .is_ok());
            let after_pkt = alice_sess.encrypt(b"after renegotiation", b"conv-het").ok();
            assert!(after_pkt.is_some());
            if let Some(pkt) = after_pkt {
                let dec = bob_sess.decrypt(&pkt, b"conv-het").ok();
                assert_eq!(dec.as_deref(), Some(b"after renegotiation".as_slice()));
            }
        }
    }

    #[test]
    fn wp12a_keypool_reseal_unique_nonces_and_enclave_munlock_no_leak() {
        use crate::enclave::{LockedSecretBuf, SecretBytes32};
        use crate::keypool::ComponentKeyPool;
        use crate::multi_select::{MultiSelectPolicy, PolicyTemplate};

        // 1. Repeated seal_to_bytes under the SAME wrap_key must yield distinct ciphertexts (no nonce reuse).
        let policy = MultiSelectPolicy::from_template(PolicyTemplate::Balanced).ok();
        assert!(policy.is_some());
        let Some(policy) = policy else { return };
        let pool = ComponentKeyPool::generate_full_for_build("dev-a", policy, true).ok();
        assert!(pool.is_some());
        let Some(pool) = pool else { return };
        let wrap = SecretBytes32([0x5Au8; 32]);
        let s1 = pool.seal_to_bytes(&wrap).ok();
        let s2 = pool.seal_to_bytes(&wrap).ok();
        assert!(s1.is_some() && s2.is_some());
        if let (Some(s1), Some(s2)) = (s1, s2) {
            assert_eq!(&s1[..4], b"EKP2");
            assert_ne!(s1, s2, "re-sealing keypool must use fresh random salt/nonce");
            assert!(ComponentKeyPool::open_from_bytes(&s1, &wrap).is_ok());
            assert!(ComponentKeyPool::open_from_bytes(&s2, &wrap).is_ok());
        }

        // 2. Allocating and dropping many LockedSecretBuf instances must munlock/munmap cleanly.
        for i in 0..256u16 {
            let buf = LockedSecretBuf::new(vec![(i & 0xFF) as u8; 1024]);
            assert_eq!(buf.as_slice().len(), 1024);
        }
    }

    #[test]
    fn wp12a_ratchet_rejects_forged_packet_without_corrupting_state_and_binds_headers() {
        let suite = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced).ok();
        assert!(suite.is_some());
        let Some(suite) = suite else { return };
        let pair = generate_prekey_bundle(suite).ok();
        assert!(pair.is_some());
        let Some((bob_bundle, bob_secrets)) = pair else { return };

        let init = SpqrSession::initiate_pqxdh(&bob_bundle, b"hello", b"conv-1").ok();
        assert!(init.is_some());
        let Some((mut alice, init_msg)) = init else { return };
        let resp = SpqrSession::respond_pqxdh(&bob_secrets, &init_msg, b"conv-1").ok();
        assert!(resp.is_some());
        let Some((mut bob, pt0)) = resp else { return };
        assert_eq!(pt0, b"hello");

        // Send a legitimate packet from Alice, then tamper with `next_pq_pk` / `dh_pub` / ciphertext
        let valid_pkt = alice.encrypt(b"secret-2", b"conv-1").ok();
        assert!(valid_pkt.is_some());
        let Some(valid_pkt) = valid_pkt else { return };

        let mut forged = valid_pkt.clone();
        forged.dh_pub = [0x11u8; 32];
        assert!(
            bob.decrypt(&forged, b"conv-1").is_err(),
            "forged packet must fail AEAD"
        );
        // Session state must remain intact so the real packet still decrypts cleanly!
        let dec = bob.decrypt(&valid_pkt, b"conv-1").ok();
        assert_eq!(dec.as_deref(), Some(b"secret-2".as_slice()));

        // Low-order X25519 key must be rejected by combiner
        let mut bad_pk = bob_bundle.signed_prekey_pk.clone();
        bad_pk.classical_pk = [0u8; 32];
        assert!(hybrid_kem_encaps(&suite, &bad_pk).is_err());

        // Vault backup Argon2id parameter DoS bounds must be enforced
        let mnemonic = generate_recovery_mnemonic_24().ok();
        assert!(mnemonic.is_some());
        let Some(mnemonic) = mnemonic else { return };
        assert!(seal_vault_backup_with_params("a@n", b"pw", &mnemonic, b"sk", 128, 1, 1).is_err());
        assert!(seal_vault_backup_with_params("a@n", b"pw", &mnemonic, b"sk", u32::MAX, 1, 1).is_err());
    }
}
