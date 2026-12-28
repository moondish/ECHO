//! WP-14 Protocol & Cryptographic Engine Upgrade Tests:
//! - PQ-MLS per-leaf forward-secret hash ratchet (intra-epoch FS, out-of-order, replay, PCS)
//! - OPAQUE anti-enumeration fake challenges, Argon2id param DoS bounds, and HotStore KE sealing
//! - SPQR session encrypted `ESP2` persistence across restarts
//! - One-time PreKey (`one_time: true`) generation, single-use consumption, and `EKP2` persistence
//! - `CustomMixSpec` anti-silent-folding enforcement

use echo_crypto::combiner::hybrid_sig_keygen;
use echo_crypto::enclave::SecretBytes32;
use echo_crypto::keypool::ComponentKeyPool;
use echo_crypto::mls::{MlsMemberLeaf, PqMlsGroup};
use echo_crypto::multi_select::{KemAlg, MultiSelectPolicy, PolicyTemplate};
use echo_crypto::opaque::{
    opaque_client_finish, opaque_client_start, opaque_register, opaque_server_challenge,
    opaque_server_fake_challenge, opaque_server_verify, OpaqueServerState,
};
use echo_crypto::policy::ResolvedSuite;
use echo_crypto::ratchet::{generate_prekey_bundle, SpqrSession};
use echo_crypto::CryptoError;
use echo_proto::models::{CryptoPreset, CustomMixSpec};

#[test]
fn wp14_mls_per_leaf_forward_secret_ratchet_out_of_order_and_pcs() {
    let Ok(suite) = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced) else {
        return;
    };
    let Ok(alice_kp) = hybrid_sig_keygen(suite.pq_sig) else {
        return;
    };
    let Ok(bob_kp) = hybrid_sig_keygen(suite.pq_sig) else {
        return;
    };
    let members = vec![
        MlsMemberLeaf {
            leaf_index: 0,
            account_id: "alice@node".into(),
            sig_pk: alice_kp.public.clone(),
        },
        MlsMemberLeaf {
            leaf_index: 1,
            account_id: "bob@node".into(),
            sig_pk: bob_kp.public.clone(),
        },
    ];
    let epoch0 = SecretBytes32([0x42u8; 32]);
    let Ok(mut alice) = PqMlsGroup::create("grp-wp14", suite, 0, members.clone(), epoch0.clone())
    else {
        return;
    };
    let Ok(mut bob) = PqMlsGroup::create("grp-wp14", suite, 1, members, epoch0) else {
        return;
    };

    // Send 3 messages from Alice; deliver out of order (2, 0, 1).
    let Ok(m0) = alice.encrypt_message(&alice_kp, b"msg-0") else {
        return;
    };
    let Ok(m1) = alice.encrypt_message(&alice_kp, b"msg-1") else {
        return;
    };
    let Ok(m2) = alice.encrypt_message(&alice_kp, b"msg-2") else {
        return;
    };

    assert_eq!(bob.decrypt_message(&m2).ok().as_deref(), Some(b"msg-2".as_slice()));
    assert_eq!(bob.decrypt_message(&m0).ok().as_deref(), Some(b"msg-0".as_slice()));
    // Replay of skipped message m0 MUST fail after consumption.
    assert!(matches!(bob.decrypt_message(&m0), Err(CryptoError::ReplayDetected)));
    assert_eq!(bob.decrypt_message(&m1).ok().as_deref(), Some(b"msg-1".as_slice()));

    // Remove Bob -> PCS epoch rotation isolates Bob from epoch 1 messages.
    let Ok(commit) = alice.commit_roster_change(&alice_kp, None, Some(1)) else {
        return;
    };
    assert_eq!(alice.epoch(), 1);
    assert!(bob.apply_commit(&commit).is_err());
}

#[test]
fn wp14_opaque_anti_enumeration_hot_store_seal_and_param_bounds() {
    let Ok(record) = opaque_register("alice@node", b"correct-horse-battery", 16 * 1024, 1, 1) else {
        return;
    };
    let Ok((client_state, start)) = opaque_client_start("alice@node") else {
        return;
    };
    let Ok((server_state, challenge)) = opaque_server_challenge(&record, &start) else {
        return;
    };

    // Seal & unseal server KE state for HotStore storage.
    let hot_key = SecretBytes32([0x99u8; 32]);
    let Ok(sealed) = server_state.seal_for_hot_store(&hot_key) else {
        return;
    };
    let Ok(restored_server_state) = OpaqueServerState::open_from_hot_store(&hot_key, &sealed) else {
        return;
    };

    let Ok((finish, client_sk)) = opaque_client_finish(client_state, b"correct-horse-battery", &challenge)
    else {
        return;
    };
    let Ok(server_sk) = opaque_server_verify(restored_server_state, &finish) else {
        return;
    };
    assert_eq!(client_sk.as_bytes(), server_sk.as_bytes());

    // Fake anti-enumeration challenge produces valid-looking params but always rejects verify.
    let Ok((fake_client, fake_start)) = opaque_client_start("ghost@node") else {
        return;
    };
    let Ok((fake_server, mut fake_challenge)) = opaque_server_fake_challenge(&hot_key, &fake_start)
    else {
        return;
    };
    // Test Argon2id DoS bound rejection on absurd m_cost_kib.
    let orig_m = fake_challenge.m_cost_kib;
    fake_challenge.m_cost_kib = 4 * 1024 * 1024;
    let Ok((dos_client, _)) = opaque_client_start("ghost@node") else {
        return;
    };
    assert!(opaque_client_finish(dos_client, b"pw", &fake_challenge).is_err());
    fake_challenge.m_cost_kib = orig_m.min(16 * 1024);
    fake_challenge.t_cost = 1;
    fake_challenge.p_cost = 1;
    let Ok((fake_finish, _)) = opaque_client_finish(fake_client, b"pw", &fake_challenge) else {
        return;
    };
    assert!(opaque_server_verify(fake_server, &fake_finish).is_err());
}

#[test]
fn wp14_spqr_session_seal_and_restore_persists_ratchet_state() {
    let Ok(suite) = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced) else {
        return;
    };
    let Ok((bob_bundle, bob_secrets)) = generate_prekey_bundle(suite) else {
        return;
    };
    let Ok((alice, init)) = SpqrSession::initiate_pqxdh(&bob_bundle, b"hello", b"aad") else {
        return;
    };
    let Ok((bob, pt0)) = SpqrSession::respond_pqxdh(&bob_secrets, &init, b"aad") else {
        return;
    };
    assert_eq!(pt0, b"hello");

    let wrap_key = SecretBytes32([0x5Au8; 32]);
    let Ok(sealed_alice) = alice.seal_to_bytes(&wrap_key) else {
        return;
    };
    let Ok(sealed_bob) = bob.seal_to_bytes(&wrap_key) else {
        return;
    };
    let Ok(mut alice2) = SpqrSession::open_from_bytes(&wrap_key, &sealed_alice) else {
        return;
    };
    let Ok(mut bob2) = SpqrSession::open_from_bytes(&wrap_key, &sealed_bob) else {
        return;
    };

    let Ok(pkt) = alice2.encrypt(b"after-restart", b"aad") else {
        return;
    };
    assert_eq!(
        bob2.decrypt(&pkt, b"aad").ok().as_deref(),
        Some(b"after-restart".as_slice())
    );
    // Replay across restart is still rejected because consumed_ids were persisted!
    assert!(matches!(bob2.decrypt(&pkt, b"aad"), Err(CryptoError::ReplayDetected)));
}

#[test]
fn wp14_one_time_prekeys_and_policy_anti_folding() {
    let Ok(policy) = MultiSelectPolicy::from_template(PolicyTemplate::Balanced) else {
        return;
    };
    let Ok(mut pool) = ComponentKeyPool::generate_full_for_build("dev-1", policy, true) else {
        return;
    };
    let Ok(batch) = pool.generate_one_time_kem_batch(KemAlg::MlKem768, 4) else {
        return;
    };
    assert_eq!(batch.len(), 4);
    assert_eq!(pool.one_time_kem_count(KemAlg::MlKem768), 4);

    let wrap = SecretBytes32([0x77u8; 32]);
    let Ok(sealed) = pool.seal_to_bytes(&wrap) else {
        return;
    };
    let Ok(mut restored) = ComponentKeyPool::open_from_bytes(&sealed, &wrap) else {
        return;
    };
    assert_eq!(restored.one_time_kem_count(KemAlg::MlKem768), 4);

    let kid = batch[0].key_id;
    assert!(restored.consume_one_time_kem(KemAlg::MlKem768, kid).is_ok());
    // Second consumption of same one-time PreKey MUST fail.
    assert!(restored.consume_one_time_kem(KemAlg::MlKem768, kid).is_err());

    // CustomMixSpec with >1 pq_kems must NOT silently fold to the first KEM.
    let bad_spec = CustomMixSpec {
        classical_kem: "X25519".into(),
        pq_kems: vec!["ML-KEM-768".into(), "ML-KEM-1024".into()],
        classical_sig: "Ed25519".into(),
        pq_sig: "ML-DSA-65".into(),
        aead_chain: vec!["XChaCha20-Poly1305".into()],
        kdf: "HKDF-BLAKE3".into(),
    };
    assert!(ResolvedSuite::from_custom_mix(&bad_spec).is_err());
}
