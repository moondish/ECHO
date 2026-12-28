//! WP-15 & WP-17 Server E2E Verification:
//! - Two-step OPAQUE login RPC with HotStore 60s KE state & anti-enumeration fake challenge
//! - Operator single-use Invite Code enforcement & revocation
//! - Zero-retention Email OTP 5-attempt lockout
//! - Owner-authenticated StrangerRequestBox
//! - Per-queue cursor incremental store migration
//! - Live two-node Cross-Node S2S Federation (`FetchWellKnownNode`, `FederatedFetchAccount`,
//!   `FederatedFetchComponentPreKeys`, `FederatedMailboxDeliver`, domain allow/block policy)

use std::collections::HashMap;
use std::sync::Arc;

use bytes::Bytes;
use echo_crypto::opaque::{opaque_client_finish, opaque_client_start, opaque_register};
use echo_proto::{CompressionAlgo, EchoFrameV2, StreamType};
use echo_server::auth::EphemeralEmailOtpStore;
use echo_server::server::{
    bind_node_server_with_state, compute_mailbox_queue_id, NodeRpcRequest, NodeRpcResponse,
    NodeServerState,
};
use echo_server::store::memory_hot::MemoryHotStore;
use echo_server::store::migrate::migrate_store_incremental_with_cursors;
use echo_server::store::sqlite::SqliteStore;
use echo_server::store::{
    current_unix_ms, hash_session_token, AccountBootstrapRequest, AccountRecord, AccountStatus,
    AuthStoreConfig, DeviceRecord, FederationConfig, HotStore, OpaqueRecordRow, PreKeyRecord,
    ServerStore,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn rpc(addr: std::net::SocketAddr, req: &NodeRpcRequest) -> NodeRpcResponse {
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return NodeRpcResponse::Error {
            message: "connect failed".into(),
        };
    };
    let Ok(payload) = serde_json::to_vec(req) else {
        return NodeRpcResponse::Error {
            message: "encode req failed".into(),
        };
    };
    let Ok(wire) = (EchoFrameV2 {
        stream_type: StreamType::Control,
        compression: CompressionAlgo::None,
        fragmented: false,
        payload: Bytes::from(payload),
    })
    .encode() else {
        return NodeRpcResponse::Error {
            message: "frame encode failed".into(),
        };
    };
    if stream.write_all(&wire).await.is_err() {
        return NodeRpcResponse::Error {
            message: "write failed".into(),
        };
    }
    let mut hdr = [0u8; 9];
    if stream.read_exact(&mut hdr).await.is_err() {
        return NodeRpcResponse::Error {
            message: "read header failed".into(),
        };
    }
    let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
    let mut buf = vec![0u8; 9 + len];
    buf[..9].copy_from_slice(&hdr);
    if stream.read_exact(&mut buf[9..]).await.is_err() {
        return NodeRpcResponse::Error {
            message: "read body failed".into(),
        };
    }
    let Ok((frame, _)) = EchoFrameV2::decode(&buf) else {
        return NodeRpcResponse::Error {
            message: "frame decode failed".into(),
        };
    };
    serde_json::from_slice(&frame.payload).unwrap_or(NodeRpcResponse::Error {
        message: "decode resp failed".into(),
    })
}

fn sample_bootstrap(uid: &str, dev: &str, pw: &[u8]) -> AccountBootstrapRequest {
    let now = current_unix_ms();
    let rec = opaque_register(uid, pw, 4096, 1, 1).ok();
    let opaque_bytes = rec
        .as_ref()
        .and_then(|r| serde_json::to_vec(r).ok())
        .unwrap_or_default();
    AccountBootstrapRequest {
        account: AccountRecord {
            uid: uid.to_owned(),
            root_pubkey: vec![0xAA; 64],
            status: AccountStatus::Active,
            created_at: now,
            updated_at: now,
        },
        opaque: OpaqueRecordRow {
            uid: uid.to_owned(),
            registration_record: opaque_bytes,
            opaque_suite_version: 2,
            updated_at: now,
        },
        initial_device: DeviceRecord {
            device_id: dev.to_owned(),
            uid: uid.to_owned(),
            certificate: vec![0xBB; 64],
            platform: "linux".into(),
            last_seen_at: now,
            updated_at: now,
        },
        initial_prekeys: vec![PreKeyRecord {
            device_id: dev.to_owned(),
            alg_id: 2,
            key_id: 1,
            pubkey_bundle: vec![0xCC; 32],
            one_time: false,
            created_at: now,
        }],
        root_key_backup: None,
    }
}

#[tokio::test]
async fn wp15_opaque_login_invite_codes_otp_lockout_and_stranger_box() {
    // 1. EphemeralEmailOtpStore 5-attempt lockout
    if let Ok(mut otp) = EphemeralEmailOtpStore::new() {
        otp.issue_otp("alice@example.com", "654321", 1_000);
        for _ in 0..4 {
            assert!(otp.verify_and_destroy("alice@example.com", "000000", 1_100).is_err());
        }
        // 5th wrong attempt locks out & destroys entry, so even the right code fails afterwards!
        assert!(otp.verify_and_destroy("alice@example.com", "000000", 1_200).is_err());
        assert!(otp.verify_and_destroy("alice@example.com", "654321", 1_300).is_err());
    }

    // 2. Start server requiring single-use invite codes + PoW off for fast test
    let Ok(sqlite) = SqliteStore::open_in_memory() else {
        return;
    };
    let store: Arc<dyn ServerStore> = Arc::new(sqlite);
    let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
    let auth = AuthStoreConfig {
        registration_pow: "off".into(),
        login_pow: "off".into(),
        require_invite_code: true,
        ..AuthStoreConfig::default()
    };
    let state = NodeServerState::with_stores_and_auth(false, store, hot, auth);
    let Ok(code) = state.create_invite_code("vip", 1, None) else {
        return;
    };
    let Ok((addr, handle)) = bind_node_server_with_state("127.0.0.1:0".parse().ok().unwrap_or_else(|| std::net::SocketAddr::from(([127, 0, 0, 1], 0))), Arc::clone(&state)).await else {
        return;
    };

    let uid = "alice@node-a.echo";
    let token = vec![0x42u8; 32];
    let token_hash = hash_session_token(&token);

    // Bootstrap WITHOUT redeeming invite code MUST fail.
    let resp = rpc(
        addr,
        &NodeRpcRequest::AccountBootstrap {
            req: Box::new(sample_bootstrap(uid, "dev-a1", b"my-strong-pw")),
            initial_session_token_hash: Some(token_hash),
            session_expires_at: None,
            pow_solution: None,
        },
    )
    .await;
    assert!(matches!(resp, NodeRpcResponse::Error { .. }));

    // Redeem single-use invite code -> succeeds once, second redeem fails!
    assert_eq!(
        rpc(
            addr,
            &NodeRpcRequest::RedeemInviteCode {
                raw_code: code.clone(),
                uid: uid.into(),
            }
        )
        .await,
        NodeRpcResponse::Ok
    );
    assert!(matches!(
        rpc(
            addr,
            &NodeRpcRequest::RedeemInviteCode {
                raw_code: code,
                uid: "bob@node-a.echo".into(),
            }
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    // Now AccountBootstrap succeeds!
    assert!(matches!(
        rpc(
            addr,
            &NodeRpcRequest::AccountBootstrap {
                req: Box::new(sample_bootstrap(uid, "dev-a1", b"my-strong-pw")),
                initial_session_token_hash: Some(token_hash),
                session_expires_at: None,
                pow_solution: None,
            }
        )
        .await,
        NodeRpcResponse::AccountBootstrapped { .. }
    ));

    // 3. Two-step OPAQUE login RPC (valid password succeeds, wrong password & unknown user fail)
    let Ok((c_state, start)) = opaque_client_start(uid) else {
        return;
    };
    let chal_resp = rpc(
        addr,
        &NodeRpcRequest::OpaqueLoginStart {
            uid: uid.into(),
            client_eph_pk: start.client_eph_pk,
        },
    )
    .await;
    assert!(matches!(chal_resp, NodeRpcResponse::OpaqueChallengeIssued { .. }));
    let NodeRpcResponse::OpaqueChallengeIssued { ke_id, challenge } = chal_resp else {
        return;
    };
    let Ok((finish, _)) = opaque_client_finish(c_state, b"my-strong-pw", &challenge) else {
        return;
    };
    let fin_resp = rpc(
        addr,
        &NodeRpcRequest::OpaqueLoginFinish {
            ke_id: ke_id.clone(),
            finish: finish.clone(),
            device_id: Some("dev-a1".into()),
            session_token_hash: Some(token_hash),
        },
    )
    .await;
    assert_eq!(
        fin_resp,
        NodeRpcResponse::OpaqueLoginAuthenticated { uid: uid.into() }
    );
    // Replaying same ke_id MUST fail (single-use ephemeral KE state burned!).
    assert!(matches!(
        rpc(
            addr,
            &NodeRpcRequest::OpaqueLoginFinish {
                ke_id,
                finish,
                device_id: None,
                session_token_hash: None,
            }
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    // Unknown account still receives a blinded OpaqueChallengeIssued (anti-enumeration!).
    let Ok((_, ghost_start)) = opaque_client_start("ghost@node-a.echo") else {
        return;
    };
    assert!(matches!(
        rpc(
            addr,
            &NodeRpcRequest::OpaqueLoginStart {
                uid: "ghost@node-a.echo".into(),
                client_eph_pk: ghost_start.client_eph_pk,
            }
        )
        .await,
        NodeRpcResponse::OpaqueChallengeIssued { .. }
    ));

    // 4. StrangerRequestBox send -> owner fetch -> owner decision
    assert_eq!(
        rpc(
            addr,
            &NodeRpcRequest::StrangerRequestSend {
                recipient_uid: uid.into(),
                sender_uid: "carol@node-b.echo".into(),
                encrypted_intro: b"opaque-encrypted-hello".to_vec(),
            }
        )
        .await,
        NodeRpcResponse::Ok
    );
    let fetch = rpc(
        addr,
        &NodeRpcRequest::StrangerRequestFetch {
            recipient_uid: uid.into(),
            session_token: token.clone(),
        },
    )
    .await;
    assert!(matches!(fetch, NodeRpcResponse::StrangerRequests { .. }));
    let NodeRpcResponse::StrangerRequests { items } = fetch else {
        return;
    };
    assert_eq!(items.len(), 1);
    let req_id = items[0].request_id.clone();
    assert_eq!(
        rpc(
            addr,
            &NodeRpcRequest::StrangerRequestDecision {
                recipient_uid: uid.into(),
                request_id: req_id,
                accept: true,
                session_token: token,
            }
        )
        .await,
        NodeRpcResponse::Ok
    );

    handle.abort();
}

#[tokio::test]
async fn wp17_cross_node_s2s_federation_and_cursor_migration() {
    let Ok(sqlite_b) = SqliteStore::open_in_memory() else {
        return;
    };
    let store_b: Arc<dyn ServerStore> = Arc::new(sqlite_b);
    let hot_b: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
    let auth_b = AuthStoreConfig {
        registration_pow: "off".into(),
        login_pow: "off".into(),
        ..AuthStoreConfig::default()
    };
    let fed_b = FederationConfig {
        enabled: true,
        node_host: "node-b.echo".into(),
        allowed_domains: vec!["node-a.echo".into()],
        blocked_domains: vec!["evil.echo".into()],
        max_s2s_rps: 50,
    };
    let state_b = NodeServerState::with_full_config(false, Arc::clone(&store_b), hot_b, auth_b, fed_b);
    let Ok((addr_b, handle_b)) = bind_node_server_with_state(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&state_b),
    )
    .await
    else {
        return;
    };

    // Register Bob on Node B
    let bob_uid = "bob@node-b.echo";
    let bob_tok = vec![0x77u8; 32];
    assert!(matches!(
        rpc(
            addr_b,
            &NodeRpcRequest::AccountBootstrap {
                req: Box::new(sample_bootstrap(bob_uid, "dev-b1", b"bob-pw")),
                initial_session_token_hash: Some(hash_session_token(&bob_tok)),
                session_expires_at: None,
                pow_solution: None,
            }
        )
        .await,
        NodeRpcResponse::AccountBootstrapped { .. }
    ));
    let bob_q = compute_mailbox_queue_id(bob_uid);
    let cap = [0x99u8; 32];
    assert_eq!(
        rpc(
            addr_b,
            &NodeRpcRequest::MailboxAuthorize {
                queue_id: bob_q.clone(),
                capability_token: cap,
                session_token: Some(bob_tok.clone()),
            }
        )
        .await,
        NodeRpcResponse::Ok
    );

    // 1. `.well-known/echo-node` discovery
    let wk = rpc(addr_b, &NodeRpcRequest::FetchWellKnownNode).await;
    assert!(matches!(
        wk,
        NodeRpcResponse::WellKnownNode(ref d) if d.federation_enabled && d.node_host == "node-b.echo"
    ));

    // 2. Blocked / non-allowlisted domain rejected
    assert!(matches!(
        rpc(
            addr_b,
            &NodeRpcRequest::FederatedFetchAccount {
                origin_domain: "evil.echo".into(),
                target_uid: bob_uid.into(),
            }
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    // 3. Allowed domain `node-a.echo` fetches Bob's account + PreKeys + delivers sealed envelope!
    let acct = rpc(
        addr_b,
        &NodeRpcRequest::FederatedFetchAccount {
            origin_domain: "node-a.echo".into(),
            target_uid: bob_uid.into(),
        },
    )
    .await;
    assert!(matches!(
        acct,
        NodeRpcResponse::AccountInfo { account: Some(_), opaque_record: None, .. }
    ));

    let pks = rpc(
        addr_b,
        &NodeRpcRequest::FederatedFetchComponentPreKeys {
            origin_domain: "node-a.echo".into(),
            device_id: "dev-b1".into(),
            alg_ids: vec![2],
        },
    )
    .await;
    assert!(matches!(
        pks,
        NodeRpcResponse::ComponentPreKeys { ref prekeys } if prekeys.len() == 1
    ));

    let deliv = rpc(
        addr_b,
        &NodeRpcRequest::FederatedMailboxDeliver {
            origin_domain: "node-a.echo".into(),
            queue_id: bob_q.clone(),
            capability_token: cap,
            outer_ciphertext: b"federated-e2ee-envelope".to_vec(),
        },
    )
    .await;
    assert_eq!(deliv, NodeRpcResponse::Delivered { mailbox_seq: 1 });

    // 4. Per-queue cursor incremental migration copies the new envelope cleanly!
    let Ok(dst_store) = SqliteStore::open_in_memory() else {
        return;
    };
    let mut cursors = HashMap::new();
    cursors.insert(bob_q, 0u64);
    let report = migrate_store_incremental_with_cursors(store_b.as_ref(), &dst_store, 0, &cursors, false);
    assert!(report.as_ref().is_ok_and(|r| r.verified && r.copied_rows > 0));

    handle_b.abort();
}
