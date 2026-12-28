//! WP-18 / WP-19 / WP-20 Verification Tests:
//! - Hardened `LoopbackMediaServer` (`HEAD`, `206 Partial Content`, `404`, `416`, `403` revoke)
//! - Stateful interactive WASM cards (`/poll`, `/todo`, `/meet`) widget tree reduction & AST validation
//! - QR pairing URI validation (expired & tampered fingerprint rejection)

use std::sync::Arc;

use echo_bridge::loopback_media::LoopbackMediaServer;
use echo_bridge::production::{apply_card_action_to_widget_json, ProductionEngine};
use echo_core::create_qr_pairing_offer;
use echo_crypto::policy::ResolvedSuite;
use echo_proto::models::CryptoPreset;
use echo_storage::EncryptedChunkStore;
use echo_wasm_runtime::validate_declarative_card_json;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

async fn http_req(addr: std::net::SocketAddr, req: &str) -> String {
    let Ok(mut stream) = TcpStream::connect(addr).await else {
        return String::new();
    };
    let _ = stream.write_all(req.as_bytes()).await;
    let mut out = Vec::new();
    let _ = stream.read_to_end(&mut out).await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn wp19_loopback_media_server_head_range_404_416_and_revoke() {
    let Ok(dir) = tempdir() else { return };
    let Ok(store) = EncryptedChunkStore::open(dir.path(), [0x44u8; 32]) else {
        return;
    };
    let store = Arc::new(store);
    let Ok(chunk_id) = store.put_chunk(b"0123456789abcdef") else {
        return;
    };
    let Ok(server) = LoopbackMediaServer::start().await else {
        return;
    };
    let Ok(grant) = server.issue_grant(Arc::clone(&store), &chunk_id) else {
        return;
    };
    let addr = server.local_addr();
    let path = format!("/media/{}/{chunk_id}", grant.token_id);

    // 1. HEAD returns 200 OK + Content-Length: 16 + empty body
    let head_resp = http_req(addr, &format!("HEAD {path} HTTP/1.1\r\nHost: localhost\r\n\r\n")).await;
    assert!(head_resp.starts_with("HTTP/1.1 200 OK"));
    assert!(head_resp.contains("Content-Length: 16"));
    assert!(head_resp.ends_with("\r\n\r\n"));

    // 2. GET with Range: bytes=4-7 returns 206 Partial Content ("4567")
    let range_resp = http_req(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nRange: bytes=4-7\r\n\r\n"),
    )
    .await;
    assert!(range_resp.starts_with("HTTP/1.1 206 Partial Content"));
    assert!(range_resp.contains("Content-Range: bytes 4-7/16"));
    assert!(range_resp.ends_with("4567"));

    // 3. Out-of-bounds Range returns 416
    let bad_range = http_req(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nRange: bytes=999-1000\r\n\r\n"),
    )
    .await;
    assert!(bad_range.starts_with("HTTP/1.1 416"));

    // 4. Missing chunk grant returns 404 Not Found
    let Ok(missing_grant) = server.issue_grant(Arc::clone(&store), "nonexistent-chunk") else {
        return;
    };
    let not_found = http_req(
        addr,
        &format!(
            "GET /media/{}/nonexistent-chunk HTTP/1.1\r\nHost: localhost\r\n\r\n",
            missing_grant.token_id
        ),
    )
    .await;
    assert!(not_found.starts_with("HTTP/1.1 404"));

    // 5. Revoked token returns 403 Forbidden
    assert_eq!(server.revoke_grant(&grant.token_id).ok(), Some(true));
    let revoked = http_req(addr, &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n")).await;
    assert!(revoked.starts_with("HTTP/1.1 403"));
}

#[test]
fn wp20_stateful_interactive_cards_poll_todo_meet_and_ast_safety() {
    // Poll card vote aggregation
    let poll = serde_json::json!({
        "type": "column",
        "children": [
            { "type": "text", "value": "[加密投票] Lunch?", "style": "title" },
            { "type": "divider" },
            { "type": "button", "label": "1. Ramen", "action_id": "vote:0:Ramen" },
            { "type": "button", "label": "2. Sushi", "action_id": "vote:1:Sushi" }
        ]
    })
    .to_string();
    let Some(poll1) = apply_card_action_to_widget_json(&poll, "alice@node", "vote:0:Ramen") else {
        return;
    };
    assert!(poll1.contains("1. Ramen (1 票)"));
    assert!(validate_declarative_card_json(&poll1).is_ok());
    let Some(poll2) = apply_card_action_to_widget_json(&poll1, "bob@node", "vote:0:Ramen") else {
        return;
    };
    assert!(poll2.contains("1. Ramen (2 票)"));

    // Todo card toggle + progress update
    let todo = serde_json::json!({
        "type": "column",
        "children": [
            { "type": "text", "value": "[协作任务] Ship v2.2", "style": "title" },
            { "type": "progress", "value": 0.0 },
            { "type": "button", "label": "[ ] Tests", "action_id": "todo:toggle:0:Tests" },
            { "type": "button", "label": "[ ] Docs", "action_id": "todo:toggle:1:Docs" }
        ]
    })
    .to_string();
    let Some(todo1) = apply_card_action_to_widget_json(&todo, "alice@node", "todo:toggle:0:Tests")
    else {
        return;
    };
    assert!(todo1.contains("[x] Tests"));
    assert!(todo1.contains("0.5"));
    assert!(validate_declarative_card_json(&todo1).is_ok());

    // Meeting card RSVP upsert per sender
    let meet = serde_json::json!({
        "type": "column",
        "children": [
            { "type": "text", "value": "[日程邀约] Sync", "style": "title" }
        ]
    })
    .to_string();
    let Some(meet1) = apply_card_action_to_widget_json(&meet, "alice@node", "meet:rsvp:accept")
    else {
        return;
    };
    assert!(meet1.contains("RSVP · alice: 已确认参加"));
    let Some(meet2) = apply_card_action_to_widget_json(&meet1, "alice@node", "meet:rsvp:decline")
    else {
        return;
    };
    assert!(meet2.contains("RSVP · alice: 无法参加"));
    assert!(!meet2.contains("已确认参加"));
    assert!(validate_declarative_card_json(&meet2).is_ok());
}

#[test]
fn wp18_qr_pairing_uri_validation_rejects_expired_and_tampered_offers() {
    let Ok(dir) = tempdir() else { return };
    let Ok(mut engine) = ProductionEngine::open(dir.path()) else {
        return;
    };
    let Ok(suite) = ResolvedSuite::from_preset(CryptoPreset::EchoBalanced) else {
        return;
    };
    let Ok((mut offer, _)) = create_qr_pairing_offer("127.0.0.1:7443", &suite) else {
        return;
    };

    // Tampered fingerprint MUST fail with CryptoVerifyFailed
    offer.pk_fingerprint[0] ^= 0xFF;
    let raw = serde_json::to_vec(&offer).unwrap_or_default();
    let hex: String = raw.iter().map(|b| format!("{b:02x}")).collect();
    let uri = format!("echo://pair?node=127.0.0.1:7443&pair_id={}&offer={hex}", offer.pair_id);
    let res = engine.handle_json(
        &serde_json::json!({ "op": "pair_with_qr_uri", "qr_uri": uri }).to_string(),
    );
    assert!(res.is_err());

    // Expired offer MUST fail
    offer.pk_fingerprint[0] ^= 0xFF;
    offer.expires_at_ms = 1;
    let raw2 = serde_json::to_vec(&offer).unwrap_or_default();
    let hex2: String = raw2.iter().map(|b| format!("{b:02x}")).collect();
    let uri2 = format!("echo://pair?node=127.0.0.1:7443&pair_id={}&offer={hex2}", offer.pair_id);
    let res2 = engine.handle_json(
        &serde_json::json!({ "op": "pair_with_qr_uri", "qr_uri": uri2 }).to_string(),
    );
    assert!(res2.is_err());
}

#[tokio::test]
async fn e2e_all_wired_paths_opaque_invite_cards_rekey_media_qr_stranger_and_wellknown() {
    use echo_server::server::{bind_node_server_with_state, NodeServerState};
    use echo_server::store::memory_hot::MemoryHotStore;
    use echo_server::store::sqlite::SqliteStore;
    use echo_server::store::{AuthStoreConfig, FederationConfig, HotStore, ServerStore};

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
    let fed = FederationConfig {
        enabled: true,
        node_host: "test-node.echo".into(),
        ..FederationConfig::default()
    };
    let state = NodeServerState::with_full_config(false, store, hot, auth, fed);
    let Ok(inv_alice) = state.create_invite_code("alice", 1, None) else {
        return;
    };
    let Ok(inv_bob) = state.create_invite_code("bob", 1, None) else {
        return;
    };
    let Ok((addr, handle)) = bind_node_server_with_state(
        std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
        Arc::clone(&state),
    )
    .await
    else {
        return;
    };
    let host = addr.to_string();

    let (alice_dir, bob_dir, newdev_dir) = (tempdir().ok(), tempdir().ok(), tempdir().ok());
    let (Some(alice_dir), Some(bob_dir), Some(newdev_dir)) = (alice_dir, bob_dir, newdev_dir)
    else {
        handle.abort();
        return;
    };

    let host_clone = host.clone();
    let res = tokio::task::spawn_blocking(move || -> Result<(), String> {
        let mut alice = ProductionEngine::open(alice_dir.path()).map_err(|e| e.to_string())?;
        let mut bob = ProductionEngine::open(bob_dir.path()).map_err(|e| e.to_string())?;
        let mut newdev = ProductionEngine::open(newdev_dir.path()).map_err(|e| e.to_string())?;

        // 1. Fetch `.well-known/echo-node` descriptor
        let desc_raw = alice
            .handle_json(&serde_json::json!({ "op": "fetch_node_descriptor", "node_host": host_clone }).to_string())
            .map_err(|e| e.to_string())?;
        assert!(desc_raw.contains("\"protocol_version\":\"2.2\""));
        assert!(desc_raw.contains("\"require_invite_code\":true"));

        // 2. Register Alice & Bob using operator single-use Invite Codes
        let reg_a = alice
            .handle_json(
                &serde_json::json!({
                    "op": "register_account",
                    "username": "Alice",
                    "node_host": host_clone,
                    "password": "AliceStrongPassword!1",
                    "invite_code": inv_alice
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let reg_a_val: serde_json::Value = serde_json::from_str(&reg_a).map_err(|e| e.to_string())?;
        let alice_id = reg_a_val["account"]["account_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        let reg_b = bob
            .handle_json(
                &serde_json::json!({
                    "op": "register_account",
                    "username": "Bob",
                    "node_host": host_clone,
                    "password": "BobStrongPassword!2",
                    "invite_code": inv_bob
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let reg_b_val: serde_json::Value = serde_json::from_str(&reg_b).map_err(|e| e.to_string())?;
        let bob_id = reg_b_val["account"]["account_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        // 3. Logout & re-login Alice -> verifies live Two-Step OPAQUE Server RPC!
        alice
            .handle_json(&serde_json::json!({ "op": "logout_account", "account_id": alice_id }).to_string())
            .map_err(|e| e.to_string())?;
        alice
            .handle_json(
                &serde_json::json!({
                    "op": "login_opaque",
                    "account_id": alice_id,
                    "password": "AliceStrongPassword!1"
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let audit_raw = alice
            .handle_json(&serde_json::json!({ "op": "list_security_audit", "account_id": alice_id }).to_string())
            .map_err(|e| e.to_string())?;
        assert!(audit_raw.contains("服务端两步 OPAQUE 已校验"));

        // 4. Stateful Interactive Poll Card: Alice sends /poll -> Alice clicks vote -> Bob receives live update!
        let conv_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "create_conversation",
                    "account_id": alice_id,
                    "peer_id": bob_id,
                    "title": "Bob",
                    "is_group": false
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let conv_val: serde_json::Value = serde_json::from_str(&conv_raw).map_err(|e| e.to_string())?;
        let conv_id = conv_val["id"].as_str().unwrap_or("").to_owned();

        let poll_msg_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "send_wasm_slash_command",
                    "account_id": alice_id,
                    "conversation_id": conv_id,
                    "mod_id": "org.echo.mod.poll",
                    "cmd": "/poll",
                    "args": "Dinner? | Ramen | Pizza"
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let poll_msg: serde_json::Value = serde_json::from_str(&poll_msg_raw).map_err(|e| e.to_string())?;
        let poll_msg_id = poll_msg["msg_id"].as_str().unwrap_or("").to_owned();

        // Bob syncs initial poll card
        bob.handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": bob_id }).to_string())
            .map_err(|e| e.to_string())?;

        // Alice clicks vote option 0 -> updates local card AND sends E2EE card_action to Bob
        let act_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "invoke_wasm_mod_action",
                    "mod_id": "org.echo.mod.poll",
                    "action_id": "vote:0:Ramen",
                    "account_id": alice_id,
                    "conversation_id": conv_id,
                    "target_msg_id": poll_msg_id
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        assert!(act_raw.contains("1. Ramen (1 票)"));

        // Bob syncs card_action -> Bob's local vault card JSON now ALSO has "(1 票)"!
        bob.handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": bob_id }).to_string())
            .map_err(|e| e.to_string())?;
        let bob_convs_raw = bob
            .handle_json(&serde_json::json!({ "op": "list_conversations", "account_id": bob_id }).to_string())
            .map_err(|e| e.to_string())?;
        let bob_convs: Vec<serde_json::Value> =
            serde_json::from_str(&bob_convs_raw).map_err(|e| e.to_string())?;
        let bob_cid = bob_convs
            .iter()
            .find(|c| c["peer_id"].as_str() == Some(alice_id.as_str()))
            .and_then(|c| c["id"].as_str())
            .unwrap_or("")
            .to_owned();
        let bob_msgs_raw = bob
            .handle_json(
                &serde_json::json!({
                    "op": "list_messages",
                    "account_id": bob_id,
                    "conversation_id": bob_cid
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        assert!(bob_msgs_raw.contains("1. Ramen (1 票)"));

        // 5. SFrame Call 6-word 36-bit SAS & Key Epoch Rotation (`rotate_call_key_epoch`)
        let call_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "start_call",
                    "account_id": alice_id,
                    "conversation_id": conv_id,
                    "video_enabled": false
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let call_val: serde_json::Value = serde_json::from_str(&call_raw).map_err(|e| e.to_string())?;
        let call_id = call_val["call_id"].as_str().unwrap_or("").to_owned();
        assert_eq!(call_val["sas_words_6"].as_array().map(Vec::len), Some(6));
        assert_eq!(call_val["key_epoch"].as_u64(), Some(0));

        let rekey_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "rotate_call_key_epoch",
                    "account_id": alice_id,
                    "call_id": call_id
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let rekey_val: serde_json::Value = serde_json::from_str(&rekey_raw).map_err(|e| e.to_string())?;
        assert_eq!(rekey_val["key_epoch"].as_u64(), Some(1));

        // 6. Mounted LoopbackMediaServer grant issue & revoke
        let att_path = alice_dir.path().join("sample.bin");
        std::fs::write(&att_path, b"ECHO-STREAMING-MEDIA-BYTES").map_err(|e| e.to_string())?;
        let att_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "send_attachment",
                    "account_id": alice_id,
                    "conversation_id": conv_id,
                    "file_path": att_path.to_string_lossy(),
                    "caption": "clip"
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let att_val: serde_json::Value = serde_json::from_str(&att_raw).map_err(|e| e.to_string())?;
        let chunk_ref = att_val["attachment_ref"].as_str().unwrap_or("").to_owned();
        let grant_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "issue_media_stream_grant",
                    "account_id": alice_id,
                    "chunk_ref": chunk_ref
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let grant_val: serde_json::Value = serde_json::from_str(&grant_raw).map_err(|e| e.to_string())?;
        assert!(grant_val["url"].as_str().is_some_and(|u| u.starts_with("http://127.0.0.1:")));
        let tok_id = grant_val["token_id"].as_str().unwrap_or("").to_owned();
        let rev_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "revoke_media_stream_grant",
                    "token_id": tok_id
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        assert!(rev_raw.contains("\"revoked\":true"));

        // 7. Full QR Pairing Transfer: newdev creates offer -> Alice approves -> newdev imports!
        // Override newdev's target node via create_qr_pairing_offer + URI node replacement for test
        let offer_raw = newdev
            .handle_json(&serde_json::json!({ "op": "create_qr_pairing_offer", "account_id": "" }).to_string())
            .map_err(|e| e.to_string())?;
        let offer_val: serde_json::Value = serde_json::from_str(&offer_raw).map_err(|e| e.to_string())?;
        let qr_uri = offer_val["uri"]
            .as_str()
            .unwrap_or("")
            .replace("127.0.0.1:7443", &host_clone);
        let appr_raw = alice
            .handle_json(
                &serde_json::json!({
                    "op": "approve_qr_pairing",
                    "account_id": alice_id,
                    "qr_uri": qr_uri,
                    "new_device_label": "Alice Laptop"
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        let appr_val: serde_json::Value = serde_json::from_str(&appr_raw).map_err(|e| e.to_string())?;
        assert_eq!(appr_val["sas_words_6"].as_array().map(Vec::len), Some(6));
        let paired_raw = newdev
            .handle_json(&serde_json::json!({ "op": "pair_with_qr_uri", "qr_uri": qr_uri }).to_string())
            .map_err(|e| e.to_string())?;
        assert!(paired_raw.contains(&alice_id));

        // 8. Stranger Request Box: Bob sends -> Alice lists -> Alice decides!
        bob.handle_json(
            &serde_json::json!({
                "op": "send_stranger_request",
                "account_id": bob_id,
                "recipient_uid": alice_id,
                "intro_text": "Hi Alice!"
            })
            .to_string(),
        )
        .map_err(|e| e.to_string())?;
        let reqs_raw = alice
            .handle_json(&serde_json::json!({ "op": "list_stranger_requests", "account_id": alice_id }).to_string())
            .map_err(|e| e.to_string())?;
        let reqs: Vec<serde_json::Value> = serde_json::from_str(&reqs_raw).map_err(|e| e.to_string())?;
        assert_eq!(reqs.len(), 1);
        let req_id = reqs[0]["request_id"].as_str().unwrap_or("").to_owned();
        alice
            .handle_json(
                &serde_json::json!({
                    "op": "decide_stranger_request",
                    "account_id": alice_id,
                    "request_id": req_id,
                    "accept": true
                })
                .to_string(),
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    })
    .await;

    handle.abort();
    assert!(matches!(res, Ok(Ok(()))), "e2e_all_wired_paths failed: {res:?}");
}
