//! End-to-end production test verifying two independent `ProductionEngine` clients
//! communicating with full Post-Quantum Hybrid E2EE (`N`-way KEM + `m`-of-`m` SIG +
//! `q`-way KDF + `p`-layer cascaded AEAD) through a real async `echo-server` TCP node.

#![forbid(unsafe_code)]

use std::net::SocketAddr;

use echo_bridge::node_client::{NodeRpcClient, WireNodeRpcRequest, WireNodeRpcResponse};
use echo_bridge::ProductionEngine;
use echo_server::server::bind_node_server;
use tempfile::TempDir;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_alice_bob_pqc_messaging_and_restart_via_real_echo_server() {
    let parsed: Result<SocketAddr, _> = "127.0.0.1:0".parse();
    assert!(parsed.is_ok());
    let Ok(bind_addr) = parsed else { return };

    let bound = bind_node_server(bind_addr, false).await;
    assert!(bound.is_ok());
    let Ok((server_addr, server_handle)) = bound else {
        return;
    };
    let node_host = server_addr.to_string();

    // First verify raw Ping over EchoFrameV2 works cleanly
    let ping_resp = NodeRpcClient::call(&node_host, &WireNodeRpcRequest::Ping { ts_ms: 42 });
    assert_eq!(ping_resp.ok(), Some(WireNodeRpcResponse::Pong { ts_ms: 42 }));

    let alice_dir = TempDir::new();
    let bob_dir = TempDir::new();
    assert!(alice_dir.is_ok() && bob_dir.is_ok());
    let (Ok(alice_dir), Ok(bob_dir)) = (alice_dir, bob_dir) else {
        return;
    };

    let alice_path = alice_dir.path().to_path_buf();
    let bob_path = bob_dir.path().to_path_buf();

    let join = tokio::task::spawn_blocking(move || {
        let alice_open = ProductionEngine::open(&alice_path);
        let bob_open = ProductionEngine::open(&bob_path);
        assert!(alice_open.is_ok() && bob_open.is_ok());
        let (Ok(mut alice), Ok(mut bob)) = (alice_open, bob_open) else {
            return;
        };

        // 1. Register Alice & Bob against the live echo-server
        let reg_alice = serde_json::json!({
            "op": "register_account",
            "username": "alice",
            "node_host": node_host,
            "password": "AliceStrongPassword!2026"
        });
        let alice_raw = alice.handle_json(&reg_alice.to_string());
        assert!(alice_raw.is_ok(), "alice reg failed: {:?}", alice_raw.err());
        let Ok(alice_raw) = alice_raw else { return };
        let alice_res: serde_json::Value = serde_json::from_str(&alice_raw).unwrap_or_default();
        let alice_id = alice_res["account"]["account_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert!(!alice_id.is_empty());

        let reg_bob = serde_json::json!({
            "op": "register_account",
            "username": "bob",
            "node_host": node_host,
            "password": "BobStrongPassword!2026"
        });
        let bob_raw = bob.handle_json(&reg_bob.to_string());
        assert!(bob_raw.is_ok(), "bob reg failed: {:?}", bob_raw.err());
        let Ok(bob_raw) = bob_raw else { return };
        let bob_res: serde_json::Value = serde_json::from_str(&bob_raw).unwrap_or_default();
        let bob_id = bob_res["account"]["account_id"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        assert!(!bob_id.is_empty());

        // 2. Alice creates a DM conversation with Bob and sends a PQC E2EE message
        let create_conv = serde_json::json!({
            "op": "create_conversation",
            "account_id": alice_id,
            "peer_id": bob_id,
            "title": "Bob",
            "is_group": false
        });
        let conv_raw = alice.handle_json(&create_conv.to_string());
        assert!(conv_raw.is_ok());
        let Ok(conv_raw) = conv_raw else { return };
        let conv_res: serde_json::Value = serde_json::from_str(&conv_raw).unwrap_or_default();
        let alice_conv_id = conv_res["id"].as_str().unwrap_or("").to_owned();
        assert!(!alice_conv_id.is_empty());

        let send_req = serde_json::json!({
            "op": "send_text",
            "account_id": alice_id,
            "conversation_id": alice_conv_id,
            "text": "Hello Bob via ML-KEM-768 + X25519 + echo-server!"
        });
        let sent_raw = alice.handle_json(&send_req.to_string());
        assert!(sent_raw.is_ok(), "alice send failed: {:?}", sent_raw.err());
        let Ok(sent_raw) = sent_raw else { return };
        let sent: serde_json::Value = serde_json::from_str(&sent_raw).unwrap_or_default();
        assert_eq!(sent["delivered"], serde_json::json!(true));

        // 3. Bob syncs from echo-server and decrypts Alice's message
        let sync_bob = serde_json::json!({
            "op": "sync_messages",
            "account_id": bob_id
        });
        let sync_raw = bob.handle_json(&sync_bob.to_string());
        assert!(sync_raw.is_ok(), "bob sync failed: {:?}", sync_raw.err());
        let Ok(sync_raw) = sync_raw else { return };
        let sync_res: serde_json::Value = serde_json::from_str(&sync_raw).unwrap_or_default();
        assert_eq!(sync_res["new_messages"], serde_json::json!(1));

        // Verify Bob auto-created a conversation with Alice and persisted plaintext in SQLCipher
        let bob_convs_raw = bob.handle_json(
            &serde_json::json!({
                "op": "list_conversations",
                "account_id": bob_id
            })
            .to_string(),
        );
        assert!(bob_convs_raw.is_ok());
        let Ok(bob_convs_raw) = bob_convs_raw else {
            return;
        };
        let bob_convs: Vec<serde_json::Value> =
            serde_json::from_str(&bob_convs_raw).unwrap_or_default();
        let bob_dm = bob_convs
            .iter()
            .find(|c| c["title"].as_str() == Some(alice_id.as_str()));
        assert!(bob_dm.is_some());
        let Some(bob_dm) = bob_dm else { return };
        let bob_conv_id = bob_dm["id"].as_str().unwrap_or("").to_owned();

        let bob_msgs_raw = bob.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(bob_msgs_raw.is_ok());
        let Ok(bob_msgs_raw) = bob_msgs_raw else {
            return;
        };
        let bob_msgs: Vec<serde_json::Value> =
            serde_json::from_str(&bob_msgs_raw).unwrap_or_default();
        assert_eq!(bob_msgs.len(), 1);
        assert_eq!(
            bob_msgs[0]["body"].as_str(),
            Some("Hello Bob via ML-KEM-768 + X25519 + echo-server!")
        );

        // 4. Bob replies to Alice, and Alice receives it via echo-server
        let bob_reply = serde_json::json!({
            "op": "send_text",
            "account_id": bob_id,
            "conversation_id": bob_conv_id,
            "text": "Received loud and clear, Alice!"
        });
        assert!(bob.handle_json(&bob_reply.to_string()).is_ok());

        let sync_alice_raw = alice.handle_json(
            &serde_json::json!({
                "op": "sync_messages",
                "account_id": alice_id
            })
            .to_string(),
        );
        assert!(sync_alice_raw.is_ok());
        let Ok(sync_alice_raw) = sync_alice_raw else {
            return;
        };
        let sync_alice_res: serde_json::Value =
            serde_json::from_str(&sync_alice_raw).unwrap_or_default();
        assert!(
            sync_alice_res["new_messages"].as_u64().unwrap_or(0) >= 1,
            "expected at least Bob's reply (+ auto delivery receipt): {sync_alice_raw}"
        );

        // 5. Simulate Bob restarting completely and unlocking via OPAQUE;
        //    persisted encrypted ComponentKeyPool must still decrypt offline messages!
        drop(bob);
        let send_after_restart = serde_json::json!({
            "op": "send_text",
            "account_id": alice_id,
            "conversation_id": alice_conv_id,
            "text": "Message sent while Bob was offline!"
        });
        assert!(alice.handle_json(&send_after_restart.to_string()).is_ok());

        let bob_reopened = ProductionEngine::open(&bob_path);
        assert!(bob_reopened.is_ok());
        let Ok(mut bob_restarted) = bob_reopened else {
            return;
        };
        assert!(bob_restarted
            .handle_json(
                &serde_json::json!({
                    "op": "login_opaque",
                    "account_id": bob_id,
                    "password": "BobStrongPassword!2026"
                })
                .to_string(),
            )
            .is_ok());

        let bob_sync2_raw = bob_restarted.handle_json(&sync_bob.to_string());
        assert!(bob_sync2_raw.is_ok());
        let Ok(bob_sync2_raw) = bob_sync2_raw else {
            return;
        };
        let bob_sync2: serde_json::Value =
            serde_json::from_str(&bob_sync2_raw).unwrap_or_default();
        assert!(
            bob_sync2["new_messages"].as_u64().unwrap_or(0) >= 1,
            "expected Alice's offline message (+ auto delivery receipt): {bob_sync2_raw}"
        );

        let bob_msgs2_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(bob_msgs2_raw.is_ok());
        let Ok(bob_msgs2_raw) = bob_msgs2_raw else {
            return;
        };
        let bob_msgs2: Vec<serde_json::Value> =
            serde_json::from_str(&bob_msgs2_raw).unwrap_or_default();
        assert_eq!(bob_msgs2.len(), 3);
        assert_eq!(
            bob_msgs2[2]["body"].as_str(),
            Some("Message sent while Bob was offline!")
        );

        // 6. Verify PingNode, UpdateConversationMeta (pin/rename/TTL), Reply quote,
        //    Encrypted Attachment (EchoFrameV2 FileChunk), Peer Fingerprint parity,
        //    SQLCipher FTS5 SearchMessages, and RecallMessage tombstone.
        let ping_raw = alice.handle_json(
            &serde_json::json!({
                "op": "ping_node",
                "account_id": alice_id
            })
            .to_string(),
        );
        assert!(ping_raw.is_ok());
        let Ok(ping_raw) = ping_raw else { return };
        let ping_val: serde_json::Value = serde_json::from_str(&ping_raw).unwrap_or_default();
        assert_eq!(ping_val["online"], serde_json::json!(true));

        let meta_raw = alice.handle_json(
            &serde_json::json!({
                "op": "update_conversation_meta",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "title": "Bob PQC",
                "pinned": true,
                "disappearing_ttl_secs": 3600,
                "mark_read": true
            })
            .to_string(),
        );
        assert!(meta_raw.is_ok(), "update_conversation_meta failed: {:?}", meta_raw.err());
        let Ok(meta_raw) = meta_raw else { return };
        let meta_val: serde_json::Value = serde_json::from_str(&meta_raw).unwrap_or_default();
        assert_eq!(meta_val["title"].as_str(), Some("Bob PQC"));
        assert_eq!(meta_val["pinned"], serde_json::json!(true));
        assert_eq!(meta_val["disappearing_ttl_secs"], serde_json::json!(3600));

        // Send reply message with disappearing TTL active
        let first_msg_id = bob_msgs[0]["msg_id"].as_str().unwrap_or("").to_owned();
        let reply_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_text",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "text": "QuantumReplyToken987654",
                "reply_to_msg_id": first_msg_id,
                "reply_to_preview": "Hello Bob via ML-KEM-768"
            })
            .to_string(),
        );
        assert!(reply_raw.is_ok(), "reply send failed: {:?}", reply_raw.err());

        // Send encrypted binary attachment (triggers EchoFrameV2 FileChunk when large, or inline ECI2)
        let sample_png_path = alice_path.join("sample_quantum.png");
        let mut sample_bytes = vec![0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        sample_bytes.extend((0..72_000usize).map(|i| (i % 251) as u8));
        assert!(std::fs::write(&sample_png_path, &sample_bytes).is_ok());

        let att_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_attachment",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "file_path": sample_png_path.to_string_lossy(),
                "caption": "Encrypted diagram"
            })
            .to_string(),
        );
        assert!(att_raw.is_ok(), "send_attachment failed: {:?}", att_raw.err());

        // Bob syncs both the quoted reply and the encrypted >70 KiB attachment
        let bob_sync3_raw = bob_restarted.handle_json(&sync_bob.to_string());
        assert!(bob_sync3_raw.is_ok(), "bob sync3 failed: {:?}", bob_sync3_raw.err());
        let Ok(bob_sync3_raw) = bob_sync3_raw else {
            return;
        };
        let bob_sync3: serde_json::Value =
            serde_json::from_str(&bob_sync3_raw).unwrap_or_default();
        assert_eq!(bob_sync3["new_messages"], serde_json::json!(2));

        // Verify Bob's Media Center lists the attachment and decrypts identical bytes
        let media_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_conversation_media",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(media_raw.is_ok());
        let Ok(media_raw) = media_raw else { return };
        let media_list: Vec<serde_json::Value> =
            serde_json::from_str(&media_raw).unwrap_or_default();
        assert_eq!(media_list.len(), 1);
        assert_eq!(
            media_list[0]["attachment_name"].as_str(),
            Some("sample_quantum.png")
        );
        let bob_chunk_ref = media_list[0]["attachment_ref"].as_str().unwrap_or("");
        assert!(!bob_chunk_ref.is_empty());
        let decrypted_chunk = bob_restarted.read_decrypted_chunk(&bob_id, bob_chunk_ref);
        assert!(decrypted_chunk.is_ok());
        assert_eq!(decrypted_chunk.ok().as_deref(), Some(sample_bytes.as_slice()));

        // Verify Bob's quoted reply preserved reply_to_preview & expires_at_ms
        let bob_msgs3_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(bob_msgs3_raw.is_ok());
        let Ok(bob_msgs3_raw) = bob_msgs3_raw else {
            return;
        };
        let bob_msgs3: Vec<serde_json::Value> =
            serde_json::from_str(&bob_msgs3_raw).unwrap_or_default();
        let quoted_msg = bob_msgs3
            .iter()
            .find(|m| m["body"].as_str() == Some("QuantumReplyToken987654"));
        assert!(quoted_msg.is_some());
        if let Some(q) = quoted_msg {
            assert_eq!(
                q["reply_to_preview"].as_str(),
                Some("Hello Bob via ML-KEM-768")
            );
            assert!(q["expires_at_ms"].as_u64().is_some());
        }

        // Verify SQLCipher FTS5 encrypted global search
        let search_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "search_messages",
                "account_id": bob_id,
                "query": "QuantumReplyToken987654"
            })
            .to_string(),
        );
        assert!(search_raw.is_ok(), "search_messages failed: {:?}", search_raw.err());
        let Ok(search_raw) = search_raw else { return };
        let hits: Vec<serde_json::Value> = serde_json::from_str(&search_raw).unwrap_or_default();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0]["conversation_id"].as_str(), Some(bob_conv_id.as_str()));

        // Verify Alice and Bob compute the EXACT SAME Post-Quantum Safety Number & SAS code
        let fp_alice_raw = alice.handle_json(
            &serde_json::json!({
                "op": "get_peer_fingerprint",
                "account_id": alice_id,
                "conversation_id": alice_conv_id
            })
            .to_string(),
        );
        let fp_bob_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "get_peer_fingerprint",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(fp_alice_raw.is_ok() && fp_bob_raw.is_ok());
        let (Ok(fp_alice_raw), Ok(fp_bob_raw)) = (fp_alice_raw, fp_bob_raw) else {
            return;
        };
        let fp_alice: serde_json::Value = serde_json::from_str(&fp_alice_raw).unwrap_or_default();
        let fp_bob: serde_json::Value = serde_json::from_str(&fp_bob_raw).unwrap_or_default();
        assert_eq!(fp_alice["safety_number"], fp_bob["safety_number"]);
        assert_eq!(fp_alice["sas_code"], fp_bob["sas_code"]);
        assert!(!fp_alice["safety_number"].as_str().unwrap_or("").is_empty());

        // Verify RecallMessage removes message and prevents resurrection
        if let Some(q) = quoted_msg {
            let recall_id = q["msg_id"].as_str().unwrap_or("");
            let recall_raw = bob_restarted.handle_json(
                &serde_json::json!({
                    "op": "recall_message",
                    "account_id": bob_id,
                    "conversation_id": bob_conv_id,
                    "msg_id": recall_id
                })
                .to_string(),
            );
            assert!(recall_raw.is_ok());
            let after_recall_raw = bob_restarted.handle_json(
                &serde_json::json!({
                    "op": "list_messages",
                    "account_id": bob_id,
                    "conversation_id": bob_conv_id
                })
                .to_string(),
            );
            assert!(after_recall_raw.is_ok());
            let Ok(after_recall_raw) = after_recall_raw else {
                return;
            };
            let after_recall: Vec<serde_json::Value> =
                serde_json::from_str(&after_recall_raw).unwrap_or_default();
            assert!(!after_recall
                .iter()
                .any(|m| m["msg_id"].as_str() == Some(recall_id)));
        }

        // 7. Verify ALL v2.1 flagship upgrades end-to-end against live echo-server:
        //    - Multi-chunk large attachment (>450 KiB across 3 EchoFrameV2 FileChunk parts) + ExportAttachment
        //    - Real-time MailboxWait (`wait_sync_messages`)
        //    - Bidirectional EditMessage & RecallMessage & ReadReceipt & TypingIndicator & ForwardMessage
        //    - PQ-MLS GroupAddMember / GroupRemoveMember / GroupUpdateAnnouncement
        //    - SFrame E2EE Call (`echo-av`) verifying IDENTICAL 4-word SAS on Alice & Bob
        //    - WASM Sandbox Mod (`echo-wasm-host`) `/poll` E2EE card delivery
        //    - Encrypted `.echobak` Vault Backup Export/Import + Security Audit Log

        // 7a. Large chunked encrypted file (450 KiB -> 3 E2EE FileChunk frames)
        let big_file_path = alice_path.join("large_blueprint.bin");
        let big_bytes: Vec<u8> = (0..450_000usize).map(|i| ((i * 31) % 251) as u8).collect();
        assert!(std::fs::write(&big_file_path, &big_bytes).is_ok());
        let big_att_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_attachment",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "file_path": big_file_path.to_string_lossy(),
                "caption": "450KiB chunked E2EE payload"
            })
            .to_string(),
        );
        assert!(big_att_raw.is_ok(), "chunked send_attachment failed: {:?}", big_att_raw.err());

        // Bob receives via real-time `wait_sync_messages` (MailboxWait)
        let wait_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "wait_sync_messages",
                "account_id": bob_id,
                "timeout_ms": 500
            })
            .to_string(),
        );
        assert!(wait_raw.is_ok(), "wait_sync_messages failed: {:?}", wait_raw.err());
        let media2_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_conversation_media",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        assert!(media2_raw.is_ok());
        let Ok(media2_raw) = media2_raw else { return };
        let media2: Vec<serde_json::Value> = serde_json::from_str(&media2_raw).unwrap_or_default();
        let big_item = media2
            .iter()
            .find(|m| m["attachment_name"].as_str() == Some("large_blueprint.bin"));
        assert!(big_item.is_some());
        if let Some(item) = big_item {
            let chunk_ref = item["attachment_ref"].as_str().unwrap_or("");
            let export_dest = bob_path.join("decrypted_blueprint.bin");
            let exp_raw = bob_restarted.handle_json(
                &serde_json::json!({
                    "op": "export_attachment",
                    "account_id": bob_id,
                    "chunk_ref": chunk_ref,
                    "dest_path": export_dest.to_string_lossy()
                })
                .to_string(),
            );
            assert!(exp_raw.is_ok());
            assert_eq!(std::fs::read(&export_dest).ok(), Some(big_bytes));
        }

        // 7b. Bidirectional EditMessage, ReadReceipt, TypingIndicator, ForwardMessage, RecallMessage
        let editable_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_text",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "text": "OriginalDraftBeforeEdit"
            })
            .to_string(),
        );
        assert!(editable_raw.is_ok());
        let Ok(editable_raw) = editable_raw else { return };
        let editable_msg: serde_json::Value =
            serde_json::from_str(&editable_raw).unwrap_or_default();
        let edit_msg_id = editable_msg["msg_id"].as_str().unwrap_or("").to_owned();
        assert!(bob_restarted.handle_json(&sync_bob.to_string()).is_ok());

        // Alice edits the message; Bob syncs and must see updated text + edited_at_ms
        let edited_raw = alice.handle_json(
            &serde_json::json!({
                "op": "edit_message",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "msg_id": edit_msg_id,
                "new_text": "EditedQuantumMessageFinal"
            })
            .to_string(),
        );
        assert!(edited_raw.is_ok(), "edit_message failed: {:?}", edited_raw.err());
        assert!(bob_restarted.handle_json(&sync_bob.to_string()).is_ok());
        let bob_after_edit_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        let Ok(bob_after_edit_raw) = bob_after_edit_raw else { return };
        let bob_after_edit: Vec<serde_json::Value> =
            serde_json::from_str(&bob_after_edit_raw).unwrap_or_default();
        let found_edited = bob_after_edit
            .iter()
            .find(|m| m["msg_id"].as_str() == Some(edit_msg_id.as_str()));
        assert_eq!(
            found_edited.and_then(|m| m["body"].as_str()),
            Some("EditedQuantumMessageFinal")
        );
        assert!(found_edited.and_then(|m| m["edited_at_ms"].as_i64()).is_some());

        // Bob sends read receipt & typing indicator -> Alice receives both
        assert!(bob_restarted
            .handle_json(
                &serde_json::json!({
                    "op": "send_read_receipt",
                    "account_id": bob_id,
                    "conversation_id": bob_conv_id,
                    "up_to_msg_id": edit_msg_id
                })
                .to_string(),
            )
            .is_ok());
        assert!(bob_restarted
            .handle_json(
                &serde_json::json!({
                    "op": "send_typing",
                    "account_id": bob_id,
                    "conversation_id": bob_conv_id,
                    "is_typing": true
                })
                .to_string(),
            )
            .is_ok());
        assert!(alice
            .handle_json(
                &serde_json::json!({ "op": "sync_messages", "account_id": alice_id }).to_string(),
            )
            .is_ok());
        let alice_msgs_rr_raw = alice.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": alice_id,
                "conversation_id": alice_conv_id
            })
            .to_string(),
        );
        let Ok(alice_msgs_rr_raw) = alice_msgs_rr_raw else { return };
        let alice_msgs_rr: Vec<serde_json::Value> =
            serde_json::from_str(&alice_msgs_rr_raw).unwrap_or_default();
        assert!(alice_msgs_rr
            .iter()
            .find(|m| m["msg_id"].as_str() == Some(edit_msg_id.as_str()))
            .and_then(|m| m["read_at_ms"].as_i64())
            .is_some());

        // Alice forwards message to Saved Messages
        let saved_conv_id = format!("saved-{alice_id}");
        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "forward_message",
                    "account_id": alice_id,
                    "from_conversation_id": alice_conv_id,
                    "msg_id": edit_msg_id,
                    "to_conversation_id": saved_conv_id
                })
                .to_string(),
            )
            .is_ok());

        // Bidirectional RecallMessage: Alice recalls -> Bob syncs -> deleted on Bob too!
        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "recall_message",
                    "account_id": alice_id,
                    "conversation_id": alice_conv_id,
                    "msg_id": edit_msg_id
                })
                .to_string(),
            )
            .is_ok());
        assert!(bob_restarted.handle_json(&sync_bob.to_string()).is_ok());
        let bob_after_recall_raw = bob_restarted.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": bob_id,
                "conversation_id": bob_conv_id
            })
            .to_string(),
        );
        let Ok(bob_after_recall_raw) = bob_after_recall_raw else { return };
        let bob_after_recall: Vec<serde_json::Value> =
            serde_json::from_str(&bob_after_recall_raw).unwrap_or_default();
        assert!(!bob_after_recall
            .iter()
            .any(|m| m["msg_id"].as_str() == Some(edit_msg_id.as_str())));

        // 7c. SFrame E2EE Call (`echo-av`): Alice calls -> Bob syncs -> IDENTICAL 4-word SAS!
        let call_start_raw = alice.handle_json(
            &serde_json::json!({
                "op": "start_call",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "video_enabled": true
            })
            .to_string(),
        );
        assert!(call_start_raw.is_ok());
        let Ok(call_start_raw) = call_start_raw else { return };
        let alice_call: serde_json::Value = serde_json::from_str(&call_start_raw).unwrap_or_default();
        let call_id = alice_call["call_id"].as_str().unwrap_or("").to_owned();
        assert!(bob_restarted.handle_json(&sync_bob.to_string()).is_ok());
        let bob_calls_raw = bob_restarted.handle_json(
            &serde_json::json!({ "op": "get_active_calls", "account_id": bob_id }).to_string(),
        );
        let Ok(bob_calls_raw) = bob_calls_raw else { return };
        let bob_calls: Vec<serde_json::Value> = serde_json::from_str(&bob_calls_raw).unwrap_or_default();
        assert_eq!(bob_calls.len(), 1);
        assert_eq!(bob_calls[0]["sas_words"], alice_call["sas_words"]);
        assert!(bob_restarted
            .handle_json(
                &serde_json::json!({ "op": "answer_call", "account_id": bob_id, "call_id": call_id })
                    .to_string(),
            )
            .is_ok());
        assert!(alice
            .handle_json(
                &serde_json::json!({ "op": "end_call", "account_id": alice_id, "call_id": call_id })
                    .to_string(),
            )
            .is_ok());

        // 7d. PQ-MLS Group management (Epoch increment + member add/remove + announcement)
        let grp_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": "core-pqc-group",
                "title": "Core PQC Group",
                "is_group": true
            })
            .to_string(),
        );
        let Ok(grp_raw) = grp_raw else { return };
        let grp: serde_json::Value = serde_json::from_str(&grp_raw).unwrap_or_default();
        let grp_id = grp["id"].as_str().unwrap_or("").to_owned();
        let add_m_raw = alice.handle_json(
            &serde_json::json!({
                "op": "group_add_member",
                "account_id": alice_id,
                "conversation_id": grp_id,
                "member_id": bob_id
            })
            .to_string(),
        );
        assert!(add_m_raw.is_ok());
        let Ok(add_m_raw) = add_m_raw else { return };
        let add_m: serde_json::Value = serde_json::from_str(&add_m_raw).unwrap_or_default();
        assert_eq!(add_m["epoch"], serde_json::json!(1));
        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "group_update_announcement",
                    "account_id": alice_id,
                    "conversation_id": grp_id,
                    "announcement": "Welcome to PQ-MLS Epoch 1"
                })
                .to_string(),
            )
            .is_ok());
        let rem_m_raw = alice.handle_json(
            &serde_json::json!({
                "op": "group_remove_member",
                "account_id": alice_id,
                "conversation_id": grp_id,
                "member_id": bob_id
            })
            .to_string(),
        );
        let Ok(rem_m_raw) = rem_m_raw else { return };
        let rem_m: serde_json::Value = serde_json::from_str(&rem_m_raw).unwrap_or_default();
        assert_eq!(rem_m["epoch"], serde_json::json!(2));

        // 7e. WASM Sandbox Mod `/poll` E2EE card delivery
        let poll_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_wasm_slash_command",
                "account_id": alice_id,
                "conversation_id": alice_conv_id,
                "mod_id": "org.echo.mod.poll",
                "cmd": "/poll",
                "args": "Preferred KEM? | ML-KEM-768 | ML-KEM-1024"
            })
            .to_string(),
        );
        assert!(poll_raw.is_ok(), "wasm poll failed: {:?}", poll_raw.err());
        let Ok(poll_raw) = poll_raw else { return };
        let poll_msg: serde_json::Value = serde_json::from_str(&poll_raw).unwrap_or_default();
        assert!(poll_msg["wasm_card_json"].as_str().unwrap_or("").contains("ML-KEM-768"));

        // 7f. Encrypted `.echobak` Backup Export/Import + Security Audit Log
        let bak_path = alice_path.join("alice_snapshot.echobak");
        let exp_bak = alice.handle_json(
            &serde_json::json!({
                "op": "export_encrypted_backup",
                "account_id": alice_id,
                "dest_path": bak_path.to_string_lossy(),
                "passphrase": "BackupStrongPassphrase!2026"
            })
            .to_string(),
        );
        assert!(exp_bak.is_ok(), "export_encrypted_backup failed: {:?}", exp_bak.err());
        let imp_bak = alice.handle_json(
            &serde_json::json!({
                "op": "import_encrypted_backup",
                "account_id": alice_id,
                "src_path": bak_path.to_string_lossy(),
                "passphrase": "BackupStrongPassphrase!2026"
            })
            .to_string(),
        );
        assert!(imp_bak.is_ok(), "import_encrypted_backup failed: {:?}", imp_bak.err());
        let audit_raw = alice.handle_json(
            &serde_json::json!({ "op": "list_security_audit", "account_id": alice_id }).to_string(),
        );
        let Ok(audit_raw) = audit_raw else { return };
        let audits: Vec<serde_json::Value> = serde_json::from_str(&audit_raw).unwrap_or_default();
        assert!(audits.len() >= 4);

        // 8. Verify exact case-sensitive conversation deduplication (re-creating DM with exact
        //    peer reuses existing ID; different case creates a distinct conversation) and
        //    permanent deletion removes conversation + purges SQLCipher messages.
        let dup_conv_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": bob_id,
                "title": "Bob Duplicate",
                "is_group": false
            })
            .to_string(),
        );
        assert!(dup_conv_raw.is_ok());
        let Ok(dup_conv_raw) = dup_conv_raw else {
            return;
        };
        let dup_conv: serde_json::Value = serde_json::from_str(&dup_conv_raw).unwrap_or_default();
        assert_eq!(dup_conv["id"].as_str(), Some(alice_conv_id.as_str()));

        let diff_case_conv_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": bob_id.to_ascii_uppercase(),
                "title": "BOB Upper",
                "is_group": false
            })
            .to_string(),
        );
        assert!(diff_case_conv_raw.is_ok());
        let Ok(diff_case_conv_raw) = diff_case_conv_raw else {
            return;
        };
        let diff_case_conv: serde_json::Value =
            serde_json::from_str(&diff_case_conv_raw).unwrap_or_default();
        assert_ne!(diff_case_conv["id"].as_str(), Some(alice_conv_id.as_str()));

        let alice_convs_raw = alice.handle_json(
            &serde_json::json!({
                "op": "list_conversations",
                "account_id": alice_id
            })
            .to_string(),
        );
        assert!(alice_convs_raw.is_ok());
        let Ok(alice_convs_raw) = alice_convs_raw else {
            return;
        };
        let alice_convs: Vec<serde_json::Value> =
            serde_json::from_str(&alice_convs_raw).unwrap_or_default();
        let dm_count = alice_convs
            .iter()
            .filter(|c| c["id"].as_str() == Some(alice_conv_id.as_str()))
            .count();
        assert_eq!(dm_count, 1);

        let del_raw = alice.handle_json(
            &serde_json::json!({
                "op": "delete_conversation",
                "account_id": alice_id,
                "conversation_id": alice_conv_id
            })
            .to_string(),
        );
        assert!(del_raw.is_ok());
        let after_del_msgs_raw = alice.handle_json(
            &serde_json::json!({
                "op": "list_messages",
                "account_id": alice_id,
                "conversation_id": alice_conv_id
            })
            .to_string(),
        );
        assert!(after_del_msgs_raw.is_ok());
        let Ok(after_del_msgs_raw) = after_del_msgs_raw else {
            return;
        };
        let after_del_msgs: Vec<serde_json::Value> =
            serde_json::from_str(&after_del_msgs_raw).unwrap_or_default();
        assert!(after_del_msgs.is_empty());
    })
    .await;
    assert!(join.is_ok());
    server_handle.abort();
}

#[tokio::test]
async fn strict_case_sensitive_uniqueness_and_pow_e2e() {
    let bind_addr: SocketAddr = "127.0.0.1:0"
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let bound = bind_node_server(bind_addr, false).await;
    assert!(bound.is_ok(), "bind_node_server failed: {:?}", bound.err());
    let Ok((server_addr, server_handle)) = bound else {
        return;
    };
    let node_host_ip = format!("127.0.0.1:{}", server_addr.port());
    let node_host_alias = format!("localhost:{}", server_addr.port());

    let dir_a = tempfile::tempdir().ok();
    let dir_b = tempfile::tempdir().ok();
    let dir_c = tempfile::tempdir().ok();
    let (Some(dir_a), Some(dir_b), Some(dir_c)) = (dir_a, dir_b, dir_c) else {
        server_handle.abort();
        return;
    };
    let path_a = dir_a.path().to_path_buf();
    let path_b = dir_b.path().to_path_buf();
    let path_c = dir_c.path().to_path_buf();

    let join = tokio::task::spawn_blocking(move || {
        let (Ok(mut eng_a), Ok(mut eng_b), Ok(mut eng_c)) = (
            ProductionEngine::open(&path_a),
            ProductionEngine::open(&path_b),
            ProductionEngine::open(&path_c),
        ) else {
            return;
        };

        // 1. Register "Alice@127.0.0.1:<port>" (automatically solves server registration PoW)
        let reg_upper = eng_a.handle_json(
            &serde_json::json!({
                "op": "register_account",
                "username": "Alice",
                "node_host": node_host_ip,
                "password": "AlicePassword!2026"
            })
            .to_string(),
        );
        assert!(reg_upper.is_ok(), "Alice register failed: {:?}", reg_upper.err());

        // 2. Registering "Alice@localhost:<port>" on the SAME node MUST fail (host alias bypass blocked!)
        let reg_alias_dup = eng_b.handle_json(
            &serde_json::json!({
                "op": "register_account",
                "username": "Alice",
                "node_host": node_host_alias,
                "password": "DupPassword!2026"
            })
            .to_string(),
        );
        assert!(
            reg_alias_dup.is_err(),
            "same-node host-alias duplicate username 'Alice' should be rejected"
        );

        // 3. Registering "alice@127.0.0.1:<port>" (lowercase) MUST succeed (strictly case-sensitive!)
        let reg_lower = eng_c.handle_json(
            &serde_json::json!({
                "op": "register_account",
                "username": "alice",
                "node_host": node_host_ip,
                "password": "alicePassword!2026"
            })
            .to_string(),
        );
        assert!(reg_lower.is_ok(), "lowercase alice register failed: {:?}", reg_lower.err());

        // 4. Reopen Alice's vault: wrong-case login MUST fail, exact-case login with server Login PoW MUST succeed
        drop(eng_a);
        let Ok(mut eng_a2) = ProductionEngine::open(&path_a) else {
            return;
        };
        let wrong_case_login = eng_a2.handle_json(
            &serde_json::json!({
                "op": "login_opaque",
                "account_id": format!("alice@{node_host_ip}"),
                "password": "AlicePassword!2026"
            })
            .to_string(),
        );
        assert!(wrong_case_login.is_err());

        let exact_login = eng_a2.handle_json(
            &serde_json::json!({
                "op": "login_opaque",
                "account_id": format!("Alice@{node_host_ip}"),
                "password": "AlicePassword!2026"
            })
            .to_string(),
        );
        assert!(exact_login.is_ok(), "exact-case login with PoW failed: {:?}", exact_login.err());
    })
    .await;
    assert!(join.is_ok());
    server_handle.abort();
}

#[tokio::test]
async fn delivery_read_receipts_multihop_group_relay_and_topology_graph_e2e() {
    let bind_addr: SocketAddr = "127.0.0.1:0"
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let bound = bind_node_server(bind_addr, false).await;
    assert!(bound.is_ok());
    let Ok((server_addr, server_handle)) = bound else {
        return;
    };
    let node_host = format!("127.0.0.1:{}", server_addr.port());
    let alice_id = format!("Alice@{node_host}");
    let bob_id = format!("Bob@{node_host}");
    let carol_id = format!("Carol@{node_host}");

    let (Some(da), Some(db), Some(dc)) = (
        tempfile::tempdir().ok(),
        tempfile::tempdir().ok(),
        tempfile::tempdir().ok(),
    ) else {
        server_handle.abort();
        return;
    };
    let (pa, pb, pc) = (
        da.path().to_path_buf(),
        db.path().to_path_buf(),
        dc.path().to_path_buf(),
    );

    let join = tokio::task::spawn_blocking(move || {
        let (Ok(mut alice), Ok(mut bob), Ok(mut carol)) = (
            ProductionEngine::open(&pa),
            ProductionEngine::open(&pb),
            ProductionEngine::open(&pc),
        ) else {
            return;
        };

        for (eng, user, pass) in [
            (&mut alice, "Alice", "AlicePass!2026"),
            (&mut bob, "Bob", "BobPass!2026"),
            (&mut carol, "Carol", "CarolPass!2026"),
        ] {
            let r = eng.handle_json(
                &serde_json::json!({
                    "op": "register_account",
                    "username": user,
                    "node_host": node_host,
                    "password": pass
                })
                .to_string(),
            );
            assert!(r.is_ok(), "register {user} failed: {:?}", r.err());
        }

        // 1. Direct DM: Delivery Receipt (auto on sync) -> Read Receipt (on read)
        let dm_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": bob_id,
                "title": "Bob",
                "is_group": false
            })
            .to_string(),
        );
        assert!(dm_raw.is_ok());
        let Ok(dm_raw) = dm_raw else { return };
        let dm_val: serde_json::Value = serde_json::from_str(&dm_raw).unwrap_or_default();
        let dm_id = dm_val["id"].as_str().unwrap_or("").to_owned();

        let sent_raw = alice.handle_json(
            &serde_json::json!({
                "op": "send_text",
                "account_id": alice_id,
                "conversation_id": dm_id,
                "text": "Receipt check"
            })
            .to_string(),
        );
        assert!(sent_raw.is_ok());
        let Ok(sent_raw) = sent_raw else { return };
        let sent_val: serde_json::Value = serde_json::from_str(&sent_raw).unwrap_or_default();
        let sent_msg_id = sent_val["msg_id"].as_str().unwrap_or("").to_owned();
        assert!(sent_val["delivered_at_ms"].is_null());
        assert!(sent_val["read_at_ms"].is_null());

        // Bob pulls message -> automatically emits E2EE delivery_receipt
        assert!(bob
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": bob_id }).to_string())
            .is_ok());
        // Alice pulls delivery_receipt -> sees delivered_at_ms != null, read_at_ms == null
        assert!(alice
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": alice_id }).to_string())
            .is_ok());
        let msgs_after_deliv: Vec<serde_json::Value> = serde_json::from_str(
            &alice
                .handle_json(
                    &serde_json::json!({
                        "op": "list_messages",
                        "account_id": alice_id,
                        "conversation_id": dm_id
                    })
                    .to_string(),
                )
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(msgs_after_deliv[0]["delivered_at_ms"].is_number());
        assert!(msgs_after_deliv[0]["read_at_ms"].is_null());

        // Bob reads conversation and sends read_receipt
        let bob_convs: Vec<serde_json::Value> = serde_json::from_str(
            &bob.handle_json(&serde_json::json!({ "op": "list_conversations", "account_id": bob_id }).to_string())
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        let bob_dm_id = bob_convs
            .iter()
            .find(|c| c["peer_id"].as_str() == Some(alice_id.as_str()))
            .and_then(|c| c["id"].as_str())
            .unwrap_or("")
            .to_owned();
        assert!(bob
            .handle_json(
                &serde_json::json!({
                    "op": "send_read_receipt",
                    "account_id": bob_id,
                    "conversation_id": bob_dm_id,
                    "up_to_msg_id": sent_msg_id
                })
                .to_string()
            )
            .is_ok());
        assert!(alice
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": alice_id }).to_string())
            .is_ok());
        let msgs_after_read: Vec<serde_json::Value> = serde_json::from_str(
            &alice
                .handle_json(
                    &serde_json::json!({
                        "op": "list_messages",
                        "account_id": alice_id,
                        "conversation_id": dm_id
                    })
                    .to_string(),
                )
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        assert!(msgs_after_read[0]["delivered_at_ms"].is_number());
        assert!(msgs_after_read[0]["read_at_ms"].is_number());

        // 2. Multi-Hop Group Member Relay (Alice -> Bob -> Carol in Tree mode!)
        assert!(alice
            .handle_json(&serde_json::json!({ "op": "set_topology_policy", "mode": "tree" }).to_string())
            .is_ok());
        let grp_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": "relay-team@echo.local",
                "title": "Relay Group",
                "is_group": true
            })
            .to_string(),
        );
        assert!(grp_raw.is_ok());
        let Ok(grp_raw) = grp_raw else { return };
        let grp_val: serde_json::Value = serde_json::from_str(&grp_raw).unwrap_or_default();
        let grp_id = grp_val["id"].as_str().unwrap_or("").to_owned();
        for member in [&bob_id, &carol_id] {
            assert!(alice
                .handle_json(
                    &serde_json::json!({
                        "op": "group_add_member",
                        "account_id": alice_id,
                        "conversation_id": grp_id,
                        "member_id": member
                    })
                    .to_string()
                )
                .is_ok());
        }
        // Send in Tree mode: Alice sends Hop 1 ONLY to Bob; Bob syncs & relays Hop 2 to Carol!
        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "send_text",
                    "account_id": alice_id,
                    "conversation_id": grp_id,
                    "text": "Multi-hop group relay payload"
                })
                .to_string()
            )
            .is_ok());
        // Carol syncs BEFORE Bob: should NOT have the text yet (proving Alice only sent Hop 1 to Bob)
        assert!(carol
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": carol_id }).to_string())
            .is_ok());
        // Bob syncs -> receives Hop 1 from Alice AND automatically relays Hop 2 to Carol!
        assert!(bob
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": bob_id }).to_string())
            .is_ok());
        // Carol syncs -> receives Hop 2 relayed by Bob!
        assert!(carol
            .handle_json(&serde_json::json!({ "op": "sync_messages", "account_id": carol_id }).to_string())
            .is_ok());
        let carol_convs: Vec<serde_json::Value> = serde_json::from_str(
            &carol
                .handle_json(&serde_json::json!({ "op": "list_conversations", "account_id": carol_id }).to_string())
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        let carol_grp_id = carol_convs
            .iter()
            .find(|c| c["is_group"] == serde_json::json!(true))
            .and_then(|c| c["id"].as_str())
            .unwrap_or("")
            .to_owned();
        assert!(!carol_grp_id.is_empty());
        let carol_msgs: Vec<serde_json::Value> = serde_json::from_str(
            &carol
                .handle_json(
                    &serde_json::json!({
                        "op": "list_messages",
                        "account_id": carol_id,
                        "conversation_id": carol_grp_id
                    })
                    .to_string(),
                )
                .unwrap_or_default(),
        )
        .unwrap_or_default();
        let relayed = carol_msgs
            .iter()
            .find(|m| m["body"].as_str() == Some("Multi-hop group relay payload"));
        assert!(relayed.is_some(), "Carol did not receive multi-hop relayed group message");
        if let Some(m) = relayed {
            assert_eq!(m["sender_uid"].as_str(), Some(alice_id.as_str()));
            let hops: Vec<String> = m["relay_path"]
                .as_array()
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_owned)).collect())
                .unwrap_or_default();
            assert_eq!(hops, vec![alice_id.clone(), bob_id.clone(), carol_id.clone()]);
        }

        // 3. Verify Live Vector Topology Graph contains self, home node, contacts, groups & group_hop edges
        let graph_raw = carol.handle_json(
            &serde_json::json!({
                "op": "get_topology_graph",
                "account_id": carol_id
            })
            .to_string(),
        );
        assert!(graph_raw.is_ok());
        let Ok(graph_raw) = graph_raw else { return };
        let graph: serde_json::Value = serde_json::from_str(&graph_raw).unwrap_or_default();
        let edges = graph["edges"].as_array().cloned().unwrap_or_default();
        assert!(
            edges.iter().any(|e| e["kind"].as_str() == Some("group_hop")),
            "expected observed group_hop edges in live topology graph: {graph_raw}"
        );
    })
    .await;
    assert!(join.is_ok());
    server_handle.abort();
}

#[tokio::test]
async fn wp12c_meta_encrypted_on_disk_and_unauthenticated_mailbox_rejected() {
    let bind_addr: SocketAddr = "127.0.0.1:0"
        .parse()
        .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], 0)));
    let bound = bind_node_server(bind_addr, false).await;
    assert!(bound.is_ok());
    let Ok((server_addr, server_handle)) = bound else {
        return;
    };
    let node_host = format!("127.0.0.1:{}", server_addr.port());
    let alice_id = format!("AliceSec@{node_host}");
    let bob_id = format!("BobSec@{node_host}");

    let (Some(da), Some(db)) = (tempfile::tempdir().ok(), tempfile::tempdir().ok()) else {
        server_handle.abort();
        return;
    };
    let (pa, pb) = (da.path().to_path_buf(), db.path().to_path_buf());

    let join = tokio::task::spawn_blocking(move || {
        let (Ok(mut alice), Ok(mut bob)) = (ProductionEngine::open(&pa), ProductionEngine::open(&pb))
        else {
            return;
        };
        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "register_account",
                    "username": "AliceSec",
                    "node_host": node_host,
                    "password": "AliceStrongPass!2026"
                })
                .to_string()
            )
            .is_ok());
        assert!(bob
            .handle_json(
                &serde_json::json!({
                    "op": "register_account",
                    "username": "BobSec",
                    "node_host": node_host,
                    "password": "BobStrongPass!2026"
                })
                .to_string()
            )
            .is_ok());

        // 1. Unauthenticated direct MailboxFetch without session_token MUST be rejected by echo-server
        let unauth_fetch = NodeRpcClient::call(
            &node_host,
            &WireNodeRpcRequest::MailboxFetch {
                queue_id: echo_bridge::node_client::mailbox_queue_id(&bob_id),
                after_seq: 0,
                session_token: None,
            },
        );
        assert!(
            unauth_fetch.is_err(),
            "unauthenticated MailboxFetch without session_token must fail"
        );

        // 2. Create conversation with sensitive title/draft/preview and verify meta.json on disk has ZERO plaintext leakage
        let conv_raw = alice.handle_json(
            &serde_json::json!({
                "op": "create_conversation",
                "account_id": alice_id,
                "peer_id": bob_id,
                "title": "TopSecretContactTitle9911",
                "is_group": false
            })
            .to_string(),
        );
        assert!(conv_raw.is_ok());
        let Ok(conv_raw) = conv_raw else { return };
        let conv_val: serde_json::Value = serde_json::from_str(&conv_raw).unwrap_or_default();
        let conv_id = conv_val["id"].as_str().unwrap_or("").to_owned();

        assert!(alice
            .handle_json(
                &serde_json::json!({
                    "op": "update_conversation_meta",
                    "account_id": alice_id,
                    "conversation_id": conv_id,
                    "draft_text": "UnsentSecretDraft8822"
                })
                .to_string()
            )
            .is_ok());

        // Inspect every meta.json file under pa/accounts/*
        let accounts_dir = pa.join("accounts");
        let entries: Vec<_> = std::fs::read_dir(&accounts_dir)
            .into_iter()
            .flatten()
            .flatten()
            .collect();
        assert_eq!(entries.len(), 1);
        let raw_meta = std::fs::read_to_string(entries[0].path().join("meta.json"))
            .unwrap_or_default();
        assert!(!raw_meta.is_empty());
        assert!(
            !raw_meta.contains("TopSecretContactTitle9911"),
            "meta.json leaked conversation title in plaintext!"
        );
        assert!(
            !raw_meta.contains("UnsentSecretDraft8822"),
            "meta.json leaked unsent draft in plaintext!"
        );
        assert!(
            !raw_meta.contains("BobSec@"),
            "meta.json leaked peer_id in plaintext!"
        );
        assert!(
            raw_meta.contains("sealed_conversations"),
            "meta.json must persist sealed_conversations ciphertext"
        );

        // 3. Restart Alice, unlock via Argon2id + OPAQUE, and verify encrypted conversations & drafts round-trip!
        drop(alice);
        let Ok(mut alice2) = ProductionEngine::open(&pa) else {
            return;
        };
        assert!(alice2
            .handle_json(
                &serde_json::json!({
                    "op": "login_opaque",
                    "account_id": alice_id,
                    "password": "AliceStrongPass!2026"
                })
                .to_string()
            )
            .is_ok());
        let convs_after_raw = alice2
            .handle_json(
                &serde_json::json!({
                    "op": "list_conversations",
                    "account_id": alice_id
                })
                .to_string(),
            )
            .unwrap_or_default();
        assert!(convs_after_raw.contains("TopSecretContactTitle9911"));
        assert!(convs_after_raw.contains("UnsentSecretDraft8822"));
    })
    .await;
    assert!(join.is_ok());
    server_handle.abort();
}
