//! `libecho_storage` — Private hidden-symbol SQLCipher vault & encrypted chunk store (WP-1B).

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod chunk_store;
pub mod error;
pub mod ffi;
pub mod vault;

pub use chunk_store::{sanitize_received_filename, EncryptedChunkStore};
pub use error::StorageError;
pub use ffi::STORAGE_CAPABILITIES;
pub use vault::{SearchHit, SqlCipherVault, StoredMessage};

#[cfg(test)]
mod tests {
    use echo_ffi_abi::{EchoByteView, EchoHandle, EchoOwnedBytes, EchoStatus};
    use tempfile::tempdir;

    use crate::chunk_store::{sanitize_received_filename, EncryptedChunkStore};
    use crate::vault::{SqlCipherVault, StoredMessage};

    fn sample_msg(id: &str, body: &str, ts: i64, expires_at_ms: Option<i64>) -> StoredMessage {
        StoredMessage {
            msg_id: id.to_owned(),
            conversation_id: "conv-alpha".to_owned(),
            sender_uid: "alice@echo.example".to_owned(),
            sender_device_id: "dev-1".to_owned(),
            sent_at_ms: ts,
            body: body.to_owned(),
            expires_at_ms,
        }
    }

    #[test]
    fn sqlcipher_encryption_wrong_key_dedup_tombstone_fts_and_expiry() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let db_path = dir.path().join("vault.db");

        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];

        {
            let vault = SqlCipherVault::open(&db_path, &key, 2).ok();
            assert!(vault.is_some());
            let Some(vault) = vault else { return };

            // 1. Cross-path idempotent deduplication
            let m1 = sample_msg("msg-001", "hello quantum echo world", 1000, None);
            assert_eq!(vault.insert_message(m1.clone()).ok(), Some(true));
            assert_eq!(vault.insert_message(m1).ok(), Some(false));

            // 2. Batch group commit insert
            let batch = vec![
                sample_msg("msg-002", "post-quantum ratchet verified", 2000, None),
                sample_msg("msg-003", "ephemeral secret message", 3000, Some(3500)),
            ];
            assert_eq!(vault.insert_messages_batch(batch).ok(), Some(2));

            // 3. FTS5 local encrypted search (including punctuation queries that previously threw FTS5 syntax errors)
            let hits = vault.search_fts("quantum", 10).ok();
            assert_eq!(hits.as_ref().map(Vec::len), Some(2));
            assert!(vault.search_fts("post-quantum", 10).is_ok());
            assert!(vault.search_fts("alice@echo.example 12:30 \"quote\"", 10).is_ok());
            assert_eq!(
                vault
                    .get_message_by_id("conv-alpha", "msg-002")
                    .ok()
                    .flatten()
                    .map(|m| m.msg_id),
                Some("msg-002".to_owned())
            );

            // 4. Recall + tombstone anti-resurrection
            assert!(vault
                .recall_message("conv-alpha", "alice@echo.example", "dev-1", "msg-001", 4000)
                .is_ok());
            // Delayed duplicate from offline mailbox / Mesh MUST NOT resurrect!
            let late_copy = sample_msg("msg-001", "hello quantum echo world", 1000, None);
            assert_eq!(vault.insert_message(late_copy).ok(), Some(false));

            // 5. Disappearing message purge + tombstone anti-resurrection
            assert_eq!(vault.purge_expired_messages(4000).ok(), Some(1));
            let late_ephemeral = sample_msg("msg-003", "ephemeral secret message", 3000, Some(3500));
            assert_eq!(vault.insert_message(late_ephemeral).ok(), Some(false));

            let remaining = vault.list_conversation_messages("conv-alpha", 10).ok();
            assert_eq!(remaining.as_ref().map(Vec::len), Some(1));
            if let Some(list) = remaining {
                assert_eq!(list[0].msg_id, "msg-002");
            }
        }

        // 6. Verify database file is actually SQLCipher-encrypted (wrong key MUST fail)
        assert!(SqlCipherVault::open(&db_path, &wrong_key, 1).is_err());
        assert!(SqlCipherVault::open(&db_path, &key, 1).is_ok());
    }

    #[test]
    fn encrypted_chunk_store_range_and_filename_sanitization() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };

        let store = EncryptedChunkStore::open(dir.path().join("chunks"), [0x77u8; 32]).ok();
        assert!(store.is_some());
        let Some(store) = store else { return };

        let payload = b"0123456789ABCDEF-encrypted-media-chunk";
        let id = store.put_chunk(payload).ok();
        assert!(id.is_some());
        let Some(id) = id else { return };

        // Dedup second write returns same BLAKE3 ID
        assert_eq!(store.put_chunk(payload).ok().as_deref(), Some(id.as_str()));
        assert_eq!(store.get_chunk(&id).ok().as_deref(), Some(payload.as_slice()));
        assert_eq!(store.get_chunk_range(&id, 4, 10).ok().as_deref(), Some(b"456789".as_slice()));

        // Filename sanitization checks
        assert!(sanitize_received_filename("vacation_2026.png").is_ok());
        assert!(sanitize_received_filename("../etc/passwd").is_err());
        assert!(sanitize_received_filename(".").is_err());
        assert!(sanitize_received_filename("CON.txt").is_err());
        assert!(sanitize_received_filename("CON .txt").is_err());
        assert!(sanitize_received_filename("file.txt:ads").is_err());
        assert!(sanitize_received_filename("bad*name?.png").is_err());
        assert!(sanitize_received_filename("zero\u{200B}width.pdf").is_err());
        assert!(sanitize_received_filename("invoice\u{202E}gpj.exe").is_err());

        // Secure chunk GC deletion
        assert_eq!(store.delete_chunk(&id).ok(), Some(true));
        assert!(store.get_chunk(&id).is_err());
        assert_eq!(store.delete_chunk(&id).ok(), Some(false));
    }

    #[test]
    fn storage_ffi_lifecycle() {
        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };
        let path_str = dir.path().join("ffi_vault.db").to_string_lossy().into_owned();
        let key = [0x11u8; 32];

        let mut handle = EchoHandle::INVALID;
        // SAFETY: Valid local pointers and views.
        let st = unsafe {
            crate::ffi::echo_storage_open_vault(
                EchoByteView::from_slice(path_str.as_bytes()),
                EchoByteView::from_slice(&key),
                2,
                &mut handle,
            )
        };
        assert_eq!(st, EchoStatus::Ok);
        assert!(!handle.is_invalid());

        let msg_json = serde_json::to_vec(&sample_msg("ffi-1", "searchable ffi text", 100, None)).ok();
        assert!(msg_json.is_some());
        if let Some(json) = msg_json {
            // SAFETY: Valid local view.
            let st = unsafe {
                crate::ffi::echo_storage_insert_message(handle, EchoByteView::from_slice(&json))
            };
            assert_eq!(st, EchoStatus::Ok);
        }

        let mut hits = EchoOwnedBytes::EMPTY;
        // SAFETY: Valid local pointer and view.
        let st = unsafe {
            crate::ffi::echo_storage_search_fts(
                handle,
                EchoByteView::from_slice(b"searchable"),
                10,
                &mut hits,
            )
        };
        assert_eq!(st, EchoStatus::Ok);
        assert!(!hits.as_slice().is_empty());

        assert_eq!(crate::ffi::echo_storage_close_vault(handle), EchoStatus::Ok);
        // Double close MUST return ErrInvalidHandle
        assert_eq!(
            crate::ffi::echo_storage_close_vault(handle),
            EchoStatus::ErrInvalidHandle
        );
    }

    #[test]
    fn sqlcipher_group_commit_throughput_and_fts5_latency_slo() {
        use std::time::Instant;

        let dir = tempdir().ok();
        assert!(dir.is_some());
        let Some(dir) = dir else { return };

        let vault = SqlCipherVault::open(dir.path().join("perf.db"), &[0x5Au8; 32], 2).ok();
        assert!(vault.is_some());
        let Some(vault) = vault else { return };

        let batch: Vec<StoredMessage> = (0..2_000usize)
            .map(|i| {
                let body = if i == 1_500 {
                    "needle_quantum_ouroboros_token unique match".to_owned()
                } else {
                    format!("standard encrypted chat payload number {i}")
                };
                sample_msg(&format!("perf-{i}"), &body, i as i64, None)
            })
            .collect();

        let inserted = vault.insert_messages_batch(batch).ok();
        assert_eq!(inserted, Some(2_000));

        let t0 = Instant::now();
        let hits = vault.search_fts("needle_quantum_ouroboros_token", 10).ok();
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(hits.as_ref().map(Vec::len), Some(1));
        assert!(
            elapsed_ms < 25,
            "FTS5 encrypted search took {elapsed_ms}ms, exceeding 25ms SLO"
        );
    }
}
