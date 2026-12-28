//! Integration & conformance tests for ECHO v2.1 Work Packages WP-8A, WP-8B, and WP-8C.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use bytes::Bytes;
use echo_crypto::opaque::{
    opaque_client_finish, opaque_client_start, opaque_register, opaque_server_challenge,
    opaque_server_verify, OpaqueRegistrationRecord,
};
use echo_proto::{CompressionAlgo, EchoFrameV2, StreamType, FRAME_HEADER_LEN};
use echo_server::pow::{solve_pow_challenge, PowAction, PowSolution};
use echo_server::server::{
    bind_node_server_with_state, dispatch_rpc, NodeRpcRequest, NodeRpcResponse, NodeServerState,
};
use echo_server::store::mariadb::{MariaDbConfig, MariaDbStore};
use echo_server::store::memory_hot::MemoryHotStore;
use echo_server::store::migrate::{migrate_store, migrate_store_incremental};
use echo_server::store::redis_hot::{
    RedisClusterBus, RedisHotStore, RedisServerPersistenceConfig,
};
use echo_server::store::sqlite::{GroupCommitBatch, GroupCommitOp, SqliteStore};
use echo_server::store::{
    hash_session_token, validate_zero_sensitive_columns, AccountBootstrapRequest, AccountRecord,
    AccountStatus, AuthStoreConfig, DeviceRecord, DeviceRevocationRecord, EmailDedupMode, HotStore,
    MariaDbStoreConfig, OpaqueRecordRow, PreKeyRecord, RedisStoreConfig, RootKeyBackupRow,
    ServerStore, SessionTokenRecord, StoreBackend, StoreConfig,
};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn make_bootstrap(
    uid: &str,
    password: &[u8],
    device_id: &str,
    ts: u64,
) -> Result<AccountBootstrapRequest, Box<dyn std::error::Error>> {
    let opaque_rec = opaque_register(uid, password, 4096, 1, 1)?;
    let opaque_bytes = serde_json::to_vec(&opaque_rec)?;
    Ok(AccountBootstrapRequest {
        account: AccountRecord {
            uid: uid.to_owned(),
            root_pubkey: format!("root-pk-{uid}").into_bytes(),
            status: AccountStatus::Active,
            created_at: ts,
            updated_at: ts,
        },
        opaque: OpaqueRecordRow {
            uid: uid.to_owned(),
            registration_record: opaque_bytes,
            opaque_suite_version: 21,
            updated_at: ts,
        },
        initial_device: DeviceRecord {
            device_id: device_id.to_owned(),
            uid: uid.to_owned(),
            certificate: format!("cert-{device_id}").into_bytes(),
            platform: "linux".to_owned(),
            last_seen_at: ts,
            updated_at: ts,
        },
        initial_prekeys: vec![
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 101, // X25519
                key_id: 1,
                pubkey_bundle: b"pk-x25519-otk-1".to_vec(),
                one_time: true,
                created_at: ts,
            },
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 201, // ML-KEM-768
                key_id: 1,
                pubkey_bundle: b"pk-mlkem768-otk-1".to_vec(),
                one_time: true,
                created_at: ts,
            },
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 201,
                key_id: 100,
                pubkey_bundle: b"pk-mlkem768-spk-fallback".to_vec(),
                one_time: false,
                created_at: ts,
            },
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 202, // HQC-192
                key_id: 1,
                pubkey_bundle: b"pk-hqc192-spk-1".to_vec(),
                one_time: false,
                created_at: ts,
            },
        ],
        root_key_backup: Some(RootKeyBackupRow {
            uid: uid.to_owned(),
            ciphertext: format!("enc-backup-{uid}").into_bytes(),
            version: 1,
            updated_at: ts,
        }),
    })
}

fn verify_opaque_login_against_store(
    store: &dyn ServerStore,
    uid: &str,
    password: &[u8],
) -> TestResult {
    let row = store
        .get_opaque_record(uid)?
        .ok_or("missing persisted opaque record")?;
    let record: OpaqueRegistrationRecord = serde_json::from_slice(&row.registration_record)?;

    let (client_state, start_msg) = opaque_client_start(uid)?;
    let (server_state, challenge) = opaque_server_challenge(&record, &start_msg)?;
    let (finish_msg, client_sk) = opaque_client_finish(client_state, password, &challenge)?;
    let server_sk = opaque_server_verify(server_state, &finish_msg)?;
    assert_eq!(client_sk.as_bytes(), server_sk.as_bytes());
    Ok(())
}

/// Shared conformance suite executed identically against BOTH `SqliteStore` (WP-8A)
/// and `MariaDbStore` (WP-8B).
fn run_store_conformance_suite(store: &dyn ServerStore) -> TestResult {
    let ts = echo_server::store::current_unix_ms();
    let boot = make_bootstrap("alice@conformance.echo", b"pass-conformance", "dev-a1", ts)?;
    store.register_account_bootstrap(boot.clone())?;

    // Duplicate registration must fail atomically with conflict.
    assert!(store.register_account_bootstrap(boot).is_err());

    // Account, OPAQUE, RootKeyBackup, and Devices queries.
    let acct = store.get_account("alice@conformance.echo")?;
    assert!(acct.is_some());
    verify_opaque_login_against_store(store, "alice@conformance.echo", b"pass-conformance")?;

    let backup = store.get_root_key_backup("alice@conformance.echo")?;
    assert_eq!(backup.as_ref().map(|b| b.version), Some(1));
    store.upsert_root_key_backup(RootKeyBackupRow {
        uid: "alice@conformance.echo".to_owned(),
        ciphertext: b"enc-backup-v2".to_vec(),
        version: 2,
        updated_at: ts + 10,
    })?;
    assert_eq!(
        store
            .get_root_key_backup("alice@conformance.echo")?
            .map(|b| b.version),
        Some(2)
    );

    // Second device registration + list_devices.
    store.register_device(DeviceRecord {
        device_id: "dev-a2".to_owned(),
        uid: "alice@conformance.echo".to_owned(),
        certificate: b"cert-dev-a2".to_vec(),
        platform: "android".to_owned(),
        last_seen_at: ts + 20,
        updated_at: ts + 20,
    })?;
    assert_eq!(store.list_devices("alice@conformance.echo")?.len(), 2);

    // Componentized PreKey atomic pop + fallback to reusable signed PreKey.
    let first_fetch = store.fetch_component_prekeys("dev-a1", &[101, 201, 202])?;
    assert_eq!(first_fetch.len(), 3);
    assert!(first_fetch.iter().any(|p| p.alg_id == 101 && p.one_time));
    assert!(first_fetch.iter().any(|p| p.alg_id == 201 && p.one_time));
    assert!(first_fetch.iter().any(|p| p.alg_id == 202 && !p.one_time));

    let second_fetch = store.fetch_component_prekeys("dev-a1", &[101, 201, 202])?;
    // alg 101 had only a one-time key (now consumed); alg 201 falls back to SPK; alg 202 reusable.
    assert_eq!(second_fetch.len(), 2);
    assert!(second_fetch
        .iter()
        .any(|p| p.alg_id == 201 && !p.one_time && p.key_id == 100));
    assert!(second_fetch.iter().any(|p| p.alg_id == 202 && !p.one_time));

    // Session token hash storage & constant-time verification + expiry.
    let tok_hash = hash_session_token(b"raw-secret-token-a1");
    let wrong_hash = hash_session_token(b"wrong-secret-token");
    store.store_session_token_hash(SessionTokenRecord {
        token_hash: tok_hash,
        device_id: "dev-a1".to_owned(),
        expires_at: ts + 60_000,
    })?;
    assert!(store.verify_session_token_hash(&tok_hash, ts + 1000)?.is_some());
    assert!(store.verify_session_token_hash(&wrong_hash, ts + 1000)?.is_none());
    assert!(store
        .verify_session_token_hash(&tok_hash, ts + 70_000)?
        .is_none());

    // Idempotent Sealed-Sender mailbox with capability auth & BatchAck purge.
    let q = b"queue-alice-dev-a1";
    let cap = [0x5Au8; 32];
    let bad_cap = [0xA5u8; 32];
    assert!(store
        .mailbox_deliver_idempotent(q, &cap, b"ct-unauth".to_vec(), ts + 999_999)
        .is_err());

    store.mailbox_authorize_cap(q, "alice@conformance.echo", cap)?;
    assert!(store
        .mailbox_deliver_idempotent(q, &bad_cap, b"ct-badcap".to_vec(), ts + 999_999)
        .is_err());

    let seq1 = store.mailbox_deliver_idempotent(q, &cap, b"ct-msg-1".to_vec(), ts + 999_999)?;
    let seq1_dup =
        store.mailbox_deliver_idempotent(q, &cap, b"ct-msg-1".to_vec(), ts + 999_999)?;
    assert_eq!(seq1, 1);
    assert_eq!(seq1_dup, 1);

    let seq2 = store.mailbox_deliver_idempotent(q, &cap, b"ct-msg-2".to_vec(), ts + 999_999)?;
    assert_eq!(seq2, 2);
    assert_eq!(store.mailbox_fetch_since(q, 0)?.len(), 2);
    assert_eq!(store.mailbox_batch_ack(q, 1)?, 1);
    let rem = store.mailbox_fetch_since(q, 0)?;
    assert_eq!(rem.len(), 1);
    assert_eq!(rem[0].mailbox_seq, 2);

    store.mailbox_revoke_cap(q, &cap)?;
    assert!(store
        .mailbox_deliver_idempotent(q, &cap, b"ct-after-revoke".to_vec(), ts + 999_999)
        .is_err());

    // Audit event without raw IP / email.
    let audit_id = store.append_audit_event(
        "alice@conformance.echo",
        "device_added",
        Some([0x11u8; 32]),
        ts + 30,
    )?;
    assert!(audit_id >= 1);

    // Atomic revocation deletes session tokens & prekeys and blocks re-registration.
    store.revoke_device(DeviceRevocationRecord {
        device_id: "dev-a1".to_owned(),
        uid: "alice@conformance.echo".to_owned(),
        revocation_cert: b"rev-cert-a1".to_vec(),
        revoked_at: ts + 40,
    })?;
    assert!(store.is_device_revoked("dev-a1")?);
    assert!(store.verify_session_token_hash(&tok_hash, ts + 1000)?.is_none());
    assert!(store.fetch_component_prekeys("dev-a1", &[201]).is_err());
    assert_eq!(store.list_devices("alice@conformance.echo")?.len(), 1);
    assert!(store
        .register_device(DeviceRecord {
            device_id: "dev-a1".to_owned(),
            uid: "alice@conformance.echo".to_owned(),
            certificate: b"re-reg".to_vec(),
            platform: "linux".to_owned(),
            last_seen_at: ts + 50,
            updated_at: ts + 50,
        })
        .is_err());

    // Digests & zero-sensitive-column check.
    let digests = store.table_row_counts_and_digests()?;
    assert_eq!(digests.len(), 11);
    let schema = store.inspect_schema_columns()?;
    validate_zero_sensitive_columns(&schema)?;
    Ok(())
}

#[test]
fn generic_store_conformance_suite_sqlite_and_mariadb() -> TestResult {
    let dir = tempdir()?;
    let sqlite = SqliteStore::open(&dir.path().join("conformance.db"), 4, 10, 200)?;
    run_store_conformance_suite(&sqlite)?;

    let mdb_cfg = MariaDbConfig::new(MariaDbStoreConfig::default())?;
    let mariadb = MariaDbStore::connect(mdb_cfg)?;
    run_store_conformance_suite(&mariadb)?;
    Ok(())
}

#[test]
fn sqlite_restart_persistence_opaque_login_and_file_permissions() -> TestResult {
    let dir = tempdir()?;
    let db_path = dir.path().join("echo-server.db");
    let ts = echo_server::store::current_unix_ms();
    let tok_hash = hash_session_token(b"persist-session-token");
    let queue = b"bob-offline-q";
    let cap = [0x44u8; 32];

    {
        let store = SqliteStore::open(&db_path, 4, 10, 200)?;
        let boot = make_bootstrap("bob@node.echo", b"super-secret-pass", "dev-bob-1", ts)?;
        store.register_account_bootstrap(boot)?;
        store.store_session_token_hash(SessionTokenRecord {
            token_hash: tok_hash,
            device_id: "dev-bob-1".to_owned(),
            expires_at: ts + 3_600_000,
        })?;
        store.mailbox_authorize_cap(queue, "bob@node.echo", cap)?;
        let seq = store.mailbox_deliver_idempotent(
            queue,
            &cap,
            b"persisted-ciphertext-1".to_vec(),
            ts + 86_400_000,
        )?;
        assert_eq!(seq, 1);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&db_path)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    } // Drop SqliteStore completely to simulate process restart.

    // Reopen exact same SQLite file and verify all cold state survived.
    let reopened = SqliteStore::open(&db_path, 4, 10, 200)?;
    verify_opaque_login_against_store(&reopened, "bob@node.echo", b"super-secret-pass")?;
    assert!(reopened.get_account("bob@node.echo")?.is_some());
    assert_eq!(reopened.list_devices("bob@node.echo")?.len(), 1);
    assert!(reopened.get_root_key_backup("bob@node.echo")?.is_some());
    assert!(reopened
        .verify_session_token_hash(&tok_hash, ts + 5000)?
        .is_some());
    let envs = reopened.mailbox_fetch_since(queue, 0)?;
    assert_eq!(envs.len(), 1);
    assert_eq!(envs[0].outer_ciphertext, b"persisted-ciphertext-1");
    Ok(())
}

fn verify_concurrent_prekey_pop(store: Arc<dyn ServerStore>) -> TestResult {
    let ts = echo_server::store::current_unix_ms();
    let boot = make_bootstrap("carol@node.echo", b"pass-carol", "dev-concurrent", ts)?;
    store.register_account_bootstrap(boot)?;

    // Publish 24 distinct one-time PreKeys for alg_id = 301 + 1 fallback SPK.
    let mut batch = Vec::new();
    for key_id in 1..=24u32 {
        batch.push(PreKeyRecord {
            device_id: "dev-concurrent".to_owned(),
            alg_id: 301,
            key_id,
            pubkey_bundle: format!("otk-301-{key_id}").into_bytes(),
            one_time: true,
            created_at: ts,
        });
    }
    batch.push(PreKeyRecord {
        device_id: "dev-concurrent".to_owned(),
        alg_id: 301,
        key_id: 999,
        pubkey_bundle: b"spk-301-fallback".to_vec(),
        one_time: false,
        created_at: ts,
    });
    store.publish_prekeys(batch)?;

    let mut handles = Vec::new();
    for _ in 0..24 {
        let s = Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            s.fetch_component_prekeys("dev-concurrent", &[301])
        }));
    }

    let mut seen_ids = HashSet::new();
    for h in handles {
        let fetched = h
            .join()
            .map_err(|_| "worker thread panicked")??;
        assert_eq!(fetched.len(), 1);
        assert!(fetched[0].one_time);
        assert!(
            seen_ids.insert(fetched[0].key_id),
            "duplicate one-time PreKey key_id {} returned!",
            fetched[0].key_id
        );
    }
    assert_eq!(seen_ids.len(), 24);

    // 25th call falls back to the signed reusable PreKey (key_id = 999, one_time = false).
    let fallback = store.fetch_component_prekeys("dev-concurrent", &[301])?;
    assert_eq!(fallback.len(), 1);
    assert!(!fallback[0].one_time);
    assert_eq!(fallback[0].key_id, 999);
    Ok(())
}

#[test]
fn concurrent_one_time_prekey_pop_never_duplicates_sqlite_and_mariadb() -> TestResult {
    let dir = tempdir()?;
    let sqlite: Arc<dyn ServerStore> =
        Arc::new(SqliteStore::open(&dir.path().join("conc.db"), 4, 10, 200)?);
    verify_concurrent_prekey_pop(sqlite)?;

    let mariadb: Arc<dyn ServerStore> =
        Arc::new(MariaDbStore::connect(MariaDbConfig::new(MariaDbStoreConfig::default())?)?);
    verify_concurrent_prekey_pop(mariadb)?;
    Ok(())
}

#[tokio::test]
async fn immediate_device_revocation_deletes_tokens_prekeys_and_broadcasts() -> TestResult {
    let dir = tempdir()?;
    let store: Arc<dyn ServerStore> =
        Arc::new(SqliteStore::open(&dir.path().join("rev.db"), 2, 10, 200)?);
    let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
    let state = NodeServerState::with_stores(false, Arc::clone(&store), Arc::clone(&hot));

    let ts = echo_server::store::current_unix_ms();
    let boot = make_bootstrap("dave@node.echo", b"pass-dave", "dev-dave-1", ts)?;
    let token_hash = hash_session_token(b"dave-raw-token");

    let pow_sol = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "dave@node.echo".to_owned(),
        },
        &state,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => solve_pow_challenge("dave@node.echo", &ch),
        other => return Err(format!("unexpected pow response: {other:?}").into()),
    };

    let resp = dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(boot),
            initial_session_token_hash: Some(token_hash),
            session_expires_at: Some(ts + 600_000),
            pow_solution: pow_sol,
        },
        &state,
    )
    .await;
    assert_eq!(
        resp,
        NodeRpcResponse::AccountBootstrapped {
            uid: "dave@node.echo".to_owned()
        }
    );

    // Verify token (populates HotStore cache `sess:*`).
    let valid_resp = dispatch_rpc(
        NodeRpcRequest::VerifySessionToken {
            token_hash,
            now_ms: ts + 1000,
        },
        &state,
    )
    .await;
    assert_eq!(
        valid_resp,
        NodeRpcResponse::SessionValid {
            valid: true,
            device_id: Some("dev-dave-1".to_owned()),
        }
    );

    // Subscribe to chan:revocation before revoking.
    let mut rev_rx = hot.subscribe_revocations();

    // Unauthenticated RevokeDevice MUST fail!
    let unauth_rev = dispatch_rpc(
        NodeRpcRequest::RevokeDevice {
            revocation: DeviceRevocationRecord {
                device_id: "dev-dave-1".to_owned(),
                uid: "dave@node.echo".to_owned(),
                revocation_cert: b"signed-revoke-dave-1".to_vec(),
                revoked_at: ts + 2000,
            },
            session_token: None,
        },
        &state,
    )
    .await;
    assert!(matches!(unauth_rev, NodeRpcResponse::Error { .. }));

    let rev_resp = dispatch_rpc(
        NodeRpcRequest::RevokeDevice {
            revocation: DeviceRevocationRecord {
                device_id: "dev-dave-1".to_owned(),
                uid: "dave@node.echo".to_owned(),
                revocation_cert: b"signed-revoke-dave-1".to_vec(),
                revoked_at: ts + 2000,
            },
            session_token: Some(b"dave-raw-token".to_vec()),
        },
        &state,
    )
    .await;
    assert_eq!(
        rev_resp,
        NodeRpcResponse::DeviceRevoked {
            device_id: "dev-dave-1".to_owned()
        }
    );

    // Broadcast received immediately.
    let notified_dev = rev_rx.try_recv()?;
    assert_eq!(notified_dev, "dev-dave-1");

    // Subsequent auth fails immediately (does not wait for cache TTL!).
    let post_rev = dispatch_rpc(
        NodeRpcRequest::VerifySessionToken {
            token_hash,
            now_ms: ts + 2001,
        },
        &state,
    )
    .await;
    assert_eq!(
        post_rev,
        NodeRpcResponse::SessionValid {
            valid: false,
            device_id: None,
        }
    );

    // PreKeys for revoked device are gone and rejected.
    assert!(store.is_device_revoked("dev-dave-1")?);
    assert!(store.fetch_component_prekeys("dev-dave-1", &[101, 201]).is_err());
    Ok(())
}

#[test]
fn zero_email_in_cold_db_and_ephemeral_non_persistence_enforcement() -> TestResult {
    let sqlite = SqliteStore::open_in_memory()?;
    let sqlite_cols = sqlite.inspect_schema_columns()?;
    validate_zero_sensitive_columns(&sqlite_cols)?;
    assert!(!sqlite_cols.is_empty());

    let mariadb = MariaDbStore::connect(MariaDbConfig::new(MariaDbStoreConfig::default())?)?;
    let mariadb_cols = mariadb.inspect_schema_columns()?;
    validate_zero_sensitive_columns(&mariadb_cols)?;
    assert!(!mariadb_cols.is_empty());

    // Negative check: validator catches forbidden email column.
    let bad_schema = vec![(
        "accounts".to_owned(),
        vec!["uid".to_owned(), "email".to_owned()],
    )];
    assert!(validate_zero_sensitive_columns(&bad_schema).is_err());

    // MemoryHotStore ephemeral isolation + single-use take_ephemeral + rate limiter.
    let mem_hot = MemoryHotStore::new();
    assert!(mem_hot.assert_ephemeral_non_persistent()?);
    assert!(mem_hot
        .set_cache("otp:abc", b"123456".to_vec(), 300)
        .is_err());
    mem_hot.set_ephemeral("otp:abc", b"hash-123456".to_vec(), 300)?;
    assert_eq!(
        mem_hot.take_ephemeral("otp:abc")?,
        Some(b"hash-123456".to_vec())
    );
    assert_eq!(mem_hot.get_ephemeral("otp:abc")?, None);
    assert!(mem_hot.check_rate_limit("login", "u1", 2, 60)?);
    assert!(mem_hot.check_rate_limit("login", "u1", 2, 60)?);
    assert!(!mem_hot.check_rate_limit("login", "u1", 2, 60)?);

    // RedisHotStore startup safety checks.
    let valid_redis_cfg = RedisStoreConfig::default();
    let ok_bus = Arc::new(RedisClusterBus::new(
        RedisServerPersistenceConfig::non_persistent(),
    ));
    let redis_hot = RedisHotStore::connect(valid_redis_cfg.clone(), ok_bus)?;
    assert!(redis_hot.assert_ephemeral_non_persistent()?);

    // Must refuse when url == ephemeral_url.
    let same_url_cfg = RedisStoreConfig {
        url: "redis://127.0.0.1:6379/0".to_owned(),
        ephemeral_url: "redis://127.0.0.1:6379/0".to_owned(),
    };
    assert!(RedisHotStore::connect(same_url_cfg, Arc::new(RedisClusterBus::default())).is_err());

    // Must refuse when ephemeral Redis has appendonly = yes.
    let bad_aof_bus = Arc::new(RedisClusterBus::new(RedisServerPersistenceConfig {
        save_directive: String::new(),
        appendonly: "yes".to_owned(),
    }));
    assert!(RedisHotStore::connect(valid_redis_cfg.clone(), bad_aof_bus).is_err());

    // Must refuse when ephemeral Redis has RDB save enabled.
    let bad_rdb_bus = Arc::new(RedisClusterBus::new(RedisServerPersistenceConfig {
        save_directive: "900 1".to_owned(),
        appendonly: "no".to_owned(),
    }));
    assert!(RedisHotStore::connect(valid_redis_cfg, bad_rdb_bus).is_err());
    Ok(())
}

#[test]
fn sqlite_to_mariadb_migration_dry_run_full_incremental_and_login_regression() -> TestResult {
    let dir = tempdir()?;
    let sqlite = SqliteStore::open(&dir.path().join("src.db"), 4, 10, 200)?;
    let mariadb = MariaDbStore::open_file_backed(&dir.path().join("dst_mariadb.json"))?;

    let ts = echo_server::store::current_unix_ms().saturating_sub(20_000);
    sqlite.register_account_bootstrap(make_bootstrap(
        "alice@migrate.echo",
        b"alice-pass-1",
        "dev-alice-1",
        ts,
    )?)?;
    sqlite.register_account_bootstrap(make_bootstrap(
        "bob@migrate.echo",
        b"bob-pass-2",
        "dev-bob-1",
        ts + 10,
    )?)?;

    let tok_alice = hash_session_token(b"alice-session-raw");
    sqlite.store_session_token_hash(SessionTokenRecord {
        token_hash: tok_alice,
        device_id: "dev-alice-1".to_owned(),
        expires_at: ts + 999_999,
    })?;

    let q = b"q-alice";
    let cap = [0xCCu8; 32];
    sqlite.mailbox_authorize_cap(q, "alice@migrate.echo", cap)?;
    let seq1 = sqlite.mailbox_deliver_idempotent(q, &cap, b"env-1".to_vec(), ts + 999_999)?;
    assert_eq!(seq1, 1);
    sqlite.append_audit_event("alice@migrate.echo", "account_registered", None, ts)?;

    // 1. Dry-run MUST NOT mutate destination.
    let dry = migrate_store(&sqlite, &mariadb, true)?;
    assert!(dry.dry_run);
    assert!(dry.ephemeral_skipped);
    assert_eq!(dry.copied_rows, 0);
    assert!(!dry.verified);
    assert!(mariadb.get_account("alice@migrate.echo")?.is_none());

    // 2. Full copy with BLAKE3 per-table digest verification.
    let full = migrate_store(&sqlite, &mariadb, false)?;
    assert!(!full.dry_run);
    assert!(full.ephemeral_skipped);
    assert!(full.copied_rows > 0);
    assert!(full.verified);
    assert!(full.tables.iter().all(|t| t.digest_match));

    // 3. Incremental catch-up after new writes on source.
    let delta_ts = ts + 5000;
    sqlite.register_account_bootstrap(make_bootstrap(
        "charlie@migrate.echo",
        b"charlie-pass-3",
        "dev-charlie-1",
        delta_ts,
    )?)?;
    let seq2 = sqlite.mailbox_deliver_idempotent(q, &cap, b"env-2".to_vec(), delta_ts + 999_999)?;
    assert_eq!(seq2, 2);

    let inc = migrate_store_incremental(&sqlite, &mariadb, delta_ts, 1, false)?;
    assert!(inc.incremental);
    assert!(inc.verified);
    assert!(inc.tables.iter().all(|t| t.digest_match));

    // 4. Full OPAQUE login & mailbox regression directly against migrated MariaDB target.
    verify_opaque_login_against_store(&mariadb, "alice@migrate.echo", b"alice-pass-1")?;
    verify_opaque_login_against_store(&mariadb, "bob@migrate.echo", b"bob-pass-2")?;
    verify_opaque_login_against_store(&mariadb, "charlie@migrate.echo", b"charlie-pass-3")?;
    assert!(mariadb
        .verify_session_token_hash(&tok_alice, ts + 1000)?
        .is_some());
    assert_eq!(mariadb.mailbox_fetch_since(q, 0)?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn multi_instance_mariadb_redis_pubsub_and_redis_down_fallback() -> TestResult {
    let mdb_primary = MariaDbStore::connect(MariaDbConfig::new(MariaDbStoreConfig::default())?)?;
    let mdb_node_b = mdb_primary.clone_shared_handle();

    let bus = Arc::new(RedisClusterBus::default());
    let redis_a = RedisHotStore::connect(RedisStoreConfig::default(), Arc::clone(&bus))?;
    let redis_b = RedisHotStore::connect(RedisStoreConfig::default(), Arc::clone(&bus))?;

    let node_a = NodeServerState::with_stores(false, Arc::new(mdb_primary), Arc::new(redis_a));
    let node_b = NodeServerState::with_stores(false, Arc::new(mdb_node_b), Arc::new(redis_b));

    let ts = echo_server::store::current_unix_ms();
    let tok_hash = hash_session_token(b"multi-node-session");
    let boot = make_bootstrap("erin@cluster.echo", b"erin-pass", "dev-erin-1", ts)?;

    let pow_sol = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "erin@cluster.echo".to_owned(),
        },
        &node_a,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => solve_pow_challenge("erin@cluster.echo", &ch),
        other => return Err(format!("unexpected pow response: {other:?}").into()),
    };

    let boot_resp = dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(boot),
            initial_session_token_hash: Some(tok_hash),
            session_expires_at: Some(ts + 600_000),
            pow_solution: pow_sol,
        },
        &node_a,
    )
    .await;
    assert!(matches!(
        boot_resp,
        NodeRpcResponse::AccountBootstrapped { .. }
    ));

    // Node B verifies session token -> misses cache, reads MariaDB, backfills Redis cache.
    let v1 = dispatch_rpc(
        NodeRpcRequest::VerifySessionToken {
            token_hash: tok_hash,
            now_ms: ts + 1000,
        },
        &node_b,
    )
    .await;
    assert_eq!(
        v1,
        NodeRpcResponse::SessionValid {
            valid: true,
            device_id: Some("dev-erin-1".to_owned()),
        }
    );

    // Simulate Redis cache outage -> Node B MUST gracefully degrade to MariaDB cold store!
    bus.set_cache_down(true);
    let v_degraded = dispatch_rpc(
        NodeRpcRequest::VerifySessionToken {
            token_hash: tok_hash,
            now_ms: ts + 2000,
        },
        &node_b,
    )
    .await;
    assert_eq!(
        v_degraded,
        NodeRpcResponse::SessionValid {
            valid: true,
            device_id: Some("dev-erin-1".to_owned()),
        }
    );

    // Restore Redis -> revoke on Node A -> Node B receives cross-instance Pub/Sub immediately.
    bus.set_cache_down(false);
    let mut rx_b = node_b.hot.subscribe_revocations();
    let rev = dispatch_rpc(
        NodeRpcRequest::RevokeDevice {
            revocation: DeviceRevocationRecord {
                device_id: "dev-erin-1".to_owned(),
                uid: "erin@cluster.echo".to_owned(),
                revocation_cert: b"rev-erin-1".to_vec(),
                revoked_at: ts + 3000,
            },
            session_token: Some(b"multi-node-session".to_vec()),
        },
        &node_a,
    )
    .await;
    assert!(matches!(rev, NodeRpcResponse::DeviceRevoked { .. }));
    assert_eq!(rx_b.try_recv()?, "dev-erin-1");

    let v_after = dispatch_rpc(
        NodeRpcRequest::VerifySessionToken {
            token_hash: tok_hash,
            now_ms: ts + 3001,
        },
        &node_b,
    )
    .await;
    assert_eq!(
        v_after,
        NodeRpcResponse::SessionValid {
            valid: false,
            device_id: None,
        }
    );
    Ok(())
}

#[test]
fn sqlite_group_commit_batch_and_online_vacuum_backup() -> TestResult {
    let dir = tempdir()?;
    let src_path = dir.path().join("live.db");
    let bak_path = dir.path().join("backup.db");

    let store = SqliteStore::open(&src_path, 4, 10, 2)?;
    let ts = 1_700_000_600_000u64;
    store.register_account_bootstrap(make_bootstrap(
        "frank@node.echo",
        b"frank-pass",
        "dev-frank-1",
        ts,
    )?)?;

    let mut batch = GroupCommitBatch::new();
    batch.push(GroupCommitOp::PublishPreKeys(vec![PreKeyRecord {
        device_id: "dev-frank-1".to_owned(),
        alg_id: 205,
        key_id: 1,
        pubkey_bundle: b"pk-batch".to_vec(),
        one_time: true,
        created_at: ts + 1,
    }]));
    batch.push(GroupCommitOp::StoreSessionToken(SessionTokenRecord {
        token_hash: hash_session_token(b"batch-token"),
        device_id: "dev-frank-1".to_owned(),
        expires_at: ts + 99_999,
    }));
    batch.push(GroupCommitOp::AppendAuditEvent {
        uid: "frank@node.echo".to_owned(),
        event_type: "batch_op".to_owned(),
        metadata_hmac: None,
        at: ts + 2,
    });
    assert_eq!(batch.len(), 3);
    assert_eq!(store.commit_batch(&batch)?, 3);

    // Online VACUUM INTO backup.
    store.backup_to_path(&bak_path)?;
    let backup_store = SqliteStore::open(&bak_path, 2, 10, 200)?;
    assert_eq!(
        store.table_row_counts_and_digests()?,
        backup_store.table_row_counts_and_digests()?
    );
    Ok(())
}

#[test]
fn parse_deploy_example_toml_config() -> TestResult {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let example_path = manifest_dir
        .join("../..")
        .join("deploy/echo-server.toml.example");
    let cfg = StoreConfig::from_toml_file(&example_path)?;
    assert_eq!(cfg.backend, StoreBackend::Sqlite);
    assert_eq!(cfg.sqlite.path, "/var/lib/echo/echo-server.db");
    assert_eq!(cfg.sqlite.reader_pool, 4);
    assert_eq!(cfg.sqlite.group_commit_ms, 10);
    assert_eq!(cfg.sqlite.group_commit_max_ops, 200);
    assert_eq!(cfg.mariadb.max_connections, 64);
    assert!(cfg.mariadb.read_replica_urls.is_empty());
    assert_eq!(cfg.redis.url, "redis://127.0.0.1:6379/0");
    assert_eq!(cfg.redis.ephemeral_url, "redis://127.0.0.1:6380/0");
    assert!(!cfg.auth.email_verification);
    assert_eq!(cfg.auth.email_dedup, EmailDedupMode::Off);
    assert_eq!(cfg.auth.registration_pow, "auto");
    Ok(())
}

#[tokio::test]
async fn live_tcp_v2_1_rpc_account_prekey_session_revocation() -> TestResult {
    let dir = tempdir()?;
    let store: Arc<dyn ServerStore> =
        Arc::new(SqliteStore::open(&dir.path().join("tcp_v21.db"), 2, 10, 200)?);
    let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
    let state = NodeServerState::with_stores(false, store, hot);

    let (addr, handle) =
        bind_node_server_with_state(std::net::SocketAddr::from(([127, 0, 0, 1], 0)), state)
            .await?;
    let mut stream = TcpStream::connect(addr).await?;

    async fn call_rpc(
        stream: &mut TcpStream,
        req: &NodeRpcRequest,
    ) -> Result<NodeRpcResponse, Box<dyn std::error::Error>> {
        let payload = serde_json::to_vec(req)?;
        let wire = EchoFrameV2 {
            stream_type: StreamType::Control,
            compression: CompressionAlgo::Zstd,
            fragmented: false,
            payload: Bytes::from(payload),
        }
        .encode()?;
        stream.write_all(&wire).await?;

        let mut hdr = [0u8; FRAME_HEADER_LEN];
        stream.read_exact(&mut hdr).await?;
        let len = u32::from_be_bytes([hdr[5], hdr[6], hdr[7], hdr[8]]) as usize;
        let mut buf = vec![0u8; FRAME_HEADER_LEN + len];
        buf[..FRAME_HEADER_LEN].copy_from_slice(&hdr);
        stream.read_exact(&mut buf[FRAME_HEADER_LEN..]).await?;
        let (frame, _) = EchoFrameV2::decode(&buf)?;
        Ok(serde_json::from_slice(&frame.payload)?)
    }

    let ts = echo_server::store::current_unix_ms();
    let tok = hash_session_token(b"tcp-live-token");
    let boot = make_bootstrap("grace@tcp.echo", b"grace-pass", "dev-grace-1", ts)?;

    let pow_sol = match call_rpc(
        &mut stream,
        &NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "grace@tcp.echo".to_owned(),
        },
    )
    .await?
    {
        NodeRpcResponse::PowChallengeIssued(ch) => solve_pow_challenge("grace@tcp.echo", &ch),
        other => return Err(format!("unexpected pow response: {other:?}").into()),
    };

    assert_eq!(
        call_rpc(
            &mut stream,
            &NodeRpcRequest::AccountBootstrap {
                req: Box::new(boot),
                initial_session_token_hash: Some(tok),
                session_expires_at: Some(ts + 500_000),
                pow_solution: pow_sol,
            }
        )
        .await?,
        NodeRpcResponse::AccountBootstrapped {
            uid: "grace@tcp.echo".to_owned()
        }
    );

    let acct_info = call_rpc(
        &mut stream,
        &NodeRpcRequest::FetchAccount {
            uid: "grace@tcp.echo".to_owned(),
        },
    )
    .await?;
    assert!(matches!(
        acct_info,
        NodeRpcResponse::AccountInfo {
            account: Some(_),
            opaque_record: None,
            ..
        }
    ));

    let pks = call_rpc(
        &mut stream,
        &NodeRpcRequest::FetchComponentPreKeys {
            device_id: "dev-grace-1".to_owned(),
            alg_ids: vec![101, 201],
        },
    )
    .await?;
    assert!(matches!(
        pks,
        NodeRpcResponse::ComponentPreKeys { ref prekeys } if prekeys.len() == 2
    ));

    assert_eq!(
        call_rpc(
            &mut stream,
            &NodeRpcRequest::VerifySessionToken {
                token_hash: tok,
                now_ms: ts + 1000,
            }
        )
        .await?,
        NodeRpcResponse::SessionValid {
            valid: true,
            device_id: Some("dev-grace-1".to_owned()),
        }
    );

    assert_eq!(
        call_rpc(
            &mut stream,
            &NodeRpcRequest::RevokeDevice {
                revocation: DeviceRevocationRecord {
                    device_id: "dev-grace-1".to_owned(),
                    uid: "grace@tcp.echo".to_owned(),
                    revocation_cert: b"rev-grace-1".to_vec(),
                    revoked_at: ts + 2000,
                },
                session_token: Some(b"tcp-live-token".to_vec()),
            }
        )
        .await?,
        NodeRpcResponse::DeviceRevoked {
            device_id: "dev-grace-1".to_owned()
        }
    );

    assert_eq!(
        call_rpc(
            &mut stream,
            &NodeRpcRequest::VerifySessionToken {
                token_hash: tok,
                now_ms: ts + 2001,
            }
        )
        .await?,
        NodeRpcResponse::SessionValid {
            valid: false,
            device_id: None,
        }
    );

    handle.abort();
    Ok(())
}

#[tokio::test]
async fn strict_case_sensitive_same_node_uniqueness_and_operator_pow_policy() -> TestResult {
    // 1. Verify TOML parsing for operator-configurable [auth] PoW settings
    let cfg = StoreConfig::from_toml_str(
        r#"
[store]
backend = "sqlite"
[auth]
registration_pow = "always"
login_pow = "off"
pow_difficulty_bits = 12
"#,
    )?;
    assert_eq!(cfg.auth.registration_pow, "always");
    assert_eq!(cfg.auth.login_pow, "off");
    assert_eq!(cfg.auth.pow_difficulty_bits, 12);

    // 2. Test strict case-sensitive uniqueness on BOTH SQLite and MariaDB stores
    let sqlite = SqliteStore::open_in_memory()?;
    let mdb = MariaDbStore::connect(MariaDbConfig::new(MariaDbStoreConfig::default())?)?;
    let stores: [&dyn ServerStore; 2] = [&sqlite, &mdb];
    let ts = echo_server::store::current_unix_ms();
    for store in stores {
        store.register_account_bootstrap(make_bootstrap(
            "Alice@127.0.0.1:7443",
            b"pass-Alice",
            "dev-Alice-1",
            ts,
        )?)?;
        // Same username with different host/port spellings on the SAME node MUST fail (Conflict)
        assert!(store
            .register_account_bootstrap(make_bootstrap(
                "Alice@127.0.0.1",
                b"pass-dup1",
                "dev-Alice-dup1",
                ts + 1,
            )?)
            .is_err());
        assert!(store
            .register_account_bootstrap(make_bootstrap(
                "Alice@localhost:7443",
                b"pass-dup2",
                "dev-Alice-dup2",
                ts + 2,
            )?)
            .is_err());
        // Different case ('alice' vs 'Alice') MUST succeed under strict case-sensitivity
        store.register_account_bootstrap(make_bootstrap(
            "alice@127.0.0.1:7443",
            b"pass-alice",
            "dev-alice-1",
            ts + 3,
        )?)?;
        // Alias of 'alice' on the same node MUST also fail
        assert!(store
            .register_account_bootstrap(make_bootstrap(
                "alice@localhost:7443",
                b"pass-dup3",
                "dev-alice-dup",
                ts + 4,
            )?)
            .is_err());
    }

    // 3. Test Registration & Login PoW enforcement with independent per-action operator difficulty
    let auth_on = AuthStoreConfig {
        email_verification: false,
        email_dedup: EmailDedupMode::Off,
        registration_pow: "always".to_owned(),
        login_pow: "always".to_owned(),
        pow_difficulty_bits: 12,
        registration_pow_bits: Some(10),
        login_pow_bits: Some(8),
        require_invite_code: false,
    };
    let state_on = NodeServerState::with_stores_and_auth(
        false,
        Arc::new(SqliteStore::open_in_memory()?),
        Arc::new(MemoryHotStore::new()),
        auth_on,
    );

    // 3a. Missing registration PoW MUST be rejected
    let boot_alice = make_bootstrap("Alice@127.0.0.1:7443", b"pass-A", "dev-A1", ts)?;
    let no_pow_resp = dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(boot_alice.clone()),
            initial_session_token_hash: None,
            session_expires_at: None,
            pow_solution: None,
        },
        &state_on,
    )
    .await;
    assert!(matches!(no_pow_resp, NodeRpcResponse::Error { .. }));

    // 3b. Valid registration PoW bound to "Alice@127.0.0.1:7443" succeeds
    let reg_ch = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "Alice@127.0.0.1:7443".to_owned(),
        },
        &state_on,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => {
            assert!(ch.required);
            assert_eq!(ch.difficulty_bits, 10);
            ch
        }
        other => return Err(format!("unexpected reg challenge: {other:?}").into()),
    };
    let reg_sol = solve_pow_challenge("Alice@127.0.0.1:7443", &reg_ch);
    assert!(reg_sol.is_some());

    // Wrong-case UID using Alice's PoW solution MUST fail (strictly case-sensitive UID binding)
    let wrong_uid_resp = dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(make_bootstrap(
                "alice@127.0.0.1:7443",
                b"pass-a",
                "dev-a1",
                ts,
            )?),
            initial_session_token_hash: None,
            session_expires_at: None,
            pow_solution: reg_sol.clone(),
        },
        &state_on,
    )
    .await;
    assert!(matches!(wrong_uid_resp, NodeRpcResponse::Error { .. }));

    // Because challenge was atomically consumed on failed attempt, replaying it MUST fail too!
    let replay_resp = dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(boot_alice.clone()),
            initial_session_token_hash: None,
            session_expires_at: None,
            pow_solution: reg_sol,
        },
        &state_on,
    )
    .await;
    assert!(matches!(replay_resp, NodeRpcResponse::Error { .. }));

    // Fresh challenge -> valid registration succeeds
    let reg_ch2 = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "Alice@127.0.0.1:7443".to_owned(),
        },
        &state_on,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => ch,
        other => return Err(format!("unexpected reg challenge 2: {other:?}").into()),
    };
    let reg_sol2 = solve_pow_challenge("Alice@127.0.0.1:7443", &reg_ch2);
    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::AccountBootstrap {
                req: Box::new(boot_alice),
                initial_session_token_hash: None,
                session_expires_at: None,
                pow_solution: reg_sol2,
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::AccountBootstrapped {
            uid: "Alice@127.0.0.1:7443".to_owned()
        }
    );

    // FetchAccount resolves host alias with exact case, rejects wrong case
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::FetchAccount {
                uid: "Alice@127.0.0.1".to_owned()
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::AccountInfo { account: Some(ref a), .. } if a.uid == "Alice@127.0.0.1:7443"
    ));
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::FetchAccount {
                uid: "alice@127.0.0.1:7443".to_owned()
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::AccountInfo { account: None, .. }
    ));

    // 3c. Login PoW enforcement: missing fails, bogus fails, valid succeeds, wrong-case fails
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::VerifyLoginPow {
                uid: "Alice@127.0.0.1:7443".to_owned(),
                pow_solution: None,
                device_id: None,
                session_token_hash: None,
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::VerifyLoginPow {
                uid: "Alice@127.0.0.1:7443".to_owned(),
                pow_solution: Some(PowSolution {
                    challenge_id: [9u8; 16],
                    nonce: 42,
                }),
                device_id: None,
                session_token_hash: None,
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    let login_ch = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Login,
            uid: "Alice@127.0.0.1:7443".to_owned(),
        },
        &state_on,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => ch,
        other => return Err(format!("unexpected login challenge: {other:?}").into()),
    };
    let login_sol = solve_pow_challenge("Alice@127.0.0.1:7443", &login_ch);
    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::VerifyLoginPow {
                uid: "Alice@127.0.0.1:7443".to_owned(),
                pow_solution: login_sol,
                device_id: None,
                session_token_hash: None,
            },
            &state_on,
        )
        .await,
        NodeRpcResponse::LoginAuthorized {
            uid: "Alice@127.0.0.1:7443".to_owned(),
            pow_bits: Some(8),
        }
    );

    // 4. Operator disabling PoW ("off" for both) lets registration & login proceed without PoW
    let auth_off = AuthStoreConfig {
        email_verification: false,
        email_dedup: EmailDedupMode::Off,
        registration_pow: "off".to_owned(),
        login_pow: "off".to_owned(),
        pow_difficulty_bits: 18,
        registration_pow_bits: None,
        login_pow_bits: None,
        require_invite_code: false,
    };
    let state_off = NodeServerState::with_stores_and_auth(
        false,
        Arc::new(SqliteStore::open_in_memory()?),
        Arc::new(MemoryHotStore::new()),
        auth_off,
    );
    let ch_off = match dispatch_rpc(
        NodeRpcRequest::RequestPowChallenge {
            action: PowAction::Register,
            uid: "Bob@node.echo".to_owned(),
        },
        &state_off,
    )
    .await
    {
        NodeRpcResponse::PowChallengeIssued(ch) => ch,
        other => return Err(format!("unexpected off challenge: {other:?}").into()),
    };
    assert!(!ch_off.required);
    assert_eq!(ch_off.difficulty_bits, 0);
    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::AccountBootstrap {
                req: Box::new(make_bootstrap("Bob@node.echo", b"pass-Bob", "dev-Bob", ts)?),
                initial_session_token_hash: None,
                session_expires_at: None,
                pow_solution: None,
            },
            &state_off,
        )
        .await,
        NodeRpcResponse::AccountBootstrapped {
            uid: "Bob@node.echo".to_owned()
        }
    );
    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::VerifyLoginPow {
                uid: "Bob@node.echo".to_owned(),
                pow_solution: None,
                device_id: None,
                session_token_hash: None,
            },
            &state_off,
        )
        .await,
        NodeRpcResponse::LoginAuthorized {
            uid: "Bob@node.echo".to_owned(),
            pow_bits: None,
        }
    );

    Ok(())
}

#[tokio::test]
async fn wp12b_mailbox_ownership_clock_floor_and_expiry_purge() -> TestResult {
    let auth_off = AuthStoreConfig {
        email_verification: false,
        email_dedup: EmailDedupMode::Off,
        registration_pow: "off".to_owned(),
        login_pow: "off".to_owned(),
        pow_difficulty_bits: 0,
        registration_pow_bits: None,
        login_pow_bits: None,
        require_invite_code: false,
    };
    let store: Arc<dyn ServerStore> = Arc::new(SqliteStore::open_in_memory()?);
    let hot: Arc<dyn HotStore> = Arc::new(MemoryHotStore::new());
    let state = NodeServerState::with_stores_and_auth(false, Arc::clone(&store), hot, auth_off);

    let now = echo_server::store::current_unix_ms();
    let alice_tok = b"alice-session-token-secret".to_vec();
    let mallory_tok = b"mallory-session-token-secret".to_vec();

    dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(make_bootstrap("alice@node", b"pw1", "dev-a", now)?),
            initial_session_token_hash: Some(hash_session_token(&alice_tok)),
            session_expires_at: Some(now + 600_000),
            pow_solution: None,
        },
        &state,
    )
    .await;
    dispatch_rpc(
        NodeRpcRequest::AccountBootstrap {
            req: Box::new(make_bootstrap("mallory@node", b"pw2", "dev-m", now)?),
            initial_session_token_hash: Some(hash_session_token(&mallory_tok)),
            session_expires_at: Some(now + 600_000),
            pow_solution: None,
        },
        &state,
    )
    .await;

    let alice_q = echo_server::server::compute_mailbox_queue_id("alice@node");
    let cap = [0xA1u8; 32];

    // 1. Mallory CANNOT authorize capabilities, fetch, or ACK Alice's mailbox queue!
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::MailboxAuthorize {
                queue_id: alice_q.clone(),
                capability_token: cap,
                session_token: Some(mallory_tok.clone()),
            },
            &state,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::MailboxAuthorize {
                queue_id: alice_q.clone(),
                capability_token: cap,
                session_token: Some(alice_tok.clone()),
            },
            &state,
        )
        .await,
        NodeRpcResponse::Ok
    );
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::MailboxDeliver {
                queue_id: alice_q.clone(),
                capability_token: cap,
                outer_ciphertext: b"secret-msg".to_vec(),
            },
            &state,
        )
        .await,
        NodeRpcResponse::Delivered { mailbox_seq: 1 }
    ));

    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::MailboxFetch {
                queue_id: alice_q.clone(),
                after_seq: 0,
                session_token: None,
            },
            &state,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::MailboxBatchAck {
                queue_id: alice_q.clone(),
                up_to_seq: 1,
                session_token: Some(mallory_tok.clone()),
            },
            &state,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    // 2. Mallory CANNOT revoke Alice's device!
    assert!(matches!(
        dispatch_rpc(
            NodeRpcRequest::RevokeDevice {
                revocation: DeviceRevocationRecord {
                    device_id: "dev-a".to_owned(),
                    uid: "alice@node".to_owned(),
                    revocation_cert: b"forged".to_vec(),
                    revoked_at: now,
                },
                session_token: Some(mallory_tok),
            },
            &state,
        )
        .await,
        NodeRpcResponse::Error { .. }
    ));

    // 3. Passing `now_ms: 0` CANNOT bypass an expired session token!
    let expired_hash = hash_session_token(b"already-expired-tok");
    store.store_session_token_hash(echo_server::store::SessionTokenRecord {
        token_hash: expired_hash,
        device_id: "dev-a".to_owned(),
        expires_at: now.saturating_sub(1_000),
    })?;
    assert_eq!(
        dispatch_rpc(
            NodeRpcRequest::VerifySessionToken {
                token_hash: expired_hash,
                now_ms: 0,
            },
            &state,
        )
        .await,
        NodeRpcResponse::SessionValid {
            valid: false,
            device_id: None,
        }
    );

    // 4. Expired envelopes are hidden from fetch and purged cleanly.
    store.mailbox_deliver_idempotent(&alice_q, &cap, b"expired-msg".to_vec(), now.saturating_sub(1))?;
    let fetched = store.mailbox_fetch_since(&alice_q, 0)?;
    assert_eq!(fetched.len(), 1, "expired envelope must be filtered out");
    let purged = store.purge_expired(now)?;
    assert!(purged >= 2, "expected expired envelope + expired token purged");

    Ok(())
}
