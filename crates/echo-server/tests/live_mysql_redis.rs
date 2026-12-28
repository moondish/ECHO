//! Live integration test suite against real MySQL/MariaDB + dual Redis instances.
//!
//! Activated when `ECHO_TEST_MYSQL_URL`, `ECHO_TEST_REDIS_URL`, and
//! `ECHO_TEST_REDIS_EPHEMERAL_URL` are provided in the environment (e.g. GitHub Actions
//! `services:` job). When unset, tests skip cleanly so offline `cargo test` stays green.

#![cfg(feature = "store-mariadb-redis")]
#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::sync::Arc;

use echo_server::store::mariadb::MariaDbConfig;
use echo_server::store::migrate::migrate_store;
use echo_server::store::mysql_live::LiveMySqlStore;
use echo_server::store::redis_live::LiveRedisHotStore;
use echo_server::store::sqlite::SqliteStore;
use echo_server::store::{
    current_unix_ms, hash_session_token, validate_zero_sensitive_columns, AccountBootstrapRequest,
    AccountRecord, AccountStatus, DeviceRecord, DeviceRevocationRecord, HotStore,
    MariaDbStoreConfig, OpaqueRecordRow, PreKeyRecord, RedisStoreConfig, RootKeyBackupRow,
    ServerStore, SessionTokenRecord,
};

fn make_bootstrap(uid: &str, device_id: &str, now: u64) -> AccountBootstrapRequest {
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
            registration_record: vec![0xBB; 128],
            opaque_suite_version: 2,
            updated_at: now,
        },
        initial_device: DeviceRecord {
            device_id: device_id.to_owned(),
            uid: uid.to_owned(),
            certificate: vec![0xCC; 96],
            platform: "linux".to_owned(),
            last_seen_at: now,
            updated_at: now,
        },
        initial_prekeys: vec![
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 1,
                key_id: 1,
                pubkey_bundle: vec![1u8; 32],
                one_time: true,
                created_at: now,
            },
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 1,
                key_id: 2,
                pubkey_bundle: vec![2u8; 32],
                one_time: true,
                created_at: now,
            },
            PreKeyRecord {
                device_id: device_id.to_owned(),
                alg_id: 1,
                key_id: 100,
                pubkey_bundle: vec![0xEE; 32],
                one_time: false,
                created_at: now,
            },
        ],
        root_key_backup: Some(RootKeyBackupRow {
            uid: uid.to_owned(),
            ciphertext: vec![0xDD; 48],
            version: 1,
            updated_at: now,
        }),
    }
}

#[test]
fn live_mysql_store_crud_for_update_skip_locked_and_sqlite_migration() {
    let Ok(mysql_url) = std::env::var("ECHO_TEST_MYSQL_URL") else {
        eprintln!("skipping live_mysql_store test: ECHO_TEST_MYSQL_URL not set");
        return;
    };

    let cfg = MariaDbConfig::new(MariaDbStoreConfig {
        url: mysql_url,
        max_connections: 16,
        read_replica_urls: Vec::new(),
    })
    .ok();
    assert!(cfg.is_some());
    let Some(cfg) = cfg else {
        return;
    };

    let store_res = LiveMySqlStore::connect(cfg);
    assert!(
        store_res.is_ok(),
        "LiveMySqlStore::connect failed: {:?}",
        store_res.err()
    );
    let Ok(store) = store_res else {
        return;
    };
    let store = Arc::new(store);

    // 1. Verify schema redline against live INFORMATION_SCHEMA.COLUMNS
    let schema = store.inspect_schema_columns().ok();
    assert!(schema.is_some());
    if let Some(cols) = schema {
        assert!(validate_zero_sensitive_columns(&cols).is_ok());
        assert!(cols.iter().any(|(t, _)| t == "accounts"));
        assert!(cols.iter().any(|(t, _)| t == "prekeys"));
        assert!(cols.iter().any(|(t, _)| t == "mailbox_envelopes"));
    }

    let now = current_unix_ms();
    let suffix = now % 1_000_000;
    let uid_upper = format!("Alice{suffix}@live.echo");
    let uid_lower = format!("alice{suffix}@live.echo");
    let dev_upper = format!("dev-upper-{suffix}");
    let dev_lower = format!("dev-lower-{suffix}");

    // 2. Case-sensitive local-part accounts MUST both succeed and be distinct
    assert!(store
        .register_account_bootstrap(make_bootstrap(&uid_upper, &dev_upper, now))
        .is_ok());
    assert!(store
        .register_account_bootstrap(make_bootstrap(&uid_lower, &dev_lower, now))
        .is_ok());
    assert!(store
        .register_account_bootstrap(make_bootstrap(&uid_upper, &format!("dup-{suffix}"), now))
        .is_err());

    let got_upper = store.get_account(&uid_upper).ok().flatten();
    let got_lower = store.get_account(&uid_lower).ok().flatten();
    assert_eq!(got_upper.map(|a| a.uid), Some(uid_upper.clone()));
    assert_eq!(got_lower.map(|a| a.uid), Some(uid_lower.clone()));

    // 3. Concurrent FOR UPDATE SKIP LOCKED one-time PreKey pop (10 keys, 10 threads)
    let mut bulk = Vec::new();
    for key_id in 10u32..20u32 {
        bulk.push(PreKeyRecord {
            device_id: dev_lower.clone(),
            alg_id: 2,
            key_id,
            pubkey_bundle: vec![key_id as u8; 32],
            one_time: true,
            created_at: now,
        });
    }
    assert_eq!(store.publish_prekeys(bulk).ok(), Some(10));

    let mut handles = Vec::new();
    for _ in 0..10 {
        let s = Arc::clone(&store);
        let d = dev_lower.clone();
        handles.push(std::thread::spawn(move || {
            s.fetch_component_prekeys(&d, &[2]).ok()
        }));
    }
    let mut popped_ids = HashSet::new();
    for h in handles {
        if let Ok(Some(keys)) = h.join() {
            assert_eq!(keys.len(), 1);
            assert!(keys[0].one_time);
            assert!(popped_ids.insert(keys[0].key_id));
        }
    }
    assert_eq!(popped_ids.len(), 10);

    // 4. Mailbox capability + idempotent delivery + fetch + batch ack
    let queue_id = format!("q-{suffix}").into_bytes();
    let cap = [0x42u8; 32];
    assert!(store.mailbox_authorize_cap(&queue_id, &uid_upper, cap).is_ok());
    let seq1 = store
        .mailbox_deliver_idempotent(&queue_id, &cap, b"hello-mysql".to_vec(), now + 60_000)
        .ok();
    let seq1_dup = store
        .mailbox_deliver_idempotent(&queue_id, &cap, b"hello-mysql".to_vec(), now + 60_000)
        .ok();
    assert_eq!(seq1, Some(1));
    assert_eq!(seq1_dup, Some(1));
    let fetched = store.mailbox_fetch_since(&queue_id, 0).ok();
    assert_eq!(fetched.as_ref().map(Vec::len), Some(1));
    assert_eq!(store.mailbox_batch_ack(&queue_id, 1).ok(), Some(1));
    assert_eq!(
        store.mailbox_fetch_since(&queue_id, 0).ok().map(|v| v.len()),
        Some(0)
    );

    // 5. Session token verification + atomic device revocation
    let tok_hash = hash_session_token(format!("raw-tok-{suffix}").as_bytes());
    assert!(store
        .store_session_token_hash(SessionTokenRecord {
            token_hash: tok_hash,
            device_id: dev_upper.clone(),
            expires_at: now + 300_000,
        })
        .is_ok());
    assert!(store
        .verify_session_token_hash(&tok_hash, now)
        .ok()
        .flatten()
        .is_some());
    assert!(store
        .revoke_device(DeviceRevocationRecord {
            device_id: dev_upper.clone(),
            uid: uid_upper.clone(),
            revocation_cert: vec![0x99; 64],
            revoked_at: now + 1,
        })
        .is_ok());
    assert!(store.is_device_revoked(&dev_upper).ok() == Some(true));
    assert!(store
        .verify_session_token_hash(&tok_hash, now)
        .ok()
        .flatten()
        .is_none());

    // 6. Real SQLite -> LiveMySqlStore migration verification (BLAKE3 digest match)
    let sqlite_res = SqliteStore::open_in_memory();
    assert!(sqlite_res.is_ok());
    if let Ok(sqlite) = sqlite_res {
        // Export current live DB into SQLite and re-verify digests match identically!
        let report = migrate_store(store.as_ref(), &sqlite, false).ok();
        assert!(report.is_some());
        if let Some(r) = report {
            assert!(r.verified, "BLAKE3 table digests must match identically");
            assert!(r.copied_rows >= 4);
        }
    }
}

#[test]
fn live_redis_hot_store_ephemeral_cache_ratelimit_and_pubsub() {
    let (Ok(cache_url), Ok(ephemeral_url)) = (
        std::env::var("ECHO_TEST_REDIS_URL"),
        std::env::var("ECHO_TEST_REDIS_EPHEMERAL_URL"),
    ) else {
        eprintln!("skipping live_redis_hot_store test: ECHO_TEST_REDIS_URL / ECHO_TEST_REDIS_EPHEMERAL_URL not set");
        return;
    };

    let hot_res = LiveRedisHotStore::connect(RedisStoreConfig {
        url: cache_url,
        ephemeral_url,
    });
    assert!(
        hot_res.is_ok(),
        "LiveRedisHotStore::connect failed: {:?}",
        hot_res.err()
    );
    let Ok(hot) = hot_res else {
        return;
    };

    assert_eq!(hot.assert_ephemeral_non_persistent().ok(), Some(true));

    // Ephemeral one-time GETDEL
    let otp_key = format!("otp:live-test-{}", current_unix_ms());
    assert!(hot.set_ephemeral(&otp_key, b"654321".to_vec(), 30).is_ok());
    assert_eq!(hot.get_ephemeral(&otp_key).ok().flatten(), Some(b"654321".to_vec()));
    assert_eq!(hot.take_ephemeral(&otp_key).ok().flatten(), Some(b"654321".to_vec()));
    assert_eq!(hot.take_ephemeral(&otp_key).ok().flatten(), None);

    // Cache refuses ephemeral prefixes
    assert!(hot.set_cache("otp:forbidden", b"x".to_vec(), 30).is_err());

    // Cache CRUD + prefix invalidation
    let prefix = format!("sess:live-{}:", current_unix_ms());
    let k1 = format!("{prefix}1");
    let k2 = format!("{prefix}2");
    assert!(hot.set_cache(&k1, b"v1".to_vec(), 60).is_ok());
    assert!(hot.set_cache(&k2, b"v2".to_vec(), 60).is_ok());
    assert_eq!(hot.get_cache(&k1).ok().flatten(), Some(b"v1".to_vec()));
    assert_eq!(hot.delete_cache_prefix(&prefix).ok(), Some(2));
    assert_eq!(hot.get_cache(&k1).ok().flatten(), None);

    // Rate limiting
    let rl_key = format!("user-{}", current_unix_ms());
    assert_eq!(hot.check_rate_limit("login", &rl_key, 2, 60).ok(), Some(true));
    assert_eq!(hot.check_rate_limit("login", &rl_key, 2, 60).ok(), Some(true));
    assert_eq!(hot.check_rate_limit("login", &rl_key, 2, 60).ok(), Some(false));

    // Revocation Pub/Sub
    let mut rx = hot.subscribe_revocations();
    assert!(hot.publish_revocation("dev-live-revoked").is_ok());
    let received = rx.try_recv().ok();
    assert_eq!(received.as_deref(), Some("dev-live-revoked"));
}
