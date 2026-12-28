//! Live MySQL 8.x / MariaDB 10.11+ / 11+ [`ServerStore`] driver powered by the pure-Rust
//! `mysql` crate (enabled with `--features store-mariadb-redis`).
//!
//! Features:
//! - Automatic idempotent DDL bootstrap from `migrations/mariadb/0001_init.sql`
//! - Startup zero-sensitive-column redline verification against `INFORMATION_SCHEMA.COLUMNS`
//! - Atomic `START TRANSACTION` registration bootstrap & device revocation
//! - Real InnoDB `SELECT ... FOR UPDATE SKIP LOCKED` + `DELETE` one-time PreKey pop
//! - Optional read-replica connection pools with atomic round-robin routing
//! - Byte-for-byte BLAKE3-verified snapshot export/import compatible with [`crate::store::sqlite::SqliteStore`]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use mysql::prelude::Queryable;
use mysql::{Opts, OptsBuilder, Pool, PoolConstraints, PoolOpts, PooledConn, TxOpts};
use subtle::ConstantTimeEq;

use crate::auth::ServerError;
use crate::store::mariadb::{MariaDbConfig, MariaDbSqlDialect, MARIADB_INIT_SQL};
use crate::store::{
    compute_envelope_id, current_unix_ms, extract_uid_local_part, validate_zero_sensitive_columns,
    AccountBootstrapRequest, AccountRecord, AccountStatus, AuditEventRecord, ColdSnapshot,
    DeviceRecord, DeviceRevocationRecord, MailboxCapabilityRecord, MailboxEnvelopeRecord,
    MailboxQueueRecord, OpaqueRecordRow, PreKeyRecord, RootKeyBackupRow, ServerStore,
    SessionTokenRecord, TableDigest,
};

type MailboxEnvelopeSqlRow = (Vec<u8>, Vec<u8>, u64, Vec<u8>, u64);
type AuditEventSqlRow = (u64, String, String, Option<Vec<u8>>, u64);

/// Live MySQL 8.x / MariaDB 10.11+ / 11+ connection-pooled [`ServerStore`].
pub struct LiveMySqlStore {
    primary: Pool,
    read_replicas: Vec<Pool>,
    read_replica_rr: AtomicUsize,
    sanitized_url: String,
    max_connections: u32,
}

impl std::fmt::Debug for LiveMySqlStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveMySqlStore")
            .field("url", &self.sanitized_url)
            .field("max_connections", &self.max_connections)
            .field("read_replicas", &self.read_replicas.len())
            .finish()
    }
}

fn normalize_mysql_url(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("mariadb://") {
        format!("mysql://{rest}")
    } else {
        raw.to_owned()
    }
}

fn sanitize_url_for_logs(raw: &str) -> String {
    match raw.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((_, host_part)) => format!("{scheme}://***@{host_part}"),
            None => raw.to_owned(),
        },
        None => raw.to_owned(),
    }
}

fn build_pool(raw_url: &str, max_connections: u32) -> Result<Pool, ServerError> {
    let normalized = normalize_mysql_url(raw_url);
    let opts = Opts::from_url(&normalized).map_err(|e| {
        ServerError::InvalidRequest(format!(
            "invalid MySQL/MariaDB URL '{}': {e}",
            sanitize_url_for_logs(raw_url)
        ))
    })?;
    let max_conns = (max_connections.max(2)) as usize;
    let min_conns = 1usize.min(max_conns);
    let constraints = PoolConstraints::new(min_conns, max_conns).ok_or_else(|| {
        ServerError::InvalidRequest(format!(
            "invalid MySQL/MariaDB pool constraints (min={min_conns}, max={max_conns})"
        ))
    })?;
    let pool_opts = PoolOpts::default().with_constraints(constraints);
    let builder = OptsBuilder::from_opts(opts).pool_opts(pool_opts);
    Pool::new(builder).map_err(|e| {
        ServerError::Storage(format!(
            "failed to connect to MySQL/MariaDB '{}': {e}",
            sanitize_url_for_logs(raw_url)
        ))
    })
}

fn split_sql_statements(script: &str) -> Vec<String> {
    let mut statements = Vec::new();
    let mut current = String::new();
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("--") {
            continue;
        }
        current.push_str(line);
        current.push('\n');
        if trimmed.ends_with(';') {
            let stmt = current.trim().trim_end_matches(';').trim().to_owned();
            if !stmt.is_empty() {
                statements.push(stmt);
            }
            current.clear();
        }
    }
    let tail = current.trim().trim_end_matches(';').trim().to_owned();
    if !tail.is_empty() {
        statements.push(tail);
    }
    statements
}

fn map_mysql_err(ctx: &str, err: mysql::Error) -> ServerError {
    ServerError::Storage(format!("mysql {ctx}: {err}"))
}

fn bytes_to_array32(bytes: Vec<u8>, col: &str) -> Result<[u8; 32], ServerError> {
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| {
        ServerError::Storage(format!(
            "mysql column '{col}' expected 32 bytes, got {}",
            bytes.len()
        ))
    })
}

impl LiveMySqlStore {
    /// Connects to a live MySQL 8.x or MariaDB 10.11+ / 11+ database, applies the
    /// idempotent schema from `migrations/mariadb/0001_init.sql`, and verifies that
    /// `INFORMATION_SCHEMA.COLUMNS` contains zero forbidden sensitive columns.
    pub fn connect(config: MariaDbConfig) -> Result<Self, ServerError> {
        let max_connections = config.inner.max_connections.max(2);
        let primary = build_pool(&config.inner.url, max_connections)?;

        let mut read_replicas = Vec::with_capacity(config.inner.read_replica_urls.len());
        for replica_url in &config.inner.read_replica_urls {
            read_replicas.push(build_pool(replica_url, max_connections)?);
        }

        let store = Self {
            primary,
            read_replicas,
            read_replica_rr: AtomicUsize::new(0),
            sanitized_url: sanitize_url_for_logs(&config.inner.url),
            max_connections,
        };

        let existing_schema = store.inspect_schema_columns()?;
        let core_tables = [
            "accounts",
            "opaque_records",
            "root_key_backups",
            "devices",
            "prekeys",
            "session_tokens",
            "device_revocations",
            "mailbox_queues",
            "mailbox_capabilities",
            "mailbox_envelopes",
            "audit_events",
        ];
        let all_core_present = core_tables
            .iter()
            .all(|t| existing_schema.iter().any(|(name, _)| name == t));

        let schema_cols = if all_core_present {
            existing_schema
        } else {
            store.apply_migrations()?;
            store.inspect_schema_columns()?
        };
        validate_zero_sensitive_columns(&schema_cols)?;
        Ok(store)
    }

    fn apply_migrations(&self) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        for stmt in split_sql_statements(MARIADB_INIT_SQL) {
            conn.query_drop(&stmt)
                .map_err(|e| map_mysql_err("migration DDL", e))?;
        }
        Ok(())
    }

    fn primary_conn(&self) -> Result<PooledConn, ServerError> {
        self.primary
            .get_conn()
            .map_err(|e| map_mysql_err("get primary connection", e))
    }

    fn read_conn(&self) -> Result<PooledConn, ServerError> {
        if self.read_replicas.is_empty() {
            return self.primary_conn();
        }
        let idx = self.read_replica_rr.fetch_add(1, Ordering::Relaxed) % self.read_replicas.len();
        match self.read_replicas[idx].get_conn() {
            Ok(conn) => Ok(conn),
            Err(_) => self.primary_conn(),
        }
    }
}

impl ServerStore for LiveMySqlStore {
    fn backend_name(&self) -> &'static str {
        "mariadb"
    }

    fn register_account_bootstrap(&self, req: AccountBootstrapRequest) -> Result<(), ServerError> {
        if req.opaque.uid != req.account.uid || req.initial_device.uid != req.account.uid {
            return Err(ServerError::InvalidRequest(
                "bootstrap account, opaque, and initial_device UIDs must match".into(),
            ));
        }
        if let Some(ref bak) = req.root_key_backup {
            if bak.uid != req.account.uid {
                return Err(ServerError::InvalidRequest(
                    "bootstrap root_key_backup UID must match account UID".into(),
                ));
            }
        }
        for pk in &req.initial_prekeys {
            if pk.device_id != req.initial_device.device_id {
                return Err(ServerError::InvalidRequest(
                    "bootstrap prekey device_id must match initial_device".into(),
                ));
            }
        }

        let local_part = extract_uid_local_part(&req.account.uid)?;
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start register_account_bootstrap tx", e))?;

        let existing: Option<String> = tx
            .exec_first(
                "SELECT uid FROM accounts WHERE uid = ? OR SUBSTRING_INDEX(uid, '@', 1) = ? LIMIT 1 FOR UPDATE",
                (&req.account.uid, local_part),
            )
            .map_err(|e| map_mysql_err("check account uniqueness", e))?;

        if let Some(existing_uid) = existing {
            return Err(ServerError::Conflict(format!(
                "username '{}' is already registered on this node as '{}'",
                local_part, existing_uid
            )));
        }

        tx.exec_drop(
            "INSERT INTO accounts (uid, root_pubkey, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
            (
                &req.account.uid,
                &req.account.root_pubkey,
                req.account.status.as_u8(),
                req.account.created_at,
                req.account.updated_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert account", e))?;

        tx.exec_drop(
            "INSERT INTO opaque_records (uid, registration_record, opaque_suite_version, updated_at) VALUES (?, ?, ?, ?)",
            (
                &req.opaque.uid,
                &req.opaque.registration_record,
                req.opaque.opaque_suite_version,
                req.opaque.updated_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert opaque_record", e))?;

        if let Some(ref bak) = req.root_key_backup {
            tx.exec_drop(
                "INSERT INTO root_key_backups (uid, ciphertext, version, updated_at) VALUES (?, ?, ?, ?)",
                (&bak.uid, &bak.ciphertext, bak.version, bak.updated_at),
            )
            .map_err(|e| map_mysql_err("insert root_key_backup", e))?;
        }

        tx.exec_drop(
            "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                &req.initial_device.device_id,
                &req.initial_device.uid,
                &req.initial_device.certificate,
                &req.initial_device.platform,
                req.initial_device.last_seen_at,
                req.initial_device.updated_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert initial device", e))?;

        for pk in &req.initial_prekeys {
            tx.exec_drop(
                "INSERT INTO prekeys (device_id, alg_id, key_id, pubkey_bundle, one_time, created_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE pubkey_bundle = VALUES(pubkey_bundle), one_time = VALUES(one_time), created_at = VALUES(created_at)",
                (
                    &pk.device_id,
                    pk.alg_id,
                    pk.key_id,
                    &pk.pubkey_bundle,
                    u8::from(pk.one_time),
                    pk.created_at,
                ),
            )
            .map_err(|e| map_mysql_err("insert initial prekey", e))?;
        }

        tx.commit()
            .map_err(|e| map_mysql_err("commit register_account_bootstrap", e))
    }

    fn get_account(&self, uid: &str) -> Result<Option<AccountRecord>, ServerError> {
        let mut conn = self.read_conn()?;
        let row: Option<(String, Vec<u8>, u8, u64, u64)> = conn
            .exec_first(
                "SELECT uid, root_pubkey, status, created_at, updated_at FROM accounts WHERE uid = ? LIMIT 1",
                (uid,),
            )
            .map_err(|e| map_mysql_err("get_account", e))?;
        row.map(|(uid, root_pubkey, status, created_at, updated_at)| {
            Ok(AccountRecord {
                uid,
                root_pubkey,
                status: AccountStatus::from_u8(status)?,
                created_at,
                updated_at,
            })
        })
        .transpose()
    }

    fn get_account_by_local_part(
        &self,
        local_part: &str,
    ) -> Result<Option<AccountRecord>, ServerError> {
        let mut conn = self.read_conn()?;
        let row: Option<(String, Vec<u8>, u8, u64, u64)> = conn
            .exec_first(
                "SELECT uid, root_pubkey, status, created_at, updated_at FROM accounts WHERE SUBSTRING_INDEX(uid, '@', 1) = ? LIMIT 1",
                (local_part,),
            )
            .map_err(|e| map_mysql_err("get_account_by_local_part", e))?;
        row.map(|(uid, root_pubkey, status, created_at, updated_at)| {
            Ok(AccountRecord {
                uid,
                root_pubkey,
                status: AccountStatus::from_u8(status)?,
                created_at,
                updated_at,
            })
        })
        .transpose()
    }

    fn get_opaque_record(&self, uid: &str) -> Result<Option<OpaqueRecordRow>, ServerError> {
        let mut conn = self.read_conn()?;
        let row: Option<(String, Vec<u8>, u32, u64)> = conn
            .exec_first(
                "SELECT uid, registration_record, opaque_suite_version, updated_at FROM opaque_records WHERE uid = ? LIMIT 1",
                (uid,),
            )
            .map_err(|e| map_mysql_err("get_opaque_record", e))?;
        Ok(row.map(
            |(uid, registration_record, opaque_suite_version, updated_at)| OpaqueRecordRow {
                uid,
                registration_record,
                opaque_suite_version,
                updated_at,
            },
        ))
    }

    fn get_root_key_backup(&self, uid: &str) -> Result<Option<RootKeyBackupRow>, ServerError> {
        let mut conn = self.read_conn()?;
        let row: Option<(String, Vec<u8>, u32, u64)> = conn
            .exec_first(
                "SELECT uid, ciphertext, version, updated_at FROM root_key_backups WHERE uid = ? LIMIT 1",
                (uid,),
            )
            .map_err(|e| map_mysql_err("get_root_key_backup", e))?;
        Ok(
            row.map(|(uid, ciphertext, version, updated_at)| RootKeyBackupRow {
                uid,
                ciphertext,
                version,
                updated_at,
            }),
        )
    }

    fn upsert_root_key_backup(&self, backup: RootKeyBackupRow) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        let exists: Option<u8> = conn
            .exec_first("SELECT 1 FROM accounts WHERE uid = ? LIMIT 1", (&backup.uid,))
            .map_err(|e| map_mysql_err("check account for backup", e))?;
        if exists.is_none() {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown account '{}'",
                backup.uid
            )));
        }
        conn.exec_drop(
            "INSERT INTO root_key_backups (uid, ciphertext, version, updated_at) VALUES (?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE ciphertext = VALUES(ciphertext), version = VALUES(version), updated_at = VALUES(updated_at)",
            (
                &backup.uid,
                &backup.ciphertext,
                backup.version,
                backup.updated_at,
            ),
        )
        .map_err(|e| map_mysql_err("upsert_root_key_backup", e))
    }

    fn register_device(&self, device: DeviceRecord) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start register_device tx", e))?;

        let acc_exists: Option<u8> = tx
            .exec_first("SELECT 1 FROM accounts WHERE uid = ? LIMIT 1", (&device.uid,))
            .map_err(|e| map_mysql_err("check account for device", e))?;
        if acc_exists.is_none() {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown account '{}'",
                device.uid
            )));
        }

        let revoked: Option<u8> = tx
            .exec_first(
                "SELECT 1 FROM device_revocations WHERE device_id = ? LIMIT 1",
                (&device.device_id,),
            )
            .map_err(|e| map_mysql_err("check device revocation", e))?;
        if revoked.is_some() {
            return Err(ServerError::Unauthorized(format!(
                "device '{}' has been revoked",
                device.device_id
            )));
        }

        tx.exec_drop(
            "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE uid = VALUES(uid), certificate = VALUES(certificate), platform = VALUES(platform), last_seen_at = VALUES(last_seen_at), updated_at = VALUES(updated_at)",
            (
                &device.device_id,
                &device.uid,
                &device.certificate,
                &device.platform,
                device.last_seen_at,
                device.updated_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert device", e))?;

        tx.commit()
            .map_err(|e| map_mysql_err("commit register_device", e))
    }

    fn list_devices(&self, uid: &str) -> Result<Vec<DeviceRecord>, ServerError> {
        let mut conn = self.read_conn()?;
        let rows: Vec<(String, String, Vec<u8>, String, u64, u64)> = conn
            .exec(
                "SELECT d.device_id, d.uid, d.certificate, d.platform, d.last_seen_at, d.updated_at \
                 FROM devices d \
                 LEFT JOIN device_revocations r ON d.device_id = r.device_id \
                 WHERE d.uid = ? AND r.device_id IS NULL \
                 ORDER BY d.device_id ASC",
                (uid,),
            )
            .map_err(|e| map_mysql_err("list_devices", e))?;
        Ok(rows
            .into_iter()
            .map(
                |(device_id, uid, certificate, platform, last_seen_at, updated_at)| DeviceRecord {
                    device_id,
                    uid,
                    certificate,
                    platform,
                    last_seen_at,
                    updated_at,
                },
            )
            .collect())
    }

    fn get_device_uid(&self, device_id: &str) -> Result<Option<String>, ServerError> {
        let mut conn = self.read_conn()?;
        let uid: Option<String> = conn
            .exec_first(
                "SELECT d.uid FROM devices d \
                 LEFT JOIN device_revocations r ON d.device_id = r.device_id \
                 WHERE d.device_id = ? AND r.device_id IS NULL \
                 LIMIT 1",
                (device_id,),
            )
            .map_err(|e| map_mysql_err("get_device_uid", e))?;
        Ok(uid)
    }

    fn purge_expired(&self, now_ms: u64) -> Result<usize, ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start purge_expired tx", e))?;

        tx.exec_drop(
            "DELETE FROM mailbox_envelopes WHERE expire_at <= ?",
            (now_ms,),
        )
        .map_err(|e| map_mysql_err("purge mailbox_envelopes", e))?;
        let env_deleted = tx.affected_rows();

        tx.exec_drop(
            "DELETE FROM session_tokens WHERE expires_at <= ?",
            (now_ms,),
        )
        .map_err(|e| map_mysql_err("purge session_tokens", e))?;
        let tok_deleted = tx.affected_rows();

        tx.commit()
            .map_err(|e| map_mysql_err("commit purge_expired", e))?;
        Ok(usize::try_from(env_deleted.saturating_add(tok_deleted)).unwrap_or(usize::MAX))
    }

    fn revoke_device(&self, revocation: DeviceRevocationRecord) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start revoke_device tx", e))?;

        tx.exec_drop(
            MariaDbSqlDialect::REVOKE_DEVICE_TX_SQL[0],
            (
                &revocation.device_id,
                &revocation.uid,
                &revocation.revocation_cert,
                revocation.revoked_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert device_revocations", e))?;

        tx.exec_drop(
            MariaDbSqlDialect::REVOKE_DEVICE_TX_SQL[1],
            (&revocation.device_id,),
        )
        .map_err(|e| map_mysql_err("delete session_tokens on revoke", e))?;

        tx.exec_drop(
            MariaDbSqlDialect::REVOKE_DEVICE_TX_SQL[2],
            (&revocation.device_id,),
        )
        .map_err(|e| map_mysql_err("delete prekeys on revoke", e))?;

        tx.commit()
            .map_err(|e| map_mysql_err("commit revoke_device", e))
    }

    fn is_device_revoked(&self, device_id: &str) -> Result<bool, ServerError> {
        let mut conn = self.read_conn()?;
        let found: Option<u8> = conn
            .exec_first(
                "SELECT 1 FROM device_revocations WHERE device_id = ? LIMIT 1",
                (device_id,),
            )
            .map_err(|e| map_mysql_err("is_device_revoked", e))?;
        Ok(found.is_some())
    }

    fn publish_prekeys(&self, prekeys: Vec<PreKeyRecord>) -> Result<usize, ServerError> {
        if prekeys.is_empty() {
            return Ok(0);
        }
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start publish_prekeys tx", e))?;

        for pk in &prekeys {
            let revoked: Option<u8> = tx
                .exec_first(
                    "SELECT 1 FROM device_revocations WHERE device_id = ? LIMIT 1",
                    (&pk.device_id,),
                )
                .map_err(|e| map_mysql_err("check revoked device for prekey", e))?;
            if revoked.is_some() {
                return Err(ServerError::Unauthorized(format!(
                    "cannot publish prekeys for revoked device '{}'",
                    pk.device_id
                )));
            }
            let dev_exists: Option<u8> = tx
                .exec_first(
                    "SELECT 1 FROM devices WHERE device_id = ? LIMIT 1",
                    (&pk.device_id,),
                )
                .map_err(|e| map_mysql_err("check device exists for prekey", e))?;
            if dev_exists.is_none() {
                return Err(ServerError::Storage(format!(
                    "foreign key violation: unknown device '{}'",
                    pk.device_id
                )));
            }
            tx.exec_drop(
                "INSERT INTO prekeys (device_id, alg_id, key_id, pubkey_bundle, one_time, created_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE pubkey_bundle = VALUES(pubkey_bundle), one_time = VALUES(one_time), created_at = VALUES(created_at)",
                (
                    &pk.device_id,
                    pk.alg_id,
                    pk.key_id,
                    &pk.pubkey_bundle,
                    u8::from(pk.one_time),
                    pk.created_at,
                ),
            )
            .map_err(|e| map_mysql_err("upsert prekey", e))?;
        }

        let count = prekeys.len();
        tx.commit()
            .map_err(|e| map_mysql_err("commit publish_prekeys", e))?;
        Ok(count)
    }

    fn fetch_component_prekeys(
        &self,
        device_id: &str,
        alg_ids: &[u32],
    ) -> Result<Vec<PreKeyRecord>, ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start fetch_component_prekeys tx", e))?;

        let revoked: Option<u8> = tx
            .exec_first(
                "SELECT 1 FROM device_revocations WHERE device_id = ? LIMIT 1",
                (device_id,),
            )
            .map_err(|e| map_mysql_err("check revoked in fetch_component_prekeys", e))?;
        if revoked.is_some() {
            return Err(ServerError::Unauthorized(format!(
                "device '{device_id}' has been revoked"
            )));
        }

        let mut results = Vec::with_capacity(alg_ids.len());
        for &alg_id in alg_ids {
            let one_time: Option<(String, u32, u32, Vec<u8>, u8, u64)> = tx
                .exec_first(
                    MariaDbSqlDialect::POP_ONE_TIME_PREKEY_SELECT_SQL,
                    (device_id, alg_id),
                )
                .map_err(|e| map_mysql_err("pop one-time prekey FOR UPDATE SKIP LOCKED", e))?;

            if let Some((dev_id, a_id, key_id, pubkey_bundle, ot, created_at)) = one_time {
                tx.exec_drop(
                    MariaDbSqlDialect::DELETE_ONE_TIME_PREKEY_SQL,
                    (&dev_id, a_id, key_id),
                )
                .map_err(|e| map_mysql_err("delete popped one-time prekey", e))?;
                results.push(PreKeyRecord {
                    device_id: dev_id,
                    alg_id: a_id,
                    key_id,
                    pubkey_bundle,
                    one_time: ot != 0,
                    created_at,
                });
            } else {
                let reusable: Option<(String, u32, u32, Vec<u8>, u8, u64)> = tx
                    .exec_first(
                        MariaDbSqlDialect::SELECT_REUSABLE_PREKEY_SQL,
                        (device_id, alg_id),
                    )
                    .map_err(|e| map_mysql_err("select reusable prekey", e))?;
                if let Some((dev_id, a_id, key_id, pubkey_bundle, ot, created_at)) = reusable {
                    results.push(PreKeyRecord {
                        device_id: dev_id,
                        alg_id: a_id,
                        key_id,
                        pubkey_bundle,
                        one_time: ot != 0,
                        created_at,
                    });
                }
            }
        }

        tx.commit()
            .map_err(|e| map_mysql_err("commit fetch_component_prekeys", e))?;
        Ok(results)
    }

    fn store_session_token_hash(&self, record: SessionTokenRecord) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start store_session_token_hash tx", e))?;

        let revoked: Option<u8> = tx
            .exec_first(
                "SELECT 1 FROM device_revocations WHERE device_id = ? LIMIT 1",
                (&record.device_id,),
            )
            .map_err(|e| map_mysql_err("check revoked for session token", e))?;
        if revoked.is_some() {
            return Err(ServerError::Unauthorized(format!(
                "cannot issue session token for revoked device '{}'",
                record.device_id
            )));
        }

        let dev_exists: Option<u8> = tx
            .exec_first(
                "SELECT 1 FROM devices WHERE device_id = ? LIMIT 1",
                (&record.device_id,),
            )
            .map_err(|e| map_mysql_err("check device for session token", e))?;
        if dev_exists.is_none() {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown device '{}'",
                record.device_id
            )));
        }

        tx.exec_drop(
            "INSERT INTO session_tokens (token_hash, device_id, expires_at) VALUES (?, ?, ?) \
             ON DUPLICATE KEY UPDATE device_id = VALUES(device_id), expires_at = VALUES(expires_at)",
            (
                record.token_hash.as_slice(),
                &record.device_id,
                record.expires_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert session_token", e))?;

        tx.commit()
            .map_err(|e| map_mysql_err("commit store_session_token_hash", e))
    }

    fn verify_session_token_hash(
        &self,
        presented_token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<SessionTokenRecord>, ServerError> {
        let mut conn = self.read_conn()?;
        let row: Option<(Vec<u8>, String, u64)> = conn
            .exec_first(
                "SELECT s.token_hash, s.device_id, s.expires_at \
                 FROM session_tokens s \
                 LEFT JOIN device_revocations r ON s.device_id = r.device_id \
                 WHERE s.token_hash = ? AND r.device_id IS NULL \
                 LIMIT 1",
                (presented_token_hash.as_slice(),),
            )
            .map_err(|e| map_mysql_err("verify_session_token_hash", e))?;
        let Some((tok_bytes, device_id, expires_at)) = row else {
            return Ok(None);
        };
        let token_hash = bytes_to_array32(tok_bytes, "session_tokens.token_hash")?;
        if !bool::from(token_hash.ct_eq(presented_token_hash)) {
            return Ok(None);
        }
        if expires_at <= now_ms {
            return Ok(None);
        }
        Ok(Some(SessionTokenRecord {
            token_hash,
            device_id,
            expires_at,
        }))
    }

    fn mailbox_authorize_cap(
        &self,
        queue_id: &[u8],
        uid: &str,
        capability_hash: [u8; 32],
    ) -> Result<(), ServerError> {
        let now = current_unix_ms();
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start mailbox_authorize_cap tx", e))?;

        let existing_uid: Option<String> = tx
            .exec_first(
                "SELECT uid FROM mailbox_queues WHERE queue_id = ? LIMIT 1 FOR UPDATE",
                (queue_id,),
            )
            .map_err(|e| map_mysql_err("lock mailbox_queue", e))?;

        if let Some(ref existing) = existing_uid {
            if !existing.is_empty() && !uid.is_empty() && existing != uid {
                return Err(ServerError::Unauthorized(
                    "mailbox queue belongs to a different account".into(),
                ));
            }
        }

        let already_present: Option<u8> = tx
            .exec_first(
                "SELECT 1 FROM mailbox_capabilities WHERE queue_id = ? AND capability_hash = ? LIMIT 1",
                (queue_id, capability_hash.as_slice()),
            )
            .map_err(|e| map_mysql_err("check existing mailbox capability", e))?;

        if already_present.is_none() {
            let cap_count: u64 = tx
                .exec_first(
                    "SELECT COUNT(*) FROM mailbox_capabilities WHERE queue_id = ?",
                    (queue_id,),
                )
                .map_err(|e| map_mysql_err("count mailbox capabilities", e))?
                .unwrap_or(0);
            if cap_count >= 128 {
                return Err(ServerError::QuotaExceeded(
                    "mailbox capability limit (128) exceeded for queue".into(),
                ));
            }
        }

        match existing_uid {
            None => {
                tx.exec_drop(
                    "INSERT INTO mailbox_queues (queue_id, uid, next_seq, updated_at) VALUES (?, ?, 1, ?)",
                    (queue_id, uid, now),
                )
                .map_err(|e| map_mysql_err("insert mailbox_queue", e))?;
            }
            Some(existing) => {
                let effective_uid = if existing.is_empty() && !uid.is_empty() {
                    uid
                } else {
                    existing.as_str()
                };
                tx.exec_drop(
                    "UPDATE mailbox_queues SET uid = ?, updated_at = ? WHERE queue_id = ?",
                    (effective_uid, now, queue_id),
                )
                .map_err(|e| map_mysql_err("update mailbox_queue", e))?;
            }
        }

        tx.exec_drop(
            "INSERT IGNORE INTO mailbox_capabilities (queue_id, capability_hash, created_at) VALUES (?, ?, ?)",
            (queue_id, capability_hash.as_slice(), now),
        )
        .map_err(|e| map_mysql_err("insert mailbox_capability", e))?;

        tx.commit()
            .map_err(|e| map_mysql_err("commit mailbox_authorize_cap", e))
    }

    fn mailbox_revoke_cap(
        &self,
        queue_id: &[u8],
        capability_hash: &[u8; 32],
    ) -> Result<(), ServerError> {
        let mut conn = self.primary_conn()?;
        conn.exec_drop(
            "DELETE FROM mailbox_capabilities WHERE queue_id = ? AND capability_hash = ?",
            (queue_id, capability_hash.as_slice()),
        )
        .map_err(|e| map_mysql_err("mailbox_revoke_cap", e))
    }

    fn mailbox_deliver_idempotent(
        &self,
        queue_id: &[u8],
        capability_token: &[u8; 32],
        outer_ciphertext: Vec<u8>,
        expire_at: u64,
    ) -> Result<u64, ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start mailbox_deliver_idempotent tx", e))?;

        let cap_rows: Vec<Vec<u8>> = tx
            .exec(
                "SELECT capability_hash FROM mailbox_capabilities WHERE queue_id = ?",
                (queue_id,),
            )
            .map_err(|e| map_mysql_err("load mailbox capabilities", e))?;

        if cap_rows.is_empty() {
            return Err(ServerError::Unauthorized(
                "unknown mailbox queue or no authorized capability".into(),
            ));
        }

        let mut authorized = false;
        for raw_cap in cap_rows {
            let cap = bytes_to_array32(raw_cap, "mailbox_capabilities.capability_hash")?;
            if bool::from(cap.ct_eq(capability_token)) {
                authorized = true;
            }
        }
        if !authorized {
            return Err(ServerError::Unauthorized(
                "missing or invalid DeliveryCapability token".into(),
            ));
        }

        let envelope_id = compute_envelope_id(queue_id, &outer_ciphertext);

        if let Some(existing_seq) = tx
            .exec_first::<u64, _, _>(
                "SELECT mailbox_seq FROM mailbox_envelopes WHERE queue_id = ? AND envelope_id = ? LIMIT 1",
                (queue_id, envelope_id.as_slice()),
            )
            .map_err(|e| map_mysql_err("check idempotent envelope", e))?
        {
            tx.commit()
                .map_err(|e| map_mysql_err("commit idempotent mailbox hit", e))?;
            return Ok(existing_seq);
        }

        let next_seq: Option<u64> = tx
            .exec_first(
                "SELECT next_seq FROM mailbox_queues WHERE queue_id = ? LIMIT 1 FOR UPDATE",
                (queue_id,),
            )
            .map_err(|e| map_mysql_err("lock mailbox_queues for deliver", e))?;
        let seq = next_seq.ok_or_else(|| ServerError::Storage("mailbox queue missing".into()))?;

        // Re-check after acquiring queue row lock in case of concurrent duplicate delivery.
        if let Some(existing_seq) = tx
            .exec_first::<u64, _, _>(
                "SELECT mailbox_seq FROM mailbox_envelopes WHERE queue_id = ? AND envelope_id = ? LIMIT 1",
                (queue_id, envelope_id.as_slice()),
            )
            .map_err(|e| map_mysql_err("recheck idempotent envelope", e))?
        {
            tx.commit()
                .map_err(|e| map_mysql_err("commit concurrent idempotent hit", e))?;
            return Ok(existing_seq);
        }

        let now = current_unix_ms();
        let active_count: u64 = tx
            .exec_first(
                "SELECT COUNT(*) FROM mailbox_envelopes WHERE queue_id = ? AND expire_at > ?",
                (queue_id, now),
            )
            .map_err(|e| map_mysql_err("count active mailbox envelopes", e))?
            .unwrap_or(0);
        if active_count >= 20_000 {
            return Err(ServerError::QuotaExceeded(
                "mailbox queue envelope quota (20000) exceeded".into(),
            ));
        }

        tx.exec_drop(
            "UPDATE mailbox_queues SET next_seq = ?, updated_at = ? WHERE queue_id = ?",
            (seq.saturating_add(1), now, queue_id),
        )
        .map_err(|e| map_mysql_err("advance mailbox next_seq", e))?;

        tx.exec_drop(
            MariaDbSqlDialect::INSERT_MAILBOX_ENVELOPE_SQL,
            (
                queue_id,
                envelope_id.as_slice(),
                seq,
                outer_ciphertext.as_slice(),
                expire_at,
            ),
        )
        .map_err(|e| map_mysql_err("insert mailbox_envelope", e))?;

        tx.commit()
            .map_err(|e| map_mysql_err("commit mailbox_deliver_idempotent", e))?;
        Ok(seq)
    }

    fn mailbox_fetch_since(
        &self,
        queue_id: &[u8],
        after_seq: u64,
    ) -> Result<Vec<MailboxEnvelopeRecord>, ServerError> {
        let now = current_unix_ms();
        let mut conn = self.read_conn()?;
        let rows: Vec<MailboxEnvelopeSqlRow> = conn
            .exec(
                "SELECT queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at \
                 FROM mailbox_envelopes \
                 WHERE queue_id = ? AND mailbox_seq > ? AND expire_at > ? \
                 ORDER BY mailbox_seq ASC",
                (queue_id, after_seq, now),
            )
            .map_err(|e| map_mysql_err("mailbox_fetch_since", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for (qid, env_id, mailbox_seq, outer_ciphertext, expire_at) in rows {
            out.push(MailboxEnvelopeRecord {
                queue_id: qid,
                envelope_id: bytes_to_array32(env_id, "mailbox_envelopes.envelope_id")?,
                mailbox_seq,
                outer_ciphertext,
                expire_at,
            });
        }
        Ok(out)
    }

    fn mailbox_batch_ack(&self, queue_id: &[u8], up_to_seq: u64) -> Result<usize, ServerError> {
        let mut conn = self.primary_conn()?;
        conn.exec_drop(
            "DELETE FROM mailbox_envelopes WHERE queue_id = ? AND mailbox_seq <= ?",
            (queue_id, up_to_seq),
        )
        .map_err(|e| map_mysql_err("mailbox_batch_ack", e))?;
        Ok(usize::try_from(conn.affected_rows()).unwrap_or(usize::MAX))
    }

    fn append_audit_event(
        &self,
        uid: &str,
        event_type: &str,
        metadata_hmac: Option<[u8; 32]>,
        at: u64,
    ) -> Result<u64, ServerError> {
        let mut conn = self.primary_conn()?;
        let meta_slice: Option<&[u8]> = metadata_hmac.as_ref().map(|m| m.as_slice());
        conn.exec_drop(
            "INSERT INTO audit_events (uid, event_type, metadata_hmac, at) VALUES (?, ?, ?, ?)",
            (uid, event_type, meta_slice, at),
        )
        .map_err(|e| map_mysql_err("append_audit_event", e))?;
        Ok(conn.last_insert_id())
    }

    fn export_snapshot(
        &self,
        since_updated_at: Option<u64>,
        since_mailbox_seq: Option<u64>,
    ) -> Result<ColdSnapshot, ServerError> {
        let floor = since_updated_at.unwrap_or(0);
        let seq_floor = since_mailbox_seq.unwrap_or(0);
        let mut conn = self.read_conn()?;

        let account_rows: Vec<(String, Vec<u8>, u8, u64, u64)> = conn
            .exec(
                "SELECT uid, root_pubkey, status, created_at, updated_at FROM accounts WHERE updated_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export accounts", e))?;
        let mut accounts = Vec::with_capacity(account_rows.len());
        for (uid, root_pubkey, status, created_at, updated_at) in account_rows {
            accounts.push(AccountRecord {
                uid,
                root_pubkey,
                status: AccountStatus::from_u8(status)?,
                created_at,
                updated_at,
            });
        }

        let opaque_rows: Vec<(String, Vec<u8>, u32, u64)> = conn
            .exec(
                "SELECT uid, registration_record, opaque_suite_version, updated_at FROM opaque_records WHERE updated_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export opaque_records", e))?;
        let opaque_records = opaque_rows
            .into_iter()
            .map(
                |(uid, registration_record, opaque_suite_version, updated_at)| OpaqueRecordRow {
                    uid,
                    registration_record,
                    opaque_suite_version,
                    updated_at,
                },
            )
            .collect();

        let backup_rows: Vec<(String, Vec<u8>, u32, u64)> = conn
            .exec(
                "SELECT uid, ciphertext, version, updated_at FROM root_key_backups WHERE updated_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export root_key_backups", e))?;
        let root_key_backups = backup_rows
            .into_iter()
            .map(|(uid, ciphertext, version, updated_at)| RootKeyBackupRow {
                uid,
                ciphertext,
                version,
                updated_at,
            })
            .collect();

        let device_rows: Vec<(String, String, Vec<u8>, String, u64, u64)> = conn
            .exec(
                "SELECT device_id, uid, certificate, platform, last_seen_at, updated_at FROM devices WHERE updated_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export devices", e))?;
        let devices = device_rows
            .into_iter()
            .map(
                |(device_id, uid, certificate, platform, last_seen_at, updated_at)| DeviceRecord {
                    device_id,
                    uid,
                    certificate,
                    platform,
                    last_seen_at,
                    updated_at,
                },
            )
            .collect();

        let prekey_rows: Vec<(String, u32, u32, Vec<u8>, u8, u64)> = conn
            .exec(
                "SELECT device_id, alg_id, key_id, pubkey_bundle, one_time, created_at FROM prekeys WHERE created_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export prekeys", e))?;
        let prekeys = prekey_rows
            .into_iter()
            .map(
                |(device_id, alg_id, key_id, pubkey_bundle, one_time, created_at)| PreKeyRecord {
                    device_id,
                    alg_id,
                    key_id,
                    pubkey_bundle,
                    one_time: one_time != 0,
                    created_at,
                },
            )
            .collect();

        let token_rows: Vec<(Vec<u8>, String, u64)> = conn
            .query("SELECT token_hash, device_id, expires_at FROM session_tokens")
            .map_err(|e| map_mysql_err("export session_tokens", e))?;
        let mut session_tokens = Vec::with_capacity(token_rows.len());
        for (th, device_id, expires_at) in token_rows {
            session_tokens.push(SessionTokenRecord {
                token_hash: bytes_to_array32(th, "session_tokens.token_hash")?,
                device_id,
                expires_at,
            });
        }

        let rev_rows: Vec<(String, String, Vec<u8>, u64)> = conn
            .exec(
                "SELECT device_id, uid, revocation_cert, revoked_at FROM device_revocations WHERE revoked_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export device_revocations", e))?;
        let device_revocations = rev_rows
            .into_iter()
            .map(
                |(device_id, uid, revocation_cert, revoked_at)| DeviceRevocationRecord {
                    device_id,
                    uid,
                    revocation_cert,
                    revoked_at,
                },
            )
            .collect();

        let mq_rows: Vec<(Vec<u8>, String, u64, u64)> = conn
            .exec(
                "SELECT queue_id, uid, next_seq, updated_at FROM mailbox_queues WHERE updated_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export mailbox_queues", e))?;
        let mailbox_queues = mq_rows
            .into_iter()
            .map(|(queue_id, uid, next_seq, updated_at)| MailboxQueueRecord {
                queue_id,
                uid,
                next_seq,
                updated_at,
            })
            .collect();

        let cap_rows: Vec<(Vec<u8>, Vec<u8>, u64)> = conn
            .exec(
                "SELECT queue_id, capability_hash, created_at FROM mailbox_capabilities WHERE created_at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export mailbox_capabilities", e))?;
        let mut mailbox_capabilities = Vec::with_capacity(cap_rows.len());
        for (queue_id, ch, created_at) in cap_rows {
            mailbox_capabilities.push(MailboxCapabilityRecord {
                queue_id,
                capability_hash: bytes_to_array32(ch, "mailbox_capabilities.capability_hash")?,
                created_at,
            });
        }

        let env_rows: Vec<MailboxEnvelopeSqlRow> = conn
            .exec(
                "SELECT queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at FROM mailbox_envelopes WHERE mailbox_seq > ?",
                (seq_floor,),
            )
            .map_err(|e| map_mysql_err("export mailbox_envelopes", e))?;
        let mut mailbox_envelopes = Vec::with_capacity(env_rows.len());
        for (queue_id, eid, mailbox_seq, outer_ciphertext, expire_at) in env_rows {
            mailbox_envelopes.push(MailboxEnvelopeRecord {
                queue_id,
                envelope_id: bytes_to_array32(eid, "mailbox_envelopes.envelope_id")?,
                mailbox_seq,
                outer_ciphertext,
                expire_at,
            });
        }

        let audit_rows: Vec<AuditEventSqlRow> = conn
            .exec(
                "SELECT id, uid, event_type, metadata_hmac, at FROM audit_events WHERE at >= ?",
                (floor,),
            )
            .map_err(|e| map_mysql_err("export audit_events", e))?;
        let mut audit_events = Vec::with_capacity(audit_rows.len());
        for (id, uid, event_type, meta, at) in audit_rows {
            let metadata_hmac = meta
                .map(|m| bytes_to_array32(m, "audit_events.metadata_hmac"))
                .transpose()?;
            audit_events.push(AuditEventRecord {
                id,
                uid,
                event_type,
                metadata_hmac,
                at,
            });
        }

        Ok(ColdSnapshot {
            accounts,
            opaque_records,
            root_key_backups,
            devices,
            prekeys,
            session_tokens,
            device_revocations,
            mailbox_queues,
            mailbox_capabilities,
            mailbox_envelopes,
            audit_events,
        })
    }

    fn import_snapshot_batch(&self, snapshot: &ColdSnapshot) -> Result<usize, ServerError> {
        let mut conn = self.primary_conn()?;
        let mut tx = conn
            .start_transaction(TxOpts::default())
            .map_err(|e| map_mysql_err("start import_snapshot_batch tx", e))?;

        for a in &snapshot.accounts {
            tx.exec_drop(
                "INSERT INTO accounts (uid, root_pubkey, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE root_pubkey = VALUES(root_pubkey), status = VALUES(status), created_at = VALUES(created_at), updated_at = VALUES(updated_at)",
                (&a.uid, &a.root_pubkey, a.status.as_u8(), a.created_at, a.updated_at),
            )
            .map_err(|e| map_mysql_err("import account", e))?;
        }

        for o in &snapshot.opaque_records {
            tx.exec_drop(
                "INSERT INTO opaque_records (uid, registration_record, opaque_suite_version, updated_at) VALUES (?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE registration_record = VALUES(registration_record), opaque_suite_version = VALUES(opaque_suite_version), updated_at = VALUES(updated_at)",
                (&o.uid, &o.registration_record, o.opaque_suite_version, o.updated_at),
            )
            .map_err(|e| map_mysql_err("import opaque_record", e))?;
        }

        for b in &snapshot.root_key_backups {
            tx.exec_drop(
                "INSERT INTO root_key_backups (uid, ciphertext, version, updated_at) VALUES (?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE ciphertext = VALUES(ciphertext), version = VALUES(version), updated_at = VALUES(updated_at)",
                (&b.uid, &b.ciphertext, b.version, b.updated_at),
            )
            .map_err(|e| map_mysql_err("import root_key_backup", e))?;
        }

        for d in &snapshot.devices {
            tx.exec_drop(
                "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE uid = VALUES(uid), certificate = VALUES(certificate), platform = VALUES(platform), last_seen_at = VALUES(last_seen_at), updated_at = VALUES(updated_at)",
                (&d.device_id, &d.uid, &d.certificate, &d.platform, d.last_seen_at, d.updated_at),
            )
            .map_err(|e| map_mysql_err("import device", e))?;
        }

        for pk in &snapshot.prekeys {
            tx.exec_drop(
                "INSERT INTO prekeys (device_id, alg_id, key_id, pubkey_bundle, one_time, created_at) VALUES (?, ?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE pubkey_bundle = VALUES(pubkey_bundle), one_time = VALUES(one_time), created_at = VALUES(created_at)",
                (
                    &pk.device_id,
                    pk.alg_id,
                    pk.key_id,
                    &pk.pubkey_bundle,
                    u8::from(pk.one_time),
                    pk.created_at,
                ),
            )
            .map_err(|e| map_mysql_err("import prekey", e))?;
        }

        for tok in &snapshot.session_tokens {
            tx.exec_drop(
                "INSERT INTO session_tokens (token_hash, device_id, expires_at) VALUES (?, ?, ?) \
                 ON DUPLICATE KEY UPDATE device_id = VALUES(device_id), expires_at = VALUES(expires_at)",
                (tok.token_hash.as_slice(), &tok.device_id, tok.expires_at),
            )
            .map_err(|e| map_mysql_err("import session_token", e))?;
        }

        for r in &snapshot.device_revocations {
            tx.exec_drop(
                "INSERT INTO device_revocations (device_id, uid, revocation_cert, revoked_at) VALUES (?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE uid = VALUES(uid), revocation_cert = VALUES(revocation_cert), revoked_at = VALUES(revoked_at)",
                (&r.device_id, &r.uid, &r.revocation_cert, r.revoked_at),
            )
            .map_err(|e| map_mysql_err("import device_revocation", e))?;
        }

        for q in &snapshot.mailbox_queues {
            tx.exec_drop(
                "INSERT INTO mailbox_queues (queue_id, uid, next_seq, updated_at) VALUES (?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE uid = VALUES(uid), next_seq = VALUES(next_seq), updated_at = VALUES(updated_at)",
                (q.queue_id.as_slice(), &q.uid, q.next_seq, q.updated_at),
            )
            .map_err(|e| map_mysql_err("import mailbox_queue", e))?;
        }

        for c in &snapshot.mailbox_capabilities {
            tx.exec_drop(
                "INSERT INTO mailbox_capabilities (queue_id, capability_hash, created_at) VALUES (?, ?, ?) \
                 ON DUPLICATE KEY UPDATE created_at = VALUES(created_at)",
                (c.queue_id.as_slice(), c.capability_hash.as_slice(), c.created_at),
            )
            .map_err(|e| map_mysql_err("import mailbox_capability", e))?;
        }

        for env in &snapshot.mailbox_envelopes {
            tx.exec_drop(
                "INSERT INTO mailbox_envelopes (queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at) VALUES (?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE outer_ciphertext = VALUES(outer_ciphertext), expire_at = VALUES(expire_at)",
                (
                    env.queue_id.as_slice(),
                    env.envelope_id.as_slice(),
                    env.mailbox_seq,
                    env.outer_ciphertext.as_slice(),
                    env.expire_at,
                ),
            )
            .map_err(|e| map_mysql_err("import mailbox_envelope", e))?;
        }

        for ev in &snapshot.audit_events {
            let meta_slice: Option<&[u8]> = ev.metadata_hmac.as_ref().map(|m| m.as_slice());
            tx.exec_drop(
                "INSERT INTO audit_events (id, uid, event_type, metadata_hmac, at) VALUES (?, ?, ?, ?, ?) \
                 ON DUPLICATE KEY UPDATE uid = VALUES(uid), event_type = VALUES(event_type), metadata_hmac = VALUES(metadata_hmac), at = VALUES(at)",
                (ev.id, &ev.uid, &ev.event_type, meta_slice, ev.at),
            )
            .map_err(|e| map_mysql_err("import audit_event", e))?;
        }

        tx.commit()
            .map_err(|e| map_mysql_err("commit import_snapshot_batch", e))?;
        Ok(snapshot.total_rows())
    }

    fn table_row_counts_and_digests(&self) -> Result<Vec<TableDigest>, ServerError> {
        let snap = self.export_snapshot(None, None)?;
        Ok(snap.compute_table_digests())
    }

    fn inspect_schema_columns(&self) -> Result<Vec<(String, Vec<String>)>, ServerError> {
        let mut conn = self.read_conn()?;
        let rows: Vec<(String, String)> = conn
            .query(
                "SELECT TABLE_NAME, COLUMN_NAME \
                 FROM INFORMATION_SCHEMA.COLUMNS \
                 WHERE TABLE_SCHEMA = DATABASE() \
                 ORDER BY TABLE_NAME ASC, ORDINAL_POSITION ASC",
            )
            .map_err(|e| map_mysql_err("inspect_schema_columns", e))?;

        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (table, col) in rows {
            grouped.entry(table).or_default().push(col);
        }
        Ok(grouped.into_iter().collect())
    }
}
