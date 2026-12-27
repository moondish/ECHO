//! Lightweight SQLite WAL persistence backend (WP-8A, `PLAN_v2.1.md` §6.3–§6.4).
//!
//! Architecture:
//! - `1 Writer (Mutex<Connection>) + N Readers (Vec<Mutex<Connection>>)` pool in WAL mode
//!   (`PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`).
//! - Automatic schema migration from `migrations/sqlite/0001_init.sql` with `0600` Unix file permissions.
//! - Group-commit batch helper ([`GroupCommitBatch`]) for merging writes into single transactions.
//! - Atomic one-time PreKey pop using `DELETE ... RETURNING` on the single writer connection.
//! - Content-addressed idempotent mailbox with `UNIQUE(queue_id, envelope_id)`.
//! - Online non-blocking backup via `VACUUM INTO`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior};
use subtle::ConstantTimeEq;

use crate::auth::ServerError;
use crate::store::{
    compute_envelope_id, current_unix_ms, extract_uid_local_part, validate_zero_sensitive_columns,
    AccountBootstrapRequest, AccountRecord, AccountStatus, AuditEventRecord, ColdSnapshot,
    DeviceRecord, DeviceRevocationRecord, MailboxCapabilityRecord, MailboxEnvelopeRecord,
    MailboxQueueRecord, OpaqueRecordRow, PreKeyRecord, RootKeyBackupRow, ServerStore,
    SessionTokenRecord, SqliteStoreConfig, TableDigest,
};

/// Embedded SQLite cold-storage schema migration script (`0001_init.sql`).
pub const SQLITE_INIT_SQL: &str = include_str!("../../migrations/sqlite/0001_init.sql");

/// Individual write operation that can be coalesced inside a [`GroupCommitBatch`].
#[derive(Debug, Clone)]
pub enum GroupCommitOp {
    /// Publish a batch of componentized PreKeys.
    PublishPreKeys(Vec<PreKeyRecord>),
    /// Store a hashed session token.
    StoreSessionToken(SessionTokenRecord),
    /// Append a security audit event.
    AppendAuditEvent {
        /// Subject account UID.
        uid: String,
        /// Event category string.
        event_type: String,
        /// Optional daily-rotated keyed HMAC metadata.
        metadata_hmac: Option<[u8; 32]>,
        /// Event timestamp in Unix milliseconds.
        at: u64,
    },
    /// Upsert an encrypted root key backup.
    UpsertRootKeyBackup(RootKeyBackupRow),
}

/// Coalesced write batch committed inside a single SQLite `BEGIN IMMEDIATE` transaction
/// (`PLAN_v2.1.md` §6.3: group commit `10 ms` / `200 ops`).
#[derive(Debug, Default, Clone)]
pub struct GroupCommitBatch {
    ops: Vec<GroupCommitOp>,
}

impl GroupCommitBatch {
    /// Creates an empty group-commit batch.
    pub fn new() -> Self {
        Self { ops: Vec::new() }
    }

    /// Enqueues a write operation into the batch.
    pub fn push(&mut self, op: GroupCommitOp) {
        self.ops.push(op);
    }

    /// Returns the number of queued operations.
    pub fn len(&self) -> usize {
        self.ops.len()
    }

    /// Returns `true` if no operations are queued.
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
}

/// SQLite WAL implementation of [`ServerStore`] using `1 Writer + N Readers`.
pub struct SqliteStore {
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    reader_rr: AtomicUsize,
    db_path: Option<PathBuf>,
    group_commit_ms: u64,
    group_commit_max_ops: usize,
}

impl std::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SqliteStore")
            .field("db_path", &self.db_path)
            .field("reader_pool", &self.readers.len())
            .field("group_commit_ms", &self.group_commit_ms)
            .field("group_commit_max_ops", &self.group_commit_max_ops)
            .finish()
    }
}

impl SqliteStore {
    /// Opens or creates a file-backed SQLite WAL store from [`SqliteStoreConfig`].
    pub fn open_with_config(cfg: &SqliteStoreConfig) -> Result<Self, ServerError> {
        Self::open(
            Path::new(&cfg.path),
            cfg.reader_pool,
            cfg.group_commit_ms,
            cfg.group_commit_max_ops,
        )
    }

    /// Opens or creates a file-backed SQLite WAL store at `path` with `0600` Unix permissions.
    pub fn open(
        path: &Path,
        reader_pool: usize,
        group_commit_ms: u64,
        group_commit_max_ops: usize,
    ) -> Result<Self, ServerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    ServerError::Storage(format!(
                        "failed to create parent directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }

        let writer = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| ServerError::Storage(format!("sqlite open writer failed: {e}")))?;

        configure_writer_connection(&writer)?;
        writer
            .execute_batch(SQLITE_INIT_SQL)
            .map_err(|e| ServerError::Storage(format!("sqlite migration failed: {e}")))?;

        set_file_mode_0600(path)?;

        let num_readers = reader_pool.max(1);
        let mut readers = Vec::with_capacity(num_readers);
        for _ in 0..num_readers {
            let reader = Connection::open_with_flags(
                path,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )
            .map_err(|e| ServerError::Storage(format!("sqlite open reader failed: {e}")))?;
            configure_reader_connection(&reader)?;
            readers.push(Mutex::new(reader));
        }

        let store = Self {
            writer: Mutex::new(writer),
            readers,
            reader_rr: AtomicUsize::new(0),
            db_path: Some(path.to_path_buf()),
            group_commit_ms: group_commit_ms.max(1),
            group_commit_max_ops: group_commit_max_ops.max(1),
        };
        let cols = store.inspect_schema_columns()?;
        validate_zero_sensitive_columns(&cols)?;
        Ok(store)
    }

    /// Opens an ephemeral in-memory SQLite store (useful for stateless tests or default fallback).
    pub fn open_in_memory() -> Result<Self, ServerError> {
        let writer = Connection::open_in_memory()
            .map_err(|e| ServerError::Storage(format!("sqlite in-memory open failed: {e}")))?;
        writer
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 PRAGMA synchronous = NORMAL;
                 PRAGMA busy_timeout = 5000;",
            )
            .map_err(|e| ServerError::Storage(format!("sqlite pragma failed: {e}")))?;
        writer
            .execute_batch(SQLITE_INIT_SQL)
            .map_err(|e| ServerError::Storage(format!("sqlite migration failed: {e}")))?;

        let store = Self {
            writer: Mutex::new(writer),
            readers: Vec::new(),
            reader_rr: AtomicUsize::new(0),
            db_path: None,
            group_commit_ms: 10,
            group_commit_max_ops: 200,
        };
        let cols = store.inspect_schema_columns()?;
        validate_zero_sensitive_columns(&cols)?;
        Ok(store)
    }

    /// Returns the configured group-commit flush window in milliseconds.
    pub fn group_commit_ms(&self) -> u64 {
        self.group_commit_ms
    }

    /// Returns the configured maximum operations per group-commit transaction.
    pub fn group_commit_max_ops(&self) -> usize {
        self.group_commit_max_ops
    }

    /// Executes a [`GroupCommitBatch`] in chunked `BEGIN IMMEDIATE` transactions respecting
    /// `group_commit_max_ops`.
    pub fn commit_batch(&self, batch: &GroupCommitBatch) -> Result<usize, ServerError> {
        if batch.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;

        let mut applied = 0usize;
        for chunk in batch.ops.chunks(self.group_commit_max_ops) {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| ServerError::Storage(format!("begin group commit tx failed: {e}")))?;
            for op in chunk {
                match op {
                    GroupCommitOp::PublishPreKeys(pks) => {
                        insert_prekeys_tx(&tx, pks)?;
                        applied = applied.saturating_add(pks.len());
                    }
                    GroupCommitOp::StoreSessionToken(tok) => {
                        insert_session_token_tx(&tx, tok)?;
                        applied = applied.saturating_add(1);
                    }
                    GroupCommitOp::AppendAuditEvent {
                        uid,
                        event_type,
                        metadata_hmac,
                        at,
                    } => {
                        let _ = insert_audit_event_tx(&tx, uid, event_type, *metadata_hmac, *at)?;
                        applied = applied.saturating_add(1);
                    }
                    GroupCommitOp::UpsertRootKeyBackup(bak) => {
                        upsert_root_key_backup_tx(&tx, bak)?;
                        applied = applied.saturating_add(1);
                    }
                }
            }
            tx.commit()
                .map_err(|e| ServerError::Storage(format!("commit group commit tx failed: {e}")))?;
        }
        Ok(applied)
    }

    fn with_reader<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, ServerError>,
    ) -> Result<T, ServerError> {
        if self.readers.is_empty() {
            let guard = self
                .writer
                .lock()
                .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
            f(&guard)
        } else {
            let idx = self.reader_rr.fetch_add(1, Ordering::Relaxed) % self.readers.len();
            let guard = self.readers[idx]
                .lock()
                .map_err(|_| ServerError::Storage("sqlite reader lock poisoned".into()))?;
            f(&guard)
        }
    }
}

fn configure_writer_connection(conn: &Connection) -> Result<(), ServerError> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -16000;",
    )
    .map_err(|e| ServerError::Storage(format!("sqlite writer pragma failed: {e}")))
}

fn configure_reader_connection(conn: &Connection) -> Result<(), ServerError> {
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA foreign_keys = ON;
         PRAGMA busy_timeout = 5000;
         PRAGMA cache_size = -8000;",
    )
    .map_err(|e| ServerError::Storage(format!("sqlite reader pragma failed: {e}")))
}

#[cfg(unix)]
fn set_file_mode_0600(path: &Path) -> Result<(), ServerError> {
    use std::os::unix::fs::PermissionsExt;
    let perms = std::fs::Permissions::from_mode(0o600);
    std::fs::set_permissions(path, perms).map_err(|e| {
        ServerError::Storage(format!(
            "failed to set 0600 permissions on '{}': {e}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn set_file_mode_0600(_path: &Path) -> Result<(), ServerError> {
    Ok(())
}

fn to_i64(v: u64, field: &str) -> Result<i64, ServerError> {
    i64::try_from(v).map_err(|_| ServerError::Storage(format!("u64 overflow for '{field}': {v}")))
}

fn from_i64(v: i64, field: &str) -> Result<u64, ServerError> {
    u64::try_from(v).map_err(|_| ServerError::Storage(format!("negative i64 for '{field}': {v}")))
}

fn bytes_to_32(bytes: Vec<u8>, field: &str) -> Result<[u8; 32], ServerError> {
    bytes.try_into().map_err(|v: Vec<u8>| {
        ServerError::Storage(format!(
            "invalid 32-byte length for '{field}': got {} bytes",
            v.len()
        ))
    })
}

fn insert_prekeys_tx(tx: &Transaction<'_>, prekeys: &[PreKeyRecord]) -> Result<(), ServerError> {
    let mut stmt = tx
        .prepare_cached(
            "INSERT INTO prekeys (device_id, alg_id, key_id, pubkey_bundle, one_time, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id, alg_id, key_id) DO UPDATE SET
                 pubkey_bundle = excluded.pubkey_bundle,
                 one_time = excluded.one_time,
                 created_at = excluded.created_at",
        )
        .map_err(|e| ServerError::Storage(format!("prepare insert prekeys failed: {e}")))?;

    for pk in prekeys {
        stmt.execute(params![
            pk.device_id,
            i64::from(pk.alg_id),
            i64::from(pk.key_id),
            pk.pubkey_bundle,
            i64::from(u8::from(pk.one_time)),
            to_i64(pk.created_at, "prekeys.created_at")?,
        ])
        .map_err(|e| ServerError::Storage(format!("insert prekey failed: {e}")))?;
    }
    Ok(())
}

fn insert_session_token_tx(
    tx: &Transaction<'_>,
    record: &SessionTokenRecord,
) -> Result<(), ServerError> {
    let revoked: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM device_revocations WHERE device_id = ?1",
            params![record.device_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| ServerError::Storage(format!("check device revocation failed: {e}")))?;
    if revoked.is_some() {
        return Err(ServerError::Unauthorized(format!(
            "cannot issue session token for revoked device '{}'",
            record.device_id
        )));
    }

    tx.execute(
        "INSERT INTO session_tokens (token_hash, device_id, expires_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(token_hash) DO UPDATE SET
             device_id = excluded.device_id,
             expires_at = excluded.expires_at",
        params![
            record.token_hash.as_slice(),
            record.device_id,
            to_i64(record.expires_at, "session_tokens.expires_at")?,
        ],
    )
    .map_err(|e| ServerError::Storage(format!("store session token hash failed: {e}")))?;
    Ok(())
}

fn upsert_root_key_backup_tx(
    tx: &Transaction<'_>,
    backup: &RootKeyBackupRow,
) -> Result<(), ServerError> {
    tx.execute(
        "INSERT INTO root_key_backups (uid, ciphertext, version, updated_at)
         VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(uid) DO UPDATE SET
             ciphertext = excluded.ciphertext,
             version = excluded.version,
             updated_at = excluded.updated_at",
        params![
            backup.uid,
            backup.ciphertext,
            i64::from(backup.version),
            to_i64(backup.updated_at, "root_key_backups.updated_at")?,
        ],
    )
    .map_err(|e| ServerError::Storage(format!("upsert root key backup failed: {e}")))?;
    Ok(())
}

fn insert_audit_event_tx(
    tx: &Transaction<'_>,
    uid: &str,
    event_type: &str,
    metadata_hmac: Option<[u8; 32]>,
    at: u64,
) -> Result<u64, ServerError> {
    tx.execute(
        "INSERT INTO audit_events (uid, event_type, metadata_hmac, at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            uid,
            event_type,
            metadata_hmac.as_ref().map(|m| m.as_slice()),
            to_i64(at, "audit_events.at")?,
        ],
    )
    .map_err(|e| ServerError::Storage(format!("append audit event failed: {e}")))?;
    from_i64(tx.last_insert_rowid(), "audit_events.id")
}

impl ServerStore for SqliteStore {
    fn backend_name(&self) -> &'static str {
        "sqlite"
    }

    fn register_account_bootstrap(&self, req: AccountBootstrapRequest) -> Result<(), ServerError> {
        if req.opaque.uid != req.account.uid || req.initial_device.uid != req.account.uid {
            return Err(ServerError::InvalidRequest(
                "bootstrap account, opaque, and initial_device uid mismatch".into(),
            ));
        }
        if let Some(ref bak) = req.root_key_backup {
            if bak.uid != req.account.uid {
                return Err(ServerError::InvalidRequest(
                    "bootstrap root_key_backup uid mismatch".into(),
                ));
            }
        }
        for pk in &req.initial_prekeys {
            if pk.device_id != req.initial_device.device_id {
                return Err(ServerError::InvalidRequest(
                    "bootstrap prekey device_id does not match initial_device".into(),
                ));
            }
        }

        let local_part = extract_uid_local_part(&req.account.uid)?;
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin bootstrap tx failed: {e}")))?;

        let existing: Option<String> = tx
            .query_row(
                "SELECT uid FROM accounts
                 WHERE uid = ?1
                    OR (CASE WHEN instr(uid, '@') > 0 THEN substr(uid, 1, instr(uid, '@') - 1) ELSE uid END) = ?2
                 LIMIT 1",
                params![req.account.uid, local_part],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("check account exists failed: {e}")))?;
        if let Some(existing_uid) = existing {
            return Err(ServerError::Conflict(format!(
                "username '{}' is already registered on this node as '{}'",
                local_part, existing_uid
            )));
        }

        tx.execute(
            "INSERT INTO accounts (uid, root_pubkey, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                req.account.uid,
                req.account.root_pubkey,
                i64::from(req.account.status.as_u8()),
                to_i64(req.account.created_at, "accounts.created_at")?,
                to_i64(req.account.updated_at, "accounts.updated_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert account failed: {e}")))?;

        tx.execute(
            "INSERT INTO opaque_records (uid, registration_record, opaque_suite_version, updated_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                req.opaque.uid,
                req.opaque.registration_record,
                i64::from(req.opaque.opaque_suite_version),
                to_i64(req.opaque.updated_at, "opaque_records.updated_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert opaque record failed: {e}")))?;

        if let Some(ref backup) = req.root_key_backup {
            upsert_root_key_backup_tx(&tx, backup)?;
        }

        tx.execute(
            "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                req.initial_device.device_id,
                req.initial_device.uid,
                req.initial_device.certificate,
                req.initial_device.platform,
                to_i64(req.initial_device.last_seen_at, "devices.last_seen_at")?,
                to_i64(req.initial_device.updated_at, "devices.updated_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert initial device failed: {e}")))?;

        insert_prekeys_tx(&tx, &req.initial_prekeys)?;

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit bootstrap tx failed: {e}")))?;
        Ok(())
    }

    fn get_account(&self, uid: &str) -> Result<Option<AccountRecord>, ServerError> {
        self.with_reader(|conn| {
            let row = conn
                .query_row(
                    "SELECT uid, root_pubkey, status, created_at, updated_at
                     FROM accounts WHERE uid = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("get_account failed: {e}")))?;

            match row {
                Some((uid, root_pubkey, status, created_at, updated_at)) => {
                    let st = u8::try_from(status)
                        .map_err(|_| ServerError::Storage(format!("invalid status {status}")))?;
                    Ok(Some(AccountRecord {
                        uid,
                        root_pubkey,
                        status: AccountStatus::from_u8(st)?,
                        created_at: from_i64(created_at, "accounts.created_at")?,
                        updated_at: from_i64(updated_at, "accounts.updated_at")?,
                    }))
                }
                None => Ok(None),
            }
        })
    }

    fn get_account_by_local_part(&self, local_part: &str) -> Result<Option<AccountRecord>, ServerError> {
        self.with_reader(|conn| {
            let row = conn
                .query_row(
                    "SELECT uid, root_pubkey, status, created_at, updated_at
                     FROM accounts
                     WHERE (CASE WHEN instr(uid, '@') > 0 THEN substr(uid, 1, instr(uid, '@') - 1) ELSE uid END) = ?1
                     LIMIT 1",
                    params![local_part],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| {
                    ServerError::Storage(format!("get_account_by_local_part failed: {e}"))
                })?;

            match row {
                Some((uid, root_pubkey, status, created_at, updated_at)) => {
                    let st = u8::try_from(status)
                        .map_err(|_| ServerError::Storage(format!("invalid status {status}")))?;
                    Ok(Some(AccountRecord {
                        uid,
                        root_pubkey,
                        status: AccountStatus::from_u8(st)?,
                        created_at: from_i64(created_at, "accounts.created_at")?,
                        updated_at: from_i64(updated_at, "accounts.updated_at")?,
                    }))
                }
                None => Ok(None),
            }
        })
    }

    fn get_opaque_record(&self, uid: &str) -> Result<Option<OpaqueRecordRow>, ServerError> {
        self.with_reader(|conn| {
            let row = conn
                .query_row(
                    "SELECT uid, registration_record, opaque_suite_version, updated_at
                     FROM opaque_records WHERE uid = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("get_opaque_record failed: {e}")))?;

            match row {
                Some((uid, registration_record, suite, updated_at)) => Ok(Some(OpaqueRecordRow {
                    uid,
                    registration_record,
                    opaque_suite_version: u32::try_from(suite)
                        .map_err(|_| ServerError::Storage(format!("invalid suite {suite}")))?,
                    updated_at: from_i64(updated_at, "opaque_records.updated_at")?,
                })),
                None => Ok(None),
            }
        })
    }

    fn get_root_key_backup(&self, uid: &str) -> Result<Option<RootKeyBackupRow>, ServerError> {
        self.with_reader(|conn| {
            let row = conn
                .query_row(
                    "SELECT uid, ciphertext, version, updated_at
                     FROM root_key_backups WHERE uid = ?1",
                    params![uid],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("get_root_key_backup failed: {e}")))?;

            match row {
                Some((uid, ciphertext, version, updated_at)) => Ok(Some(RootKeyBackupRow {
                    uid,
                    ciphertext,
                    version: u32::try_from(version)
                        .map_err(|_| ServerError::Storage(format!("invalid version {version}")))?,
                    updated_at: from_i64(updated_at, "root_key_backups.updated_at")?,
                })),
                None => Ok(None),
            }
        })
    }

    fn upsert_root_key_backup(&self, backup: RootKeyBackupRow) -> Result<(), ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin upsert backup tx failed: {e}")))?;
        upsert_root_key_backup_tx(&tx, &backup)?;
        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit upsert backup tx failed: {e}")))?;
        Ok(())
    }

    fn register_device(&self, device: DeviceRecord) -> Result<(), ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin register device tx failed: {e}")))?;

        let revoked: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM device_revocations WHERE device_id = ?1",
                params![device.device_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("check revoked failed: {e}")))?;
        if revoked.is_some() {
            return Err(ServerError::Unauthorized(format!(
                "device '{}' has been revoked",
                device.device_id
            )));
        }

        tx.execute(
            "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(device_id) DO UPDATE SET
                 certificate = excluded.certificate,
                 platform = excluded.platform,
                 last_seen_at = excluded.last_seen_at,
                 updated_at = excluded.updated_at",
            params![
                device.device_id,
                device.uid,
                device.certificate,
                device.platform,
                to_i64(device.last_seen_at, "devices.last_seen_at")?,
                to_i64(device.updated_at, "devices.updated_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("register device failed: {e}")))?;

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit register device tx failed: {e}")))?;
        Ok(())
    }

    fn list_devices(&self, uid: &str) -> Result<Vec<DeviceRecord>, ServerError> {
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT d.device_id, d.uid, d.certificate, d.platform, d.last_seen_at, d.updated_at
                     FROM devices d
                     LEFT JOIN device_revocations r ON r.device_id = d.device_id
                     WHERE d.uid = ?1 AND r.device_id IS NULL
                     ORDER BY d.device_id ASC",
                )
                .map_err(|e| ServerError::Storage(format!("prepare list_devices failed: {e}")))?;

            let rows = stmt
                .query_map(params![uid], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, i64>(5)?,
                    ))
                })
                .map_err(|e| ServerError::Storage(format!("query list_devices failed: {e}")))?;

            let mut out = Vec::new();
            for item in rows {
                let (device_id, uid, certificate, platform, last_seen_at, updated_at) = item
                    .map_err(|e| ServerError::Storage(format!("read device row failed: {e}")))?;
                out.push(DeviceRecord {
                    device_id,
                    uid,
                    certificate,
                    platform,
                    last_seen_at: from_i64(last_seen_at, "devices.last_seen_at")?,
                    updated_at: from_i64(updated_at, "devices.updated_at")?,
                });
            }
            Ok(out)
        })
    }

    fn get_device_uid(&self, device_id: &str) -> Result<Option<String>, ServerError> {
        self.with_reader(|conn| {
            conn.query_row(
                "SELECT d.uid FROM devices d
                 LEFT JOIN device_revocations r ON r.device_id = d.device_id
                 WHERE d.device_id = ?1 AND r.device_id IS NULL",
                params![device_id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("get_device_uid failed: {e}")))
        })
    }

    fn purge_expired(&self, now_ms: u64) -> Result<usize, ServerError> {
        let now_i64 = to_i64(now_ms, "purge_expired.now_ms")?;
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin purge_expired tx failed: {e}")))?;
        let purged_envs = tx
            .execute(
                "DELETE FROM mailbox_envelopes WHERE expire_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| ServerError::Storage(format!("purge expired envelopes failed: {e}")))?;
        let purged_tokens = tx
            .execute(
                "DELETE FROM session_tokens WHERE expires_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| ServerError::Storage(format!("purge expired tokens failed: {e}")))?;
        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit purge_expired tx failed: {e}")))?;
        Ok(purged_envs.saturating_add(purged_tokens))
    }

    fn revoke_device(&self, revocation: DeviceRevocationRecord) -> Result<(), ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin revoke tx failed: {e}")))?;

        tx.execute(
            "INSERT INTO device_revocations (device_id, uid, revocation_cert, revoked_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(device_id) DO UPDATE SET
                 revocation_cert = excluded.revocation_cert,
                 revoked_at = excluded.revoked_at",
            params![
                revocation.device_id,
                revocation.uid,
                revocation.revocation_cert,
                to_i64(revocation.revoked_at, "device_revocations.revoked_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert device_revocations failed: {e}")))?;

        tx.execute(
            "DELETE FROM session_tokens WHERE device_id = ?1",
            params![revocation.device_id],
        )
        .map_err(|e| ServerError::Storage(format!("delete device session_tokens failed: {e}")))?;

        tx.execute(
            "DELETE FROM prekeys WHERE device_id = ?1",
            params![revocation.device_id],
        )
        .map_err(|e| ServerError::Storage(format!("delete device prekeys failed: {e}")))?;

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit revoke tx failed: {e}")))?;
        Ok(())
    }

    fn is_device_revoked(&self, device_id: &str) -> Result<bool, ServerError> {
        self.with_reader(|conn| {
            let found: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM device_revocations WHERE device_id = ?1",
                    params![device_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("is_device_revoked failed: {e}")))?;
            Ok(found.is_some())
        })
    }

    fn publish_prekeys(&self, prekeys: Vec<PreKeyRecord>) -> Result<usize, ServerError> {
        if prekeys.is_empty() {
            return Ok(0);
        }
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin publish_prekeys tx failed: {e}")))?;

        for pk in &prekeys {
            let revoked: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM device_revocations WHERE device_id = ?1",
                    params![pk.device_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("check revoked failed: {e}")))?;
            if revoked.is_some() {
                return Err(ServerError::Unauthorized(format!(
                    "cannot publish prekeys for revoked device '{}'",
                    pk.device_id
                )));
            }
        }

        let count = prekeys.len();
        insert_prekeys_tx(&tx, &prekeys)?;
        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit publish_prekeys tx failed: {e}")))?;
        Ok(count)
    }

    fn fetch_component_prekeys(
        &self,
        device_id: &str,
        alg_ids: &[u32],
    ) -> Result<Vec<PreKeyRecord>, ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin fetch_prekeys tx failed: {e}")))?;

        let revoked: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM device_revocations WHERE device_id = ?1",
                params![device_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("check revoked failed: {e}")))?;
        if revoked.is_some() {
            return Err(ServerError::Unauthorized(format!(
                "device '{device_id}' has been revoked"
            )));
        }

        let mut results = Vec::with_capacity(alg_ids.len());
        for &alg_id in alg_ids {
            // Atomic one-time PreKey pop using DELETE ... RETURNING on the single writer connection.
            let popped = tx
                .query_row(
                    "DELETE FROM prekeys
                     WHERE rowid = (
                         SELECT rowid FROM prekeys
                         WHERE device_id = ?1 AND alg_id = ?2 AND one_time = 1
                         ORDER BY key_id ASC
                         LIMIT 1
                     )
                     RETURNING device_id, alg_id, key_id, pubkey_bundle, one_time, created_at",
                    params![device_id, i64::from(alg_id)],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("atomic pop one-time prekey failed: {e}")))?;

            let chosen = match popped {
                Some(row) => Some(row),
                None => tx
                    .query_row(
                        "SELECT device_id, alg_id, key_id, pubkey_bundle, one_time, created_at
                         FROM prekeys
                         WHERE device_id = ?1 AND alg_id = ?2 AND one_time = 0
                         ORDER BY key_id DESC
                         LIMIT 1",
                        params![device_id, i64::from(alg_id)],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, Vec<u8>>(3)?,
                                r.get::<_, i64>(4)?,
                                r.get::<_, i64>(5)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| {
                        ServerError::Storage(format!("fallback signed prekey query failed: {e}"))
                    })?,
            };

            if let Some((dev, alg, key_id, bundle, one_time, created_at)) = chosen {
                results.push(PreKeyRecord {
                    device_id: dev,
                    alg_id: u32::try_from(alg)
                        .map_err(|_| ServerError::Storage(format!("invalid alg_id {alg}")))?,
                    key_id: u32::try_from(key_id)
                        .map_err(|_| ServerError::Storage(format!("invalid key_id {key_id}")))?,
                    pubkey_bundle: bundle,
                    one_time: one_time != 0,
                    created_at: from_i64(created_at, "prekeys.created_at")?,
                });
            }
        }

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit fetch_prekeys tx failed: {e}")))?;
        Ok(results)
    }

    fn store_session_token_hash(&self, record: SessionTokenRecord) -> Result<(), ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin store token tx failed: {e}")))?;
        insert_session_token_tx(&tx, &record)?;
        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit store token tx failed: {e}")))?;
        Ok(())
    }

    fn verify_session_token_hash(
        &self,
        presented_token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<SessionTokenRecord>, ServerError> {
        self.with_reader(|conn| {
            let row = conn
                .query_row(
                    "SELECT s.token_hash, s.device_id, s.expires_at
                     FROM session_tokens s
                     LEFT JOIN device_revocations r ON r.device_id = s.device_id
                     WHERE s.token_hash = ?1 AND r.device_id IS NULL",
                    params![presented_token_hash.as_slice()],
                    |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| ServerError::Storage(format!("verify_session_token_hash failed: {e}")))?;

            let Some((stored_bytes, device_id, expires_at_i64)) = row else {
                return Ok(None);
            };
            let stored_hash = bytes_to_32(stored_bytes, "session_tokens.token_hash")?;
            let expires_at = from_i64(expires_at_i64, "session_tokens.expires_at")?;

            // Constant-time comparison per PLAN_v2.1.md §6.4 & §11.2.
            if !bool::from(stored_hash.ct_eq(presented_token_hash)) {
                return Ok(None);
            }
            if expires_at <= now_ms {
                return Ok(None);
            }

            Ok(Some(SessionTokenRecord {
                token_hash: stored_hash,
                device_id,
                expires_at,
            }))
        })
    }

    fn mailbox_authorize_cap(
        &self,
        queue_id: &[u8],
        uid: &str,
        capability_hash: [u8; 32],
    ) -> Result<(), ServerError> {
        let now = current_unix_ms();
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin authorize cap tx failed: {e}")))?;

        let existing_uid: Option<String> = tx
            .query_row(
                "SELECT uid FROM mailbox_queues WHERE queue_id = ?1",
                params![queue_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("check mailbox_queue owner failed: {e}")))?;
        if let Some(ref owner) = existing_uid {
            if !owner.is_empty() && !uid.is_empty() && owner != uid {
                return Err(ServerError::Unauthorized(
                    "mailbox queue belongs to a different account".into(),
                ));
            }
        }

        let cap_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM mailbox_capabilities WHERE queue_id = ?1",
                params![queue_id],
                |r| r.get(0),
            )
            .map_err(|e| ServerError::Storage(format!("count mailbox_capabilities failed: {e}")))?;
        if cap_count >= 128 {
            return Err(ServerError::QuotaExceeded(
                "mailbox capability limit (128) exceeded for queue".into(),
            ));
        }

        tx.execute(
            "INSERT INTO mailbox_queues (queue_id, uid, next_seq, updated_at)
             VALUES (?1, ?2, 1, ?3)
             ON CONFLICT(queue_id) DO UPDATE SET
                 uid = CASE WHEN mailbox_queues.uid = '' THEN excluded.uid ELSE mailbox_queues.uid END,
                 updated_at = excluded.updated_at",
            params![queue_id, uid, to_i64(now, "mailbox_queues.updated_at")?],
        )
        .map_err(|e| ServerError::Storage(format!("upsert mailbox_queue failed: {e}")))?;

        tx.execute(
            "INSERT OR IGNORE INTO mailbox_capabilities (queue_id, capability_hash, created_at)
             VALUES (?1, ?2, ?3)",
            params![
                queue_id,
                capability_hash.as_slice(),
                to_i64(now, "mailbox_capabilities.created_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert mailbox_capability failed: {e}")))?;

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit authorize cap tx failed: {e}")))?;
        Ok(())
    }

    fn mailbox_revoke_cap(
        &self,
        queue_id: &[u8],
        capability_hash: &[u8; 32],
    ) -> Result<(), ServerError> {
        let conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        conn.execute(
            "DELETE FROM mailbox_capabilities WHERE queue_id = ?1 AND capability_hash = ?2",
            params![queue_id, capability_hash.as_slice()],
        )
        .map_err(|e| ServerError::Storage(format!("revoke mailbox_capability failed: {e}")))?;
        Ok(())
    }

    fn mailbox_deliver_idempotent(
        &self,
        queue_id: &[u8],
        capability_token: &[u8; 32],
        outer_ciphertext: Vec<u8>,
        expire_at: u64,
    ) -> Result<u64, ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin deliver tx failed: {e}")))?;

        let caps: Vec<Vec<u8>> = {
            let mut stmt = tx
                .prepare_cached(
                    "SELECT capability_hash FROM mailbox_capabilities WHERE queue_id = ?1",
                )
                .map_err(|e| ServerError::Storage(format!("prepare cap query failed: {e}")))?;
            let mapped = stmt
                .query_map(params![queue_id], |r| r.get::<_, Vec<u8>>(0))
                .map_err(|e| ServerError::Storage(format!("query caps failed: {e}")))?;
            let mut list = Vec::new();
            for row in mapped {
                list.push(
                    row.map_err(|e| ServerError::Storage(format!("read cap row failed: {e}")))?,
                );
            }
            list
        };

        if caps.is_empty() {
            return Err(ServerError::Unauthorized(
                "unknown mailbox queue or no authorized capability".into(),
            ));
        }

        let mut authorized = false;
        for cap in caps {
            if cap.len() == 32 && bool::from(cap.as_slice().ct_eq(capability_token.as_slice())) {
                authorized = true;
            }
        }
        if !authorized {
            return Err(ServerError::Unauthorized(
                "missing or invalid DeliveryCapability token".into(),
            ));
        }

        let envelope_id = compute_envelope_id(queue_id, &outer_ciphertext);
        let existing_seq: Option<i64> = tx
            .query_row(
                "SELECT mailbox_seq FROM mailbox_envelopes
                 WHERE queue_id = ?1 AND envelope_id = ?2",
                params![queue_id, envelope_id.as_slice()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| ServerError::Storage(format!("check idempotent envelope failed: {e}")))?;

        if let Some(seq_i64) = existing_seq {
            tx.commit()
                .map_err(|e| ServerError::Storage(format!("commit idempotent tx failed: {e}")))?;
            return from_i64(seq_i64, "mailbox_envelopes.mailbox_seq");
        }

        let now = current_unix_ms();
        let queued_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM mailbox_envelopes WHERE queue_id = ?1 AND expire_at > ?2",
                params![queue_id, to_i64(now, "mailbox_envelopes.now")?],
                |r| r.get(0),
            )
            .map_err(|e| ServerError::Storage(format!("count mailbox_envelopes failed: {e}")))?;
        if queued_count >= 20_000 {
            return Err(ServerError::QuotaExceeded(
                "mailbox queue envelope quota (20000) exceeded".into(),
            ));
        }

        let next_seq_i64: i64 = tx
            .query_row(
                "SELECT next_seq FROM mailbox_queues WHERE queue_id = ?1",
                params![queue_id],
                |r| r.get(0),
            )
            .map_err(|e| ServerError::Storage(format!("read mailbox next_seq failed: {e}")))?;
        let seq = from_i64(next_seq_i64, "mailbox_queues.next_seq")?;
        let new_next_seq = seq.saturating_add(1);

        tx.execute(
            "UPDATE mailbox_queues SET next_seq = ?1, updated_at = ?2 WHERE queue_id = ?3",
            params![
                to_i64(new_next_seq, "mailbox_queues.next_seq")?,
                to_i64(now, "mailbox_queues.updated_at")?,
                queue_id,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("update mailbox next_seq failed: {e}")))?;

        tx.execute(
            "INSERT INTO mailbox_envelopes (queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                queue_id,
                envelope_id.as_slice(),
                to_i64(seq, "mailbox_envelopes.mailbox_seq")?,
                outer_ciphertext,
                to_i64(expire_at, "mailbox_envelopes.expire_at")?,
            ],
        )
        .map_err(|e| ServerError::Storage(format!("insert mailbox envelope failed: {e}")))?;

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit deliver tx failed: {e}")))?;
        Ok(seq)
    }

    fn mailbox_fetch_since(
        &self,
        queue_id: &[u8],
        after_seq: u64,
    ) -> Result<Vec<MailboxEnvelopeRecord>, ServerError> {
        let now = current_unix_ms();
        self.with_reader(|conn| {
            let mut stmt = conn
                .prepare_cached(
                    "SELECT queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at
                     FROM mailbox_envelopes
                     WHERE queue_id = ?1 AND mailbox_seq > ?2 AND expire_at > ?3
                     ORDER BY mailbox_seq ASC",
                )
                .map_err(|e| ServerError::Storage(format!("prepare mailbox_fetch failed: {e}")))?;

            let rows = stmt
                .query_map(
                    params![
                        queue_id,
                        to_i64(after_seq, "after_seq")?,
                        to_i64(now, "mailbox_fetch.now")?,
                    ],
                    |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                        r.get::<_, i64>(4)?,
                    ))
                })
                .map_err(|e| ServerError::Storage(format!("query mailbox_fetch failed: {e}")))?;

            let mut out = Vec::new();
            for item in rows {
                let (qid, env_id, seq, ct, exp) = item
                    .map_err(|e| ServerError::Storage(format!("read envelope row failed: {e}")))?;
                out.push(MailboxEnvelopeRecord {
                    queue_id: qid,
                    envelope_id: bytes_to_32(env_id, "mailbox_envelopes.envelope_id")?,
                    mailbox_seq: from_i64(seq, "mailbox_envelopes.mailbox_seq")?,
                    outer_ciphertext: ct,
                    expire_at: from_i64(exp, "mailbox_envelopes.expire_at")?,
                });
            }
            Ok(out)
        })
    }

    fn mailbox_batch_ack(&self, queue_id: &[u8], up_to_seq: u64) -> Result<usize, ServerError> {
        let conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let deleted = conn
            .execute(
                "DELETE FROM mailbox_envelopes WHERE queue_id = ?1 AND mailbox_seq <= ?2",
                params![queue_id, to_i64(up_to_seq, "up_to_seq")?],
            )
            .map_err(|e| ServerError::Storage(format!("mailbox_batch_ack failed: {e}")))?;
        Ok(deleted)
    }

    fn append_audit_event(
        &self,
        uid: &str,
        event_type: &str,
        metadata_hmac: Option<[u8; 32]>,
        at: u64,
    ) -> Result<u64, ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin audit tx failed: {e}")))?;
        let id = insert_audit_event_tx(&tx, uid, event_type, metadata_hmac, at)?;
        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit audit tx failed: {e}")))?;
        Ok(id)
    }

    fn export_snapshot(
        &self,
        since_updated_at: Option<u64>,
        since_mailbox_seq: Option<u64>,
    ) -> Result<ColdSnapshot, ServerError> {
        let updated_floor = to_i64(since_updated_at.unwrap_or(0), "since_updated_at")?;
        let seq_floor = to_i64(since_mailbox_seq.unwrap_or(0), "since_mailbox_seq")?;

        self.with_reader(|conn| {
            let mut snap = ColdSnapshot::default();

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT uid, root_pubkey, status, created_at, updated_at
                         FROM accounts WHERE updated_at >= ?1 ORDER BY uid ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export accounts: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query accounts: {e}")))?;
                for row in rows {
                    let (uid, root_pubkey, status, created_at, updated_at) =
                        row.map_err(|e| ServerError::Storage(format!("row account: {e}")))?;
                    let st = u8::try_from(status)
                        .map_err(|_| ServerError::Storage(format!("invalid status {status}")))?;
                    snap.accounts.push(AccountRecord {
                        uid,
                        root_pubkey,
                        status: AccountStatus::from_u8(st)?,
                        created_at: from_i64(created_at, "created_at")?,
                        updated_at: from_i64(updated_at, "updated_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT uid, registration_record, opaque_suite_version, updated_at
                         FROM opaque_records WHERE updated_at >= ?1 ORDER BY uid ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export opaque: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query opaque: {e}")))?;
                for row in rows {
                    let (uid, registration_record, suite, updated_at) =
                        row.map_err(|e| ServerError::Storage(format!("row opaque: {e}")))?;
                    snap.opaque_records.push(OpaqueRecordRow {
                        uid,
                        registration_record,
                        opaque_suite_version: u32::try_from(suite)
                            .map_err(|_| ServerError::Storage(format!("invalid suite {suite}")))?,
                        updated_at: from_i64(updated_at, "updated_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT uid, ciphertext, version, updated_at
                         FROM root_key_backups WHERE updated_at >= ?1 ORDER BY uid ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export backups: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query backups: {e}")))?;
                for row in rows {
                    let (uid, ciphertext, version, updated_at) =
                        row.map_err(|e| ServerError::Storage(format!("row backup: {e}")))?;
                    snap.root_key_backups.push(RootKeyBackupRow {
                        uid,
                        ciphertext,
                        version: u32::try_from(version)
                            .map_err(|_| ServerError::Storage(format!("invalid ver {version}")))?,
                        updated_at: from_i64(updated_at, "updated_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT device_id, uid, certificate, platform, last_seen_at, updated_at
                         FROM devices WHERE updated_at >= ?1 ORDER BY device_id ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export devices: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query devices: {e}")))?;
                for row in rows {
                    let (device_id, uid, certificate, platform, last_seen_at, updated_at) =
                        row.map_err(|e| ServerError::Storage(format!("row device: {e}")))?;
                    snap.devices.push(DeviceRecord {
                        device_id,
                        uid,
                        certificate,
                        platform,
                        last_seen_at: from_i64(last_seen_at, "last_seen_at")?,
                        updated_at: from_i64(updated_at, "updated_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT device_id, alg_id, key_id, pubkey_bundle, one_time, created_at
                         FROM prekeys WHERE created_at >= ?1 ORDER BY device_id, alg_id, key_id",
                    )
                    .map_err(|e| ServerError::Storage(format!("export prekeys: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, i64>(5)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query prekeys: {e}")))?;
                for row in rows {
                    let (device_id, alg_id, key_id, pubkey_bundle, one_time, created_at) =
                        row.map_err(|e| ServerError::Storage(format!("row prekey: {e}")))?;
                    snap.prekeys.push(PreKeyRecord {
                        device_id,
                        alg_id: u32::try_from(alg_id)
                            .map_err(|_| ServerError::Storage(format!("invalid alg {alg_id}")))?,
                        key_id: u32::try_from(key_id)
                            .map_err(|_| ServerError::Storage(format!("invalid key {key_id}")))?,
                        pubkey_bundle,
                        one_time: one_time != 0,
                        created_at: from_i64(created_at, "created_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT token_hash, device_id, expires_at
                         FROM session_tokens ORDER BY token_hash ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export tokens: {e}")))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query tokens: {e}")))?;
                for row in rows {
                    let (token_hash, device_id, expires_at) =
                        row.map_err(|e| ServerError::Storage(format!("row token: {e}")))?;
                    snap.session_tokens.push(SessionTokenRecord {
                        token_hash: bytes_to_32(token_hash, "token_hash")?,
                        device_id,
                        expires_at: from_i64(expires_at, "expires_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT device_id, uid, revocation_cert, revoked_at
                         FROM device_revocations WHERE revoked_at >= ?1 ORDER BY device_id ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export revocations: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, Vec<u8>>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query revocations: {e}")))?;
                for row in rows {
                    let (device_id, uid, revocation_cert, revoked_at) =
                        row.map_err(|e| ServerError::Storage(format!("row rev: {e}")))?;
                    snap.device_revocations.push(DeviceRevocationRecord {
                        device_id,
                        uid,
                        revocation_cert,
                        revoked_at: from_i64(revoked_at, "revoked_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT queue_id, uid, next_seq, updated_at
                         FROM mailbox_queues WHERE updated_at >= ?1 ORDER BY queue_id ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export queues: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query queues: {e}")))?;
                for row in rows {
                    let (queue_id, uid, next_seq, updated_at) =
                        row.map_err(|e| ServerError::Storage(format!("row queue: {e}")))?;
                    snap.mailbox_queues.push(MailboxQueueRecord {
                        queue_id,
                        uid,
                        next_seq: from_i64(next_seq, "next_seq")?,
                        updated_at: from_i64(updated_at, "updated_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT queue_id, capability_hash, created_at
                         FROM mailbox_capabilities WHERE created_at >= ?1
                         ORDER BY queue_id ASC, capability_hash ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export caps: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query caps: {e}")))?;
                for row in rows {
                    let (queue_id, cap, created_at) =
                        row.map_err(|e| ServerError::Storage(format!("row cap: {e}")))?;
                    snap.mailbox_capabilities.push(MailboxCapabilityRecord {
                        queue_id,
                        capability_hash: bytes_to_32(cap, "capability_hash")?,
                        created_at: from_i64(created_at, "created_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at
                         FROM mailbox_envelopes WHERE mailbox_seq > ?1
                         ORDER BY queue_id ASC, mailbox_seq ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export envelopes: {e}")))?;
                let rows = stmt
                    .query_map(params![seq_floor], |r| {
                        Ok((
                            r.get::<_, Vec<u8>>(0)?,
                            r.get::<_, Vec<u8>>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, Vec<u8>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query envelopes: {e}")))?;
                for row in rows {
                    let (queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at) =
                        row.map_err(|e| ServerError::Storage(format!("row envelope: {e}")))?;
                    snap.mailbox_envelopes.push(MailboxEnvelopeRecord {
                        queue_id,
                        envelope_id: bytes_to_32(envelope_id, "envelope_id")?,
                        mailbox_seq: from_i64(mailbox_seq, "mailbox_seq")?,
                        outer_ciphertext,
                        expire_at: from_i64(expire_at, "expire_at")?,
                    });
                }
            }

            {
                let mut stmt = conn
                    .prepare(
                        "SELECT id, uid, event_type, metadata_hmac, at
                         FROM audit_events WHERE at >= ?1 ORDER BY id ASC",
                    )
                    .map_err(|e| ServerError::Storage(format!("export audit: {e}")))?;
                let rows = stmt
                    .query_map(params![updated_floor], |r| {
                        Ok((
                            r.get::<_, i64>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<Vec<u8>>>(3)?,
                            r.get::<_, i64>(4)?,
                        ))
                    })
                    .map_err(|e| ServerError::Storage(format!("query audit: {e}")))?;
                for row in rows {
                    let (id, uid, event_type, meta, at) =
                        row.map_err(|e| ServerError::Storage(format!("row audit: {e}")))?;
                    let metadata_hmac = match meta {
                        Some(m) => Some(bytes_to_32(m, "metadata_hmac")?),
                        None => None,
                    };
                    snap.audit_events.push(AuditEventRecord {
                        id: from_i64(id, "id")?,
                        uid,
                        event_type,
                        metadata_hmac,
                        at: from_i64(at, "at")?,
                    });
                }
            }

            Ok(snap)
        })
    }

    fn import_snapshot_batch(&self, snapshot: &ColdSnapshot) -> Result<usize, ServerError> {
        let mut conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| ServerError::Storage(format!("begin import tx failed: {e}")))?;

        let mut count = 0usize;

        for r in &snapshot.accounts {
            tx.execute(
                "INSERT INTO accounts (uid, root_pubkey, status, created_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(uid) DO UPDATE SET
                     root_pubkey = excluded.root_pubkey,
                     status = excluded.status,
                     created_at = excluded.created_at,
                     updated_at = excluded.updated_at",
                params![
                    r.uid,
                    r.root_pubkey,
                    i64::from(r.status.as_u8()),
                    to_i64(r.created_at, "created_at")?,
                    to_i64(r.updated_at, "updated_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import account: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.opaque_records {
            tx.execute(
                "INSERT INTO opaque_records (uid, registration_record, opaque_suite_version, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(uid) DO UPDATE SET
                     registration_record = excluded.registration_record,
                     opaque_suite_version = excluded.opaque_suite_version,
                     updated_at = excluded.updated_at",
                params![
                    r.uid,
                    r.registration_record,
                    i64::from(r.opaque_suite_version),
                    to_i64(r.updated_at, "updated_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import opaque: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.root_key_backups {
            upsert_root_key_backup_tx(&tx, r)?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.devices {
            tx.execute(
                "INSERT INTO devices (device_id, uid, certificate, platform, last_seen_at, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(device_id) DO UPDATE SET
                     uid = excluded.uid,
                     certificate = excluded.certificate,
                     platform = excluded.platform,
                     last_seen_at = excluded.last_seen_at,
                     updated_at = excluded.updated_at",
                params![
                    r.device_id,
                    r.uid,
                    r.certificate,
                    r.platform,
                    to_i64(r.last_seen_at, "last_seen_at")?,
                    to_i64(r.updated_at, "updated_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import device: {e}")))?;
            count = count.saturating_add(1);
        }

        insert_prekeys_tx(&tx, &snapshot.prekeys)?;
        count = count.saturating_add(snapshot.prekeys.len());

        for r in &snapshot.session_tokens {
            tx.execute(
                "INSERT INTO session_tokens (token_hash, device_id, expires_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(token_hash) DO UPDATE SET
                     device_id = excluded.device_id,
                     expires_at = excluded.expires_at",
                params![
                    r.token_hash.as_slice(),
                    r.device_id,
                    to_i64(r.expires_at, "expires_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import session_token: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.device_revocations {
            tx.execute(
                "INSERT INTO device_revocations (device_id, uid, revocation_cert, revoked_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(device_id) DO UPDATE SET
                     uid = excluded.uid,
                     revocation_cert = excluded.revocation_cert,
                     revoked_at = excluded.revoked_at",
                params![
                    r.device_id,
                    r.uid,
                    r.revocation_cert,
                    to_i64(r.revoked_at, "revoked_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import revocation: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.mailbox_queues {
            tx.execute(
                "INSERT INTO mailbox_queues (queue_id, uid, next_seq, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(queue_id) DO UPDATE SET
                     uid = excluded.uid,
                     next_seq = excluded.next_seq,
                     updated_at = excluded.updated_at",
                params![
                    r.queue_id,
                    r.uid,
                    to_i64(r.next_seq, "next_seq")?,
                    to_i64(r.updated_at, "updated_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import mailbox_queue: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.mailbox_capabilities {
            tx.execute(
                "INSERT INTO mailbox_capabilities (queue_id, capability_hash, created_at)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(queue_id, capability_hash) DO UPDATE SET
                     created_at = excluded.created_at",
                params![
                    r.queue_id,
                    r.capability_hash.as_slice(),
                    to_i64(r.created_at, "created_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import mailbox_cap: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.mailbox_envelopes {
            tx.execute(
                "INSERT INTO mailbox_envelopes (queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(queue_id, envelope_id) DO NOTHING",
                params![
                    r.queue_id,
                    r.envelope_id.as_slice(),
                    to_i64(r.mailbox_seq, "mailbox_seq")?,
                    r.outer_ciphertext,
                    to_i64(r.expire_at, "expire_at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import mailbox_envelope: {e}")))?;
            count = count.saturating_add(1);
        }

        for r in &snapshot.audit_events {
            tx.execute(
                "INSERT INTO audit_events (id, uid, event_type, metadata_hmac, at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(id) DO UPDATE SET
                     uid = excluded.uid,
                     event_type = excluded.event_type,
                     metadata_hmac = excluded.metadata_hmac,
                     at = excluded.at",
                params![
                    to_i64(r.id, "id")?,
                    r.uid,
                    r.event_type,
                    r.metadata_hmac.as_ref().map(|m| m.as_slice()),
                    to_i64(r.at, "at")?,
                ],
            )
            .map_err(|e| ServerError::Storage(format!("import audit_event: {e}")))?;
            count = count.saturating_add(1);
        }

        tx.commit()
            .map_err(|e| ServerError::Storage(format!("commit import tx failed: {e}")))?;
        Ok(count)
    }

    fn table_row_counts_and_digests(&self) -> Result<Vec<TableDigest>, ServerError> {
        let snap = self.export_snapshot(None, None)?;
        Ok(snap.compute_table_digests())
    }

    fn inspect_schema_columns(&self) -> Result<Vec<(String, Vec<String>)>, ServerError> {
        self.with_reader(|conn| {
            let mut tbl_stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master
                     WHERE type = 'table' AND name NOT LIKE 'sqlite_%'
                     ORDER BY name ASC",
                )
                .map_err(|e| ServerError::Storage(format!("inspect tables failed: {e}")))?;
            let tables: Vec<String> = tbl_stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| ServerError::Storage(format!("query tables failed: {e}")))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| ServerError::Storage(format!("read table name failed: {e}")))?;

            let mut out = Vec::with_capacity(tables.len());
            for table in tables {
                let pragma = format!("PRAGMA table_info(\"{}\")", table.replace('"', "\"\""));
                let mut col_stmt = conn
                    .prepare(&pragma)
                    .map_err(|e| ServerError::Storage(format!("table_info failed: {e}")))?;
                let cols: Vec<String> = col_stmt
                    .query_map([], |r| r.get::<_, String>(1))
                    .map_err(|e| ServerError::Storage(format!("query table_info failed: {e}")))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| ServerError::Storage(format!("read column name failed: {e}")))?;
                out.push((table, cols));
            }
            Ok(out)
        })
    }

    fn backup_to_path(&self, dest: &Path) -> Result<(), ServerError> {
        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    ServerError::Storage(format!(
                        "failed to create backup parent dir '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        if dest.exists() {
            std::fs::remove_file(dest).map_err(|e| {
                ServerError::Storage(format!(
                    "failed to remove existing backup target '{}': {e}",
                    dest.display()
                ))
            })?;
        }
        let dest_str = dest.to_str().ok_or_else(|| {
            ServerError::InvalidRequest("backup path must be valid UTF-8".into())
        })?;
        let conn = self
            .writer
            .lock()
            .map_err(|_| ServerError::Storage("sqlite writer lock poisoned".into()))?;
        conn.execute("VACUUM INTO ?1", params![dest_str])
            .map_err(|e| ServerError::Storage(format!("VACUUM INTO failed: {e}")))?;
        set_file_mode_0600(dest)?;
        Ok(())
    }
}
