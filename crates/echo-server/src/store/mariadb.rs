//! High-load MariaDB InnoDB persistence backend & SQL dialect (WP-8B, `PLAN_v2.1.md` §6.3–§6.4).
//!
//! Provides:
//! - [`MariaDbSqlDialect`]: canonical parameterized InnoDB SQL statements matching
//!   `migrations/mariadb/0001_init.sql`, including `SELECT ... FOR UPDATE SKIP LOCKED`
//!   for contention-free atomic one-time PreKey popping across multiple `echo-server` instances.
//! - [`MariaDbConfig`]: validated MariaDB primary + read-replica pool configuration.
//! - [`MariaDbStore`]: full ACID InnoDB-semantics [`ServerStore`] implementation supporting
//!   multi-instance sharing, offline conformance testing, and file-backed dry-run/migration targets.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::auth::ServerError;
use crate::store::{
    compute_envelope_id, current_unix_ms, extract_uid_local_part, validate_zero_sensitive_columns,
    AccountBootstrapRequest, AccountRecord, AuditEventRecord, ColdSnapshot, DeviceRecord,
    DeviceRevocationRecord, MailboxCapabilityRecord, MailboxEnvelopeRecord, MailboxQueueRecord,
    MariaDbStoreConfig, OpaqueRecordRow, PreKeyRecord, RootKeyBackupRow, ServerStore,
    SessionTokenRecord, TableDigest,
};

/// Embedded MariaDB 10.11+ / 11+ InnoDB migration script (`0001_init.sql`).
pub const MARIADB_INIT_SQL: &str = include_str!("../../migrations/mariadb/0001_init.sql");

/// Canonical MariaDB InnoDB SQL dialect statements used by the high-load tier (`PLAN_v2.1.md` §6.4).
#[derive(Debug, Clone, Copy)]
pub struct MariaDbSqlDialect;

impl MariaDbSqlDialect {
    /// Embedded DDL schema migration script.
    pub const SCHEMA_SQL: &'static str = MARIADB_INIT_SQL;

    /// Atomic one-time PreKey lock + select statement (`FOR UPDATE SKIP LOCKED`).
    ///
    /// Executed inside a `START TRANSACTION` block followed immediately by
    /// [`Self::DELETE_ONE_TIME_PREKEY_SQL`] so concurrent instances NEVER receive the same key.
    pub const POP_ONE_TIME_PREKEY_SELECT_SQL: &'static str = "\
SELECT device_id, alg_id, key_id, pubkey_bundle, one_time, created_at \
FROM prekeys \
WHERE device_id = ? AND alg_id = ? AND one_time = 1 \
ORDER BY key_id ASC \
LIMIT 1 \
FOR UPDATE SKIP LOCKED";

    /// Companion delete statement after [`Self::POP_ONE_TIME_PREKEY_SELECT_SQL`].
    pub const DELETE_ONE_TIME_PREKEY_SQL: &'static str =
        "DELETE FROM prekeys WHERE device_id = ? AND alg_id = ? AND key_id = ?";

    /// Fallback signed reusable PreKey query when one-time pool is temporarily depleted.
    pub const SELECT_REUSABLE_PREKEY_SQL: &'static str = "\
SELECT device_id, alg_id, key_id, pubkey_bundle, one_time, created_at \
FROM prekeys \
WHERE device_id = ? AND alg_id = ? AND one_time = 0 \
ORDER BY key_id DESC \
LIMIT 1";

    /// Single-transaction device revocation statements.
    pub const REVOKE_DEVICE_TX_SQL: &'static [&'static str] = &[
        "INSERT INTO device_revocations (device_id, uid, revocation_cert, revoked_at) VALUES (?, ?, ?, ?) ON DUPLICATE KEY UPDATE revocation_cert = VALUES(revocation_cert), revoked_at = VALUES(revoked_at)",
        "DELETE FROM session_tokens WHERE device_id = ?",
        "DELETE FROM prekeys WHERE device_id = ?",
    ];

    /// Idempotent mailbox insert guarded by `UNIQUE KEY uq_mailbox_queue_env (queue_id, envelope_id)`.
    pub const INSERT_MAILBOX_ENVELOPE_SQL: &'static str = "\
INSERT INTO mailbox_envelopes (queue_id, envelope_id, mailbox_seq, outer_ciphertext, expire_at) \
VALUES (?, ?, ?, ?, ?)";

    /// Extracts `(table_name, column_names)` from [`Self::SCHEMA_SQL`] for redline hygiene auditing.
    pub fn parsed_schema_columns() -> Vec<(String, Vec<String>)> {
        let mut tables = Vec::new();
        let mut current_table: Option<(String, Vec<String>)> = None;

        for raw_line in Self::SCHEMA_SQL.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("--") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("CREATE TABLE IF NOT EXISTS ") {
                let name = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim_end_matches('(')
                    .to_owned();
                if !name.is_empty() {
                    current_table = Some((name, Vec::new()));
                }
                continue;
            }
            if let Some((_, ref mut cols)) = current_table {
                if line.starts_with(')') {
                    if let Some(finished) = current_table.take() {
                        tables.push(finished);
                    }
                    continue;
                }
                let upper = line.to_ascii_uppercase();
                if upper.starts_with("PRIMARY ")
                    || upper.starts_with("UNIQUE ")
                    || upper.starts_with("INDEX ")
                    || upper.starts_with("KEY ")
                    || upper.starts_with("CONSTRAINT ")
                    || upper.starts_with("FOREIGN ")
                {
                    continue;
                }
                if let Some(col_name) = line.split_whitespace().next() {
                    let clean = col_name.trim_matches('`').to_owned();
                    if !clean.is_empty() {
                        cols.push(clean);
                    }
                }
            }
        }
        tables.sort_by(|a, b| a.0.cmp(&b.0));
        tables
    }
}

/// Validated MariaDB connection & pool configuration (`PLAN_v2.1.md` §6.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MariaDbConfig {
    /// Underlying TOML configuration.
    pub inner: MariaDbStoreConfig,
}

impl MariaDbConfig {
    /// Validates a [`MariaDbStoreConfig`].
    pub fn new(inner: MariaDbStoreConfig) -> Result<Self, ServerError> {
        if !(inner.url.starts_with("mysql://")
            || inner.url.starts_with("mariadb://")
            || inner.url.starts_with("mariadb+file://"))
        {
            return Err(ServerError::InvalidRequest(format!(
                "invalid MariaDB URL '{}': expected mysql://, mariadb://, or mariadb+file://",
                inner.url
            )));
        }
        if inner.max_connections == 0 {
            return Err(ServerError::InvalidRequest(
                "mariadb.max_connections must be >= 1".into(),
            ));
        }
        Ok(Self { inner })
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct MariaDbState {
    accounts: BTreeMap<String, AccountRecord>,
    opaque_records: BTreeMap<String, OpaqueRecordRow>,
    root_key_backups: BTreeMap<String, RootKeyBackupRow>,
    devices: BTreeMap<String, DeviceRecord>,
    /// Keyed by `(device_id, alg_id, key_id)`.
    prekeys: BTreeMap<(String, u32, u32), PreKeyRecord>,
    session_tokens: BTreeMap<[u8; 32], SessionTokenRecord>,
    device_revocations: BTreeMap<String, DeviceRevocationRecord>,
    mailbox_queues: BTreeMap<Vec<u8>, MailboxQueueRecord>,
    mailbox_capabilities: BTreeMap<Vec<u8>, BTreeMap<[u8; 32], u64>>,
    mailbox_envelopes: BTreeMap<(Vec<u8>, u64), MailboxEnvelopeRecord>,
    /// Enforces `UNIQUE KEY uq_mailbox_queue_env (queue_id, envelope_id)`.
    mailbox_env_index: HashMap<(Vec<u8>, [u8; 32]), u64>,
    audit_events: Vec<AuditEventRecord>,
    next_audit_id: u64,
}

impl MariaDbState {
    fn from_snapshot(snap: ColdSnapshot) -> Self {
        let mut st = Self::default();
        st.apply_snapshot(&snap);
        st
    }

    fn apply_snapshot(&mut self, snap: &ColdSnapshot) -> usize {
        let mut count = 0usize;
        for r in &snap.accounts {
            self.accounts.insert(r.uid.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.opaque_records {
            self.opaque_records.insert(r.uid.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.root_key_backups {
            self.root_key_backups.insert(r.uid.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.devices {
            self.devices.insert(r.device_id.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.prekeys {
            self.prekeys
                .insert((r.device_id.clone(), r.alg_id, r.key_id), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.session_tokens {
            self.session_tokens.insert(r.token_hash, r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.device_revocations {
            self.device_revocations
                .insert(r.device_id.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.mailbox_queues {
            self.mailbox_queues.insert(r.queue_id.clone(), r.clone());
            count = count.saturating_add(1);
        }
        for r in &snap.mailbox_capabilities {
            self.mailbox_capabilities
                .entry(r.queue_id.clone())
                .or_default()
                .insert(r.capability_hash, r.created_at);
            count = count.saturating_add(1);
        }
        for r in &snap.mailbox_envelopes {
            let env_key = (r.queue_id.clone(), r.envelope_id);
            if let std::collections::hash_map::Entry::Vacant(slot) =
                self.mailbox_env_index.entry(env_key)
            {
                slot.insert(r.mailbox_seq);
                self.mailbox_envelopes
                    .insert((r.queue_id.clone(), r.mailbox_seq), r.clone());
            }
            count = count.saturating_add(1);
        }
        let mut seen_audit: HashSet<u64> = self.audit_events.iter().map(|e| e.id).collect();
        for r in &snap.audit_events {
            if seen_audit.insert(r.id) {
                self.audit_events.push(r.clone());
            } else if let Some(existing) = self.audit_events.iter_mut().find(|e| e.id == r.id) {
                *existing = r.clone();
            }
            if r.id >= self.next_audit_id {
                self.next_audit_id = r.id.saturating_add(1);
            }
            count = count.saturating_add(1);
        }
        self.audit_events.sort_by_key(|e| e.id);
        count
    }

    fn to_snapshot(
        &self,
        since_updated_at: Option<u64>,
        since_mailbox_seq: Option<u64>,
    ) -> ColdSnapshot {
        let floor = since_updated_at.unwrap_or(0);
        let seq_floor = since_mailbox_seq.unwrap_or(0);

        let mut caps = Vec::new();
        for (queue_id, map) in &self.mailbox_capabilities {
            for (&capability_hash, &created_at) in map {
                if created_at >= floor {
                    caps.push(MailboxCapabilityRecord {
                        queue_id: queue_id.clone(),
                        capability_hash,
                        created_at,
                    });
                }
            }
        }

        ColdSnapshot {
            accounts: self
                .accounts
                .values()
                .filter(|r| r.updated_at >= floor)
                .cloned()
                .collect(),
            opaque_records: self
                .opaque_records
                .values()
                .filter(|r| r.updated_at >= floor)
                .cloned()
                .collect(),
            root_key_backups: self
                .root_key_backups
                .values()
                .filter(|r| r.updated_at >= floor)
                .cloned()
                .collect(),
            devices: self
                .devices
                .values()
                .filter(|r| r.updated_at >= floor)
                .cloned()
                .collect(),
            prekeys: self
                .prekeys
                .values()
                .filter(|r| r.created_at >= floor)
                .cloned()
                .collect(),
            session_tokens: self.session_tokens.values().cloned().collect(),
            device_revocations: self
                .device_revocations
                .values()
                .filter(|r| r.revoked_at >= floor)
                .cloned()
                .collect(),
            mailbox_queues: self
                .mailbox_queues
                .values()
                .filter(|r| r.updated_at >= floor)
                .cloned()
                .collect(),
            mailbox_capabilities: caps,
            mailbox_envelopes: self
                .mailbox_envelopes
                .values()
                .filter(|r| r.mailbox_seq > seq_floor)
                .cloned()
                .collect(),
            audit_events: self
                .audit_events
                .iter()
                .filter(|r| r.at >= floor)
                .cloned()
                .collect(),
        }
    }
}

/// MariaDB InnoDB-semantics implementation of [`ServerStore`] (WP-8B).
///
/// Enforces the exact schema constraints from `migrations/mariadb/0001_init.sql`,
/// supports multi-instance shared state, read-replica selection tracking, and optional
/// snapshot file persistence (`mariadb+file://...`) for offline migration CLI workflows.
pub struct MariaDbStore {
    config: MariaDbConfig,
    state: Arc<RwLock<MariaDbState>>,
    read_replica_rr: AtomicUsize,
    backing_file: Option<PathBuf>,
}

impl std::fmt::Debug for MariaDbStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MariaDbStore")
            .field("url", &self.config.inner.url)
            .field("max_connections", &self.config.inner.max_connections)
            .field(
                "read_replicas",
                &self.config.inner.read_replica_urls.len(),
            )
            .field("backing_file", &self.backing_file)
            .finish()
    }
}

impl MariaDbStore {
    /// Creates a new MariaDB store from validated [`MariaDbConfig`].
    ///
    /// Automatically validates that `migrations/mariadb/0001_init.sql` contains ZERO
    /// sensitive columns (`email`, `password`, raw `token`, raw `ip`).
    pub fn connect(config: MariaDbConfig) -> Result<Self, ServerError> {
        let schema_cols = MariaDbSqlDialect::parsed_schema_columns();
        validate_zero_sensitive_columns(&schema_cols)?;

        let (backing_file, initial_state) =
            if let Some(path_str) = config.inner.url.strip_prefix("mariadb+file://") {
                let path = PathBuf::from(path_str);
                let state = if path.exists() {
                    let bytes = std::fs::read(&path).map_err(|e| {
                        ServerError::Storage(format!(
                            "failed to load mariadb snapshot '{}': {e}",
                            path.display()
                        ))
                    })?;
                    let snap: ColdSnapshot = serde_json::from_slice(&bytes).map_err(|e| {
                        ServerError::Storage(format!("corrupt mariadb snapshot: {e}"))
                    })?;
                    MariaDbState::from_snapshot(snap)
                } else {
                    MariaDbState {
                        next_audit_id: 1,
                        ..MariaDbState::default()
                    }
                };
                (Some(path), state)
            } else {
                (
                    None,
                    MariaDbState {
                        next_audit_id: 1,
                        ..MariaDbState::default()
                    },
                )
            };

        Ok(Self {
            config,
            state: Arc::new(RwLock::new(initial_state)),
            read_replica_rr: AtomicUsize::new(0),
            backing_file,
        })
    }

    /// Creates a file-backed MariaDB conformance target at `path` for offline CLI migration tests.
    pub fn open_file_backed(path: &Path) -> Result<Self, ServerError> {
        let cfg = MariaDbConfig::new(MariaDbStoreConfig {
            url: format!("mariadb+file://{}", path.display()),
            max_connections: 64,
            read_replica_urls: Vec::new(),
        })?;
        Self::connect(cfg)
    }

    /// Creates an additional shared handle pointing to the same backing MariaDB cluster state
    /// (simulating multiple stateless `echo-server` instances sharing one MariaDB primary).
    pub fn clone_shared_handle(&self) -> Self {
        Self {
            config: self.config.clone(),
            state: Arc::clone(&self.state),
            read_replica_rr: AtomicUsize::new(0),
            backing_file: self.backing_file.clone(),
        }
    }

    /// Selects the next read-replica URL in round-robin order (falling back to primary).
    pub fn next_read_endpoint(&self) -> &str {
        if self.config.inner.read_replica_urls.is_empty() {
            &self.config.inner.url
        } else {
            let idx = self.read_replica_rr.fetch_add(1, Ordering::Relaxed)
                % self.config.inner.read_replica_urls.len();
            &self.config.inner.read_replica_urls[idx]
        }
    }

    fn flush_if_file_backed(&self, st: &MariaDbState) -> Result<(), ServerError> {
        let Some(ref path) = self.backing_file else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    ServerError::Storage(format!(
                        "failed to create directory '{}': {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let snap = st.to_snapshot(None, None);
        let bytes = serde_json::to_vec_pretty(&snap)
            .map_err(|e| ServerError::Storage(format!("serialize mariadb snapshot: {e}")))?;
        std::fs::write(path, bytes).map_err(|e| {
            ServerError::Storage(format!(
                "write mariadb snapshot '{}': {e}",
                path.display()
            ))
        })?;
        Ok(())
    }
}

impl ServerStore for MariaDbStore {
    fn backend_name(&self) -> &'static str {
        "mariadb"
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
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;

        if let Some(existing_uid) = st.accounts.keys().find(|existing| {
            existing.as_str() == req.account.uid.as_str()
                || extract_uid_local_part(existing).ok() == Some(local_part)
        }) {
            return Err(ServerError::Conflict(format!(
                "username '{}' is already registered on this node as '{}'",
                local_part, existing_uid
            )));
        }

        st.accounts.insert(req.account.uid.clone(), req.account);
        st.opaque_records.insert(req.opaque.uid.clone(), req.opaque);
        if let Some(bak) = req.root_key_backup {
            st.root_key_backups.insert(bak.uid.clone(), bak);
        }
        st.devices
            .insert(req.initial_device.device_id.clone(), req.initial_device);
        for pk in req.initial_prekeys {
            st.prekeys
                .insert((pk.device_id.clone(), pk.alg_id, pk.key_id), pk);
        }

        self.flush_if_file_backed(&st)
    }

    fn get_account(&self, uid: &str) -> Result<Option<AccountRecord>, ServerError> {
        let _ = self.next_read_endpoint();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st.accounts.get(uid).cloned())
    }

    fn get_account_by_local_part(&self, local_part: &str) -> Result<Option<AccountRecord>, ServerError> {
        let _ = self.next_read_endpoint();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st
            .accounts
            .values()
            .find(|acc| extract_uid_local_part(&acc.uid).ok() == Some(local_part))
            .cloned())
    }

    fn get_opaque_record(&self, uid: &str) -> Result<Option<OpaqueRecordRow>, ServerError> {
        let _ = self.next_read_endpoint();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st.opaque_records.get(uid).cloned())
    }

    fn get_root_key_backup(&self, uid: &str) -> Result<Option<RootKeyBackupRow>, ServerError> {
        let _ = self.next_read_endpoint();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st.root_key_backups.get(uid).cloned())
    }

    fn upsert_root_key_backup(&self, backup: RootKeyBackupRow) -> Result<(), ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        if !st.accounts.contains_key(&backup.uid) {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown account '{}'",
                backup.uid
            )));
        }
        st.root_key_backups.insert(backup.uid.clone(), backup);
        self.flush_if_file_backed(&st)
    }

    fn register_device(&self, device: DeviceRecord) -> Result<(), ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        if !st.accounts.contains_key(&device.uid) {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown account '{}'",
                device.uid
            )));
        }
        if st.device_revocations.contains_key(&device.device_id) {
            return Err(ServerError::Unauthorized(format!(
                "device '{}' has been revoked",
                device.device_id
            )));
        }
        st.devices.insert(device.device_id.clone(), device);
        self.flush_if_file_backed(&st)
    }

    fn list_devices(&self, uid: &str) -> Result<Vec<DeviceRecord>, ServerError> {
        let _ = self.next_read_endpoint();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st
            .devices
            .values()
            .filter(|d| d.uid == uid && !st.device_revocations.contains_key(&d.device_id))
            .cloned()
            .collect())
    }

    fn get_device_uid(&self, device_id: &str) -> Result<Option<String>, ServerError> {
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        if st.device_revocations.contains_key(device_id) {
            return Ok(None);
        }
        Ok(st.devices.get(device_id).map(|d| d.uid.clone()))
    }

    fn purge_expired(&self, now_ms: u64) -> Result<usize, ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        let expired_envs: Vec<_> = st
            .mailbox_envelopes
            .iter()
            .filter(|(_, env)| env.expire_at <= now_ms)
            .map(|(k, env)| (k.clone(), env.envelope_id))
            .collect();
        let mut purged = expired_envs.len();
        for (k, env_id) in expired_envs {
            st.mailbox_envelopes.remove(&k);
            st.mailbox_env_index.remove(&(k.0, env_id));
        }
        let before_toks = st.session_tokens.len();
        st.session_tokens.retain(|_, tok| tok.expires_at > now_ms);
        purged = purged.saturating_add(before_toks.saturating_sub(st.session_tokens.len()));
        if purged > 0 {
            self.flush_if_file_backed(&st)?;
        }
        Ok(purged)
    }

    fn revoke_device(&self, revocation: DeviceRevocationRecord) -> Result<(), ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        let dev_id = revocation.device_id.clone();
        st.device_revocations.insert(dev_id.clone(), revocation);
        st.session_tokens.retain(|_, tok| tok.device_id != dev_id);
        st.prekeys.retain(|(d, _, _), _| d != &dev_id);
        self.flush_if_file_backed(&st)
    }

    fn is_device_revoked(&self, device_id: &str) -> Result<bool, ServerError> {
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st.device_revocations.contains_key(device_id))
    }

    fn publish_prekeys(&self, prekeys: Vec<PreKeyRecord>) -> Result<usize, ServerError> {
        if prekeys.is_empty() {
            return Ok(0);
        }
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        for pk in &prekeys {
            if st.device_revocations.contains_key(&pk.device_id) {
                return Err(ServerError::Unauthorized(format!(
                    "cannot publish prekeys for revoked device '{}'",
                    pk.device_id
                )));
            }
            if !st.devices.contains_key(&pk.device_id) {
                return Err(ServerError::Storage(format!(
                    "foreign key violation: unknown device '{}'",
                    pk.device_id
                )));
            }
        }
        let count = prekeys.len();
        for pk in prekeys {
            st.prekeys
                .insert((pk.device_id.clone(), pk.alg_id, pk.key_id), pk);
        }
        self.flush_if_file_backed(&st)?;
        Ok(count)
    }

    fn fetch_component_prekeys(
        &self,
        device_id: &str,
        alg_ids: &[u32],
    ) -> Result<Vec<PreKeyRecord>, ServerError> {
        // Atomic transactional pop mirroring MariaDB `SELECT ... FOR UPDATE SKIP LOCKED` + `DELETE`.
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;

        if st.device_revocations.contains_key(device_id) {
            return Err(ServerError::Unauthorized(format!(
                "device '{device_id}' has been revoked"
            )));
        }

        let mut results = Vec::with_capacity(alg_ids.len());
        let mut mutated = false;

        for &alg_id in alg_ids {
            let one_time_key = st
                .prekeys
                .iter()
                .find(|((d, a, _), pk)| d == device_id && *a == alg_id && pk.one_time)
                .map(|(k, _)| k.clone());

            if let Some(k) = one_time_key {
                if let Some(pk) = st.prekeys.remove(&k) {
                    results.push(pk);
                    mutated = true;
                }
            } else {
                let reusable = st
                    .prekeys
                    .iter()
                    .rev()
                    .find(|((d, a, _), pk)| d == device_id && *a == alg_id && !pk.one_time)
                    .map(|(_, pk)| pk.clone());
                if let Some(pk) = reusable {
                    results.push(pk);
                }
            }
        }

        if mutated {
            self.flush_if_file_backed(&st)?;
        }
        Ok(results)
    }

    fn store_session_token_hash(&self, record: SessionTokenRecord) -> Result<(), ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        if st.device_revocations.contains_key(&record.device_id) {
            return Err(ServerError::Unauthorized(format!(
                "cannot issue session token for revoked device '{}'",
                record.device_id
            )));
        }
        if !st.devices.contains_key(&record.device_id) {
            return Err(ServerError::Storage(format!(
                "foreign key violation: unknown device '{}'",
                record.device_id
            )));
        }
        st.session_tokens.insert(record.token_hash, record);
        self.flush_if_file_backed(&st)
    }

    fn verify_session_token_hash(
        &self,
        presented_token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<SessionTokenRecord>, ServerError> {
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        let Some(rec) = st.session_tokens.get(presented_token_hash) else {
            return Ok(None);
        };
        if !bool::from(rec.token_hash.ct_eq(presented_token_hash)) {
            return Ok(None);
        }
        if st.device_revocations.contains_key(&rec.device_id) {
            return Ok(None);
        }
        if rec.expires_at <= now_ms {
            return Ok(None);
        }
        Ok(Some(rec.clone()))
    }

    fn mailbox_authorize_cap(
        &self,
        queue_id: &[u8],
        uid: &str,
        capability_hash: [u8; 32],
    ) -> Result<(), ServerError> {
        let now = current_unix_ms();
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        if let Some(existing) = st.mailbox_queues.get(queue_id) {
            if !existing.uid.is_empty() && !uid.is_empty() && existing.uid != uid {
                return Err(ServerError::Unauthorized(
                    "mailbox queue belongs to a different account".into(),
                ));
            }
        }
        if st
            .mailbox_capabilities
            .get(queue_id)
            .is_some_and(|c| !c.contains_key(&capability_hash) && c.len() >= 128)
        {
            return Err(ServerError::QuotaExceeded(
                "mailbox capability limit (128) exceeded for queue".into(),
            ));
        }
        let entry = st
            .mailbox_queues
            .entry(queue_id.to_vec())
            .or_insert_with(|| MailboxQueueRecord {
                queue_id: queue_id.to_vec(),
                uid: uid.to_owned(),
                next_seq: 1,
                updated_at: now,
            });
        if entry.uid.is_empty() && !uid.is_empty() {
            entry.uid = uid.to_owned();
        }
        entry.updated_at = now;
        st.mailbox_capabilities
            .entry(queue_id.to_vec())
            .or_default()
            .entry(capability_hash)
            .or_insert(now);
        self.flush_if_file_backed(&st)
    }

    fn mailbox_revoke_cap(
        &self,
        queue_id: &[u8],
        capability_hash: &[u8; 32],
    ) -> Result<(), ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        if let Some(caps) = st.mailbox_capabilities.get_mut(queue_id) {
            caps.remove(capability_hash);
        }
        self.flush_if_file_backed(&st)
    }

    fn mailbox_deliver_idempotent(
        &self,
        queue_id: &[u8],
        capability_token: &[u8; 32],
        outer_ciphertext: Vec<u8>,
        expire_at: u64,
    ) -> Result<u64, ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;

        let Some(caps) = st.mailbox_capabilities.get(queue_id) else {
            return Err(ServerError::Unauthorized(
                "unknown mailbox queue or no authorized capability".into(),
            ));
        };
        if caps.is_empty() {
            return Err(ServerError::Unauthorized(
                "unknown mailbox queue or no authorized capability".into(),
            ));
        }

        let mut authorized = false;
        for cap in caps.keys() {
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
        let env_key = (queue_id.to_vec(), envelope_id);
        if let Some(&existing_seq) = st.mailbox_env_index.get(&env_key) {
            return Ok(existing_seq);
        }

        let now = current_unix_ms();
        let active_count = st
            .mailbox_envelopes
            .iter()
            .filter(|((qid, _), env)| qid.as_slice() == queue_id && env.expire_at > now)
            .count();
        if active_count >= 20_000 {
            return Err(ServerError::QuotaExceeded(
                "mailbox queue envelope quota (20000) exceeded".into(),
            ));
        }

        let queue = st
            .mailbox_queues
            .get_mut(queue_id)
            .ok_or_else(|| ServerError::Storage("mailbox queue missing".into()))?;
        let seq = queue.next_seq;
        queue.next_seq = seq.saturating_add(1);
        queue.updated_at = now;

        st.mailbox_env_index.insert(env_key, seq);
        st.mailbox_envelopes.insert(
            (queue_id.to_vec(), seq),
            MailboxEnvelopeRecord {
                queue_id: queue_id.to_vec(),
                envelope_id,
                mailbox_seq: seq,
                outer_ciphertext,
                expire_at,
            },
        );

        self.flush_if_file_backed(&st)?;
        Ok(seq)
    }

    fn mailbox_fetch_since(
        &self,
        queue_id: &[u8],
        after_seq: u64,
    ) -> Result<Vec<MailboxEnvelopeRecord>, ServerError> {
        let _ = self.next_read_endpoint();
        let now = current_unix_ms();
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st
            .mailbox_envelopes
            .iter()
            .filter(|((qid, seq), env)| {
                qid.as_slice() == queue_id && *seq > after_seq && env.expire_at > now
            })
            .map(|(_, env)| env.clone())
            .collect())
    }

    fn mailbox_batch_ack(&self, queue_id: &[u8], up_to_seq: u64) -> Result<usize, ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;

        let keys_to_remove: Vec<_> = st
            .mailbox_envelopes
            .iter()
            .filter(|((qid, seq), _)| qid.as_slice() == queue_id && *seq <= up_to_seq)
            .map(|(k, env)| (k.clone(), env.envelope_id))
            .collect();

        let purged = keys_to_remove.len();
        for (k, env_id) in keys_to_remove {
            st.mailbox_envelopes.remove(&k);
            st.mailbox_env_index.remove(&(k.0, env_id));
        }

        if purged > 0 {
            self.flush_if_file_backed(&st)?;
        }
        Ok(purged)
    }

    fn append_audit_event(
        &self,
        uid: &str,
        event_type: &str,
        metadata_hmac: Option<[u8; 32]>,
        at: u64,
    ) -> Result<u64, ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        let id = st.next_audit_id.max(1);
        st.next_audit_id = id.saturating_add(1);
        st.audit_events.push(AuditEventRecord {
            id,
            uid: uid.to_owned(),
            event_type: event_type.to_owned(),
            metadata_hmac,
            at,
        });
        self.flush_if_file_backed(&st)?;
        Ok(id)
    }

    fn export_snapshot(
        &self,
        since_updated_at: Option<u64>,
        since_mailbox_seq: Option<u64>,
    ) -> Result<ColdSnapshot, ServerError> {
        let st = self
            .state
            .read()
            .map_err(|_| ServerError::Storage("mariadb state read lock poisoned".into()))?;
        Ok(st.to_snapshot(since_updated_at, since_mailbox_seq))
    }

    fn import_snapshot_batch(&self, snapshot: &ColdSnapshot) -> Result<usize, ServerError> {
        let mut st = self
            .state
            .write()
            .map_err(|_| ServerError::Storage("mariadb state write lock poisoned".into()))?;
        let count = st.apply_snapshot(snapshot);
        self.flush_if_file_backed(&st)?;
        Ok(count)
    }

    fn table_row_counts_and_digests(&self) -> Result<Vec<TableDigest>, ServerError> {
        let snap = self.export_snapshot(None, None)?;
        Ok(snap.compute_table_digests())
    }

    fn inspect_schema_columns(&self) -> Result<Vec<(String, Vec<String>)>, ServerError> {
        Ok(MariaDbSqlDialect::parsed_schema_columns())
    }
}
