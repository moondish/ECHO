//! Dual-tier server persistence (`ServerStore` cold tier + `HotStore` ephemeral/cache tier)
//! implementing ECHO v2.1 Work Packages WP-8A, WP-8B, and WP-8C (`PLAN_v2.1.md` §6).

pub mod mariadb;
pub mod memory_hot;
pub mod migrate;
#[cfg(feature = "store-mariadb-redis")]
pub mod mysql_live;
pub mod redis_hot;
#[cfg(feature = "store-mariadb-redis")]
pub mod redis_live;
pub mod sqlite;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

use crate::auth::ServerError;

/// Cold-storage backend selector (`PLAN_v2.1.md` §6.3, §6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StoreBackend {
    /// Default lightweight single-node tier: SQLite WAL + in-memory `HotStore`.
    #[default]
    Sqlite,
    /// High-load multi-instance tier: MariaDB + Redis (cache + non-persistent ephemeral).
    MariadbRedis,
}

/// Optional email deduplication mode (`PLAN_v2.1.md` §6.5, §6.7).
///
/// Defaults to [`EmailDedupMode::Off`] to preserve strict zero-retention anonymity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EmailDedupMode {
    /// Store nothing derived from email addresses (default).
    #[default]
    Off,
    /// Explicitly opt-in keyed HMAC deduplication (admin-acknowledged anonymity trade-off).
    KeyedHmac,
}

/// Configuration for the lightweight SQLite WAL backend (`[store.sqlite]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqliteStoreConfig {
    /// Filesystem path to the SQLite database file (created with `0600` permissions on Unix).
    pub path: String,
    /// Number of read-only connections in the `1 Writer + N Readers` pool.
    pub reader_pool: usize,
    /// Target flush window for group-commit write batching in milliseconds.
    pub group_commit_ms: u64,
    /// Maximum queued operations per group-commit transaction.
    pub group_commit_max_ops: usize,
}

impl Default for SqliteStoreConfig {
    fn default() -> Self {
        Self {
            path: "/var/lib/echo/echo-server.db".to_owned(),
            reader_pool: 4,
            group_commit_ms: 10,
            group_commit_max_ops: 200,
        }
    }
}

/// Configuration for the high-load MariaDB backend (`[store.mariadb]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MariaDbStoreConfig {
    /// Primary read/write MariaDB connection URL (`mysql://...`).
    pub url: String,
    /// Maximum connection pool size.
    pub max_connections: u32,
    /// Optional read-replica connection URLs.
    pub read_replica_urls: Vec<String>,
}

impl Default for MariaDbStoreConfig {
    fn default() -> Self {
        Self {
            url: "mysql://echo@127.0.0.1:3306/echo".to_owned(),
            max_connections: 64,
            read_replica_urls: Vec::new(),
        }
    }
}

/// Configuration for the Redis hot-data tier (`[store.redis]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedisStoreConfig {
    /// Redis instance URL for reconstructible cache, sessions, rate-limits, and Pub/Sub.
    pub url: String,
    /// Separate non-persistent Redis instance URL for ephemeral OTP / KE / pairing data.
    pub ephemeral_url: String,
}

impl Default for RedisStoreConfig {
    fn default() -> Self {
        Self {
            url: "redis://127.0.0.1:6379/0".to_owned(),
            ephemeral_url: "redis://127.0.0.1:6380/0".to_owned(),
        }
    }
}

/// Default BLAKE3 leading-zero PoW difficulty bits (~18 bits = ~0.1–0.3s in native Rust).
pub const DEFAULT_POW_DIFFICULTY_BITS: u8 = 18;

fn default_login_pow() -> String {
    "auto".to_owned()
}

fn default_pow_difficulty_bits() -> u8 {
    DEFAULT_POW_DIFFICULTY_BITS
}

/// Maximum allowed federated UID byte length (prevents PoW/DB memory DoS).
pub const MAX_UID_LEN: usize = 255;

/// Validates and extracts the **strictly case-sensitive** local username part from a federated UID.
///
/// Examples:
/// - `"Alice@127.0.0.1:7443"` -> `Ok("Alice")`
/// - `"alice@localhost:7443"` -> `Ok("alice")` (distinct from `"Alice"`)
/// - `"Alice@127.0.0.1"` -> `Ok("Alice")` (same local part as `"Alice@127.0.0.1:7443"`)
pub fn extract_uid_local_part(uid: &str) -> Result<&str, ServerError> {
    if uid.is_empty()
        || uid.len() > MAX_UID_LEN
        || uid.trim() != uid
        || uid.chars().any(char::is_whitespace)
    {
        return Err(ServerError::InvalidRequest(format!(
            "invalid uid: must be 1..={MAX_UID_LEN} bytes without whitespace"
        )));
    }
    if let Some((local, host)) = uid.split_once('@') {
        if local.is_empty() || host.is_empty() || host.contains('@') {
            return Err(ServerError::InvalidRequest(format!(
                "invalid federated uid '{uid}': expected '<username>@<node_host>'"
            )));
        }
        Ok(local)
    } else {
        Ok(uid)
    }
}

/// Maximum operator-configurable BLAKE3 leading-zero PoW difficulty bits.
pub const MAX_POW_DIFFICULTY_BITS: u8 = 32;

/// Authentication & anti-abuse configuration (`[auth]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthStoreConfig {
    /// Whether email verification OTP is enabled during registration.
    pub email_verification: bool,
    /// Whether keyed-HMAC email deduplication is enabled (`off` by default).
    pub email_dedup: EmailDedupMode,
    /// Registration proof-of-work policy (`"off"`, `"auto"`, `"always"`).
    pub registration_pow: String,
    /// Login proof-of-work policy (`"off"`, `"auto"`, `"always"`), configurable by node operator.
    #[serde(default = "default_login_pow")]
    pub login_pow: String,
    /// Default BLAKE3 leading-zero difficulty bits when PoW is enabled (`0..=32`, default `18`).
    #[serde(default = "default_pow_difficulty_bits")]
    pub pow_difficulty_bits: u8,
    /// Optional registration-specific PoW difficulty bits (`0..=32`) overriding `pow_difficulty_bits`.
    #[serde(default)]
    pub registration_pow_bits: Option<u8>,
    /// Optional login-specific PoW difficulty bits (`0..=32`) overriding `pow_difficulty_bits`.
    #[serde(default)]
    pub login_pow_bits: Option<u8>,
    /// Whether registration requires a valid single-use operator invite code (`WP-15`).
    #[serde(default)]
    pub require_invite_code: bool,
}

impl Default for AuthStoreConfig {
    fn default() -> Self {
        Self {
            email_verification: false,
            email_dedup: EmailDedupMode::Off,
            registration_pow: "auto".to_owned(),
            login_pow: default_login_pow(),
            pow_difficulty_bits: default_pow_difficulty_bits(),
            registration_pow_bits: None,
            login_pow_bits: None,
            require_invite_code: false,
        }
    }
}

fn default_max_s2s_rps() -> u32 {
    100
}

fn default_node_host() -> String {
    "localhost:7443".to_owned()
}

/// Cross-node S2S Federation configuration (`WP-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationConfig {
    /// Master switch enabling S2S federated RPCs (`FederatedFetchAccount`, `FederatedMailboxDeliver`, etc.).
    #[serde(default)]
    pub enabled: bool,
    /// Canonical domain/host advertised by this node in `.well-known/echo-node`.
    #[serde(default = "default_node_host")]
    pub node_host: String,
    /// Optional explicit domain allowlist (if non-empty, ONLY listed domains are accepted).
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Explicit domain denylist (always rejected even if `allowed_domains` is empty).
    #[serde(default)]
    pub blocked_domains: Vec<String>,
    /// Per-remote-domain S2S rate limit (requests per second).
    #[serde(default = "default_max_s2s_rps")]
    pub max_s2s_rps: u32,
}

impl Default for FederationConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            node_host: default_node_host(),
            allowed_domains: Vec::new(),
            blocked_domains: Vec::new(),
            max_s2s_rps: default_max_s2s_rps(),
        }
    }
}

impl FederationConfig {
    /// Checks whether a remote `origin_domain` is authorized under this node's federation policy.
    pub fn check_domain_allowed(&self, origin_domain: &str) -> Result<(), ServerError> {
        if !self.enabled {
            return Err(ServerError::Unauthorized(
                "federation is disabled on this node".into(),
            ));
        }
        let canon = origin_domain.trim().to_ascii_lowercase();
        if canon.is_empty() || canon.len() > 253 || canon.contains('/') || canon.contains('@') {
            return Err(ServerError::InvalidRequest(format!(
                "invalid federation origin domain '{origin_domain}'"
            )));
        }
        if self
            .blocked_domains
            .iter()
            .any(|d| d.trim().eq_ignore_ascii_case(&canon))
        {
            return Err(ServerError::Unauthorized(format!(
                "federation domain '{origin_domain}' is blocked by node policy"
            )));
        }
        if !self.allowed_domains.is_empty()
            && !self
                .allowed_domains
                .iter()
                .any(|d| d.trim().eq_ignore_ascii_case(&canon))
        {
            return Err(ServerError::Unauthorized(format!(
                "federation domain '{origin_domain}' is not in node allowlist"
            )));
        }
        Ok(())
    }
}

/// Public `.well-known/echo-node` discovery descriptor returned by `FetchWellKnownNode` (`WP-17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WellKnownNodeDescriptor {
    /// Canonical node host identifier.
    pub node_host: String,
    /// Protocol version advertised by this node (`"2.2"`).
    pub protocol_version: String,
    /// Whether S2S federation is enabled.
    pub federation_enabled: bool,
    /// Whether registration requires an operator invite code.
    pub require_invite_code: bool,
    /// Active registration PoW difficulty bits (`None` if disabled).
    pub registration_pow_bits: Option<u8>,
}

/// Operator-issued registration invite code record (`WP-15`, stores ONLY BLAKE3 hash of raw code).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCodeRecord {
    /// `BLAKE3("ECHO-v2.2-INVITE|" || raw_code)`.
    pub code_hash: [u8; 32],
    /// Operator label / note.
    pub label: String,
    /// Maximum redemptions allowed (`1` = single-use).
    pub max_uses: u32,
    /// Current redemption count.
    pub uses: u32,
    /// Whether operator revoked this code.
    pub revoked: bool,
    /// Creation timestamp (Unix ms).
    pub created_at: u64,
    /// Optional expiration timestamp (Unix ms).
    pub expires_at: Option<u64>,
}

/// Persistent opaque stranger contact request queued in `StrangerRequestBox` (`WP-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StrangerRequestRecord {
    /// Unique request identifier.
    pub request_id: String,
    /// Recipient federated UID.
    pub recipient_uid: String,
    /// Sender federated UID.
    pub sender_uid: String,
    /// Opaque E2EE encrypted introduction payload (capped at 4 KiB).
    pub encrypted_intro: Vec<u8>,
    /// Created timestamp (Unix ms).
    pub created_at: u64,
    /// Expiration timestamp (Unix ms).
    pub expires_at: u64,
}

/// Computes the canonical 32-byte keyed-domain BLAKE3 hash of a raw invite code.
pub fn hash_invite_code(raw_code: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.2-INVITE|");
    h.update(raw_code.trim().as_bytes());
    *h.finalize().as_bytes()
}

impl AuthStoreConfig {
    /// Effective operator-configured base PoW difficulty bits for registration.
    pub fn effective_registration_pow_bits(&self) -> u8 {
        self.registration_pow_bits
            .unwrap_or(self.pow_difficulty_bits)
            .min(MAX_POW_DIFFICULTY_BITS)
    }

    /// Effective operator-configured base PoW difficulty bits for login.
    pub fn effective_login_pow_bits(&self) -> u8 {
        self.login_pow_bits
            .unwrap_or(self.pow_difficulty_bits)
            .min(MAX_POW_DIFFICULTY_BITS)
    }
}

/// Complete `echo-server.toml` persistence & authentication configuration (`PLAN_v2.1.md` §6.7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct StoreConfig {
    /// Active persistence backend (`"sqlite"` or `"mariadb_redis"`).
    pub backend: StoreBackend,
    /// SQLite lightweight backend settings.
    pub sqlite: SqliteStoreConfig,
    /// MariaDB high-load backend settings.
    pub mariadb: MariaDbStoreConfig,
    /// Redis hot-tier settings.
    pub redis: RedisStoreConfig,
    /// Registration & anti-abuse settings.
    pub auth: AuthStoreConfig,
    /// Cross-node S2S federation settings (`WP-17`).
    #[serde(default)]
    pub federation: FederationConfig,
}

impl StoreConfig {
    /// Loads and parses an `echo-server.toml` configuration file from disk.
    pub fn from_toml_file(path: &Path) -> Result<Self, ServerError> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            ServerError::InvalidRequest(format!("failed to read config '{}': {e}", path.display()))
        })?;
        Self::from_toml_str(&content)
    }

    /// Parses an `echo-server.toml` document matching `PLAN_v2.1.md` §6.7.
    ///
    /// Supports `[store]`, `[store.sqlite]`, `[store.mariadb]`, `[store.redis]`, and `[auth]`
    /// sections, `#` comments, strings with `${ENV_VAR}` expansion, integers, booleans,
    /// and string arrays.
    pub fn from_toml_str(input: &str) -> Result<Self, ServerError> {
        let mut cfg = Self::default();
        let mut section = String::new();

        for (line_idx, raw_line) in input.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_owned();
                continue;
            }
            let Some((raw_key, raw_val)) = line.split_once('=') else {
                return Err(ServerError::InvalidRequest(format!(
                    "invalid TOML line {}: '{line}'",
                    line_idx + 1
                )));
            };
            let key = raw_key.trim();
            let val = raw_val.trim();

            match (section.as_str(), key) {
                ("store", "backend") => {
                    let s = parse_toml_string(val)?;
                    cfg.backend = match s.as_str() {
                        "sqlite" => StoreBackend::Sqlite,
                        "mariadb_redis" => StoreBackend::MariadbRedis,
                        other => {
                            return Err(ServerError::InvalidRequest(format!(
                                "unknown store.backend '{other}'"
                            )));
                        }
                    };
                }
                ("store.sqlite", "path") => cfg.sqlite.path = parse_toml_string(val)?,
                ("store.sqlite", "reader_pool") => {
                    cfg.sqlite.reader_pool = parse_toml_usize(val, "reader_pool")?;
                }
                ("store.sqlite", "group_commit_ms") => {
                    cfg.sqlite.group_commit_ms = parse_toml_u64(val, "group_commit_ms")?;
                }
                ("store.sqlite", "group_commit_max_ops") => {
                    cfg.sqlite.group_commit_max_ops =
                        parse_toml_usize(val, "group_commit_max_ops")?;
                }
                ("store.mariadb", "url") => cfg.mariadb.url = parse_toml_string(val)?,
                ("store.mariadb", "max_connections") => {
                    cfg.mariadb.max_connections = parse_toml_u32(val, "max_connections")?;
                }
                ("store.mariadb", "read_replica_urls") => {
                    cfg.mariadb.read_replica_urls = parse_toml_string_array(val)?;
                }
                ("store.redis", "url") => cfg.redis.url = parse_toml_string(val)?,
                ("store.redis", "ephemeral_url") => {
                    cfg.redis.ephemeral_url = parse_toml_string(val)?;
                }
                ("auth", "email_verification") => {
                    cfg.auth.email_verification = parse_toml_bool(val, "email_verification")?;
                }
                ("auth", "email_dedup") => {
                    let s = parse_toml_string(val)?;
                    cfg.auth.email_dedup = match s.as_str() {
                        "off" => EmailDedupMode::Off,
                        "keyed_hmac" => EmailDedupMode::KeyedHmac,
                        other => {
                            return Err(ServerError::InvalidRequest(format!(
                                "unknown auth.email_dedup '{other}'"
                            )));
                        }
                    };
                }
                ("auth", "registration_pow") => {
                    let mode = parse_toml_string(val)?;
                    validate_pow_mode_str("auth.registration_pow", &mode)?;
                    cfg.auth.registration_pow = mode;
                }
                ("auth", "login_pow") => {
                    let mode = parse_toml_string(val)?;
                    validate_pow_mode_str("auth.login_pow", &mode)?;
                    cfg.auth.login_pow = mode;
                }
                ("auth", "pow_difficulty_bits") => {
                    let raw = parse_toml_u32(val, "pow_difficulty_bits")?;
                    if raw > u32::from(MAX_POW_DIFFICULTY_BITS) {
                        return Err(ServerError::InvalidRequest(format!(
                            "auth.pow_difficulty_bits ({raw}) must be within 0..={MAX_POW_DIFFICULTY_BITS}"
                        )));
                    }
                    cfg.auth.pow_difficulty_bits = raw as u8;
                }
                ("auth", "registration_pow_bits") => {
                    let raw = parse_toml_u32(val, "registration_pow_bits")?;
                    if raw > u32::from(MAX_POW_DIFFICULTY_BITS) {
                        return Err(ServerError::InvalidRequest(format!(
                            "auth.registration_pow_bits ({raw}) must be within 0..={MAX_POW_DIFFICULTY_BITS}"
                        )));
                    }
                    cfg.auth.registration_pow_bits = Some(raw as u8);
                }
                ("auth", "login_pow_bits") => {
                    let raw = parse_toml_u32(val, "login_pow_bits")?;
                    if raw > u32::from(MAX_POW_DIFFICULTY_BITS) {
                        return Err(ServerError::InvalidRequest(format!(
                            "auth.login_pow_bits ({raw}) must be within 0..={MAX_POW_DIFFICULTY_BITS}"
                        )));
                    }
                    cfg.auth.login_pow_bits = Some(raw as u8);
                }
                ("auth", "require_invite_code") => {
                    cfg.auth.require_invite_code = parse_toml_bool(val, "require_invite_code")?;
                }
                ("federation", "enabled") => {
                    cfg.federation.enabled = parse_toml_bool(val, "enabled")?;
                }
                ("federation", "node_host") => {
                    cfg.federation.node_host = parse_toml_string(val)?;
                }
                ("federation", "allowed_domains") => {
                    cfg.federation.allowed_domains = parse_toml_string_array(val)?;
                }
                ("federation", "blocked_domains") => {
                    cfg.federation.blocked_domains = parse_toml_string_array(val)?;
                }
                ("federation", "max_s2s_rps") => {
                    cfg.federation.max_s2s_rps = parse_toml_u32(val, "max_s2s_rps")?;
                }
                (sec, k) => {
                    return Err(ServerError::InvalidRequest(format!(
                        "unknown TOML key '{sec}.{k}' on line {}",
                        line_idx + 1
                    )));
                }
            }
        }

        Ok(cfg)
    }
}

/// Validates a `[auth]` PoW mode string (`"off"`, `"auto"`, or `"always"`).
pub fn validate_pow_mode_str(field: &str, mode: &str) -> Result<(), ServerError> {
    match mode {
        "off" | "auto" | "always" => Ok(()),
        other => Err(ServerError::InvalidRequest(format!(
            "unknown {field} '{other}': expected 'off', 'auto', or 'always'"
        ))),
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '"' if !in_single => in_double = !in_double,
            '\'' if !in_double => in_single = !in_single,
            '#' if !in_double && !in_single => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn expand_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        if let Some(end) = after.find('}') {
            let var_name = &after[..end];
            if let Ok(env_val) = std::env::var(var_name) {
                out.push_str(&env_val);
            } else {
                out.push_str("${");
                out.push_str(var_name);
                out.push('}');
            }
            rest = &after[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn parse_toml_string(val: &str) -> Result<String, ServerError> {
    let trimmed = val.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        let inner = &trimmed[1..trimmed.len() - 1];
        Ok(expand_env_vars(inner))
    } else {
        Err(ServerError::InvalidRequest(format!(
            "expected quoted TOML string, got '{trimmed}'"
        )))
    }
}

fn parse_toml_bool(val: &str, field: &str) -> Result<bool, ServerError> {
    match val.trim() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(ServerError::InvalidRequest(format!(
            "expected boolean for '{field}', got '{other}'"
        ))),
    }
}

fn parse_toml_u64(val: &str, field: &str) -> Result<u64, ServerError> {
    val.trim().replace('_', "").parse::<u64>().map_err(|_| {
        ServerError::InvalidRequest(format!("expected u64 for '{field}', got '{val}'"))
    })
}

fn parse_toml_u32(val: &str, field: &str) -> Result<u32, ServerError> {
    val.trim().replace('_', "").parse::<u32>().map_err(|_| {
        ServerError::InvalidRequest(format!("expected u32 for '{field}', got '{val}'"))
    })
}

fn parse_toml_usize(val: &str, field: &str) -> Result<usize, ServerError> {
    val.trim().replace('_', "").parse::<usize>().map_err(|_| {
        ServerError::InvalidRequest(format!("expected usize for '{field}', got '{val}'"))
    })
}

fn parse_toml_string_array(val: &str) -> Result<Vec<String>, ServerError> {
    let trimmed = val.trim();
    if !(trimmed.starts_with('[') && trimmed.ends_with(']')) {
        return Err(ServerError::InvalidRequest(format!(
            "expected TOML array, got '{trimmed}'"
        )));
    }
    let inner = trimmed[1..trimmed.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for part in inner.split(',') {
        let p = part.trim();
        if !p.is_empty() {
            items.push(parse_toml_string(p)?);
        }
    }
    Ok(items)
}

/// Lifecycle status of a registered account (`accounts.status`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[repr(u8)]
pub enum AccountStatus {
    /// Normal active account.
    #[default]
    Active = 0,
    /// Temporarily frozen account.
    Frozen = 1,
    /// Deleted / closed account.
    Deleted = 2,
}

impl AccountStatus {
    /// Converts a stored integer status code into [`AccountStatus`].
    pub fn from_u8(v: u8) -> Result<Self, ServerError> {
        match v {
            0 => Ok(Self::Active),
            1 => Ok(Self::Frozen),
            2 => Ok(Self::Deleted),
            other => Err(ServerError::Storage(format!(
                "invalid account status code: {other}"
            ))),
        }
    }

    /// Returns the integer status code for storage.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Cold account identity record (`accounts` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    /// Global federated user ID (`uid@node_host`).
    pub uid: String,
    /// Serialized `AccountRootKey` hybrid public key.
    pub root_pubkey: Vec<u8>,
    /// Account lifecycle status.
    pub status: AccountStatus,
    /// Account creation timestamp in Unix milliseconds.
    pub created_at: u64,
    /// Last modification timestamp in Unix milliseconds.
    pub updated_at: u64,
}

/// OPAQUE zero-knowledge verifier envelope (`opaque_records` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpaqueRecordRow {
    /// Account UID.
    pub uid: String,
    /// Serialized OPAQUE `RegistrationRecord` (non-crackable offline).
    pub registration_record: Vec<u8>,
    /// OPAQUE suite version identifier.
    pub opaque_suite_version: u32,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at: u64,
}

/// Encrypted `AccountRootKey` recovery backup (`root_key_backups` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootKeyBackupRow {
    /// Account UID.
    pub uid: String,
    /// Client-encrypted root key backup ciphertext (opaque to server).
    pub ciphertext: Vec<u8>,
    /// Monotonic backup version.
    pub version: u32,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at: u64,
}

/// Registered device identity & root-signed certificate (`devices` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRecord {
    /// Device unique identifier (UUIDv7).
    pub device_id: String,
    /// Owning account UID.
    pub uid: String,
    /// Root-signed `DeviceCertificate` bytes.
    pub certificate: Vec<u8>,
    /// Platform tag (e.g. `"linux"`, `"windows"`, `"android"`).
    pub platform: String,
    /// Last seen timestamp in Unix milliseconds.
    pub last_seen_at: u64,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at: u64,
}

/// Componentized PreKey entry (`prekeys` table) supporting multi-select PQC (`alg_id`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreKeyRecord {
    /// Owning device ID.
    pub device_id: String,
    /// Component algorithm identifier (`alg_id`) for multi-select PQC assembly.
    pub alg_id: u32,
    /// Per-(device, alg_id) unique key identifier.
    pub key_id: u32,
    /// Multi-signed component PreKey public bundle.
    pub pubkey_bundle: Vec<u8>,
    /// If `true`, atomically deleted on first fetch so concurrent callers never collide.
    pub one_time: bool,
    /// Creation timestamp in Unix milliseconds.
    pub created_at: u64,
}

/// Hashed session token record (`session_tokens` table — NEVER stores raw tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTokenRecord {
    /// 32-byte `BLAKE3` digest of the raw session token.
    pub token_hash: [u8; 32],
    /// Owning device ID.
    pub device_id: String,
    /// Expiration timestamp in Unix milliseconds.
    pub expires_at: u64,
}

/// Permanent device revocation record (`device_revocations` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRevocationRecord {
    /// Revoked device ID.
    pub device_id: String,
    /// Owning account UID.
    pub uid: String,
    /// Root-signed revocation certificate bytes.
    pub revocation_cert: Vec<u8>,
    /// Revocation timestamp in Unix milliseconds.
    pub revoked_at: u64,
}

/// Sealed-sender mailbox queue metadata (`mailbox_queues` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxQueueRecord {
    /// Blinded sub-queue identifier.
    pub queue_id: Vec<u8>,
    /// Owning account UID (or empty for anonymous queue binding).
    pub uid: String,
    /// Next monotonic sequence cursor to assign.
    pub next_seq: u64,
    /// Last update timestamp in Unix milliseconds.
    pub updated_at: u64,
}

/// Authorized blinded delivery capability for a mailbox queue (`mailbox_capabilities` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxCapabilityRecord {
    /// Target sub-queue identifier.
    pub queue_id: Vec<u8>,
    /// 32-byte blinded capability token hash.
    pub capability_hash: [u8; 32],
    /// Authorization timestamp in Unix milliseconds.
    pub created_at: u64,
}

/// Persisted sealed-sender offline mailbox envelope (`mailbox_envelopes` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxEnvelopeRecord {
    /// Target sub-queue identifier.
    pub queue_id: Vec<u8>,
    /// Deterministic `BLAKE3("ECHO-v2-ENV" || len(queue_id) || queue_id || outer_ciphertext)`.
    pub envelope_id: [u8; 32],
    /// Strictly monotonic server-assigned sequence cursor.
    pub mailbox_seq: u64,
    /// Opaque end-to-end encrypted ciphertext.
    pub outer_ciphertext: Vec<u8>,
    /// Expiration timestamp in Unix milliseconds.
    pub expire_at: u64,
}

/// Security audit event (`audit_events` table — zero raw IP or email).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEventRecord {
    /// Auto-increment event ID.
    pub id: u64,
    /// Subject account UID.
    pub uid: String,
    /// Event category (e.g. `"account_registered"`, `"login_failed"`, `"device_revoked"`).
    pub event_type: String,
    /// Optional keyed daily-rotated HMAC metadata (never raw IP or email).
    pub metadata_hmac: Option<[u8; 32]>,
    /// Event timestamp in Unix milliseconds.
    pub at: u64,
}

/// Single-transaction registration bootstrap payload (`PLAN_v2.1.md` §5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountBootstrapRequest {
    /// Account root identity row.
    pub account: AccountRecord,
    /// OPAQUE password verifier envelope.
    pub opaque: OpaqueRecordRow,
    /// Initial device certificate row.
    pub initial_device: DeviceRecord,
    /// Initial componentized PreKey pool for the first device.
    pub initial_prekeys: Vec<PreKeyRecord>,
    /// Optional client-encrypted `AccountRootKey` backup.
    pub root_key_backup: Option<RootKeyBackupRow>,
}

/// Deterministic per-table verification digest used for backend migration (`WP-8C`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableDigest {
    /// Table name.
    pub table_name: String,
    /// Row count in the table.
    pub row_count: usize,
    /// Deterministic BLAKE3 digest over canonically sorted rows.
    pub blake3_digest: [u8; 32],
}

/// Full or incremental snapshot of all cold tables (never includes ephemeral hot data).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ColdSnapshot {
    /// `accounts` rows.
    pub accounts: Vec<AccountRecord>,
    /// `opaque_records` rows.
    pub opaque_records: Vec<OpaqueRecordRow>,
    /// `root_key_backups` rows.
    pub root_key_backups: Vec<RootKeyBackupRow>,
    /// `devices` rows.
    pub devices: Vec<DeviceRecord>,
    /// `prekeys` rows.
    pub prekeys: Vec<PreKeyRecord>,
    /// `session_tokens` rows.
    pub session_tokens: Vec<SessionTokenRecord>,
    /// `device_revocations` rows.
    pub device_revocations: Vec<DeviceRevocationRecord>,
    /// `mailbox_queues` rows.
    pub mailbox_queues: Vec<MailboxQueueRecord>,
    /// `mailbox_capabilities` rows.
    pub mailbox_capabilities: Vec<MailboxCapabilityRecord>,
    /// `mailbox_envelopes` rows.
    pub mailbox_envelopes: Vec<MailboxEnvelopeRecord>,
    /// `audit_events` rows.
    pub audit_events: Vec<AuditEventRecord>,
}

impl ColdSnapshot {
    /// Returns the total number of rows across all cold tables.
    pub fn total_rows(&self) -> usize {
        self.accounts.len()
            + self.opaque_records.len()
            + self.root_key_backups.len()
            + self.devices.len()
            + self.prekeys.len()
            + self.session_tokens.len()
            + self.device_revocations.len()
            + self.mailbox_queues.len()
            + self.mailbox_capabilities.len()
            + self.mailbox_envelopes.len()
            + self.audit_events.len()
    }

    /// Computes canonical per-table row counts and BLAKE3 digests identical across all backends.
    pub fn compute_table_digests(&self) -> Vec<TableDigest> {
        let mut accounts = self.accounts.clone();
        accounts.sort_by(|a, b| a.uid.cmp(&b.uid));

        let mut opaque_records = self.opaque_records.clone();
        opaque_records.sort_by(|a, b| a.uid.cmp(&b.uid));

        let mut root_key_backups = self.root_key_backups.clone();
        root_key_backups.sort_by(|a, b| a.uid.cmp(&b.uid));

        let mut devices = self.devices.clone();
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));

        let mut prekeys = self.prekeys.clone();
        prekeys.sort_by(|a, b| {
            a.device_id
                .cmp(&b.device_id)
                .then(a.alg_id.cmp(&b.alg_id))
                .then(a.key_id.cmp(&b.key_id))
        });

        let mut session_tokens = self.session_tokens.clone();
        session_tokens.sort_by_key(|a| a.token_hash);

        let mut device_revocations = self.device_revocations.clone();
        device_revocations.sort_by(|a, b| a.device_id.cmp(&b.device_id));

        let mut mailbox_queues = self.mailbox_queues.clone();
        mailbox_queues.sort_by(|a, b| a.queue_id.cmp(&b.queue_id));

        let mut mailbox_capabilities = self.mailbox_capabilities.clone();
        mailbox_capabilities.sort_by(|a, b| {
            a.queue_id
                .cmp(&b.queue_id)
                .then(a.capability_hash.cmp(&b.capability_hash))
        });

        let mut mailbox_envelopes = self.mailbox_envelopes.clone();
        mailbox_envelopes.sort_by(|a, b| {
            a.queue_id
                .cmp(&b.queue_id)
                .then(a.mailbox_seq.cmp(&b.mailbox_seq))
        });

        let mut audit_events = self.audit_events.clone();
        audit_events.sort_by_key(|a| a.id);

        vec![
            digest_rows("accounts", &accounts, |h, r| {
                hash_str(h, &r.uid);
                hash_bytes(h, &r.root_pubkey);
                h.update(&[r.status.as_u8()]);
                h.update(&r.created_at.to_be_bytes());
                h.update(&r.updated_at.to_be_bytes());
            }),
            digest_rows("opaque_records", &opaque_records, |h, r| {
                hash_str(h, &r.uid);
                hash_bytes(h, &r.registration_record);
                h.update(&r.opaque_suite_version.to_be_bytes());
                h.update(&r.updated_at.to_be_bytes());
            }),
            digest_rows("root_key_backups", &root_key_backups, |h, r| {
                hash_str(h, &r.uid);
                hash_bytes(h, &r.ciphertext);
                h.update(&r.version.to_be_bytes());
                h.update(&r.updated_at.to_be_bytes());
            }),
            digest_rows("devices", &devices, |h, r| {
                hash_str(h, &r.device_id);
                hash_str(h, &r.uid);
                hash_bytes(h, &r.certificate);
                hash_str(h, &r.platform);
                h.update(&r.last_seen_at.to_be_bytes());
                h.update(&r.updated_at.to_be_bytes());
            }),
            digest_rows("prekeys", &prekeys, |h, r| {
                hash_str(h, &r.device_id);
                h.update(&r.alg_id.to_be_bytes());
                h.update(&r.key_id.to_be_bytes());
                hash_bytes(h, &r.pubkey_bundle);
                h.update(&[u8::from(r.one_time)]);
                h.update(&r.created_at.to_be_bytes());
            }),
            digest_rows("session_tokens", &session_tokens, |h, r| {
                h.update(&r.token_hash);
                hash_str(h, &r.device_id);
                h.update(&r.expires_at.to_be_bytes());
            }),
            digest_rows("device_revocations", &device_revocations, |h, r| {
                hash_str(h, &r.device_id);
                hash_str(h, &r.uid);
                hash_bytes(h, &r.revocation_cert);
                h.update(&r.revoked_at.to_be_bytes());
            }),
            digest_rows("mailbox_queues", &mailbox_queues, |h, r| {
                hash_bytes(h, &r.queue_id);
                hash_str(h, &r.uid);
                h.update(&r.next_seq.to_be_bytes());
                h.update(&r.updated_at.to_be_bytes());
            }),
            digest_rows("mailbox_capabilities", &mailbox_capabilities, |h, r| {
                hash_bytes(h, &r.queue_id);
                h.update(&r.capability_hash);
                h.update(&r.created_at.to_be_bytes());
            }),
            digest_rows("mailbox_envelopes", &mailbox_envelopes, |h, r| {
                hash_bytes(h, &r.queue_id);
                h.update(&r.envelope_id);
                h.update(&r.mailbox_seq.to_be_bytes());
                hash_bytes(h, &r.outer_ciphertext);
                h.update(&r.expire_at.to_be_bytes());
            }),
            digest_rows("audit_events", &audit_events, |h, r| {
                h.update(&r.id.to_be_bytes());
                hash_str(h, &r.uid);
                hash_str(h, &r.event_type);
                match r.metadata_hmac {
                    Some(m) => {
                        h.update(&[1u8]);
                        h.update(&m);
                    }
                    None => {
                        h.update(&[0u8]);
                    }
                }
                h.update(&r.at.to_be_bytes());
            }),
        ]
    }
}

fn hash_bytes(h: &mut blake3::Hasher, data: &[u8]) {
    h.update(&(data.len() as u64).to_be_bytes());
    h.update(data);
}

fn hash_str(h: &mut blake3::Hasher, s: &str) {
    hash_bytes(h, s.as_bytes());
}

fn digest_rows<T>(
    table_name: &str,
    rows: &[T],
    mut feed: impl FnMut(&mut blake3::Hasher, &T),
) -> TableDigest {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-TABLE-DIGEST|");
    hash_str(&mut h, table_name);
    h.update(&(rows.len() as u64).to_be_bytes());
    for row in rows {
        feed(&mut h, row);
    }
    TableDigest {
        table_name: table_name.to_owned(),
        row_count: rows.len(),
        blake3_digest: *h.finalize().as_bytes(),
    }
}

/// Computes the domain-separated BLAKE3 digest of a raw session token (`PLAN_v2.1.md` §6.4).
pub fn hash_session_token(raw_token: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"ECHO-v2.1-SESSION-TOKEN");
    h.update(raw_token);
    *h.finalize().as_bytes()
}

/// Computes the content-addressed idempotent mailbox `envelope_id`:
/// `BLAKE3("ECHO-v2-ENV" || len(queue_id) || queue_id || outer_ciphertext)`.
pub fn compute_envelope_id(queue_id: &[u8], outer_ciphertext: &[u8]) -> [u8; 32] {
    crate::mailbox::OfflineMailbox::compute_envelope_id(queue_id, outer_ciphertext)
}

/// Encodes bytes as lowercase hexadecimal.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Returns current Unix timestamp in milliseconds.
pub fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Forbidden column names that MUST NEVER appear in any cold persistence table (`PLAN_v2.1.md` §6.4).
pub const FORBIDDEN_COLD_COLUMNS: &[&str] = &[
    "email",
    "email_plain",
    "user_email",
    "password",
    "password_hash",
    "raw_token",
    "session_token",
    "ip_address",
    "client_ip",
];

/// Verifies that none of the forbidden sensitive column names exist in any cold database table.
pub fn validate_zero_sensitive_columns(
    schema: &[(String, Vec<String>)],
) -> Result<(), ServerError> {
    for (table, cols) in schema {
        for col in cols {
            let lower = col.to_ascii_lowercase();
            if FORBIDDEN_COLD_COLUMNS.iter().any(|&f| lower == f || lower.contains("email")) {
                return Err(ServerError::Storage(format!(
                    "persistence redline violation: forbidden column '{table}.{col}' in cold store"
                )));
            }
        }
    }
    Ok(())
}

/// Ephemeral key prefixes that MUST NEVER be written to persistent storage (`PLAN_v2.1.md` §6.5).
pub const EPHEMERAL_KEY_PREFIXES: &[&str] = &["otp:", "regticket:", "opaque_ke:", "pair:", "pow:"];

/// Returns `true` if `key` belongs to the strictly non-persistent ephemeral namespace.
pub fn is_ephemeral_key(key: &str) -> bool {
    EPHEMERAL_KEY_PREFIXES
        .iter()
        .any(|prefix| key.starts_with(prefix))
}

/// Unified cold-data persistence abstraction implemented by both SQLite (WP-8A)
/// and MariaDB (WP-8B).
pub trait ServerStore: Send + Sync + std::fmt::Debug {
    /// Human-readable backend identifier (`"sqlite"` or `"mariadb"`).
    fn backend_name(&self) -> &'static str;

    /// Atomically registers an account, its OPAQUE verifier record, initial device,
    /// initial componentized PreKeys, and optional encrypted root key backup in ONE transaction.
    fn register_account_bootstrap(&self, req: AccountBootstrapRequest) -> Result<(), ServerError>;

    /// Fetches an account record by exact case-sensitive `uid`.
    fn get_account(&self, uid: &str) -> Result<Option<AccountRecord>, ServerError>;

    /// Fetches an account record by exact case-sensitive local username part (`<user>` before `@`).
    fn get_account_by_local_part(&self, local_part: &str) -> Result<Option<AccountRecord>, ServerError>;

    /// Fetches the OPAQUE verifier envelope for `uid`.
    fn get_opaque_record(&self, uid: &str) -> Result<Option<OpaqueRecordRow>, ServerError>;

    /// Fetches the encrypted `AccountRootKey` recovery backup for `uid`.
    fn get_root_key_backup(&self, uid: &str) -> Result<Option<RootKeyBackupRow>, ServerError>;

    /// Creates or updates the encrypted `AccountRootKey` recovery backup for `uid`.
    fn upsert_root_key_backup(&self, backup: RootKeyBackupRow) -> Result<(), ServerError>;

    /// Registers a new device for an existing account (rejects revoked device IDs).
    fn register_device(&self, device: DeviceRecord) -> Result<(), ServerError>;

    /// Lists all active (non-revoked) devices belonging to `uid`.
    fn list_devices(&self, uid: &str) -> Result<Vec<DeviceRecord>, ServerError>;

    /// Looks up the owning `uid` of a non-revoked `device_id`.
    fn get_device_uid(&self, device_id: &str) -> Result<Option<String>, ServerError>;

    /// Purges expired `mailbox_envelopes` (`expire_at <= now_ms`) and expired `session_tokens`
    /// (`expires_at <= now_ms`), returning the total number of purged rows.
    fn purge_expired(&self, now_ms: u64) -> Result<usize, ServerError>;

    /// Atomically revokes a device in a single transaction:
    /// inserts into `device_revocations`, deletes all `session_tokens` for `device_id`,
    /// and deletes all `prekeys` for `device_id`.
    fn revoke_device(&self, revocation: DeviceRevocationRecord) -> Result<(), ServerError>;

    /// Returns `true` if `device_id` has been revoked.
    fn is_device_revoked(&self, device_id: &str) -> Result<bool, ServerError>;

    /// Publishes componentized PreKeys (one-time or reusable) for a device.
    fn publish_prekeys(&self, prekeys: Vec<PreKeyRecord>) -> Result<usize, ServerError>;

    /// Atomically fetches componentized PreKeys for `device_id` matching the requested `alg_ids`.
    ///
    /// For each `alg_id`, pops at most one `one_time = true` PreKey atomically so concurrent
    /// callers NEVER receive the same one-time PreKey; falls back to a reusable (`one_time = false`)
    /// signed PreKey for that `alg_id` if no one-time PreKey remains.
    fn fetch_component_prekeys(
        &self,
        device_id: &str,
        alg_ids: &[u32],
    ) -> Result<Vec<PreKeyRecord>, ServerError>;

    /// Stores a hashed session token (`token_hash = BLAKE3(...)`).
    fn store_session_token_hash(&self, record: SessionTokenRecord) -> Result<(), ServerError>;

    /// Verifies a presented 32-byte `token_hash` in constant time (`subtle::ConstantTimeEq`),
    /// rejecting expired tokens and revoked devices.
    fn verify_session_token_hash(
        &self,
        presented_token_hash: &[u8; 32],
        now_ms: u64,
    ) -> Result<Option<SessionTokenRecord>, ServerError>;

    /// Authorizes a blinded `DeliveryCapability` hash for `queue_id`.
    fn mailbox_authorize_cap(
        &self,
        queue_id: &[u8],
        uid: &str,
        capability_hash: [u8; 32],
    ) -> Result<(), ServerError>;

    /// Revokes a specific `DeliveryCapability` hash for `queue_id`.
    fn mailbox_revoke_cap(
        &self,
        queue_id: &[u8],
        capability_hash: &[u8; 32],
    ) -> Result<(), ServerError>;

    /// Delivers a sealed-sender envelope idempotently:
    /// verifies `capability_token` in constant time and deduplicates on `UNIQUE(queue_id, envelope_id)`.
    fn mailbox_deliver_idempotent(
        &self,
        queue_id: &[u8],
        capability_token: &[u8; 32],
        outer_ciphertext: Vec<u8>,
        expire_at: u64,
    ) -> Result<u64, ServerError>;

    /// Fetches all queued envelopes in `queue_id` with `mailbox_seq > after_seq`.
    fn mailbox_fetch_since(
        &self,
        queue_id: &[u8],
        after_seq: u64,
    ) -> Result<Vec<MailboxEnvelopeRecord>, ServerError>;

    /// Permanently deletes all envelopes in `queue_id` with `mailbox_seq <= up_to_seq`.
    fn mailbox_batch_ack(&self, queue_id: &[u8], up_to_seq: u64) -> Result<usize, ServerError>;

    /// Appends a security audit event (never containing plaintext email or raw IP).
    fn append_audit_event(
        &self,
        uid: &str,
        event_type: &str,
        metadata_hmac: Option<[u8; 32]>,
        at: u64,
    ) -> Result<u64, ServerError>;

    /// Exports all cold tables (or an incremental slice since `since_updated_at` / `since_mailbox_seq`).
    fn export_snapshot(
        &self,
        since_updated_at: Option<u64>,
        since_mailbox_seq: Option<u64>,
    ) -> Result<ColdSnapshot, ServerError>;

    /// Imports a batch of cold records idempotently (upsert semantics for migration).
    fn import_snapshot_batch(&self, snapshot: &ColdSnapshot) -> Result<usize, ServerError>;

    /// Returns canonical per-table row counts and BLAKE3 digests for migration verification.
    fn table_row_counts_and_digests(&self) -> Result<Vec<TableDigest>, ServerError>;

    /// Inspects `(table_name, column_names)` for schema hygiene verification.
    fn inspect_schema_columns(&self) -> Result<Vec<(String, Vec<String>)>, ServerError>;

    /// Performs an online backup to `dest` if supported by the backend (e.g. SQLite `VACUUM INTO`).
    fn backup_to_path(&self, dest: &Path) -> Result<(), ServerError> {
        let _ = dest;
        Err(ServerError::InvalidRequest(format!(
            "online file backup not supported by '{}' backend",
            self.backend_name()
        )))
    }
}

/// Unified hot-data tier abstraction with strict ephemeral/cache isolation (`PLAN_v2.1.md` §6.5).
pub trait HotStore: Send + Sync + std::fmt::Debug {
    /// Stores an ephemeral value (`otp:*`, `regticket:*`, `opaque_ke:*`, `pair:*`) with TTL.
    ///
    /// Implementations MUST guarantee this data is never persisted to disk.
    fn set_ephemeral(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError>;

    /// Reads an ephemeral value if present and unexpired.
    fn get_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError>;

    /// Atomically reads and immediately destroys an ephemeral value (e.g. OTP / regticket).
    fn take_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError>;

    /// Stores a reconstructible cache entry (`sess:*`, `presence:*`) with TTL.
    fn set_cache(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError>;

    /// Reads a reconstructible cache entry if present and unexpired.
    fn get_cache(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError>;

    /// Deletes a cache entry immediately (Cache-Aside write-through invalidation).
    fn delete_cache(&self, key: &str) -> Result<(), ServerError>;

    /// Deletes all cache entries matching `prefix` (e.g. invalidating device sessions).
    fn delete_cache_prefix(&self, prefix: &str) -> Result<usize, ServerError>;

    /// Enforces a rate-limit window for `rl:{scope}:{key}`. Returns `true` if allowed.
    fn check_rate_limit(
        &self,
        scope: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, ServerError>;

    /// Publishes a device revocation notification on `chan:revocation`.
    fn publish_revocation(&self, device_id: &str) -> Result<(), ServerError>;

    /// Subscribes to `chan:revocation` device revocation notifications.
    fn subscribe_revocations(&self) -> broadcast::Receiver<String>;

    /// Asserts that the ephemeral store backend has disk persistence strictly disabled.
    fn assert_ephemeral_non_persistent(&self) -> Result<bool, ServerError>;
}
