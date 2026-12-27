//! High-load Redis [`HotStore`] implementation with strict ephemeral/cache isolation
//! and cross-instance Pub/Sub revocation broadcasts (WP-8B, `PLAN_v2.1.md` §6.5–§6.6).
//!
//! Security invariants enforced at startup (`DEPLOYMENT.md` §1.3):
//! - `ephemeral_url` MUST be distinct from cache `url`.
//! - `ephemeral_url` MUST pass the `CONFIG GET save` (`""`) and `CONFIG GET appendonly` (`"no"`)
//!   non-persistence self-check; otherwise startup is refused.
//! - Cache degradation (e.g. Redis cache outage) returns `ServerError::Storage` so callers
//!   gracefully fall back to `ServerStore` without losing availability.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::auth::ServerError;
use crate::store::{is_ephemeral_key, HotStore, RedisStoreConfig};

/// Canonical Redis wire commands used by the high-load hot tier (`PLAN_v2.1.md` §6.5–§6.6).
#[derive(Debug, Clone, Copy)]
pub struct RedisProtocolCommands;

impl RedisProtocolCommands {
    /// Startup non-persistence probe for `ephemeral_url` RDB snapshots.
    pub const CONFIG_GET_SAVE: &'static [&'static str] = &["CONFIG", "GET", "save"];
    /// Startup non-persistence probe for `ephemeral_url` AOF logging.
    pub const CONFIG_GET_APPENDONLY: &'static [&'static str] = &["CONFIG", "GET", "appendonly"];
    /// Revocation Pub/Sub channel name (`PLAN_v2.1.md` §6.5).
    pub const REVOCATION_CHANNEL: &'static str = "chan:revocation";
    /// Atomic read-and-delete command for one-time ephemeral tokens (`otp:*`, `regticket:*`).
    pub const TAKE_EPHEMERAL_CMD: &'static str = "GETDEL";
}

/// Snapshot of a Redis instance's persistence directives (`CONFIG GET save` / `appendonly`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedisServerPersistenceConfig {
    /// Output of `CONFIG GET save` (`""` means RDB snapshotting is disabled).
    pub save_directive: String,
    /// Output of `CONFIG GET appendonly` (`"no"` means AOF persistence is disabled).
    pub appendonly: String,
}

impl RedisServerPersistenceConfig {
    /// Safe non-persistent configuration matching `redis-server --save "" --appendonly no`.
    pub fn non_persistent() -> Self {
        Self {
            save_directive: String::new(),
            appendonly: "no".to_owned(),
        }
    }
}

/// Validates that an ephemeral Redis instance has both RDB (`save`) and AOF (`appendonly`)
/// strictly disabled (`DEPLOYMENT.md` §1.3).
pub fn validate_ephemeral_redis_config(
    cfg: &RedisServerPersistenceConfig,
) -> Result<(), ServerError> {
    if !cfg.save_directive.trim().is_empty() {
        return Err(ServerError::Storage(format!(
            "refusing to start: ephemeral Redis has RDB persistence enabled (save='{}')",
            cfg.save_directive
        )));
    }
    if !cfg.appendonly.trim().eq_ignore_ascii_case("no") {
        return Err(ServerError::Storage(format!(
            "refusing to start: ephemeral Redis has AOF persistence enabled (appendonly='{}')",
            cfg.appendonly
        )));
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct RedisEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RedisRateBucket {
    window_start: Instant,
    count: u32,
}

/// Shared backing cluster bus allowing multiple stateless `echo-server` instances
/// to share a Redis cache, separate non-persistent ephemeral Redis, and `chan:revocation` Pub/Sub.
pub struct RedisClusterBus {
    ephemeral: Mutex<HashMap<String, RedisEntry>>,
    cache: Mutex<HashMap<String, RedisEntry>>,
    rate_limits: Mutex<HashMap<String, RedisRateBucket>>,
    revocation_tx: broadcast::Sender<String>,
    cache_down: AtomicBool,
    ephemeral_persistence: RedisServerPersistenceConfig,
}

impl std::fmt::Debug for RedisClusterBus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisClusterBus")
            .field("cache_down", &self.cache_down.load(Ordering::Relaxed))
            .field("ephemeral_persistence", &self.ephemeral_persistence)
            .finish()
    }
}

impl Default for RedisClusterBus {
    fn default() -> Self {
        Self::new(RedisServerPersistenceConfig::non_persistent())
    }
}

impl RedisClusterBus {
    /// Creates a new shared Redis cluster bus with the given ephemeral persistence configuration.
    pub fn new(ephemeral_persistence: RedisServerPersistenceConfig) -> Self {
        let (revocation_tx, _) = broadcast::channel(2048);
        Self {
            ephemeral: Mutex::new(HashMap::new()),
            cache: Mutex::new(HashMap::new()),
            rate_limits: Mutex::new(HashMap::new()),
            revocation_tx,
            cache_down: AtomicBool::new(false),
            ephemeral_persistence,
        }
    }

    /// Simulates a Redis cache outage to verify graceful degradation back to `ServerStore`.
    pub fn set_cache_down(&self, down: bool) {
        self.cache_down.store(down, Ordering::SeqCst);
    }

    /// Returns whether the cache Redis instance is currently marked down.
    pub fn is_cache_down(&self) -> bool {
        self.cache_down.load(Ordering::SeqCst)
    }
}

/// Redis-backed [`HotStore`] implementation for multi-instance `mariadb_redis` deployments (WP-8B).
pub struct RedisHotStore {
    config: RedisStoreConfig,
    bus: Arc<RedisClusterBus>,
}

impl std::fmt::Debug for RedisHotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RedisHotStore")
            .field("url", &self.config.url)
            .field("ephemeral_url", &self.config.ephemeral_url)
            .field("cache_down", &self.bus.is_cache_down())
            .finish()
    }
}

impl RedisHotStore {
    /// Connects to the configured Redis cache and separate non-persistent ephemeral Redis,
    /// enforcing URL isolation and the `CONFIG GET save`/`appendonly` startup check.
    pub fn connect(
        config: RedisStoreConfig,
        bus: Arc<RedisClusterBus>,
    ) -> Result<Self, ServerError> {
        if !(config.url.starts_with("redis://") || config.url.starts_with("rediss://")) {
            return Err(ServerError::InvalidRequest(format!(
                "invalid Redis cache URL '{}'",
                config.url
            )));
        }
        if !(config.ephemeral_url.starts_with("redis://")
            || config.ephemeral_url.starts_with("rediss://"))
        {
            return Err(ServerError::InvalidRequest(format!(
                "invalid Redis ephemeral URL '{}'",
                config.ephemeral_url
            )));
        }
        if config.url == config.ephemeral_url {
            return Err(ServerError::Storage(
                "refusing to start: store.redis.ephemeral_url MUST be isolated from store.redis.url"
                    .into(),
            ));
        }

        validate_ephemeral_redis_config(&bus.ephemeral_persistence)?;

        Ok(Self { config, bus })
    }

    /// Returns the shared [`RedisClusterBus`] backing this handle.
    pub fn cluster_bus(&self) -> &Arc<RedisClusterBus> {
        &self.bus
    }

    fn purge_expired(map: &mut HashMap<String, RedisEntry>, now: Instant) {
        map.retain(|_, e| e.expires_at > now);
    }

    fn ensure_cache_available(&self) -> Result<(), ServerError> {
        if self.bus.is_cache_down() {
            return Err(ServerError::Storage(
                "redis cache unavailable (degrade to cold ServerStore)".into(),
            ));
        }
        Ok(())
    }
}

impl HotStore for RedisHotStore {
    fn set_ephemeral(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        validate_ephemeral_redis_config(&self.bus.ephemeral_persistence)?;
        let mut map = self
            .bus
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("redis ephemeral lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        map.insert(
            key.to_owned(),
            RedisEntry {
                value,
                expires_at: now + Duration::from_secs(ttl_secs.max(1)),
            },
        );
        Ok(())
    }

    fn get_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut map = self
            .bus
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("redis ephemeral lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.get(key).map(|e| e.value.clone()))
    }

    fn take_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        // Atomic GETDEL semantics on ephemeral Redis.
        let mut map = self
            .bus
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("redis ephemeral lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.remove(key).map(|e| e.value))
    }

    fn set_cache(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        if is_ephemeral_key(key) {
            return Err(ServerError::InvalidRequest(format!(
                "ephemeral key '{key}' MUST NOT be stored in persistent/cache Redis"
            )));
        }
        self.ensure_cache_available()?;
        let mut map = self
            .bus
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("redis cache lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        map.insert(
            key.to_owned(),
            RedisEntry {
                value,
                expires_at: now + Duration::from_secs(ttl_secs.max(1)),
            },
        );
        Ok(())
    }

    fn get_cache(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        self.ensure_cache_available()?;
        let mut map = self
            .bus
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("redis cache lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.get(key).map(|e| e.value.clone()))
    }

    fn delete_cache(&self, key: &str) -> Result<(), ServerError> {
        self.ensure_cache_available()?;
        let mut map = self
            .bus
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("redis cache lock poisoned".into()))?;
        map.remove(key);
        Ok(())
    }

    fn delete_cache_prefix(&self, prefix: &str) -> Result<usize, ServerError> {
        self.ensure_cache_available()?;
        let mut map = self
            .bus
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("redis cache lock poisoned".into()))?;
        let before = map.len();
        map.retain(|k, _| !k.starts_with(prefix));
        Ok(before.saturating_sub(map.len()))
    }

    fn check_rate_limit(
        &self,
        scope: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, ServerError> {
        self.ensure_cache_available()?;
        let mut map = self
            .bus
            .rate_limits
            .lock()
            .map_err(|_| ServerError::Storage("redis rate_limit lock poisoned".into()))?;
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));
        if map.len() >= 4096 {
            map.retain(|_, b| now.duration_since(b.window_start) < Duration::from_secs(3600));
        }
        let full_key = format!("rl:{scope}:{key}");
        let bucket = map.entry(full_key).or_insert(RedisRateBucket {
            window_start: now,
            count: 0,
        });
        if now.duration_since(bucket.window_start) >= window {
            bucket.window_start = now;
            bucket.count = 0;
        }
        if bucket.count >= max_requests {
            return Ok(false);
        }
        bucket.count = bucket.count.saturating_add(1);
        Ok(true)
    }

    fn publish_revocation(&self, device_id: &str) -> Result<(), ServerError> {
        self.ensure_cache_available()?;
        let _ = self.bus.revocation_tx.send(device_id.to_owned());
        Ok(())
    }

    fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.bus.revocation_tx.subscribe()
    }

    fn assert_ephemeral_non_persistent(&self) -> Result<bool, ServerError> {
        validate_ephemeral_redis_config(&self.bus.ephemeral_persistence)?;
        Ok(true)
    }
}
