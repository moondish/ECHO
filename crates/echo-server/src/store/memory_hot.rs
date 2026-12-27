//! Lightweight in-memory [`HotStore`] implementation for single-node SQLite deployments (WP-8A).
//!
//! Strictly separates ephemeral keys (`otp:*`, `regticket:*`, `opaque_ke:*`, `pair:*`)
//! from reconstructible cache keys (`sess:*`, `presence:*`), never writes anything to disk,
//! enforces per-scope rate limiting, and provides in-process revocation broadcasts via
//! `tokio::sync::broadcast`.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::sync::broadcast;

use crate::auth::ServerError;
use crate::store::{is_ephemeral_key, HotStore};

#[derive(Debug, Clone)]
struct TtlEntry {
    value: Vec<u8>,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct RateBucket {
    window_start: Instant,
    count: u32,
}

/// In-memory TTL hot-data store for lightweight single-instance deployments (`PLAN_v2.1.md` §6.5).
pub struct MemoryHotStore {
    ephemeral: Mutex<HashMap<String, TtlEntry>>,
    cache: Mutex<HashMap<String, TtlEntry>>,
    rate_limits: Mutex<HashMap<String, RateBucket>>,
    revocation_tx: broadcast::Sender<String>,
}

impl std::fmt::Debug for MemoryHotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryHotStore")
            .field("persistent", &false)
            .finish()
    }
}

impl Default for MemoryHotStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryHotStore {
    /// Creates a new in-memory [`HotStore`] with a 1024-slot revocation broadcast channel.
    pub fn new() -> Self {
        let (revocation_tx, _) = broadcast::channel(1024);
        Self {
            ephemeral: Mutex::new(HashMap::new()),
            cache: Mutex::new(HashMap::new()),
            rate_limits: Mutex::new(HashMap::new()),
            revocation_tx,
        }
    }

    fn purge_expired(map: &mut HashMap<String, TtlEntry>, now: Instant) {
        map.retain(|_, entry| entry.expires_at > now);
    }
}

impl HotStore for MemoryHotStore {
    fn set_ephemeral(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        let mut map = self
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("ephemeral hot store lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        map.insert(
            key.to_owned(),
            TtlEntry {
                value,
                expires_at: now + Duration::from_secs(ttl_secs.max(1)),
            },
        );
        Ok(())
    }

    fn get_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut map = self
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("ephemeral hot store lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.get(key).map(|e| e.value.clone()))
    }

    fn take_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut map = self
            .ephemeral
            .lock()
            .map_err(|_| ServerError::Storage("ephemeral hot store lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.remove(key).map(|e| e.value))
    }

    fn set_cache(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        if is_ephemeral_key(key) {
            return Err(ServerError::InvalidRequest(format!(
                "ephemeral key '{key}' MUST use set_ephemeral, not set_cache"
            )));
        }
        let mut map = self
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("cache hot store lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        map.insert(
            key.to_owned(),
            TtlEntry {
                value,
                expires_at: now + Duration::from_secs(ttl_secs.max(1)),
            },
        );
        Ok(())
    }

    fn get_cache(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut map = self
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("cache hot store lock poisoned".into()))?;
        let now = Instant::now();
        Self::purge_expired(&mut map, now);
        Ok(map.get(key).map(|e| e.value.clone()))
    }

    fn delete_cache(&self, key: &str) -> Result<(), ServerError> {
        let mut map = self
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("cache hot store lock poisoned".into()))?;
        map.remove(key);
        Ok(())
    }

    fn delete_cache_prefix(&self, prefix: &str) -> Result<usize, ServerError> {
        let mut map = self
            .cache
            .lock()
            .map_err(|_| ServerError::Storage("cache hot store lock poisoned".into()))?;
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
        let mut map = self
            .rate_limits
            .lock()
            .map_err(|_| ServerError::Storage("rate limit lock poisoned".into()))?;
        let now = Instant::now();
        let window = Duration::from_secs(window_secs.max(1));
        if map.len() >= 4096 {
            map.retain(|_, b| now.duration_since(b.window_start) < Duration::from_secs(3600));
        }
        let full_key = format!("rl:{scope}:{key}");
        let bucket = map.entry(full_key).or_insert(RateBucket {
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
        // Ignore SendError when there are currently 0 active subscribers.
        let _ = self.revocation_tx.send(device_id.to_owned());
        Ok(())
    }

    fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.revocation_tx.subscribe()
    }

    fn assert_ephemeral_non_persistent(&self) -> Result<bool, ServerError> {
        Ok(true)
    }
}
