//! Live Redis [`HotStore`] driver powered by the `redis` crate
//! (enabled with `--features store-mariadb-redis`).
//!
//! Enforces strict physical isolation between the reconstructible cache Redis (`url`) and the
//! non-persistent ephemeral Redis (`ephemeral_url`):
//! - Startup executes real `CONFIG GET save` and `CONFIG GET appendonly` on `ephemeral_url`
//!   and refuses to start if either RDB snapshotting or AOF persistence is enabled.
//! - Ephemeral keys (`otp:*`, `regticket:*`, `opaque_ke:*`, `pair:*`, `pow:*`) are routed
//!   strictly to `ephemeral_client` (`SET EX` / `GET` / `GETDEL`) and rejected on cache APIs.
//! - Cross-instance device revocations publish to `chan:revocation` on Redis Pub/Sub while a
//!   background subscriber relays remote revocation messages into local `broadcast::Sender`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use redis::Commands;
use tokio::sync::broadcast;

use crate::auth::ServerError;
use crate::store::redis_hot::{
    validate_ephemeral_redis_config, RedisProtocolCommands, RedisServerPersistenceConfig,
};
use crate::store::{is_ephemeral_key, HotStore, RedisStoreConfig};

/// Live dual-instance Redis [`HotStore`] (`cache` + strictly non-persistent `ephemeral`).
pub struct LiveRedisHotStore {
    cache_client: redis::Client,
    ephemeral_client: redis::Client,
    revocation_tx: broadcast::Sender<String>,
    shutdown_flag: Arc<AtomicBool>,
    sanitized_cache_url: String,
    sanitized_ephemeral_url: String,
}

impl std::fmt::Debug for LiveRedisHotStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LiveRedisHotStore")
            .field("cache_url", &self.sanitized_cache_url)
            .field("ephemeral_url", &self.sanitized_ephemeral_url)
            .finish()
    }
}

impl Drop for LiveRedisHotStore {
    fn drop(&mut self) {
        self.shutdown_flag.store(true, Ordering::Relaxed);
    }
}

fn sanitize_redis_url(raw: &str) -> String {
    match raw.split_once("://") {
        Some((scheme, rest)) => match rest.split_once('@') {
            Some((_, host_part)) => format!("{scheme}://***@{host_part}"),
            None => raw.to_owned(),
        },
        None => raw.to_owned(),
    }
}

fn map_redis_err(ctx: &str, err: redis::RedisError) -> ServerError {
    ServerError::Storage(format!("redis {ctx}: {err}"))
}

fn query_config_param(conn: &mut redis::Connection, param: &str) -> Result<String, ServerError> {
    let pairs: Vec<String> = redis::cmd("CONFIG")
        .arg("GET")
        .arg(param)
        .query(conn)
        .map_err(|e| map_redis_err(&format!("CONFIG GET {param}"), e))?;
    // Redis returns `[key, value]`; treat empty reply as empty string.
    Ok(pairs.get(1).cloned().unwrap_or_default())
}

impl LiveRedisHotStore {
    /// Connects to the live cache Redis (`config.url`) and non-persistent ephemeral Redis
    /// (`config.ephemeral_url`), verifies `CONFIG GET save == ""` and `appendonly == "no"`
    /// on the ephemeral instance, and starts a background `chan:revocation` Pub/Sub relay thread.
    pub fn connect(config: RedisStoreConfig) -> Result<Self, ServerError> {
        if config.url.trim().is_empty() || config.ephemeral_url.trim().is_empty() {
            return Err(ServerError::InvalidRequest(
                "redis.url and redis.ephemeral_url must both be configured".into(),
            ));
        }
        if config.url.trim() == config.ephemeral_url.trim() {
            return Err(ServerError::InvalidRequest(
                "redis.ephemeral_url MUST be a separate non-persistent Redis instance from redis.url"
                    .into(),
            ));
        }

        let cache_client = redis::Client::open(config.url.as_str()).map_err(|e| {
            ServerError::InvalidRequest(format!(
                "invalid redis.url '{}': {e}",
                sanitize_redis_url(&config.url)
            ))
        })?;
        let ephemeral_client =
            redis::Client::open(config.ephemeral_url.as_str()).map_err(|e| {
                ServerError::InvalidRequest(format!(
                    "invalid redis.ephemeral_url '{}': {e}",
                    sanitize_redis_url(&config.ephemeral_url)
                ))
            })?;

        // Verify cache connectivity with PING.
        {
            let mut c = cache_client
                .get_connection()
                .map_err(|e| map_redis_err("connect cache", e))?;
            let _pong: String = redis::cmd("PING")
                .query(&mut c)
                .map_err(|e| map_redis_err("PING cache", e))?;
        }

        let (revocation_tx, _) = broadcast::channel(2048);
        let shutdown_flag = Arc::new(AtomicBool::new(false));

        let store = Self {
            cache_client: cache_client.clone(),
            ephemeral_client,
            revocation_tx: revocation_tx.clone(),
            shutdown_flag: Arc::clone(&shutdown_flag),
            sanitized_cache_url: sanitize_redis_url(&config.url),
            sanitized_ephemeral_url: sanitize_redis_url(&config.ephemeral_url),
        };

        // Strictly verify ephemeral Redis has RDB and AOF disabled before allowing startup.
        store.assert_ephemeral_non_persistent()?;

        // Background Pub/Sub listener relaying `chan:revocation` across instances.
        let _ = std::thread::Builder::new()
            .name("echo-redis-revocation-sub".into())
            .spawn(move || {
                while !shutdown_flag.load(Ordering::Relaxed) {
                    if let Ok(mut conn) = cache_client.get_connection() {
                        let _ = conn.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut pubsub = conn.as_pubsub();
                        if pubsub
                            .subscribe(RedisProtocolCommands::REVOCATION_CHANNEL)
                            .is_ok()
                        {
                            while !shutdown_flag.load(Ordering::Relaxed) {
                                match pubsub.get_message() {
                                    Ok(msg) => {
                                        if let Ok(device_id) = msg.get_payload::<String>() {
                                            let _ = revocation_tx.send(device_id);
                                        }
                                    }
                                    Err(err) if err.is_timeout() => continue,
                                    Err(_) => break,
                                }
                            }
                        }
                    }
                    if !shutdown_flag.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            });

        Ok(store)
    }

    fn cache_conn(&self) -> Result<redis::Connection, ServerError> {
        self.cache_client
            .get_connection()
            .map_err(|e| map_redis_err("cache connection", e))
    }

    fn ephemeral_conn(&self) -> Result<redis::Connection, ServerError> {
        self.ephemeral_client
            .get_connection()
            .map_err(|e| map_redis_err("ephemeral connection", e))
    }
}

impl HotStore for LiveRedisHotStore {
    fn set_ephemeral(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        if ttl_secs == 0 {
            return Err(ServerError::InvalidRequest(
                "ephemeral key TTL must be > 0 seconds".into(),
            ));
        }
        let mut conn = self.ephemeral_conn()?;
        conn.set_ex::<_, _, ()>(key, value, ttl_secs)
            .map_err(|e| map_redis_err("SET EX ephemeral", e))
    }

    fn get_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut conn = self.ephemeral_conn()?;
        conn.get::<_, Option<Vec<u8>>>(key)
            .map_err(|e| map_redis_err("GET ephemeral", e))
    }

    fn take_ephemeral(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut conn = self.ephemeral_conn()?;
        redis::cmd(RedisProtocolCommands::TAKE_EPHEMERAL_CMD)
            .arg(key)
            .query(&mut conn)
            .map_err(|e| map_redis_err("GETDEL ephemeral", e))
    }

    fn set_cache(&self, key: &str, value: Vec<u8>, ttl_secs: u64) -> Result<(), ServerError> {
        if is_ephemeral_key(key) {
            return Err(ServerError::InvalidRequest(format!(
                "refusing to write ephemeral key '{key}' to cache Redis"
            )));
        }
        let mut conn = self.cache_conn()?;
        if ttl_secs == 0 {
            conn.del::<_, ()>(key)
                .map_err(|e| map_redis_err("DEL cache", e))
        } else {
            conn.set_ex::<_, _, ()>(key, value, ttl_secs)
                .map_err(|e| map_redis_err("SET EX cache", e))
        }
    }

    fn get_cache(&self, key: &str) -> Result<Option<Vec<u8>>, ServerError> {
        let mut conn = self.cache_conn()?;
        conn.get::<_, Option<Vec<u8>>>(key)
            .map_err(|e| map_redis_err("GET cache", e))
    }

    fn delete_cache(&self, key: &str) -> Result<(), ServerError> {
        let mut conn = self.cache_conn()?;
        conn.del::<_, ()>(key)
            .map_err(|e| map_redis_err("DEL cache", e))
    }

    fn delete_cache_prefix(&self, prefix: &str) -> Result<usize, ServerError> {
        let mut conn = self.cache_conn()?;
        let pattern = format!("{prefix}*");
        let mut cursor: u64 = 0;
        let mut keys_to_delete: Vec<String> = Vec::new();
        loop {
            let (next_cursor, batch): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&pattern)
                .arg("COUNT")
                .arg(200)
                .query(&mut conn)
                .map_err(|e| map_redis_err("SCAN cache prefix", e))?;
            keys_to_delete.extend(batch);
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        if keys_to_delete.is_empty() {
            return Ok(0);
        }
        let deleted: usize = conn
            .del(keys_to_delete)
            .map_err(|e| map_redis_err("DEL cache prefix batch", e))?;
        Ok(deleted)
    }

    fn check_rate_limit(
        &self,
        scope: &str,
        key: &str,
        max_requests: u32,
        window_secs: u64,
    ) -> Result<bool, ServerError> {
        if max_requests == 0 {
            return Ok(false);
        }
        let rl_key = format!("rl:{scope}:{key}");
        let mut conn = self.cache_conn()?;
        let count: u64 = conn
            .incr(&rl_key, 1u64)
            .map_err(|e| map_redis_err("INCR rate_limit", e))?;
        if count == 1 {
            let ttl = i64::try_from(window_secs.max(1)).unwrap_or(60);
            let _: bool = conn
                .expire(&rl_key, ttl)
                .map_err(|e| map_redis_err("EXPIRE rate_limit", e))?;
        }
        Ok(count <= u64::from(max_requests))
    }

    fn publish_revocation(&self, device_id: &str) -> Result<(), ServerError> {
        let mut conn = self.cache_conn()?;
        let _: i64 = conn
            .publish(RedisProtocolCommands::REVOCATION_CHANNEL, device_id)
            .map_err(|e| map_redis_err("PUBLISH chan:revocation", e))?;
        let _ = self.revocation_tx.send(device_id.to_owned());
        Ok(())
    }

    fn subscribe_revocations(&self) -> broadcast::Receiver<String> {
        self.revocation_tx.subscribe()
    }

    fn assert_ephemeral_non_persistent(&self) -> Result<bool, ServerError> {
        let mut conn = self.ephemeral_conn()?;
        let save_directive = query_config_param(&mut conn, "save")?;
        let appendonly = query_config_param(&mut conn, "appendonly")?;
        validate_ephemeral_redis_config(&RedisServerPersistenceConfig {
            save_directive,
            appendonly,
        })?;
        Ok(true)
    }
}
