use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::RwLock;
use tracing::{info, warn};

#[derive(Clone)]
pub struct CacheService {
    redis_client: Option<redis::Client>,
    memory: Arc<RwLock<HashMap<String, (Instant, String)>>>,
}

impl CacheService {
    pub async fn new(redis_url: Option<&str>) -> Self {
        let redis_client = if let Some(url) = redis_url {
            match redis::Client::open(url) {
                Ok(client) => {
                    match client.get_multiplexed_async_connection().await {
                        Ok(_) => {
                            info!("Connected to optional Redis cache backend");
                            Some(client)
                        }
                        Err(err) => {
                            warn!("Redis configured but unreachable ({err}); falling back to in-memory cache");
                            None
                        }
                    }
                }
                Err(err) => {
                    warn!("Invalid REDIS_URL ({err}); falling back to in-memory cache");
                    None
                }
            }
        } else {
            None
        };

        Self {
            redis_client,
            memory: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn backend_name(&self) -> &'static str {
        if self.redis_client.is_some() {
            "redis+memory"
        } else {
            "in-memory"
        }
    }

    pub async fn get(&self, key: &str) -> Option<String> {
        if let Some(client) = &self.redis_client {
            if let Ok(mut conn) = client.get_multiplexed_async_connection().await {
                let res: redis::RedisResult<Option<String>> =
                    redis::cmd("GET").arg(key).query_async(&mut conn).await;
                if let Ok(Some(val)) = res {
                    return Some(val);
                }
            }
        }
        let guard = self.memory.read().await;
        if let Some((expires_at, val)) = guard.get(key) {
            if Instant::now() < *expires_at {
                return Some(val.clone());
            }
        }
        None
    }

    pub async fn set(&self, key: &str, value: &str, ttl: Duration) {
        if let Some(client) = &self.redis_client {
            if let Ok(mut conn) = client.get_multiplexed_async_connection().await {
                let _: redis::RedisResult<()> = redis::cmd("SETEX")
                    .arg(key)
                    .arg(ttl.as_secs().max(1))
                    .arg(value)
                    .query_async(&mut conn)
                    .await;
            }
        }
        let mut guard = self.memory.write().await;
        if guard.len() > 8192 {
            let now = Instant::now();
            guard.retain(|_, (exp, _)| *exp > now);
        }
        guard.insert(key.to_string(), (Instant::now() + ttl, value.to_string()));
    }

    pub async fn invalidate_prefix(&self, prefix: &str) {
        let mut guard = self.memory.write().await;
        guard.retain(|k, _| !k.starts_with(prefix));
    }
}
