//! Cache backends: Redis (`REDIS_URL`/`CACHE_URL`) or an in-process map,
//! like Django's `RedisCache` and `LocMemCache`. Cache failures never fail a
//! request: they are logged and treated as misses.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use serde_json::Value;

const PREFIX: &str = "chitragupta:cache:";

pub enum Cache {
    Memory(Mutex<HashMap<String, (String, Option<Instant>)>>),
    Redis(ConnectionManager),
}

impl Cache {
    pub fn memory() -> Self {
        Cache::Memory(Mutex::new(HashMap::new()))
    }

    pub async fn redis(url: &str) -> anyhow::Result<Self> {
        let client = redis::Client::open(url)?;
        Ok(Cache::Redis(ConnectionManager::new(client).await?))
    }

    pub async fn get_raw(&self, key: &str) -> Option<String> {
        match self {
            Cache::Memory(m) => {
                let mut m = m.lock().unwrap();
                match m.get(key) {
                    Some((_, Some(exp))) if *exp <= Instant::now() => {
                        m.remove(key);
                        None
                    }
                    Some((v, _)) => Some(v.clone()),
                    None => None,
                }
            }
            Cache::Redis(c) => {
                let mut c = c.clone();
                match c.get::<_, Option<String>>(format!("{PREFIX}{key}")).await {
                    Ok(v) => v,
                    Err(e) => {
                        tracing::warn!(error = %e, "cache get failed");
                        None
                    }
                }
            }
        }
    }

    pub async fn set_raw(&self, key: &str, value: String, ttl: Option<Duration>) {
        match self {
            Cache::Memory(m) => {
                let mut m = m.lock().unwrap();
                // Keep the map bounded.
                if m.len() > 10_000 {
                    let now = Instant::now();
                    m.retain(|_, (_, exp)| exp.is_none_or(|e| e > now));
                    if m.len() > 10_000 {
                        m.clear();
                    }
                }
                m.insert(key.to_string(), (value, ttl.map(|t| Instant::now() + t)));
            }
            Cache::Redis(c) => {
                let mut c = c.clone();
                let k = format!("{PREFIX}{key}");
                let r: redis::RedisResult<()> = match ttl {
                    Some(t) => c.set_ex(k, value, t.as_secs().max(1)).await,
                    None => c.set(k, value).await,
                };
                if let Err(e) = r {
                    tracing::warn!(error = %e, "cache set failed");
                }
            }
        }
    }

    pub async fn get_json(&self, key: &str) -> Option<Value> {
        self.get_raw(key)
            .await
            .and_then(|s| serde_json::from_str(&s).ok())
    }

    pub async fn set_json(&self, key: &str, value: &Value, ttl: Option<Duration>) {
        self.set_raw(key, value.to_string(), ttl).await;
    }

    /// Increment a counter (created at 1), as used for version keys.
    pub async fn incr(&self, key: &str) {
        match self {
            Cache::Memory(m) => {
                let mut m = m.lock().unwrap();
                let e = m.entry(key.to_string()).or_insert(("0".into(), None));
                let n: i64 = e.0.parse().unwrap_or(0) + 1;
                e.0 = n.to_string();
            }
            Cache::Redis(c) => {
                let mut c = c.clone();
                if let Err(e) = c.incr::<_, _, i64>(format!("{PREFIX}{key}"), 1).await {
                    tracing::warn!(error = %e, "cache incr failed");
                }
            }
        }
    }

    pub async fn delete(&self, key: &str) {
        match self {
            Cache::Memory(m) => {
                m.lock().unwrap().remove(key);
            }
            Cache::Redis(c) => {
                let mut c = c.clone();
                let _: redis::RedisResult<()> = c.del(format!("{PREFIX}{key}")).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_cache_expires_and_counts() {
        let c = Cache::memory();
        c.set_json(
            "a",
            &serde_json::json!({"x": 1}),
            Some(Duration::from_millis(30)),
        )
        .await;
        assert_eq!(c.get_json("a").await, Some(serde_json::json!({"x": 1})));
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(c.get_json("a").await, None);
        c.incr("v").await;
        c.incr("v").await;
        assert_eq!(c.get_raw("v").await.as_deref(), Some("2"));
        c.delete("v").await;
        assert_eq!(c.get_raw("v").await, None);
    }
}
