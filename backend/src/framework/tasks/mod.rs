//! Background tasks, replacing Celery: a registry of named async tasks with
//! declared parameters, a queue (Redis, or in-process), result records (what
//! Flower showed) and the worker and beat scheduler in submodules.
//!
//! The Redis queue is reliable: a worker moves each message to its own
//! processing list while running it and removes it when done, and on start
//! puts back whatever a crashed run of the same worker left there.

pub mod beat;
pub mod worker;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use futures::future::BoxFuture;
use redis::AsyncCommands;
use redis::aio::ConnectionManager;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::sync::Notify;

use super::app::App;

pub type Kwargs = Map<String, Value>;
pub type Handler =
    Arc<dyn Fn(App, Kwargs) -> BoxFuture<'static, anyhow::Result<Value>> + Send + Sync>;

#[derive(Debug, Clone)]
pub struct Param {
    pub name: &'static str,
    /// `None`: required.
    pub default: Option<Value>,
    pub help: &'static str,
}

impl Param {
    pub fn required(name: &'static str, help: &'static str) -> Self {
        Self {
            name,
            default: None,
            help,
        }
    }
    pub fn optional(name: &'static str, default: Value, help: &'static str) -> Self {
        Self {
            name,
            default: Some(default),
            help,
        }
    }
}

#[derive(Clone)]
pub struct TaskDef {
    pub name: &'static str,
    pub description: &'static str,
    pub params: Vec<Param>,
    pub handler: Handler,
}

#[derive(Default, Clone)]
pub struct TaskRegistry {
    tasks: BTreeMap<String, TaskDef>,
    aliases: HashMap<String, String>,
}

impl TaskRegistry {
    pub fn register<F, Fut>(
        &mut self,
        name: &'static str,
        description: &'static str,
        params: Vec<Param>,
        f: F,
    ) where
        F: Fn(App, Kwargs) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = anyhow::Result<Value>> + Send + 'static,
    {
        self.tasks.insert(
            name.to_string(),
            TaskDef {
                name,
                description,
                params,
                handler: Arc::new(move |app, kw| Box::pin(f(app, kw))),
            },
        );
    }

    /// Accept `old` as another name of `new` (renamed tasks).
    pub fn alias(&mut self, old: &str, new: &str) {
        self.aliases.insert(old.to_string(), new.to_string());
    }

    pub fn canonical(&self, name: &str) -> String {
        self.aliases
            .get(name)
            .cloned()
            .unwrap_or_else(|| name.to_string())
    }

    pub fn get(&self, name: &str) -> Option<&TaskDef> {
        self.tasks.get(&self.canonical(name))
    }

    pub fn all(&self) -> impl Iterator<Item = &TaskDef> {
        self.tasks.values()
    }

    /// Every name a client may use (tasks and aliases).
    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.tasks.keys().cloned().collect();
        v.extend(self.aliases.keys().cloned());
        v.sort();
        v
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        for (old, new) in &self.aliases {
            if !self.tasks.contains_key(new) {
                anyhow::bail!("task alias {old} points to unknown task {new}");
            }
        }
        Ok(())
    }

    /// Bind positional and keyword arguments to the task's parameters, the
    /// way Python binds a call; returns complete keyword arguments.
    pub fn bind(&self, name: &str, args: &[Value], kwargs: &Kwargs) -> Result<Kwargs, String> {
        let def = self
            .get(name)
            .ok_or_else(|| format!("Task '{name}' is not allowed or does not exist."))?;
        if args.len() > def.params.len() {
            return Err(format!(
                "{name}() takes {} positional arguments but {} were given",
                def.params.len(),
                args.len()
            ));
        }
        let mut out = Kwargs::new();
        for (p, v) in def.params.iter().zip(args) {
            out.insert(p.name.to_string(), v.clone());
        }
        for (k, v) in kwargs {
            if !def.params.iter().any(|p| p.name == k) {
                return Err(format!("{name}() got an unexpected keyword argument '{k}'"));
            }
            if out.contains_key(k) {
                return Err(format!("{name}() got multiple values for argument '{k}'"));
            }
            out.insert(k.clone(), v.clone());
        }
        for p in &def.params {
            if out.contains_key(p.name) {
                continue;
            }
            match &p.default {
                Some(d) => {
                    out.insert(p.name.to_string(), d.clone());
                }
                None => {
                    return Err(format!("{name}() missing required argument: '{}'", p.name));
                }
            }
        }
        Ok(out)
    }
}

/// Typed access to bound arguments inside a task.
pub trait KwargsExt {
    fn str_arg(&self, name: &str) -> anyhow::Result<String>;
    fn bool_arg(&self, name: &str) -> anyhow::Result<bool>;
    fn usize_arg(&self, name: &str) -> anyhow::Result<usize>;
}

impl KwargsExt for Kwargs {
    fn str_arg(&self, name: &str) -> anyhow::Result<String> {
        match self.get(name) {
            Some(Value::String(s)) => Ok(s.clone()),
            Some(Value::Number(n)) => Ok(n.to_string()),
            other => anyhow::bail!("argument {name} must be a string, got {other:?}"),
        }
    }
    fn bool_arg(&self, name: &str) -> anyhow::Result<bool> {
        match self.get(name) {
            Some(Value::Bool(b)) => Ok(*b),
            Some(Value::String(s)) => crate::settings::parse_bool(s),
            Some(Value::Number(n)) => Ok(n.as_i64() != Some(0)),
            other => anyhow::bail!("argument {name} must be a boolean, got {other:?}"),
        }
    }
    fn usize_arg(&self, name: &str) -> anyhow::Result<usize> {
        match self.get(name) {
            Some(Value::Number(n)) => n
                .as_u64()
                .map(|v| v as usize)
                .ok_or_else(|| anyhow::anyhow!("argument {name} must be a positive integer")),
            Some(Value::String(s)) => Ok(s.parse()?),
            other => anyhow::bail!("argument {name} must be an integer, got {other:?}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskMessage {
    pub id: String,
    pub task: String,
    pub kwargs: Kwargs,
    pub enqueued_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum TaskState {
    Pending,
    Started,
    Success,
    Failure,
}

/// What happened to a task (Celery's result backend / Flower's task view).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRecord {
    pub id: String,
    pub task: String,
    pub kwargs: Kwargs,
    pub state: TaskState,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<String>,
    pub enqueued_at: DateTime<Utc>,
    #[serde(default)]
    pub started_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub finished_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub worker: Option<String>,
}

impl TaskRecord {
    pub fn runtime_secs(&self) -> Option<f64> {
        Some((self.finished_at? - self.started_at?).num_milliseconds() as f64 / 1000.0)
    }
}

const QUEUE: &str = "chitragupta:queue";
const RECORDS: &str = "chitragupta:tasks";
const MAX_RECORDS: isize = 10_000;

fn processing_key(worker: &str) -> String {
    format!("chitragupta:processing:{worker}")
}
/// A held lock; dropping it releases the lock.
pub struct LockGuard {
    app: App,
    key: String,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let app = self.app.clone();
        let key = std::mem::take(&mut self.key);
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                if let Err(e) = app.queue.unlock(&key).await {
                    tracing::warn!(lock = %key, error = %e, "releasing a lock failed");
                }
            });
        }
    }
}

fn record_key(id: &str) -> String {
    format!("chitragupta:task:{id}")
}

pub struct Memory {
    queue: Mutex<VecDeque<TaskMessage>>,
    records: Mutex<(HashMap<String, TaskRecord>, VecDeque<String>)>,
    /// Lock keys and when they expire.
    locks: Mutex<HashMap<String, std::time::Instant>>,
    notify: Notify,
}

pub enum TaskQueue {
    Memory(Memory),
    Redis {
        conn: ConnectionManager,
        client: redis::Client,
        result_ttl: Duration,
    },
}

/// A message taken from the queue, with what is needed to acknowledge it.
pub struct Delivery {
    pub message: TaskMessage,
    raw: Option<String>,
}

impl TaskQueue {
    pub fn memory() -> Self {
        TaskQueue::Memory(Memory {
            queue: Mutex::new(VecDeque::new()),
            records: Mutex::new((HashMap::new(), VecDeque::new())),
            locks: Mutex::new(Default::default()),
            notify: Notify::new(),
        })
    }

    pub async fn redis(url: &str, result_ttl: Duration) -> anyhow::Result<Self> {
        let client = redis::Client::open(url)?;
        let conn = ConnectionManager::new(client.clone()).await?;
        Ok(TaskQueue::Redis {
            conn,
            client,
            result_ttl,
        })
    }

    pub fn is_memory(&self) -> bool {
        matches!(self, TaskQueue::Memory(_))
    }

    /// Queue a task (already bound) and record it as pending.
    pub async fn enqueue(&self, task: &str, kwargs: Kwargs) -> anyhow::Result<String> {
        let msg = TaskMessage {
            id: uuid::Uuid::new_v4().to_string(),
            task: task.to_string(),
            kwargs,
            enqueued_at: Utc::now(),
        };
        self.save_record(&TaskRecord {
            id: msg.id.clone(),
            task: msg.task.clone(),
            kwargs: msg.kwargs.clone(),
            state: TaskState::Pending,
            result: None,
            error: None,
            enqueued_at: msg.enqueued_at,
            started_at: None,
            finished_at: None,
            worker: None,
        })
        .await?;
        match self {
            TaskQueue::Memory(m) => {
                m.queue.lock().unwrap().push_back(msg.clone());
                m.notify.notify_one();
            }
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                let _: () = c.lpush(QUEUE, serde_json::to_string(&msg)?).await?;
            }
        }
        tracing::info!(task = %msg.task, id = %msg.id, "task queued");
        Ok(msg.id)
    }

    /// Messages waiting in the queue.
    pub async fn pending(&self) -> anyhow::Result<usize> {
        Ok(match self {
            TaskQueue::Memory(m) => m.queue.lock().unwrap().len(),
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                c.llen(QUEUE).await?
            }
        })
    }

    /// Wait up to `timeout` for a message.
    pub async fn dequeue(
        &self,
        worker: &str,
        blocking: &mut Option<redis::aio::MultiplexedConnection>,
        timeout: Duration,
    ) -> anyhow::Result<Option<Delivery>> {
        match self {
            TaskQueue::Memory(m) => {
                let deadline = tokio::time::Instant::now() + timeout;
                loop {
                    if let Some(msg) = m.queue.lock().unwrap().pop_front() {
                        return Ok(Some(Delivery {
                            message: msg,
                            raw: None,
                        }));
                    }
                    if tokio::time::timeout_at(deadline, m.notify.notified())
                        .await
                        .is_err()
                    {
                        return Ok(None);
                    }
                }
            }
            TaskQueue::Redis { client, .. } => {
                // Blocking pops get their own connection so they do not stall
                // the shared multiplexed one.
                if blocking.is_none() {
                    *blocking = Some(client.get_multiplexed_async_connection().await?);
                }
                let c = blocking.as_mut().unwrap();
                let raw: Option<String> = redis::cmd("BLMOVE")
                    .arg(QUEUE)
                    .arg(processing_key(worker))
                    .arg("RIGHT")
                    .arg("LEFT")
                    .arg(timeout.as_secs_f64().max(0.1))
                    .query_async(c)
                    .await?;
                let Some(raw) = raw else { return Ok(None) };
                match serde_json::from_str::<TaskMessage>(&raw) {
                    Ok(message) => Ok(Some(Delivery {
                        message,
                        raw: Some(raw),
                    })),
                    Err(e) => {
                        tracing::error!(error = %e, "dropping malformed task message");
                        let mut c = c.clone();
                        let _: () = c.lrem(processing_key(worker), 1, raw).await?;
                        Ok(None)
                    }
                }
            }
        }
    }

    /// The message is done (successfully or not): forget it.
    pub async fn ack(&self, worker: &str, d: &Delivery) -> anyhow::Result<()> {
        if let (TaskQueue::Redis { conn, .. }, Some(raw)) = (self, &d.raw) {
            let mut c = conn.clone();
            let _: () = c.lrem(processing_key(worker), 1, raw).await?;
        }
        Ok(())
    }

    /// Put back messages a previous run of `worker` did not finish.
    pub async fn recover(&self, worker: &str) -> anyhow::Result<usize> {
        let TaskQueue::Redis { conn, .. } = self else {
            return Ok(0);
        };
        let mut c = conn.clone();
        let mut n = 0;
        loop {
            let moved: Option<String> = redis::cmd("LMOVE")
                .arg(processing_key(worker))
                .arg(QUEUE)
                .arg("RIGHT")
                .arg("RIGHT")
                .query_async(&mut c)
                .await?;
            if moved.is_none() {
                break;
            }
            n += 1;
        }
        Ok(n)
    }

    pub async fn save_record(&self, r: &TaskRecord) -> anyhow::Result<()> {
        match self {
            TaskQueue::Memory(m) => {
                let mut g = m.records.lock().unwrap();
                if !g.0.contains_key(&r.id) {
                    g.1.push_front(r.id.clone());
                    if g.1.len() > MAX_RECORDS as usize
                        && let Some(old) = g.1.pop_back()
                    {
                        g.0.remove(&old);
                    }
                }
                g.0.insert(r.id.clone(), r.clone());
            }
            TaskQueue::Redis {
                conn, result_ttl, ..
            } => {
                let mut c = conn.clone();
                let score = r.enqueued_at.timestamp_millis();
                redis::pipe()
                    .set_ex(
                        record_key(&r.id),
                        serde_json::to_string(r)?,
                        result_ttl.as_secs().max(60),
                    )
                    .ignore()
                    .zadd(RECORDS, &r.id, score)
                    .ignore()
                    .zremrangebyrank(RECORDS, 0, -MAX_RECORDS - 1)
                    .ignore()
                    .query_async::<()>(&mut c)
                    .await?;
            }
        }
        Ok(())
    }

    pub async fn record(&self, id: &str) -> anyhow::Result<Option<TaskRecord>> {
        Ok(match self {
            TaskQueue::Memory(m) => m.records.lock().unwrap().0.get(id).cloned(),
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                let raw: Option<String> = c.get(record_key(id)).await?;
                raw.and_then(|r| serde_json::from_str(&r).ok())
            }
        })
    }

    /// Most recent records first.
    pub async fn recent(
        &self,
        offset: usize,
        limit: usize,
    ) -> anyhow::Result<(Vec<TaskRecord>, usize)> {
        match self {
            TaskQueue::Memory(m) => {
                let g = m.records.lock().unwrap();
                let v =
                    g.1.iter()
                        .skip(offset)
                        .take(limit)
                        .filter_map(|id| g.0.get(id).cloned())
                        .collect();
                Ok((v, g.1.len()))
            }
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                let total: usize = c.zcard(RECORDS).await?;
                let ids: Vec<String> = c
                    .zrevrange(RECORDS, offset as isize, (offset + limit) as isize - 1)
                    .await?;
                if ids.is_empty() {
                    return Ok((vec![], total));
                }
                let keys: Vec<String> = ids.iter().map(|i| record_key(i)).collect();
                let raws: Vec<Option<String>> = c.mget(keys).await?;
                let v = raws
                    .into_iter()
                    .flatten()
                    .filter_map(|r| serde_json::from_str(&r).ok())
                    .collect();
                Ok((v, total))
            }
        }
    }

    /// Take a one-off lock (beat: one enqueue per schedule tick across
    /// several scheduler processes).
    pub async fn try_lock(&self, key: &str, ttl: Duration) -> anyhow::Result<bool> {
        match self {
            TaskQueue::Memory(m) => {
                let now = std::time::Instant::now();
                let mut locks = m.locks.lock().unwrap();
                locks.retain(|_, until| *until > now);
                if locks.contains_key(key) {
                    return Ok(false);
                }
                locks.insert(key.to_string(), now + ttl.max(Duration::from_secs(1)));
                Ok(true)
            }
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                let r: Option<String> = redis::cmd("SET")
                    .arg(format!("chitragupta:lock:{key}"))
                    .arg("1")
                    .arg("NX")
                    .arg("EX")
                    .arg(ttl.as_secs().max(1))
                    .query_async(&mut c)
                    .await?;
                Ok(r.is_some())
            }
        }
    }

    /// [`Self::try_lock`], released when the returned guard is dropped:
    /// when the task returns, fails, times out or panics.
    pub async fn lock(app: &App, key: &str, ttl: Duration) -> anyhow::Result<Option<LockGuard>> {
        Ok(app.queue.try_lock(key, ttl).await?.then(|| LockGuard {
            app: app.clone(),
            key: key.to_string(),
        }))
    }

    pub async fn unlock(&self, key: &str) -> anyhow::Result<()> {
        match self {
            TaskQueue::Memory(m) => {
                m.locks.lock().unwrap().remove(key);
            }
            TaskQueue::Redis { conn, .. } => {
                let mut c = conn.clone();
                let _: i64 = c.del(format!("chitragupta:lock:{key}")).await?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn registry() -> TaskRegistry {
        let mut r = TaskRegistry::default();
        r.register(
            "scan_repo",
            "",
            vec![
                Param::required("repo_pk", ""),
                Param::optional("concurrency", json!(10), ""),
                Param::optional("only_verified", json!(false), ""),
            ],
            |_, _| async { Ok(Value::Null) },
        );
        r.alias("old_scan", "scan_repo");
        r
    }

    #[test]
    fn binds_like_python() {
        let r = registry();
        let kw = r
            .bind("scan_repo", &[json!("abc")], &Kwargs::new())
            .unwrap();
        assert_eq!(
            Value::Object(kw),
            json!({"repo_pk": "abc", "concurrency": 10, "only_verified": false})
        );
        let mut k = Kwargs::new();
        k.insert("repo_pk".into(), json!("x"));
        k.insert("only_verified".into(), json!(true));
        let kw = r.bind("old_scan", &[], &k).unwrap();
        assert_eq!(kw["only_verified"], json!(true));
        assert!(
            r.bind("scan_repo", &[], &Kwargs::new())
                .unwrap_err()
                .contains("missing required")
        );
        assert!(
            r.bind(
                "scan_repo",
                &[json!(1), json!(2), json!(3), json!(4)],
                &Kwargs::new()
            )
            .is_err()
        );
        let mut bad = Kwargs::new();
        bad.insert("nope".into(), json!(1));
        bad.insert("repo_pk".into(), json!(1));
        assert!(
            r.bind("scan_repo", &[], &bad)
                .unwrap_err()
                .contains("unexpected keyword")
        );
        let mut dup = Kwargs::new();
        dup.insert("repo_pk".into(), json!(1));
        assert!(
            r.bind("scan_repo", &[json!(1)], &dup)
                .unwrap_err()
                .contains("multiple values")
        );
        assert!(
            r.bind("nope", &[], &Kwargs::new())
                .unwrap_err()
                .contains("not allowed")
        );
        assert_eq!(r.canonical("old_scan"), "scan_repo");
        r.validate().unwrap();
    }

    #[tokio::test]
    async fn memory_queue_roundtrip() {
        let q = TaskQueue::memory();
        let id = q.enqueue("t", Kwargs::new()).await.unwrap();
        assert_eq!(q.pending().await.unwrap(), 1);
        assert_eq!(
            q.record(&id).await.unwrap().unwrap().state,
            TaskState::Pending
        );
        let mut none = None;
        let d = q
            .dequeue("w", &mut none, Duration::from_millis(10))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.message.id, id);
        assert!(
            q.dequeue("w", &mut none, Duration::from_millis(10))
                .await
                .unwrap()
                .is_none()
        );
        let (recent, total) = q.recent(0, 10).await.unwrap();
        assert_eq!((recent.len(), total), (1, 1));
        assert!(q.try_lock("k", Duration::from_secs(1)).await.unwrap());
        assert!(!q.try_lock("k", Duration::from_secs(1)).await.unwrap());
    }

    #[tokio::test]
    async fn redis_queue_roundtrip_and_recovery() {
        let url =
            std::env::var("TEST_REDIS_URL").unwrap_or_else(|_| "redis://127.0.0.1:6379/15".into());
        let Ok(q) = TaskQueue::redis(&url, Duration::from_secs(60)).await else {
            eprintln!("skipping: no redis at {url}");
            return;
        };
        let worker = format!("test-{}", uuid::Uuid::new_v4());
        let mut conn = None;
        // Drain anything left by earlier runs.
        while q
            .dequeue(&worker, &mut conn, Duration::from_millis(100))
            .await
            .unwrap()
            .is_some()
        {}
        let _ = q.recover(&worker).await;
        while let Some(d) = q
            .dequeue(&worker, &mut conn, Duration::from_millis(100))
            .await
            .unwrap()
        {
            q.ack(&worker, &d).await.unwrap();
        }

        let id = q.enqueue("t", Kwargs::new()).await.unwrap();
        let d = q
            .dequeue(&worker, &mut conn, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.message.id, id);
        // Not acknowledged: a restart of the same worker gets it back.
        assert_eq!(q.recover(&worker).await.unwrap(), 1);
        let d = q
            .dequeue(&worker, &mut conn, Duration::from_secs(1))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.message.id, id);
        q.ack(&worker, &d).await.unwrap();
        assert_eq!(q.recover(&worker).await.unwrap(), 0);
        assert!(q.record(&id).await.unwrap().is_some());
        let key = format!("lock-{worker}");
        assert!(q.try_lock(&key, Duration::from_secs(5)).await.unwrap());
        assert!(!q.try_lock(&key, Duration::from_secs(5)).await.unwrap());
    }
}
