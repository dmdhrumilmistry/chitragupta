//! The task worker (`celery worker`): takes messages from the queue and runs
//! up to `WORKER_CONCURRENCY` tasks at once, each limited to
//! `TASK_TIME_LIMIT`.

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use serde_json::Value;
use tokio::sync::Semaphore;
use tracing::Instrument;

use super::{Delivery, Kwargs, TaskRecord, TaskState};
use crate::framework::app::App;

/// Run one task now, in this process, and return its result.
pub async fn run_now(app: &App, task: &str, kwargs: Kwargs) -> anyhow::Result<Value> {
    let def = app
        .tasks
        .get(task)
        .ok_or_else(|| anyhow::anyhow!("unknown task {task}"))?;
    let kwargs = app
        .tasks
        .bind(task, &[], &kwargs)
        .map_err(|e| anyhow::anyhow!(e))?;
    // A panicking task fails like any other (its record is saved, its
    // message acknowledged and its locks released).
    let run = futures::FutureExt::catch_unwind(std::panic::AssertUnwindSafe((def.handler)(
        app.clone(),
        kwargs,
    )));
    match tokio::time::timeout(app.settings.task_time_limit, run).await {
        Ok(Ok(r)) => r,
        Ok(Err(panic)) => {
            let msg = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".into());
            anyhow::bail!("task panicked: {msg}")
        }
        Err(_) => anyhow::bail!(
            "task exceeded the time limit of {}s",
            app.settings.task_time_limit.as_secs()
        ),
    }
}

async fn execute(app: App, worker: Arc<String>, delivery: Delivery) {
    let msg = &delivery.message;
    let mut record = TaskRecord {
        id: msg.id.clone(),
        task: msg.task.clone(),
        kwargs: msg.kwargs.clone(),
        state: TaskState::Started,
        result: None,
        error: None,
        enqueued_at: msg.enqueued_at,
        started_at: Some(Utc::now()),
        finished_at: None,
        worker: Some(worker.to_string()),
    };
    if let Err(e) = app.queue.save_record(&record).await {
        tracing::warn!(error = %e, "could not record task start");
    }
    tracing::info!(task = %msg.task, id = %msg.id, "task started");
    let span = tracing::info_span!("task", name = %msg.task, id = %msg.id);
    let outcome = run_now(&app, &msg.task, msg.kwargs.clone())
        .instrument(span)
        .await;
    record.finished_at = Some(Utc::now());
    match outcome {
        Ok(v) => {
            record.state = TaskState::Success;
            record.result = Some(v);
            tracing::info!(
                task = %msg.task,
                id = %msg.id,
                runtime = record.runtime_secs().unwrap_or_default(),
                "task succeeded"
            );
        }
        Err(e) => {
            record.state = TaskState::Failure;
            record.error = Some(format!("{e:#}"));
            tracing::error!(task = %msg.task, id = %msg.id, error = format!("{e:#}"), "task failed");
        }
    }
    if let Err(e) = app.queue.save_record(&record).await {
        tracing::warn!(error = %e, "could not record task result");
    }
    if let Err(e) = app.queue.ack(&worker, &delivery).await {
        tracing::warn!(error = %e, "could not acknowledge task");
    }
}

/// The worker name: `WORKER_NAME`, or the host name. A restarted worker
/// with the same name re-queues the messages it did not finish.
pub fn worker_name() -> String {
    std::env::var("WORKER_NAME")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok().filter(|s| !s.is_empty()))
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "worker".into())
}

/// Run until `shutdown` resolves, then wait for running tasks (up to the
/// time limit).
pub async fn run(
    app: App,
    name: String,
    shutdown: impl std::future::Future<Output = ()>,
) -> anyhow::Result<()> {
    let concurrency = app.settings.worker_concurrency;
    let recovered = app.queue.recover(&name).await?;
    if recovered > 0 {
        tracing::warn!(
            count = recovered,
            "re-queued unfinished tasks of a previous run"
        );
    }
    tracing::info!(worker = %name, concurrency, tasks = ?app.tasks.names(), "worker ready");
    let name = Arc::new(name);
    let slots = Arc::new(Semaphore::new(concurrency));
    let mut conn = None;
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            p = slots.clone().acquire_owned() => p?,
        };
        let next = tokio::select! {
            _ = &mut shutdown => break,
            d = app.queue.dequeue(&name, &mut conn, Duration::from_secs(5)) => d,
        };
        match next {
            Ok(Some(delivery)) => {
                let app = app.clone();
                let name = name.clone();
                tokio::spawn(async move {
                    execute(app, name, delivery).await;
                    drop(permit);
                });
            }
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %e, "queue error; retrying in 5s");
                conn = None;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        }
    }
    tracing::info!("worker stopping; waiting for running tasks");
    let wait = slots.acquire_many(concurrency as u32);
    if tokio::time::timeout(app.settings.task_time_limit, wait)
        .await
        .is_err()
    {
        tracing::warn!("tasks still running at shutdown; they will be re-queued on restart");
    }
    Ok(())
}
