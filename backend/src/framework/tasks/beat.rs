//! The scheduler (`celery beat` with RedBeat): enqueues tasks on cron
//! schedules (UTC). Several schedulers may run; a Redis lock per schedule
//! tick makes sure each tick enqueues once.

use std::str::FromStr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use cron::Schedule;

use crate::framework::app::App;

/// Parse a cron expression: standard 5 fields (`m h dom mon dow`), or 6-7
/// with seconds (and year).
pub fn parse_cron(expr: &str) -> anyhow::Result<Schedule> {
    let fields = expr.split_whitespace().count();
    let full = match fields {
        5 => format!("0 {expr}"),
        6 | 7 => expr.to_string(),
        _ => anyhow::bail!("`{expr}` is not a cron expression (expected 5 fields)"),
    };
    Schedule::from_str(&full).map_err(|e| anyhow::anyhow!("invalid cron `{expr}`: {e}"))
}

pub struct Entry {
    pub name: String,
    pub task: String,
    pub schedule: Schedule,
}

pub fn entries(app: &App) -> anyhow::Result<Vec<Entry>> {
    let mut v = Vec::new();
    for (name, (task, cron)) in &app.settings.schedule {
        if app.tasks.get(task).is_none() {
            anyhow::bail!("schedule entry {name} names unknown task {task}");
        }
        v.push(Entry {
            name: name.clone(),
            task: task.clone(),
            schedule: parse_cron(cron)?,
        });
    }
    Ok(v)
}

/// Next fire time of every entry after `now`.
pub fn upcoming(entries: &[Entry], now: DateTime<Utc>) -> Vec<(DateTime<Utc>, usize)> {
    entries
        .iter()
        .enumerate()
        .filter_map(|(i, e)| e.schedule.after(&now).next().map(|t| (t, i)))
        .collect()
}

pub async fn run(app: App, shutdown: impl std::future::Future<Output = ()>) -> anyhow::Result<()> {
    let entries = entries(&app)?;
    if entries.is_empty() {
        tracing::warn!("beat: the schedule is empty");
    }
    for e in &entries {
        tracing::info!(
            entry = %e.name,
            task = %e.task,
            next = ?e.schedule.after(&Utc::now()).next(),
            "beat: scheduled"
        );
    }
    tokio::pin!(shutdown);
    let mut now = Utc::now();
    loop {
        let next = upcoming(&entries, now);
        let Some(&(when, _)) = next.iter().min_by_key(|(t, _)| *t) else {
            shutdown.await;
            return Ok(());
        };
        let wait = (when - Utc::now()).to_std().unwrap_or(Duration::ZERO);
        tokio::select! {
            _ = &mut shutdown => return Ok(()),
            _ = tokio::time::sleep(wait) => {}
        }
        for (t, i) in next.into_iter().filter(|(t, _)| *t == when) {
            let e = &entries[i];
            let key = format!("beat:{}:{}", e.name, t.timestamp());
            match app
                .queue
                .try_lock(&key, Duration::from_secs(24 * 3600))
                .await
            {
                Ok(true) => match app.delay(&e.task, serde_json::Value::Null).await {
                    Ok(id) => tracing::info!(entry = %e.name, task = %e.task, id, "beat: sent"),
                    Err(err) => tracing::error!(entry = %e.name, error = %err, "beat: send failed"),
                },
                Ok(false) => {
                    tracing::debug!(entry = %e.name, "beat: already sent by another scheduler")
                }
                Err(err) => tracing::error!(entry = %e.name, error = %err, "beat: lock failed"),
            }
        }
        now = when;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn five_field_cron() {
        let s = parse_cron("30 0 * * *").unwrap();
        let now = Utc.with_ymd_and_hms(2026, 1, 1, 0, 10, 0).unwrap();
        assert_eq!(
            s.after(&now).next().unwrap(),
            Utc.with_ymd_and_hms(2026, 1, 1, 0, 30, 0).unwrap()
        );
        let later = Utc.with_ymd_and_hms(2026, 1, 1, 0, 30, 0).unwrap();
        assert_eq!(
            s.after(&later).next().unwrap(),
            Utc.with_ymd_and_hms(2026, 1, 2, 0, 30, 0).unwrap()
        );
        assert!(parse_cron("* *").is_err());
        assert!(parse_cron("99 * * * *").is_err());
    }

    #[test]
    fn default_schedule_parses() {
        for (_, _, c) in crate::settings::DEFAULT_SCHEDULE {
            parse_cron(c).unwrap();
        }
    }
}
