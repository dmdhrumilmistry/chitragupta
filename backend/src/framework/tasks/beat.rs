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
        5 => {
            let mut f: Vec<String> = expr.split_whitespace().map(String::from).collect();
            f[4] = standard_weekdays(&f[4])?;
            format!("0 {}", f.join(" "))
        }
        6 | 7 => expr.to_string(),
        _ => anyhow::bail!("`{expr}` is not a cron expression (expected 5 fields)"),
    };
    Schedule::from_str(&full).map_err(|e| anyhow::anyhow!("invalid cron `{expr}`: {e}"))
}

/// Standard cron numbers weekdays 0-7 from Sunday (0 and 7), the `cron`
/// crate 1-7 from Sunday: spell numbers as names so `1` means Monday.
fn standard_weekdays(field: &str) -> anyhow::Result<String> {
    const NAMES: [&str; 8] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT", "SUN"];
    let name = |v: &str| -> anyhow::Result<String> {
        match v.parse::<usize>() {
            Ok(n) if n < NAMES.len() => Ok(NAMES[n].to_string()),
            Ok(_) => anyhow::bail!("day of week `{v}` is not 0-7"),
            Err(_) => Ok(v.to_string()),
        }
    };
    let mut out = Vec::new();
    for part in field.split(',') {
        let (days, step) = match part.split_once('/') {
            Some((d, s)) => (d, Some(s)),
            None => (part, None),
        };
        let mapped = match days.split_once('-') {
            // `5-7` (Friday to Sunday) cannot wrap in the crate: split it.
            Some((a, "7")) if step.is_none() && a.parse::<usize>().is_ok() => {
                format!("{}-SAT,SUN", name(a)?)
            }
            Some((a, b)) => format!("{}-{}", name(a)?, name(b)?),
            None => name(days)?,
        };
        out.push(match step {
            Some(s) => format!("{mapped}/{s}"),
            None => mapped,
        });
    }
    Ok(out.join(","))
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

#[cfg(test)]
mod weekday_tests {
    use chrono::{Datelike, Weekday};

    fn next_weekdays(expr: &str, n: usize) -> Vec<Weekday> {
        let s = super::parse_cron(expr).unwrap();
        let mut v: Vec<Weekday> = s
            .upcoming(chrono::Utc)
            .take(n)
            .map(|t| t.weekday())
            .collect();
        v.sort_by_key(|d| d.num_days_from_monday());
        v.dedup();
        v
    }

    #[test]
    fn weekdays_count_from_sunday_zero_like_standard_cron() {
        use Weekday::*;
        assert_eq!(next_weekdays("0 8 * * 1", 3), vec![Mon]);
        assert_eq!(next_weekdays("0 8 * * 0", 3), vec![Sun]);
        assert_eq!(next_weekdays("0 8 * * 7", 3), vec![Sun]);
        assert_eq!(
            next_weekdays("0 7 * * 1-5", 10),
            vec![Mon, Tue, Wed, Thu, Fri]
        );
        assert_eq!(next_weekdays("0 7 * * 5-7", 6), vec![Fri, Sat, Sun]);
        assert_eq!(next_weekdays("0 7 * * MON,3", 4), vec![Mon, Wed]);
        assert_eq!(next_weekdays("0 7 * * *", 7).len(), 7);
        assert!(super::parse_cron("0 7 * * 8").is_err());
    }
}
