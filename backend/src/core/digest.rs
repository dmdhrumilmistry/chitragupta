//! The weekly digest: the overview's headline numbers, sent to the alert
//! channels (Slack, the JSON webhook) on a schedule (`send_digest`, Mondays
//! by default). Only counts and repository names are sent, never findings'
//! contents.

use anyhow::Result;
use serde_json::{Value, json};

use super::alerts::{self, esc};
use super::dashboard;
use crate::framework::App;
use crate::framework::tasks::{Kwargs, KwargsExt, Param, TaskRegistry};

pub const SEND_DIGEST: &str = "send_digest";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        SEND_DIGEST,
        "Send a summary of open, live, new and overdue findings to the alert channels.",
        vec![Param::optional(
            "days",
            json!(7),
            "period the summary covers",
        )],
        run,
    );
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap_or(0)
}

/// The digest's numbers, from [`dashboard::stats`].
pub fn summary(st: &Value, days: u64) -> Value {
    let severe: u64 = st["vulnerabilities"]["open_by_severity"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter(|s| s["name"] == "critical" || s["name"] == "high")
                .map(|s| u(&s["count"]))
                .sum()
        })
        .unwrap_or(0);
    let riskiest: Vec<Value> = st["secrets"]["top_repositories"]
        .as_array()
        .map(|a| {
            a.iter()
                .take(5)
                .map(|r| json!({"repository": r["name"], "open": r["count"], "live": r["live"]}))
                .collect()
        })
        .unwrap_or_default();
    json!({
        "period_days": days,
        "secrets": {
            "open": st["secrets"]["open"],
            "live": st["secrets"]["live"],
            "new": st["secrets"]["new_in_period"],
            "rotated": st["secrets"]["rotated_in_period"],
            "overdue": st["secrets"]["overdue"],
            "mean_days_to_rotate": st["secrets"]["mean_days_to_rotate"],
        },
        "vulnerabilities": {
            "open": st["vulnerabilities"]["open"],
            "critical_or_high": severe,
            "new": st["vulnerabilities"]["new_in_period"],
            "overdue": st["vulnerabilities"]["overdue"],
        },
        "repositories": {
            "total": st["repositories"]["total"],
            "not_scanned_in_7_days": st["repositories"]["stale"],
        },
        "riskiest_repositories": riskiest,
    })
}

/// The Slack message of a summary.
pub fn slack_message(s: &Value, site_url: Option<&str>) -> Value {
    let days = u(&s["period_days"]);
    let sec = &s["secrets"];
    let vul = &s["vulnerabilities"];
    let title = format!("Chitragupta: the last {days} days");
    let mut lines = vec![format!("*{}*", esc(&title))];
    lines.push(format!(
        "🔑 *Secrets*: {} open ({} live) · {} new · {} rotated · {} overdue",
        u(&sec["open"]),
        u(&sec["live"]),
        u(&sec["new"]),
        u(&sec["rotated"]),
        u(&sec["overdue"]),
    ));
    if let Some(m) = sec["mean_days_to_rotate"].as_f64() {
        lines.push(format!("⏱ Mean time to rotate: {m} days"));
    }
    lines.push(format!(
        "🛡 *Vulnerabilities*: {} open ({} critical or high) · {} new · {} overdue",
        u(&vul["open"]),
        u(&vul["critical_or_high"]),
        u(&vul["new"]),
        u(&vul["overdue"]),
    ));
    let stale = u(&s["repositories"]["not_scanned_in_7_days"]);
    if stale > 0 {
        lines.push(format!(
            "📦 {stale} of {} repositories not scanned in 7 days",
            u(&s["repositories"]["total"])
        ));
    }
    if let Some(repos) = s["riskiest_repositories"]
        .as_array()
        .filter(|a| !a.is_empty())
    {
        lines.push("*Most open secrets*".into());
        for r in repos {
            let live = u(&r["live"]);
            lines.push(format!(
                "• `{}` {} open{}",
                esc(r["repository"].as_str().unwrap_or("?")),
                u(&r["open"]),
                if live > 0 {
                    format!(", {live} live")
                } else {
                    String::new()
                }
            ));
        }
    }
    if let Some(site) = site_url {
        lines.push(format!(
            "<{site}{}?days=7|Open the security overview>",
            dashboard::URL
        ));
    }
    json!({"text": title, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": lines.join("\n")}}]})
}

async fn run(app: App, kw: Kwargs) -> Result<Value> {
    let days = kw.usize_arg("days").unwrap_or(7).clamp(1, 90) as u64;
    let s = &app.settings.alerts;
    if !s.enabled() {
        return Ok(json!({"ok": true, "sent": false, "reason": "no_alert_channels"}));
    }
    let st = dashboard::stats(&app, days, None).await?;
    let summary = summary(&st, days);
    alerts::send(
        s,
        &slack_message(&summary, s.site_url.as_deref()),
        json!({
            "event": "chitragupta.digest",
            "sent_at": chrono::Utc::now().to_rfc3339(),
            "summary": summary,
        }),
    )
    .await?;
    Ok(json!({"ok": true, "sent": true, "summary": summary}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats() -> Value {
        json!({
            "repositories": {"total": 4, "stale": 1},
            "secrets": {"open": 9, "live": 2, "new_in_period": 3, "rotated_in_period": 1,
                        "overdue": 2, "mean_days_to_rotate": 4.5,
                        "top_repositories": [{"name": "acme/<api>", "count": 5, "live": 2}]},
            "vulnerabilities": {"open": 6, "new_in_period": 2, "overdue": 1,
                "open_by_severity": [{"name": "critical", "count": 1}, {"name": "high", "count": 2},
                                     {"name": "low", "count": 3}]},
        })
    }

    #[test]
    fn digest_counts_and_escapes() {
        let s = summary(&stats(), 7);
        assert_eq!(s["vulnerabilities"]["critical_or_high"], 3);
        assert_eq!(s["secrets"]["overdue"], 2);
        assert_eq!(s["riskiest_repositories"][0]["live"], 2);
        let m = slack_message(&s, Some("https://cg.example.com"));
        let text = m["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(text.contains("9 open (2 live)"), "{text}");
        assert!(text.contains("3 critical or high"), "{text}");
        assert!(text.contains("Mean time to rotate: 4.5 days"), "{text}");
        assert!(text.contains("1 of 4 repositories not scanned"), "{text}");
        assert!(text.contains("`acme/&lt;api&gt;` 5 open, 2 live"), "{text}");
        assert!(
            text.contains("<https://cg.example.com/admin/dashboard/?days=7|"),
            "{text}"
        );
        let m = slack_message(&s, None);
        assert!(!m.to_string().contains("dashboard"));
    }
}
