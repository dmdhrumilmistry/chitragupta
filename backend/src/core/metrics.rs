//! `GET /metrics`: the numbers worth alerting on, in Prometheus' text
//! format, for a scraper that sends `Authorization: Bearer <METRICS_TOKEN>`.
//! Without `METRICS_TOKEN` the endpoint is off (404). Counts only: no
//! names of repositories, files or people.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::TryStreamExt;
use mongodb::bson::{Bson, DateTime, Document, doc};
use subtle::ConstantTimeEq;

use super::models::{REPO, SECRET_SCAN_RESULT, VULNERABILITY};
use super::notify::open_filter;
use crate::framework::App;

pub const PATH: &str = "/metrics";

/// A repository not scanned for this long is stale.
const STALE_DAYS: i64 = 7;

pub fn routes() -> axum::Router<App> {
    axum::Router::new().route(PATH, get(metrics))
}

fn authorized(want: &str, headers: &HeaderMap) -> bool {
    let got = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    !got.is_empty() && bool::from(got.as_bytes().ct_eq(want.as_bytes()))
}

async fn metrics(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(token) = app.settings.metrics_token.as_deref() else {
        return (StatusCode::NOT_FOUND, "Not found.\n").into_response();
    };
    if !authorized(token, &headers) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "Send Authorization: Bearer <METRICS_TOKEN>.\n",
        )
            .into_response();
    }
    match render(&app).await {
        Ok(body) => (
            StatusCode::OK,
            [(
                header::CONTENT_TYPE,
                "text/plain; version=0.0.4; charset=utf-8",
            )],
            body,
        )
            .into_response(),
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "collecting metrics failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                "Metrics are unavailable.\n",
            )
                .into_response()
        }
    }
}

/// A label value, escaped as the format asks.
fn label(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

struct Out(String);

impl Out {
    fn family(&mut self, name: &str, help: &str) {
        let _ = writeln!(self.0, "# HELP {name} {help}");
        let _ = writeln!(self.0, "# TYPE {name} gauge");
    }
    fn sample(&mut self, name: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) {
        if labels.is_empty() {
            let _ = writeln!(self.0, "{name} {value}");
        } else {
            let l: Vec<String> = labels
                .iter()
                .map(|(k, v)| format!("{k}=\"{}\"", label(v)))
                .collect();
            let _ = writeln!(self.0, "{name}{{{}}} {value}", l.join(","));
        }
    }
}

/// Counts of `filter` by severity.
async fn by_severity(
    app: &App,
    model: &str,
    filter: Document,
) -> anyhow::Result<BTreeMap<String, i64>> {
    let mut out = BTreeMap::new();
    let mut cur = app
        .objects(model)?
        .collection()
        .aggregate(vec![
            doc! {"$match": filter},
            doc! {"$group": {"_id": {"$ifNull": ["$severity", "unknown"]}, "n": {"$sum": 1}}},
        ])
        .await?;
    while let Some(d) = cur.try_next().await? {
        let sev = match d.get("_id") {
            Some(Bson::String(s)) if !s.is_empty() => s.to_ascii_lowercase(),
            _ => "unknown".into(),
        };
        let n = match d.get("n") {
            Some(Bson::Int32(n)) => *n as i64,
            Some(Bson::Int64(n)) => *n,
            _ => 0,
        };
        *out.entry(sev).or_insert(0) += n;
    }
    Ok(out)
}

pub async fn render(app: &App) -> anyhow::Result<String> {
    let mut o = Out(String::new());
    let now = DateTime::now();
    o.family("chitragupta_info", "Build information.");
    o.sample(
        "chitragupta_info",
        &[("version", env!("CARGO_PKG_VERSION"))],
        1,
    );

    let kinds = [
        ("secret", SECRET_SCAN_RESULT),
        ("vulnerability", VULNERABILITY),
    ];
    o.family(
        "chitragupta_findings_open",
        "Open findings by kind and severity.",
    );
    for (kind, model) in kinds {
        for (sev, n) in by_severity(app, model, open_filter(model)).await? {
            o.sample(
                "chitragupta_findings_open",
                &[("kind", kind), ("severity", &sev)],
                n,
            );
        }
    }
    o.family(
        "chitragupta_findings_overdue",
        "Open findings past their due date.",
    );
    for (kind, model) in kinds {
        let mut f = open_filter(model);
        f.insert("due_at", doc! {"$lt": now});
        let n = app.objects(model)?.count(f).await?;
        o.sample("chitragupta_findings_overdue", &[("kind", kind)], n);
    }
    o.family(
        "chitragupta_findings_unassigned",
        "Open findings nobody is assigned to.",
    );
    for (kind, model) in kinds {
        let f = doc! {"$and": [open_filter(model), {"$or": [{"assignee_id": {"$exists": false}}, {"assignee_id": Bson::Null}]}]};
        let n = app.objects(model)?.count(f).await?;
        o.sample("chitragupta_findings_unassigned", &[("kind", kind)], n);
    }
    o.family(
        "chitragupta_secrets_live",
        "Open secrets their platform still accepts.",
    );
    let mut live = open_filter(SECRET_SCAN_RESULT);
    live.insert("is_verified", true);
    o.sample(
        "chitragupta_secrets_live",
        &[],
        app.objects(SECRET_SCAN_RESULT)?.count(live).await?,
    );

    let repos = app.objects(REPO)?;
    o.family("chitragupta_repositories", "Repositories known.");
    o.sample("chitragupta_repositories", &[], repos.count(doc! {}).await?);
    o.family(
        "chitragupta_repositories_stale",
        "Repositories not scanned in the past 7 days (or never).",
    );
    let since = DateTime::from_millis(now.timestamp_millis() - STALE_DAYS * 86_400_000);
    let stale = repos
        .count(doc! {"$or": [{"last_scanned_at": {"$lt": since}}, {"last_scanned_at": {"$exists": false}}, {"last_scanned_at": Bson::Null}]})
        .await?;
    o.sample("chitragupta_repositories_stale", &[], stale);

    o.family("chitragupta_tasks_pending", "Tasks waiting in the queue.");
    o.sample("chitragupta_tasks_pending", &[], app.queue.pending().await?);
    Ok(o.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_escaped() {
        assert_eq!(label("a\"b\\c\nd"), "a\\\"b\\\\c\\nd");
        let mut o = Out(String::new());
        o.sample("m", &[("k", "v\"")], 2);
        o.sample("n", &[], 1);
        assert_eq!(o.0, "m{k=\"v\\\"\"} 2\nn 1\n");
    }

    #[test]
    fn bearer_only() {
        let mut h = HeaderMap::new();
        assert!(!authorized("t0k", &h));
        h.insert(header::AUTHORIZATION, "Bearer t0k".parse().unwrap());
        assert!(authorized("t0k", &h));
        h.insert(header::AUTHORIZATION, "Bearer t0".parse().unwrap());
        assert!(!authorized("t0k", &h));
        h.insert(header::AUTHORIZATION, "Basic t0k".parse().unwrap());
        assert!(!authorized("t0k", &h));
    }
}
