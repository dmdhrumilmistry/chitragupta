//! Remediation deadlines: every open finding is due a number of days after
//! it was found, by severity (`SLA_DAYS`). A live secret is due as if it were
//! critical. Closed findings have no due date, so "overdue" always means
//! open and late.
//!
//! Due dates are computed in the database with one pipeline update, after
//! every save (a `post_save` receiver), after bulk triage, and every night
//! for everything (settings changes, older data).

use anyhow::Result;
use mongodb::bson::{Bson, Document, doc};

use super::models::{SECRET_SCAN_RESULT, VULNERABILITY};
use crate::framework::App;
use crate::framework::signals::{Event, Signal};
use crate::framework::tasks::{Kwargs, TaskRegistry};

pub const UPDATE_DUE_DATES: &str = "update_due_dates";

const DAY_MS: i64 = 86_400_000;

/// Vulnerability states that still need work.
pub const ACTIVE_VULN_STATES: &[&str] = &["open", "in_progress"];

/// `{"$switch": ...}` from a severity expression to milliseconds, null when
/// the severity has no deadline.
fn ms_for(app: &App, severity: Bson) -> Bson {
    let branches: Vec<Document> = app
        .settings
        .sla_days
        .iter()
        .map(|(sev, days)| {
            doc! {"case": {"$eq": ["$$sev", sev]}, "then": Bson::Int64(*days as i64 * DAY_MS)}
        })
        .collect();
    // `$switch` needs at least one branch.
    if branches.is_empty() {
        return Bson::Null;
    }
    doc! {"$let": {
        "vars": {"sev": severity},
        "in": {"$switch": {"branches": branches, "default": Bson::Null}},
    }}
    .into()
}

/// The `due_at` expression for documents of `model`.
fn due_expr(app: &App, model: &str) -> Document {
    let (open, severity): (Bson, Bson) = if model == SECRET_SCAN_RESULT {
        (
            doc! {"$and": [
                {"$ne": ["$is_rotated", true]},
                {"$ne": ["$is_false_positive", true]},
            ]}
            .into(),
            doc! {"$cond": [
                {"$eq": ["$is_verified", true]},
                "critical",
                {"$ifNull": ["$severity", "high"]},
            ]}
            .into(),
        )
    } else {
        (
            doc! {"$in": ["$state", ACTIVE_VULN_STATES]}.into(),
            Bson::String("$severity".into()),
        )
    };
    doc! {"$let": {
        "vars": {"ms": ms_for(app, severity)},
        "in": {"$cond": [
            {"$and": [
                open,
                {"$ne": ["$$ms", Bson::Null]},
                {"$eq": [{"$type": "$created_at"}, "date"]},
            ]},
            {"$add": ["$created_at", "$$ms"]},
            Bson::Null,
        ]},
    }}
}

/// Recompute `due_at` of the matching findings; returns how many changed.
pub async fn apply(app: &App, model: &str, filter: Document) -> Result<u64> {
    let objects = app.objects(model)?;
    let r = objects
        .collection()
        .update_many(
            filter,
            vec![doc! {"$set": {"due_at": due_expr(app, model)}}],
        )
        .await?;
    if r.modified_count > 0 {
        objects.bump_cache().await;
    }
    Ok(r.modified_count)
}

/// [`apply`], logging instead of failing (after a write that succeeded).
pub async fn apply_quietly(app: &App, model: &str, filter: Document) {
    if let Err(e) = apply(app, model, filter).await {
        tracing::warn!(model, error = format!("{e:#}"), "due dates not updated");
    }
}

/// Every finding of both models.
pub async fn apply_all(app: &App) -> Result<(u64, u64)> {
    Ok((
        apply(app, SECRET_SCAN_RESULT, doc! {}).await?,
        apply(app, VULNERABILITY, doc! {}).await?,
    ))
}

/// Open findings past their due date.
pub fn overdue() -> Document {
    doc! {"due_at": {"$lt": mongodb::bson::DateTime::now()}}
}

async fn saved(app: App, ev: Event) -> Result<()> {
    if let Ok(id) = ev.doc.get_object_id("_id") {
        apply(&app, &ev.model, doc! {"_id": id}).await?;
    }
    Ok(())
}

pub fn register(b: &mut crate::framework::AppBuilder) {
    for m in [SECRET_SCAN_RESULT, VULNERABILITY] {
        b.signals.connect(Signal::PostSave, m, saved);
    }
    register_tasks(&mut b.tasks);
}

fn register_tasks(t: &mut TaskRegistry) {
    t.register(
        UPDATE_DUE_DATES,
        "Recompute the due date of every finding from SLA_DAYS.",
        vec![],
        |app: App, _: Kwargs| async move {
            let (secrets, vulns) = apply_all(&app).await?;
            Ok(serde_json::json!({"ok": true, "secrets": secrets, "vulnerabilities": vulns}))
        },
    );
}
