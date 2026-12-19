//! Email to the people who fix findings: a message when a finding is
//! assigned to someone, and a daily reminder of each assignee's overdue
//! findings and those due soon (`REMINDER_DAYS`).
//!
//! Messages name the finding (detector or advisory, repository, file,
//! severity, due date) and link to it; they never quote a secret.

use std::collections::BTreeMap;

use anyhow::Result;
use futures::TryStreamExt;
use mongodb::bson::{Bson, DateTime, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::models::{REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use super::sla::ACTIVE_VULN_STATES;
use crate::framework::App;
use crate::framework::mail::{self, Email};
use crate::framework::signals::{Event, Signal};
use crate::framework::tasks::{Kwargs, KwargsExt, Param};

pub const REMIND_DEADLINES: &str = "remind_deadlines";

/// The field that remembers whom a finding's assignment was announced to.
const NOTIFIED: &str = "notified_assignee_id";

const DAY_MS: i64 = 86_400_000;

/// Open findings of `model`.
pub fn open_filter(model: &str) -> Document {
    if model == SECRET_SCAN_RESULT {
        doc! {"is_rotated": {"$ne": true}, "is_false_positive": {"$ne": true}}
    } else {
        doc! {"state": {"$in": ACTIVE_VULN_STATES}}
    }
}

fn is_open(model: &str, d: &Document) -> bool {
    if model == SECRET_SCAN_RESULT {
        !d.get_bool("is_rotated").unwrap_or(false)
            && !d.get_bool("is_false_positive").unwrap_or(false)
    } else {
        ACTIVE_VULN_STATES.contains(&d.get_str("state").unwrap_or("open"))
    }
}

pub fn register(b: &mut crate::framework::AppBuilder) {
    for m in [SECRET_SCAN_RESULT, VULNERABILITY] {
        b.signals.connect(Signal::PostSave, m, assigned);
    }
    b.tasks.register(
        REMIND_DEADLINES,
        "Email each assignee their overdue findings and those due within REMINDER_DAYS.",
        vec![Param::optional(
            "days",
            json!(null),
            "due within this many days (default REMINDER_DAYS)",
        )],
        remind,
    );
}

/// Remember that `assignee` was told about the finding (`None`: nobody), so
/// a later save does not announce it again. Assigning yourself goes
/// through here too: nobody needs an email about their own choice.
pub async fn mark_notified(app: &App, model: &str, filter: Document, assignee: Option<ObjectId>) {
    if let Ok(o) = app.objects(model) {
        let v = assignee.map_or(Bson::Null, Bson::ObjectId);
        let _ = o
            .collection()
            .update_many(filter, doc! {"$set": {NOTIFIED: v}})
            .await;
    }
}

async fn assigned(app: App, ev: Event) -> Result<()> {
    let Ok(id) = ev.doc.get_object_id("_id") else {
        return Ok(());
    };
    let assignee = ev.doc.get_object_id("assignee_id").ok();
    let notified = ev.doc.get_object_id(NOTIFIED).ok();
    if assignee == notified {
        return Ok(());
    }
    // Direct write: remembering is not an edit of the finding (no signals).
    mark_notified(&app, &ev.model, doc! {"_id": id}, assignee).await;
    let Some(user_id) = assignee else {
        return Ok(());
    };
    if !app.settings.notify_assignees || !mail::enabled(&app) || !is_open(&ev.model, &ev.doc) {
        return Ok(());
    }
    let Some((email, name)) = recipient(&app, user_id).await else {
        return Ok(());
    };
    // Read it again: other receivers (due dates) may have changed it.
    let d = app.objects(&ev.model)?.get(id).await?.unwrap_or(ev.doc);
    let f = describe(&app, &ev.model, &d).await;
    let mut body = format!(
        "Hello {name},\n\nThis finding was assigned to you:\n\n{}\n",
        f.text
    );
    body.push_str("\nClose it once it is fixed, or reassign it if it is not yours.\n");
    mail::send(
        &app,
        vec![Email {
            to: email,
            subject: format!("[Chitragupta] Assigned to you: {}", f.title),
            body,
        }],
    )
    .await;
    Ok(())
}

/// An active user's email address and name.
async fn recipient(app: &App, id: ObjectId) -> Option<(String, String)> {
    let u = app
        .db
        .collection::<Document>("auth_user")
        .find_one(doc! {"_id": id, "is_active": true})
        .await
        .ok()??;
    let email = u.get_str("email").unwrap_or("").trim().to_string();
    if email.is_empty() {
        return None;
    }
    let first = u.get_str("first_name").unwrap_or("").trim();
    let name = if first.is_empty() {
        u.get_str("username").unwrap_or("").to_string()
    } else {
        first.to_string()
    };
    Some((email, name))
}

struct Described {
    title: String,
    text: String,
}

/// `owner/name` of a repository.
pub async fn repo_name(app: &App, repo_id: ObjectId) -> Option<String> {
    let r = app.objects(REPO).ok()?.get(repo_id).await.ok()??;
    let name = r.get_str("name").unwrap_or_default().to_string();
    let owner = match r.get_object_id("owner_id") {
        Ok(o) => app
            .objects(REPO_OWNER)
            .ok()?
            .get(o)
            .await
            .ok()
            .flatten()
            .and_then(|o| o.get_str("name").ok().map(str::to_string)),
        Err(_) => None,
    };
    Some(owner.map_or(name.clone(), |o| format!("{o}/{name}")))
}

fn change_url(app: &App, model: &str, id: ObjectId) -> String {
    let path = app
        .model(model)
        .map(|m| {
            format!(
                "/admin/{}/{}/{}/change/",
                m.app_label,
                m.model_name,
                id.to_hex()
            )
        })
        .unwrap_or_default();
    match &app.settings.alerts.site_url {
        Some(site) => format!("{}{path}", site.trim_end_matches('/')),
        None => path,
    }
}

fn day(d: &DateTime) -> String {
    d.to_chrono().format("%Y-%m-%d").to_string()
}

async fn describe(app: &App, model: &str, d: &Document) -> Described {
    let id = d.get_object_id("_id").unwrap_or_default();
    let repo = match d.get_object_id("repo_id") {
        Ok(r) => repo_name(app, r).await,
        Err(_) => None,
    };
    let (title, mut lines) = if model == SECRET_SCAN_RESULT {
        let kind = d.get_str("secret_type").unwrap_or("secret");
        let live = if d.get_bool("is_verified").unwrap_or(false) {
            " (live)"
        } else {
            ""
        };
        let path = d.get_str("file_path").unwrap_or_default();
        let line = d
            .get_i64("file_line")
            .ok()
            .or(d.get_i32("file_line").ok().map(i64::from));
        let at = match line {
            Some(l) => format!("{path}:{l}"),
            None => path.to_string(),
        };
        (
            format!("{kind} secret{live}"),
            vec![format!("Secret: {kind}{live}"), format!("Location: {at}")],
        )
    } else {
        let t = d.get_str("title").unwrap_or("vulnerability").to_string();
        let mut l = vec![format!("Vulnerability: {t}")];
        if let Ok(p) = d.get_str("package_name")
            && !p.is_empty()
        {
            l.push(format!("Package: {p}"));
        }
        (t, l)
    };
    if let Some(r) = &repo {
        lines.push(format!("Repository: {r}"));
    }
    if let Ok(s) = d.get_str("severity")
        && !s.is_empty()
    {
        lines.push(format!("Severity: {s}"));
    }
    if let Ok(due) = d.get_datetime("due_at") {
        lines.push(format!("Due: {}", day(due)));
    }
    lines.push(format!("Open: {}", change_url(app, model, id)));
    let title = match repo {
        Some(r) => format!("{title} in {r}"),
        None => title,
    };
    Described {
        title,
        text: lines
            .iter()
            .map(|l| format!("  {l}"))
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

/// Every open, assigned finding due before `until`, by assignee.
async fn due_by_assignee(
    app: &App,
    until: DateTime,
) -> Result<BTreeMap<ObjectId, Vec<(&'static str, Document)>>> {
    let mut out: BTreeMap<ObjectId, Vec<(&'static str, Document)>> = BTreeMap::new();
    for model in [SECRET_SCAN_RESULT, VULNERABILITY] {
        let mut filter = open_filter(model);
        filter.insert("assignee_id", doc! {"$type": "objectId"});
        filter.insert("due_at", doc! {"$lt": until});
        let docs: Vec<Document> = app
            .objects(model)?
            .collection()
            .find(filter)
            .sort(doc! {"due_at": 1})
            .limit(2000)
            .await?
            .try_collect()
            .await?;
        for d in docs {
            if let Ok(a) = d.get_object_id("assignee_id") {
                out.entry(a).or_default().push((model, d));
            }
        }
    }
    Ok(out)
}

/// Longest list in one reminder; the rest is counted.
const REMINDER_ITEMS: usize = 25;

async fn remind(app: App, kw: Kwargs) -> Result<Value> {
    if !mail::enabled(&app) {
        return Ok(json!({"ok": true, "skipped": "EMAIL_URL is not set"}));
    }
    let days = kw
        .usize_arg("days")
        .map(|d| d as i64)
        .unwrap_or(app.settings.reminder_days as i64)
        .clamp(0, 90);
    let now = DateTime::now();
    let until = DateTime::from_millis(now.timestamp_millis() + days * DAY_MS);
    let by_user = due_by_assignee(&app, until).await?;
    let mut emails = Vec::new();
    let mut findings = 0;
    for (user, items) in by_user {
        let Some((to, name)) = recipient(&app, user).await else {
            continue;
        };
        let overdue = items
            .iter()
            .filter(|(_, d)| d.get_datetime("due_at").is_ok_and(|t| *t < now))
            .count();
        let soon = items.len() - overdue;
        findings += items.len();
        let mut body = format!("Hello {name},\n\n");
        let mut summary = Vec::new();
        if overdue > 0 {
            summary.push(format!("{overdue} overdue"));
        }
        if soon > 0 {
            summary.push(format!("{soon} due within {days} days"));
        }
        body.push_str(&format!(
            "You have {} assigned to you:\n",
            summary.join(" and ")
        ));
        for (model, d) in items.iter().take(REMINDER_ITEMS) {
            let late = d.get_datetime("due_at").is_ok_and(|t| *t < now);
            let f = describe(&app, model, d).await;
            body.push_str(&format!(
                "\n{}{}\n{}\n",
                if late { "OVERDUE: " } else { "" },
                f.title,
                f.text
            ));
        }
        if items.len() > REMINDER_ITEMS {
            body.push_str(&format!(
                "\n... and {} more.\n",
                items.len() - REMINDER_ITEMS
            ));
        }
        emails.push(Email {
            to,
            subject: format!("[Chitragupta] {} on your plate", summary.join(", ")),
            body,
        });
    }
    let people = emails.len();
    let sent = mail::send(&app, emails).await;
    Ok(json!({"ok": true, "people": people, "findings": findings, "sent": sent, "days": days}))
}
