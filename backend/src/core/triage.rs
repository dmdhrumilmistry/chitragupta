//! Triage of findings: re-verifying stored secrets against the issuing
//! platform, and the admin's bulk actions (false positive, rotated,
//! accepted risk, ...).
//!
//! A secret that was live and is now rejected has been rotated: it is
//! closed (`is_rotated`). A secret that was not live and now is gets
//! announced like a new live finding.

use std::collections::BTreeMap;

use anyhow::Result;
use futures::StreamExt;
use mongodb::bson::{self, Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::alerts::{self, Alert, Kind};
use super::models::{REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use super::{repo_stats, services, sla};
use crate::framework::App;
use crate::framework::orm::meta::{ActionRequest, AdminAction};
use crate::framework::orm::value::now;
use crate::framework::tasks::{Kwargs, KwargsExt, Param, TaskQueue, TaskRegistry};

pub const VERIFY_SECRETS: &str = "verify_secrets";
pub const REVERIFY_OPEN_SECRETS: &str = "reverify_open_secrets";
pub const REOPEN_EXPIRED_RISKS: &str = "reopen_expired_risks";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        VERIFY_SECRETS,
        "Check whether stored secrets are still live, and close the ones that were rotated.",
        vec![
            Param::required("ids", "Secret scan result ids"),
            Param::optional("concurrency", json!(10), "concurrent verification requests"),
        ],
        verify_secrets,
    );
    t.register(
        REVERIFY_OPEN_SECRETS,
        "Re-verify every open secret found by Kubera (not rotated, not a false positive).",
        vec![
            Param::optional("limit", json!(5000), "most secrets checked in one run"),
            Param::optional("concurrency", json!(10), "concurrent verification requests"),
        ],
        reverify_open_secrets,
    );
    t.register(
        REOPEN_EXPIRED_RISKS,
        "Reopen vulnerabilities whose accepted risk has expired (accepted_until has passed).",
        vec![],
        |app, _| async move { reopen_expired_risks(&app).await },
    );
}

/// Vulnerabilities accepted until a date that has passed are open again:
/// their deadline is set anew and the audit log says why.
pub async fn reopen_expired_risks(app: &App) -> Result<Value> {
    let vulns = app.objects(VULNERABILITY)?;
    let filter = doc! {"state": "accepted_risk", "accepted_until": {"$lt": now()}};
    let docs = vulns.all(filter).await?;
    if docs.is_empty() {
        return Ok(json!({"ok": true, "reopened": 0}));
    }
    let ids: Vec<ObjectId> = docs
        .iter()
        .filter_map(|d| d.get_object_id("_id").ok())
        .collect();
    let n = vulns
        .update_where(
            doc! {"_id": {"$in": ids.clone()}},
            doc! {"state": "open", "accepted_until": Bson::Null,
            "triaged_by": "risk acceptance expired", "triaged_at": now()},
        )
        .await?;
    sla::apply_quietly(app, VULNERABILITY, doc! {"_id": {"$in": ids.clone()}}).await;
    let repos = repo_stats::repos_of(app, VULNERABILITY, &ids).await;
    repo_stats::refresh_quietly(app, repos).await;
    let model = app.model(VULNERABILITY)?;
    crate::framework::audit::record_many(
        app,
        "system",
        &model,
        &docs,
        "reopen",
        "The accepted risk expired; reopened.",
    )
    .await;
    Ok(json!({"ok": true, "reopened": n}))
}

/// Secrets nobody has dealt with yet.
pub fn open_secrets() -> Document {
    doc! {"is_rotated": {"$ne": true}, "is_false_positive": {"$ne": true}}
}

async fn verify_secrets(app: App, kw: Kwargs) -> Result<Value> {
    let ids: Vec<Bson> = match kw.get("ids") {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(s)) => s.split(',').map(str::trim).collect(),
        _ => vec![],
    }
    .into_iter()
    .filter_map(|s| ObjectId::parse_str(s).ok())
    .map(Bson::ObjectId)
    .collect();
    anyhow::ensure!(!ids.is_empty(), "ids must list secret scan result ids");
    reverify(
        &app,
        doc! {"_id": {"$in": ids}},
        0,
        kw.usize_arg("concurrency")?,
    )
    .await
}

async fn reverify_open_secrets(app: App, kw: Kwargs) -> Result<Value> {
    let (limit, concurrency) = (kw.usize_arg("limit")?, kw.usize_arg("concurrency")?);
    let Some(_guard) = TaskQueue::lock(
        &app,
        "lock:reverify_open_secrets",
        app.settings.task_time_limit,
    )
    .await?
    else {
        return Ok(json!({"ok": true, "skipped": "already running"}));
    };
    let mut filter = open_secrets();
    filter.insert("secret_parts", doc! {"$type": "object"});
    reverify(&app, filter, limit, concurrency).await
}

/// Verify the matching results again and store what the platform says.
async fn reverify(app: &App, filter: Document, limit: usize, concurrency: usize) -> Result<Value> {
    let scanner = services::scanner(app).await?;
    let results = app.objects(SECRET_SCAN_RESULT)?;
    let collection = results.collection();
    // Least recently checked first (never checked before all), so a limit
    // works through every secret over successive runs.
    let mut find = collection
        .find(filter)
        .sort(doc! {"last_verified_at": 1, "_id": 1});
    if limit > 0 {
        find = find.limit(limit as i64);
    }
    let docs: Vec<Document> = futures::TryStreamExt::try_collect(find.await?).await?;
    let checked = futures::stream::iter(docs)
        .map(|d| {
            let scanner = scanner.clone();
            async move {
                let parts: Option<BTreeMap<String, String>> = d
                    .get_document("secret_parts")
                    .ok()
                    .and_then(|p| bson::from_document(p.clone()).ok());
                let v = match parts {
                    Some(p) if !p.is_empty() => {
                        scanner
                            .verify_parts(d.get_str("secret_type").unwrap_or(""), &p)
                            .await
                    }
                    _ => None,
                };
                (d, v)
            }
        })
        .buffer_unordered(concurrency.max(1))
        .collect::<Vec<_>>()
        .await;

    let (mut live, mut rotated, mut unchanged, mut skipped) = (0, 0, 0, 0);
    let mut newly_live = Vec::new();
    let touched: Vec<ObjectId> = checked
        .iter()
        .filter_map(|(d, _)| d.get_object_id("repo_id").ok())
        .collect();
    for (d, v) in checked {
        let Some(v) = v else {
            skipped += 1;
            continue;
        };
        let id = d.get_object_id("_id")?;
        let status = v.status.to_string();
        let was_live = d.get_bool("is_verified").unwrap_or(false);
        let is_live = status == "verified";
        let mut set = doc! {"verification_status": &status, "last_verified_at": now()};
        // Only a definite answer changes whether the secret counts as live:
        // an outage (`unknown`) must not hide a later rotation.
        let conclusive = is_live || status == "invalid";
        if conclusive {
            set.insert("is_verified", is_live);
        }
        if was_live && status == "invalid" {
            set.insert("is_rotated", true);
            set.insert("rotated_at", now());
            rotated += 1;
        } else if is_live {
            live += 1;
            if !was_live {
                newly_live.push(d.clone());
            }
        } else {
            unchanged += 1;
        }
        results.update(id, set).await?;
    }
    repo_stats::refresh_quietly(app, touched).await;
    let mut alerts_out = Vec::new();
    for d in &newly_live {
        alerts_out.push(stored_secret_alert(app, d).await);
    }
    let sent = alerts::notify(app, alerts_out).await;
    Ok(json!({
        "ok": true,
        "live": live,
        "rotated": rotated,
        "not_live": unchanged,
        "skipped": skipped,
        "newly_live": newly_live.len(),
        "alerts_sent": sent,
    }))
}

/// An alert for a stored result that turned out to be live.
async fn stored_secret_alert(app: &App, d: &Document) -> Alert {
    let mut repository = String::new();
    if let Ok(repo_id) = d.get_object_id("repo_id")
        && let Ok(repos) = app.objects(REPO)
        && let Ok(Some(r)) = repos.get(repo_id).await
    {
        let name = r.get_str("name").unwrap_or_default();
        let owner = match (r.get_object_id("owner_id"), app.objects(REPO_OWNER)) {
            (Ok(o), Ok(owners)) => owners
                .get(o)
                .await
                .ok()
                .flatten()
                .and_then(|o| o.get_str("name").ok().map(str::to_string)),
            _ => None,
        };
        repository = owner.map_or_else(|| name.to_string(), |o| format!("{o}/{name}"));
    }
    let path = d.get_str("file_path").unwrap_or_default();
    Alert {
        kind: Kind::Secret,
        severity: d.get_str("severity").unwrap_or("high").to_string(),
        title: format!(
            "{} is live again",
            d.get_str("secret_type").unwrap_or("secret")
        ),
        repository,
        location: (!path.is_empty()).then(|| {
            match d
                .get_i64("file_line")
                .or(d.get_i32("file_line").map(i64::from))
            {
                Ok(l) => format!("{path}:{l}"),
                Err(_) => path.to_string(),
            }
        }),
        link: d.get_str("link").ok().map(str::to_string),
        source: d.get_str("source").unwrap_or("kubera").to_string(),
        live: Some(true),
    }
}

/// Assign the selected findings of `model` to whoever runs the action
/// (`mine`), or to nobody.
async fn assign(r: &ActionRequest, model: &str, mine: bool, what: (&str, &str)) -> Result<String> {
    let assignee = if mine {
        let user = <crate::framework::auth::User as crate::framework::orm::Model>::objects(&r.app)
            .find_one(doc! {"username": &r.username})
            .await?
            .ok_or_else(|| anyhow::anyhow!("unknown user {}", r.username))?;
        Bson::ObjectId(user.id)
    } else {
        Bson::Null
    };
    let n = r
        .app
        .objects(model)?
        .update_where(
            doc! {"_id": {"$in": r.ids.clone()}},
            doc! {"assignee_id": assignee.clone()},
        )
        .await?;
    // Nobody needs an email about assigning themselves.
    super::notify::mark_notified(
        &r.app,
        model,
        doc! {"_id": {"$in": r.ids.clone()}},
        assignee.as_object_id(),
    )
    .await;
    Ok(format!(
        "{} {}.",
        plural(n, what.0, what.1),
        if mine {
            "assigned to you"
        } else {
            "unassigned"
        }
    ))
}

fn assign_actions(model: &'static str, what: (&'static str, &'static str)) -> Vec<AdminAction> {
    vec![
        AdminAction::new(
            "assign_to_me",
            "Assign selected to me",
            move |r| async move { assign(&r, model, true, what).await },
        ),
        AdminAction::new("unassign", "Unassign selected", move |r| async move {
            assign(&r, model, false, what).await
        }),
    ]
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

async fn set_secrets(r: &ActionRequest, set: Document, done: &str) -> Result<String> {
    let mut set = set;
    set.insert("triaged_by", &r.username);
    set.insert("triaged_at", now());
    let n = r
        .app
        .objects(SECRET_SCAN_RESULT)?
        .update_where(doc! {"_id": {"$in": r.ids.clone()}}, set)
        .await?;
    sla::apply_quietly(
        &r.app,
        SECRET_SCAN_RESULT,
        doc! {"_id": {"$in": r.ids.clone()}},
    )
    .await;
    let repos = repo_stats::repos_of(&r.app, SECRET_SCAN_RESULT, &r.ids).await;
    repo_stats::refresh_quietly(&r.app, repos).await;
    Ok(format!(
        "{} {done}.",
        plural(n, "secret was", "secrets were")
    ))
}

/// Revoke the selected secrets with their platforms, where the Kubera
/// template knows how, and close the ones the platform no longer accepts.
/// Messages and notes never carry a secret value.
async fn revoke(r: &ActionRequest) -> Result<String> {
    let scanner = services::scanner(&r.app).await?;
    let model = r.app.model(SECRET_SCAN_RESULT)?;
    let results = r.app.objects(SECRET_SCAN_RESULT)?;
    let docs = results
        .find(doc! {"_id": {"$in": r.ids.clone()}}, Default::default())
        .await?;
    use crate::framework::orm::Model as _;
    let user = crate::framework::auth::User::objects(&r.app)
        .find_one(doc! {"username": &r.username})
        .await
        .ok()
        .flatten();
    let (mut revoked, mut dead, mut unsupported, mut failed) = (0u64, 0u64, 0u64, 0u64);
    let mut closed = Vec::new();
    for d in docs {
        let Ok(id) = d.get_object_id("_id") else {
            continue;
        };
        let detector = d.get_str("secret_type").unwrap_or("");
        let parts: BTreeMap<String, String> = d
            .get_document("secret_parts")
            .ok()
            .and_then(|p| bson::from_document(p.clone()).ok())
            .unwrap_or_default();
        if parts.is_empty() || !scanner.can_revoke(detector) {
            unsupported += 1;
            continue;
        }
        use super::scanner::Revocation;
        let note = match scanner.revoke(detector, &parts).await {
            Ok(Revocation::Revoked) => {
                revoked += 1;
                "Revoked with the platform."
            }
            Ok(Revocation::AlreadyInvalid) => {
                dead += 1;
                "Revocation skipped: the platform already rejects this secret."
            }
            Ok(Revocation::Failed(why)) => {
                failed += 1;
                tracing::warn!(detector, %id, why, "revocation did not complete");
                continue;
            }
            Err(e) => {
                failed += 1;
                tracing::warn!(detector, %id, error = %e, "revocation failed");
                continue;
            }
        };
        closed.push(id);
        if let Some(u) = &user {
            let _ = crate::framework::notes::add(&r.app, &model, &d, u, note).await;
        }
    }
    if !closed.is_empty() {
        results
            .update_where(
                doc! {"_id": {"$in": closed.clone()}},
                doc! {"is_rotated": true, "rotated_at": now(), "is_verified": false, "verification_status": "invalid",
                      "triaged_by": &r.username, "triaged_at": now()},
            )
            .await?;
        sla::apply_quietly(
            &r.app,
            SECRET_SCAN_RESULT,
            doc! {"_id": {"$in": closed.clone()}},
        )
        .await;
        let repos = repo_stats::repos_of(&r.app, SECRET_SCAN_RESULT, &closed).await;
        repo_stats::refresh_quietly(&r.app, repos).await;
    }
    let mut parts = vec![format!("{} revoked", plural(revoked, "secret", "secrets"))];
    if dead > 0 {
        parts.push(format!("{dead} already invalid (closed)"));
    }
    if unsupported > 0 {
        parts.push(format!("{unsupported} not revocable automatically"));
    }
    if failed > 0 {
        parts.push(format!("{failed} failed (see the logs)"));
    }
    Ok(format!("{}.", parts.join(", ")))
}

/// Bulk actions of the secret scan results' change list.
pub fn secret_actions() -> Vec<AdminAction> {
    vec![
        AdminAction::new(
            "mark_false_positive",
            "Mark selected as false positives",
            |r| async move {
                set_secrets(
                    &r,
                    doc! {"is_false_positive": true},
                    "marked as false positives",
                )
                .await
            },
        ),
        AdminAction::new("mark_rotated", "Mark selected as rotated", |r| async move {
            set_secrets(
                &r,
                doc! {"is_rotated": true, "rotated_at": now()},
                "marked as rotated",
            )
            .await
        }),
        AdminAction::new("reopen", "Reopen selected", |r| async move {
            set_secrets(
                &r,
                doc! {"is_rotated": false, "rotated_at": Bson::Null, "is_false_positive": false},
                "reopened",
            )
            .await
        }),
        AdminAction::new(
            "revoke",
            "Revoke selected with the platform",
            |r| async move { revoke(&r).await },
        )
        .permission("change"),
        AdminAction::new("reverify", "Re-verify selected secrets", |r| async move {
            let ids: Vec<Value> = r.ids.iter().map(|i| json!(i.to_hex())).collect();
            let n = ids.len() as u64;
            let mut kw = Kwargs::new();
            kw.insert("ids".into(), Value::Array(ids));
            let kw = r
                .app
                .tasks
                .bind(VERIFY_SECRETS, &[], &kw)
                .map_err(anyhow::Error::msg)?;
            let id = r.app.queue.enqueue(VERIFY_SECRETS, kw).await?;
            Ok(format!(
                "Re-verification of {} queued (task {id}).",
                plural(n, "secret", "secrets")
            ))
        }),
    ]
    .into_iter()
    .chain(assign_actions(
        SECRET_SCAN_RESULT,
        ("secret was", "secrets were"),
    ))
    .chain([super::issues::action(SECRET_SCAN_RESULT)])
    .collect()
}

fn vuln_state(name: &'static str, label: &'static str, state: &'static str) -> AdminAction {
    vuln_state_until(name, label, state, None)
}

/// Set the state of the selected vulnerabilities; an accepted risk lasts
/// `days` days (`None`: for good).
fn vuln_state_until(
    name: &'static str,
    label: &'static str,
    state: &'static str,
    days: Option<i64>,
) -> AdminAction {
    AdminAction::new(name, label, move |r| async move {
        let until = match days {
            Some(d) => Bson::DateTime(bson::DateTime::from_chrono(
                chrono::Utc::now() + chrono::Duration::days(d),
            )),
            None => Bson::Null,
        };
        let n = r
            .app
            .objects(VULNERABILITY)?
            .update_where(
                doc! {"_id": {"$in": r.ids.clone()}},
                doc! {"state": state, "accepted_until": until.clone(),
                "triaged_by": &r.username, "triaged_at": now()},
            )
            .await?;
        sla::apply_quietly(&r.app, VULNERABILITY, doc! {"_id": {"$in": r.ids.clone()}}).await;
        let repos = repo_stats::repos_of(&r.app, VULNERABILITY, &r.ids).await;
        repo_stats::refresh_quietly(&r.app, repos).await;
        let until = match &until {
            Bson::DateTime(d) => format!(" until {}", d.to_chrono().format("%Y-%m-%d")),
            _ => String::new(),
        };
        Ok(format!(
            "{} set to {}{until}.",
            plural(n, "vulnerability was", "vulnerabilities were"),
            state.replace('_', " ")
        ))
    })
}

/// Bulk actions of the vulnerabilities' change list.
pub fn vulnerability_actions() -> Vec<AdminAction> {
    vec![
        vuln_state(
            "mark_false_positive",
            "Mark selected as false positives",
            "false_positive",
        ),
        vuln_state_until(
            "accept_risk_30",
            "Accept the risk of selected for 30 days",
            "accepted_risk",
            Some(30),
        ),
        vuln_state_until(
            "accept_risk_90",
            "Accept the risk of selected for 90 days",
            "accepted_risk",
            Some(90),
        ),
        vuln_state(
            "mark_accepted_risk",
            "Accept the risk of selected for good",
            "accepted_risk",
        ),
        vuln_state(
            "mark_in_progress",
            "Mark selected as in progress",
            "in_progress",
        ),
        vuln_state("reopen", "Reopen selected", "open"),
    ]
    .into_iter()
    .chain(assign_actions(
        VULNERABILITY,
        ("vulnerability was", "vulnerabilities were"),
    ))
    .chain([super::issues::action(VULNERABILITY)])
    .collect()
}
