//! The security overview: `/admin/dashboard/` for staff, and the same
//! numbers as JSON at `/api/core/stats/`.

use std::collections::HashMap;

use anyhow::Result;
use axum::Json;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use futures::TryStreamExt;
use mongodb::Collection;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::models::{ASSET, REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use super::triage::open_secrets;
use crate::framework::App;
use crate::framework::admin::Ctx;
use crate::framework::api::{ApiError, ApiResult};
use crate::framework::auth::User;

pub const URL: &str = "/admin/dashboard/";
/// Periods the overview offers, in days.
pub const PERIODS: &[u64] = &[7, 30, 90];
const DEFAULT_PERIOD: u64 = 30;
const TOP: i64 = 10;

pub fn routes() -> axum::Router<App> {
    axum::Router::new()
        .route(URL, get(page))
        .route(&format!("{}/stats/", super::views::PREFIX), get(api))
}

/// The overview needs to see both secrets and vulnerabilities.
fn allowed(u: &User) -> bool {
    let can =
        |m: &str| u.has_perm(&format!("core.view_{m}")) || u.has_perm(&format!("core.change_{m}"));
    can("secretscanresult") && can("vulnerability")
}

#[derive(serde::Deserialize)]
struct Period {
    days: Option<String>,
    /// Only this repository (an id).
    repo: Option<String>,
}

/// `?repo=`: the repository and its `owner/name`; Err when it is not one.
async fn scoped_repo(app: &App, p: &Period) -> Result<Option<(ObjectId, String)>, ()> {
    let Some(raw) = p.repo.as_deref().filter(|r| !r.is_empty()) else {
        return Ok(None);
    };
    let id = ObjectId::parse_str(raw).map_err(|_| ())?;
    match repo_names(app, vec![Bson::ObjectId(id)]).await {
        Ok(names) => names.get(&id).map(|n| Some((id, n.clone()))).ok_or(()),
        Err(_) => Err(()),
    }
}

/// `?days=`, one of [`PERIODS`]; anything else means the default.
fn period(p: &Period) -> u64 {
    p.days
        .as_deref()
        .and_then(|d| d.parse().ok())
        .filter(|d| PERIODS.contains(d))
        .unwrap_or(DEFAULT_PERIOD)
}

async fn api(
    State(app): State<App>,
    identity: crate::framework::auth::Identity,
    Query(p): Query<Period>,
) -> ApiResult<Json<Value>> {
    match identity.user() {
        None => Err(ApiError::not_authenticated()),
        Some(u) if !allowed(u) => Err(ApiError::forbidden()),
        Some(_) => {
            let repo = scoped_repo(&app, &p)
                .await
                .map_err(|_| ApiError::not_found())?;
            Ok(Json(
                stats(&app, period(&p), repo.map(|r| r.0))
                    .await
                    .map_err(|e| ApiError::internal(format!("{e:#}")))?,
            ))
        }
    }
}

async fn page(
    State(app): State<App>,
    headers: HeaderMap,
    Query(p): Query<Period>,
) -> Result<Response, Response> {
    let days = period(&p);
    let ctx = Ctx::staff(&app, &headers, URL).await?;
    if !allowed(&ctx.user) {
        return Err((
            axum::http::StatusCode::FORBIDDEN,
            axum::response::Html("<h1>403 Forbidden</h1>"),
        )
            .into_response());
    }
    let Ok(repo) = scoped_repo(&app, &p).await else {
        return Err((
            axum::http::StatusCode::NOT_FOUND,
            axum::response::Html("<h1>Not Found</h1><p>No such repository.</p>"),
        )
            .into_response());
    };
    let mut s = match stats(&app, days, repo.as_ref().map(|r| r.0)).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "dashboard");
            return Err((
                axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                axum::response::Html("<h1>Server Error (500)</h1>"),
            )
                .into_response());
        }
    };
    // Bar lengths, as a share of each list's largest value.
    for list in [
        "/secrets/top_repositories",
        "/secrets/top_detectors",
        "/secrets/age",
        "/vulnerabilities/open_by_severity",
        "/vulnerabilities/top_repositories",
        "/trend/secrets",
        "/trend/vulnerabilities",
    ] {
        if let Some(Value::Array(items)) = s.pointer_mut(list) {
            let max = items
                .iter()
                .filter_map(|i| i["count"].as_u64())
                .max()
                .unwrap_or(0)
                .max(1);
            for i in items.iter_mut() {
                let c = i["count"].as_u64().unwrap_or(0);
                i["pct"] = json!((c * 100).div_ceil(max));
            }
        }
    }
    let repo_q = repo
        .as_ref()
        .map(|(id, _)| format!("&repo={}", id.to_hex()))
        .unwrap_or_default();
    s["periods"] = json!(
        PERIODS
            .iter()
            .map(|d| json!({"days": d, "url": format!("{URL}?days={d}{repo_q}"), "selected": *d == days}))
            .collect::<Vec<_>>()
    );
    match &repo {
        Some((id, name)) => {
            let id = id.to_hex();
            s["title"] = json!(format!("Security overview: {name}"));
            s["heading"] = json!(format!("Security overview: {name}"));
            s["breadcrumbs"] = json!([
                {"label": "Security overview", "url": URL},
                {"label": name},
            ]);
            // Filters that keep the admin's lists to this repository.
            s["scope"] = json!({
                "id": id,
                "name": name,
                "secrets": format!("repo={id}&"),
                "vulns": format!("asset__repo={id}&"),
                "api": format!("&repo={id}"),
            });
        }
        None => {
            s["title"] = json!("Security overview");
            s["heading"] = json!("Security overview");
            s["breadcrumbs"] = json!([{"label": "Security overview"}]);
            s["scope"] = json!({"secrets": "", "vulns": "", "api": ""});
        }
    }
    // Deadlines in severity order (the JSON map is alphabetical).
    s["sla_list"] = json!(
        ["critical", "high", "medium", "low", "info", "unknown"]
            .iter()
            .filter_map(|sev| app
                .settings
                .sla_days
                .get(*sev)
                .map(|d| json!({"severity": sev, "days": d})))
            .collect::<Vec<_>>()
    );
    s["generated_label"] = json!(chrono::Utc::now().format("%Y-%m-%d %H:%M UTC").to_string());
    for t in ["secrets", "vulnerabilities"] {
        let max = s["trend"][t]
            .as_array()
            .and_then(|a| a.iter().filter_map(|d| d["count"].as_u64()).max())
            .unwrap_or(0);
        s["trend"][format!("{t}_max")] = json!(max);
    }
    Ok(ctx.render("dashboard.html", s).await)
}

async fn count(c: &Collection<Document>, filter: Document) -> Result<u64> {
    Ok(c.count_documents(filter).await?)
}

async fn aggregate(c: &Collection<Document>, pipeline: Vec<Document>) -> Result<Vec<Document>> {
    Ok(c.aggregate(pipeline).await?.try_collect().await?)
}

fn n(d: &Document, k: &str) -> u64 {
    match d.get(k) {
        Some(Bson::Int32(v)) => *v as u64,
        Some(Bson::Int64(v)) => *v as u64,
        Some(Bson::Double(v)) => *v as u64,
        _ => 0,
    }
}

fn key(d: &Document) -> String {
    match d.get("_id") {
        Some(Bson::String(s)) => s.clone(),
        Some(Bson::Null) | None => "unknown".into(),
        Some(other) => other.to_string(),
    }
}

/// `{key: count}` of a field over the matching documents.
async fn breakdown(c: &Collection<Document>, filter: Document, field: &str) -> Result<Vec<Value>> {
    let rows = aggregate(
        c,
        vec![
            doc! {"$match": filter},
            doc! {"$group": {"_id": format!("${field}"), "count": {"$sum": 1}}},
            doc! {"$sort": {"count": -1, "_id": 1}},
        ],
    )
    .await?;
    Ok(rows
        .iter()
        .map(|d| json!({"name": key(d), "count": n(d, "count")}))
        .collect())
}

/// Documents created per day over the last `days` days, zeros kept.
async fn trend(c: &Collection<Document>, days: u64, scope: &Document) -> Result<Vec<Value>> {
    let today = chrono::Utc::now().date_naive();
    let first = today - chrono::Days::new(days - 1);
    let since = first.and_hms_opt(0, 0, 0).unwrap().and_utc();
    let rows = aggregate(
        c,
        vec![
            doc! {"$match": with(doc! {"created_at": {"$gte": mongodb::bson::DateTime::from_chrono(since)}}, scope)},
            doc! {"$group": {
                "_id": {"$dateToString": {"format": "%Y-%m-%d", "date": "$created_at"}},
                "count": {"$sum": 1},
            }},
        ],
    )
    .await?;
    let by_day: HashMap<String, u64> = rows.iter().map(|d| (key(d), n(d, "count"))).collect();
    Ok(first
        .iter_days()
        .take(days as usize)
        .map(|day| {
            let k = day.format("%Y-%m-%d").to_string();
            json!({"date": k, "count": by_day.get(&k).copied().unwrap_or(0)})
        })
        .collect())
}

/// `owner/name` of repositories, by id.
async fn repo_names(app: &App, ids: Vec<Bson>) -> Result<HashMap<ObjectId, String>> {
    let repos = app.objects(REPO)?.all(doc! {"_id": {"$in": ids}}).await?;
    let owner_ids: Vec<Bson> = repos
        .iter()
        .filter_map(|r| r.get_object_id("owner_id").ok())
        .map(Bson::ObjectId)
        .collect();
    let owners: HashMap<ObjectId, String> = app
        .objects(REPO_OWNER)?
        .all(doc! {"_id": {"$in": owner_ids}})
        .await?
        .into_iter()
        .filter_map(|o| {
            Some((
                o.get_object_id("_id").ok()?,
                o.get_str("name").ok()?.to_string(),
            ))
        })
        .collect();
    Ok(repos
        .into_iter()
        .filter_map(|r| {
            let name = r.get_str("name").ok()?;
            let full = match r
                .get_object_id("owner_id")
                .ok()
                .and_then(|o| owners.get(&o))
            {
                Some(o) => format!("{o}/{name}"),
                None => name.to_string(),
            };
            Some((r.get_object_id("_id").ok()?, full))
        })
        .collect())
}

/// `filter` restricted to `scope`.
fn with(mut filter: Document, scope: &Document) -> Document {
    for (k, v) in scope {
        filter.insert(k.clone(), v.clone());
    }
    filter
}

/// What the overview covers: everything, or one repository.
struct Scope {
    repos: Document,
    secrets: Document,
    vulns: Document,
}

async fn scope(app: &App, repo: Option<ObjectId>) -> Result<Scope> {
    Ok(match repo {
        None => Scope {
            repos: doc! {},
            secrets: doc! {},
            vulns: doc! {},
        },
        Some(id) => {
            let assets = app.objects(ASSET)?.ids(doc! {"repo_id": id}).await?;
            Scope {
                repos: doc! {"_id": id},
                secrets: doc! {"repo_id": id},
                vulns: doc! {"asset_id": {"$in": assets}},
            }
        }
    })
}

/// Every number of the overview; trends and "new" counts cover `days`.
/// With `repo`, only that repository's.
pub async fn stats(app: &App, days: u64, repo: Option<ObjectId>) -> Result<Value> {
    let sc = scope(app, repo).await?;
    let (rs, ss, vs) = (&sc.repos, &sc.secrets, &sc.vulns);
    let since = mongodb::bson::DateTime::from_chrono(
        chrono::Utc::now() - chrono::Duration::days(days as i64),
    );
    let week_ago =
        mongodb::bson::DateTime::from_chrono(chrono::Utc::now() - chrono::Duration::days(7));
    let repos = app.objects(REPO)?.collection();
    let secrets = app.objects(SECRET_SCAN_RESULT)?.collection();
    let vulns = app.objects(VULNERABILITY)?.collection();

    let total_repos = count(&repos, rs.clone()).await?;
    let scanned = count(
        &repos,
        with(doc! {"last_scanned_at": {"$type": "date"}}, rs),
    )
    .await?;
    let scanned_this_week = count(
        &repos,
        with(doc! {"last_scanned_at": {"$gte": week_ago}}, rs),
    )
    .await?;
    let recent_scans: Vec<Value> = app
        .objects(REPO)?
        .find(
            with(doc! {"last_scanned_at": {"$type": "date"}}, rs),
            crate::framework::orm::FindOptions {
                sort: Some(doc! {"last_scanned_at": -1}),
                skip: None,
                limit: Some(8),
            },
        )
        .await?
        .iter()
        .map(|r| {
            json!({
                "id": r.get_object_id("_id").map(|i| i.to_hex()).unwrap_or_default(),
                "name": r.get_str("name").unwrap_or_default(),
                "scanned_at": r.get_datetime("last_scanned_at").ok().map(|d| d.to_chrono().format("%Y-%m-%d %H:%M").to_string()),
                "open_secrets": n(r, "open_secrets"),
                "live_secrets": n(r, "live_secrets"),
            })
        })
        .collect();
    let owners = count(&app.objects(REPO_OWNER)?.collection(), doc! {}).await?;

    let open = with(open_secrets(), ss);
    let mut live = open.clone();
    live.insert("is_verified", true);
    let top_secret_repos = aggregate(
        &secrets,
        vec![
            doc! {"$match": open.clone()},
            doc! {"$group": {
                "_id": "$repo_id",
                "count": {"$sum": 1},
                "live": {"$sum": {"$cond": [{"$eq": ["$is_verified", true]}, 1, 0]}},
            }},
            doc! {"$sort": {"live": -1, "count": -1}},
            doc! {"$limit": TOP},
        ],
    )
    .await?;
    let names = repo_names(
        app,
        top_secret_repos
            .iter()
            .filter_map(|d| d.get("_id").cloned())
            .collect(),
    )
    .await?;
    let top_secret_repos: Vec<Value> = top_secret_repos
        .iter()
        .map(|d| {
            let id = d.get_object_id("_id").ok();
            json!({
                "name": id.and_then(|i| names.get(&i).cloned()).unwrap_or_else(|| "(no repository)".into()),
                "id": id.map(|i| i.to_hex()),
                "count": n(d, "count"),
                "live": n(d, "live"),
            })
        })
        .collect();
    let mut top_detectors = breakdown(&secrets, open.clone(), "secret_type").await?;
    top_detectors.truncate(TOP as usize);
    let age = secret_age(&secrets, &open).await?;
    let mean_days_to_rotate = mean_days(
        &secrets,
        with(
            doc! {"rotated_at": {"$gte": since}, "created_at": {"$type": "date"}},
            ss,
        ),
        "$rotated_at",
    )
    .await?;
    let oldest_live = oldest_live(app, live.clone()).await?;

    let open_vulns = with(doc! {"state": "open"}, vs);
    let overdue = super::sla::overdue();
    let soon = {
        let now = chrono::Utc::now();
        doc! {"due_at": {
            "$gte": mongodb::bson::DateTime::from_chrono(now),
            "$lt": mongodb::bson::DateTime::from_chrono(now + chrono::Duration::days(7)),
        }}
    };
    let order = ["critical", "high", "medium", "low", "info", "unknown"];
    let mut by_severity = breakdown(&vulns, open_vulns.clone(), "severity").await?;
    by_severity.sort_by_key(|v| {
        order
            .iter()
            .position(|o| v["name"] == *o)
            .unwrap_or(order.len())
    });
    let top_vuln_assets = aggregate(
        &vulns,
        vec![
            doc! {"$match": open_vulns.clone()},
            doc! {"$group": {
                "_id": "$asset_id",
                "count": {"$sum": 1},
                "severe": {"$sum": {"$cond": [{"$in": ["$severity", ["critical", "high"]]}, 1, 0]}},
            }},
            doc! {"$sort": {"severe": -1, "count": -1}},
            doc! {"$limit": TOP},
        ],
    )
    .await?;
    let asset_ids: Vec<Bson> = top_vuln_assets
        .iter()
        .filter_map(|d| d.get("_id").cloned())
        .collect();
    let assets = app
        .objects(ASSET)?
        .all(doc! {"_id": {"$in": asset_ids}})
        .await?;
    let asset_repo: HashMap<ObjectId, ObjectId> = assets
        .iter()
        .filter_map(|a| {
            Some((
                a.get_object_id("_id").ok()?,
                a.get_object_id("repo_id").ok()?,
            ))
        })
        .collect();
    let asset_names: HashMap<ObjectId, String> = assets
        .iter()
        .filter_map(|a| {
            Some((
                a.get_object_id("_id").ok()?,
                a.get_str("name").ok()?.to_string(),
            ))
        })
        .collect();
    let names = repo_names(
        app,
        asset_repo.values().map(|r| Bson::ObjectId(*r)).collect(),
    )
    .await?;
    let top_vuln_repos: Vec<Value> = top_vuln_assets
        .iter()
        .map(|d| {
            let id = d.get_object_id("_id").ok();
            let name = id
                .and_then(|i| asset_repo.get(&i).and_then(|r| names.get(r)).cloned())
                .or_else(|| id.and_then(|i| asset_names.get(&i).cloned()))
                .unwrap_or_else(|| "(unknown asset)".into());
            let repo = id.and_then(|i| asset_repo.get(&i)).map(|r| r.to_hex());
            json!({"name": name, "id": repo, "count": n(d, "count"), "severe": n(d, "severe")})
        })
        .collect();

    Ok(json!({
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "repositories": {
            "total": total_repos,
            "scanned": scanned,
            "never_scanned": total_repos.saturating_sub(scanned),
            "scanned_this_week": scanned_this_week,
            "stale": total_repos.saturating_sub(scanned_this_week),
            "recent_scans": recent_scans,
            "owners": owners,
        },
        "secrets": {
            "total": count(&secrets, ss.clone()).await?,
            "open": count(&secrets, open.clone()).await?,
            "live": count(&secrets, live).await?,
            "rotated": count(&secrets, with(doc! {"is_rotated": true}, ss)).await?,
            "false_positives": count(&secrets, with(doc! {"is_false_positive": true}, ss)).await?,
            "new_in_period": count(&secrets, with(doc! {"created_at": {"$gte": since}}, ss)).await?,
            "rotated_in_period": count(&secrets, with(doc! {"rotated_at": {"$gte": since}}, ss)).await?,
            "overdue": count(&secrets, with(overdue.clone(), ss)).await?,
            "due_soon": count(&secrets, with(soon.clone(), ss)).await?,
            "unassigned": count(&secrets, with(doc! {"assignee_id": {"$in": [null]}}, &open)).await?,
            "open_by_source": breakdown(&secrets, open.clone(), "source").await?,
            "age": age,
            "mean_days_to_rotate": mean_days_to_rotate,
            "oldest_live": oldest_live,
            "top_repositories": top_secret_repos,
            "top_detectors": top_detectors,
        },
        "vulnerabilities": {
            "total": count(&vulns, vs.clone()).await?,
            "open": count(&vulns, open_vulns.clone()).await?,
            "new_in_period": count(&vulns, with(doc! {"created_at": {"$gte": since}}, vs)).await?,
            "overdue": count(&vulns, with(overdue, vs)).await?,
            "due_soon": count(&vulns, with(soon, vs)).await?,
            "unassigned": count(&vulns, with(doc! {"assignee_id": {"$in": [null]}}, &open_vulns)).await?,
            "open_by_severity": by_severity,
            "open_by_source": breakdown(&vulns, open_vulns, "source").await?,
            "by_state": breakdown(&vulns, vs.clone(), "state").await?,
            "top_repositories": top_vuln_repos,
        },
        "trend": {
            "days": days,
            "secrets": trend(&secrets, days, ss).await?,
            "vulnerabilities": trend(&vulns, days, vs).await?,
        },
        "sla_days": app.settings.sla_days,
    }))
}

/// Midnight UTC `days` days ago: the admin's date filters use the same
/// boundaries, so a bucket's link shows exactly what it counts.
fn days_ago(days: i64) -> mongodb::bson::DateTime {
    let today = chrono::Utc::now()
        .date_naive()
        .and_hms_opt(0, 0, 0)
        .unwrap()
        .and_utc();
    mongodb::bson::DateTime::from_chrono(today - chrono::Duration::days(days))
}

/// How long open secrets have been open.
async fn secret_age(c: &Collection<Document>, open: &Document) -> Result<Vec<Value>> {
    let (d7, d30, d90) = (days_ago(7), days_ago(30), days_ago(90));
    let mut out = Vec::new();
    for (label, range, filter) in [
        ("Under a week", Some("7d"), doc! {"$gte": d7}),
        ("1 to 4 weeks", None, doc! {"$lt": d7, "$gte": d30}),
        ("1 to 3 months", None, doc! {"$lt": d30, "$gte": d90}),
        ("Over 3 months", Some("older90"), doc! {"$lt": d90}),
    ] {
        let mut f = open.clone();
        f.insert("created_at", filter);
        out.push(json!({"name": label, "count": count(c, f).await?, "range": range}));
    }
    Ok(out)
}

/// Mean days from `created_at` to `end` over the matching documents, to one
/// decimal; None when there are none.
async fn mean_days(c: &Collection<Document>, filter: Document, end: &str) -> Result<Option<f64>> {
    let rows = aggregate(
        c,
        vec![
            doc! {"$match": filter},
            doc! {"$group": {"_id": null, "ms": {"$avg": {"$subtract": [end, "$created_at"]}}}},
        ],
    )
    .await?;
    Ok(rows
        .first()
        .and_then(|d| match d.get("ms") {
            Some(Bson::Double(v)) => Some(*v),
            Some(Bson::Int64(v)) => Some(*v as f64),
            Some(Bson::Int32(v)) => Some(*v as f64),
            _ => None,
        })
        .map(|ms| (ms.max(0.0) / 86_400_000.0 * 10.0).round() / 10.0))
}

/// The live secrets that have been open longest.
async fn oldest_live(app: &App, live: Document) -> Result<Vec<Value>> {
    let docs = app
        .objects(SECRET_SCAN_RESULT)?
        .find(
            live,
            crate::framework::orm::FindOptions {
                sort: Some(doc! {"created_at": 1, "_id": 1}),
                skip: None,
                limit: Some(5),
            },
        )
        .await?;
    let names = repo_names(
        app,
        docs.iter()
            .filter_map(|d| d.get("repo_id").cloned())
            .collect(),
    )
    .await?;
    let now = chrono::Utc::now();
    Ok(docs
        .iter()
        .map(|d| {
            let age = d
                .get_datetime("created_at")
                .ok()
                .map(|t| (now - t.to_chrono()).num_days());
            json!({
                "id": d.get_object_id("_id").map(|i| i.to_hex()).unwrap_or_default(),
                "file_path": d.get_str("file_path").unwrap_or_default(),
                "secret_type": d.get_str("secret_type").unwrap_or_default(),
                "repository": d.get_object_id("repo_id").ok().and_then(|r| names.get(&r).cloned()),
                "age_days": age,
            })
        })
        .collect())
}
