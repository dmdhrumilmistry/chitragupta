//! Finding counts kept on each repository (`open_secrets`, `live_secrets`,
//! `open_vulnerabilities`, `severe_vulnerabilities`), so repositories can be
//! sorted and filtered by risk. They are refreshed after every scan, import
//! and triage action that touches a repository, and for every repository by
//! the nightly `refresh_repo_stats` task.

use std::collections::{HashMap, HashSet};

use anyhow::Result;
use futures::TryStreamExt;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use serde_json::json;

use super::models::{ASSET, REPO, SECRET_SCAN_RESULT, VULNERABILITY};
use super::triage::open_secrets;
use crate::framework::App;
use crate::framework::tasks::{Kwargs, TaskRegistry};

pub const REFRESH_REPO_STATS: &str = "refresh_repo_stats";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        REFRESH_REPO_STATS,
        "Recount the open secrets and vulnerabilities of every repository.",
        vec![],
        |app: App, _: Kwargs| async move {
            let n = refresh(&app, None).await?;
            Ok(json!({"ok": true, "repos": n}))
        },
    );
}

fn count(d: &Document, k: &str) -> i64 {
    match d.get(k) {
        Some(Bson::Int32(v)) => *v as i64,
        Some(Bson::Int64(v)) => *v,
        _ => 0,
    }
}

/// Recount the given repositories (all with `None`). Returns how many were
/// updated. `updated_at` is left alone: the repository itself did not change.
pub async fn refresh(app: &App, repos: Option<Vec<ObjectId>>) -> Result<u64> {
    let repo_objects = app.objects(REPO)?;
    let repo_ids: Vec<ObjectId> = match repos {
        Some(ids) => {
            let unique: HashSet<ObjectId> = ids.into_iter().collect();
            unique.into_iter().collect()
        }
        None => repo_objects
            .ids(doc! {})
            .await?
            .into_iter()
            .filter_map(|b| b.as_object_id())
            .collect(),
    };
    if repo_ids.is_empty() {
        return Ok(0);
    }
    let in_repos: Vec<Bson> = repo_ids.iter().map(|i| Bson::ObjectId(*i)).collect();

    let mut secret_match = open_secrets();
    secret_match.insert("repo_id", doc! {"$in": in_repos.clone()});
    let secrets: HashMap<ObjectId, (i64, i64)> = app
        .objects(SECRET_SCAN_RESULT)?
        .collection()
        .aggregate(vec![
            doc! {"$match": secret_match},
            doc! {"$group": {
                "_id": "$repo_id",
                "open": {"$sum": 1},
                "live": {"$sum": {"$cond": [{"$eq": ["$is_verified", true]}, 1, 0]}},
            }},
        ])
        .await?
        .try_collect::<Vec<Document>>()
        .await?
        .iter()
        .filter_map(|d| {
            Some((
                d.get_object_id("_id").ok()?,
                (count(d, "open"), count(d, "live")),
            ))
        })
        .collect();

    let assets: HashMap<ObjectId, ObjectId> = app
        .objects(ASSET)?
        .all(doc! {"repo_id": {"$in": in_repos}})
        .await?
        .iter()
        .filter_map(|a| {
            Some((
                a.get_object_id("_id").ok()?,
                a.get_object_id("repo_id").ok()?,
            ))
        })
        .collect();
    let asset_ids: Vec<Bson> = assets.keys().map(|i| Bson::ObjectId(*i)).collect();
    let mut vulns: HashMap<ObjectId, (i64, i64)> = HashMap::new();
    if !asset_ids.is_empty() {
        let rows: Vec<Document> = app
            .objects(VULNERABILITY)?
            .collection()
            .aggregate(vec![
                doc! {"$match": {"state": "open", "asset_id": {"$in": asset_ids}}},
                doc! {"$group": {
                    "_id": "$asset_id",
                    "open": {"$sum": 1},
                    "severe": {"$sum": {"$cond": [{"$in": ["$severity", ["critical", "high"]]}, 1, 0]}},
                }},
            ])
            .await?
            .try_collect()
            .await?;
        for d in rows {
            if let Some(repo) = d.get_object_id("_id").ok().and_then(|a| assets.get(&a)) {
                let e = vulns.entry(*repo).or_default();
                e.0 += count(&d, "open");
                e.1 += count(&d, "severe");
            }
        }
    }

    let collection = repo_objects.collection();
    let mut changed = 0;
    for id in &repo_ids {
        let (open, live) = secrets.get(id).copied().unwrap_or_default();
        let (vopen, severe) = vulns.get(id).copied().unwrap_or_default();
        let r = collection
            .update_one(
                doc! {"_id": id},
                doc! {"$set": {
                    "open_secrets": open,
                    "live_secrets": live,
                    "open_vulnerabilities": vopen,
                    "severe_vulnerabilities": severe,
                }},
            )
            .await?;
        changed += r.modified_count;
    }
    if changed > 0 {
        repo_objects.bump_cache().await;
    }
    Ok(repo_ids.len() as u64)
}

/// Refresh after a change; a failure is logged, never returned (the change
/// itself succeeded).
pub async fn refresh_quietly(app: &App, repos: Vec<ObjectId>) {
    if let Err(e) = refresh(app, Some(repos)).await {
        tracing::warn!(error = %format!("{e:#}"), "refreshing repository counts failed");
    }
}

/// The repositories of these secret scan results or vulnerabilities.
pub async fn repos_of(app: &App, model: &str, ids: &[ObjectId]) -> Vec<ObjectId> {
    let Ok(objects) = app.objects(model) else {
        return vec![];
    };
    let docs = objects
        .all(doc! {"_id": {"$in": ids.iter().map(|i| Bson::ObjectId(*i)).collect::<Vec<_>>()}})
        .await
        .unwrap_or_default();
    if model == SECRET_SCAN_RESULT {
        return docs
            .iter()
            .filter_map(|d| d.get_object_id("repo_id").ok())
            .collect();
    }
    let asset_ids: Vec<Bson> = docs
        .iter()
        .filter_map(|d| d.get_object_id("asset_id").ok())
        .map(Bson::ObjectId)
        .collect();
    match app.objects(ASSET) {
        Ok(assets) => assets
            .all(doc! {"_id": {"$in": asset_ids}})
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|a| a.get_object_id("repo_id").ok())
            .collect(),
        Err(_) => vec![],
    }
}
