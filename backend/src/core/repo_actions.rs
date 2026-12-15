//! What the admin offers on repositories and owners: bulk actions (scan,
//! import GitHub alerts, recount) and links from an object's page to its
//! findings.

use anyhow::Result;
use mongodb::bson::{Bson, Document, doc};
use serde_json::{Value, json};

use super::repo_stats;
use super::sources::{FETCH_CODE_SCANNING, FETCH_SECRET_SCANNING};
use super::tasks::{FETCH_DEPENDABOT, SCAN_REPO};
use crate::framework::App;
use crate::framework::orm::meta::{ActionRequest, AdminAction};
use crate::framework::tasks::Kwargs;

async fn queue(app: &App, task: &str, kwargs: Value) -> Result<String> {
    let kw: Kwargs = kwargs.as_object().cloned().unwrap_or_default();
    let bound = app.tasks.bind(task, &[], &kw).map_err(anyhow::Error::msg)?;
    app.queue.enqueue(task, bound).await
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

async fn scan(r: ActionRequest) -> Result<String> {
    for id in &r.ids {
        queue(&r.app, SCAN_REPO, json!({"repo_pk": id.to_hex()})).await?;
    }
    Ok(format!(
        "Secret scans of {} queued; see Tasks for progress.",
        plural(r.ids.len(), "repository", "repositories")
    ))
}

async fn import_alerts(r: ActionRequest) -> Result<String> {
    let ids: Vec<Bson> = r.ids.iter().map(|i| Bson::ObjectId(*i)).collect();
    let assets = r
        .app
        .objects(super::models::ASSET)?
        .all(doc! {"repo_id": {"$in": ids}})
        .await?;
    let mut n = 0;
    for id in &r.ids {
        queue(
            &r.app,
            FETCH_SECRET_SCANNING,
            json!({"repo_pk": id.to_hex()}),
        )
        .await?;
        n += 1;
    }
    for a in &assets {
        let pk = a.get_object_id("_id")?.to_hex();
        queue(&r.app, FETCH_DEPENDABOT, json!({"asset_pk": &pk})).await?;
        queue(&r.app, FETCH_CODE_SCANNING, json!({"asset_pk": &pk})).await?;
        n += 2;
    }
    Ok(format!(
        "{} queued for {}.",
        plural(n, "GitHub alert import", "GitHub alert imports"),
        plural(r.ids.len(), "repository", "repositories")
    ))
}

async fn recount(r: ActionRequest) -> Result<String> {
    let n = repo_stats::refresh(&r.app, Some(r.ids.clone())).await?;
    Ok(format!(
        "Finding counts of {} refreshed.",
        plural(n as usize, "repository", "repositories")
    ))
}

/// Bulk actions of the repositories' change list.
pub fn actions() -> Vec<AdminAction> {
    vec![
        AdminAction::new("scan", "Scan selected repositories for secrets", scan),
        AdminAction::new(
            "import_alerts",
            "Import GitHub alerts for selected repositories",
            import_alerts,
        ),
        AdminAction::new(
            "recount",
            "Refresh finding counts of selected repositories",
            recount,
        ),
    ]
}

fn int(d: &Document, k: &str) -> i64 {
    match d.get(k) {
        Some(Bson::Int32(v)) => *v as i64,
        Some(Bson::Int64(v)) => *v,
        _ => 0,
    }
}

/// From a repository's page to its findings and to GitHub.
pub fn repo_links(d: &Document) -> Vec<(String, String)> {
    let Ok(id) = d.get_object_id("_id") else {
        return vec![];
    };
    let id = id.to_hex();
    let mut links = vec![
        (
            "Security overview".to_string(),
            format!("{}?repo={id}", super::dashboard::URL),
        ),
        (
            format!("Open secrets ({})", int(d, "open_secrets")),
            format!(
                "/admin/core/secretscanresult/?repo={id}&is_rotated=false&is_false_positive=false"
            ),
        ),
        (
            format!("Open vulnerabilities ({})", int(d, "open_vulnerabilities")),
            format!("/admin/core/vulnerability/?asset__repo={id}&state=open"),
        ),
    ];
    if let Ok(url) = d.get_str("https_url")
        && url.starts_with("https://")
    {
        links.push((
            "View on GitHub".into(),
            url.trim_end_matches(".git").to_string(),
        ));
    }
    links
}

/// From an owner's page to its repositories.
pub fn owner_links(d: &Document) -> Vec<(String, String)> {
    match d.get_object_id("_id") {
        Ok(id) => vec![(
            "Repositories".into(),
            format!("/admin/core/repo/?owner={}", id.to_hex()),
        )],
        Err(_) => vec![],
    }
}
