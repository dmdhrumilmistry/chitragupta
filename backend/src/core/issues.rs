//! GitHub issues for findings: "Open GitHub issues for selected" puts a
//! finding where its repository's developers already work, and
//! `close_resolved_issues` closes the issue once the finding is closed
//! here (rotated, fixed, dismissed, ...).
//!
//! Issues are opened only in private repositories: in a public one an
//! issue would advertise a leaked secret or an unfixed weakness to anyone.
//! An issue never quotes a secret.

use anyhow::{Context, Result};
use mongodb::bson::{Document, doc, oid::ObjectId};
use reqwest::Method;
use serde_json::{Value, json};

use super::models::{ASSET, REPO, REPO_OWNER, SECRET_SCAN_RESULT};
use super::services;
use super::sla::ACTIVE_VULN_STATES;
use crate::framework::App;
use crate::framework::orm::meta::{ActionRequest, AdminAction};
use crate::framework::tasks::TaskRegistry;

pub const CLOSE_RESOLVED_ISSUES: &str = "close_resolved_issues";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        CLOSE_RESOLVED_ISSUES,
        "Close the GitHub issues of findings that have been closed (rotated, fixed, dismissed, ...).",
        vec![],
        |app, _| async move { close_resolved_issues(&app).await },
    );
}

/// The bulk action that opens issues, for secrets or vulnerabilities.
pub fn action(model: &'static str) -> AdminAction {
    AdminAction::new(
        "open_issue",
        "Open GitHub issues for selected",
        move |r| async move { open_issues(&r, model).await },
    )
    .permission("change")
}

/// The repository a finding belongs to (a vulnerability through its asset).
async fn repo_of(app: &App, model: &str, d: &Document) -> Option<Document> {
    let repo_id = if model == SECRET_SCAN_RESULT {
        d.get_object_id("repo_id").ok()?
    } else {
        let asset = app
            .objects(ASSET)
            .ok()?
            .get(d.get_object_id("asset_id").ok()?)
            .await
            .ok()??;
        asset.get_object_id("repo_id").ok()?
    };
    app.objects(REPO).ok()?.get(repo_id).await.ok()?
}

/// `owner/name` of a GitHub repository.
async fn full_name(app: &App, repo: &Document) -> Option<String> {
    if !matches!(repo.get_str("platform"), Ok("github") | Err(_)) {
        return None;
    }
    let owner = app
        .objects(REPO_OWNER)
        .ok()?
        .get(repo.get_object_id("owner_id").ok()?)
        .await
        .ok()??;
    let (o, n) = (owner.get_str("name").ok()?, repo.get_str("name").ok()?);
    let safe = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
    };
    (safe(o) && safe(n)).then(|| format!("{o}/{n}"))
}

/// Inline code that cannot be broken out of.
fn code(s: &str) -> String {
    format!("`{}`", s.replace('`', "'"))
}

fn day(d: &Document, k: &str) -> Option<String> {
    d.get_datetime(k)
        .ok()
        .map(|d| d.to_chrono().format("%Y-%m-%d").to_string())
}

fn change_url(app: &App, model: &str, id: ObjectId) -> Option<String> {
    let site = app.settings.alerts.site_url.as_ref()?;
    let m = app.model(model).ok()?;
    Some(format!(
        "{}/admin/{}/{}/{}/change/",
        site.trim_end_matches('/'),
        m.app_label,
        m.model_name,
        id.to_hex()
    ))
}

/// The issue's title and body. Nothing in it is the secret.
pub fn issue_text(model: &str, d: &Document, link: Option<&str>) -> (String, String) {
    let mut lines = vec![];
    let title;
    if model == SECRET_SCAN_RESULT {
        let kind = d.get_str("secret_type").unwrap_or("secret");
        let live = d.get_bool("is_verified").unwrap_or(false);
        let path = d.get_str("file_path").unwrap_or_default();
        let at = match d
            .get_i64("file_line")
            .ok()
            .or(d.get_i32("file_line").ok().map(i64::from))
        {
            Some(l) => format!("{path}:{l}"),
            None => path.to_string(),
        };
        title = format!("Leaked {kind} secret in {path}");
        lines.push(format!(
            "A {} secret was found in this repository{}.",
            code(kind),
            if live {
                " and **its platform accepts it: it is live**"
            } else {
                ""
            }
        ));
        lines.push(String::new());
        let loc = match d.get_str("link") {
            Ok(l) if l.starts_with("https://") => format!("[{}]({l})", code(&at)),
            _ => code(&at),
        };
        lines.push(format!("- **Location**: {loc}"));
        if let Ok(c) = d.get_str("commit_sha")
            && !c.is_empty()
        {
            lines.push(format!("- **Commit**: {}", code(c)));
        }
    } else {
        let t = d.get_str("title").unwrap_or("Vulnerability");
        title = t.chars().take(200).collect();
        lines.push(format!(
            "{} reported a vulnerability in this repository.",
            code(d.get_str("source").unwrap_or("A scanner"))
        ));
        lines.push(String::new());
        if let Ok(p) = d.get_str("package_name")
            && !p.is_empty()
        {
            let mut pkg = format!("- **Package**: {}", code(p));
            if let Ok(v) = d.get_str("affected_version")
                && !v.is_empty()
            {
                pkg.push_str(&format!(" {}", code(v)));
            }
            if let Ok(v) = d.get_str("fixed_version")
                && !v.is_empty()
            {
                pkg.push_str(&format!(", fixed in {}", code(v)));
            }
            lines.push(pkg);
        }
        if let Ok(p) = d.get_str("file_path")
            && !p.is_empty()
        {
            let at = match d
                .get_i64("line_number")
                .ok()
                .or(d.get_i32("line_number").ok().map(i64::from))
            {
                Some(l) => format!("{p}:{l}"),
                None => p.to_string(),
            };
            lines.push(format!("- **Location**: {}", code(&at)));
        }
        if let Ok(g) = d.get_str("ghsa_id")
            && !g.is_empty()
            && g.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            lines.push(format!(
                "- **Advisory**: [{g}](https://github.com/advisories/{g})"
            ));
        }
    }
    if let Ok(s) = d.get_str("severity")
        && !s.is_empty()
    {
        lines.push(format!("- **Severity**: {s}"));
    }
    if let Some(due) = day(d, "due_at") {
        lines.push(format!("- **Due**: {due}"));
    }
    if let Some(found) = day(d, "created_at") {
        lines.push(format!("- **Found**: {found}"));
    }
    lines.push(String::new());
    if model == SECRET_SCAN_RESULT {
        lines.push(
            "Revoke or rotate the secret with its platform first, then remove it from the code. \
             Deleting the line is not enough: the secret stays in the history."
                .into(),
        );
        lines.push(String::new());
    }
    if let Some(l) = link {
        lines.push(format!("[Open in Chitragupta]({l})"));
        lines.push(String::new());
    }
    lines.push(
        "<sub>Opened by Chitragupta, which closes this issue when the finding is closed. \
         It never includes a secret's value.</sub>"
            .into(),
    );
    (title, lines.join("\n"))
}

fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

async fn open_issues(r: &ActionRequest, model: &str) -> Result<String> {
    let gh = services::github(&r.app).await?;
    let objects = r.app.objects(model)?;
    let docs = objects
        .find(doc! {"_id": {"$in": r.ids.clone()}}, Default::default())
        .await?;
    let meta = r.app.model(model)?;
    let labels = r.app.settings.issue_labels.clone();
    let (mut opened, mut had, mut public, mut skipped, mut failed) = (0u64, 0u64, 0u64, 0u64, 0u64);
    for d in &docs {
        let Ok(id) = d.get_object_id("_id") else {
            continue;
        };
        if d.get_str("issue_url").is_ok_and(|u| !u.is_empty()) {
            had += 1;
            continue;
        }
        let Some(repo) = repo_of(&r.app, model, d).await else {
            skipped += 1;
            continue;
        };
        if !repo.get_bool("is_private").unwrap_or(false) {
            public += 1;
            continue;
        }
        let Some(name) = full_name(&r.app, &repo).await else {
            skipped += 1;
            continue;
        };
        let link = change_url(&r.app, model, id);
        let (title, body) = issue_text(model, d, link.as_deref());
        let res = gh
            .send_json(
                Method::POST,
                &format!("/repos/{name}/issues"),
                &json!({"title": title, "body": body, "labels": labels}),
            )
            .await;
        match res {
            Ok(v) => match v["html_url"].as_str() {
                Some(url) => {
                    objects
                        .update(id, doc! {"issue_url": url, "issue_closed": false})
                        .await?;
                    crate::framework::audit::record(
                        &r.app,
                        &r.username,
                        &meta,
                        Some((id, meta.str_of(d))),
                        "open_issue",
                        "Opened a GitHub issue.",
                    )
                    .await;
                    opened += 1;
                }
                None => failed += 1,
            },
            Err(e) => {
                tracing::warn!(%id, error = format!("{e:#}"), "opening a GitHub issue failed");
                failed += 1;
            }
        }
    }
    let mut parts = vec![format!("{} opened", plural(opened, "issue", "issues"))];
    if had > 0 {
        parts.push(format!("{had} already had one"));
    }
    if public > 0 {
        parts.push(format!(
            "{public} skipped: public repository (an issue would make the finding public)"
        ));
    }
    if skipped > 0 {
        parts.push(format!("{skipped} skipped: not in a GitHub repository"));
    }
    if failed > 0 {
        parts.push(format!("{failed} failed (see the logs)"));
    }
    Ok(format!("{}.", parts.join(", ")))
}

/// Closed findings whose issue is still open.
fn resolved_with_open_issue(model: &str) -> Document {
    let closed = if model == SECRET_SCAN_RESULT {
        doc! {"$or": [{"is_rotated": true}, {"is_false_positive": true}]}
    } else {
        doc! {"state": {"$exists": true, "$nin": ACTIVE_VULN_STATES}}
    };
    doc! {"$and": [
        {"issue_url": {"$type": "string"}},
        {"issue_closed": {"$ne": true}},
        closed,
    ]}
}

/// `owner/name` and number of an issue from its URL.
pub fn issue_ref(url: &str) -> Option<(String, u64)> {
    let path = url.split("://").nth(1)?.split_once('/')?.1;
    let parts: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    match parts.as_slice() {
        [owner, repo, "issues", n] => Some((format!("{owner}/{repo}"), n.parse().ok()?)),
        _ => None,
    }
}

fn why_closed(model: &str, d: &Document) -> String {
    if model == SECRET_SCAN_RESULT {
        if d.get_bool("is_false_positive").unwrap_or(false) {
            "marked as a false positive".into()
        } else {
            "the secret was rotated".into()
        }
    } else {
        format!(
            "marked as {}",
            d.get_str("state").unwrap_or("closed").replace('_', " ")
        )
    }
}

pub async fn close_resolved_issues(app: &App) -> Result<Value> {
    let mut closed = 0u64;
    let mut failed = 0u64;
    let mut gh = None;
    for model in [SECRET_SCAN_RESULT, super::models::VULNERABILITY] {
        let objects = app.objects(model)?;
        for d in objects.all(resolved_with_open_issue(model)).await? {
            let id = d.get_object_id("_id")?;
            let Some((repo, number)) = d.get_str("issue_url").ok().and_then(issue_ref) else {
                objects.update(id, doc! {"issue_closed": true}).await?;
                continue;
            };
            if gh.is_none() {
                gh = Some(services::github(app).await?);
            }
            let gh = gh.as_ref().context("GitHub client")?;
            let comment = format!("Closed in Chitragupta: {}.", why_closed(model, &d));
            let done = if model == SECRET_SCAN_RESULT {
                !d.get_bool("is_false_positive").unwrap_or(false)
            } else {
                d.get_str("state") == Ok("fixed")
            };
            let reason = if done { "completed" } else { "not_planned" };
            let res = async {
                gh.send_json(
                    Method::POST,
                    &format!("/repos/{repo}/issues/{number}/comments"),
                    &json!({"body": comment}),
                )
                .await?;
                gh.send_json(
                    Method::PATCH,
                    &format!("/repos/{repo}/issues/{number}"),
                    &json!({"state": "closed", "state_reason": reason}),
                )
                .await
            }
            .await;
            match res {
                Ok(_) => {
                    objects.update(id, doc! {"issue_closed": true}).await?;
                    closed += 1;
                }
                Err(e) => {
                    tracing::warn!(%id, error = format!("{e:#}"), "closing a GitHub issue failed");
                    failed += 1;
                }
            }
        }
    }
    Ok(json!({"ok": failed == 0, "closed": closed, "failed": failed}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_refs() {
        assert_eq!(
            issue_ref("https://github.com/acme/api/issues/12"),
            Some(("acme/api".into(), 12))
        );
        assert_eq!(
            issue_ref("https://ghe.example.com/acme/api/issues/3/"),
            Some(("acme/api".into(), 3))
        );
        assert_eq!(issue_ref("https://github.com/acme/api/pull/12"), None);
        assert_eq!(issue_ref("nonsense"), None);
    }

    #[test]
    fn secret_issues_never_quote_the_secret() {
        let value = format!("cgtest_{}", std::process::id());
        let d = doc! {
            "secret_type": "aws-access-key", "is_verified": true, "file_path": "src/`x`.env",
            "file_line": 3i64, "secret_value": &value, "secret_parts": {"key": &value},
            "severity": "critical", "link": "https://github.com/acme/api/blob/abc/src/x.env#L3",
        };
        let (title, body) = issue_text(SECRET_SCAN_RESULT, &d, Some("https://cg.example.com/x"));
        assert!(!title.contains(&value) && !body.contains(&value));
        assert_eq!(title, "Leaked aws-access-key secret in src/`x`.env");
        assert!(body.contains("it is live"), "{body}");
        assert!(body.contains("`src/'x'.env:3`"), "{body}");
        assert!(body.contains("[Open in Chitragupta](https://cg.example.com/x)"));
        assert!(body.contains("- **Severity**: critical"));
    }

    #[test]
    fn vulnerability_issues() {
        let d = doc! {
            "title": "Prototype pollution in lodash", "source": "dependabot",
            "package_name": "lodash", "affected_version": "< 4.17.21", "fixed_version": "4.17.21",
            "ghsa_id": "GHSA-35jh-r3h4-6jhm", "severity": "high", "state": "open",
        };
        let (title, body) = issue_text(super::super::models::VULNERABILITY, &d, None);
        assert_eq!(title, "Prototype pollution in lodash");
        assert!(
            body.contains("- **Package**: `lodash` `< 4.17.21`, fixed in `4.17.21`"),
            "{body}"
        );
        assert!(body.contains("(https://github.com/advisories/GHSA-35jh-r3h4-6jhm)"));
        assert!(!body.contains("Open in Chitragupta"));
    }
}
