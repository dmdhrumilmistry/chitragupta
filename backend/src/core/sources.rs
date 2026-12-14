//! Findings GitHub already has: code scanning alerts (CodeQL and other
//! tools) become vulnerabilities, secret scanning alerts become secret scan
//! results (`source = "github"`). Both need GitHub Advanced Security or a
//! public repository; repositories without it are skipped.

use anyhow::{Context, Result};
use mongodb::bson::{self, Document, doc};
use serde_json::{Value, json};

use super::alerts::{self, Alert, Kind};
use super::models::{
    ASSET, Asset, REPO, REPO_OWNER, Repo, RepoOwner, SECRET_SCAN_RESULT, VULNERABILITY,
};
use super::services;
use super::tasks::{TRIAGE_STATES, not_found, oid, parse_date, str_at};
use crate::framework::App;
use crate::framework::orm::value::now;
use crate::framework::orm::{Model, Objects};
use crate::framework::tasks::{Kwargs, KwargsExt, Param, TaskRegistry};

pub const FETCH_CODE_SCANNING: &str = "fetch_code_scanning_alerts";
pub const SYNC_CODE_SCANNING: &str = "sync_code_scanning_alerts";
pub const FETCH_SECRET_SCANNING: &str = "fetch_secret_scanning_alerts";
pub const SYNC_SECRET_SCANNING: &str = "sync_secret_scanning_alerts";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        FETCH_CODE_SCANNING,
        "Import the code scanning (CodeQL, ...) alerts of a repository asset as vulnerabilities.",
        vec![Param::required("asset_pk", "Asset id")],
        fetch_code_scanning_alerts,
    );
    t.register(
        SYNC_CODE_SCANNING,
        "Queue a code scanning import for the repository assets of organizations (or of users).",
        vec![Param::optional(
            "organization_only",
            json!(true),
            "true: organizations' repositories; false: users'",
        )],
        |app, kw| async move { sync_assets(app, kw, FETCH_CODE_SCANNING).await },
    );
    t.register(
        FETCH_SECRET_SCANNING,
        "Import the GitHub secret scanning alerts of a repository as secret scan results.",
        vec![Param::required("repo_pk", "Repo id")],
        fetch_secret_scanning_alerts,
    );
    t.register(
        SYNC_SECRET_SCANNING,
        "Queue a secret scanning import for the repositories of organizations (or of users).",
        vec![Param::optional(
            "organization_only",
            json!(true),
            "true: organizations' repositories; false: users'",
        )],
        sync_secret_scanning,
    );
}

/// A GitHub repository, its owner and (when known) its asset.
pub struct RepoCtx {
    pub asset: Option<Asset>,
    pub repo: Repo,
    pub owner: RepoOwner,
}

impl RepoCtx {
    pub fn full_name(&self) -> String {
        format!("{}/{}", self.owner.name, self.repo.name)
    }

    async fn of_repo(app: &App, repo: Repo, asset: Option<Asset>) -> Result<Result<Self, Value>> {
        if repo.platform != "github" {
            return Ok(Err(json!({"ok": false, "reason": "not_github"})));
        }
        let Some(owner) = RepoOwner::objects(app).get(repo.owner_id).await? else {
            return Ok(Err(json!({"ok": false, "reason": "no_owner"})));
        };
        Ok(Ok(Self { asset, repo, owner }))
    }

    /// From `asset_pk`; `Err` holds the task result to return.
    pub async fn from_asset(app: &App, kw: &Kwargs) -> Result<Result<Self, Value>> {
        let Some(id) = oid(kw, "asset_pk")? else {
            return Ok(Err(not_found("asset_not_found")));
        };
        let Some(asset) = Asset::objects(app).get(id).await? else {
            return Ok(Err(not_found("asset_not_found")));
        };
        let Some(repo_id) = asset.repo_id else {
            return Ok(Err(json!({"ok": false, "reason": "no_repo"})));
        };
        let Some(repo) = Repo::objects(app).get(repo_id).await? else {
            return Ok(Err(json!({"ok": false, "reason": "no_repo"})));
        };
        Self::of_repo(app, repo, Some(asset)).await
    }

    /// From `repo_pk`.
    pub async fn from_repo(app: &App, kw: &Kwargs) -> Result<Result<Self, Value>> {
        let Some(id) = oid(kw, "repo_pk")? else {
            return Ok(Err(not_found("repo_not_found")));
        };
        let Some(repo) = Repo::objects(app).get(id).await? else {
            return Ok(Err(not_found("repo_not_found")));
        };
        Self::of_repo(app, repo, None).await
    }
}

/// The task result for a feature GitHub does not offer on the repository
/// (not enabled, no Advanced Security, no access), or `None`.
pub fn unavailable(e: &anyhow::Error) -> Option<Value> {
    e.downcast_ref::<super::github::ApiError>()
        .filter(|a| matches!(a.status, 403 | 404))
        .map(|_| json!({"ok": false, "reason": "alerts_unavailable", "error": e.to_string()}))
}

/// Save a vulnerability; a triage state set by a person survives the
/// source still reporting the finding as open. Returns whether it is new.
pub async fn upsert_vulnerability(
    vulns: &Objects,
    lookup: Document,
    mut cols: Document,
) -> Result<bool> {
    if let Some(cur) = vulns.find_one(lookup.clone()).await?
        && TRIAGE_STATES.contains(&cur.get_str("state").unwrap_or(""))
        && cols.get_str("state") == Ok("open")
    {
        cols.remove("state");
    }
    Ok(vulns.update_or_create(lookup, cols).await?.1)
}

/// The alert announcing a new vulnerability.
pub fn vulnerability_alert(ctx: &RepoCtx, source: &str, cols: &Document) -> Alert {
    let location = match (cols.get_str("package_name"), cols.get_str("file_path")) {
        (Ok(p), _) => Some(p.to_string()),
        (_, Ok(f)) => Some(match cols.get_i64("line_number") {
            Ok(l) => format!("{f}:{l}"),
            Err(_) => f.to_string(),
        }),
        _ => None,
    };
    Alert {
        kind: Kind::Vulnerability,
        severity: cols.get_str("severity").unwrap_or("unknown").to_string(),
        title: cols.get_str("title").unwrap_or("").to_string(),
        repository: ctx.full_name(),
        location,
        link: cols
            .get_document("raw_data")
            .ok()
            .and_then(|r| r.get_str("html_url").ok())
            .map(str::to_string),
        source: source.to_string(),
        live: None,
    }
}

fn code_scanning_severity(alert: &Value) -> &'static str {
    let rule = &alert["rule"];
    match rule["security_severity_level"].as_str() {
        Some("critical") => "critical",
        Some("high") => "high",
        Some("medium") => "medium",
        Some("low") => "low",
        _ => match rule["severity"].as_str() {
            Some("error") => "high",
            Some("warning") => "medium",
            Some("note") => "low",
            _ => "unknown",
        },
    }
}

fn code_scanning_state(alert: &Value) -> &'static str {
    match alert["state"].as_str() {
        Some("fixed") => "fixed",
        Some("dismissed") => match alert["dismissed_reason"].as_str() {
            Some("false positive") => "false_positive",
            Some("won't fix") => "accepted_risk",
            _ => "dismissed",
        },
        _ => "open",
    }
}

/// `external/cwe/cwe-079` → `CWE-79`.
fn cwe_of(tag: &str) -> Option<String> {
    let n = tag.strip_prefix("external/cwe/cwe-")?;
    let n: u32 = n.parse().ok()?;
    Some(format!("CWE-{n}"))
}

/// The columns of a `Vulnerability` for a code scanning alert.
pub fn code_scanning_columns(alert: &Value) -> Result<Document> {
    let rule = &alert["rule"];
    let inst = &alert["most_recent_instance"];
    let title: String = rule["description"]
        .as_str()
        .or_else(|| rule["name"].as_str())
        .or_else(|| rule["id"].as_str())
        .unwrap_or("")
        .chars()
        .take(500)
        .collect();
    let description = [
        inst.pointer("/message/text").and_then(Value::as_str),
        rule["full_description"].as_str(),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.is_empty())
    .collect::<Vec<_>>()
    .join("\n\n");
    let cwe_ids: Vec<Value> = rule["tags"]
        .as_array()
        .map(|t| {
            t.iter()
                .filter_map(|t| t.as_str().and_then(cwe_of))
                .map(|id| json!({"id": id, "name": null}))
                .collect()
        })
        .unwrap_or_default();
    let references: Vec<Value> = alert["html_url"]
        .as_str()
        .map(|u| json!(u))
        .into_iter()
        .collect();
    Ok(doc! {
        "title": title,
        "description": (!description.is_empty()).then_some(description),
        "severity": code_scanning_severity(alert),
        "state": code_scanning_state(alert),
        "file_path": str_at(inst, "/location/path"),
        "line_number": inst.pointer("/location/start_line").and_then(Value::as_i64),
        "cwe_ids": bson::to_bson(&cwe_ids)?,
        "references": bson::to_bson(&references)?,
        "raw_data": bson::to_bson(alert)?,
        "last_seen_at": now(),
    })
}

async fn fetch_code_scanning_alerts(app: App, kw: Kwargs) -> Result<Value> {
    let ctx = match RepoCtx::from_asset(&app, &kw).await? {
        Ok(c) => c,
        Err(v) => return Ok(v),
    };
    let asset = ctx.asset.as_ref().expect("from an asset");
    let gh = services::github(&app).await?;
    let alerts = match gh
        .code_scanning_alerts(&ctx.owner.name, &ctx.repo.name)
        .await
    {
        Ok(a) => a,
        Err(e) => return unavailable(&e).ok_or(e),
    };
    let vulns = app.objects(VULNERABILITY)?;
    let (mut created, mut existing, mut errors) = (0, 0, 0);
    let mut new = Vec::new();
    for alert in &alerts {
        let res = async {
            let number = alert["number"].as_u64().context("alert without a number")?;
            let tool = alert
                .pointer("/tool/name")
                .and_then(Value::as_str)
                .unwrap_or("code-scanning")
                .to_ascii_lowercase();
            let external_id = format!(
                "{}:{}#code-scanning/{number}",
                ctx.repo.platform,
                ctx.full_name()
            );
            let lookup = doc! {"asset_id": asset.id, "source": &tool, "external_id": external_id};
            let cols = code_scanning_columns(alert)?;
            let is_new = upsert_vulnerability(&vulns, lookup, cols.clone()).await?;
            if is_new && cols.get_str("state") == Ok("open") {
                new.push(vulnerability_alert(&ctx, &tool, &cols));
            }
            Ok::<_, anyhow::Error>(is_new)
        }
        .await;
        match res {
            Ok(true) => created += 1,
            Ok(false) => existing += 1,
            Err(e) => {
                errors += 1;
                tracing::error!(repo = %ctx.full_name(), error = %e, "saving a code scanning alert failed");
            }
        }
    }
    super::repo_stats::refresh_quietly(&app, vec![ctx.repo.id]).await;
    let alerted = alerts::notify(&app, new).await;
    Ok(json!({
        "ok": true,
        "created_vulns_count": created,
        "existing_vulns_count": existing,
        "errors_count": errors,
        "alerts_sent": alerted,
    }))
}

/// The columns of a `SecretScanResult` for a secret scanning alert and its
/// first location (`None`: keep what is stored).
pub fn secret_scanning_columns(alert: &Value, location: Option<&Value>) -> Result<Document> {
    let secret = alert["secret"].as_str().unwrap_or("");
    let validity = alert["validity"].as_str().unwrap_or("unknown");
    let mut info = alert.clone();
    if let Some(o) = info.as_object_mut() {
        o.insert("secret".into(), json!(kubera::finding::redact(secret)));
    }
    let mut d = doc! {
        "secret_type": alert["secret_type"].as_str().unwrap_or("unknown"),
        "secret_value": secret,
        "is_verified": validity == "active",
        "verification_status": match validity {
            "active" => "verified",
            "inactive" => "invalid",
            _ => "unknown",
        },
        "severity": "high",
        "link": alert["html_url"].as_str(),
        "additional_info": bson::to_bson(&info)?,
    };
    if let Some(loc) = location {
        let det = &loc["details"];
        d.insert("file_path", det["path"].as_str().unwrap_or(""));
        if let Some(l) = det["start_line"].as_i64() {
            d.insert("file_line", l);
        }
        if let Some(c) = det["commit_sha"].as_str() {
            d.insert("commit_sha", c);
        }
        if let Some(u) = det["blob_url"].as_str() {
            d.insert("link", u);
        }
    }
    // Resolutions on GitHub close the finding here too (never reopen it).
    match alert["resolution"].as_str() {
        Some("revoked") => {
            d.insert("is_rotated", true);
            d.insert(
                "rotated_at",
                alert["resolved_at"]
                    .as_str()
                    .and_then(parse_date)
                    .unwrap_or_else(bson::DateTime::now),
            );
        }
        Some("false_positive") | Some("used_in_tests") => {
            d.insert("is_false_positive", true);
        }
        _ => {}
    }
    Ok(d)
}

async fn fetch_secret_scanning_alerts(app: App, kw: Kwargs) -> Result<Value> {
    let ctx = match RepoCtx::from_repo(&app, &kw).await? {
        Ok(c) => c,
        Err(v) => return Ok(v),
    };
    let gh = services::github(&app).await?;
    let alerts = match gh
        .secret_scanning_alerts(&ctx.owner.name, &ctx.repo.name)
        .await
    {
        Ok(a) => a,
        Err(e) => return unavailable(&e).ok_or(e),
    };
    let results = app.objects(SECRET_SCAN_RESULT)?;
    let rules = super::ignore::Rules::load(&app).await;
    let mut ignored = 0;
    let (mut created, mut existing, mut errors) = (0, 0, 0);
    let mut new = Vec::new();
    for alert in &alerts {
        let res = async {
            let number = alert["number"].as_u64().context("alert without a number")?;
            let lookup = doc! {
                "repo_id": ctx.repo.id,
                "source": "github",
                "fingerprint": format!("github-secret-scanning:{number}"),
            };
            // Where the secret is: asked once, for new alerts.
            let known = results.find_one(lookup.clone()).await?.is_some();
            let location = if known {
                None
            } else {
                gh.secret_scanning_location(&ctx.owner.name, &ctx.repo.name, number)
                    .await
                    .unwrap_or_else(|e| {
                        tracing::warn!(error = %e, number, "secret scanning location");
                        None
                    })
            };
            let mut cols = secret_scanning_columns(alert, location.as_ref())?;
            if !known && !cols.contains_key("file_path") {
                cols.insert("file_path", "");
            }
            let (saved, is_new) = results.update_or_create(lookup, cols.clone()).await?;
            let rule = if is_new {
                rules.matching_doc(&saved)
            } else {
                None
            };
            if let Some(rule) = rule {
                super::ignore::close(&app, rule, &[saved.get_object_id("_id")?]).await?;
                ignored += 1;
            }
            if is_new && rule.is_none() && alert["state"] == "open" {
                new.push(Alert {
                    kind: Kind::Secret,
                    severity: "high".into(),
                    title: alert["secret_type_display_name"]
                        .as_str()
                        .or_else(|| alert["secret_type"].as_str())
                        .unwrap_or("secret")
                        .to_string(),
                    repository: ctx.full_name(),
                    location: cols
                        .get_str("file_path")
                        .ok()
                        .filter(|p| !p.is_empty())
                        .map(|p| match cols.get_i64("file_line") {
                            Ok(l) => format!("{p}:{l}"),
                            Err(_) => p.to_string(),
                        }),
                    link: alert["html_url"].as_str().map(str::to_string),
                    source: "github-secret-scanning".into(),
                    live: Some(cols.get_bool("is_verified").unwrap_or(false)),
                });
            }
            Ok::<_, anyhow::Error>(is_new)
        }
        .await;
        match res {
            Ok(true) => created += 1,
            Ok(false) => existing += 1,
            Err(e) => {
                errors += 1;
                tracing::error!(repo = %ctx.full_name(), error = %e, "saving a secret scanning alert failed");
            }
        }
    }
    super::repo_stats::refresh_quietly(&app, vec![ctx.repo.id]).await;
    let alerted = alerts::notify(&app, new).await;
    Ok(json!({
        "ok": true,
        "created": created,
        "existing": existing,
        "ignored": ignored,
        "errors": errors,
        "alerts_sent": alerted,
    }))
}

/// Ids of the GitHub repositories of organizations (or of users).
pub async fn github_repo_ids(app: &App, organizations: bool) -> Result<Vec<bson::Bson>> {
    let owners = app
        .objects(REPO_OWNER)?
        .ids(doc! {"is_organization": organizations})
        .await?;
    Ok(app
        .objects(REPO)?
        .ids(doc! {"owner_id": {"$in": owners}, "platform": "github"})
        .await?)
}

/// Queue `task(asset_pk)` for the repository assets of organizations (or users).
pub async fn sync_assets(app: App, kw: Kwargs, task: &str) -> Result<Value> {
    let repos = github_repo_ids(&app, kw.bool_arg("organization_only")?).await?;
    let assets = app
        .objects(ASSET)?
        .ids(doc! {"repo_id": {"$in": repos}})
        .await?;
    for id in &assets {
        let id = id.as_object_id().context("asset id")?.to_hex();
        app.delay(task, json!({"asset_pk": id})).await?;
    }
    Ok(json!({"ok": true, "total_repos_triggered": assets.len()}))
}

async fn sync_secret_scanning(app: App, kw: Kwargs) -> Result<Value> {
    let repos = github_repo_ids(&app, kw.bool_arg("organization_only")?).await?;
    for id in &repos {
        let id = id.as_object_id().context("repo id")?.to_hex();
        app.delay(FETCH_SECRET_SCANNING, json!({"repo_pk": id}))
            .await?;
    }
    Ok(json!({"ok": true, "total_repos_triggered": repos.len()}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_scanning_mapping() {
        let alert = json!({
            "number": 3, "state": "dismissed", "dismissed_reason": "won't fix",
            "html_url": "https://github.com/acme/api/security/code-scanning/3",
            "rule": {"id": "js/xss", "severity": "error", "security_severity_level": "medium",
                     "description": "Cross-site scripting", "full_description": "Long text",
                     "tags": ["security", "external/cwe/cwe-079", "external/cwe/cwe-116"]},
            "tool": {"name": "CodeQL"},
            "most_recent_instance": {"location": {"path": "src/app.js", "start_line": 12},
                                     "message": {"text": "User input flows here."}}
        });
        let d = code_scanning_columns(&alert).unwrap();
        assert_eq!(d.get_str("title").unwrap(), "Cross-site scripting");
        assert_eq!(d.get_str("severity").unwrap(), "medium");
        assert_eq!(d.get_str("state").unwrap(), "accepted_risk");
        assert_eq!(d.get_str("file_path").unwrap(), "src/app.js");
        assert_eq!(d.get_i64("line_number").unwrap(), 12);
        assert_eq!(
            d.get_str("description").unwrap(),
            "User input flows here.\n\nLong text"
        );
        let cwes = d.get_array("cwe_ids").unwrap();
        assert_eq!(
            cwes[0].as_document().unwrap().get_str("id").unwrap(),
            "CWE-79"
        );
        assert_eq!(cwes.len(), 2);

        let quality = json!({"number": 4, "state": "open", "rule": {"severity": "warning", "name": "unused"}});
        let d = code_scanning_columns(&quality).unwrap();
        assert_eq!(d.get_str("severity").unwrap(), "medium");
        assert_eq!(d.get_str("state").unwrap(), "open");
        assert_eq!(d.get_str("title").unwrap(), "unused");
    }

    #[test]
    fn secret_scanning_mapping() {
        let secret = format!("gh{}_9nVq3kZ1Lr8XwT2pYb6Hd4Fs7Jc0Mg5Ae1Uo", "p");
        let alert = json!({
            "number": 9, "state": "resolved", "resolution": "revoked", "resolved_at": "2026-01-02T03:04:05Z",
            "secret_type": "github_personal_access_token", "secret": &secret, "validity": "inactive",
            "html_url": "https://github.com/acme/api/security/secret-scanning/9"
        });
        let loc = json!({"type": "commit", "details": {"path": ".env", "start_line": 4, "commit_sha": "abc",
                         "blob_url": "https://github.com/acme/api/blob/abc/.env"}});
        let d = secret_scanning_columns(&alert, Some(&loc)).unwrap();
        assert_eq!(d.get_str("secret_value").unwrap(), secret);
        assert_eq!(d.get_str("verification_status").unwrap(), "invalid");
        assert!(!d.get_bool("is_verified").unwrap());
        assert!(d.get_bool("is_rotated").unwrap());
        assert_eq!(d.get_str("file_path").unwrap(), ".env");
        assert_eq!(d.get_i64("file_line").unwrap(), 4);
        assert!(
            !d.get_document("additional_info")
                .unwrap()
                .to_string()
                .contains(&secret)
        );
        assert!(!d.contains_key("is_false_positive"));
    }

    #[test]
    fn cwe_tags() {
        assert_eq!(cwe_of("external/cwe/cwe-079").as_deref(), Some("CWE-79"));
        assert_eq!(cwe_of("security"), None);
    }

    #[test]
    fn models_have_sources() {
        assert!(
            crate::core::models::SECRET_SOURCES
                .iter()
                .any(|(k, _)| *k == "github")
        );
    }
}
