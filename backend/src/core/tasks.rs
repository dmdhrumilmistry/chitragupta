//! Background tasks of the core app. Names and arguments are those of the
//! Celery tasks they replace, so `trigger-task` clients keep working.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use mongodb::bson::{self, Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::alerts::{self, Alert, Kind};
use super::models::{
    self, REPO, REPO_OWNER, RefTip, Repo, RepoOwner, SECRET_SCAN_RESULT, VULNERABILITY,
};
use super::scanner::{self, GitScan};
use super::services;
use super::sources::{
    RepoCtx, sync_assets, unavailable, upsert_vulnerability, vulnerability_alert,
};
use crate::framework::App;
use crate::framework::orm::Model;
use crate::framework::orm::value::now;
use crate::framework::tasks::{Kwargs, KwargsExt, Param, TaskQueue, TaskRegistry};

pub const FETCH_OWNER_REPOS: &str = "fetch_owner_repos_task";
pub const SCAN_REPO: &str = "scan_repo";
pub const SYNC_ORG_USERS: &str = "sync_github_org_users";
pub const SCAN_ALL: &str = "trigger_secret_scan_for_all_repos";
pub const SYNC_USER_REPOS: &str = "sync_user_repos";
pub const SYNC_ORG_REPOS: &str = "sync_org_repos";
pub const FETCH_DEPENDABOT: &str = "fetch_dependabot_alerts";
pub const SYNC_DEPENDABOT: &str = "sync_dependabot_alerts";

pub fn register(t: &mut TaskRegistry) {
    t.register(
        FETCH_OWNER_REPOS,
        "Fetch the repositories of a user or organization from GitHub.",
        vec![Param::required("instance_pk", "RepoOwner id")],
        fetch_owner_repos,
    );
    t.register(
        SCAN_REPO,
        "Scan a repository's history for secrets with Kubera (only commits new since the last scan).",
        vec![
            Param::required("repo_pk", "Repo id"),
            Param::optional("concurrency", json!(10), "concurrent verification requests"),
            Param::optional("only_verified", json!(false), "keep only secrets confirmed live"),
        ],
        scan_repo,
    );
    t.register(
        SYNC_ORG_USERS,
        "Add the members of every GitHub organization as repository owners.",
        vec![],
        sync_github_org_users,
    );
    t.register(
        SCAN_ALL,
        "Queue a secret scan of every repository.",
        vec![
            Param::optional(
                "concurrency",
                json!(10),
                "concurrent verification requests per scan",
            ),
            Param::optional(
                "only_verified",
                json!(false),
                "keep only secrets confirmed live",
            ),
        ],
        trigger_scan_for_all_repos,
    );
    t.alias("trigger_trufflehog_scan_for_all_repos", SCAN_ALL);
    t.register(
        SYNC_USER_REPOS,
        "Queue a repository sync for every user.",
        vec![],
        |app, _| sync_owner_repos(app, false),
    );
    t.register(
        SYNC_ORG_REPOS,
        "Queue a repository sync for every organization.",
        vec![],
        |app, _| sync_owner_repos(app, true),
    );
    t.register(
        FETCH_DEPENDABOT,
        "Import the Dependabot alerts of a repository asset as vulnerabilities.",
        vec![Param::required("asset_pk", "Asset id")],
        fetch_dependabot_alerts,
    );
    t.register(
        SYNC_DEPENDABOT,
        "Queue a Dependabot import for the repository assets of organizations (or of users).",
        vec![Param::optional(
            "organization_only",
            json!(true),
            "true: organizations' repositories; false: users'",
        )],
        |app, kw| async move { sync_assets(app, kw, FETCH_DEPENDABOT).await },
    );
}

pub(crate) fn oid(kw: &Kwargs, name: &str) -> Result<Option<ObjectId>> {
    Ok(ObjectId::parse_str(kw.str_arg(name)?).ok())
}

pub(crate) fn not_found(reason: &str) -> Value {
    json!({"ok": false, "reason": reason})
}

async fn fetch_owner_repos(app: App, kw: Kwargs) -> Result<Value> {
    let Some(id) = oid(&kw, "instance_pk")? else {
        return Ok(not_found("instance_not_found"));
    };
    let Some(owner) = RepoOwner::objects(&app).get(id).await? else {
        return Ok(not_found("instance_not_found"));
    };
    if owner.platform != "github" {
        return Ok(json!({"ok": false, "reason": "not_github"}));
    }
    let gh = services::github(&app).await?;
    let repos = if owner.is_organization {
        gh.org_repos(&owner.name).await?
    } else {
        gh.user_repos(&owner.name).await?
    };
    let objects = app.objects(REPO)?;
    let (mut created, mut updated, mut errors) = (0, 0, 0);
    for r in &repos {
        let mut defaults = doc! {
            "ssh_url": &r.ssh_url,
            "owner_id": owner.id,
            "name": &r.name,
            "is_fork": r.fork,
            "is_private": r.private,
            "size_in_kb": r.size,
            "platform": &owner.platform,
        };
        if let Some(b) = &r.default_branch {
            defaults.insert("default_branch", b);
        }
        match objects
            .update_or_create(doc! {"https_url": &r.clone_url}, defaults)
            .await
        {
            Ok((_, true)) => {
                tracing::info!(repo = %r.full_name, "created repo");
                created += 1;
            }
            Ok((_, false)) => updated += 1,
            Err(e) => {
                tracing::error!(repo = %r.full_name, error = %e, "saving repo failed");
                errors += 1;
            }
        }
    }
    Ok(json!({
        "ok": true,
        "owner": owner.name,
        "repos": repos.len(),
        "created": created,
        "updated": updated,
        "errors": errors,
    }))
}

/// The commit recorded as `latest_commit_sha`: the default branch's tip.
fn head_of(tips: &BTreeMap<String, String>, default_branch: Option<&str>) -> Option<String> {
    let mut names: Vec<String> = Vec::new();
    if let Some(b) = default_branch {
        names.push(format!("refs/heads/{b}"));
        names.push(format!("refs/remotes/origin/{b}"));
    }
    for b in ["main", "master"] {
        names.push(format!("refs/heads/{b}"));
        names.push(format!("refs/remotes/origin/{b}"));
    }
    names
        .iter()
        .find_map(|n| tips.get(n))
        .or_else(|| {
            tips.iter()
                .find(|(k, _)| k.starts_with("refs/heads/"))
                .map(|(_, v)| v)
        })
        .or_else(|| tips.values().next())
        .cloned()
}

/// What the last scan of `repo` covered.
fn baseline_of(repo: &Repo) -> Option<BTreeMap<String, String>> {
    if let Some(refs) = &repo.scanned_refs {
        return Some(
            refs.iter()
                .map(|t| (t.name.clone(), t.sha.clone()))
                .collect(),
        );
    }
    // Scanned by the Python version: everything up to its last commit.
    (!repo.latest_commit_sha.is_empty())
        .then(|| BTreeMap::from([("legacy".to_string(), repo.latest_commit_sha.clone())]))
}

pub(crate) fn parse_date(s: &str) -> Option<bson::DateTime> {
    chrono::DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|d| bson::DateTime::from_chrono(d.with_timezone(&chrono::Utc)))
}

/// The columns of a `SecretScanResult` for a finding.
pub fn result_columns(f: &kubera::finding::Finding) -> Result<(Document, Document)> {
    let loc = &f.location;
    let lookup = doc! {
        "fingerprint": &f.fingerprint,
        "file_path": loc.path.clone().unwrap_or_default(),
        "file_line": loc.line as i64,
        "commit_sha": loc.commit.clone(),
    };
    let parts: BTreeMap<&String, &String> = f.secret.iter().collect();
    let rawv2 = if f.secret.len() > 1 {
        Bson::String(serde_json::to_string(&parts)?)
    } else {
        Bson::Null
    };
    let info = serde_json::to_value(f.redact())?;
    let status = scanner::verification_status(f).map(|s| s.to_string());
    let defaults = doc! {
        "committer_email": loc.email.clone(),
        "commit_datetime": loc.date.as_deref().and_then(parse_date),
        "is_verified": scanner::is_live(f),
        "verification_status": status,
        "secret_type": &f.detector,
        "source": "kubera",
        "secret_value": scanner::primary_secret(f),
        "secret_value_rawv2": rawv2,
        "secret_parts": bson::to_bson(&f.secret)?,
        "severity": f.severity.to_string(),
        "link": loc.link.clone(),
        "additional_info": bson::to_bson(&info)?,
    };
    Ok((lookup, defaults))
}

async fn scan_repo(app: App, kw: Kwargs) -> Result<Value> {
    let Some(id) = oid(&kw, "repo_pk")? else {
        return Ok(not_found("repo_not_found"));
    };
    let concurrency = kw.usize_arg("concurrency")?;
    let only_verified = kw.bool_arg("only_verified")?;
    let Some(repo) = Repo::objects(&app).get(id).await? else {
        tracing::error!(repo_pk = %id, "repo does not exist");
        return Ok(not_found("repo_not_found"));
    };
    // One scan of a repository at a time.
    let lock = format!("scan_repo:{id}");
    let Some(_guard) = TaskQueue::lock(&app, &lock, app.settings.task_time_limit).await? else {
        return Ok(json!({"ok": false, "reason": "already_running"}));
    };
    scan_locked(&app, repo, concurrency, only_verified).await
}

async fn scan_locked(
    app: &App,
    repo: Repo,
    concurrency: usize,
    only_verified: bool,
) -> Result<Value> {
    let app = app.clone();
    let token = if repo.is_private && repo.https_url.starts_with("https://") {
        Some(services::github(&app).await?.token().await?)
    } else {
        None
    };
    let scanner = services::scanner(&app).await?;
    let started = std::time::Instant::now();
    let outcome = scanner
        .scan_git(GitScan {
            repo: repo.https_url.clone(),
            token,
            baseline: baseline_of(&repo),
            verify_concurrency: concurrency,
        })
        .await;
    let outcome = match outcome {
        Ok(o) => o,
        Err(e) => {
            tracing::error!(repo = %repo.https_url, error = format!("{e:#}"), "scan failed");
            return Ok(json!({"ok": false, "reason": "scan_error", "error": format!("{e:#}")}));
        }
    };

    let results = app.objects(SECRET_SCAN_RESULT)?;
    let rules = super::ignore::Rules::load(&app).await;
    let (mut found, mut created, mut live, mut errors, mut ignored) = (0, 0, 0, 0, 0);
    let mut new: Vec<&kubera::finding::Finding> = Vec::new();
    for f in &outcome.findings {
        if only_verified && !scanner::is_live(f) {
            continue;
        }
        found += 1;
        live += scanner::is_live(f) as usize;
        let saved = async {
            let (mut lookup, defaults) = result_columns(f)?;
            lookup.insert("repo_id", repo.id);
            Ok::<_, anyhow::Error>(results.update_or_create(lookup, defaults).await?)
        }
        .await;
        match saved {
            Ok((d, true)) => {
                created += 1;
                // Known noise is closed as it is found, and not announced.
                match rules.matching_doc(&d) {
                    Some(rule) => {
                        let id = d.get_object_id("_id")?;
                        match super::ignore::close(&app, rule, &[id]).await {
                            Ok(_) => ignored += 1,
                            Err(e) => {
                                tracing::error!(error = %e, rule = %rule.name, "applying an ignore rule failed");
                                new.push(f);
                            }
                        }
                    }
                    None => new.push(f),
                }
            }
            Ok(_) => {}
            Err(e) => {
                errors += 1;
                tracing::error!(repo = %repo.https_url, detector = %f.detector, error = %e, "saving a finding failed");
            }
        }
    }

    let tips: Vec<RefTip> = outcome
        .tips
        .iter()
        .map(|(name, sha)| RefTip {
            name: name.clone(),
            sha: sha.clone(),
        })
        .collect();
    let mut set = doc! {"last_scanned_at": now()};
    // The next scan reads only commits after these tips: move them forward
    // only when every finding was saved, or the unsaved ones are lost.
    if errors == 0 {
        set.insert("scanned_refs", bson::to_bson(&tips)?);
    } else {
        tracing::warn!(repo = %repo.https_url, errors, "findings were not saved; the next scan reads the same commits again");
    }
    if let Some(head) = head_of(&outcome.tips, repo.default_branch.as_deref())
        && head != repo.latest_commit_sha
    {
        set.insert("previous_commit_sha", &repo.latest_commit_sha);
        set.insert("latest_commit_sha", head);
    }
    Repo::objects(&app).update(repo.id, set).await?;
    super::repo_stats::refresh_quietly(&app, vec![repo.id]).await;
    let alerted = if new.is_empty() || !app.settings.alerts.enabled() {
        0
    } else {
        let owner = RepoOwner::objects(&app).get(repo.owner_id).await?;
        let full = match owner {
            Some(o) => format!("{}/{}", o.name, repo.name),
            None => repo.name.clone(),
        };
        alerts::notify(&app, new.iter().map(|f| secret_alert(f, &full)).collect()).await
    };
    tracing::info!(
        repo = %repo.https_url,
        commits = outcome.commits_scanned,
        findings = found,
        new = created,
        live,
        secs = started.elapsed().as_secs_f64(),
        "scan finished"
    );
    Ok(json!({
        "ok": true,
        "commits_scanned": outcome.commits_scanned,
        "findings": found,
        "created": created,
        "verified": live,
        "ignored": ignored,
        "errors": errors,
        "alerts_sent": alerted,
    }))
}

/// The alert announcing a new Kubera finding.
pub fn secret_alert(f: &kubera::finding::Finding, repository: &str) -> Alert {
    let loc = &f.location;
    Alert {
        kind: Kind::Secret,
        severity: f.severity.to_string(),
        title: f.name.clone(),
        repository: repository.to_string(),
        location: loc.path.as_ref().map(|p| format!("{p}:{}", loc.line)),
        link: loc.link.clone(),
        source: "kubera".into(),
        live: Some(scanner::is_live(f)),
    }
}

async fn sync_github_org_users(app: App, _: Kwargs) -> Result<Value> {
    let orgs = RepoOwner::objects(&app)
        .filter(doc! {"is_organization": true})
        .await?;
    let gh = services::github(&app).await?;
    let owners = app.objects(REPO_OWNER)?;
    let (mut created, mut errors) = (0, 0);
    for org in orgs.iter().filter(|o| o.platform == "github") {
        let members = match gh.org_members(&org.name).await {
            Ok(m) => m,
            Err(e) => {
                tracing::error!(org = %org.name, error = %e, "listing members failed");
                errors += 1;
                continue;
            }
        };
        for m in members {
            match owners
                .get_or_create(
                    doc! {"name": &m.login},
                    doc! {"is_organization": false, "platform": &org.platform},
                )
                .await
            {
                Ok((_, true)) => created += 1,
                Ok(_) => {}
                Err(e) => {
                    tracing::error!(user = %m.login, error = %e, "saving owner failed");
                    errors += 1;
                }
            }
        }
    }
    Ok(json!({"ok": true, "organizations": orgs.len(), "created": created, "errors": errors}))
}

async fn trigger_scan_for_all_repos(app: App, kw: Kwargs) -> Result<Value> {
    let concurrency = kw.usize_arg("concurrency")?;
    let only_verified = kw.bool_arg("only_verified")?;
    let ids = app.objects(REPO)?.ids(doc! {}).await?;
    for id in &ids {
        let id = id.as_object_id().context("repo id")?.to_hex();
        app.delay(
            SCAN_REPO,
            json!({"repo_pk": id, "concurrency": concurrency, "only_verified": only_verified}),
        )
        .await?;
    }
    Ok(json!({"ok": true, "total_repos_triggered": ids.len()}))
}

async fn sync_owner_repos(app: App, organizations: bool) -> Result<Value> {
    let ids = app
        .objects(REPO_OWNER)?
        .ids(doc! {"is_organization": organizations})
        .await?;
    for id in &ids {
        let id = id.as_object_id().context("owner id")?.to_hex();
        app.delay(FETCH_OWNER_REPOS, json!({"instance_pk": id}))
            .await?;
    }
    let key = if organizations {
        "total_organizations_triggered"
    } else {
        "total_users_triggered"
    };
    Ok(json!({"ok": true, key: ids.len()}))
}

/// States a person sets while triaging; GitHub reporting the alert as still
/// open does not undo them.
pub(crate) const TRIAGE_STATES: &[&str] =
    &["false_positive", "rotated", "in_progress", "accepted_risk"];

fn severity_of(alert: &Value) -> &str {
    let s = alert
        .pointer("/security_advisory/severity")
        .or_else(|| alert.pointer("/security_vulnerability/severity"))
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    match s {
        "moderate" => "medium",
        s if models::SEVERITIES.iter().any(|(k, _)| *k == s) => s,
        _ => "unknown",
    }
}

fn cvss_of(alert: &Value) -> (Option<f64>, Option<String>) {
    let adv = &alert["security_advisory"];
    for p in [
        "/cvss",
        "/cvss_severities/cvss_v4",
        "/cvss_severities/cvss_v3",
    ] {
        if let Some(c) = adv.pointer(p) {
            let score = c["score"].as_f64().filter(|s| *s > 0.0);
            let vector = c["vector_string"].as_str().map(str::to_string);
            if score.is_some() || vector.is_some() {
                return (score, vector);
            }
        }
    }
    (None, None)
}

pub(crate) fn str_at(v: &Value, p: &str) -> Option<String> {
    v.pointer(p).and_then(Value::as_str).map(str::to_string)
}

/// The columns of a `Vulnerability` for a Dependabot alert.
pub fn alert_columns(alert: &Value) -> Result<Document> {
    let adv = &alert["security_advisory"];
    let (cvss_score, cvss_vector) = cvss_of(alert);
    let cve_ids: Vec<Value> = adv["identifiers"]
        .as_array()
        .map(|ids| {
            ids.iter()
                .filter(|i| i["type"] == "CVE")
                .filter_map(|i| i["value"].as_str().map(|s| json!(s)))
                .collect()
        })
        .filter(|v: &Vec<Value>| !v.is_empty())
        .or_else(|| adv["cve_id"].as_str().map(|c| vec![json!(c)]))
        .unwrap_or_default();
    let cwe_ids: Vec<Value> = adv["cwes"]
        .as_array()
        .map(|c| {
            c.iter()
                .map(|w| json!({"id": w["cwe_id"], "name": w["name"]}))
                .collect()
        })
        .unwrap_or_default();
    let references: Vec<Value> = adv["references"]
        .as_array()
        .map(|r| {
            r.iter()
                .filter_map(|x| x["url"].as_str().map(|u| json!(u)))
                .collect()
        })
        .unwrap_or_default();
    let title: String = str_at(alert, "/security_advisory/summary")
        .unwrap_or_default()
        .chars()
        .take(500)
        .collect();
    let mut d = doc! {
        "ghsa_id": str_at(alert, "/security_advisory/ghsa_id"),
        "title": title,
        "description": str_at(alert, "/security_advisory/description"),
        "severity": severity_of(alert),
        "cvss_score": cvss_score,
        "cvss_vector": cvss_vector,
        "package_name": str_at(alert, "/security_vulnerability/package/name")
            .or_else(|| str_at(alert, "/dependency/package/name")),
        "affected_version": str_at(alert, "/security_vulnerability/vulnerable_version_range"),
        "fixed_version": str_at(alert, "/security_vulnerability/first_patched_version/identifier"),
        "file_path": str_at(alert, "/dependency/manifest_path"),
        "cve_ids": bson::to_bson(&cve_ids)?,
        "cwe_ids": bson::to_bson(&cwe_ids)?,
        "references": bson::to_bson(&references)?,
        "raw_data": bson::to_bson(alert)?,
        "last_seen_at": now(),
    };
    let state = alert["state"].as_str().unwrap_or("open");
    if models::VULN_STATES.iter().any(|(k, _)| *k == state) {
        d.insert("state", state);
    }
    Ok(d)
}

async fn fetch_dependabot_alerts(app: App, kw: Kwargs) -> Result<Value> {
    let ctx = match RepoCtx::from_asset(&app, &kw).await? {
        Ok(c) => c,
        Err(v) => return Ok(v),
    };
    let asset = ctx.asset.as_ref().expect("from an asset");
    let gh = services::github(&app).await?;
    let alerts = match gh.dependabot_alerts(&ctx.owner.name, &ctx.repo.name).await {
        Ok(a) => a,
        // Dependabot disabled, archived repository or no access.
        Err(e) => return unavailable(&e).ok_or(e),
    };
    let vulns = app.objects(VULNERABILITY)?;
    let (mut created, mut existing, mut errors) = (0, 0, 0);
    let mut new = Vec::new();
    for alert in &alerts {
        let res = async {
            let ghsa =
                str_at(alert, "/security_advisory/ghsa_id").context("alert without a GHSA id")?;
            let external_id = format!("{}:{}@{ghsa}", ctx.repo.platform, ctx.full_name());
            let lookup =
                doc! {"asset_id": asset.id, "source": "dependabot", "external_id": external_id};
            let cols = alert_columns(alert)?;
            let is_new = upsert_vulnerability(&vulns, lookup, cols.clone()).await?;
            if is_new && cols.get_str("state").unwrap_or("open") == "open" {
                new.push(vulnerability_alert(&ctx, "dependabot", &cols));
            }
            Ok::<_, anyhow::Error>(is_new)
        }
        .await;
        match res {
            Ok(true) => created += 1,
            Ok(false) => existing += 1,
            Err(e) => {
                errors += 1;
                tracing::error!(asset = %asset.name, error = %e, "saving an alert failed");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_prefers_default_branch() {
        let tips = BTreeMap::from([
            ("refs/heads/dev".to_string(), "d".to_string()),
            ("refs/heads/main".to_string(), "m".to_string()),
            ("refs/heads/trunk".to_string(), "t".to_string()),
            ("refs/tags/v1".to_string(), "v".to_string()),
        ]);
        assert_eq!(head_of(&tips, Some("trunk")).as_deref(), Some("t"));
        assert_eq!(head_of(&tips, None).as_deref(), Some("m"));
        let tags = BTreeMap::from([("refs/tags/v1".to_string(), "v".to_string())]);
        assert_eq!(head_of(&tags, None).as_deref(), Some("v"));
        assert_eq!(head_of(&BTreeMap::new(), None), None);
    }

    #[test]
    fn dependabot_alert_mapping() {
        let alert = json!({
            "number": 7,
            "state": "fixed",
            "dependency": {"package": {"ecosystem": "npm", "name": "lodash"}, "manifest_path": "package-lock.json"},
            "security_advisory": {
                "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
                "cve_id": "CVE-2020-8203",
                "summary": "Prototype pollution",
                "description": "desc",
                "severity": "moderate",
                "identifiers": [{"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"}, {"type": "CVE", "value": "CVE-2020-8203"}],
                "references": [{"url": "https://example.com/a"}],
                "cvss": {"score": 0.0, "vector_string": null},
                "cvss_severities": {"cvss_v3": {"score": 7.4, "vector_string": "CVSS:3.1/AV:N"}},
                "cwes": [{"cwe_id": "CWE-1321", "name": "Prototype Pollution"}]
            },
            "security_vulnerability": {
                "package": {"ecosystem": "npm", "name": "lodash"},
                "vulnerable_version_range": "< 4.17.19",
                "first_patched_version": {"identifier": "4.17.19"}
            }
        });
        let d = alert_columns(&alert).unwrap();
        assert_eq!(d.get_str("severity").unwrap(), "medium");
        assert_eq!(d.get_str("state").unwrap(), "fixed");
        assert_eq!(d.get_f64("cvss_score").unwrap(), 7.4);
        assert_eq!(d.get_str("cvss_vector").unwrap(), "CVSS:3.1/AV:N");
        assert_eq!(d.get_str("package_name").unwrap(), "lodash");
        assert_eq!(d.get_str("fixed_version").unwrap(), "4.17.19");
        assert_eq!(d.get_str("file_path").unwrap(), "package-lock.json");
        assert_eq!(
            d.get_array("cve_ids").unwrap(),
            &vec![Bson::String("CVE-2020-8203".into())]
        );
        assert_eq!(
            d.get_array("cwe_ids").unwrap()[0]
                .as_document()
                .unwrap()
                .get_str("id")
                .unwrap(),
            "CWE-1321"
        );
    }

    #[test]
    fn legacy_repos_resume_from_their_last_commit() {
        let mut r: Repo = bson::from_document(doc! {
            "_id": ObjectId::new(), "https_url": "x", "owner_id": ObjectId::new(), "name": "n",
            "latest_commit_sha": "abc1234"
        })
        .unwrap();
        assert_eq!(baseline_of(&r).unwrap().get("legacy").unwrap(), "abc1234");
        r.scanned_refs = Some(vec![RefTip {
            name: "refs/heads/main".into(),
            sha: "f00".into(),
        }]);
        assert_eq!(baseline_of(&r).unwrap().len(), 1);
        r.scanned_refs = None;
        r.latest_commit_sha.clear();
        assert!(baseline_of(&r).is_none());
    }
}
