//! Background tasks: Kubera scans of a real git repository, GitHub sync and
//! Dependabot import against a mock GitHub, and the worker.

mod common;

use std::time::Duration;

use chitragupta::core::models::{ASSET, REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use chitragupta::framework::tasks::{TaskState, worker};
use common::*;
use mongodb::bson::{Document, doc, oid::ObjectId};
use serde_json::{Value, json};
use wiremock::matchers::header;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn kw(v: Value) -> serde_json::Map<String, Value> {
    v.as_object().unwrap().clone()
}

async fn run(t: &TestApp, task: &str, args: Value) -> Value {
    let bound = t.app.tasks.bind(task, &[], &kw(args)).unwrap();
    worker::run_now(&t.app, task, bound).await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn scan_repo_finds_secrets_incrementally() {
    let t = TestApp::new("scan").await;
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path();
    git(repo_dir, &["init", "-q", "-b", "main"]);
    std::fs::write(repo_dir.join("README.md"), "hello\n").unwrap();
    git(repo_dir, &["add", "."]);
    git(repo_dir, &["commit", "-q", "-m", "init"]);
    let token = sample_github_token();
    std::fs::write(
        repo_dir.join("deploy.sh"),
        format!("#!/bin/sh\nexport GITHUB_TOKEN={token}\n"),
    )
    .unwrap();
    git(repo_dir, &["add", "."]);
    git(repo_dir, &["commit", "-q", "-m", "deploy script"]);
    let leak_commit = git(repo_dir, &["rev-parse", "HEAD"]);

    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "local", "is_organization": true})
        .await
        .unwrap();
    // A local path stands in for the clone URL (no network in tests).
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"https_url": repo_dir.to_str().unwrap(), "ssh_url": "x", "owner_id": owner.get_object_id("_id").unwrap(),
                      "name": "api", "default_branch": "main"})
        .await
        .unwrap();
    let repo_id = repo.get_object_id("_id").unwrap();
    let pk = repo_id.to_hex();

    let out = run(&t, "scan_repo", json!({"repo_pk": pk})).await;
    assert_eq!(out["ok"], true, "{out}");
    assert_eq!(out["commits_scanned"], 2);
    assert_eq!(out["findings"], 1, "{out}");
    assert_eq!(out["created"], 1);

    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let r: Document = results
        .find_one(doc! {"repo_id": repo_id})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.get_str("file_path").unwrap(), "deploy.sh");
    assert_eq!(r.get_i64("file_line").unwrap(), 2);
    assert_eq!(r.get_str("secret_value").unwrap(), token);
    assert_eq!(r.get_str("commit_sha").unwrap(), leak_commit);
    assert_eq!(r.get_str("committer_email").unwrap(), "test@example.com");
    assert!(r.get_datetime("commit_datetime").is_ok());
    assert!(!r.get_bool("is_verified").unwrap());
    assert!(r.get_str("secret_type").unwrap().contains("github"), "{r}");
    assert!(!r.get_str("fingerprint").unwrap().is_empty());
    // The stored scan details never hold the raw secret.
    let info = r.get_document("additional_info").unwrap().to_string();
    assert!(!info.contains(&token), "{info}");

    let saved = t
        .app
        .objects(REPO)
        .unwrap()
        .get(repo_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.get_str("latest_commit_sha").unwrap(), leak_commit);
    assert!(saved.get_datetime("last_scanned_at").is_ok());
    assert_eq!(saved.get_array("scanned_refs").unwrap().len(), 1);

    // Nothing new: nothing scanned.
    let out = run(&t, "scan_repo", json!({"repo_pk": pk})).await;
    assert_eq!(out["commits_scanned"], 0, "{out}");
    assert_eq!(out["findings"], 0);

    // A new commit is scanned alone; the old finding is not duplicated.
    std::fs::write(repo_dir.join("notes.txt"), "nothing to see\n").unwrap();
    git(repo_dir, &["add", "."]);
    git(repo_dir, &["commit", "-q", "-m", "notes"]);
    let out = run(&t, "scan_repo", json!({"repo_pk": pk})).await;
    assert_eq!(out["commits_scanned"], 1, "{out}");
    assert_eq!(results.count(doc! {}).await.unwrap(), 1);
    let saved = t
        .app
        .objects(REPO)
        .unwrap()
        .get(repo_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.get_str("previous_commit_sha").unwrap(), leak_commit);

    // only_verified keeps live secrets only (verification is off in tests).
    t.app
        .objects(REPO)
        .unwrap()
        .collection()
        .update_one(
            doc! {"_id": repo_id},
            doc! {"$unset": {"scanned_refs": "", "latest_commit_sha": ""}},
        )
        .await
        .unwrap();
    let out = run(
        &t,
        "scan_repo",
        json!({"repo_pk": pk, "only_verified": true}),
    )
    .await;
    assert_eq!(out["commits_scanned"], 3, "{out}");
    assert_eq!(out["findings"], 0);

    let out = run(
        &t,
        "scan_repo",
        json!({"repo_pk": ObjectId::new().to_hex()}),
    )
    .await;
    assert_eq!(out, json!({"ok": false, "reason": "repo_not_found"}));
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_repos_scan_only_after_their_last_commit() {
    let t = TestApp::new("legacy").await;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    git(d, &["init", "-q", "-b", "main"]);
    std::fs::write(d.join(".env"), format!("TOKEN={}\n", sample_github_token())).unwrap();
    git(d, &["add", "."]);
    git(
        d,
        &[
            "commit",
            "-q",
            "-m",
            "old leak, already reported by the Python version",
        ],
    );
    let old = git(d, &["rev-parse", "HEAD"]);
    std::fs::write(d.join("a.txt"), "a\n").unwrap();
    git(d, &["add", "."]);
    git(d, &["commit", "-q", "-m", "new"]);
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .collection()
        .insert_one(
            doc! {"https_url": d.to_str().unwrap(), "ssh_url": "y", "owner_id": ObjectId::new(),
            "name": "legacy", "latest_commit_sha": &old, "platform": "github", "is_private": false},
        )
        .await
        .unwrap();
    let pk = repo.inserted_id.as_object_id().unwrap().to_hex();
    let out = run(&t, "scan_repo", json!({"repo_pk": pk})).await;
    assert_eq!(out["commits_scanned"], 1, "{out}");
    assert_eq!(out["findings"], 0);
    t.finish().await;
}

async fn mock_github() -> MockServer {
    let server = MockServer::start().await;
    let repo = |name: &str, private: bool| {
        json!({"name": name, "full_name": format!("acme/{name}"), "clone_url": format!("https://github.com/acme/{name}.git"),
               "ssh_url": format!("git@github.com:acme/{name}.git"), "fork": false, "private": private, "size": 42,
               "default_branch": "main"})
    };
    Mock::given(method("GET"))
        .and(path("/orgs/acme/repos"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([repo("api", true), repo("web", false)])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/orgs/acme/members"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!([{"login": "alice"}, {"login": "bob"}])),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/api/dependabot/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"number": 1, "state": "open",
             "dependency": {"package": {"ecosystem": "pip", "name": "django"}, "manifest_path": "requirements.txt"},
             "security_advisory": {"ghsa_id": "GHSA-aaaa-bbbb-cccc", "cve_id": "CVE-2024-0001", "summary": "SQL injection",
                                   "description": "d", "severity": "high", "identifiers": [], "references": [],
                                   "cvss": {"score": 8.1, "vector_string": "CVSS:3.1/AV:N"}, "cwes": []},
             "security_vulnerability": {"package": {"name": "django"}, "vulnerable_version_range": "< 4.2.1",
                                        "first_patched_version": {"identifier": "4.2.1"}}},
            {"number": 2, "state": "fixed",
             "dependency": {"package": {"ecosystem": "npm", "name": "lodash"}, "manifest_path": "package-lock.json"},
             "security_advisory": {"ghsa_id": "GHSA-dddd-eeee-ffff", "summary": "Prototype pollution", "severity": "low"},
             "security_vulnerability": {"package": {"name": "lodash"}, "vulnerable_version_range": "< 4.17.21"}}
        ])))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/web/dependabot/alerts"))
        .respond_with(ResponseTemplate::new(403).set_body_json(
            json!({"message": "Dependabot alerts are disabled for this repository."}),
        ))
        .mount(&server)
        .await;
    server
}

#[tokio::test(flavor = "multi_thread")]
async fn github_sync_and_dependabot_import() {
    let gh = mock_github().await;
    let uri = gh.uri();
    let t = TestApp::with(
        "github",
        |s| {
            s.github.api_url = uri;
            s.github.token = Some("test-token".into());
        },
        |_| {},
    )
    .await;
    let owners = t.app.objects(REPO_OWNER).unwrap();
    let (org, _) = owners
        .get_or_create(doc! {"name": "acme"}, doc! {"is_organization": true})
        .await
        .unwrap();
    let org_pk = org.get_object_id("_id").unwrap().to_hex();
    // Creating the owner queued the repository fetch.
    let (recent, _) = t.app.queue.recent(0, 5).await.unwrap();
    assert_eq!(recent[0].task, "fetch_owner_repos_task");

    let out = run(&t, "fetch_owner_repos_task", json!({"instance_pk": org_pk})).await;
    assert_eq!(out["created"], 2, "{out}");
    let repos = t.app.objects(REPO).unwrap();
    let api = repos.find_one(doc! {"name": "api"}).await.unwrap().unwrap();
    assert!(api.get_bool("is_private").unwrap());
    assert_eq!(api.get_i64("size_in_kb").unwrap(), 42);
    assert_eq!(api.get_str("default_branch").unwrap(), "main");
    assert_eq!(
        t.app.objects(ASSET).unwrap().count(doc! {}).await.unwrap(),
        2
    );
    // Syncing again updates in place.
    let out = run(&t, "fetch_owner_repos_task", json!({"instance_pk": org_pk})).await;
    assert_eq!(out["created"], 0);
    assert_eq!(out["updated"], 2);

    let out = run(&t, "sync_github_org_users", json!({})).await;
    assert_eq!(out["created"], 2, "{out}");
    assert_eq!(
        owners.count(doc! {"is_organization": false}).await.unwrap(),
        2
    );

    let out = run(&t, "sync_dependabot_alerts", json!({})).await;
    assert_eq!(out["total_repos_triggered"], 2, "{out}");

    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": api.get_object_id("_id").unwrap()})
        .await
        .unwrap()
        .unwrap();
    let asset_pk = asset.get_object_id("_id").unwrap().to_hex();
    let out = run(
        &t,
        "fetch_dependabot_alerts",
        json!({"asset_pk": &asset_pk}),
    )
    .await;
    assert_eq!(out["created_vulns_count"], 2, "{out}");
    let vulns = t.app.objects(VULNERABILITY).unwrap();
    let v = vulns
        .find_one(doc! {"external_id": "github:acme/api@GHSA-aaaa-bbbb-cccc"})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.get_str("severity").unwrap(), "high");
    assert_eq!(v.get_str("state").unwrap(), "open");
    assert_eq!(v.get_f64("cvss_score").unwrap(), 8.1);
    assert_eq!(v.get_str("fixed_version").unwrap(), "4.2.1");
    let fixed = vulns
        .find_one(doc! {"ghsa_id": "GHSA-dddd-eeee-ffff"})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(fixed.get_str("state").unwrap(), "fixed");

    // A person's triage survives the next import.
    vulns
        .update(
            v.get_object_id("_id").unwrap(),
            doc! {"state": "accepted_risk"},
        )
        .await
        .unwrap();
    let out = run(
        &t,
        "fetch_dependabot_alerts",
        json!({"asset_pk": &asset_pk}),
    )
    .await;
    assert_eq!(out["existing_vulns_count"], 2, "{out}");
    let v = vulns
        .get(v.get_object_id("_id").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.get_str("state").unwrap(), "accepted_risk");

    // Dependabot disabled: reported, not an error.
    let web = repos.find_one(doc! {"name": "web"}).await.unwrap().unwrap();
    let web_asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": web.get_object_id("_id").unwrap()})
        .await
        .unwrap()
        .unwrap();
    let out = run(
        &t,
        "fetch_dependabot_alerts",
        json!({"asset_pk": web_asset.get_object_id("_id").unwrap().to_hex()}),
    )
    .await;
    assert_eq!(out["reason"], "alerts_unavailable", "{out}");
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn worker_runs_queued_tasks() {
    let t = TestApp::new("worker").await;
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "solo", "platform": "local"})
        .await
        .unwrap();
    let id = t
        .app
        .delay(
            "fetch_owner_repos_task",
            json!({"instance_pk": owner.get_object_id("_id").unwrap().to_hex()}),
        )
        .await
        .unwrap();
    let missing = t
        .app
        .delay("scan_repo", json!({"repo_pk": "nope"}))
        .await
        .unwrap();

    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let app = t.app.clone();
    let w = tokio::spawn(async move {
        worker::run(app, "test".into(), async {
            let _ = rx.await;
        })
        .await
    });
    let mut done = false;
    for _ in 0..100 {
        let a = t.app.queue.record(&id).await.unwrap().unwrap();
        let b = t.app.queue.record(&missing).await.unwrap().unwrap();
        if a.state == TaskState::Success && b.state == TaskState::Success {
            assert_eq!(a.result.unwrap()["reason"], "not_github");
            assert_eq!(b.result.unwrap()["reason"], "repo_not_found");
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done, "the worker did not run the tasks");
    tx.send(()).unwrap();
    w.await.unwrap().unwrap();
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn github_security_alerts_and_notifications() {
    let gh = MockServer::start().await;
    let hooks = MockServer::start().await;
    let secret = sample_github_token();
    Mock::given(method("GET"))
        .and(path("/repos/acme/api/code-scanning/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"number": 1, "state": "open", "html_url": "https://github.com/acme/api/security/code-scanning/1",
             "rule": {"id": "py/sql-injection", "severity": "error", "security_severity_level": "critical",
                      "description": "SQL query built from user-controlled sources", "tags": ["external/cwe/cwe-089"]},
             "tool": {"name": "CodeQL"},
             "most_recent_instance": {"location": {"path": "app/db.py", "start_line": 40}, "message": {"text": "m"}}},
            {"number": 2, "state": "open", "rule": {"severity": "note", "description": "Unused import"},
             "tool": {"name": "CodeQL"}, "most_recent_instance": {"location": {"path": "a.py", "start_line": 1}}}
        ])))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/api/secret-scanning/alerts"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"number": 5, "state": "open", "secret_type": "github_personal_access_token",
             "secret_type_display_name": "GitHub Personal Access Token", "secret": &secret, "validity": "active",
             "html_url": "https://github.com/acme/api/security/secret-scanning/5"}
        ])))
        .mount(&gh)
        .await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/api/secret-scanning/alerts/5/locations"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!([
            {"type": "commit", "details": {"path": "config/.env", "start_line": 3, "commit_sha": "abc123"}}
        ])))
        .expect(1)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/slack"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&hooks)
        .await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&hooks)
        .await;

    let (gh_uri, hooks_uri) = (gh.uri(), hooks.uri());
    let t = TestApp::with(
        "ghas",
        |s| {
            s.github.api_url = gh_uri;
            s.github.token = Some("test-token".into());
            s.alerts.slack_webhook_url = Some(format!("{hooks_uri}/slack"));
            s.alerts.webhook_url = Some(format!("{hooks_uri}/hook"));
            s.alerts.webhook_secret = Some("shh".into());
        },
        |_| {},
    )
    .await;
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .collection()
        .insert_one(doc! {"name": "acme", "platform": "github", "is_organization": true})
        .await
        .unwrap()
        .inserted_id;
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"https_url": "https://github.com/acme/api.git", "ssh_url": "git@github.com:acme/api.git",
                      "owner_id": owner, "name": "api"})
        .await
        .unwrap();
    let repo_id = repo.get_object_id("_id").unwrap();
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": repo_id})
        .await
        .unwrap()
        .unwrap();
    let asset_pk = asset.get_object_id("_id").unwrap().to_hex();

    let out = run(
        &t,
        "fetch_code_scanning_alerts",
        json!({"asset_pk": &asset_pk}),
    )
    .await;
    assert_eq!(out["created_vulns_count"], 2, "{out}");
    assert_eq!(
        out["alerts_sent"], 1,
        "only the critical alert is announced: {out}"
    );
    let v = t
        .app
        .objects(VULNERABILITY)
        .unwrap()
        .find_one(doc! {"source": "codeql", "external_id": "github:acme/api#code-scanning/1"})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(v.get_str("severity").unwrap(), "critical");
    assert_eq!(v.get_i64("line_number").unwrap(), 40);
    // Imported again: nothing new, nothing announced.
    let out = run(
        &t,
        "fetch_code_scanning_alerts",
        json!({"asset_pk": &asset_pk}),
    )
    .await;
    assert_eq!(out["existing_vulns_count"], 2);
    assert_eq!(out["alerts_sent"], 0);

    let pk = repo_id.to_hex();
    let out = run(&t, "fetch_secret_scanning_alerts", json!({"repo_pk": &pk})).await;
    assert_eq!(out["created"], 1, "{out}");
    assert_eq!(out["alerts_sent"], 1);
    let out = run(&t, "fetch_secret_scanning_alerts", json!({"repo_pk": &pk})).await;
    assert_eq!(out["existing"], 1, "the location is asked once: {out}");
    let r = t
        .app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .find_one(doc! {"source": "github"})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.get_str("file_path").unwrap(), "config/.env");
    assert_eq!(r.get_str("secret_value").unwrap(), secret);
    assert!(r.get_bool("is_verified").unwrap());

    // What reached Slack and the webhook: no raw secret, a valid signature.
    let received = hooks.received_requests().await.unwrap();
    assert_eq!(received.len(), 4, "two batches, two channels each");
    for req in &received {
        let body = String::from_utf8_lossy(&req.body);
        assert!(
            !body.contains(&secret),
            "a secret leaked into a notification: {body}"
        );
        if req.url.path() == "/hook" {
            let sig = req
                .headers
                .get("x-chitragupta-signature")
                .unwrap()
                .to_str()
                .unwrap();
            assert_eq!(sig, chitragupta::core::alerts::signature("shh", &req.body));
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            assert_eq!(v["event"], "chitragupta.findings");
        }
    }
    let slack: Vec<Value> = received
        .iter()
        .filter(|r| r.url.path() == "/slack")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(slack[0]["text"], "Chitragupta: 1 new vulnerability");
    assert_eq!(slack[1]["text"], "Chitragupta: 1 new secret");

    // Without Advanced Security: reported, not an error.
    let out = run(&t, "sync_code_scanning_alerts", json!({})).await;
    assert_eq!(out["total_repos_triggered"], 1);
    t.finish().await;
}

/// A detector whose verifier is `server`: `Bearer <key>` answered 200 is
/// live, 401 is rejected.
fn test_scanner(server: &str, dir: &std::path::Path) -> chitragupta::core::scanner::Scanner {
    std::fs::write(
        dir.join("cg-test-token.yaml"),
        format!(
            r#"id: cg-test-token
name: Chitragupta Test Token
platform: Test
description: A token only the tests use.
severity: high
detect:
  keywords: [cgtest_]
  patterns:
    - name: key
      regex: '\b(cgtest_[a-z0-9]{{20}})\b'
verify:
  request:
    url: {server}/whoami
    auth: {{ type: bearer, token: "{{{{ key }}}}" }}
  valid: {{ status: [200] }}
  invalid: {{ status: [401] }}
rotate:
  instructions: Revoke it.
  steps:
    - name: revoke
      request:
        method: POST
        url: {server}/revoke
        json: {{ token: "{{{{ key }}}}" }}
      expect: {{ status: [204] }}
"#
        ),
    )
    .unwrap();
    let mut s = chitragupta::Settings::for_tests("unused").scan;
    s.templates = vec![dir.to_path_buf()];
    s.detectors = vec!["cg-test-token".into()];
    chitragupta::core::scanner::Scanner::with_http(
        &s,
        kubera::http::HttpOptions {
            allow_http: true,
            ..Default::default()
        },
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn reverify_closes_rotated_secrets_and_announces_live_ones() {
    let vendor = MockServer::start().await;
    let (rotated, leaked) = ("cgtest_aaaaaaaaaaaaaaaaaaaa", "cgtest_bbbbbbbbbbbbbbbbbbbb");
    Mock::given(method("GET"))
        .and(path("/whoami"))
        .and(header(
            "authorization",
            format!("Bearer {rotated}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(401))
        .mount(&vendor)
        .await;
    Mock::given(method("GET"))
        .and(path("/whoami"))
        .and(header("authorization", format!("Bearer {leaked}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 1})))
        .mount(&vendor)
        .await;
    Mock::given(method("POST"))
        .and(path("/slack"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&vendor)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let scanner = test_scanner(&vendor.uri(), dir.path());
    let slack = format!("{}/slack", vendor.uri());
    let t = TestApp::with(
        "reverify",
        |s| s.alerts.slack_webhook_url = Some(slack),
        |b| {
            b.extension(chitragupta::core::Services::preset(None, Some(scanner)));
        },
    )
    .await;
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let make = async |value: &str, extra: Document| {
        let mut d = doc! {
            "file_path": ".env", "file_line": 3, "secret_type": "cg-test-token",
            "secret_value": value, "secret_parts": {"key": value}, "source": "kubera",
        };
        d.extend(extra);
        results
            .create(d)
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap()
    };
    let was_live = make(
        rotated,
        doc! {"is_verified": true, "verification_status": "verified"},
    )
    .await;
    let now_live = make(
        leaked,
        doc! {"is_verified": false, "verification_status": "unknown"},
    )
    .await;
    let dismissed = make(leaked, doc! {"is_false_positive": true}).await;
    let legacy = results
        .create(doc! {"file_path": "a", "secret_type": "github", "secret_value": "x"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();

    let out = run(&t, "reverify_open_secrets", json!({})).await;
    assert_eq!(out["rotated"], 1, "{out}");
    assert_eq!(out["live"], 1);
    assert_eq!(out["newly_live"], 1);
    assert_eq!(out["alerts_sent"], 1);
    let get = async |id| results.get(id).await.unwrap().unwrap();
    let d = get(was_live).await;
    assert!(d.get_bool("is_rotated").unwrap());
    assert_eq!(d.get_str("verification_status").unwrap(), "invalid");
    assert!(d.get_datetime("rotated_at").is_ok());
    let d = get(now_live).await;
    assert!(d.get_bool("is_verified").unwrap());
    assert!(!d.get_bool("is_rotated").unwrap_or(false));
    assert!(
        get(dismissed)
            .await
            .get_datetime("last_verified_at")
            .is_err(),
        "false positives are left alone"
    );

    // Asked for by id: results without parts cannot be verified.
    let out = run(
        &t,
        "verify_secrets",
        json!({"ids": [legacy.to_hex(), now_live.to_hex()]}),
    )
    .await;
    assert_eq!(out["skipped"], 1, "{out}");
    assert_eq!(out["live"], 1);
    assert_eq!(out["newly_live"], 0, "already known to be live: {out}");

    let slack: Vec<Value> = vendor
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == "/slack")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(slack.len(), 1);
    assert!(!slack[0].to_string().contains(leaked));

    // An inconclusive answer (the vendor is down) keeps what is known.
    vendor.reset().await;
    Mock::given(method("GET"))
        .and(path("/whoami"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&vendor)
        .await;
    let out = run(&t, "verify_secrets", json!({"ids": [now_live.to_hex()]})).await;
    assert_eq!(out["live"], 0, "{out}");
    let d = get(now_live).await;
    assert!(d.get_bool("is_verified").unwrap(), "{d}");
    assert!(!d.get_bool("is_rotated").unwrap_or(false));
    t.finish().await;
}

#[tokio::test]
async fn default_schedule_names_registered_tasks() {
    let t = TestApp::with(
        "schedule",
        |s| {
            s.schedule = chitragupta::settings::DEFAULT_SCHEDULE
                .iter()
                .map(|(n, task, c)| (n.to_string(), (task.to_string(), c.to_string())))
                .collect();
        },
        |_| {},
    )
    .await;
    let entries = chitragupta::framework::tasks::beat::entries(&t.app).unwrap();
    assert_eq!(entries.len(), chitragupta::settings::DEFAULT_SCHEDULE.len());
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn failing_and_panicking_tasks_release_their_locks() {
    use chitragupta::framework::tasks::TaskQueue;
    let t = TestApp::with(
        "locks",
        |_| {},
        |b| {
            b.tasks.register(
                "test_fail",
                "Takes a lock, then fails.",
                vec![],
                |app, _| async move {
                    let _g = TaskQueue::lock(&app, "lock:test_fail", Duration::from_secs(600))
                        .await?
                        .expect("free");
                    anyhow::bail!("on purpose")
                },
            );
            b.tasks.register(
                "test_panic",
                "Takes a lock, then panics.",
                vec![],
                |app, _| async move {
                    let _g = TaskQueue::lock(&app, "lock:test_panic", Duration::from_secs(600))
                        .await?
                        .expect("free");
                    if std::hint::black_box(true) {
                        panic!("kaboom");
                    }
                    Ok(json!({}))
                },
            );
        },
    )
    .await;
    let failed = t.app.delay("test_fail", json!({})).await.unwrap();
    let panicked = t.app.delay("test_panic", json!({})).await.unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let app = t.app.clone();
    let w = tokio::spawn(async move {
        worker::run(app, "test".into(), async {
            let _ = rx.await;
        })
        .await
    });
    let mut done = false;
    for _ in 0..100 {
        let a = t.app.queue.record(&failed).await.unwrap().unwrap();
        let b = t.app.queue.record(&panicked).await.unwrap().unwrap();
        if a.state == TaskState::Failure && b.state == TaskState::Failure {
            assert!(a.error.unwrap().contains("on purpose"));
            assert!(b.error.unwrap().contains("task panicked: kaboom"));
            done = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(done, "both tasks end as failures");
    tx.send(()).unwrap();
    w.await.unwrap().unwrap();
    for key in ["lock:test_fail", "lock:test_panic"] {
        let mut free = false;
        for _ in 0..50 {
            if t.app
                .queue
                .try_lock(key, Duration::from_secs(5))
                .await
                .unwrap()
            {
                free = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(free, "{key} was released");
    }
    t.finish().await;
}

#[tokio::test]
async fn repo_stats_count_open_findings() {
    let t = TestApp::new("repostats").await;
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "github"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let mut repos = vec![];
    for name in ["api", "web"] {
        repos.push(
            t.app
                .objects(REPO)
                .unwrap()
                .create(doc! {"name": name, "owner_id": owner,
                "https_url": format!("https://github.com/acme/{name}.git"),
                "ssh_url": format!("git@github.com:acme/{name}.git")})
                .await
                .unwrap()
                .get_object_id("_id")
                .unwrap(),
        );
    }
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    for (live, rotated, fp) in [
        (true, false, false),
        (false, false, false),
        (true, true, false),
        (false, false, true),
    ] {
        secrets
            .create(doc! {"repo_id": repos[0], "file_path": "a", "secret_type": "x", "secret_value": "y",
                "is_verified": live, "is_rotated": rotated, "is_false_positive": fp})
            .await
            .unwrap();
    }
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": repos[0]})
        .await
        .unwrap()
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    for (id, severity, state) in [
        ("a", "critical", "open"),
        ("b", "high", "fixed"),
        ("c", "low", "open"),
    ] {
        t.app
            .objects(VULNERABILITY)
            .unwrap()
            .create(
                doc! {"asset_id": asset, "source": "dependabot", "external_id": id,
                "title": id, "severity": severity, "state": state},
            )
            .await
            .unwrap();
    }
    // Stale counts on the other repository are reset.
    t.app
        .objects(REPO)
        .unwrap()
        .collection()
        .update_one(doc! {"_id": repos[1]}, doc! {"$set": {"open_secrets": 9}})
        .await
        .unwrap();

    let out = run(&t, "refresh_repo_stats", json!({})).await;
    assert_eq!(out["repos"], 2, "{out}");
    let get = async |id| t.app.objects(REPO).unwrap().get(id).await.unwrap().unwrap();
    let r = get(repos[0]).await;
    assert_eq!(r.get_i64("open_secrets").unwrap(), 2, "{r}");
    assert_eq!(r.get_i64("live_secrets").unwrap(), 1);
    assert_eq!(r.get_i64("open_vulnerabilities").unwrap(), 2);
    assert_eq!(r.get_i64("severe_vulnerabilities").unwrap(), 1);
    let r = get(repos[1]).await;
    assert_eq!(r.get_i64("open_secrets").unwrap(), 0, "{r}");
    assert_eq!(r.get_i64("live_secrets").unwrap(), 0);
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn ignore_rules_close_new_findings_without_alerting() {
    let hooks = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/slack"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&hooks)
        .await;
    let hooks_uri = hooks.uri();
    let t = TestApp::with(
        "ignorescan",
        |s| {
            s.alerts.slack_webhook_url = Some(format!("{hooks_uri}/slack"));
            s.alerts.secrets = chitragupta::settings::SecretAlerts::All;
        },
        |_| {},
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let repo_dir = dir.path();
    git(repo_dir, &["init", "-q", "-b", "main"]);
    let token = sample_github_token();
    std::fs::create_dir_all(repo_dir.join("fixtures/keys")).unwrap();
    // Two different tokens: Kubera reports a value once.
    let other = token.replace("9nVq", "4kWz");
    for (f, tok) in [("deploy.sh", &token), ("fixtures/keys/creds.sh", &other)] {
        std::fs::write(
            repo_dir.join(f),
            format!("#!/bin/sh\nexport GITHUB_TOKEN={tok}\n"),
        )
        .unwrap();
    }
    git(repo_dir, &["add", "."]);
    git(repo_dir, &["commit", "-q", "-m", "scripts"]);

    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "local", "is_organization": true})
        .await
        .unwrap();
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(
            doc! {"https_url": repo_dir.to_str().unwrap(), "ssh_url": "x",
            "owner_id": owner.get_object_id("_id").unwrap(),
            "name": "api", "default_branch": "main"},
        )
        .await
        .unwrap();
    let repo_id = repo.get_object_id("_id").unwrap();
    let rules = t
        .app
        .objects(chitragupta::core::ignore::IGNORE_RULE)
        .unwrap();
    // `*` stays within one directory, so this rule matches nothing here.
    rules
        .create(doc! {"name": "shallow", "path_pattern": "fixtures/*.sh"})
        .await
        .unwrap();
    let rule = rules
        .create(doc! {"name": "fixtures", "path_pattern": "fixtures/**", "repo_id": repo_id})
        .await
        .unwrap();
    // An inactive rule never matches.
    rules
        .create(doc! {"name": "off", "path_pattern": "**", "is_active": false})
        .await
        .unwrap();

    let out = run(&t, "scan_repo", json!({"repo_pk": repo_id.to_hex()})).await;
    assert_eq!(out["created"], 2, "{out}");
    assert_eq!(out["ignored"], 1, "{out}");
    assert_eq!(
        out["alerts_sent"], 1,
        "the ignored finding is not announced: {out}"
    );
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let ignored = results
        .find_one(doc! {"file_path": "fixtures/keys/creds.sh"})
        .await
        .unwrap()
        .unwrap();
    assert!(ignored.get_bool("is_false_positive").unwrap());
    assert_eq!(
        ignored.get_str("triaged_by").unwrap(),
        "ignore rule: fixtures"
    );
    let open = results
        .find_one(doc! {"file_path": "deploy.sh"})
        .await
        .unwrap()
        .unwrap();
    assert!(!open.get_bool("is_false_positive").unwrap_or(false));
    let rule = rules
        .find_one(doc! {"_id": rule.get_object_id("_id").unwrap()})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rule.get_i64("matched").unwrap(), 1);
    t.finish().await;
}

#[tokio::test]
async fn weekly_digest_goes_to_the_alert_channels() {
    let none = TestApp::new("digestoff").await;
    let out = run(&none, "send_digest", json!({})).await;
    assert_eq!(out["sent"], false, "{out}");
    none.finish().await;

    let hooks = MockServer::start().await;
    for p in ["/slack", "/hook"] {
        Mock::given(method("POST"))
            .and(path(p))
            .respond_with(ResponseTemplate::new(200))
            .expect(1)
            .mount(&hooks)
            .await;
    }
    let uri = hooks.uri();
    let t = TestApp::with(
        "digest",
        |s| {
            s.alerts.slack_webhook_url = Some(format!("{uri}/slack"));
            s.alerts.webhook_url = Some(format!("{uri}/hook"));
            s.alerts.webhook_secret = Some("shh".into());
            s.alerts.site_url = Some("https://cg.example.com".into());
        },
        |_| {},
    )
    .await;
    let secret = sample_github_token();
    t.app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .create(
            doc! {"file_path": "a.env", "secret_type": "github-pat", "secret_value": &secret,
            "is_verified": true, "severity": "high"},
        )
        .await
        .unwrap();
    let out = run(&t, "send_digest", json!({"days": 7})).await;
    assert_eq!(out["sent"], true, "{out}");
    assert_eq!(out["summary"]["secrets"]["open"], 1);
    assert_eq!(out["summary"]["secrets"]["live"], 1);
    for req in hooks.received_requests().await.unwrap() {
        let body = String::from_utf8_lossy(&req.body);
        assert!(!body.contains(&secret), "a secret leaked into the digest");
        if req.url.path() == "/hook" {
            let sig = req.headers["x-chitragupta-signature"].to_str().unwrap();
            assert_eq!(sig, chitragupta::core::alerts::signature("shh", &req.body));
            assert!(body.contains("chitragupta.digest"));
        } else {
            assert!(body.contains("1 open (1 live)"), "{body}");
            assert!(body.contains("https://cg.example.com/admin/dashboard/"));
        }
    }
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn revoke_action_revokes_live_secrets_through_the_api() {
    let vendor = MockServer::start().await;
    let (live, dead) = ("cgtest_cccccccccccccccccccc", "cgtest_dddddddddddddddddddd");
    Mock::given(method("GET"))
        .and(path("/whoami"))
        .and(header("authorization", format!("Bearer {live}").as_str()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": 1})))
        .mount(&vendor)
        .await;
    Mock::given(method("GET"))
        .and(path("/whoami"))
        .and(header("authorization", format!("Bearer {dead}").as_str()))
        .respond_with(ResponseTemplate::new(401))
        .mount(&vendor)
        .await;
    Mock::given(method("POST"))
        .and(path("/revoke"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&vendor)
        .await;
    let dir = tempfile::tempdir().unwrap();
    let scanner = test_scanner(&vendor.uri(), dir.path());
    let t = TestApp::with(
        "revoke",
        |_| {},
        |b| {
            b.extension(chitragupta::core::Services::preset(None, Some(scanner)));
        },
    )
    .await;
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let make = async |value: &str, kind: &str| {
        results
            .create(doc! {
                "file_path": ".env", "file_line": 3, "secret_type": kind,
                "secret_value": value, "secret_parts": {"key": value}, "source": "kubera",
                "is_verified": true,
            })
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap()
    };
    let a = make(live, "cg-test-token").await;
    let b = make(dead, "cg-test-token").await;
    let c = make(live, "no-such-detector").await;

    let u = t.user("revoker", common::password(), true).await;
    let key = chitragupta::framework::auth::create_token(&t.app, u.id, "ci")
        .await
        .unwrap();
    let auth = format!("Token {key}");
    let (s, v) = t
        .json(get("/api/core/secret-scan-results/actions/", Some(&auth)))
        .await;
    assert_eq!(s, 200, "{v}");
    assert!(v.as_array().unwrap().iter().any(|a| a["name"] == "revoke"));

    let body = json!({"ids": [a.to_hex(), b.to_hex(), c.to_hex()]});
    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/secret-scan-results/actions/revoke/",
            Some(&auth),
            &body,
        ))
        .await;
    assert_eq!(s, 200, "{v}");
    let msg = v["message"].as_str().unwrap();
    assert_eq!(
        msg,
        "1 secret revoked, 1 already invalid (closed), 1 not revocable automatically."
    );
    assert!(!msg.contains("cgtest_"));
    let get_doc = async |id| results.get(id).await.unwrap().unwrap();
    for id in [a, b] {
        let d = get_doc(id).await;
        assert!(d.get_bool("is_rotated").unwrap());
        assert!(!d.get_bool("is_verified").unwrap());
        assert_eq!(d.get_str("triaged_by").unwrap(), "revoker");
    }
    assert!(!get_doc(c).await.get_bool("is_rotated").unwrap_or(false));
    let notes = t
        .app
        .db
        .collection::<Document>("framework_note")
        .count_documents(doc! {"object_id": a.to_hex()})
        .await
        .unwrap();
    assert_eq!(notes, 1);
    vendor.verify().await;
    t.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn assignees_get_email_and_deadline_reminders() {
    use chitragupta::framework::mail::outbox;
    let t = TestApp::new("notify").await;
    let lead = t.user("lead", common::password(), true).await;
    let dev = chitragupta::framework::auth::create_user(
        &t.app,
        "dev",
        "dev@example.test",
        Some(common::password()),
        false,
    )
    .await
    .unwrap();
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let id = results
        .create(doc! {
            "file_path": "config/.env", "file_line": 7, "secret_type": "cg-test-token",
            "secret_value": "cgtest_eeeeeeeeeeeeeeeeeeee", "is_verified": true,
        })
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();

    // Assigned by someone else through the API: one email.
    let key = chitragupta::framework::auth::create_token(&t.app, lead.id, "ci")
        .await
        .unwrap();
    let auth = format!("Token {key}");
    let url = format!("/api/core/secret-scan-results/{}/", id.to_hex());
    let body = json!({"assignee": dev.id.to_hex()});
    let (s, v) = t.json(send_json("PATCH", &url, Some(&auth), &body)).await;
    assert_eq!(s, 200, "{v}");
    let sent = outbox(&t.app);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0].to, "dev@example.test");
    assert!(
        sent[0].subject.contains("cg-test-token secret (live)"),
        "{}",
        sent[0].subject
    );
    assert!(sent[0].body.contains("Location: config/.env:7"));
    assert!(sent[0].body.contains(&format!(
        "/admin/core/secretscanresult/{}/change/",
        id.to_hex()
    )));
    assert!(!sent[0].body.contains("cgtest_"), "never the secret");

    // Saving it again does not announce it again.
    let body = json!({"severity": "critical"});
    let (s, _) = t.json(send_json("PATCH", &url, Some(&auth), &body)).await;
    assert_eq!(s, 200);
    assert_eq!(outbox(&t.app).len(), 1);

    // Taking it yourself sends nothing, and a later save does not either.
    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/secret-scan-results/actions/assign_to_me/",
            Some(&auth),
            &json!({"ids": [id.to_hex()]}),
        ))
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = t
        .json(send_json(
            "PATCH",
            &url,
            Some(&auth),
            &json!({"severity": "high"}),
        ))
        .await;
    assert_eq!(s, 200);
    assert_eq!(outbox(&t.app).len(), 1);

    // Reminders: the overdue finding of dev, nothing for the lead (no email).
    let past = mongodb::bson::DateTime::from_millis(
        mongodb::bson::DateTime::now().timestamp_millis() - 86_400_000,
    );
    results
        .collection()
        .update_one(
            doc! {"_id": id},
            doc! {"$set": {"assignee_id": dev.id, "due_at": past}},
        )
        .await
        .unwrap();
    results
        .create(doc! {
            "file_path": "b", "secret_type": "cg-test-token", "secret_value": "x",
            "assignee_id": lead.id, "due_at": past,
        })
        .await
        .unwrap();
    let out = run(&t, "remind_deadlines", json!({})).await;
    assert_eq!(out["people"], 1, "{out}");
    assert_eq!(out["sent"], 1);
    let sent = outbox(&t.app);
    let r = sent.last().unwrap();
    assert_eq!(r.to, "dev@example.test");
    assert_eq!(r.subject, "[Chitragupta] 1 overdue on your plate");
    assert!(r.body.contains("OVERDUE: cg-test-token secret"));
    t.finish().await;
}
