//! Integrations: the GitHub webhook, Prometheus metrics, expiring risk
//! acceptance and GitHub issues for findings.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chitragupta::core::models::{ASSET, REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use chitragupta::framework::tasks::worker;
use common::*;
use hmac::{Hmac, Mac};
use mongodb::bson::{Document, doc};
use serde_json::{Value, json};
use sha2::Sha256;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn webhook_secret() -> String {
    format!("whs-{}-{}", std::process::id(), line!())
}

fn sign(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn delivery(event: &str, id: &str, body: &Value, signature: Option<&str>) -> Request<Body> {
    let mut b = Request::post("/webhooks/github")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header("X-GitHub-Event", event)
        .header("X-GitHub-Delivery", id);
    if let Some(s) = signature {
        b = b.header("X-Hub-Signature-256", s);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

async fn seed_repo(t: &TestApp) -> (Document, Document) {
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "github", "is_organization": true})
        .await
        .unwrap();
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"https_url": "https://github.com/acme/api.git", "ssh_url": "git@github.com:acme/api.git",
                      "owner_id": owner.get_object_id("_id").unwrap(), "name": "api"})
        .await
        .unwrap();
    (owner, repo)
}

fn repository(owner: &str, name: &str) -> Value {
    json!({
        "name": name,
        "full_name": format!("{owner}/{name}"),
        "clone_url": format!("https://github.com/{owner}/{name}.git"),
        "html_url": format!("https://github.com/{owner}/{name}"),
        "owner": {"login": owner},
    })
}

async fn tasks_queued(t: &TestApp) -> Vec<(String, Value)> {
    let (recent, _) = t.app.queue.recent(0, 50).await.unwrap();
    recent
        .into_iter()
        .map(|r| (r.task.clone(), Value::Object(r.kwargs.clone())))
        .collect()
}

#[tokio::test]
async fn github_webhook_queues_scans_and_imports() {
    let secret = webhook_secret();
    // Off without a secret.
    let off = TestApp::new("webhook_off").await;
    let body = json!({"zen": "hi"});
    let (s, _) = off
        .json(delivery(
            "ping",
            "d0",
            &body,
            Some(&sign("x", body.to_string().as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    off.finish().await;

    let t = TestApp::with(
        "webhook",
        |s| s.github.webhook_secret = Some(secret.clone()),
        |_| {},
    )
    .await;
    let (_, repo) = seed_repo(&t).await;
    let repo_pk = repo.get_object_id("_id").unwrap().to_hex();

    // Signatures: missing, wrong and right. Markup in the body must reach the
    // check untouched (the sanitizer would otherwise rewrite it).
    let ping = json!({"zen": "<b>Design for failure.</b>", "hook_id": 1});
    let raw = ping.to_string();
    let (s, _) = t.json(delivery("ping", "d1", &ping, None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _) = t
        .json(delivery(
            "ping",
            "d1",
            &ping,
            Some(&sign("wrong", raw.as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, v) = t
        .json(delivery(
            "ping",
            "d1",
            &ping,
            Some(&sign(&secret, raw.as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["pong"], true);

    // A push queues a scan of the repository, once per delivery.
    let push = json!({"ref": "refs/heads/main", "after": "abc", "repository": repository("acme", "api"),
                      "head_commit": {"message": "<script>x</script> fix"}});
    let sig = sign(&secret, push.to_string().as_bytes());
    let (s, v) = t.json(delivery("push", "d2", &push, Some(&sig))).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["repo"], repo_pk.as_str());
    assert_eq!(v["queued"][0]["task"], "scan_repo");
    let (s, v) = t.json(delivery("push", "d2", &push, Some(&sig))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["duplicate"], true);
    let queued = tasks_queued(&t).await;
    assert_eq!(
        queued.iter().filter(|(n, _)| n == "scan_repo").count(),
        1,
        "{queued:?}"
    );
    assert!(
        queued
            .iter()
            .any(|(n, kw)| n == "scan_repo" && kw["repo_pk"] == repo_pk.as_str())
    );

    // A deleted branch is not scanned.
    let gone =
        json!({"ref": "refs/heads/old", "deleted": true, "repository": repository("acme", "api")});
    let (s, v) = t
        .json(delivery(
            "push",
            "d3",
            &gone,
            Some(&sign(&secret, gone.to_string().as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["ignored"].is_string());

    // Alerts queue the matching import.
    for (event, task) in [
        ("secret_scanning_alert", "fetch_secret_scanning_alerts"),
        ("code_scanning_alert", "fetch_code_scanning_alerts"),
        ("dependabot_alert", "fetch_dependabot_alerts"),
    ] {
        let p = json!({"action": "created", "repository": repository("acme", "api")});
        let (s, v) = t
            .json(delivery(
                event,
                &format!("a-{event}"),
                &p,
                Some(&sign(&secret, p.to_string().as_bytes())),
            ))
            .await;
        assert_eq!(s, StatusCode::ACCEPTED, "{event}: {v}");
        assert_eq!(v["queued"][0]["task"], task);
    }

    // An unknown repository of a known owner: fetch the owner's repositories.
    let p = json!({"ref": "refs/heads/main", "repository": repository("acme", "new-service")});
    let (s, v) = t
        .json(delivery(
            "push",
            "d4",
            &p,
            Some(&sign(&secret, p.to_string().as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    assert_eq!(v["queued"][0]["task"], "fetch_owner_repos_task");
    // ... and of an unknown owner: nothing.
    let p = json!({"ref": "refs/heads/main", "repository": repository("someone-else", "x")});
    let (s, v) = t
        .json(delivery(
            "push",
            "d5",
            &p,
            Some(&sign(&secret, p.to_string().as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["ignored"].is_string());

    // Events we do not handle are acknowledged.
    let p = json!({"action": "opened"});
    let (s, v) = t
        .json(delivery(
            "issues",
            "d6",
            &p,
            Some(&sign(&secret, p.to_string().as_bytes())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["ignored"], "event not handled");
    t.finish().await;
}

async fn run(t: &TestApp, task: &str) -> Value {
    let bound = t.app.tasks.bind(task, &[], &Default::default()).unwrap();
    worker::run_now(&t.app, task, bound).await.unwrap()
}

async fn seed_vulns(t: &TestApp, repo: &Document, n: usize) -> Vec<mongodb::bson::oid::ObjectId> {
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": repo.get_object_id("_id").unwrap()})
        .await
        .unwrap()
        .unwrap();
    let mut ids = vec![];
    for i in 0..n {
        let v = t
            .app
            .objects(VULNERABILITY)
            .unwrap()
            .create(
                doc! {"asset_id": asset.get_object_id("_id").unwrap(), "source": "dependabot",
                "external_id": format!("x{i}"), "title": format!("lodash {i}"), "severity": "high",
                "state": "open"},
            )
            .await
            .unwrap();
        ids.push(v.get_object_id("_id").unwrap());
    }
    ids
}

#[tokio::test]
async fn accepted_risks_expire_and_reopen() {
    let t = TestApp::new("risk_expiry").await;
    t.user("admin", password(), true).await;
    let auth = basic("admin", password());
    let (_, repo) = seed_repo(&t).await;
    let ids = seed_vulns(&t, &repo, 3).await;
    let vulns = t.app.objects(VULNERABILITY).unwrap();

    let (s, v) = t
        .json(get("/api/core/vulnerabilities/actions/", Some(&auth)))
        .await;
    assert_eq!(s, StatusCode::OK);
    for name in ["accept_risk_30", "accept_risk_90", "mark_accepted_risk"] {
        assert!(
            v.as_array().unwrap().iter().any(|a| a["name"] == name),
            "{name}: {v}"
        );
    }

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/vulnerabilities/actions/accept_risk_30/",
            Some(&auth),
            &json!({"ids": [ids[0].to_hex(), ids[1].to_hex()]}),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(
        v["message"]
            .as_str()
            .unwrap()
            .starts_with("2 vulnerabilities were set to accepted risk until "),
        "{v}"
    );
    let d = vulns.get(ids[0]).await.unwrap().unwrap();
    assert_eq!(d.get_str("state").unwrap(), "accepted_risk");
    let until = d.get_datetime("accepted_until").unwrap().to_chrono();
    let days = (until - chrono::Utc::now()).num_hours() as f64 / 24.0;
    assert!((29.9..=30.1).contains(&days), "{days}");
    assert!(
        d.get("due_at").is_none_or(|v| v.as_null().is_some()),
        "closed: no deadline"
    );

    // Accepted for good: no expiry, and it clears an earlier one.
    t.json(send_json(
        "POST",
        "/api/core/vulnerabilities/actions/mark_accepted_risk/",
        Some(&auth),
        &json!({"ids": [ids[1].to_hex(), ids[2].to_hex()]}),
    ))
    .await;
    let d = vulns.get(ids[1]).await.unwrap().unwrap();
    assert!(d.get("accepted_until").unwrap().as_null().is_some());

    // Nothing has expired yet.
    assert_eq!(run(&t, "reopen_expired_risks").await["reopened"], 0);
    // The first acceptance runs out.
    let past = mongodb::bson::DateTime::from_chrono(chrono::Utc::now() - chrono::Duration::days(1));
    vulns
        .collection()
        .update_one(
            doc! {"_id": ids[0]},
            doc! {"$set": {"accepted_until": past}},
        )
        .await
        .unwrap();
    assert_eq!(run(&t, "reopen_expired_risks").await["reopened"], 1);
    let d = vulns.get(ids[0]).await.unwrap().unwrap();
    assert_eq!(d.get_str("state").unwrap(), "open");
    assert!(d.get("accepted_until").unwrap().as_null().is_some());
    assert!(d.get_datetime("due_at").is_ok(), "open again: due again");
    assert_eq!(d.get_str("triaged_by").unwrap(), "risk acceptance expired");
    for id in &ids[1..] {
        let d = vulns.get(*id).await.unwrap().unwrap();
        assert_eq!(d.get_str("state").unwrap(), "accepted_risk");
    }
    // The audit log says why.
    let log = t
        .app
        .objects(chitragupta::framework::audit::LOG_ENTRY)
        .unwrap()
        .find_one(doc! {"object_id": ids[0].to_hex(), "action": "reopen"})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        log.get_str("message").unwrap(),
        "The accepted risk expired; reopened."
    );

    t.finish().await;
}

async fn action(
    t: &TestApp,
    auth: &str,
    endpoint: &str,
    name: &str,
    ids: &[mongodb::bson::oid::ObjectId],
) -> String {
    let ids: Vec<String> = ids.iter().map(|i| i.to_hex()).collect();
    let (s, v) = t
        .json(send_json(
            "POST",
            &format!("/api/core/{endpoint}/actions/{name}/"),
            Some(auth),
            &json!({"ids": ids}),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{name}: {v}");
    v["message"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn github_issues_for_findings() {
    let gh = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/api/issues"))
        .respond_with(ResponseTemplate::new(201).set_body_json(
            json!({"number": 7, "html_url": "https://github.com/acme/api/issues/7"}),
        ))
        .expect(2)
        .mount(&gh)
        .await;
    Mock::given(method("POST"))
        .and(path("/repos/acme/api/issues/7/comments"))
        .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": 1})))
        .expect(2)
        .mount(&gh)
        .await;
    Mock::given(method("PATCH"))
        .and(path("/repos/acme/api/issues/7"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"state": "closed"})))
        .expect(2)
        .mount(&gh)
        .await;
    let gh_uri = gh.uri();
    let token = format!("ghp_{}", "t".repeat(8));
    let t = TestApp::with(
        "issues",
        |s| {
            s.github.api_url = gh_uri;
            s.github.token = Some(token);
            s.alerts.site_url = Some("https://cg.example.com".into());
            s.issue_labels = vec!["security".into(), "chitragupta".into()];
        },
        |_| {},
    )
    .await;
    t.user("admin", password(), true).await;
    let auth = basic("admin", password());
    let (owner, repo) = seed_repo(&t).await;
    t.app
        .objects(REPO)
        .unwrap()
        .update(
            repo.get_object_id("_id").unwrap(),
            doc! {"is_private": true},
        )
        .await
        .unwrap();
    let public = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"https_url": "https://github.com/acme/site.git", "ssh_url": "git@github.com:acme/site.git",
                      "owner_id": owner.get_object_id("_id").unwrap(), "name": "site", "is_private": false})
        .await
        .unwrap();
    let value = format!("cgtest_{}_{}", std::process::id(), "q".repeat(12));
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let mut secrets = vec![];
    for r in [&repo, &public] {
        let d = results
            .create(
                doc! {"file_path": ".env", "file_line": 3, "secret_type": "aws-access-key",
                "secret_value": &value, "secret_parts": {"key": &value}, "source": "kubera",
                "severity": "critical", "repo_id": r.get_object_id("_id").unwrap()},
            )
            .await
            .unwrap();
        secrets.push(d.get_object_id("_id").unwrap());
    }
    let vulns = seed_vulns(&t, &repo, 1).await;

    let msg = action(&t, &auth, "secret-scan-results", "open_issue", &secrets).await;
    assert_eq!(
        msg,
        "1 issue opened, 1 skipped: public repository (an issue would make the finding public)."
    );
    let msg = action(
        &t,
        &auth,
        "secret-scan-results",
        "open_issue",
        &secrets[..1],
    )
    .await;
    assert_eq!(msg, "0 issues opened, 1 already had one.");
    let msg = action(&t, &auth, "vulnerabilities", "open_issue", &vulns).await;
    assert_eq!(msg, "1 issue opened.");
    let d = results.get(secrets[0]).await.unwrap().unwrap();
    assert_eq!(
        d.get_str("issue_url").unwrap(),
        "https://github.com/acme/api/issues/7"
    );
    assert!(
        results
            .get(secrets[1])
            .await
            .unwrap()
            .unwrap()
            .get_str("issue_url")
            .is_err()
    );

    // What GitHub received: labels, a link back, never the secret.
    let received = gh.received_requests().await.unwrap();
    let opened: Vec<Value> = received
        .iter()
        .filter(|r| r.url.path() == "/repos/acme/api/issues")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(opened.len(), 2);
    for o in &opened {
        assert!(
            !o.to_string().contains(&value),
            "secret leaked into an issue"
        );
        assert_eq!(o["labels"], json!(["security", "chitragupta"]));
        assert!(
            o["body"]
                .as_str()
                .unwrap()
                .contains("https://cg.example.com/admin/core/")
        );
    }
    assert_eq!(opened[0]["title"], "Leaked aws-access-key secret in .env");
    assert_eq!(opened[1]["title"], "lodash 0");

    // Nothing is closed yet; then the secret is rotated, then the
    // vulnerability dismissed as a false positive.
    assert_eq!(run(&t, "close_resolved_issues").await["closed"], 0);
    action(
        &t,
        &auth,
        "secret-scan-results",
        "mark_rotated",
        &secrets[..1],
    )
    .await;
    assert_eq!(run(&t, "close_resolved_issues").await["closed"], 1);
    action(&t, &auth, "vulnerabilities", "mark_false_positive", &vulns).await;
    assert_eq!(run(&t, "close_resolved_issues").await["closed"], 1);
    assert_eq!(run(&t, "close_resolved_issues").await["closed"], 0);
    let received = gh.received_requests().await.unwrap();
    let closes: Vec<Value> = received
        .iter()
        .filter(|r| r.method.as_str() == "PATCH")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(closes[0]["state_reason"], "completed");
    assert_eq!(closes[1]["state_reason"], "not_planned");
    let comments: Vec<Value> = received
        .iter()
        .filter(|r| r.url.path().ends_with("/comments"))
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .collect();
    assert_eq!(
        comments[0]["body"],
        "Closed in Chitragupta: the secret was rotated."
    );
    assert_eq!(
        comments[1]["body"],
        "Closed in Chitragupta: marked as false positive."
    );
    t.finish().await;
}

#[tokio::test]
async fn prometheus_metrics() {
    let off = TestApp::new("metrics_off").await;
    let (s, _, _) = off.request(get("/metrics", None)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    off.finish().await;

    let token = format!("m-{}", std::process::id());
    let tok = token.clone();
    let t = TestApp::with("metrics", move |s| s.metrics_token = Some(tok), |_| {}).await;
    let (_, repo) = seed_repo(&t).await;
    let vulns = seed_vulns(&t, &repo, 2).await;
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let value = format!("cgtest_{}_{}", std::process::id(), "m".repeat(12));
    for (live, rotated) in [(true, false), (false, false), (false, true)] {
        results
            .create(
                doc! {"file_path": ".env", "secret_type": "aws-access-key", "secret_value": &value,
                "source": "kubera", "severity": "critical", "is_verified": live,
                "is_rotated": rotated, "repo_id": repo.get_object_id("_id").unwrap()},
            )
            .await
            .unwrap();
    }
    let past = mongodb::bson::DateTime::from_chrono(chrono::Utc::now() - chrono::Duration::days(2));
    t.app
        .objects(VULNERABILITY)
        .unwrap()
        .collection()
        .update_one(doc! {"_id": vulns[0]}, doc! {"$set": {"due_at": past}})
        .await
        .unwrap();

    let (s, h, _) = t.request(get("/metrics", None)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(h["www-authenticate"], "Bearer");
    let (s, _, _) = t.request(get("/metrics", Some("Bearer wrong"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, h, body) = t
        .request(get("/metrics", Some(&format!("Bearer {token}"))))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        h[header::CONTENT_TYPE.as_str()]
            .to_str()
            .unwrap()
            .starts_with("text/plain; version=0.0.4")
    );
    let text = String::from_utf8(body).unwrap();
    for line in [
        "chitragupta_findings_open{kind=\"secret\",severity=\"critical\"} 2",
        "chitragupta_findings_open{kind=\"vulnerability\",severity=\"high\"} 2",
        "chitragupta_findings_overdue{kind=\"vulnerability\"} 1",
        "chitragupta_findings_unassigned{kind=\"secret\"} 2",
        "chitragupta_secrets_live 1",
        "chitragupta_repositories 1",
        "chitragupta_repositories_stale 1",
        "# TYPE chitragupta_findings_open gauge",
    ] {
        assert!(
            text.lines().any(|l| l == line),
            "missing {line:?} in\n{text}"
        );
    }
    let pending = t.app.queue.pending().await.unwrap();
    assert!(
        text.lines()
            .any(|l| l == format!("chitragupta_tasks_pending {pending}"))
    );
    assert!(!text.contains(&value) && !text.contains("acme"));
    t.finish().await;
}
