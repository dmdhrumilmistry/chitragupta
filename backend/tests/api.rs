//! REST API and admin: permissions, CRUD, filters, redaction, trigger-task.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chitragupta::core::models::{ASSET, REPO, REPO_OWNER, SECRET_SCAN_RESULT, VULNERABILITY};
use common::*;
use mongodb::bson::doc;
use serde_json::json;

#[tokio::test]
async fn trigger_task_permissions_and_validation() {
    let t = TestApp::new("trigger").await;
    t.user("admin", password(), true).await;
    t.user("bob", password(), false).await;
    let admin = basic("admin", password());
    let bob = basic("bob", password());
    let body = json!({"task_name": "sync_user_repos"});

    let (s, v) = t
        .json(send_json("POST", "/api/core/trigger-task/", None, &body))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN, "{v}");
    assert_eq!(v["detail"], "Authentication credentials were not provided.");

    let (s, _) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&bob),
            &body,
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, _) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&basic("admin", &password()[1..])),
            &body,
        ))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&admin),
            &body,
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["status"], "Task triggered successfully");
    let id = v["task_id"].as_str().unwrap().to_string();
    assert_eq!(t.app.queue.pending().await.unwrap(), 1);

    let (s, v) = t
        .json(get(&format!("/api/core/tasks/{id}/"), Some(&admin)))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["task"], "sync_user_repos");
    assert_eq!(v["state"], "PENDING");

    // The old Celery task name still works.
    let (s, _) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&admin),
            &json!({"task_name": "trigger_trufflehog_scan_for_all_repos", "kwargs": {"only_verified": true}}),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&admin),
            &json!({"task_name": "rm_rf"}),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"], "Task 'rm_rf' is not allowed or does not exist.");

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&admin),
            &json!({"task_name": "scan_repo", "kwargs": {"nope": 1}}),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(v["error"].as_str().unwrap().contains("nope"), "{v}");

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/trigger-task/",
            Some(&admin),
            &json!({}),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["task_name"][0], "This field is required.");

    // Positional arguments, from a form.
    let req = Request::post("/api/core/trigger-task/")
        .header(header::HOST, "localhost")
        .header(header::AUTHORIZATION, &admin)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from("task_name=scan_repo&args=%5B%22abc%22%5D"))
        .unwrap();
    let (s, v) = t.json(req).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    t.finish().await;
}

#[tokio::test]
async fn crud_filters_and_signals() {
    let t = TestApp::new("crud").await;
    t.user("admin", password(), true).await;
    let admin = basic("admin", password());

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/repo-owners/",
            Some(&admin),
            &json!({"name": "acme", "is_organization": true}),
        ))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["platform"], "github");
    let owner_id = v["id"].as_str().unwrap().to_string();
    // post_save: the owner's repositories are fetched in the background.
    let (recent, _) = t.app.queue.recent(0, 10).await.unwrap();
    assert_eq!(recent[0].task, "fetch_owner_repos_task");
    assert_eq!(recent[0].kwargs["instance_pk"], owner_id.as_str());

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/repo-owners/",
            Some(&admin),
            &json!({"name": "acme"}),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["name"][0], "repo owner with this name already exists.");

    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/repos/",
            Some(&admin),
            &json!({"https_url": "https://github.com/acme/api.git", "ssh_url": "git@github.com:acme/api.git",
                    "owner": owner_id, "name": "api"}),
        ))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["owner"]["name"], "acme", "the owner is expanded: {v}");
    let repo_id = v["id"].as_str().unwrap().to_string();
    // post_save: a repository becomes an asset.
    let (s, v) = t
        .json(get("/api/core/assets/?repo__name=api", Some(&admin)))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["count"], 1);
    assert_eq!(v["results"][0]["domain"], "https://github.com/acme/api.git");

    for i in 0..12 {
        t.app
            .objects(REPO)
            .unwrap()
            .create(doc! {"https_url": format!("https://github.com/acme/r{i}.git"), "ssh_url": format!("git@github.com:acme/r{i}.git"),
                          "owner_id": mongodb::bson::oid::ObjectId::parse_str(&owner_id).unwrap(), "name": format!("r{i}")})
            .await
            .unwrap();
    }
    let (_, v) = t
        .json(get("/api/core/repos/?owner__name=acme", Some(&admin)))
        .await;
    assert_eq!(v["count"], 13);
    assert_eq!(v["results"].as_array().unwrap().len(), 10);
    assert!(v["next"].as_str().unwrap().contains("page=2"));
    let (_, v) = t
        .json(get("/api/core/repos/?search=r1", Some(&admin)))
        .await;
    assert_eq!(v["count"], 3, "r1, r10, r11: {v}");
    let (_, v) = t
        .json(get("/api/core/repos/?owner__name=nobody", Some(&admin)))
        .await;
    assert_eq!(v["count"], 0);

    let (s, v) = t
        .json(send_json(
            "PATCH",
            &format!("/api/core/repos/{repo_id}/"),
            Some(&admin),
            &json!({"is_private": true}),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["is_private"], true);

    // Deleting the owner cascades to its repositories and their assets.
    let (s, _, _) = t
        .request(
            Request::delete(format!("/api/core/repo-owners/{owner_id}/"))
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, &admin)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(
        t.app.objects(REPO).unwrap().count(doc! {}).await.unwrap(),
        0
    );
    assert_eq!(
        t.app
            .objects("core.asset")
            .unwrap()
            .count(doc! {})
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        t.app
            .objects(REPO_OWNER)
            .unwrap()
            .count(doc! {})
            .await
            .unwrap(),
        0
    );
    t.finish().await;
}

#[tokio::test]
async fn secrets_are_redacted_for_non_superusers() {
    let t = TestApp::new("redact").await;
    t.user("admin", password(), true).await;
    t.user("viewer", password(), false).await;
    let secret = sample_github_token();
    t.app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .create(doc! {"file_path": ".env", "secret_type": "github-token", "secret_value": &secret})
        .await
        .unwrap();

    let (s, v) = t.json(get("/api/core/secret-scan-results/", None)).await;
    assert_eq!(
        s,
        StatusCode::FORBIDDEN,
        "anonymous reads are off by default: {v}"
    );

    let (s, v) = t
        .json(get(
            "/api/core/secret-scan-results/",
            Some(&basic("viewer", password())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let shown = v["results"][0]["secret_value"].as_str().unwrap();
    assert_ne!(shown, secret);
    assert!(!shown.contains(&secret[8..]), "{shown}");

    let (_, v) = t
        .json(get(
            "/api/core/secret-scan-results/",
            Some(&basic("admin", password())),
        ))
        .await;
    assert_eq!(v["results"][0]["secret_value"], secret.as_str());

    // Writes need model permissions.
    let (s, _) = t
        .json(send_json(
            "POST",
            "/api/core/repo-owners/",
            Some(&basic("viewer", password())),
            &json!({"name": "x"}),
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.finish().await;
}

#[tokio::test]
async fn api_tokens_and_schema() {
    let t = TestApp::new("tokens").await;
    let u = t.user("admin", password(), true).await;
    let key = chitragupta::framework::auth::create_token(&t.app, u.id, "ci")
        .await
        .unwrap();
    let (s, v) = t
        .json(get("/api/core/", Some(&format!("Token {key}"))))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(v["repos"].as_str().unwrap().ends_with("/api/core/repos/"));
    let (s, _) = t.json(get("/api/core/", Some("Token cg_wrong"))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    let (s, v) = t.json(get("/api/core/schema.json", None)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["openapi"], "3.0.3");
    assert!(v["paths"]["/api/core/trigger-task/"]["post"].is_object());
    assert!(v["paths"]["/api/core/repos/"]["get"].is_object());

    let (s, _) = t.json(get("/healthz", None)).await;
    assert_eq!(s, StatusCode::OK);
    t.finish().await;
}

fn cookies(headers: &axum::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|c| c.split(';').next()?.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[tokio::test]
async fn admin_login_and_changelist() {
    let t = TestApp::new("admin").await;
    t.user("admin", password(), true).await;

    let (s, h, _) = t.request(get("/admin/", None)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(
        h[header::LOCATION]
            .to_str()
            .unwrap()
            .starts_with("/admin/login/")
    );

    let (s, h, body) = t.request(get("/admin/login/", None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Chitragupta Admin Portal"));
    let csrf = cookies(&h)
        .into_iter()
        .find(|(k, _)| k == "csrftoken")
        .unwrap()
        .1;

    let login = |pass: &str, token: &str| {
        Request::post("/admin/login/")
            .header(header::HOST, "localhost")
            .header(header::ORIGIN, "http://localhost")
            .header(header::COOKIE, format!("csrftoken={csrf}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrfmiddlewaretoken={token}&username=admin&password={pass}&next=/admin/core/repo/"
            )))
            .unwrap()
    };
    let (s, _, _) = t.request(login(password(), "x")).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "a wrong CSRF token is refused");
    let empty = Request::post("/admin/login/")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, "csrftoken=")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrfmiddlewaretoken=&username=admin&password={}",
            password()
        )))
        .unwrap();
    let (s, _, _) = t.request(empty).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "an empty CSRF pair is refused");
    let (s, _, body) = t.request(login(&password()[1..], &csrf)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("correct username and password"));

    let (s, h, _) = t.request(login(password(), &csrf)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h[header::LOCATION], "/admin/core/repo/");
    let session = cookies(&h)
        .into_iter()
        .find(|(k, _)| k == "sessionid")
        .unwrap()
        .1;
    let with_session = |uri: &str| {
        Request::get(uri)
            .header(header::HOST, "localhost")
            .header(
                header::COOKIE,
                format!("sessionid={session}; csrftoken={csrf}"),
            )
            .body(Body::empty())
            .unwrap()
    };
    for page in [
        "/admin/",
        "/admin/core/repo/",
        "/admin/core/repoowner/add/",
        "/admin/core/secretscanresult/?is_verified__exact=1",
        "/admin/core/vulnerability/",
        "/admin/auth/user/",
        "/admin/tasks/",
    ] {
        let (s, _, body) = t.request(with_session(page)).await;
        assert_eq!(
            s,
            StatusCode::OK,
            "{page}: {}",
            String::from_utf8_lossy(&body)
        );
    }

    // Add an owner through the admin form.
    let req = Request::post("/admin/core/repoowner/add/")
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(
            header::COOKIE,
            format!("sessionid={session}; csrftoken={csrf}"),
        )
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrfmiddlewaretoken={csrf}&name=globex&platform=github"
        )))
        .unwrap();
    let (s, h, body) = t.request(req).await;
    assert_eq!(
        s,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(h[header::LOCATION], "/admin/core/repoowner/");
    assert_eq!(
        t.app
            .objects(REPO_OWNER)
            .unwrap()
            .count(doc! {"name": "globex"})
            .await
            .unwrap(),
        1
    );
    t.finish().await;
}

#[tokio::test]
async fn admin_masks_secrets_for_non_superusers() {
    let t = TestApp::new("admin_secrets").await;
    let staff = t.user("triager", password(), false).await;
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .update_one(
            doc! {"_id": staff.id},
            doc! {"$set": {"is_staff": true, "permissions": ["core.view_secretscanresult", "core.change_secretscanresult"]}},
        )
        .await
        .unwrap();
    let secret = sample_github_token();
    let r = t
        .app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .create(doc! {"file_path": ".env", "secret_type": "github-token", "secret_value": &secret})
        .await
        .unwrap();
    let id = r.get_object_id("_id").unwrap().to_hex();

    let session = chitragupta::framework::auth::session::create(&t.app, staff.id)
        .await
        .unwrap();
    let csrf = "a".repeat(32);
    let cookie = format!("sessionid={}; csrftoken={csrf}", session.key);
    let url = format!("/admin/core/secretscanresult/{id}/change/");
    let (s, _, body) = t
        .request(
            Request::get(&url)
                .header(header::HOST, "localhost")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let html = String::from_utf8_lossy(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(
        !html.contains(&secret[6..]),
        "the secret leaks into the form"
    );

    // Saving the form (triage) keeps the secret.
    let req = Request::post(&url)
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, &cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(format!(
            "csrfmiddlewaretoken={csrf}&file_path=.env&secret_type=github-token&is_false_positive=on"
        )))
        .unwrap();
    let (s, _, body) = t.request(req).await;
    assert_eq!(
        s,
        StatusCode::SEE_OTHER,
        "{}",
        String::from_utf8_lossy(&body)
    );
    let saved = t
        .app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .get(r.get_object_id("_id").unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(saved.get_str("secret_value").unwrap(), secret);
    assert!(saved.get_bool("is_false_positive").unwrap());
    t.finish().await;
}

/// A staff member with these permissions, and their session cookie.
async fn staff_cookie(t: &TestApp, name: &str, perms: &[&str]) -> (String, String) {
    let staff = t.user(name, password(), false).await;
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .update_one(
            doc! {"_id": staff.id},
            doc! {"$set": {"is_staff": true, "permissions": perms}},
        )
        .await
        .unwrap();
    let session = chitragupta::framework::auth::session::create(&t.app, staff.id)
        .await
        .unwrap();
    let csrf = "b".repeat(32);
    (format!("sessionid={}; csrftoken={csrf}", session.key), csrf)
}

fn admin_post(url: &str, cookie: &str, body: String) -> Request<Body> {
    Request::post(url)
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

#[tokio::test]
async fn admin_triage_actions() {
    let t = TestApp::new("admin_triage").await;
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let mut ids = vec![];
    for path in [".env", "config.yml", "keep.txt"] {
        let d = results
            .create(doc! {"file_path": path, "secret_type": "github-token", "secret_value": "x"})
            .await
            .unwrap();
        ids.push(d.get_object_id("_id").unwrap());
    }
    let url = "/admin/core/secretscanresult/";

    // Viewing only: no actions offered, none accepted.
    let (viewer, csrf) = staff_cookie(&t, "viewer", &["core.view_secretscanresult"]).await;
    let page = |cookie: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (_, _, body) = t.request(page(&viewer)).await;
    assert!(!String::from_utf8_lossy(&body).contains("mark_false_positive"));
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=mark_false_positive&_selected_action={}",
        ids[0].to_hex()
    );
    let (s, _, _) = t.request(admin_post(url, &viewer, form)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (triager, csrf) = staff_cookie(
        &t,
        "triager",
        &[
            "core.view_secretscanresult",
            "core.change_secretscanresult",
            "core.change_vulnerability",
        ],
    )
    .await;
    let (_, _, body) = t.request(page(&triager)).await;
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("Mark selected as false positives"), "{html}");
    assert!(
        !html.contains("delete_selected"),
        "deleting needs the delete permission"
    );

    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=mark_false_positive&_selected_action={}&_selected_action={}",
        ids[0].to_hex(),
        ids[1].to_hex()
    );
    let (s, _, _) = t.request(admin_post(url, &triager, form)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (_, _, body) = t.request(page(&triager)).await;
    assert!(String::from_utf8_lossy(&body).contains("2 secrets were marked as false positives."));
    for (i, id) in ids.iter().enumerate() {
        let d = results.get(*id).await.unwrap().unwrap();
        assert_eq!(d.get_bool("is_false_positive").unwrap_or(false), i < 2);
        assert_eq!(d.get_str("triaged_by").ok(), (i < 2).then_some("triager"));
    }

    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=mark_rotated&_selected_action={}",
        ids[2].to_hex()
    );
    t.request(admin_post(url, &triager, form)).await;
    let d = results.get(ids[2]).await.unwrap().unwrap();
    assert!(d.get_bool("is_rotated").unwrap());
    assert!(d.get_datetime("rotated_at").is_ok());

    // Re-verification is queued as a task.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=reverify&_selected_action={}",
        ids[2].to_hex()
    );
    t.request(admin_post(url, &triager, form)).await;
    assert_eq!(t.app.queue.pending().await.unwrap(), 1);

    // Vulnerabilities: states.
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
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": repo.get_object_id("_id").unwrap()})
        .await
        .unwrap()
        .unwrap();
    let vulns = t.app.objects(VULNERABILITY).unwrap();
    let v = vulns
        .create(
            doc! {"asset_id": asset.get_object_id("_id").unwrap(), "source": "dependabot",
            "external_id": "x", "title": "t"},
        )
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=mark_accepted_risk&_selected_action={}",
        v.to_hex()
    );
    let (s, _, _) = t
        .request(admin_post("/admin/core/vulnerability/", &triager, form))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = vulns.get(v).await.unwrap().unwrap();
    assert_eq!(d.get_str("state").unwrap(), "accepted_risk");
    t.finish().await;
}

#[tokio::test]
async fn dashboard_stats_and_exports() {
    let t = TestApp::new("dashboard").await;
    t.user("admin", password(), true).await;
    t.user("bob", password(), false).await;
    let admin = basic("admin", password());
    let bob = basic("bob", password());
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
    let repo_id = repo.get_object_id("_id").unwrap();
    let secret = sample_github_token();
    let results = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    for (path, live, fp) in [
        ("=cmd|' /C calc'!A0", true, false),
        ("b.env", false, false),
        ("c.env", false, true),
    ] {
        results
            .create(doc! {"file_path": path, "secret_type": "github-pat", "secret_value": &secret,
                          "repo_id": repo_id, "is_verified": live, "is_false_positive": fp, "source": "kubera"})
            .await
            .unwrap();
    }
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"repo_id": repo_id})
        .await
        .unwrap()
        .unwrap();
    for (id, severity) in [("a", "critical"), ("b", "low"), ("c", "low")] {
        t.app
            .objects(VULNERABILITY)
            .unwrap()
            .create(
                doc! {"asset_id": asset.get_object_id("_id").unwrap(), "source": "dependabot",
                "external_id": id, "title": id, "severity": severity},
            )
            .await
            .unwrap();
    }

    let (s, _) = t.json(get("/api/core/stats/", None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t.json(get("/api/core/stats/", Some(&bob))).await;
    assert_eq!(s, StatusCode::FORBIDDEN, "stats need view permissions");
    let (s, v) = t.json(get("/api/core/stats/", Some(&admin))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["repositories"]["total"], 1);
    assert_eq!(v["repositories"]["never_scanned"], 1);
    assert_eq!(v["secrets"]["open"], 2);
    assert_eq!(v["secrets"]["live"], 1);
    assert_eq!(v["secrets"]["false_positives"], 1);
    assert_eq!(v["secrets"]["top_repositories"][0]["name"], "acme/api");
    assert_eq!(v["secrets"]["top_repositories"][0]["live"], 1);
    assert_eq!(v["vulnerabilities"]["open"], 3);
    assert_eq!(
        v["vulnerabilities"]["open_by_severity"],
        json!([
            {"name": "critical", "count": 1}, {"name": "low", "count": 2}
        ])
    );
    assert_eq!(
        v["vulnerabilities"]["top_repositories"][0]["name"],
        "acme/api"
    );
    let trend = v["trend"]["secrets"].as_array().unwrap();
    assert_eq!(trend.len(), 30);
    assert_eq!(trend[29]["count"], 3, "today's findings are counted");

    // The page.
    let staff = t.user("viewer", password(), false).await;
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .update_one(
            doc! {"_id": staff.id},
            doc! {"$set": {"is_staff": true, "permissions": ["core.view_secretscanresult", "core.view_vulnerability"]}},
        )
        .await
        .unwrap();
    let session = chitragupta::framework::auth::session::create(&t.app, staff.id)
        .await
        .unwrap();
    let cookie = format!("sessionid={}", session.key);
    let page = |url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let (s, _, body) = t.request(page("/admin/dashboard/")).await;
    let html = String::from_utf8_lossy(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("Security overview"));
    assert!(
        html.contains("acme/api") || html.contains("acme&#x2f;api"),
        "{html}"
    );
    assert!(html.contains("Needs rotation"));
    assert!(!html.contains(&secret[4..]), "no secret on the dashboard");
    let (_, _, body) = t.request(page("/admin/")).await;
    assert!(unescape(&body).contains("/admin/dashboard/"));

    // API export: the list's filters and redaction; spreadsheet formulas defused.
    let (s, h, body) = t
        .request(get(
            "/api/core/secret-scan-results/export/?format=csv&is_false_positive=false",
            Some(&bob),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        h[header::CONTENT_TYPE]
            .to_str()
            .unwrap()
            .starts_with("text/csv")
    );
    assert!(
        h[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .contains("secret-scan-results-")
    );
    let csv = String::from_utf8_lossy(&body);
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines.len(), 3, "{csv}");
    assert!(lines[0].starts_with("id,file_path,"), "{}", lines[0]);
    assert!(!csv.contains(&secret), "redacted for non-superusers");
    assert!(csv.contains("'=cmd"), "{csv}");
    let (s, h, body) = t
        .request(get(
            "/api/core/vulnerabilities/export/?format=json&severity=low",
            Some(&bob),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(h[header::CONTENT_TYPE], "application/json");
    let rows: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2);
    let (s, _) = t
        .json(get(
            "/api/core/vulnerabilities/export/?format=xlsx",
            Some(&bob),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = t.json(get("/api/core/vulnerabilities/export/", None)).await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // Admin export: the change list's columns and filters.
    let (s, _, body) = t
        .request(page("/admin/core/vulnerability/export/?severity=critical"))
        .await;
    assert_eq!(s, StatusCode::OK);
    let csv = String::from_utf8_lossy(&body);
    assert_eq!(csv.lines().count(), 2, "{csv}");
    assert!(csv.lines().next().unwrap().contains("Severity"), "{csv}");
    let (_, _, body) = t
        .request(page("/admin/core/vulnerability/?severity=low"))
        .await;
    assert!(unescape(&body).contains("/admin/core/vulnerability/export/?severity=low"));
    t.finish().await;
}

/// Page text with the escapes the templates use undone.
fn unescape(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .replace("&#x2f;", "/")
        .replace("&amp;", "&")
}

async fn set_user(t: &TestApp, id: mongodb::bson::oid::ObjectId, set: mongodb::bson::Document) {
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .update_one(doc! {"_id": id}, doc! {"$set": set})
        .await
        .unwrap();
}

async fn user_doc(t: &TestApp, id: mongodb::bson::oid::ObjectId) -> mongodb::bson::Document {
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .find_one(doc! {"_id": id})
        .await
        .unwrap()
        .unwrap()
}

fn perms(d: &mongodb::bson::Document) -> Vec<String> {
    let mut v: Vec<String> = d
        .get_array("permissions")
        .map(|a| {
            a.iter()
                .filter_map(|b| b.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

#[tokio::test]
async fn user_management_and_escalation_guards() {
    let t = TestApp::new("users").await;
    let root = t.user("root", password(), true).await;
    let carol = t.user("carol", password(), false).await;
    let (manager_cookie, csrf) = staff_cookie(
        &t,
        "manager",
        &[
            "auth.view_user",
            "auth.change_user",
            "core.view_repo",
            "framework.change_apitoken",
        ],
    )
    .await;
    let manager = t
        .app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .find_one(doc! {"username": "manager"})
        .await
        .unwrap()
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let get_as = |cookie: &str, url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    let page =
        |id: mongodb::bson::oid::ObjectId| format!("/admin/auth/user/{}/permissions/", id.to_hex());

    // The page: what the manager can and cannot grant.
    let (s, _, body) = t.request(get_as(&manager_cookie, &page(carol.id))).await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("Permissions of carol"));
    assert!(html.contains("Triager"), "roles are offered");
    let (_, _, body) = t
        .request(get_as(
            &manager_cookie,
            &format!("/admin/auth/user/{}/change/", carol.id.to_hex()),
        ))
        .await;
    assert!(
        unescape(&body).contains("/permissions/"),
        "linked from the user's page"
    );

    // Granting what one holds works.
    let form =
        format!("csrfmiddlewaretoken={csrf}&role=&is_active=on&is_staff=on&perm=core.view_repo");
    let (s, _, _) = t
        .request(admin_post(&page(carol.id), &manager_cookie, form))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = user_doc(&t, carol.id).await;
    assert_eq!(perms(&d), vec!["core.view_repo"]);
    assert!(d.get_bool("is_staff").unwrap());
    let logged = log_entries(
        &t,
        doc! {"object_id": carol.id.to_hex(), "action": "permissions"},
    )
    .await;
    assert_eq!(logged.len(), 1);
    let msg = logged[0].get_str("message").unwrap();
    assert!(
        msg.contains("core.view_repo") && msg.contains("is_staff"),
        "{msg}"
    );

    // Granting more than one holds does not.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&role=&is_active=on&is_staff=on&perm=core.view_repo&perm=core.delete_repo"
    );
    let (s, _, body) = t
        .request(admin_post(&page(carol.id), &manager_cookie, form))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("cannot grant permissions you do not have: core.delete_repo"));
    assert_eq!(perms(&user_doc(&t, carol.id).await), vec!["core.view_repo"]);
    let form = format!("csrfmiddlewaretoken={csrf}&role=Operator");
    let (s, _, _) = t
        .request(admin_post(&page(carol.id), &manager_cookie, form))
        .await;
    assert_eq!(s, StatusCode::OK, "nor through a role");

    // Superusers are out of reach, through every door.
    let (s, _, _) = t.request(get_as(&manager_cookie, &page(root.id))).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = t
        .request(get_as(
            &manager_cookie,
            &format!("/admin/auth/user/{}/password/", root.id.to_hex()),
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _, _) = t
        .request(admin_post(
            &format!("/admin/auth/user/{}/change/", root.id.to_hex()),
            &manager_cookie,
            format!("csrfmiddlewaretoken={csrf}&username=root&is_active=on"),
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    // No self-promotion through the generic form.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&username=manager&is_active=on&is_staff=on&is_superuser=on&permissions=auth.view_user%0Aauth.change_user%0Acore.view_repo%0Aframework.change_apitoken%0Acore.%2A"
    );
    let (s, _, body) = t
        .request(admin_post(
            &format!("/admin/auth/user/{}/change/", manager.to_hex()),
            &manager_cookie,
            form,
        ))
        .await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("Only a superuser can make someone a superuser"));
    assert!(html.contains("core.*"));
    let d = user_doc(&t, manager).await;
    assert!(!d.get_bool("is_superuser").unwrap_or(false));
    assert!(!perms(&d).contains(&"core.*".to_string()));

    // Nor self-demotion (a locked-out admin).
    let form = format!(
        "csrfmiddlewaretoken={csrf}&role=&is_active=on&perm=auth.view_user&perm=auth.change_user"
    );
    let (s, _, body) = t
        .request(admin_post(&page(manager), &manager_cookie, form))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("cannot remove your own staff status"));

    // A token keeps its user.
    let key = chitragupta::framework::auth::create_token(&t.app, manager, "ci")
        .await
        .unwrap();
    let token = t
        .app
        .db
        .collection::<mongodb::bson::Document>("framework_apitoken")
        .find_one(doc! {"user_id": manager})
        .await
        .unwrap()
        .unwrap();
    let tid = token.get_object_id("_id").unwrap();
    let (s, _, body) = t
        .request(admin_post(
            &format!("/admin/framework/apitoken/{}/change/", tid.to_hex()),
            &manager_cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&name=ci&user={}",
                root.id.to_hex()
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("cannot be changed"));
    let (s, v) = t
        .json(get(
            "/api/core/secret-scan-results/",
            Some(&format!("Token {key}")),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Bulk deactivation spares oneself and superusers.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=deactivate&_selected_action={}&_selected_action={}&_selected_action={}",
        root.id.to_hex(),
        manager.to_hex(),
        carol.id.to_hex()
    );
    let (s, _, _) = t
        .request(admin_post("/admin/auth/user/", &manager_cookie, form))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert!(user_doc(&t, root.id).await.get_bool("is_active").unwrap());
    assert!(user_doc(&t, manager).await.get_bool("is_active").unwrap());
    assert!(!user_doc(&t, carol.id).await.get_bool("is_active").unwrap());

    // A superuser applies a role.
    let session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let root_cookie = format!("sessionid={}; csrftoken={csrf}", session.key);
    let form = format!("csrfmiddlewaretoken={csrf}&role=Operator&is_active=on");
    let (s, _, _) = t
        .request(admin_post(&page(carol.id), &root_cookie, form))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = user_doc(&t, carol.id).await;
    assert_eq!(perms(&d), vec!["core.*", "framework.run_task"]);
    assert!(d.get_bool("is_staff").unwrap());
    let (_, _, body) = t.request(get_as(&root_cookie, &page(carol.id))).await;
    assert!(unescape(&body).contains("<dt>Role</dt><dd>Operator</dd>"));
    set_user(&t, carol.id, doc! {"is_active": true}).await;
    t.finish().await;
}

#[tokio::test]
async fn repo_admin_counts_facets_and_actions() {
    let t = TestApp::new("repoadmin").await;
    let root = t.user("root", password(), true).await;
    let session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let csrf = "a".repeat(32);
    let cookie = format!("sessionid={}; csrftoken={csrf}", session.key);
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
    for (name, private) in [("api", Some(true)), ("web", Some(false)), ("old", None)] {
        let mut d = doc! {"name": name, "owner_id": owner,
        "https_url": format!("https://github.com/acme/{name}.git"),
        "ssh_url": format!("git@github.com:acme/{name}.git")};
        if let Some(p) = private {
            d.insert("is_private", p);
        }
        let id = t
            .app
            .objects(REPO)
            .unwrap()
            .create(d)
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap();
        repos.push(id);
    }
    // A field the document lacks counts as false.
    t.app
        .objects(REPO)
        .unwrap()
        .collection()
        .update_one(doc! {"_id": repos[2]}, doc! {"$unset": {"is_private": ""}})
        .await
        .unwrap();
    for live in [true, false] {
        t.app
            .objects(SECRET_SCAN_RESULT)
            .unwrap()
            .create(
                doc! {"repo_id": repos[1], "file_path": "a", "secret_type": "x",
                "secret_value": "y", "is_verified": live},
            )
            .await
            .unwrap();
    }
    chitragupta::core::repo_stats::refresh(&t.app, None)
        .await
        .unwrap();
    let page = |url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };

    let (s, _, body) = t.request(page("/admin/core/repo/?o=-live_secrets")).await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    let (web, api) = (
        html.find(">acme/web<").or(html.find(">web<")),
        html.find(">api<"),
    );
    assert!(web.is_some() && api.is_some(), "{html}");
    assert!(web < api, "the riskiest repository comes first");
    assert!(html.contains("By live secrets") || html.contains("Live secrets"));
    assert!(
        html.contains(r#"<span class="facet">2</span>"#),
        "facet counts are shown"
    );

    let (_, _, body) = t.request(page("/admin/core/repo/?is_private=false")).await;
    let html = unescape(&body);
    assert!(
        html.contains(">web<") && html.contains(">old<") && !html.contains(">api<"),
        "{html}"
    );
    assert!(html.contains("Clear all filters"));

    // Sorting by a hidden or sensitive field is ignored.
    let (s, _, _) = t
        .request(page("/admin/core/secretscanresult/?o=secret_value"))
        .await;
    assert_eq!(s, StatusCode::OK);

    // The repository page links to its open findings.
    let (_, _, body) = t
        .request(page(&format!(
            "/admin/core/repo/{}/change/",
            repos[1].to_hex()
        )))
        .await;
    let html = unescape(&body);
    assert!(html.contains("Open secrets (2)"), "{html}");
    assert!(html.contains(&format!(
        "/admin/core/secretscanresult/?repo={}&amp;is_rotated=false&amp;is_false_positive=false",
        repos[1].to_hex()
    )) || html.contains(&format!(
        "/admin/core/secretscanresult/?repo={}&is_rotated=false&is_false_positive=false",
        repos[1].to_hex()
    )), "{html}");

    // Actions queue work for the chosen repositories.
    let before = t.app.queue.pending().await.unwrap();
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=scan&_selected_action={}&_selected_action={}",
        repos[0].to_hex(),
        repos[1].to_hex()
    );
    let (s, _, _) = t
        .request(admin_post("/admin/core/repo/", &cookie, form))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(t.app.queue.pending().await.unwrap(), before + 2);

    // The dashboard takes a period.
    let (s, v) = t
        .json(get(
            "/api/core/stats/?days=7",
            Some(&basic("root", password())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["trend"]["secrets"].as_array().unwrap().len(), 7);
    assert_eq!(v["secrets"]["new_in_period"], 2);
    let (_, v) = t
        .json(get(
            "/api/core/stats/?days=bogus",
            Some(&basic("root", password())),
        ))
        .await;
    assert_eq!(v["trend"]["secrets"].as_array().unwrap().len(), 30);
    let (s, _, body) = t.request(page("/admin/dashboard/?days=90")).await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("Recent scans"));
    t.finish().await;
}

#[tokio::test]
async fn api_updates_keep_masked_secrets() {
    let t = TestApp::new("putsecret").await;
    staff_cookie(
        &t,
        "editor",
        &["core.view_secretscanresult", "core.change_secretscanresult"],
    )
    .await;
    let secret = sample_github_token();
    let id = t
        .app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .create(doc! {"file_path": ".env", "secret_type": "github-token", "secret_value": &secret})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let url = format!("/api/core/secret-scan-results/{}/", id.to_hex());
    let auth = basic("editor", password());
    let (_, shown) = t.json(get(&url, Some(&auth))).await;
    let mut body = shown.clone();
    body["is_false_positive"] = json!(true);
    let (s, v) = t.json(send_json("PUT", &url, Some(&auth), &body)).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let d = t
        .app
        .objects(SECRET_SCAN_RESULT)
        .unwrap()
        .get(id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        d.get_str("secret_value").unwrap(),
        secret,
        "the mask is not saved"
    );
    assert!(d.get_bool("is_false_positive").unwrap());
    t.finish().await;
}

async fn log_entries(t: &TestApp, filter: mongodb::bson::Document) -> Vec<mongodb::bson::Document> {
    use futures::TryStreamExt;
    t.app
        .objects(chitragupta::framework::audit::LOG_ENTRY)
        .unwrap()
        .collection()
        .find(filter)
        .sort(doc! {"action_time": 1, "_id": 1})
        .await
        .unwrap()
        .try_collect()
        .await
        .unwrap()
}

#[tokio::test]
async fn audit_log_history_search_and_layout() {
    let t = TestApp::new("audit").await;
    let root = t.user("root", password(), true).await;
    let session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let csrf = "a".repeat(32);
    let cookie = format!("sessionid={}; csrftoken={csrf}", session.key);
    let page = |url: &str, cookie: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };

    // Adding and changing through the admin is logged with field names only.
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/asset/add/",
            &cookie,
            format!("csrfmiddlewaretoken={csrf}&name=edgebox&domain=example.com&status=active"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let asset = t
        .app
        .objects(ASSET)
        .unwrap()
        .find_one(doc! {"name": "edgebox"})
        .await
        .unwrap()
        .unwrap();
    let asset_id = asset.get_object_id("_id").unwrap();
    let (s, _, _) = t
        .request(admin_post(
            &format!("/admin/core/asset/{}/change/", asset_id.to_hex()),
            &cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&name=edgebox&domain=secret-host.example&status=active"
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let entries = log_entries(&t, doc! {"model": ASSET, "object_id": asset_id.to_hex()}).await;
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0].get_str("action").unwrap(), "add");
    assert_eq!(entries[0].get_str("username").unwrap(), "root");
    assert_eq!(entries[0].get_object_id("user_id").unwrap(), root.id);
    assert_eq!(entries[1].get_str("action").unwrap(), "change");
    let msg = entries[1].get_str("message").unwrap();
    assert!(msg.contains("domain"), "{msg}");
    assert!(
        !msg.contains("secret-host"),
        "values stay out of the log: {msg}"
    );

    let (s, _, body) = t
        .request(page(
            &format!("/admin/core/asset/{}/history/", asset_id.to_hex()),
            &cookie,
        ))
        .await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("Added.") && html.contains(msg), "{html}");
    let (_, _, body) = t
        .request(page(
            &format!("/admin/core/asset/{}/change/", asset_id.to_hex()),
            &cookie,
        ))
        .await;
    assert!(
        unescape(&body).contains("/history/"),
        "the form links to its history"
    );

    // Writes through the API are logged too.
    let auth = basic("root", password());
    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/assets/",
            Some(&auth),
            &json!({"name": "apibox", "domain": "api.example.com"}),
        ))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    let api_id = v["id"].as_str().or(v["_id"].as_str()).unwrap().to_string();
    let (s, _) = t
        .json(send_json(
            "DELETE",
            &format!("/api/core/assets/{api_id}/"),
            Some(&auth),
            &json!({}),
        ))
        .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let entries = log_entries(&t, doc! {"object_id": &api_id}).await;
    let actions: Vec<_> = entries
        .iter()
        .map(|e| e.get_str("action").unwrap().to_string())
        .collect();
    assert_eq!(actions, ["add", "delete"]);
    assert_eq!(entries[1].get_str("object_repr").unwrap(), "Asset(apibox)");

    // Deleting through the admin, and the home page's recent actions.
    let (s, _, _) = t
        .request(admin_post(
            &format!("/admin/core/asset/{}/delete/", asset_id.to_hex()),
            &cookie,
            format!("csrfmiddlewaretoken={csrf}&post=yes"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(
        log_entries(
            &t,
            doc! {"object_id": asset_id.to_hex(), "action": "delete"}
        )
        .await
        .len(),
        1
    );
    let (s, headers, body) = t.request(page("/admin/", &cookie)).await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("Recent actions") && html.contains("Asset(edgebox)"),
        "{html}"
    );

    // Every admin page carries a strict policy.
    let csp = headers
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert!(!csp.contains("script-src 'self' 'unsafe-inline'"));
    assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
    assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
    assert!(
        !html.contains("onclick="),
        "no inline handlers under the policy"
    );
    let (_, headers, _) = t.request(get("/admin/login/", None)).await;
    assert!(headers.contains_key("content-security-policy"));
    let (s, headers, body) = t.request(get("/admin/static/admin.js", None)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(
        headers
            .get(header::CONTENT_TYPE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("javascript")
    );
    assert!(String::from_utf8_lossy(&body).contains("cg-theme"));

    // The sidebar marks the page being shown.
    let (_, _, body) = t.request(page("/admin/core/repo/", &cookie)).await;
    let html = unescape(&body);
    assert!(
        html.contains(r#"href="/admin/core/repo/" class="active" aria-current="page""#),
        "{html}"
    );

    // Ignore rules: a bad glob is refused; the action closes open matches.
    let (s, _, body) = t
        .request(admin_post(
            "/admin/core/ignorerule/add/",
            &cookie,
            format!("csrfmiddlewaretoken={csrf}&name=bad&path_pattern=a%5B&is_active=on"),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("Not a valid glob pattern"));
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/ignorerule/add/",
            &cookie,
            format!("csrfmiddlewaretoken={csrf}&name=vendor&path_pattern=vendor%2F**&is_active=on"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "github"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"name": "edge-api", "owner_id": owner,
        "https_url": "https://github.com/acme/edge-api.git", "ssh_url": "git@github.com:acme/edge-api.git"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let now = chrono::Utc::now().timestamp_millis();
    let days = |n: i64| mongodb::bson::DateTime::from_millis(now - n * 86_400_000);
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let mut ids = vec![];
    for (path, live, age) in [
        ("vendor/lib/.env", true, 2),
        ("src/app.env", true, 40),
        ("src/old.env", false, 10),
    ] {
        let id = secrets
            .create(
                doc! {"repo_id": repo, "file_path": path, "secret_type": "aws-access-key",
                "secret_value": "y", "is_verified": live,
                "link": format!("https://github.com/acme/edge-api/blob/abc/{path}#L1")},
            )
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap();
        secrets
            .collection()
            .update_one(doc! {"_id": id}, doc! {"$set": {"created_at": days(age)}})
            .await
            .unwrap();
        ids.push(id);
    }
    // Rotated after six days.
    secrets
        .collection()
        .update_one(
            doc! {"_id": ids[2]},
            doc! {"$set": {"is_rotated": true, "rotated_at": days(4)}},
        )
        .await
        .unwrap();
    let rule = t
        .app
        .objects(chitragupta::core::ignore::IGNORE_RULE)
        .unwrap()
        .find_one(doc! {"name": "vendor"})
        .await
        .unwrap()
        .unwrap();
    let rule_id = rule.get_object_id("_id").unwrap();
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/ignorerule/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&action=apply_to_open&_selected_action={}",
                rule_id.to_hex()
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let closed = secrets
        .find_one(doc! {"_id": ids[0]})
        .await
        .unwrap()
        .unwrap();
    assert!(closed.get_bool("is_false_positive").unwrap());
    assert_eq!(closed.get_str("triaged_by").unwrap(), "ignore rule: vendor");
    let kept = secrets
        .find_one(doc! {"_id": ids[1]})
        .await
        .unwrap()
        .unwrap();
    assert!(!kept.get_bool("is_false_positive").unwrap_or(false));
    assert_eq!(
        log_entries(
            &t,
            doc! {"object_id": rule_id.to_hex(), "action": "apply_to_open"}
        )
        .await
        .len(),
        1
    );

    // A finding links to its line on GitHub.
    let (_, _, body) = t
        .request(page(
            &format!("/admin/core/secretscanresult/{}/change/", ids[1].to_hex()),
            &cookie,
        ))
        .await;
    let html = unescape(&body);
    assert!(
        html.contains("View on GitHub")
            && html.contains("https://github.com/acme/edge-api/blob/abc/src/app.env#L1"),
        "{html}"
    );

    // Remediation numbers on the dashboard.
    let (s, v) = t.json(get("/api/core/stats/?days=30", Some(&auth))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["secrets"]["mean_days_to_rotate"], 6.0, "{v}");
    let oldest = v["secrets"]["oldest_live"].as_array().unwrap();
    assert_eq!(oldest.len(), 1, "the closed one is not live: {v}");
    assert_eq!(oldest[0]["file_path"], "src/app.env");
    assert!(oldest[0]["age_days"].as_i64().unwrap() >= 39);
    let age: Vec<i64> = v["secrets"]["age"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["count"].as_i64().unwrap())
        .collect();
    assert_eq!(age, [0, 0, 1, 0], "{v}");
    let (s, _, body) = t.request(page("/admin/dashboard/", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    let html = unescape(&body);
    assert!(
        html.contains("Remediation") && html.contains("src/app.env"),
        "{html}"
    );

    // Search finds only what the user may see.
    let (s, _, body) = t.request(page("/admin/search/?q=edge", &cookie)).await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("edge-api"), "{html}");
    t.app
        .objects(ASSET)
        .unwrap()
        .create(doc! {"name": "edge-cdn", "domain": "cdn.example.com"})
        .await
        .unwrap();
    let (viewer, _) = staff_cookie(&t, "viewer", &["core.view_repo"]).await;
    let (s, _, body) = t.request(page("/admin/search/?q=edge", &viewer)).await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("edge-api"), "{html}");
    assert!(
        !html.contains("edge-cdn"),
        "no view permission on assets: {html}"
    );
    let (_, _, body) = t.request(page("/admin/", &viewer)).await;
    let html = unescape(&body);
    assert!(
        !html.contains("Asset(edgebox)"),
        "recent actions follow permissions: {html}"
    );
    let (s, _, _) = t
        .request(page(
            &format!("/admin/core/secretscanresult/{}/history/", ids[0].to_hex()),
            &viewer,
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    t.finish().await;
}

#[tokio::test]
async fn deadlines_assignment_and_repository_scope() {
    let t = TestApp::new("sla").await;
    let root = t.user("root", password(), true).await;
    let session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let csrf = "a".repeat(32);
    let cookie = format!("sessionid={}; csrftoken={csrf}", session.key);
    let page = |url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let auth = basic("root", password());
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
        let id = t
            .app
            .objects(REPO)
            .unwrap()
            .create(doc! {"name": name, "owner_id": owner,
            "https_url": format!("https://github.com/acme/{name}.git"),
            "ssh_url": format!("git@github.com:acme/{name}.git")})
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap();
        repos.push(id);
    }
    // Every repository gets an asset (a signal): vulnerabilities hang off it.
    let mut assets = vec![];
    for r in &repos {
        let a = t
            .app
            .objects(ASSET)
            .unwrap()
            .find_one(doc! {"repo_id": r})
            .await
            .unwrap()
            .unwrap();
        assets.push(a.get_object_id("_id").unwrap());
    }
    let now = chrono::Utc::now().timestamp_millis();
    let days = |n: i64| mongodb::bson::DateTime::from_millis(now - n * 86_400_000);
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let mut ids = vec![];
    // (repo, severity, live, age in days)
    for (repo, sev, live, age) in [
        (repos[0], "medium", true, 10), // live: due like critical, 7 days: overdue
        (repos[0], "medium", false, 10), // 90 days: due later
        (repos[0], "high", false, 25),  // 30 days: due in 5
        (repos[1], "high", false, 40),  // overdue, other repository
    ] {
        let id = secrets
            .create(
                doc! {"repo_id": repo, "file_path": format!("f{age}{live}.env"),
                "secret_type": "aws-access-key", "secret_value": "y", "is_verified": live,
                "severity": sev},
            )
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap();
        let d = secrets.find_one(doc! {"_id": id}).await.unwrap().unwrap();
        assert!(
            d.get_datetime("due_at").is_ok(),
            "a new finding gets a due date: {d}"
        );
        secrets
            .collection()
            .update_one(doc! {"_id": id}, doc! {"$set": {"created_at": days(age)}})
            .await
            .unwrap();
        ids.push(id);
    }
    let vulns = t.app.objects(VULNERABILITY).unwrap();
    for (asset, sev, age, n) in [(assets[0], "critical", 10, 1), (assets[1], "high", 0, 2)] {
        let id = vulns
            .create(
                doc! {"asset_id": asset, "source": "dependabot", "external_id": format!("x{n}"),
                "title": "t", "severity": sev},
            )
            .await
            .unwrap()
            .get_object_id("_id")
            .unwrap();
        vulns
            .collection()
            .update_one(doc! {"_id": id}, doc! {"$set": {"created_at": days(age)}})
            .await
            .unwrap();
    }
    // The nightly task catches up with the changed dates.
    let out = chitragupta::framework::tasks::worker::run_now(
        &t.app,
        "update_due_dates",
        t.app
            .tasks
            .bind("update_due_dates", &[], &serde_json::Map::new())
            .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(out["secrets"], 4, "{out}");
    let d = secrets
        .find_one(doc! {"_id": ids[0]})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        d.get_datetime("due_at").unwrap().timestamp_millis(),
        days(10).timestamp_millis() + 7 * 86_400_000,
        "a live secret is due like a critical one"
    );

    let (s, v) = t.json(get("/api/core/stats/", Some(&auth))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["secrets"]["overdue"], 2, "{v}");
    assert_eq!(v["secrets"]["due_soon"], 1, "{v}");
    assert_eq!(v["secrets"]["unassigned"], 4, "{v}");
    assert_eq!(v["vulnerabilities"]["overdue"], 1, "{v}");
    assert_eq!(v["sla_days"]["critical"], 7);

    // One repository only.
    let (s, v) = t
        .json(get(
            &format!("/api/core/stats/?repo={}", repos[0].to_hex()),
            Some(&auth),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["secrets"]["open"], 3, "{v}");
    assert_eq!(v["secrets"]["overdue"], 1, "{v}");
    assert_eq!(v["vulnerabilities"]["open"], 1, "{v}");
    assert_eq!(v["repositories"]["total"], 1, "{v}");
    let (s, _) = t.json(get("/api/core/stats/?repo=nope", Some(&auth))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _, body) = t
        .request(page(&format!(
            "/admin/dashboard/?repo={}",
            repos[0].to_hex()
        )))
        .await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK, "{html}");
    assert!(html.contains("Security overview: acme/api"), "{html}");
    assert!(
        html.contains(&format!("repo={}&due_at__range=overdue", repos[0].to_hex())),
        "{html}"
    );
    assert!(!html.contains("Open secrets by repository"));
    let (_, _, body) = t
        .request(page(&format!(
            "/admin/core/repo/{}/change/",
            repos[0].to_hex()
        )))
        .await;
    assert!(unescape(&body).contains(&format!("/admin/dashboard/?repo={}", repos[0].to_hex())));
    let (s, _, _) = t.request(page("/admin/dashboard/?repo=nope")).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // The overdue filter and its marker.
    let (s, _, body) = t
        .request(page("/admin/core/secretscanresult/?due_at__range=overdue"))
        .await;
    let html = unescape(&body);
    assert_eq!(s, StatusCode::OK);
    assert!(
        html.contains("f10true.env") && html.contains("f40false.env"),
        "{html}"
    );
    assert!(!html.contains("f25false.env"), "{html}");
    assert!(html.contains(r#"<span class="state failure">overdue</span>"#));
    assert!(html.contains("Due in 7 days") && html.contains("Overdue"));
    let (_, _, body) = t
        .request(page("/admin/core/secretscanresult/?due_at__range=next7"))
        .await;
    assert!(unescape(&body).contains("f25false.env"));

    // Assigning, and the home page's "Assigned to you".
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/secretscanresult/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&action=assign_to_me&_selected_action={}&_selected_action={}",
                ids[0].to_hex(),
                ids[1].to_hex()
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = secrets
        .find_one(doc! {"_id": ids[0]})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.get_object_id("assignee_id").unwrap(), root.id);
    let (_, _, body) = t.request(page("/admin/")).await;
    let html = unescape(&body);
    assert!(html.contains("Assigned to you"), "{html}");
    assert!(html.contains("2 open secret scan results"), "{html}");
    assert!(html.contains("1 overdue"), "{html}");
    let (_, v) = t
        .json(get(
            "/api/core/secret-scan-results/?assignee__username=root",
            Some(&auth),
        ))
        .await;
    assert_eq!(v["count"], 2, "{v}");

    // Closing a finding clears its deadline at once.
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/secretscanresult/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&action=mark_rotated&_selected_action={}",
                ids[0].to_hex()
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = secrets
        .find_one(doc! {"_id": ids[0]})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.get("due_at"), Some(&mongodb::bson::Bson::Null), "{d}");
    let (_, _, body) = t.request(page("/admin/")).await;
    assert!(
        !unescape(&body).contains("overdue</a>"),
        "nothing overdue is left"
    );
    let (s, _, _) = t
        .request(admin_post(
            "/admin/core/secretscanresult/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={csrf}&action=unassign&_selected_action={}",
                ids[1].to_hex()
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = secrets
        .find_one(doc! {"_id": ids[1]})
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.get("assignee_id"), Some(&mongodb::bson::Bson::Null));

    // Several values of a filter at once.
    vulns
        .update_where(doc! {"asset_id": assets[1]}, doc! {"state": "in_progress"})
        .await
        .unwrap();
    let (s, _, body) = t
        .request(page(
            "/admin/core/vulnerability/?state__in=open,in_progress",
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&body).contains("2 vulnerabilities"));
    t.finish().await;
}

#[tokio::test]
async fn repeated_failed_logins_lock_the_username() {
    let t = TestApp::with("lockout", |s| s.login_max_failures = 3, |_| {}).await;
    t.user("admin", password(), true).await;
    t.user("other", password(), true).await;
    let wrong = &password()[1..];
    for _ in 0..3 {
        let (s, _) = t
            .json(get("/api/core/repos/", Some(&basic("admin", wrong))))
            .await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);
    }
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("admin", password()))))
        .await;
    assert_eq!(
        s,
        StatusCode::UNAUTHORIZED,
        "locked: even the right password"
    );
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("other", password()))))
        .await;
    assert_eq!(s, StatusCode::OK, "other users are not affected");

    let (_, h, _) = t.request(get("/admin/login/", None)).await;
    let csrf = cookies(&h)
        .into_iter()
        .find(|(k, _)| k == "csrftoken")
        .unwrap()
        .1;
    let (s, _, body) = t
        .request(
            Request::post("/admin/login/")
                .header(header::HOST, "localhost")
                .header(header::ORIGIN, "http://localhost")
                .header(header::COOKIE, format!("csrftoken={csrf}"))
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "csrfmiddlewaretoken={csrf}&username=admin&password={}",
                    password()
                )))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(String::from_utf8_lossy(&body).contains("Too many failed attempts"));

    // Unknown usernames are counted the same way (no account probing), and
    // a success resets the count.
    for _ in 0..2 {
        t.json(get("/api/core/repos/", Some(&basic("other", wrong))))
            .await;
    }
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("other", password()))))
        .await;
    assert_eq!(s, StatusCode::OK);
    for _ in 0..2 {
        t.json(get("/api/core/repos/", Some(&basic("other", wrong))))
            .await;
    }
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("other", password()))))
        .await;
    assert_eq!(
        s,
        StatusCode::OK,
        "the count started again after the success"
    );
    t.finish().await;
}

#[tokio::test]
async fn notes_on_findings() {
    let t = TestApp::new("notes").await;
    let root = t.user("root", password(), true).await;
    let root_session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let root_cookie = format!(
        "sessionid={}; csrftoken={}",
        root_session.key,
        "b".repeat(32)
    );
    let (triager, csrf) = staff_cookie(
        &t,
        "triager",
        &["core.view_secretscanresult", "core.change_secretscanresult"],
    )
    .await;
    let (viewer, _) = staff_cookie(&t, "viewer", &["core.view_secretscanresult"]).await;
    let page = |url: &str, cookie: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap()
    };
    let owner = t
        .app
        .objects(REPO_OWNER)
        .unwrap()
        .create(doc! {"name": "acme", "platform": "github"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let repo = t
        .app
        .objects(REPO)
        .unwrap()
        .create(doc! {"name": "api", "owner_id": owner,
        "https_url": "https://github.com/acme/api.git", "ssh_url": "git@github.com:acme/api.git"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let id = secrets
        .create(
            doc! {"repo_id": repo, "file_path": "config/.env", "secret_type": "aws-access-key",
            "secret_value": "y", "severity": "high"},
        )
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    let change = format!("/admin/core/secretscanresult/{}/change/", id.to_hex());
    let notes_url = format!("/admin/core/secretscanresult/{}/notes/", id.to_hex());

    let (_, _, b) = t.request(page(&change, &triager)).await;
    let html = unescape(&b);
    assert!(
        html.contains("No notes yet.") && html.contains("Add note"),
        "{html}"
    );
    // Viewers read notes but cannot add them.
    let (_, _, b) = t.request(page(&change, &viewer)).await;
    assert!(!unescape(&b).contains("Add note"));
    let (s, _, _) = t
        .request(admin_post(
            &notes_url,
            &viewer,
            format!("csrfmiddlewaretoken={csrf}&text=hi"),
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);

    let (s, h, _) = t
        .request(admin_post(
            &notes_url,
            &triager,
            format!("csrfmiddlewaretoken={csrf}&text=Test+fixture%2C+not+a+real+key.%0ASee+<b>README</b>"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(
        h.get(header::LOCATION).unwrap().to_str().unwrap(),
        format!("{change}#notes")
    );
    let (s, _, _) = t
        .request(admin_post(
            &notes_url,
            &triager,
            format!("csrfmiddlewaretoken={csrf}&text=+++"),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (_, _, b) = t.request(page(&change, &triager)).await;
    let html = unescape(&b);
    assert!(
        html.contains("Write something first."),
        "empty notes are refused"
    );
    assert!(
        html.contains("Test fixture, not a real key.\nSee README"),
        "{html}"
    );
    assert!(!html.contains("<b>README"), "markup is stripped or escaped");
    assert!(html.contains("<strong>triager</strong>"));
    assert!(html.contains(">Delete<"), "the author may delete it");
    let (_, _, b) = t.request(page(&change, &viewer)).await;
    let html = unescape(&b);
    assert!(html.contains("Test fixture") && !html.contains(">Delete<"));

    // The API: list and add (the latter needs the change permission).
    let (s, v) = t
        .json(get(
            &format!("/api/core/secret-scan-results/{}/notes/", id.to_hex()),
            Some(&basic("root", password())),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v.as_array().unwrap().len(), 1);
    assert_eq!(v[0]["author"], "triager");
    let url = format!("/api/core/secret-scan-results/{}/notes/", id.to_hex());
    let (s, v) = t
        .json(send_json(
            "POST",
            &url,
            Some(&basic("root", password())),
            &json!({"text": "Rotated by ops."}),
        ))
        .await;
    assert_eq!(s, StatusCode::CREATED, "{v}");
    assert_eq!(v["author"], "root");
    let (s, v) = t
        .json(send_json(
            "POST",
            &url,
            Some(&basic("root", password())),
            &json!({}),
        ))
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["text"][0], "This field is required.");
    t.user("reader", password(), false).await;
    let (s, _) = t
        .json(send_json(
            "POST",
            &url,
            Some(&basic("reader", password())),
            &json!({"text": "x"}),
        ))
        .await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let (s, _) = t
        .json(get(
            "/api/core/repos/000000000000000000000000/notes/",
            Some(&basic("root", password())),
        ))
        .await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (_, v) = t.json(get("/api/core/schema.json", None)).await;
    assert!(v["paths"]["/api/core/secret-scan-results/{id}/notes/"]["post"].is_object());

    // Only the author (or a superuser) deletes a note; the log records it.
    let notes = t.app.objects("framework.note").unwrap();
    let mine = notes
        .find_one(doc! {"author_name": "triager"})
        .await
        .unwrap()
        .unwrap();
    let roots = notes
        .find_one(doc! {"author_name": "root"})
        .await
        .unwrap()
        .unwrap();
    let del = |n: &mongodb::bson::Document| {
        format!(
            "{notes_url}{}/delete/",
            n.get_object_id("_id").unwrap().to_hex()
        )
    };
    t.request(admin_post(
        &del(&roots),
        &triager,
        format!("csrfmiddlewaretoken={csrf}"),
    ))
    .await;
    assert_eq!(notes.count(doc! {}).await.unwrap(), 2, "not someone else's");
    t.request(admin_post(
        &del(&mine),
        &triager,
        format!("csrfmiddlewaretoken={csrf}"),
    ))
    .await;
    assert_eq!(notes.count(doc! {}).await.unwrap(), 1);
    let (_, _, b) = t
        .request(page(
            &format!("/admin/core/secretscanresult/{}/history/", id.to_hex()),
            &root_cookie,
        ))
        .await;
    let html = unescape(&b);
    assert!(
        html.contains("Added a note.") && html.contains("Deleted a note by triager."),
        "{html}"
    );
    assert!(
        !html.contains("Test fixture"),
        "the log does not copy note text"
    );
    // The notes list in the admin.
    let (s, _, b) = t
        .request(page("/admin/framework/note/?q=ops", &root_cookie))
        .await;
    assert_eq!(s, StatusCode::OK);
    assert!(unescape(&b).contains("Rotated by ops."));

    // Deleting the finding deletes its notes.
    secrets.delete(id).await.unwrap();
    assert_eq!(notes.count(doc! {}).await.unwrap(), 0);
    t.finish().await;
}

#[tokio::test]
async fn saved_views_pin_to_home_with_live_counts() {
    let t = TestApp::new("views").await;
    let (cookie, csrf) = staff_cookie(&t, "triager", &["core.view_secretscanresult"]).await;
    let page = |url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    for (live, path) in [(true, "a"), (true, "b"), (false, "c")] {
        secrets
            .create(doc! {"file_path": path, "secret_type": "aws-access-key", "secret_value": "v", "is_verified": live})
            .await
            .unwrap();
    }

    // The change list offers to save its filters.
    let (s, _, body) = t
        .request(page(
            "/admin/core/secretscanresult/?is_verified__exact=1&p=2",
        ))
        .await;
    assert_eq!(s, 200);
    let html = unescape(&body);
    assert!(html.contains("action=\"/admin/saved_views/\""), "save form");

    // Saving keeps only what the list reads.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&model=core.secretscanresult&query={}&name=Live+secrets&pinned=on",
        urlencode("is_verified=True&p=2&next=//evil.example")
    );
    let (s, h, _) = t
        .request(admin_post("/admin/saved_views/", &cookie, form))
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        h.get(header::LOCATION).unwrap(),
        "/admin/core/secretscanresult/?is_verified=True"
    );

    // The home page shows it with its live count.
    let (_, _, body) = t.request(page("/admin/")).await;
    let html = unescape(&body);
    assert!(html.contains("Live secrets"), "{html}");
    assert!(html.contains("href=\"/admin/core/secretscanresult/?is_verified=True\""));
    let v = &chitragupta::framework::saved_views::for_user(
        &t.app,
        &staff_user(&t, "triager").await,
        true,
    )
    .await[0];
    let json =
        chitragupta::framework::saved_views::to_json(&t.app, &staff_user(&t, "triager").await, v)
            .await
            .unwrap();
    assert_eq!(json["count"], 2);

    // A model the user cannot see is refused.
    let form = format!("csrfmiddlewaretoken={csrf}&model=core.vulnerability&query=&name=Vulns");
    let (s, _, _) = t
        .request(admin_post("/admin/saved_views/", &cookie, form))
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        chitragupta::framework::saved_views::for_user(
            &t.app,
            &staff_user(&t, "triager").await,
            false
        )
        .await
        .len(),
        1
    );

    // Unpin, then delete; another user's id is a 404.
    let id = json["id"].as_str().unwrap().to_string();
    let (s, _, _) = t
        .request(admin_post(
            &format!("/admin/saved_views/{id}/pin/"),
            &cookie,
            format!("csrfmiddlewaretoken={csrf}"),
        ))
        .await;
    assert_eq!(s, 303);
    let (_, _, body) = t.request(page("/admin/")).await;
    assert!(!unescape(&body).contains("href=\"/admin/core/secretscanresult/?is_verified=True\""));
    let (other, _) = staff_cookie(&t, "other", &["core.view_secretscanresult"]).await;
    let (s, _, _) = t
        .request(admin_post(
            &format!("/admin/saved_views/{id}/delete/"),
            &other,
            format!("csrfmiddlewaretoken={csrf}"),
        ))
        .await;
    assert_eq!(s, 404);
    let (_, _, body) = t.request(page("/admin/saved_views/")).await;
    assert!(unescape(&body).contains("Live secrets"));

    // The same views over the API, with the objects they show.
    let u = staff_user(&t, "triager").await;
    let key = chitragupta::framework::auth::create_token(&t.app, u.id, "ci")
        .await
        .unwrap();
    let auth = format!("Token {key}");
    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/views/",
            Some(&auth),
            &json!({"name": "Not live", "model": "secret-scan-results", "query": "is_verified=False"}),
        ))
        .await;
    assert_eq!(s, 201, "{v}");
    assert_eq!(v["count"], 1);
    let (s, v) = t
        .json(get(
            &format!("/api/core/views/{}/", v["id"].as_str().unwrap()),
            Some(&auth),
        ))
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["results"].as_array().unwrap().len(), 1);
    assert_eq!(v["results"][0]["file_path"], "c");
    assert_ne!(v["results"][0]["secret_value"], "v", "redacted");
    let (s, v) = t.json(get("/api/core/views/", Some(&auth))).await;
    assert_eq!(s, 200);
    assert_eq!(v.as_array().unwrap().len(), 2);
    let (s, v) = t
        .json(send_json(
            "POST",
            "/api/core/views/",
            Some(&auth),
            &json!({"name": "Bad", "model": "secret-scan-results", "query": "is_verified__range=nonsense"}),
        ))
        .await;
    assert_eq!(s, 400);
    assert!(v["query"].is_array(), "{v}");
    let (s, _) = t
        .json(send_json(
            "DELETE",
            &format!("/api/core/views/{id}/"),
            Some(&auth),
            &json!({}),
        ))
        .await;
    assert_eq!(s, 204);
    t.finish().await;
}

async fn staff_user(t: &TestApp, name: &str) -> chitragupta::framework::auth::User {
    use chitragupta::framework::orm::Model;
    chitragupta::framework::auth::User::objects(&t.app)
        .find_one(doc! {"username": name})
        .await
        .unwrap()
        .unwrap()
}

fn urlencode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

#[tokio::test]
async fn bulk_triage_from_search() {
    let t = TestApp::new("bulksearch").await;
    let (cookie, csrf) = staff_cookie(
        &t,
        "triager",
        &[
            "core.view_secretscanresult",
            "core.change_secretscanresult",
            "core.view_vulnerability",
        ],
    )
    .await;
    let page = |url: &str| {
        Request::get(url)
            .header(header::HOST, "localhost")
            .header(header::COOKIE, &cookie)
            .body(Body::empty())
            .unwrap()
    };
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let mut ids = vec![];
    for p in ["svc/payments/.env", "svc/payments/key.pem"] {
        ids.push(
            secrets
                .create(doc! {"file_path": p, "secret_type": "aws-access-key", "secret_value": "v"})
                .await
                .unwrap()
                .get_object_id("_id")
                .unwrap(),
        );
    }
    t.app
        .objects(VULNERABILITY)
        .unwrap()
        .create(doc! {"source": "dependabot", "external_id": "1", "title": "payments lib flaw", "severity": "high", "state": "open"})
        .await
        .unwrap();

    let (s, _, body) = t.request(page("/admin/search/?q=payments")).await;
    assert_eq!(s, 200);
    let html = unescape(&body);
    // Secrets can be triaged here; vulnerabilities are read-only for this user.
    assert!(
        html.contains("action=\"/admin/core/secretscanresult/\""),
        "{html}"
    );
    assert!(html.contains("value=\"mark_false_positive\""));
    assert!(!html.contains("action=\"/admin/core/vulnerability/\""));
    assert!(!html.contains("value=\"delete_selected\""));
    assert!(html.contains(&format!("value=\"{}\"", ids[0].to_hex())));

    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=mark_false_positive&_selected_action={}&_selected_action={}&next={}",
        ids[0].to_hex(),
        ids[1].to_hex(),
        urlencode("/admin/search/?q=payments")
    );
    let (s, h, _) = t
        .request(admin_post("/admin/core/secretscanresult/", &cookie, form))
        .await;
    assert_eq!(s, 303);
    assert_eq!(
        h.get(header::LOCATION).unwrap(),
        "/admin/search/?q=payments"
    );
    for id in &ids {
        assert!(
            secrets
                .get(*id)
                .await
                .unwrap()
                .unwrap()
                .get_bool("is_false_positive")
                .unwrap()
        );
    }
    // Elsewhere than the admin, `next` is ignored.
    let form = format!(
        "csrfmiddlewaretoken={csrf}&action=reopen&_selected_action={}&next={}",
        ids[0].to_hex(),
        urlencode("https://evil.example/")
    );
    let (_, h, _) = t
        .request(admin_post("/admin/core/secretscanresult/", &cookie, form))
        .await;
    assert_eq!(
        h.get(header::LOCATION).unwrap(),
        "/admin/core/secretscanresult/"
    );
    t.finish().await;
}

#[tokio::test]
async fn weekly_flow_and_time_to_fix() {
    let t = TestApp::new("trends").await;
    let root = t.user("root", password(), true).await;
    let dev = t.user("dev", password(), false).await;
    let key = chitragupta::framework::auth::create_token(&t.app, root.id, "ci")
        .await
        .unwrap();
    let auth = format!("Token {key}");
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let days_ago = |d: i64| {
        mongodb::bson::DateTime::from_millis(
            mongodb::bson::DateTime::now().timestamp_millis() - d * 86_400_000,
        )
    };
    // Found ten days ago, assigned to dev, rotated two days ago: 8 days to fix.
    let fixed = secrets
        .create(
            doc! {"file_path": "a", "secret_type": "x", "secret_value": "v", "assignee_id": dev.id},
        )
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    secrets
        .collection()
        .update_one(
            doc! {"_id": fixed},
            doc! {"$set": {"created_at": days_ago(10)}},
        )
        .await
        .unwrap();
    let rotated = days_ago(2);
    secrets
        .update(fixed, doc! {"is_rotated": true, "rotated_at": rotated})
        .await
        .unwrap();
    let d = secrets.get(fixed).await.unwrap().unwrap();
    assert_eq!(
        d.get_datetime("closed_at").unwrap(),
        &rotated,
        "rotation time kept"
    );
    // Still open, assigned to dev and overdue; and one unassigned.
    let open = secrets
        .create(
            doc! {"file_path": "b", "secret_type": "x", "secret_value": "v", "assignee_id": dev.id},
        )
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    secrets
        .collection()
        .update_one(doc! {"_id": open}, doc! {"$set": {"due_at": days_ago(1)}})
        .await
        .unwrap();
    assert!(
        secrets
            .get(open)
            .await
            .unwrap()
            .unwrap()
            .get("closed_at")
            .unwrap()
            .as_null()
            .is_some()
    );
    secrets
        .create(doc! {"file_path": "c", "secret_type": "x", "secret_value": "v"})
        .await
        .unwrap();
    // A vulnerability dismissed now: closed now.
    let vulns = t.app.objects(VULNERABILITY).unwrap();
    let v = vulns
        .create(doc! {"source": "manual", "external_id": "1", "title": "t", "severity": "low", "state": "open"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap();
    vulns
        .update(v, doc! {"state": "accepted_risk"})
        .await
        .unwrap();
    assert!(
        vulns
            .get(v)
            .await
            .unwrap()
            .unwrap()
            .get_datetime("closed_at")
            .is_ok()
    );
    // Reopened: open again.
    vulns.update(v, doc! {"state": "open"}).await.unwrap();
    assert!(
        vulns
            .get(v)
            .await
            .unwrap()
            .unwrap()
            .get("closed_at")
            .unwrap()
            .as_null()
            .is_some()
    );
    vulns.update(v, doc! {"state": "fixed"}).await.unwrap();

    let (s, st) = t.json(get("/api/core/stats/?days=30", Some(&auth))).await;
    assert_eq!(s, 200, "{st}");
    let flow = &st["flow"];
    assert_eq!(flow["weeks"].as_array().unwrap().len(), 8);
    assert_eq!(flow["opened"], 4, "{flow}");
    assert_eq!(flow["closed"], 2);
    let this_week = flow["weeks"].as_array().unwrap().last().unwrap();
    assert_eq!(this_week["vulnerabilities_closed"], 1);
    let people = st["fix_times"].as_array().unwrap();
    let devrow = people.iter().find(|p| p["name"] == "dev").unwrap();
    assert_eq!(devrow["closed"], 1);
    assert_eq!(devrow["mean_days_to_fix"], 8.0);
    assert_eq!(devrow["open"], 1);
    assert_eq!(devrow["overdue"], 1);
    let last = people.last().unwrap();
    assert_eq!(last["name"], "Unassigned");
    assert_eq!(last["open"], 1);

    // The overview renders both.
    let session = chitragupta::framework::auth::session::create(&t.app, root.id)
        .await
        .unwrap();
    let (s, _, body) = t
        .request(
            Request::get("/admin/dashboard/?days=30")
                .header(header::HOST, "localhost")
                .header(header::COOKIE, format!("sessionid={}", session.key))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    assert_eq!(s, 200);
    let html = unescape(&body);
    assert!(html.contains("Opened vs. closed, weekly"));
    assert!(html.contains("Time to fix, by person"));
    assert!(html.contains(&format!("assignee={}", dev.id.to_hex())));
    t.finish().await;
}
