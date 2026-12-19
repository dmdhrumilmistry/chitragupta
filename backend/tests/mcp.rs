//! The MCP server: transport rules, tools as the calling user, redaction,
//! audit, and the stdio command.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chitragupta::core::models::{SECRET_SCAN_RESULT, VULNERABILITY};
use common::*;
use mongodb::bson::doc;
use serde_json::{Value, json};

fn rpc(auth: Option<&str>, body: &Value) -> Request<Body> {
    let mut b = Request::post("/mcp")
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

async fn token(t: &TestApp, username: &str, superuser: bool, perms: &[&str]) -> String {
    let u = t.user(username, password(), superuser).await;
    t.app
        .db
        .collection::<mongodb::bson::Document>("auth_user")
        .update_one(
            doc! {"_id": u.id},
            doc! {"$set": {"is_staff": true, "permissions": perms}},
        )
        .await
        .unwrap();
    let key = chitragupta::framework::auth::create_token(&t.app, u.id, "mcp")
        .await
        .unwrap();
    format!("Bearer {key}")
}

/// Call a tool; returns (isError, structuredContent).
async fn call(t: &TestApp, auth: &str, tool: &str, args: Value) -> (bool, Value) {
    let (s, v) = t
        .json(rpc(
            Some(auth),
            &json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}}),
        ))
        .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["id"], 7);
    let r = &v["result"];
    assert!(r["content"][0]["text"].is_string(), "{v}");
    (
        r["isError"].as_bool().unwrap(),
        r["structuredContent"].clone(),
    )
}

#[tokio::test]
async fn transport_and_authentication() {
    let t = TestApp::new("mcp_transport").await;
    let auth = token(&t, "agent", false, &[]).await;

    // Version negotiation.
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}});
    let (s, v) = t.json(rpc(Some(&auth), &init)).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    assert!(v["result"]["capabilities"]["tools"].is_object());
    assert!(
        v["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("masked")
    );
    let mut newer = init.clone();
    newer["params"]["protocolVersion"] = json!("2099-01-01");
    let (_, v) = t.json(rpc(Some(&auth), &newer)).await;
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");

    // Notifications are accepted without an answer.
    let (s, _, body) = t
        .request(rpc(
            Some(&auth),
            &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        ))
        .await;
    assert_eq!(s, StatusCode::ACCEPTED);
    assert!(body.is_empty());

    // The tools.
    let (_, v) = t
        .json(rpc(
            Some(&auth),
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ))
        .await;
    let names: Vec<&str> = v["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for n in [
        "list_models",
        "list_objects",
        "get_object",
        "create_object",
        "update_object",
        "delete_object",
        "list_actions",
        "run_action",
        "list_notes",
        "add_note",
        "search",
        "list_saved_views",
        "get_saved_view",
        "save_view",
        "delete_saved_view",
        "get_overview",
        "list_detectors",
        "list_task_types",
        "run_task",
        "list_task_runs",
        "get_task_run",
    ] {
        assert!(names.contains(&n), "missing {n}: {names:?}");
    }
    let tool = |n: &str| {
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["name"] == n)
            .unwrap()
            .clone()
    };
    assert_eq!(tool("list_objects")["annotations"]["readOnlyHint"], true);
    assert_eq!(
        tool("delete_object")["annotations"]["destructiveHint"],
        true
    );
    assert!(
        tool("list_objects")["inputSchema"]["properties"]["model"]["enum"]
            .as_array()
            .unwrap()
            .contains(&json!("secret-scan-results"))
    );

    // Errors: unknown method and tool, bad JSON, ping.
    let (_, v) = t
        .json(rpc(
            Some(&auth),
            &json!({"jsonrpc": "2.0", "id": 3, "method": "nope"}),
        ))
        .await;
    assert_eq!(v["error"]["code"], -32601);
    let (_, v) = t
        .json(rpc(
            Some(&auth),
            &json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "nope"}}),
        ))
        .await;
    assert_eq!(v["error"]["code"], -32602);
    let (s, v) = t
        .json(
            Request::post("/mcp")
                .header(header::HOST, "localhost")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::from("{"))
                .unwrap(),
        )
        .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(v["error"]["code"], -32700);
    let (_, v) = t
        .json(rpc(
            Some(&auth),
            &json!({"jsonrpc": "2.0", "id": "p", "method": "ping"}),
        ))
        .await;
    assert_eq!(v["id"], "p");
    assert_eq!(v["result"], json!({}));

    // Tokens only: no credentials, a password, a session cookie.
    let (s, h, _) = t.request(rpc(None, &init)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(h.get(header::WWW_AUTHENTICATE).is_some());
    let (s, _, _) = t
        .request(rpc(Some(&basic("agent", password())), &init))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let (s, _, _) = t.request(rpc(Some("Bearer cg_wrong"), &init)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    let u = chitragupta::framework::auth::create_user(&t.app, "web", "", Some(password()), true)
        .await
        .unwrap();
    let session = chitragupta::framework::auth::session::create(&t.app, u.id)
        .await
        .unwrap();
    let mut req = rpc(None, &init);
    req.headers_mut().insert(
        header::COOKIE,
        format!("sessionid={}", session.key).parse().unwrap(),
    );
    let (s, _, _) = t.request(req).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);

    // Browsers: trusted origins only. Unknown protocol header: refused.
    let mut req = rpc(Some(&auth), &init);
    req.headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    let (s, _, _) = t.request(req).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    let mut req = rpc(Some(&auth), &init);
    req.headers_mut()
        .insert(header::ORIGIN, "http://localhost".parse().unwrap());
    let (s, _, _) = t.request(req).await;
    assert_eq!(s, StatusCode::OK);
    let mut req = rpc(Some(&auth), &init);
    req.headers_mut()
        .insert("mcp-protocol-version", "1999-01-01".parse().unwrap());
    let (s, _, _) = t.request(req).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // No server-sent event stream.
    let (s, h, _) = t.request(get("/mcp", Some(&auth))).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(h.get(header::ALLOW).unwrap(), "POST");
    t.finish().await;
}

#[tokio::test]
async fn tools_act_as_the_user_and_never_reveal_secrets() {
    let t = TestApp::new("mcp_tools").await;
    let root = token(&t, "root", true, &[]).await;
    let viewer = token(&t, "viewer", false, &["core.view_secretscanresult"]).await;
    let secret = sample_github_token();
    let secrets = t.app.objects(SECRET_SCAN_RESULT).unwrap();
    let id = secrets
        .create(
            doc! {"file_path": "deploy/payments.env", "secret_type": "github-token",
            "secret_value": &secret, "secret_parts": {"token": &secret}, "is_verified": true},
        )
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap()
        .to_hex();
    secrets
        .create(
            doc! {"file_path": "docs/readme.md", "secret_type": "slack-token", "secret_value": "x"},
        )
        .await
        .unwrap();

    // What the viewer may see and do.
    let (err, v) = call(&t, &viewer, "list_models", json!({})).await;
    assert!(!err);
    let models = v["models"].as_array().unwrap();
    assert_eq!(models.len(), 1, "only secrets: {v}");
    assert_eq!(models[0]["model"], "secret-scan-results");
    assert_eq!(models[0]["permissions"]["change"], false);
    let revoke = models[0]["actions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "revoke")
        .unwrap();
    assert_eq!(revoke["allowed"], false);

    // Listing, filtering and searching; secrets masked even for superusers.
    for auth in [&viewer, &root] {
        let (err, v) = call(
            &t,
            auth,
            "list_objects",
            json!({"model": "secret-scan-results", "search": "payments", "page_size": 10}),
        )
        .await;
        assert!(!err, "{v}");
        assert_eq!(v["count"], 1);
        let text = v.to_string();
        assert!(!text.contains(&secret), "secret leaked: {text}");
        let (_, v) = call(
            &t,
            auth,
            "get_object",
            json!({"model": "secret-scan-results", "id": id}),
        )
        .await;
        assert_eq!(v["file_path"], "deploy/payments.env");
        assert!(!v.to_string().contains(&secret));
        let (_, v) = call(&t, auth, "search", json!({"q": "payments"})).await;
        assert_eq!(v["count"], 1, "{v}");
        assert!(!v.to_string().contains(&secret));
    }
    // The REST API still reveals it to the superuser directly.
    let (_, v) = t
        .json(get(
            &format!("/api/core/secret-scan-results/{id}/"),
            Some(&root),
        ))
        .await;
    assert_eq!(v["secret_value"], secret);

    // Writes need the permission, and come back as tool errors.
    let (err, v) = call(
        &t,
        &viewer,
        "run_action",
        json!({"model": "secret-scan-results", "action": "mark_false_positive", "ids": [id]}),
    )
    .await;
    assert!(err);
    assert_eq!(v["status"], 403, "{v}");
    let (err, v) = call(
        &t,
        &viewer,
        "update_object",
        json!({"model": "secret-scan-results", "id": id, "data": {"severity": "low"}}),
    )
    .await;
    assert!(err);
    assert_eq!(v["status"], 403);

    // The superuser triages; the audit log names them.
    let (err, v) = call(
        &t,
        &root,
        "run_action",
        json!({"model": "secret-scan-results", "action": "mark_false_positive", "ids": [id]}),
    )
    .await;
    assert!(!err, "{v}");
    assert_eq!(v["count"], 1);
    let (err, v) = call(
        &t,
        &root,
        "add_note",
        json!({"model": "secret-scan-results", "id": id, "text": "Test fixture, not a real token."}),
    )
    .await;
    assert!(!err, "{v}");
    let (_, v) = call(
        &t,
        &root,
        "list_notes",
        json!({"model": "secret-scan-results", "id": id}),
    )
    .await;
    assert_eq!(v["result"][0]["author"], "root");
    let logged = t
        .app
        .db
        .collection::<mongodb::bson::Document>("framework_logentry")
        .count_documents(doc! {"username": "root", "action": "mark_false_positive"})
        .await
        .unwrap();
    assert_eq!(logged, 1);
    // A masked value sent back is not saved over the real one.
    let (err, v) = call(
        &t,
        &root,
        "update_object",
        json!({"model": "secret-scan-results", "id": id, "data": {"severity": "low"}}),
    )
    .await;
    assert!(!err, "{v}");
    let d = secrets
        .get(mongodb::bson::oid::ObjectId::parse_str(&id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d.get_str("secret_value").unwrap(), secret);
    assert_eq!(d.get_str("severity").unwrap(), "low");

    // Validation errors are tool errors with the API's details.
    let (err, v) = call(
        &t,
        &root,
        "create_object",
        json!({"model": "vulnerabilities", "data": {"severity": "catastrophic"}}),
    )
    .await;
    assert!(err);
    assert_eq!(v["status"], 400, "{v}");
    let (err, v) = call(
        &t,
        &root,
        "get_object",
        json!({"model": "../admin", "id": id}),
    )
    .await;
    assert!(err);
    assert!(v["detail"].as_str().unwrap().contains("not valid"));

    // Saved views.
    let (err, v) = call(
        &t,
        &root,
        "save_view",
        json!({"name": "Live", "model": "secret-scan-results", "query": "is_verified=True"}),
    )
    .await;
    assert!(!err, "{v}");
    let view = v["id"].as_str().unwrap().to_string();
    let (_, v) = call(&t, &root, "get_saved_view", json!({"id": view})).await;
    assert_eq!(v["count"], 1);
    assert!(!v.to_string().contains(&secret));
    let (_, v) = call(&t, &root, "list_saved_views", json!({})).await;
    assert_eq!(v["result"].as_array().unwrap().len(), 1);
    let (err, _) = call(&t, &root, "delete_saved_view", json!({"id": view})).await;
    assert!(!err);

    // Overview, detectors, tasks.
    let (err, v) = call(&t, &root, "get_overview", json!({"days": 7})).await;
    assert!(!err, "{v}");
    assert_eq!(v["secrets"]["total"], 2);
    assert!(v["flow"]["weeks"].is_array());
    let (err, v) = call(&t, &root, "list_detectors", json!({})).await;
    assert!(!err, "{v}");
    let gh = v["result"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["id"] == "github-token")
        .unwrap();
    assert_eq!(gh["revocable"], true);
    let (err, _) = call(&t, &viewer, "list_task_types", json!({})).await;
    assert!(err);
    let (err, v) = call(&t, &root, "list_task_types", json!({})).await;
    assert!(!err);
    assert!(
        v["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "remind_deadlines")
    );
    let (err, v) = call(&t, &root, "run_task", json!({"task": "update_due_dates"})).await;
    assert!(!err, "{v}");
    let task = v["task_id"].as_str().unwrap().to_string();
    let (err, v) = call(&t, &root, "get_task_run", json!({"id": task})).await;
    assert!(!err, "{v}");
    let (err, v) = call(&t, &root, "run_task", json!({"task": "no_such_task"})).await;
    assert!(err);
    assert_eq!(v["status"], 400);

    // Deleting is destructive and audited too.
    let vuln = t
        .app
        .objects(VULNERABILITY)
        .unwrap()
        .create(doc! {"source": "manual", "external_id": "9", "title": "x", "severity": "low", "state": "open"})
        .await
        .unwrap()
        .get_object_id("_id")
        .unwrap()
        .to_hex();
    let (err, _) = call(
        &t,
        &root,
        "delete_object",
        json!({"model": "vulnerabilities", "id": vuln}),
    )
    .await;
    assert!(!err);
    let (err, v) = call(
        &t,
        &root,
        "get_object",
        json!({"model": "vulnerabilities", "id": vuln}),
    )
    .await;
    assert!(err);
    assert_eq!(v["status"], 404);
    t.finish().await;
}

#[tokio::test]
async fn stdio_command_serves_as_a_user() {
    use std::io::{BufRead, BufReader, Write};
    let t = TestApp::new("mcp_stdio").await;
    t.user("cli", password(), true).await;
    let db = t.app.settings.db_name.clone();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_chitragupta"))
        .args(["mcp", "--username", "cli"])
        .env("DB_NAME", &db)
        .env(
            "MONGODB_URI",
            std::env::var("TEST_MONGODB_URI")
                .unwrap_or_else(|_| "mongodb://127.0.0.1:27017".into()),
        )
        .env("RUST_LOG", "warn")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut ask = move |msg: Value, notify: Option<Value>| -> Value {
        if let Some(n) = notify {
            writeln!(stdin, "{n}").unwrap();
        }
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"))
    };
    let v = ask(
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        None,
    );
    assert_eq!(v["result"]["serverInfo"]["name"], "chitragupta");
    // A notification has no answer: the next line answers the next request.
    let v = ask(
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_models", "arguments": {}}}),
        Some(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})),
    );
    assert_eq!(v["id"], 2);
    assert_eq!(v["result"]["isError"], false, "{v}");
    assert!(
        v["result"]["structuredContent"]["models"]
            .as_array()
            .unwrap()
            .len()
            >= 5
    );
    drop(ask);
    let status = child.wait().unwrap();
    assert!(status.success());
    t.finish().await;
}
