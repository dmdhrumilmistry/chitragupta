//! Test helpers: an app on a fresh MongoDB database (TEST_MONGODB_URI,
//! default 127.0.0.1:27017) with the in-process cache and queue.

#![allow(dead_code)]

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use chitragupta::framework::orm::migrate::migrate;
use chitragupta::framework::{App, AppBuilder, server};
use chitragupta::{Settings, core};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

pub struct TestApp {
    pub app: App,
}

impl TestApp {
    pub async fn new(name: &str) -> Self {
        Self::with(name, |_| {}, |_| {}).await
    }

    /// `settings` adjusts the settings; `extra` runs after the apps are
    /// installed (to replace services).
    pub async fn with(
        name: &str,
        settings: impl FnOnce(&mut Settings),
        extra: impl FnOnce(&mut AppBuilder),
    ) -> Self {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "warn".into()))
            .with_test_writer()
            .try_init();
        let db = format!("cg_test_{name}_{}", std::process::id());
        let mut s = Settings::for_tests(&db);
        settings(&mut s);
        let app = App::builder(s)
            .install(core::install)
            .install(extra)
            .local_services()
            .build()
            .await
            .expect("app");
        app.db
            .drop()
            .await
            .expect("MongoDB is needed for the integration tests");
        migrate(&app).await.expect("migrate");
        Self { app }
    }

    pub async fn request(
        &self,
        req: Request<Body>,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let res = server::router(self.app.clone(), core::views::router())
            .oneshot(req)
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        (status, headers, body)
    }

    pub async fn json(&self, req: Request<Body>) -> (StatusCode, Value) {
        let (s, _, b) = self.request(req).await;
        let v = if b.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&b)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&b).into()))
        };
        (s, v)
    }

    /// Drop the test database.
    pub async fn finish(self) {
        let _ = self.app.db.drop().await;
    }

    pub async fn user(
        &self,
        username: &str,
        password: &str,
        superuser: bool,
    ) -> chitragupta::framework::auth::User {
        chitragupta::framework::auth::create_user(
            &self.app,
            username,
            "",
            Some(password),
            superuser,
        )
        .await
        .unwrap()
    }
}

pub fn basic(user: &str, pass: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))
    )
}

pub fn get(uri: &str, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::get(uri).header(header::HOST, "localhost");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::empty()).unwrap()
}

pub fn send_json(method: &str, uri: &str, auth: Option<&str>, body: &Value) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, "localhost")
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    b.body(Body::from(body.to_string())).unwrap()
}

/// A GitHub token shaped like a real one (built at run time so the source
/// holds no literal secret).
pub fn sample_github_token() -> String {
    format!("gh{}_9nVq3kZ1Lr8XwT2pYb6Hd4Fs7Jc0Mg5Ae1Uo", "p")
}

/// Run git in `dir`.
pub fn git(dir: &std::path::Path, args: &[&str]) -> String {
    let out = std::process::Command::new("git")
        .arg("-C")
        .arg(dir)
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .expect("git");
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

/// The test users' password: random for each run, so no password is
/// written in the source.
pub fn password() -> &'static str {
    static P: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        use rand::Rng;
        rand::thread_rng()
            .sample_iter(&rand::distributions::Alphanumeric)
            .take(24)
            .map(char::from)
            .collect()
    })
}
