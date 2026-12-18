//! Sign-in security: two-factor codes, recovery codes, REQUIRE_2FA and
//! API token expiry.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use chitragupta::framework::auth::{self, session, totp, two_factor};
use common::*;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};

const CSRF: &str = "cccccccccccccccccccccccccccccccc";

fn cookies(headers: &axum::http::HeaderMap) -> Vec<(String, String)> {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|c| c.split(';').next()?.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

fn post(url: &str, cookie: &str, body: String) -> Request<Body> {
    Request::post(url)
        .header(header::HOST, "localhost")
        .header(header::ORIGIN, "http://localhost")
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Body::from(body))
        .unwrap()
}

fn page(url: &str, cookie: &str) -> Request<Body> {
    Request::get(url)
        .header(header::HOST, "localhost")
        .header(header::COOKIE, cookie)
        .body(Body::empty())
        .unwrap()
}

fn enc(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

async fn session_cookie(t: &TestApp, id: ObjectId) -> String {
    let s = session::create(&t.app, id).await.unwrap();
    format!("sessionid={}; csrftoken={CSRF}", s.key)
}

async fn user_doc(t: &TestApp, id: ObjectId) -> Document {
    t.app
        .db
        .collection::<Document>("auth_user")
        .find_one(doc! {"_id": id})
        .await
        .unwrap()
        .unwrap()
}

/// As if the clock moved on: the last code used no longer blocks the next.
async fn forget_last_step(t: &TestApp, id: ObjectId) {
    t.app
        .db
        .collection::<Document>("auth_user")
        .update_one(
            doc! {"_id": id},
            doc! {"$set": {"otp_last_step": Bson::Null}},
        )
        .await
        .unwrap();
}

fn code_now(secret: &str) -> String {
    let step = chrono::Utc::now().timestamp().div_euclid(totp::STEP);
    format!(
        "{:06}",
        totp::code_at(&totp::from_base32(secret).unwrap(), step)
    )
}

fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body)
        .replace("&#x27;", "'")
        .replace("&#x2f;", "/")
}

/// The password step; returns the page (with the challenge, if any).
async fn password_step(t: &TestApp, username: &str) -> (StatusCode, Vec<(String, String)>, String) {
    let (s, h, b) = t
        .request(post(
            "/admin/login/",
            &format!("csrftoken={CSRF}"),
            format!(
                "csrfmiddlewaretoken={CSRF}&username={username}&password={}&next=%2Fadmin%2Fsearch%2F",
                enc(password())
            ),
        ))
        .await;
    (s, cookies(&h), text(&b))
}

fn challenge_of(html: &str) -> String {
    let i = html
        .find("name=\"challenge\" value=\"")
        .expect("the code step carries a challenge")
        + 24;
    html[i..i + 40].to_string()
}

async fn code_step(
    t: &TestApp,
    challenge: &str,
    code: &str,
) -> (StatusCode, Vec<(String, String)>, String, Option<String>) {
    let (s, h, b) = t
        .request(post(
            "/admin/login/verify/",
            &format!("csrftoken={CSRF}"),
            format!(
                "csrfmiddlewaretoken={CSRF}&challenge={challenge}&code={}",
                enc(code)
            ),
        ))
        .await;
    let location = h
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    (s, cookies(&h), text(&b), location)
}

#[tokio::test]
async fn two_factor_sign_in() {
    let t = TestApp::with("two_factor", |s| s.login_max_failures = 3, |_| {}).await;
    let admin = t.user("admin", password(), true).await;
    let cookie = session_cookie(&t, admin.id).await;
    let other_session = session_cookie(&t, admin.id).await;

    // Setting up: a QR code and the key, then a code proves the app has it.
    let (s, _, b) = t.request(page("/admin/two_factor/", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    let html = text(&b);
    assert!(html.contains("<svg") && html.contains("Turn on"), "{html}");
    assert!(!html.contains("<?xml"));
    let secret = two_factor::pending_secret(&t.app, admin.id).await;
    assert!(
        html.contains(&secret[..4]),
        "the key is shown for typing in"
    );
    assert_eq!(
        two_factor::pending_secret(&t.app, admin.id).await,
        secret,
        "a reload keeps the same secret"
    );
    let (_, _, b) = t
        .request(post(
            "/admin/two_factor/",
            &cookie,
            format!("csrfmiddlewaretoken={CSRF}&action=enable&code=000000"),
        ))
        .await;
    assert!(text(&b).contains("That code is not right"));
    assert!(
        !user_doc(&t, admin.id)
            .await
            .get_bool("otp_enabled")
            .unwrap_or(false)
    );

    let (s, _, b) = t
        .request(post(
            "/admin/two_factor/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={CSRF}&action=enable&code={}",
                code_now(&secret)
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::OK);
    let html = text(&b);
    assert!(html.contains("Two-factor sign-in is on"), "{html}");
    let start = html.find("<pre class=\"secret codes\">").unwrap() + 25;
    let end = start + html[start..].find("</pre>").unwrap();
    let codes: Vec<String> = html[start..end]
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(codes.len(), 10, "{codes:?}");
    let d = user_doc(&t, admin.id).await;
    assert!(d.get_bool("otp_enabled").unwrap());
    assert_eq!(d.get_str("otp_secret").unwrap(), secret);
    assert_eq!(d.get_array("otp_recovery").unwrap().len(), 10);
    assert!(
        !d.get_array("otp_recovery")
            .unwrap()
            .contains(&Bson::String(codes[0].clone())),
        "recovery codes are stored hashed"
    );
    // Other sessions, which only had the password, end; this one stays.
    let (s, _, _) = t.request(page("/admin/", &other_session)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let (s, _, b) = t.request(page("/admin/two_factor/", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(text(&b).contains("You have <strong>10</strong> recovery codes left"));
    // The secret never leaves: not in the API, not in the user page.
    let (_, v) = t
        .json(get(
            "/api/core/",
            Some(&format!(
                "Token {}",
                auth::create_token(&t.app, admin.id, "t").await.unwrap()
            )),
        ))
        .await;
    assert!(v.is_object());
    let (_, _, b) = t
        .request(page(
            &format!("/admin/auth/user/{}/change/", admin.id.to_hex()),
            &cookie,
        ))
        .await;
    assert!(!text(&b).contains(&secret));

    // A password alone no longer works for the API.
    let (s, v) = t
        .json(get("/api/core/repos/", Some(&basic("admin", password()))))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(v["detail"].as_str().unwrap().contains("API token"), "{v}");

    // Logging in: the password, then the code.
    let (s, set, html) = password_step(&t, "admin").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("Code from your authenticator app"));
    assert!(
        !set.iter().any(|(k, _)| k == "sessionid"),
        "no session before the code"
    );
    let challenge = challenge_of(&html);
    let (s, set, html, _) = code_step(&t, &challenge, "123456").await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("That code is not right"));
    assert!(!set.iter().any(|(k, _)| k == "sessionid"));
    forget_last_step(&t, admin.id).await;
    let code = code_now(&secret);
    let (s, set, _, location) = code_step(&t, &challenge, &code).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(location.as_deref(), Some("/admin/search/"), "on to next");
    assert!(set.iter().any(|(k, _)| k == "sessionid"));
    let (_, _, html, _) = code_step(&t, &challenge, &code).await;
    assert!(html.contains("timed out"), "a challenge is used once");

    // The same code again is refused (replay).
    let (_, _, html) = password_step(&t, "admin").await;
    let (s, _, html, _) = code_step(&t, &challenge_of(&html), &code).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("That code is not right"));

    // A recovery code works once, written any which way.
    let (_, _, html) = password_step(&t, "admin").await;
    let messy = codes[0].replace('-', " ").to_uppercase();
    let (s, set, _, _) = code_step(&t, &challenge_of(&html), &messy).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let sid = set
        .iter()
        .find(|(k, _)| k == "sessionid")
        .unwrap()
        .1
        .clone();
    let (_, _, b) = t
        .request(page(
            "/admin/",
            &format!("sessionid={sid}; csrftoken={CSRF}"),
        ))
        .await;
    assert!(text(&b).contains("You signed in with a recovery code. You have 9 left."));
    assert_eq!(
        user_doc(&t, admin.id)
            .await
            .get_array("otp_recovery")
            .unwrap()
            .len(),
        9
    );
    let (_, _, html) = password_step(&t, "admin").await;
    let (s, _, html, _) = code_step(&t, &challenge_of(&html), &codes[0]).await;
    assert_eq!(s, StatusCode::OK);
    assert!(html.contains("That code is not right"), "used up");

    // New recovery codes replace the old ones.
    forget_last_step(&t, admin.id).await;
    let (_, _, b) = t
        .request(post(
            "/admin/two_factor/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={CSRF}&action=recovery&code={}",
                code_now(&secret)
            ),
        ))
        .await;
    assert!(text(&b).contains("The old ones no longer work"));
    assert_eq!(
        user_doc(&t, admin.id)
            .await
            .get_array("otp_recovery")
            .unwrap()
            .len(),
        10
    );
    let (_, _, html) = password_step(&t, "admin").await;
    let (_, _, html, _) = code_step(&t, &challenge_of(&html), &codes[1]).await;
    assert!(html.contains("That code is not right"));

    // Wrong codes count towards the lock: the password cannot reset them.
    let (_, _, html) = password_step(&t, "admin").await;
    let challenge = challenge_of(&html);
    let (_, _, html, _) = code_step(&t, &challenge, "000000").await;
    assert!(html.contains("That code is not right"), "two wrong so far");
    let (_, _, html, _) = code_step(&t, &challenge, "000000").await;
    assert!(html.contains("Too many failed attempts"));
    let (_, _, html) = password_step(&t, "admin").await;
    assert!(html.contains("Too many failed attempts"));
    auth::clear_failures(&t.app, "admin").await;

    // Turning it off needs the password and a code.
    forget_last_step(&t, admin.id).await;
    let (_, _, b) = t
        .request(post(
            "/admin/two_factor/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={CSRF}&action=disable&password=wrong&code={}",
                code_now(&secret)
            ),
        ))
        .await;
    assert!(text(&b).contains("Your password is not right"));
    let (s, _, _) = t
        .request(post(
            "/admin/two_factor/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={CSRF}&action=disable&password={}&code={}",
                enc(password()),
                code_now(&secret)
            ),
        ))
        .await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    let d = user_doc(&t, admin.id).await;
    assert!(!d.get_bool("otp_enabled").unwrap());
    assert_eq!(d.get("otp_secret"), Some(&Bson::Null));
    auth::clear_failures(&t.app, "admin").await;
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("admin", password()))))
        .await;
    assert_eq!(s, StatusCode::OK);
    let entries = t
        .app
        .db
        .collection::<Document>("framework_logentry")
        .count_documents(
            doc! {"action": {"$in": ["two_factor_on", "two_factor_off", "recovery_codes"]}},
        )
        .await
        .unwrap();
    assert_eq!(entries, 3, "audited");

    // A superuser can turn it off for someone who lost their phone.
    let bob = t.user("bob", password(), false).await;
    t.app
        .db
        .collection::<Document>("auth_user")
        .update_one(doc! {"_id": bob.id}, doc! {"$set": {"is_staff": true, "permissions": ["auth.change_user", "auth.view_user"]}})
        .await
        .unwrap();
    let s = two_factor::pending_secret(&t.app, bob.id).await;
    two_factor::enable(&t.app, bob.id, &code_now(&s))
        .await
        .unwrap();
    let bob_cookie = session_cookie(&t, bob.id).await;
    let action = format!(
        "csrfmiddlewaretoken={CSRF}&action=reset_two_factor&_selected_action={}",
        bob.id.to_hex()
    );
    t.request(post("/admin/auth/user/", &bob_cookie, action.clone()))
        .await;
    assert!(
        user_doc(&t, bob.id).await.get_bool("otp_enabled").unwrap(),
        "not by a non-superuser, and not for oneself"
    );
    t.request(post("/admin/auth/user/", &cookie, action)).await;
    assert!(!user_doc(&t, bob.id).await.get_bool("otp_enabled").unwrap());
    let (s, _, _) = t.request(page("/admin/", &bob_cookie)).await;
    assert_eq!(s, StatusCode::SEE_OTHER, "and they were logged out");
    t.finish().await;
}

#[tokio::test]
async fn required_two_factor() {
    let t = TestApp::with("require_2fa", |s| s.require_two_factor = true, |_| {}).await;
    let admin = t.user("admin", password(), true).await;
    let cookie = session_cookie(&t, admin.id).await;
    let (s, h, _) = t.request(page("/admin/", &cookie)).await;
    assert_eq!(s, StatusCode::SEE_OTHER);
    assert_eq!(h.get(header::LOCATION).unwrap(), "/admin/two_factor/");
    let (s, _, b) = t.request(page("/admin/two_factor/", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    assert!(text(&b).contains("Two-factor sign-in is required here"));
    let (s, _) = t
        .json(get("/api/core/repos/", Some(&basic("admin", password()))))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "tokens only");

    let secret = two_factor::pending_secret(&t.app, admin.id).await;
    two_factor::enable(&t.app, admin.id, &code_now(&secret))
        .await
        .unwrap();
    let (s, _, _) = t.request(page("/admin/", &cookie)).await;
    assert_eq!(s, StatusCode::OK);
    let (_, _, b) = t.request(page("/admin/two_factor/", &cookie)).await;
    assert!(
        !text(&b).contains("Turn off two-factor"),
        "cannot be turned off"
    );
    t.finish().await;
}

#[tokio::test]
async fn api_tokens_expire() {
    let t = TestApp::new("token_expiry").await;
    let admin = t.user("admin", password(), true).await;
    let tokens = t.app.db.collection::<Document>("framework_apitoken");
    let key = auth::create_token(&t.app, admin.id, "ci").await.unwrap();
    let d = tokens.find_one(doc! {"name": "ci"}).await.unwrap().unwrap();
    let days = (d.get_datetime("expires_at").unwrap().timestamp_millis()
        - mongodb::bson::DateTime::now().timestamp_millis())
        / 86_400_000;
    assert_eq!(days, 89, "API_TOKEN_TTL_DAYS (90) from now");
    let (s, _) = t
        .json(get("/api/core/", Some(&format!("Token {key}"))))
        .await;
    assert_eq!(s, StatusCode::OK);

    tokens
        .update_one(
            doc! {"name": "ci"},
            doc! {"$set": {"expires_at": mongodb::bson::DateTime::from_millis(1_000)}},
        )
        .await
        .unwrap();
    let (s, v) = t
        .json(get("/api/core/", Some(&format!("Token {key}"))))
        .await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(v["detail"], "Invalid or expired token.");

    let never = auth::create_token_until(&t.app, admin.id, "forever", auth::Expiry::Never)
        .await
        .unwrap();
    let (s, _) = t
        .json(get("/api/core/", Some(&format!("Token {never}"))))
        .await;
    assert_eq!(s, StatusCode::OK);
    // Tokens from before expiry dates keep working.
    tokens
        .update_one(
            doc! {"name": "forever"},
            doc! {"$unset": {"expires_at": ""}},
        )
        .await
        .unwrap();
    let (s, _) = t
        .json(get("/api/core/", Some(&format!("Token {never}"))))
        .await;
    assert_eq!(s, StatusCode::OK);

    // In the admin: a past date is refused; empty means the default.
    let cookie = session_cookie(&t, admin.id).await;
    let add = |name: &str, expires: &str| {
        post(
            "/admin/framework/apitoken/add/",
            &cookie,
            format!(
                "csrfmiddlewaretoken={CSRF}&user={}&name={name}&expires_at={}",
                admin.id.to_hex(),
                enc(expires)
            ),
        )
    };
    let (_, _, b) = t.request(add("old", "2020-01-01T00:00")).await;
    assert!(
        text(&b).contains("Choose a time in the future"),
        "{}",
        text(&b)
    );
    let (s, _, b) = t.request(add("deploy", "")).await;
    assert_eq!(s, StatusCode::OK);
    let html = text(&b);
    assert!(html.contains("It works until "), "{html}");
    assert!(
        tokens
            .find_one(doc! {"name": "deploy"})
            .await
            .unwrap()
            .unwrap()
            .get_datetime("expires_at")
            .is_ok()
    );
    let (_, _, b) = t.request(add("short", "2099-01-01T00:00")).await;
    assert!(text(&b).contains("It works until 2099-01-01 00:00 UTC"));

    let (_, _, b) = t
        .request(page(
            "/admin/framework/apitoken/?expires_at__range=overdue",
            &cookie,
        ))
        .await;
    let html = text(&b);
    assert!(html.contains(">ci<") || html.contains("ci ("), "{html}");
    assert!(html.contains("<span class=\"state failure\">expired</span>"));
    assert!(!html.contains("deploy"));
    assert!(html.contains("Expires in 7 days"), "expiry filters");
    t.finish().await;
}
