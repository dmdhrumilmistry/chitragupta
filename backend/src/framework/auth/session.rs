//! Server-side sessions (stored in MongoDB with a TTL index), cookies, CSRF
//! protection and flash messages: `django.contrib.sessions`,
//! `CsrfViewMiddleware` and `django.contrib.messages`.

use std::collections::HashMap;

use axum::http::{HeaderMap, HeaderValue, header};
use mongodb::IndexModel;
use mongodb::bson::{Document, doc, oid::ObjectId};
use mongodb::options::IndexOptions;
use rand::Rng;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::framework::app::App;

pub const SESSION_COOKIE: &str = "sessionid";
pub const CSRF_COOKIE: &str = "csrftoken";
pub const CSRF_HEADER: &str = "x-csrftoken";
pub const CSRF_FIELD: &str = "csrfmiddlewaretoken";
const COLLECTION: &str = "framework_session";

pub fn random_token(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub level: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// The session key (cookie value), stored hashed is unnecessary: it is
    /// random and only compared for equality.
    #[serde(rename = "_id")]
    pub key: String,
    pub user_id: ObjectId,
    pub expire_date: mongodb::bson::DateTime,
    #[serde(default)]
    pub messages: Vec<Message>,
}

fn sessions(app: &App) -> mongodb::Collection<Session> {
    app.db.collection(COLLECTION)
}

pub async fn ensure_indexes(app: &App) -> anyhow::Result<()> {
    let coll = app.db.collection::<Document>(COLLECTION);
    let ttl = IndexModel::builder()
        .keys(doc! {"expire_date": 1})
        .options(
            IndexOptions::builder()
                .expire_after(std::time::Duration::from_secs(0))
                .name("expire_date_ttl".to_string())
                .build(),
        )
        .build();
    let by_user = IndexModel::builder()
        .keys(doc! {"user_id": 1})
        .options(
            IndexOptions::builder()
                .name("user_id_idx".to_string())
                .build(),
        )
        .build();
    coll.create_indexes([ttl, by_user]).await?;
    Ok(())
}

pub async fn create(app: &App, user_id: ObjectId) -> anyhow::Result<Session> {
    let expires = chrono::Utc::now()
        + chrono::Duration::from_std(app.settings.session_cookie_age)
            .unwrap_or(chrono::Duration::days(14));
    let s = Session {
        key: random_token(40),
        user_id,
        expire_date: mongodb::bson::DateTime::from_chrono(expires),
        messages: vec![],
    };
    sessions(app).insert_one(&s).await?;
    Ok(s)
}

pub async fn load(app: &App, key: &str) -> Option<Session> {
    if key.len() != 40 || !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let s = sessions(app)
        .find_one(doc! {"_id": key})
        .await
        .ok()
        .flatten()?;
    // The TTL monitor runs once a minute; do not trust it to the second.
    (s.expire_date.to_chrono() > chrono::Utc::now()).then_some(s)
}

pub async fn delete(app: &App, key: &str) {
    let _ = sessions(app).delete_one(doc! {"_id": key}).await;
}

/// End every session of a user (after a password change).
pub async fn delete_for_user(app: &App, user_id: ObjectId, except: Option<&str>) {
    let mut filter = doc! {"user_id": user_id};
    if let Some(k) = except {
        filter.insert("_id", doc! {"$ne": k});
    }
    let _ = sessions(app).delete_many(filter).await;
}

pub async fn add_message(app: &App, key: &str, level: &str, text: impl Into<String>) {
    let m = mongodb::bson::to_bson(&Message {
        level: level.into(),
        text: text.into(),
    })
    .unwrap();
    let _ = sessions(app)
        .update_one(doc! {"_id": key}, doc! {"$push": {"messages": m}})
        .await;
}

/// Messages queued for this session; they are shown once.
pub async fn take_messages(app: &App, key: &str) -> Vec<Message> {
    sessions(app)
        .find_one_and_update(doc! {"_id": key}, doc! {"$set": {"messages": []}})
        .await
        .ok()
        .flatten()
        .map(|s| s.messages)
        .unwrap_or_default()
}

pub fn parse_cookies(headers: &HeaderMap) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for v in headers.get_all(header::COOKIE) {
        let Ok(v) = v.to_str() else { continue };
        for pair in v.split(';') {
            if let Some((k, val)) = pair.trim().split_once('=') {
                out.entry(k.trim().to_string())
                    .or_insert_with(|| val.trim().to_string());
            }
        }
    }
    out
}

pub fn cookie(
    app: &App,
    name: &str,
    value: &str,
    max_age: Option<u64>,
    http_only: bool,
) -> HeaderValue {
    let mut c = format!("{name}={value}; Path=/; SameSite=Lax");
    if let Some(a) = max_age {
        c.push_str(&format!("; Max-Age={a}"));
    }
    if http_only {
        c.push_str("; HttpOnly");
    }
    if app.settings.session_cookie_secure {
        c.push_str("; Secure");
    }
    HeaderValue::from_str(&c).expect("cookie header")
}

pub fn session_cookie(app: &App, key: &str) -> HeaderValue {
    cookie(
        app,
        SESSION_COOKIE,
        key,
        Some(app.settings.session_cookie_age.as_secs()),
        true,
    )
}

pub fn clear_session_cookie(app: &App) -> HeaderValue {
    cookie(app, SESSION_COOKIE, "", Some(0), true)
}

/// The request's CSRF token, or a new one to set as a cookie.
pub fn csrf_token(headers: &HeaderMap) -> (String, bool) {
    match parse_cookies(headers).get(CSRF_COOKIE) {
        Some(t) if t.len() == 32 && t.chars().all(|c| c.is_ascii_alphanumeric()) => {
            (t.clone(), false)
        }
        _ => (random_token(32), true),
    }
}

pub fn csrf_cookie(app: &App, token: &str) -> HeaderValue {
    // Readable by JavaScript so API clients can echo it in X-CSRFToken.
    cookie(app, CSRF_COOKIE, token, Some(365 * 24 * 3600), false)
}

/// Check an unsafe request: the `Origin` (when sent) must be this host or a
/// trusted origin, and the token from the form or `X-CSRFToken` header must
/// equal the CSRF cookie.
pub fn check_csrf(
    app: &App,
    headers: &HeaderMap,
    form_token: Option<&str>,
) -> Result<(), &'static str> {
    if let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok())
        && origin != "null"
    {
        let host = headers
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let same = origin
            .split_once("://")
            .is_some_and(|(_, h)| h.eq_ignore_ascii_case(host));
        let trusted = app
            .settings
            .csrf_trusted_origins
            .iter()
            .any(|t| t.eq_ignore_ascii_case(origin));
        if !(same || trusted) {
            return Err(
                "CSRF Failed: Origin checking failed - does not match any trusted origins.",
            );
        }
    }
    let cookie = parse_cookies(headers)
        .get(CSRF_COOKIE)
        .cloned()
        .ok_or("CSRF Failed: CSRF cookie not set.")?;
    let given = form_token
        .map(str::to_string)
        .or_else(|| {
            headers
                .get(CSRF_HEADER)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        })
        .ok_or("CSRF Failed: CSRF token missing.")?;
    // Only a token this server could have issued (an empty or short one
    // would let anyone who can set the cookie pass).
    let well_formed = cookie.len() == 32 && cookie.chars().all(|c| c.is_ascii_alphanumeric());
    if well_formed
        && cookie.len() == given.len()
        && bool::from(cookie.as_bytes().ct_eq(given.as_bytes()))
    {
        Ok(())
    } else {
        Err("CSRF Failed: CSRF token incorrect.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_parse() {
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, "a=1; csrftoken=xyz;b = 2".parse().unwrap());
        let c = parse_cookies(&h);
        assert_eq!(c["a"], "1");
        assert_eq!(c["csrftoken"], "xyz");
        assert_eq!(c["b"], "2");
    }

    #[test]
    fn csrf_token_reuses_valid_cookie() {
        let mut h = HeaderMap::new();
        let t = random_token(32);
        h.insert(header::COOKIE, format!("csrftoken={t}").parse().unwrap());
        assert_eq!(csrf_token(&h), (t, false));
        h.insert(header::COOKIE, "csrftoken=short".parse().unwrap());
        assert!(csrf_token(&h).1);
    }
}
