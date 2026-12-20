//! Request/response middleware: `ALLOWED_HOSTS`, security headers
//! (`SecurityMiddleware`, `XFrameOptionsMiddleware`) and the input sanitizer
//! that replaces `django-sanitizers` (HTML stripped from query strings and
//! JSON / form bodies).

use std::borrow::Cow;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use super::app::App;

/// Largest request body accepted (Django's `DATA_UPLOAD_MAX_MEMORY_SIZE`).
pub const MAX_BODY: usize = 2_621_440;

pub async fn allowed_hosts(State(app): State<App>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.as_str()))
        .unwrap_or("");
    if !app.settings.host_allowed(host) {
        tracing::warn!(host, "rejected request: Host not in ALLOWED_HOSTS");
        return (StatusCode::BAD_REQUEST, "Bad Request (400)").into_response();
    }
    next.run(req).await
}

pub async fn security_headers(State(app): State<App>, req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    h.entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    h.entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    h.entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("same-origin"));
    h.entry("cross-origin-opener-policy")
        .or_insert(HeaderValue::from_static("same-origin"));
    if app.settings.hsts_seconds > 0 {
        h.entry(header::STRICT_TRANSPORT_SECURITY).or_insert(
            HeaderValue::from_str(&format!(
                "max-age={}; includeSubDomains",
                app.settings.hsts_seconds
            ))
            .unwrap(),
        );
    }
    res
}

/// Keys whose values are never altered (secrets, tokens).
fn exempt(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("password") || k == super::auth::session::CSRF_FIELD || k.contains("token")
}

fn unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&nbsp;", "\u{a0}")
        .replace("&amp;", "&")
}

/// Remove HTML tags (and the content of script/style elements) from a
/// string. Text without markup is returned unchanged, entities included.
pub fn strip_html(s: &str) -> Cow<'_, str> {
    if !s.contains('<') {
        return Cow::Borrowed(s);
    }
    let cleaner = ammonia::Builder::empty();
    let mut current = s.to_string();
    // Unescaping can expose markup that was entity-encoded inside markup;
    // repeat until nothing changes.
    for _ in 0..5 {
        let cleaned = cleaner.clean(&current).to_string();
        let next = unescape(&cleaned);
        if next == current {
            return Cow::Owned(next);
        }
        if !next.contains('<') {
            return Cow::Owned(next);
        }
        current = next;
    }
    // Did not settle: keep the escaped form, which renders as text.
    Cow::Owned(cleaner.clean(&current).to_string())
}

pub fn sanitize_json(v: &mut Value) -> bool {
    match v {
        Value::String(s) => match strip_html(s) {
            Cow::Owned(o) if o != *s => {
                *s = o;
                true
            }
            _ => false,
        },
        Value::Array(a) => a.iter_mut().fold(false, |c, v| sanitize_json(v) | c),
        Value::Object(o) => o
            .iter_mut()
            .filter(|(k, _)| !exempt(k))
            .fold(false, |c, (_, v)| sanitize_json(v) | c),
        _ => false,
    }
}

fn sanitize_pairs(raw: &str) -> Option<String> {
    let pairs: Vec<(String, String)> = url::form_urlencoded::parse(raw.as_bytes())
        .into_owned()
        .collect();
    let mut changed = false;
    let pairs: Vec<(String, String)> = pairs
        .into_iter()
        .map(|(k, v)| {
            if exempt(&k) {
                return (k, v);
            }
            let clean = strip_html(&v).into_owned();
            changed |= clean != v;
            (k, clean)
        })
        .collect();
    changed.then(|| {
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish()
    })
}

/// Paths whose bodies reach the handler byte for byte: signed webhooks
/// must be checked against exactly what was sent.
pub const RAW_BODY_PREFIXES: &[&str] = &["/webhooks/"];

pub async fn sanitizer(State(app): State<App>, req: Request, next: Next) -> Response {
    if !app.settings.sanitizer_enabled
        || RAW_BODY_PREFIXES
            .iter()
            .any(|p| req.uri().path().starts_with(p))
    {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    if let Some(q) = parts.uri.query()
        && let Some(clean) = sanitize_pairs(q)
    {
        let pq = format!("{}?{clean}", parts.uri.path());
        let mut up = parts.uri.clone().into_parts();
        up.path_and_query = pq.parse().ok();
        if let Ok(u) = axum::http::Uri::from_parts(up) {
            parts.uri = u;
        }
    }
    let has_body = matches!(parts.method, Method::POST | Method::PUT | Method::PATCH);
    let ctype = parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_json = ctype.starts_with("application/json");
    let is_form = ctype.starts_with("application/x-www-form-urlencoded");
    if !has_body || !(is_json || is_form) {
        return next.run(Request::from_parts(parts, body)).await;
    }
    let bytes = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return (
                StatusCode::PAYLOAD_TOO_LARGE,
                axum::Json(serde_json::json!({"detail": "Request body too large."})),
            )
                .into_response();
        }
    };
    let new_body = if is_json {
        // Malformed JSON is passed through: the handler reports it.
        serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|mut v| sanitize_json(&mut v).then(|| serde_json::to_vec(&v).unwrap()))
    } else {
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(sanitize_pairs)
            .map(String::into_bytes)
    };
    let body = match new_body {
        Some(b) => {
            parts.headers.remove(header::CONTENT_LENGTH);
            Body::from(b)
        }
        None => Body::from(bytes),
    };
    next.run(Request::from_parts(parts, body)).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn strips_tags_but_keeps_text() {
        assert_eq!(strip_html("plain & simple"), "plain & simple");
        assert_eq!(strip_html("a < b"), "a < b");
        assert_eq!(strip_html("<b>bold</b> text"), "bold text");
        assert_eq!(strip_html("<script>alert(1)</script>ok"), "ok");
        assert_eq!(strip_html("x<img src=x onerror=alert(1)>y"), "xy");
        // Entity-encoded markup inside markup does not survive.
        let s = strip_html("&lt;img src=x onerror=alert(1)&gt;<b>z</b>");
        assert!(!s.contains("<img"), "{s}");
        assert_eq!(strip_html("&lt;not markup&gt;"), "&lt;not markup&gt;");
    }

    #[test]
    fn json_sanitizer_skips_passwords() {
        let mut v = json!({"name": "<i>x</i>", "password": "<p@ss>", "list": ["<b>y</b>", 1]});
        assert!(sanitize_json(&mut v));
        assert_eq!(
            v,
            json!({"name": "x", "password": "<p@ss>", "list": ["y", 1]})
        );
        let mut clean = json!({"a": "fine"});
        assert!(!sanitize_json(&mut clean));
    }

    #[test]
    fn form_and_query_sanitizer() {
        assert_eq!(sanitize_pairs("a=1&b=2"), None);
        let out = sanitize_pairs("q=%3Cb%3Ehi%3C%2Fb%3E&password=%3Cx%3E").unwrap();
        assert_eq!(out, "q=hi&password=%3Cx%3E");
    }
}
