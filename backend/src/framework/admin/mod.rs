//! The admin site (`django.contrib.admin`), generated from model metadata:
//! login, an index of models, change lists with search, filters, sorting,
//! pagination and bulk delete, add/change forms with validation, delete
//! confirmation with a cascade summary, password changes, API token
//! creation, and a task monitor (what Flower showed).

mod forms;
mod notes;
mod saved_views;
mod two_factor;
mod users;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::app::App;
use super::audit;
use super::auth::{self, Identity, User, hashers, session};
use super::export;
use super::orm::meta::{ActionRequest, Field, FieldKind, ModelMeta};
use super::orm::value::display_value;
use super::orm::{FindOptions, Objects, OrmError, query};

pub const SITE_HEADER: &str = "Chitragupta Admin Portal";
pub const SITE_TITLE: &str = "Chitragupta Login";
pub const RUN_TASK_PERM: &str = "framework.run_task";

pub fn templates() -> anyhow::Result<minijinja::Environment<'static>> {
    templates_with(&[])
}

/// The admin's templates and the apps' own.
pub fn templates_with(
    extra: &[(&'static str, &'static str)],
) -> anyhow::Result<minijinja::Environment<'static>> {
    let mut env = minijinja::Environment::new();
    env.set_auto_escape_callback(|_| minijinja::AutoEscape::Html);
    for (name, src) in [
        ("base.html", include_str!("templates/base.html")),
        ("login.html", include_str!("templates/login.html")),
        ("index.html", include_str!("templates/index.html")),
        (
            "change_list.html",
            include_str!("templates/change_list.html"),
        ),
        (
            "change_form.html",
            include_str!("templates/change_form.html"),
        ),
        (
            "delete_confirmation.html",
            include_str!("templates/delete_confirmation.html"),
        ),
        (
            "password_change.html",
            include_str!("templates/password_change.html"),
        ),
        ("notice.html", include_str!("templates/notice.html")),
        (
            "user_permissions.html",
            include_str!("templates/user_permissions.html"),
        ),
        ("tasks.html", include_str!("templates/tasks.html")),
        ("history.html", include_str!("templates/history.html")),
        ("search.html", include_str!("templates/search.html")),
        ("login_2fa.html", include_str!("templates/login_2fa.html")),
        ("two_factor.html", include_str!("templates/two_factor.html")),
        (
            "saved_views.html",
            include_str!("templates/saved_views.html"),
        ),
        (
            "task_detail.html",
            include_str!("templates/task_detail.html"),
        ),
    ] {
        env.add_template(name, src)?;
    }
    for (name, src) in extra {
        env.add_template(name, src)?;
    }
    env.add_filter("urlencode", |s: String| -> String {
        url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
    });
    env.add_filter("pluralize", |n: minijinja::Value| -> String {
        let n = n
            .len()
            .map(|l| l as i64)
            .or_else(|| i64::try_from(n.clone()).ok())
            .unwrap_or(0);
        if n == 1 { String::new() } else { "s".into() }
    });
    Ok(env)
}

/// The admin site, at `/admin/`.
pub fn routes() -> Router<App> {
    Router::new()
        .route("/admin/", get(index))
        .route("/admin/login/", get(login_form).post(login))
        .route("/admin/login/verify/", post(two_factor::verify))
        .route(
            "/admin/two_factor/",
            get(two_factor::page).post(two_factor::save),
        )
        .route("/admin/logout/", get(logout_get).post(logout))
        .route(
            "/admin/password_change/",
            get(own_password_form).post(own_password_change),
        )
        .route("/admin/static/admin.css", get(stylesheet))
        .route("/admin/static/admin.js", get(script))
        .route("/admin/tasks/", get(tasks_page).post(run_task))
        .route(
            saved_views::PATH,
            get(saved_views::page).post(saved_views::save),
        )
        .route("/admin/saved_views/{id}/delete/", post(saved_views::delete))
        .route("/admin/saved_views/{id}/pin/", post(saved_views::pin))
        .route("/admin/tasks/{id}/", get(task_detail))
        .route(
            "/admin/{app}/{model}/",
            get(changelist).post(changelist_action),
        )
        .route("/admin/{app}/{model}/add/", get(add_form).post(add_save))
        .route("/admin/{app}/{model}/export/", get(changelist_export))
        .route(
            "/admin/{app}/{model}/{id}/change/",
            get(change_form).post(change_save),
        )
        .route(
            "/admin/{app}/{model}/{id}/delete/",
            get(delete_form).post(delete_confirm),
        )
        .route(
            "/admin/{app}/{model}/{id}/permissions/",
            get(users::permissions_form).post(users::permissions_save),
        )
        .route(
            "/admin/{app}/{model}/{id}/password/",
            get(user_password_form).post(user_password_change),
        )
        .route("/admin/{app}/{model}/{id}/history/", get(history))
        .route("/admin/{app}/{model}/{id}/notes/", post(notes::add))
        .route(
            "/admin/{app}/{model}/{id}/notes/{note}/delete/",
            post(notes::delete),
        )
        .route("/admin/search/", get(search))
}

/// An object's audit trail (Django's "History" page).
async fn history(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &list_url(&meta)).await?;
    if !ctx.can_view(&meta) {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    let name = meta.str_of(&d);
    let entries = audit::recent(&app, std::slice::from_ref(&meta.label), Some(&id), 200).await;
    let entries: Vec<Value> = entries.iter().map(entry_json).collect();
    let oid = d.get_object_id("_id").unwrap();
    Ok(ctx
        .render(
            "history.html",
            json!({
                "title": format!("History: {name}"),
                "heading": format!("History: {name}"),
                "entries": entries,
                "object_url": change_url(&meta, &oid),
                "breadcrumbs": [
                    {"label": app_name(meta.app_label), "url": null},
                    {"label": capitalize(&meta.verbose_name_plural), "url": list_url(&meta)},
                    {"label": name, "url": change_url(&meta, &oid)},
                    {"label": "History", "url": null},
                ],
            }),
        )
        .await)
}

/// Hits shown per model on the search page.
const SEARCH_HITS: i64 = 10;

#[derive(serde::Deserialize)]
struct SearchQuery {
    q: Option<String>,
}

/// Search every model the user can view, with each model's search fields
/// (the change list's search box, across the site).
async fn search(
    State(app): State<App>,
    Query(query): Query<SearchQuery>,
    headers: HeaderMap,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/search/").await?;
    let q = query
        .q
        .unwrap_or_default()
        .trim()
        .chars()
        .take(200)
        .collect::<String>();
    let mut groups = Vec::new();
    let mut total = 0u64;
    if !q.is_empty() {
        for meta in app.registry.all().filter(|m| !m.admin.hidden) {
            if meta.admin.search_fields.is_empty() || !ctx.can_view(meta) {
                continue;
            }
            let params = vec![("q".to_string(), q.clone())];
            let Ok(filter) = changelist_filter(&app, meta, &params).await else {
                continue;
            };
            let objects = Objects::new(app.clone(), meta.clone());
            let count = objects.count(filter.clone()).await.unwrap_or(0);
            if count == 0 {
                continue;
            }
            total += count;
            let hits = objects
                .find(
                    filter,
                    FindOptions {
                        limit: Some(SEARCH_HITS),
                        ..Default::default()
                    },
                )
                .await
                .unwrap_or_default();
            let q_enc: String = url::form_urlencoded::byte_serialize(q.as_bytes()).collect();
            // Bulk actions the user may run here (deleting stays on the
            // change list, behind its confirmation page).
            let actions: Vec<Value> = meta
                .admin
                .actions
                .iter()
                .filter(|a| ctx.can(meta, a.permission))
                .map(|a| json!({"name": a.name, "label": a.label}))
                .collect();
            groups.push(json!({
                "name": capitalize(&meta.verbose_name_plural),
                "key": meta.label.replace('.', "-"),
                "count": count,
                "list_url": list_url(meta),
                "more_url": format!("{}?q={q_enc}", list_url(meta)),
                "actions": actions,
                "hits": hits.iter().filter_map(|d| {
                    let id = d.get_object_id("_id").ok()?;
                    Some(json!({"id": id.to_hex(), "label": meta.str_of(d), "url": change_url(meta, &id)}))
                }).collect::<Vec<_>>(),
            }));
        }
    }
    Ok(ctx
        .render(
            "search.html",
            json!({"title": "Search", "heading": "Search", "q": q, "groups": groups, "total": total,
                   "next": format!("/admin/search/?q={}", url::form_urlencoded::byte_serialize(q.as_bytes()).collect::<String>()),
                   "breadcrumbs": [{"label": "Search", "url": null}]}),
        )
        .await)
}

/// An audit entry for templates, with a link to its object when the
/// object still exists in a model the admin shows.
fn entry_json(e: &Document) -> Value {
    let model = e.get_str("model").unwrap_or_default();
    let object_id = e.get_str("object_id").ok();
    let (app_label, model_name) = model.split_once('.').unwrap_or(("", ""));
    let url = object_id.map(|id| format!("/admin/{app_label}/{model_name}/{id}/change/"));
    let time = e
        .get_datetime("action_time")
        .ok()
        .map(|t| t.to_chrono().format("%Y-%m-%d %H:%M UTC").to_string());
    json!({
        "time": time,
        "username": e.get_str("username").unwrap_or_default(),
        "action": e.get_str("action").unwrap_or_default(),
        "model": model,
        "object": e.get_str("object_repr").unwrap_or_default(),
        "message": e.get_str("message").unwrap_or_default(),
        "url": url,
    })
}

async fn stylesheet() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/css; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("static/admin.css"),
    )
        .into_response()
}

async fn script() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/javascript; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=3600"),
        ],
        include_str!("static/admin.js"),
    )
        .into_response()
}

/// Per-request admin context: who is logged in and the CSRF token.
pub struct Ctx {
    pub app: App,
    pub identity: Identity,
    pub user: User,
    csrf: String,
    new_csrf: bool,
    /// The page, for the navigation's current item.
    path: String,
}

/// Rejections are redirects to the login page or error pages.
pub type AdminResult = Result<Response, Response>;

fn login_redirect(path: &str) -> Response {
    let next: String = url::form_urlencoded::byte_serialize(path.as_bytes()).collect();
    Redirect::to(&format!("/admin/login/?next={next}")).into_response()
}

fn forbidden() -> Response {
    (StatusCode::FORBIDDEN, Html("<h1>403 Forbidden</h1>")).into_response()
}

fn not_found() -> Response {
    (
        StatusCode::NOT_FOUND,
        Html("<h1>Not Found</h1><p><a href=\"/admin/\">Admin home</a></p>"),
    )
        .into_response()
}

fn server_error(e: impl std::fmt::Display) -> Response {
    tracing::error!(error = %e, "admin error");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Html("<h1>Server Error (500)</h1>"),
    )
        .into_response()
}

impl Ctx {
    /// A logged-in, active staff member, or a redirect to the login page.
    pub async fn staff(app: &App, headers: &HeaderMap, path: &str) -> Result<Ctx, Response> {
        let identity = Identity::from_headers(app, headers)
            .await
            .map_err(|_| login_redirect(path))?;
        match identity.user() {
            Some(u) if u.is_active && u.is_staff => {
                let user = u.clone();
                // REQUIRE_2FA: set it up before anything else.
                if app.settings.require_two_factor
                    && !user.otp_enabled
                    && !path.starts_with(two_factor::PATH)
                {
                    return Err(Redirect::to(two_factor::PATH).into_response());
                }
                let (csrf, new_csrf) = session::csrf_token(headers);
                Ok(Ctx {
                    app: app.clone(),
                    identity,
                    user,
                    csrf,
                    new_csrf,
                    path: path.split('?').next().unwrap_or("/admin/").to_string(),
                })
            }
            _ => Err(login_redirect(path)),
        }
    }

    pub fn check_csrf(&self, headers: &HeaderMap, form: &Form) -> Result<(), Response> {
        session::check_csrf(&self.app, headers, form.get(session::CSRF_FIELD)).map_err(|e| {
            (
                StatusCode::FORBIDDEN,
                Html(format!("<h1>403 Forbidden</h1><p>{e}</p>")),
            )
                .into_response()
        })
    }

    pub async fn message(&self, level: &str, text: impl Into<String>) {
        if let Some(k) = self.identity.session_key() {
            session::add_message(&self.app, k, level, text).await;
        }
    }

    pub async fn render(&self, template: &str, mut ctx: Value) -> Response {
        let messages = match self.identity.session_key() {
            Some(k) => session::take_messages(&self.app, k).await,
            None => vec![],
        };
        let o = ctx.as_object_mut().expect("template context is an object");
        o.insert("messages".into(), serde_json::to_value(messages).unwrap());
        o.insert(
            "user".into(),
            json!({"username": self.user.username, "is_staff": self.user.is_staff,
                   "is_superuser": self.user.is_superuser, "otp_enabled": self.user.otp_enabled,
                   "tokens": self.user.has_perm("framework.view_apitoken") || self.user.has_perm("framework.add_apitoken"),
                   "initial": self.user.username.chars().next().map(|c| c.to_uppercase().to_string()).unwrap_or_default()}),
        );
        o.insert("nav".into(), self.nav());
        o.insert("csrf_token".into(), json!(self.csrf));
        o.insert(
            "admin_links".into(),
            json!(
                self.app
                    .admin_links
                    .iter()
                    .map(|(label, url)| json!({"label": label, "url": url}))
                    .collect::<Vec<_>>()
            ),
        );
        let mut res = render(&self.app, template, ctx);
        if self.new_csrf {
            res.headers_mut().append(
                header::SET_COOKIE,
                session::csrf_cookie(&self.app, &self.csrf),
            );
        }
        res
    }

    /// The sidebar: pages and the models this user can see, grouped, with
    /// the current one marked.
    fn nav(&self) -> Value {
        let mut groups: Vec<(String, Vec<(String, String)>)> = Vec::new();
        let mut top = vec![("Home".to_string(), "/admin/".to_string())];
        for (label, url) in &self.app.admin_links {
            top.push((label.to_string(), url.to_string()));
        }
        top.push(("Search".into(), "/admin/search/".into()));
        groups.push((String::new(), top));
        let mut apps: BTreeMap<(u8, &str), Vec<(String, String)>> = BTreeMap::new();
        for m in self.app.registry.all().filter(|m| !m.admin.hidden) {
            if !self.can_view(m) {
                continue;
            }
            // The app's own models first, then accounts and access.
            let rank = match m.app_label {
                "auth" => 1,
                "framework" => 2,
                _ => 0,
            };
            apps.entry((rank, m.app_label))
                .or_default()
                .push((capitalize(&m.verbose_name_plural), list_url(m)));
        }
        for ((_, label), items) in apps {
            groups.push((app_name(label), items));
        }
        if self.user.is_staff {
            groups.push((
                "System".into(),
                vec![
                    ("Tasks".into(), "/admin/tasks/".into()),
                    ("REST API".into(), "/api/core/".into()),
                ],
            ));
        }
        // The longest matching link is the current page.
        let current = groups
            .iter()
            .flat_map(|(_, items)| items.iter().map(|(_, u)| u))
            .filter(|u| {
                if u.as_str() == "/admin/" {
                    self.path == "/admin/"
                } else {
                    self.path.starts_with(u.as_str())
                }
            })
            .max_by_key(|u| u.len())
            .cloned();
        json!(
            groups
                .into_iter()
                .map(|(name, items)| json!({
                    "name": name,
                    "items": items.into_iter().map(|(label, url)| {
                        let active = current.as_deref() == Some(url.as_str());
                        json!({"label": label, "url": url, "active": active})
                    }).collect::<Vec<_>>(),
                }))
                .collect::<Vec<_>>()
        )
    }

    fn can(&self, meta: &ModelMeta, action: &str) -> bool {
        self.user.has_perm(&meta.perm(action))
    }

    fn can_view(&self, meta: &ModelMeta) -> bool {
        self.can(meta, "view") || self.can(meta, "change")
    }
}

fn render(app: &App, template: &str, mut ctx: Value) -> Response {
    let o = ctx.as_object_mut().unwrap();
    o.entry("site_header").or_insert(json!(SITE_HEADER));
    o.entry("site_title").or_insert(json!(SITE_TITLE));
    o.entry("version")
        .or_insert(json!(env!("CARGO_PKG_VERSION")));
    match app
        .templates
        .get_template(template)
        .and_then(|t| t.render(&ctx))
    {
        Ok(html) => {
            let mut res = Html(html).into_response();
            let h = res.headers_mut();
            // Scripts only from /admin/static/; inline styles stay allowed
            // for bar widths.
            h.insert(
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
                     object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
                ),
            );
            h.insert(
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            );
            h.insert(
                header::REFERRER_POLICY,
                HeaderValue::from_static("same-origin"),
            );
            h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
            res
        }
        Err(e) => server_error(format!("{e:#}")),
    }
}

/// A parsed urlencoded form (repeated keys kept).
pub struct Form(Vec<(String, String)>);

impl Form {
    pub fn parse(body: &[u8]) -> Self {
        Form(url::form_urlencoded::parse(body).into_owned().collect())
    }
    pub fn get(&self, k: &str) -> Option<&str> {
        self.0
            .iter()
            .rev()
            .find(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
    }
    pub fn get_all(&self, k: &str) -> Vec<&str> {
        self.0
            .iter()
            .filter(|(key, _)| key == k)
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub fn has(&self, k: &str) -> bool {
        self.0.iter().any(|(key, _)| key == k)
    }
    /// Replace every value of `k` (`None`: remove it).
    pub fn set(&mut self, k: &str, v: Option<&str>) {
        self.0.retain(|(key, _)| key != k);
        if let Some(v) = v {
            self.0.push((k.to_string(), v.to_string()));
        }
    }
}

/// `next` after login: only a local path.
fn safe_next(next: Option<&str>) -> String {
    match next {
        Some(n)
            if n.starts_with('/')
                && !n.starts_with("//")
                && !n.contains('\\')
                && !n.chars().any(char::is_control) =>
        {
            n.to_string()
        }
        _ => "/admin/".into(),
    }
}

// ---------------------------------------------------------------- login

async fn login_form(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    if let Ok(Identity::User { user, .. }) = Identity::from_headers(&app, &headers).await
        && user.is_staff
    {
        return Redirect::to(&safe_next(q.get("next").map(String::as_str))).into_response();
    }
    login_page(
        &app,
        &headers,
        q.get("next").cloned().unwrap_or_default(),
        "",
        None,
    )
}

fn login_page(
    app: &App,
    headers: &HeaderMap,
    next: String,
    username: &str,
    error: Option<&str>,
) -> Response {
    let (csrf, new) = session::csrf_token(headers);
    let mut res = render(
        app,
        "login.html",
        json!({"title": "Log in", "heading": "Log in", "csrf_token": csrf, "next": next,
               "username": username, "error": error}),
    );
    if error.is_some() {
        *res.status_mut() = StatusCode::OK;
    }
    if new {
        res.headers_mut()
            .append(header::SET_COOKIE, session::csrf_cookie(app, &csrf));
    }
    res
}

async fn login(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let form = Form::parse(&body);
    if let Err(e) = session::check_csrf(&app, &headers, form.get(session::CSRF_FIELD)) {
        return (
            StatusCode::FORBIDDEN,
            Html(format!("<h1>403 Forbidden</h1><p>{e}</p>")),
        )
            .into_response();
    }
    let username = form.get("username").unwrap_or("").trim().to_string();
    let password = form.get("password").unwrap_or("");
    let next = form.get("next").unwrap_or("").to_string();
    let user = match auth::authenticate(&app, &username, password).await {
        Some(u) if u.is_staff => u,
        _ => {
            tracing::warn!(username, "admin login failed");
            let locked = auth::is_locked(&app, &username).await;
            return login_page(
                &app,
                &headers,
                next,
                &username,
                Some(if locked {
                    "Too many failed attempts. This account is locked for a while; try again later."
                } else {
                    "Please enter the correct username and password for a staff account. Note that both fields may be case-sensitive."
                }),
            );
        }
    };
    if user.otp_enabled {
        return two_factor::challenge(&app, &headers, &user, &next, None).await;
    }
    start_session(&app, &headers, &user, &next, None).await
}

/// Log `user` in: a new session (and CSRF token), then on to `next`.
async fn start_session(
    app: &App,
    headers: &HeaderMap,
    user: &User,
    next: &str,
    message: Option<String>,
) -> Response {
    // A new session key on login (session fixation).
    if let Some(old) = session::parse_cookies(headers).get(session::SESSION_COOKIE) {
        session::delete(app, old).await;
    }
    let s = match session::create(app, user.id).await {
        Ok(s) => s,
        Err(e) => return server_error(e),
    };
    if let Some(m) = message {
        session::add_message(app, &s.key, "warning", m).await;
    }
    tracing::info!(username = %user.username, "admin login");
    let app = app.clone();
    let mut res = Redirect::to(&safe_next(Some(next))).into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, session::session_cookie(&app, &s.key));
    // Rotate the CSRF token too.
    res.headers_mut().append(
        header::SET_COOKIE,
        session::csrf_cookie(&app, &session::random_token(32)),
    );
    res
}

async fn logout_get() -> Response {
    // Logging out changes state: only by POST (as Django 5 does).
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, "POST")],
        "Method Not Allowed",
    )
        .into_response()
}

async fn logout(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let form = Form::parse(&body);
    if let Err(e) = session::check_csrf(&app, &headers, form.get(session::CSRF_FIELD)) {
        return (
            StatusCode::FORBIDDEN,
            Html(format!("<h1>403 Forbidden</h1><p>{e}</p>")),
        )
            .into_response();
    }
    if let Some(k) = session::parse_cookies(&headers).get(session::SESSION_COOKIE) {
        session::delete(&app, k).await;
    }
    let mut res = Redirect::to("/admin/login/").into_response();
    res.headers_mut()
        .append(header::SET_COOKIE, session::clear_session_cookie(&app));
    res
}

// ---------------------------------------------------------------- index

async fn index(State(app): State<App>, headers: HeaderMap) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/").await?;
    let mut apps: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    let mut visible = Vec::new();
    for m in app.registry.all().filter(|m| !m.admin.hidden) {
        let view = ctx.can_view(m);
        if view {
            visible.push(m.label.clone());
        }
        let add = ctx.can(m, "add") && !m.admin.no_add;
        if !(view || add) {
            continue;
        }
        let count = Objects::new(app.clone(), m.clone())
            .collection()
            .estimated_document_count()
            .await
            .unwrap_or(0);
        apps.entry(m.app_label).or_default().push(json!({
            "name": capitalize(&m.verbose_name_plural),
            "count": count,
            "list_url": view.then(|| format!("/admin/{}/{}/", m.app_label, m.model_name)),
            "add_url": add.then(|| format!("/admin/{}/{}/add/", m.app_label, m.model_name)),
        }));
    }
    let apps: Vec<Value> = apps
        .into_iter()
        .map(|(name, models)| json!({"name": app_name(name), "models": models}))
        .collect();
    let my_work = my_work(&app, &ctx).await;
    let pinned = crate::framework::saved_views::for_user(&app, &ctx.user, true).await;
    let pinned = crate::framework::saved_views::with_counts(&app, &ctx.user, &pinned).await;
    let (recent, _) = app.queue.recent(0, 8).await.unwrap_or_default();
    let pending = app.queue.pending().await.unwrap_or(0);
    let actions: Vec<Value> = audit::recent(&app, &visible, None, 10)
        .await
        .iter()
        .map(entry_json)
        .collect();
    Ok(ctx
        .render(
            "index.html",
            json!({"title": "Site administration", "heading": "Site administration", "apps": apps,
                   "recent_tasks": recent, "recent_actions": actions, "my_work": my_work, "saved_views": pinned, "queue": {"pending": pending, "memory": app.queue.is_memory()}}),
        )
        .await)
}

/// Per model with an `assignee` user field: the open objects assigned to
/// the user, and how many of them are past their deadline.
async fn my_work(app: &App, ctx: &Ctx) -> Vec<Value> {
    let mut out = Vec::new();
    let uid = ctx.user.id.to_hex();
    for m in app
        .registry
        .all()
        .filter(|m| !m.admin.hidden && ctx.can_view(m))
    {
        let assigned = m.fields.iter().any(|f| {
            f.name == "assignee"
                && matches!(f.kind, FieldKind::ForeignKey { to, .. } if to == super::auth::USER)
        });
        if !assigned {
            continue;
        }
        let mut params: Vec<(String, String)> =
            url::form_urlencoded::parse(m.admin.open_query.as_bytes())
                .into_owned()
                .collect();
        params.push(("assignee".into(), uid.clone()));
        let Ok(filter) = changelist_filter(app, m, &params).await else {
            continue;
        };
        let objects = Objects::new(app.clone(), m.clone());
        let count = objects.count(filter.clone()).await.unwrap_or(0);
        let deadline = m.fields.iter().find(|f| f.deadline);
        let overdue = match deadline {
            Some(f) => objects
                .count(query::and(vec![
                    filter,
                    doc! {f.column: {"$lt": mongodb::bson::DateTime::now()}},
                ]))
                .await
                .unwrap_or(0),
            None => 0,
        };
        let list = format!("/admin/{}/{}/", m.app_label, m.model_name);
        let base = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter())
            .finish();
        out.push(json!({
            "name": capitalize(&m.verbose_name_plural),
            "count": count,
            "url": format!("{list}?{base}"),
            "overdue": overdue,
            "overdue_url": deadline.map(|f| format!("{list}?{base}&{}__range=overdue", f.name)),
        }));
    }
    out
}

/// Only http(s) URLs become links (never `javascript:` and the like).
pub(crate) fn is_web_url(s: &str) -> bool {
    url::Url::parse(s).is_ok_and(|u| matches!(u.scheme(), "http" | "https"))
}

fn app_name(label: &str) -> String {
    match label {
        "auth" => "Authentication and Authorization".into(),
        "framework" => "Access".into(),
        other => capitalize(other),
    }
}

pub fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn model_or_404(app: &App, a: &str, m: &str) -> Result<Arc<ModelMeta>, Response> {
    match app.registry.get_model(a, m) {
        Some(meta) if !meta.admin.hidden => Ok(meta.clone()),
        _ => Err(not_found()),
    }
}

fn list_url(meta: &ModelMeta) -> String {
    format!("/admin/{}/{}/", meta.app_label, meta.model_name)
}

fn change_url(meta: &ModelMeta, id: &ObjectId) -> String {
    format!(
        "/admin/{}/{}/{}/change/",
        meta.app_label,
        meta.model_name,
        id.to_hex()
    )
}

fn crumbs(meta: &ModelMeta, last: Option<&str>) -> Value {
    let mut v = vec![
        json!({"label": app_name(meta.app_label), "url": null}),
        json!({"label": capitalize(&meta.verbose_name_plural), "url": last.map(|_| list_url(meta))}),
    ];
    if let Some(l) = last {
        v.push(json!({"label": l, "url": null}));
    }
    Value::Array(v)
}

// ---------------------------------------------------------------- change list

/// Display strings of `paths` (`name`, `repo`, `repo__owner__name`) for
/// every document, loading related objects in batches.
async fn resolve_columns(
    app: &App,
    meta: &Arc<ModelMeta>,
    docs: &[Document],
    paths: &[&str],
) -> Result<Vec<Vec<(String, Option<bool>)>>, OrmError> {
    let mut out: Vec<Vec<(String, Option<bool>)>> = vec![Vec::new(); docs.len()];
    for path in paths {
        let chain = app
            .registry
            .resolve_lookup(meta, path)
            .map_err(|e| OrmError::Bson(e.to_string()))?;
        // Walk the chain: the current document of every row.
        let mut current: Vec<Option<Document>> = docs.iter().cloned().map(Some).collect();
        for (i, (_, f)) in chain.iter().enumerate() {
            let last = i + 1 == chain.len();
            if last && !f.is_fk() {
                for (row, d) in current.iter().enumerate() {
                    let v = d
                        .as_ref()
                        .and_then(|d| d.get(f.column))
                        .cloned()
                        .unwrap_or(Bson::Null);
                    let cell = match (&f.kind, &v) {
                        (FieldKind::Bool, Bson::Boolean(b)) => ("".into(), Some(*b)),
                        _ => (truncate(&display_value(f, &v), 120), None),
                    };
                    out[row].push(cell);
                }
                break;
            }
            // A relation: load the targets.
            let target = app.registry.get(f.fk_target().unwrap()).unwrap().clone();
            let ids: Vec<Bson> = current
                .iter()
                .filter_map(|d| d.as_ref()?.get_object_id(f.column).ok())
                .map(Bson::ObjectId)
                .collect();
            let related: HashMap<ObjectId, Document> = if ids.is_empty() {
                HashMap::new()
            } else {
                Objects::new(app.clone(), target.clone())
                    .all(doc! {"_id": {"$in": ids}})
                    .await?
                    .into_iter()
                    .filter_map(|d| Some((d.get_object_id("_id").ok()?, d)))
                    .collect()
            };
            let next: Vec<Option<Document>> = current
                .iter()
                .map(|d| {
                    let id = d.as_ref()?.get_object_id(f.column).ok()?;
                    related.get(&id).cloned()
                })
                .collect();
            if last {
                for (row, d) in next.iter().enumerate() {
                    let text = d.as_ref().map_or("-".to_string(), |d| target.str_of(d));
                    out[row].push((truncate(&text, 120), None));
                }
            }
            current = next;
        }
    }
    Ok(out)
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

fn column_label(app: &App, meta: &Arc<ModelMeta>, path: &str) -> String {
    match app.registry.resolve_lookup(meta, path) {
        Ok(chain) if chain.len() == 1 => capitalize(&chain[0].1.verbose_name),
        Ok(chain) => {
            let (m, f) = chain.last().unwrap();
            capitalize(&format!("{} {}", m.verbose_name, f.verbose_name))
        }
        Err(_) => path.to_string(),
    }
}

fn qs(params: &[(String, String)], set: &[(&str, Option<&str>)]) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params {
        if set.iter().any(|(sk, _)| sk == k) {
            continue;
        }
        s.append_pair(k, v);
    }
    for (k, v) in set {
        if let Some(v) = v {
            s.append_pair(k, v);
        }
    }
    let q = s.finish();
    if q.is_empty() {
        "?".into()
    } else {
        format!("?{q}")
    }
}

/// The date filters of the sidebar: (`__range` value, label).
const DATE_PRESETS: &[(&str, &str)] = &[
    ("today", "Today"),
    ("7d", "Past 7 days"),
    ("30d", "Past 30 days"),
    ("90d", "Past 90 days"),
    ("month", "This month"),
    ("year", "This year"),
    ("older90", "Over 90 days ago"),
];

/// The filters of a deadline field (`Field::deadline`).
const DEADLINE_PRESETS: &[(&str, &str)] = &[
    ("overdue", "Overdue"),
    ("next7", "Due in 7 days"),
    ("next30", "Due in 30 days"),
    ("later", "Due later"),
];

/// The filters of an expiry date (`Field::expiry`).
const EXPIRY_PRESETS: &[(&str, &str)] = &[
    ("overdue", "Expired"),
    ("next7", "Expires in 7 days"),
    ("next30", "Expires in 30 days"),
    ("later", "Expires later"),
];

fn presets(f: &Field) -> &'static [(&'static str, &'static str)] {
    if f.expiry {
        EXPIRY_PRESETS
    } else if f.deadline {
        DEADLINE_PRESETS
    } else {
        DATE_PRESETS
    }
}

fn date_range(
    key: &str,
) -> Option<(
    chrono::DateTime<chrono::Utc>,
    Option<chrono::DateTime<chrono::Utc>>,
)> {
    use chrono::{Datelike, Duration, TimeZone, Utc};
    let now = Utc::now();
    let today = Utc
        .with_ymd_and_hms(now.year(), now.month(), now.day(), 0, 0, 0)
        .single()?;
    Some(match key {
        "today" => (today, Some(today + Duration::days(1))),
        "7d" => (today - Duration::days(7), Some(today + Duration::days(1))),
        "30d" => (today - Duration::days(30), Some(today + Duration::days(1))),
        "90d" => (today - Duration::days(90), Some(today + Duration::days(1))),
        "older90" => (
            Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).single()?,
            Some(today - Duration::days(90)),
        ),
        // Deadlines: exact to the moment, not day-aligned.
        "overdue" => (
            Utc.with_ymd_and_hms(1970, 1, 1, 0, 0, 0).single()?,
            Some(now),
        ),
        "next7" => (now, Some(now + Duration::days(7))),
        "next30" => (now, Some(now + Duration::days(30))),
        "later" => (now + Duration::days(30), None),
        "month" => (
            Utc.with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
                .single()?,
            None,
        ),
        "year" => (
            Utc.with_ymd_and_hms(now.year(), 1, 1, 0, 0, 0).single()?,
            None,
        ),
        _ => return None,
    })
}

pub(crate) async fn changelist_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    params: &[(String, String)],
) -> Result<Document, String> {
    let mut parts = Vec::new();
    for path in &meta.admin.list_filter {
        for (k, v) in params {
            if k == path {
                parts.push(query::exact_filter(app, meta, path, v).await?);
            } else if k == &format!("{path}__in") {
                parts.push(query::in_filter(app, meta, path, v).await?);
            } else if k == &format!("{path}__isnull") {
                parts
                    .push(query::isnull_filter(app, meta, path, v == "True" || v == "true").await?);
            } else if k == &format!("{path}__range") {
                let (since, until) = date_range(v).ok_or("invalid date range")?;
                parts.push(
                    query::range_filter(
                        app,
                        meta,
                        path,
                        Some(mongodb::bson::DateTime::from_chrono(since)),
                        until.map(mongodb::bson::DateTime::from_chrono),
                    )
                    .await?,
                );
            }
        }
    }
    if let Some(q) = params.iter().find(|(k, _)| k == "q").map(|(_, v)| v)
        && !q.trim().is_empty()
    {
        parts.push(
            query::search_filter(app, meta, &meta.admin.search_fields, q)
                .await
                .map_err(|e| e.to_string())?,
        );
    }
    Ok(query::and(parts))
}

/// How many objects each value of `column` has among those `base` selects
/// (Django's facets). Values are keyed as the filter writes them.
async fn facet_counts(
    objects: &Objects,
    base: Document,
    column: &str,
    limit: i64,
) -> Vec<(String, Bson, u64)> {
    let pipeline = vec![
        doc! {"$match": base},
        doc! {"$group": {"_id": format!("${column}"), "n": {"$sum": 1}}},
        doc! {"$sort": {"n": -1, "_id": 1}},
        doc! {"$limit": limit},
    ];
    let Ok(cursor) = objects.collection().aggregate(pipeline).await else {
        return vec![];
    };
    let rows: Vec<Document> = futures::TryStreamExt::try_collect(cursor)
        .await
        .unwrap_or_default();
    rows.into_iter()
        .filter_map(|d| {
            let n = match d.get("n") {
                Some(Bson::Int32(n)) => *n as u64,
                Some(Bson::Int64(n)) => *n as u64,
                _ => 0,
            };
            let v = d.get("_id")?.clone();
            let key = match &v {
                Bson::String(s) => s.clone(),
                Bson::ObjectId(o) => o.to_hex(),
                Bson::Boolean(b) => b.to_string(),
                Bson::Int32(i) => i.to_string(),
                Bson::Int64(i) => i.to_string(),
                _ => return None,
            };
            Some((key, v, n))
        })
        .collect()
}

/// Sidebar filters: choices for every `list_filter` entry, with how many
/// objects each choice would show given the other filters and the search.
async fn sidebar(app: &App, meta: &Arc<ModelMeta>, params: &[(String, String)]) -> Vec<Value> {
    let mut out = Vec::new();
    let objects = Objects::new(app.clone(), meta.clone());
    for path in &meta.admin.list_filter {
        let Ok(chain) = app.registry.resolve_lookup(meta, path) else {
            continue;
        };
        let (target_meta, f) = chain.last().unwrap().clone();
        let current = params
            .iter()
            .find(|(k, _)| k == path)
            .map(|(_, v)| v.as_str());
        let isnull = params
            .iter()
            .find(|(k, _)| *k == format!("{path}__isnull"))
            .map(|(_, v)| v.as_str());
        let range = params
            .iter()
            .find(|(k, _)| *k == format!("{path}__range"))
            .map(|(_, v)| v.as_str());
        let isnull_key = format!("{path}__isnull");
        let range_key = format!("{path}__range");
        // Facets count on the model's own fields only (not across relations).
        let direct = !path.contains("__");
        let others: Vec<(String, String)> = params
            .iter()
            .filter(|(k, _)| k != path && *k != isnull_key && *k != range_key)
            .cloned()
            .collect();
        let base = if direct {
            changelist_filter(app, meta, &others).await.ok()
        } else {
            None
        };
        let counts: HashMap<String, u64> = match (&base, &f.kind) {
            (Some(b), FieldKind::Bool) => {
                let yes = query::and(vec![b.clone(), doc! {f.column: true}]);
                let no = query::and(vec![b.clone(), doc! {f.column: {"$ne": true}}]);
                HashMap::from([
                    ("true".into(), objects.count(yes).await.unwrap_or(0)),
                    ("false".into(), objects.count(no).await.unwrap_or(0)),
                ])
            }
            (Some(b), FieldKind::DateTime) => {
                let mut m = HashMap::new();
                for k in presets(&f).iter().map(|(k, _)| *k) {
                    if let Some((since, until)) = date_range(k) {
                        let mut cond = doc! {"$gte": mongodb::bson::DateTime::from_chrono(since)};
                        if let Some(u) = until {
                            cond.insert("$lt", mongodb::bson::DateTime::from_chrono(u));
                        }
                        let q = query::and(vec![b.clone(), doc! {f.column: cond}]);
                        m.insert(k.to_string(), objects.count(q).await.unwrap_or(0));
                    }
                }
                let empty = query::and(vec![b.clone(), doc! {f.column: {"$type": "null"}}]);
                let missing = query::and(vec![b.clone(), doc! {f.column: {"$exists": false}}]);
                m.insert(
                    "True".into(),
                    objects.count(empty).await.unwrap_or(0)
                        + objects.count(missing).await.unwrap_or(0),
                );
                m
            }
            (Some(b), _) => facet_counts(&objects, b.clone(), f.column, 200)
                .await
                .into_iter()
                .map(|(k, _, n)| (k, n))
                .collect(),
            (None, _) => HashMap::new(),
        };
        let mut base_clear: Vec<(&str, Option<&str>)> = vec![(path, None), ("p", None)];
        base_clear.push((isnull_key.as_str(), None));
        base_clear.push((range_key.as_str(), None));
        let all_selected = current.is_none() && isnull.is_none() && range.is_none();
        let mut choices = vec![json!({
            "label": "All",
            "url": qs(params, &base_clear),
            "selected": all_selected,
            "count": null,
        })];
        let mut opt = |label: String,
                       key: &str,
                       value: &str,
                       selected: bool,
                       count: Option<u64>| {
            let mut set = base_clear.clone();
            set.retain(|(k, _)| *k != key);
            set.push((key, Some(value)));
            choices.push(json!({"label": label, "url": qs(params, &set), "selected": selected, "count": count}));
        };
        // Counted (the filter is on the model's own field): a value no
        // object has shows 0, rather than no count.
        let counted = base.is_some();
        let c = |k: &str| counted.then(|| counts.get(k).copied().unwrap_or(0));
        let empty_count = match (&base, f.null && !matches!(f.kind, FieldKind::DateTime)) {
            (Some(b), true) => {
                let q = query::and(vec![b.clone(), doc! {f.column: Bson::Null}]);
                Some(objects.count(q).await.unwrap_or(0))
            }
            _ => None,
        };
        match &f.kind {
            FieldKind::Bool => {
                opt(
                    "Yes".into(),
                    path,
                    "true",
                    current == Some("true"),
                    c("true"),
                );
                opt(
                    "No".into(),
                    path,
                    "false",
                    current == Some("false"),
                    c("false"),
                );
            }
            FieldKind::DateTime => {
                for (k, l) in presets(&f) {
                    opt(l.to_string(), &range_key, k, range == Some(*k), c(k));
                }
                if f.null {
                    opt(
                        "No date".into(),
                        &isnull_key,
                        "True",
                        isnull == Some("True"),
                        c("True"),
                    );
                }
            }
            FieldKind::ForeignKey { to, .. } => {
                let rel = app.registry.get(to).unwrap().clone();
                // The related objects in use first (by count), else the first 100.
                let ids: Vec<Bson> = if counts.is_empty() {
                    vec![]
                } else {
                    let mut by_n: Vec<(&String, &u64)> = counts.iter().collect();
                    by_n.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                    by_n.iter()
                        .filter_map(|(k, _)| ObjectId::parse_str(k).ok())
                        .take(100)
                        .map(Bson::ObjectId)
                        .collect()
                };
                let rel_objects = Objects::new(app.clone(), rel.clone());
                let mut docs = if ids.is_empty() {
                    rel_objects
                        .find(
                            Document::new(),
                            FindOptions {
                                limit: Some(100),
                                ..Default::default()
                            },
                        )
                        .await
                        .unwrap_or_default()
                } else {
                    rel_objects
                        .all(doc! {"_id": {"$in": ids}})
                        .await
                        .unwrap_or_default()
                };
                if !counts.is_empty() {
                    docs.sort_by_key(|d| {
                        let hex = d
                            .get_object_id("_id")
                            .map(|i| i.to_hex())
                            .unwrap_or_default();
                        std::cmp::Reverse(counts.get(&hex).copied().unwrap_or(0))
                    });
                }
                for d in docs {
                    let Ok(id) = d.get_object_id("_id") else {
                        continue;
                    };
                    let hex = id.to_hex();
                    opt(
                        rel.str_of(&d),
                        path,
                        &hex,
                        current == Some(hex.as_str()),
                        c(&hex),
                    );
                }
            }
            _ if f.choices.is_some() => {
                for (v, l) in f.choices.unwrap() {
                    opt(l.to_string(), path, v, current == Some(*v), c(v));
                }
            }
            _ => {
                // Free values: the most common ones.
                let values: Vec<String> = if direct {
                    let mut v: Vec<(&String, &u64)> = counts.iter().collect();
                    v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
                    v.into_iter()
                        .map(|(k, _)| k.clone())
                        .filter(|k| !k.is_empty())
                        .take(50)
                        .collect()
                } else {
                    Objects::new(app.clone(), target_meta.clone())
                        .collection()
                        .distinct(f.column, Document::new())
                        .await
                        .unwrap_or_default()
                        .iter()
                        .filter_map(|v| match v {
                            Bson::String(s) if !s.is_empty() => Some(s.clone()),
                            Bson::Int32(n) => Some(n.to_string()),
                            Bson::Int64(n) => Some(n.to_string()),
                            _ => None,
                        })
                        .take(50)
                        .collect()
                };
                for s in values {
                    opt(
                        truncate(&s, 60),
                        path,
                        &s,
                        current == Some(s.as_str()),
                        c(&s),
                    );
                }
            }
        }
        if f.null && !matches!(f.kind, FieldKind::DateTime) {
            opt(
                "Empty".into(),
                &isnull_key,
                "True",
                isnull == Some("True"),
                empty_count,
            );
        }
        out.push(json!({
            "title": column_label(app, meta, path).to_lowercase(),
            "choices": choices,
            "active": !all_selected,
        }));
    }
    out
}

async fn changelist(
    State(app): State<App>,
    Path((a, m)): Path<(String, String)>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &list_url(&meta)).await?;
    if !ctx.can_view(&meta) {
        return Err(forbidden());
    }
    let filter = match changelist_filter(&app, &meta, &params).await {
        Ok(f) => f,
        // Bad filter values: back to the unfiltered list, like Django's `?e=1`.
        Err(e) => {
            ctx.message("error", format!("Invalid filter: {e}")).await;
            return Ok(Redirect::to(&list_url(&meta)).into_response());
        }
    };
    let objects = Objects::new(app.clone(), meta.clone());
    let per_page = meta.admin.list_per_page.max(1);
    let count = objects.count(filter.clone()).await.map_err(server_error)?;
    let total = if filter.is_empty() {
        count
    } else {
        objects.count(Document::new()).await.map_err(server_error)?
    };
    let pages = count.div_ceil(per_page).max(1);
    let page = params
        .iter()
        .find(|(k, _)| k == "p")
        .and_then(|(_, v)| v.parse::<u64>().ok())
        .unwrap_or(1)
        .clamp(1, pages);

    let display: Vec<&str> = if meta.admin.list_display.is_empty() {
        vec!["id"]
    } else {
        meta.admin.list_display.clone()
    };
    let order = params
        .iter()
        .find(|(k, _)| k == "o")
        .map(|(_, v)| v.clone());
    let sort = order
        .as_ref()
        .map(|o| query::sort_doc(&meta, &[o.as_str()]));
    let docs = objects
        .find(
            filter,
            FindOptions {
                sort,
                skip: Some((page - 1) * per_page),
                limit: Some(per_page as i64),
            },
        )
        .await
        .map_err(server_error)?;
    let cells = resolve_columns(&app, &meta, &docs, &display)
        .await
        .map_err(server_error)?;
    let url_cols: Vec<bool> = display
        .iter()
        .map(|p| {
            app.registry
                .resolve_lookup(&meta, p)
                .ok()
                .and_then(|c| {
                    c.last()
                        .map(|(_, f)| matches!(f.kind, FieldKind::Url { .. }))
                })
                .unwrap_or(false)
        })
        .collect();
    // Deadline columns of the model itself: past ones are marked.
    let deadline_cols: Vec<Option<(&'static str, &'static str)>> = display
        .iter()
        .map(|p| {
            meta.fields
                .iter()
                .find(|f| f.name == *p && f.deadline)
                .map(|f| (f.column, if f.expiry { "expired" } else { "overdue" }))
        })
        .collect();
    let now = mongodb::bson::DateTime::now();
    let rows: Vec<Value> = docs
        .iter()
        .zip(cells)
        .map(|(d, cells)| {
            let id = d.get_object_id("_id").unwrap_or_default();
            let mut cells: Vec<Value> = cells
                .into_iter()
                .enumerate()
                .map(|(i, (t, b))| {
                    let href =
                        (url_cols.get(i) == Some(&true) && is_web_url(&t)).then(|| t.clone());
                    let late = deadline_cols
                        .get(i)
                        .copied()
                        .flatten()
                        .and_then(|(c, label)| Some((d.get_datetime(c).ok()?, label)))
                        .and_then(|(due, label)| (*due < now).then_some(label));
                    json!({"text": t, "bool": b, "title": t, "href": href, "late": late})
                })
                .collect();
            // The first column links to the object: never empty.
            if let Some(first) = cells.first_mut()
                && first["text"]
                    .as_str()
                    .is_some_and(|t| t.is_empty() || t == "-")
                && first["bool"].is_null()
            {
                first["text"] = json!(meta.str_of(d));
            }
            json!({"id": id.to_hex(), "url": change_url(&meta, &id), "cells": cells})
        })
        .collect();
    let columns: Vec<Value> = display
        .iter()
        .map(|p| {
            let sortable = !p.contains("__") && meta.field_named(p).is_some();
            let sorted = match order.as_deref() {
                Some(o) if o == *p => "asc",
                Some(o) if o.strip_prefix('-') == Some(p) => "desc",
                _ => "",
            };
            let next = if sorted == "asc" {
                format!("-{p}")
            } else {
                p.to_string()
            };
            let kind = app
                .registry
                .resolve_lookup(&meta, p)
                .ok()
                .and_then(|c| c.last().map(|(_, f)| f.kind.clone()));
            let num = matches!(kind, Some(FieldKind::Int | FieldKind::Float));
            let date = matches!(kind, Some(FieldKind::DateTime));
            json!({
                "label": column_label(&app, &meta, p),
                "sort_url": sortable.then(|| qs(&params, &[("o", Some(&next)), ("p", None)])),
                "sorted": sorted,
                "num": num,
                "date": date,
            })
        })
        .collect();
    let mut page_links = Vec::new();
    if pages > 1 {
        let mut last_shown = 0;
        for p in 1..=pages {
            let near = p <= 2 || p + 2 > pages || p.abs_diff(page) <= 3;
            if !near {
                if last_shown + 1 == p {
                    page_links.push(json!({"label": "…", "url": null, "current": false}));
                }
                continue;
            }
            let pstr = p.to_string();
            page_links.push(json!({
                "label": pstr,
                "url": qs(&params, &[("p", Some(&pstr))]),
                "current": p == page,
            }));
            last_shown = p;
        }
    }
    let keep: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| k != "q" && k != "p")
        .cloned()
        .collect();
    let filters = sidebar(&app, &meta, &params).await;
    let filtered = params
        .iter()
        .any(|(k, _)| !["q", "p", "o"].contains(&k.as_str()));
    let mut actions: Vec<Value> = meta
        .admin
        .actions
        .iter()
        .filter(|a| ctx.can(&meta, a.permission))
        .map(|a| json!({"name": a.name, "label": a.label}))
        .collect();
    if ctx.can(&meta, "delete") {
        actions.push(json!({
            "name": "delete_selected",
            "label": format!("Delete selected {}", meta.verbose_name_plural),
        }));
    }
    Ok(ctx
        .render(
            "change_list.html",
            json!({
                "title": format!("Select {} to change", meta.verbose_name),
                "heading": format!("Select {} to change", meta.verbose_name),
                "breadcrumbs": crumbs(&meta, None),
                "verbose_name": meta.verbose_name,
                "verbose_name_plural": meta.verbose_name_plural,
                "add_url": (ctx.can(&meta, "add") && !meta.admin.no_add)
                    .then(|| format!("{}add/", list_url(&meta))),
                "can_delete": ctx.can(&meta, "delete"),
                "actions": actions,
                "export_url": format!("{}export/{}", list_url(&meta), qs(&params, &[("p", None)])),
                "view_model": &meta.label,
                "view_query": crate::framework::saved_views::clean_query(
                    &meta,
                    &url::form_urlencoded::Serializer::new(String::new())
                        .extend_pairs(params.iter())
                        .finish(),
                ),
                "clear_filters_url": filtered.then(|| {
                    let keep: Vec<(String, String)> = params
                        .iter()
                        .filter(|(k, _)| k == "q" || k == "o")
                        .cloned()
                        .collect();
                    qs(&keep, &[])
                }),
                "search_enabled": !meta.admin.search_fields.is_empty(),
                "q": params.iter().find(|(k, _)| k == "q").map(|(_, v)| v.clone()).unwrap_or_default(),
                "keep_params": keep,
                "reset_search_url": qs(&params, &[("q", None), ("p", None)]),
                "columns": columns,
                "rows": rows,
                "count": count,
                "total": total,
                "pages": page_links,
                "filters": filters,
            }),
        )
        .await)
}

/// The change list as CSV: its columns, filters, search and ordering.
async fn changelist_export(
    State(app): State<App>,
    Path((a, m)): Path<(String, String)>,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &list_url(&meta)).await?;
    if !ctx.can_view(&meta) {
        return Err(forbidden());
    }
    let filter = match changelist_filter(&app, &meta, &params).await {
        Ok(f) => f,
        Err(e) => {
            ctx.message("error", format!("Invalid filter: {e}")).await;
            return Ok(Redirect::to(&list_url(&meta)).into_response());
        }
    };
    let display: Vec<&str> = if meta.admin.list_display.is_empty() {
        vec!["id"]
    } else {
        meta.admin.list_display.clone()
    };
    let objects = Objects::new(app.clone(), meta.clone());
    let mut sort = params
        .iter()
        .find(|(k, _)| k == "o")
        .map(|(_, o)| query::sort_doc(&meta, &[o.as_str()]))
        .unwrap_or_else(|| objects.default_sort());
    sort.insert("_id", 1);
    let mut body = export::csv_line(display.iter().map(|p| column_label(&app, &meta, p)));
    const BATCH: u64 = 1000;
    let mut skip = 0;
    while skip < export::MAX_ROWS {
        let docs = objects
            .find(
                filter.clone(),
                FindOptions {
                    sort: Some(sort.clone()),
                    skip: Some(skip),
                    limit: Some(BATCH.min(export::MAX_ROWS - skip) as i64),
                },
            )
            .await
            .map_err(server_error)?;
        let cells = resolve_columns(&app, &meta, &docs, &display)
            .await
            .map_err(server_error)?;
        for row in cells {
            body.push_str(&export::csv_line(row.into_iter().map(|(t, b)| match b {
                Some(b) => b.to_string(),
                None if t == "-" => String::new(),
                None => t,
            })));
        }
        let n = docs.len() as u64;
        if n < BATCH {
            break;
        }
        skip += n;
    }
    Ok(export::attachment(
        &export::filename(&meta.verbose_name_plural.replace(' ', "-"), "csv"),
        "text/csv; charset=utf-8",
        body,
    ))
}

fn parse_ids(values: &[&str]) -> Vec<Bson> {
    values
        .iter()
        .filter_map(|v| ObjectId::parse_str(v).ok())
        .map(Bson::ObjectId)
        .collect()
}

async fn changelist_action(
    State(app): State<App>,
    Path((a, m)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &list_url(&meta)).await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let action = form.get("action").unwrap_or_default();
    // Pages that run actions elsewhere (search) send people back to them;
    // only admin paths are followed.
    let back = form
        .get("next")
        .filter(|n| n.starts_with("/admin/") && safe_next(Some(n)) == *n)
        .map(str::to_string)
        .unwrap_or_else(|| list_url(&meta));
    let custom = meta.admin.actions.iter().find(|a| a.name == action);
    if action != "delete_selected" && custom.is_none() {
        ctx.message("warning", "No action selected.").await;
        return Ok(Redirect::to(&back).into_response());
    }
    let permission = custom.map_or("delete", |a| a.permission);
    if !ctx.can(&meta, permission) {
        return Err(forbidden());
    }
    let ids = parse_ids(&form.get_all("_selected_action"));
    if ids.is_empty() {
        ctx.message(
            "warning",
            "Items must be selected in order to perform actions on them. No items have been changed.",
        )
        .await;
        return Ok(Redirect::to(&back).into_response());
    }
    if let Some(a) = custom {
        let req = ActionRequest {
            app: app.clone(),
            ids: ids.iter().filter_map(|b| b.as_object_id()).collect(),
            username: ctx.user.username.clone(),
        };
        let targets = Objects::new(app.clone(), meta.clone())
            .all(doc! {"_id": {"$in": ids.clone()}})
            .await
            .unwrap_or_default();
        match (a.run)(req).await {
            Ok(msg) => {
                audit::record_many(&app, &ctx.user.username, &meta, &targets, a.name, &msg).await;
                ctx.message("success", msg).await
            }
            Err(e) => {
                tracing::error!(action = a.name, error = %format!("{e:#}"), "admin action failed");
                ctx.message("error", format!("{} failed: {e}", a.label))
                    .await;
            }
        }
        return Ok(Redirect::to(&back).into_response());
    }
    let objects = Objects::new(app.clone(), meta.clone());
    if meta.label == auth::USER {
        for d in objects
            .all(doc! {"_id": {"$in": ids.clone()}})
            .await
            .map_err(server_error)?
        {
            if let Err(msg) = user_deletable(&ctx, &d) {
                ctx.message("error", msg).await;
                return Ok(Redirect::to(&list_url(&meta)).into_response());
            }
        }
    }
    if form.get("post") == Some("yes") {
        let targets = objects
            .all(doc! {"_id": {"$in": ids.clone()}})
            .await
            .unwrap_or_default();
        return match objects.delete_where(doc! {"_id": {"$in": ids}}).await {
            Ok(n) => {
                audit::record_many(
                    &app,
                    &ctx.user.username,
                    &meta,
                    &targets,
                    audit::DELETE,
                    "Deleted.",
                )
                .await;
                ctx.message(
                    "success",
                    format!(
                        "Successfully deleted {n} {}.",
                        if n == 1 {
                            &meta.verbose_name
                        } else {
                            &meta.verbose_name_plural
                        }
                    ),
                )
                .await;
                Ok(Redirect::to(&list_url(&meta)).into_response())
            }
            Err(OrmError::Protected(msg)) => {
                ctx.message("error", msg).await;
                Ok(Redirect::to(&list_url(&meta)).into_response())
            }
            Err(e) => Err(server_error(e)),
        };
    }
    let docs = objects
        .all(doc! {"_id": {"$in": ids.clone()}})
        .await
        .map_err(server_error)?;
    let related = objects
        .delete_preview(ids.clone())
        .await
        .map_err(server_error)?;
    Ok(ctx
        .render(
            "delete_confirmation.html",
            json!({
                "title": "Are you sure?",
                "heading": "Are you sure?",
                "breadcrumbs": crumbs(&meta, Some("Delete multiple objects")),
                "verbose_name": meta.verbose_name_plural,
                "verbose_name_plural": meta.verbose_name_plural,
                "objects": docs.iter().map(|d| meta.str_of(d)).collect::<Vec<_>>(),
                "ids": ids.iter().filter_map(|b| b.as_object_id()).map(|o| o.to_hex()).collect::<Vec<_>>(),
                "related": related,
                "bulk": true,
                "action_url": list_url(&meta),
                "cancel_url": list_url(&meta),
            }),
        )
        .await)
}

// ---------------------------------------------------------------- forms

async fn add_form(
    State(app): State<App>,
    Path((a, m)): Path<(String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("{}add/", list_url(&meta))).await?;
    if !ctx.can(&meta, "add") || meta.admin.no_add {
        return Err(forbidden());
    }
    forms::render_form(&ctx, &meta, None, None, &BTreeMap::new()).await
}

async fn add_save(
    State(app): State<App>,
    Path((a, m)): Path<(String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("{}add/", list_url(&meta))).await?;
    if !ctx.can(&meta, "add") || meta.admin.no_add {
        return Err(forbidden());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    forms::save(&ctx, &meta, None, &form).await
}

async fn load_object(app: &App, meta: &Arc<ModelMeta>, id: &str) -> Result<Document, Response> {
    let id = ObjectId::parse_str(id).map_err(|_| not_found())?;
    Objects::new(app.clone(), meta.clone())
        .get(id)
        .await
        .map_err(server_error)?
        .ok_or_else(not_found)
}

async fn change_form(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("{}{id}/change/", list_url(&meta))).await?;
    if !ctx.can_view(&meta) {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    forms::render_form(&ctx, &meta, Some(&d), None, &BTreeMap::new()).await
}

async fn change_save(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("{}{id}/change/", list_url(&meta))).await?;
    if !ctx.can(&meta, "change") {
        return Err(forbidden());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let d = load_object(&app, &meta, &id).await?;
    forms::save(&ctx, &meta, Some(&d), &form).await
}

/// Users: nobody deletes themselves, only superusers delete superusers.
fn user_deletable(ctx: &Ctx, d: &Document) -> Result<(), String> {
    if d.get_object_id("_id").ok() == Some(ctx.user.id) {
        return Err("You cannot delete your own account.".into());
    }
    if !users::may_manage(&ctx.user, d) {
        return Err("Only a superuser can delete a superuser.".into());
    }
    Ok(())
}

fn deletable(ctx: &Ctx, meta: &ModelMeta, d: &Document) -> Result<(), Response> {
    if meta.label == auth::USER && user_deletable(ctx, d).is_err() {
        return Err(forbidden());
    }
    Ok(())
}

async fn delete_form(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("{}{id}/delete/", list_url(&meta))).await?;
    if !ctx.can(&meta, "delete") {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    deletable(&ctx, &meta, &d)?;
    let oid = d.get_object_id("_id").unwrap();
    let related = Objects::new(app.clone(), meta.clone())
        .delete_preview(vec![Bson::ObjectId(oid)])
        .await
        .map_err(server_error)?;
    Ok(ctx
        .render(
            "delete_confirmation.html",
            json!({
                "title": "Are you sure?",
                "heading": "Are you sure?",
                "breadcrumbs": crumbs(&meta, Some("Delete")),
                "verbose_name": meta.verbose_name,
                "verbose_name_plural": meta.verbose_name_plural,
                "objects": [meta.str_of(&d)],
                "ids": [],
                "related": related,
                "bulk": false,
                "action_url": format!("{}{id}/delete/", list_url(&meta)),
                "cancel_url": change_url(&meta, &oid),
            }),
        )
        .await)
}

async fn delete_confirm(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &list_url(&meta)).await?;
    if !ctx.can(&meta, "delete") {
        return Err(forbidden());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let d = load_object(&app, &meta, &id).await?;
    deletable(&ctx, &meta, &d)?;
    let name = meta.str_of(&d);
    match Objects::new(app.clone(), meta.clone())
        .delete(d.get_object_id("_id").unwrap())
        .await
    {
        Ok(_) => {
            audit::record(
                &app,
                &ctx.user.username,
                &meta,
                Some((d.get_object_id("_id").unwrap(), name.clone())),
                audit::DELETE,
                "Deleted.",
            )
            .await;
            ctx.message(
                "success",
                format!(
                    "The {} “{name}” was deleted successfully.",
                    meta.verbose_name
                ),
            )
            .await;
        }
        Err(OrmError::Protected(msg)) => ctx.message("error", msg).await,
        Err(e) => return Err(server_error(e)),
    }
    Ok(Redirect::to(&list_url(&meta)).into_response())
}

// ---------------------------------------------------------------- passwords

#[derive(Default)]
struct PasswordForm {
    errors: BTreeMap<&'static str, Vec<String>>,
}

fn check_new_password(form: &Form, user: &User) -> PasswordForm {
    let mut pf = PasswordForm::default();
    let p1 = form.get("password1").unwrap_or("");
    let p2 = form.get("password2").unwrap_or("");
    if p1 != p2 {
        pf.errors
            .entry("password2")
            .or_default()
            .push("The two password fields didn’t match.".into());
    }
    let v = hashers::validate_password(p1, &user.username, &user.email);
    if !v.is_empty() {
        pf.errors.entry("password1").or_default().extend(v);
    }
    pf
}

async fn own_password_form(State(app): State<App>, headers: HeaderMap) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/password_change/").await?;
    Ok(ctx
        .render(
            "password_change.html",
            json!({"title": "Password change", "heading": "Password change", "ask_old": true,
                   "errors": {}, "breadcrumbs": [{"label": "Password change", "url": null}]}),
        )
        .await)
}

async fn own_password_change(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/password_change/").await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let mut pf = check_new_password(&form, &ctx.user);
    if !hashers::check_password(form.get("old_password").unwrap_or(""), &ctx.user.password).valid {
        pf.errors
            .entry("old_password")
            .or_default()
            .push("Your old password was entered incorrectly. Please enter it again.".into());
    }
    if !pf.errors.is_empty() {
        return Ok(ctx
            .render(
                "password_change.html",
                json!({"title": "Password change", "heading": "Password change", "ask_old": true,
                       "errors": pf.errors, "breadcrumbs": [{"label": "Password change", "url": null}]}),
            )
            .await);
    }
    auth::set_password(&app, ctx.user.id, form.get("password1").unwrap())
        .await
        .map_err(server_error)?;
    // Other sessions of this user end; this one stays.
    session::delete_for_user(&app, ctx.user.id, ctx.identity.session_key()).await;
    ctx.message("success", "Your password was changed.").await;
    Ok(Redirect::to("/admin/").into_response())
}

async fn user_password_form(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    if (a.as_str(), m.as_str()) != ("auth", "user") {
        return Err(not_found());
    }
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("/admin/auth/user/{id}/password/")).await?;
    if !ctx.can(&meta, "change") {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    if !users::may_manage(&ctx.user, &d) {
        return Err(forbidden());
    }
    let name = meta.str_of(&d);
    Ok(ctx
        .render(
            "password_change.html",
            json!({"title": format!("Change password: {name}"), "heading": format!("Change password: {name}"),
                   "ask_old": false, "errors": {}, "breadcrumbs": crumbs(&meta, Some(&name))}),
        )
        .await)
}

async fn user_password_change(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    if (a.as_str(), m.as_str()) != ("auth", "user") {
        return Err(not_found());
    }
    let meta = model_or_404(&app, &a, &m)?;
    let ctx = Ctx::staff(&app, &headers, &format!("/admin/auth/user/{id}/password/")).await?;
    if !ctx.can(&meta, "change") {
        return Err(forbidden());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let d = load_object(&app, &meta, &id).await?;
    if !users::may_manage(&ctx.user, &d) {
        return Err(forbidden());
    }
    let target: User = mongodb::bson::from_document(d.clone()).map_err(server_error)?;
    let pf = check_new_password(&form, &target);
    let name = meta.str_of(&d);
    if !pf.errors.is_empty() {
        return Ok(ctx
            .render(
                "password_change.html",
                json!({"title": format!("Change password: {name}"), "heading": format!("Change password: {name}"),
                       "ask_old": false, "errors": pf.errors, "breadcrumbs": crumbs(&meta, Some(&name))}),
            )
            .await);
    }
    auth::set_password(&app, target.id, form.get("password1").unwrap())
        .await
        .map_err(server_error)?;
    let keep = (target.id == ctx.user.id)
        .then(|| ctx.identity.session_key())
        .flatten();
    session::delete_for_user(&app, target.id, keep).await;
    audit::record(
        &app,
        &ctx.user.username,
        &meta,
        Some((target.id, name.clone())),
        audit::CHANGE,
        "Changed password.",
    )
    .await;
    ctx.message("success", "Password changed successfully.")
        .await;
    Ok(Redirect::to(&change_url(&meta, &target.id)).into_response())
}

// ---------------------------------------------------------------- tasks

async fn tasks_page(
    State(app): State<App>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/tasks/").await?;
    render_tasks(
        &ctx,
        q.get("offset").and_then(|o| o.parse().ok()).unwrap_or(0),
        None,
        "",
        "{}",
    )
    .await
}

async fn render_tasks(
    ctx: &Ctx,
    offset: usize,
    error: Option<String>,
    selected: &str,
    kwargs: &str,
) -> AdminResult {
    let app = &ctx.app;
    const PER_PAGE: usize = 50;
    let (records, total) = app
        .queue
        .recent(offset, PER_PAGE)
        .await
        .map_err(server_error)?;
    let records: Vec<Value> = records
        .iter()
        .map(|r| {
            let mut v = serde_json::to_value(r).unwrap();
            v["runtime"] = json!(r.runtime_secs());
            v["enqueued_at"] = json!(r.enqueued_at.format("%Y-%m-%d %H:%M:%S UTC").to_string());
            v
        })
        .collect();
    let tasks: Vec<Value> = app
        .tasks
        .all()
        .map(|t| {
            json!({"name": t.name, "description": t.description,
                   "params": t.params.iter().map(|p| json!({"name": p.name, "default": p.default})).collect::<Vec<_>>()})
        })
        .collect();
    let ttl_h = app.settings.task_result_ttl.as_secs() / 3600;
    Ok(ctx
        .render(
            "tasks.html",
            json!({
                "title": "Tasks", "heading": "Tasks",
                "breadcrumbs": [{"label": "Tasks", "url": null}],
                "records": records, "total": total,
                "pending": app.queue.pending().await.unwrap_or(0),
                "memory": app.queue.is_memory(),
                "ttl": if ttl_h >= 24 { format!("{} days", ttl_h / 24) } else { format!("{ttl_h} hours") },
                "prev_url": (offset > 0).then(|| format!("?offset={}", offset.saturating_sub(PER_PAGE))),
                "next_url": (offset + PER_PAGE < total).then(|| format!("?offset={}", offset + PER_PAGE)),
                "can_run": ctx.user.has_perm(RUN_TASK_PERM),
                "tasks": tasks, "error": error, "selected": selected, "kwargs": kwargs,
            }),
        )
        .await)
}

async fn run_task(State(app): State<App>, headers: HeaderMap, body: Bytes) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, "/admin/tasks/").await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    if !ctx.user.has_perm(RUN_TASK_PERM) {
        return Err(forbidden());
    }
    let task = form.get("task").unwrap_or("").to_string();
    let raw = form.get("kwargs").unwrap_or("").trim().to_string();
    let kwargs = match if raw.is_empty() {
        Ok(Value::Object(Default::default()))
    } else {
        serde_json::from_str::<Value>(&raw)
    } {
        Ok(Value::Object(o)) => o,
        _ => {
            return render_tasks(
                &ctx,
                0,
                Some("Keyword arguments must be a JSON object.".into()),
                &task,
                &raw,
            )
            .await;
        }
    };
    let bound = match app.tasks.bind(&task, &[], &kwargs) {
        Ok(b) => b,
        Err(e) => return render_tasks(&ctx, 0, Some(e), &task, &raw).await,
    };
    let id = app
        .queue
        .enqueue(&app.tasks.canonical(&task), bound)
        .await
        .map_err(server_error)?;
    tracing::info!(task, id, user = %ctx.user.username, "task queued from the admin");
    ctx.message("success", format!("Task {task} queued ({id})."))
        .await;
    Ok(Redirect::to("/admin/tasks/").into_response())
}

async fn task_detail(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, &format!("/admin/tasks/{id}/")).await?;
    let r = app
        .queue
        .record(&id)
        .await
        .map_err(server_error)?
        .ok_or_else(not_found)?;
    Ok(ctx
        .render(
            "task_detail.html",
            json!({"title": format!("Task {}", r.task), "heading": format!("Task {}", r.task),
                   "breadcrumbs": [{"label": "Tasks", "url": "/admin/tasks/"}, {"label": r.id, "url": null}],
                   "t": r}),
        )
        .await)
}

/// Header value helper for tests and redirects.
pub fn location(res: &Response) -> Option<&str> {
    res.headers()
        .get(header::LOCATION)
        .and_then(|v: &HeaderValue| v.to_str().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_must_be_local() {
        assert_eq!(safe_next(Some("/admin/core/repo/")), "/admin/core/repo/");
        assert_eq!(safe_next(Some("//evil.com/")), "/admin/");
        assert_eq!(safe_next(Some("https://evil.com/")), "/admin/");
        assert_eq!(safe_next(Some("/\\evil.com")), "/admin/");
        assert_eq!(safe_next(None), "/admin/");
    }

    #[test]
    fn query_strings_replace_keys() {
        let p = vec![
            ("q".to_string(), "x".to_string()),
            ("p".to_string(), "3".to_string()),
        ];
        assert_eq!(qs(&p, &[("p", Some("1"))]), "?q=x&p=1");
        assert_eq!(qs(&p, &[("q", None), ("p", None)]), "?");
    }

    #[test]
    fn templates_compile() {
        templates().unwrap();
    }
}
