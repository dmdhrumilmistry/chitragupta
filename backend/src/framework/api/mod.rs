//! Generic REST endpoints for models (Django REST framework's
//! `ModelViewSet` + `DefaultRouter`): list (paginated, filtered, cached),
//! create, retrieve, update, partial update and delete, with model
//! permissions and DRF-style responses.

pub mod openapi;
pub mod saved_views;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::app::App;
use super::audit;
use super::auth::{AuthError, Identity};
use super::export;
use super::orm::clean::{Mode, clean};
use super::orm::meta::{FieldKind, ModelMeta};
use super::orm::value::{Input, bson_to_json};
use super::orm::{FindOptions, Objects, OrmError, query, version_key};

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub body: Value,
}

impl ApiError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self {
            status,
            body: json!({"detail": detail.into()}),
        }
    }
    pub fn not_found() -> Self {
        Self::new(StatusCode::NOT_FOUND, "Not found.")
    }
    pub fn not_authenticated() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "Authentication credentials were not provided.",
        )
    }
    pub fn forbidden() -> Self {
        Self::new(
            StatusCode::FORBIDDEN,
            "You do not have permission to perform this action.",
        )
    }
    pub fn validation(errors: BTreeMap<String, Vec<String>>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            body: serde_json::to_value(errors).unwrap(),
        }
    }
    pub fn internal(e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "internal error");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "A server error occurred.",
        )
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(self.body)).into_response()
    }
}

impl From<AuthError> for ApiError {
    fn from(e: AuthError) -> Self {
        match e {
            AuthError::Invalid(m) => Self::new(StatusCode::UNAUTHORIZED, m),
            AuthError::Csrf(m) => Self::new(StatusCode::FORBIDDEN, m),
        }
    }
}

impl From<OrmError> for ApiError {
    fn from(e: OrmError) -> Self {
        match e {
            OrmError::Integrity(m) => Self {
                status: StatusCode::BAD_REQUEST,
                body: json!({"non_field_errors": [format!("Integrity error: {m}")]}),
            },
            OrmError::Protected(m) => Self::new(StatusCode::CONFLICT, m),
            OrmError::Validation(v) => Self::validation(v),
            other => Self::internal(other),
        }
    }
}

pub type ApiResult<T = Response> = Result<T, ApiError>;

/// `DjangoModelPermissions` (or, with `API_ANON_READ`,
/// `DjangoModelPermissionsOrAnonReadOnly`).
pub fn check_permission(
    app: &App,
    meta: &ModelMeta,
    identity: &Identity,
    method: &Method,
) -> ApiResult<()> {
    let action = match *method {
        Method::GET | Method::HEAD | Method::OPTIONS => {
            return if identity.is_authenticated() || app.settings.api_anon_read {
                Ok(())
            } else {
                Err(ApiError::not_authenticated())
            };
        }
        Method::POST => "add",
        Method::PUT | Method::PATCH => "change",
        Method::DELETE => "delete",
        _ => {
            return Err(ApiError::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "Method not allowed.",
            ));
        }
    };
    if !identity.is_authenticated() {
        return Err(ApiError::not_authenticated());
    }
    if identity.has_perm(&meta.perm(action)) {
        Ok(())
    } else {
        Err(ApiError::forbidden())
    }
}

/// Mask a secret, keeping just enough to recognise it.
pub fn redact(s: &str) -> String {
    kubera::finding::redact(s)
}

fn redact_json(v: Value) -> Value {
    match v {
        Value::String(s) if !s.is_empty() => Value::String(redact(&s)),
        Value::Array(a) => Value::Array(a.into_iter().map(redact_json).collect()),
        Value::Object(o) => {
            Value::Object(o.into_iter().map(|(k, v)| (k, redact_json(v))).collect())
        }
        other => other,
    }
}

/// Serialize documents as the API shows them: field names, ids as strings,
/// expanded relations nested, hidden fields dropped and sensitive ones
/// redacted unless `reveal`.
pub async fn serialize(
    app: &App,
    meta: &Arc<ModelMeta>,
    docs: &[Document],
    reveal: bool,
) -> Result<Vec<Value>, OrmError> {
    serialize_depth(app, meta, docs, reveal, 0).await
}

async fn serialize_depth(
    app: &App,
    meta: &Arc<ModelMeta>,
    docs: &[Document],
    reveal: bool,
    depth: usize,
) -> Result<Vec<Value>, OrmError> {
    // Load expanded relations once per page.
    let mut expanded: HashMap<&str, HashMap<ObjectId, Value>> = HashMap::new();
    if depth < 3 {
        for name in &meta.api.expand {
            let f = meta.field_named(name).unwrap();
            let target = app.registry.get(f.fk_target().unwrap()).unwrap().clone();
            let ids: Vec<Bson> = docs
                .iter()
                .filter_map(|d| d.get_object_id(f.column).ok())
                .map(Bson::ObjectId)
                .collect();
            let mut map = HashMap::new();
            if !ids.is_empty() {
                let related = Objects::new(app.clone(), target.clone())
                    .all(doc! {"_id": {"$in": ids}})
                    .await?;
                let values =
                    Box::pin(serialize_depth(app, &target, &related, reveal, depth + 1)).await?;
                for (d, v) in related.iter().zip(values) {
                    if let Ok(id) = d.get_object_id("_id") {
                        map.insert(id, v);
                    }
                }
            }
            expanded.insert(f.name, map);
        }
    }
    let mut out = Vec::with_capacity(docs.len());
    for d in docs {
        let mut o = Map::new();
        for f in &meta.fields {
            if f.hidden || meta.api.exclude.contains(&f.name) {
                continue;
            }
            let raw = d.get(f.column).unwrap_or(&Bson::Null);
            let mut v = match (&f.kind, expanded.get(f.name), raw) {
                (FieldKind::ForeignKey { .. }, Some(map), Bson::ObjectId(id)) => {
                    map.get(id).cloned().unwrap_or(Value::Null)
                }
                _ => bson_to_json(raw),
            };
            if f.sensitive && !reveal {
                v = redact_json(v);
            }
            o.insert(f.name.to_string(), v);
        }
        out.push(Value::Object(o));
    }
    Ok(out)
}

/// `?ordering=-created_at,name`, on visible fields only.
fn ordering(meta: &ModelMeta, params: &[(String, String)]) -> Option<Document> {
    match last(params, "ordering") {
        Some(o) if !o.is_empty() => {
            let fields: Vec<&str> = o
                .split(',')
                .map(str::trim)
                .filter(|f| {
                    meta.field_named(f.trim_start_matches('-'))
                        .is_some_and(|f| !f.hidden)
                })
                .collect();
            Some(query::sort_doc(meta, &fields))
        }
        _ => None,
    }
}

/// `GET {prefix}/{route}/export/?format=csv|json`: every object the list's
/// filters, search and ordering select (up to [`export::MAX_ROWS`]), with
/// the list's permissions and redaction.
pub async fn export(
    State(app): State<App>,
    Path(route): Path<String>,
    identity: Identity,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::GET)?;
    let format = last(&params, "format").unwrap_or("csv");
    if format != "csv" && format != "json" {
        return Err(ApiError::validation(
            [("format".to_string(), vec!["Use csv or json.".to_string()])].into(),
        ));
    }
    let reveal = identity.reveals_secrets();
    let filter = list_filter(&app, &meta, &params).await?;
    let sort = ordering(&meta, &params).unwrap_or_else(|| {
        let mut d = Objects::new(app.clone(), meta.clone()).default_sort();
        d.insert("_id", 1);
        d
    });
    let objects = Objects::new(app.clone(), meta.clone());
    let mut rows = Vec::new();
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
            .await?;
        let n = docs.len() as u64;
        rows.extend(serialize(&app, &meta, &docs, reveal).await?);
        if n < BATCH {
            break;
        }
        skip += n;
    }
    if format == "json" {
        return Ok(export::attachment(
            &export::filename(route.as_str(), "json"),
            "application/json",
            Value::Array(rows).to_string(),
        ));
    }
    let columns: Vec<&str> = meta
        .fields
        .iter()
        .filter(|f| !f.hidden && !meta.api.exclude.contains(&f.name))
        .map(|f| f.name)
        .collect();
    let mut body = export::csv_line(&columns);
    for r in &rows {
        body.push_str(&export::csv_line(
            columns.iter().map(|c| export::json_text(&r[*c])),
        ));
    }
    Ok(export::attachment(
        &export::filename(route.as_str(), "csv"),
        "text/csv; charset=utf-8",
        body,
    ))
}

fn meta_for(app: &App, route: &str) -> ApiResult<Arc<ModelMeta>> {
    app.registry
        .by_route(route)
        .cloned()
        .ok_or_else(ApiError::not_found)
}

fn parse_id(id: &str) -> ApiResult<ObjectId> {
    ObjectId::parse_str(id).map_err(|_| ApiError::not_found())
}

/// Base URL of the request (`http://host`), honouring `X-Forwarded-Proto`.
pub fn base_url(headers: &HeaderMap) -> String {
    let proto = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .filter(|p| *p == "https" || *p == "http")
        .unwrap_or("http");
    let host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost");
    format!("{proto}://{host}")
}

fn page_url(base: &str, path: &str, params: &[(String, String)], page: Option<u64>) -> String {
    let mut s = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in params.iter().filter(|(k, _)| k != "page") {
        s.append_pair(k, v);
    }
    if let Some(p) = page {
        s.append_pair("page", &p.to_string());
    }
    let q = s.finish();
    if q.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{q}")
    }
}

fn last<'a>(params: &'a [(String, String)], key: &str) -> Option<&'a str> {
    params
        .iter()
        .rev()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// Build the list filter from query parameters (`filter_fields`, `search`).
async fn list_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    params: &[(String, String)],
) -> ApiResult<Document> {
    let mut parts = Vec::new();
    let mut errors = BTreeMap::new();
    for name in &meta.api.filter_fields {
        let Some(v) = last(params, name) else {
            continue;
        };
        if v.is_empty() {
            continue;
        }
        match query::exact_filter(app, meta, name, v).await {
            Ok(f) => parts.push(f),
            Err(e) => {
                errors.insert(name.to_string(), vec![e]);
            }
        }
    }
    if !errors.is_empty() {
        return Err(ApiError::validation(errors));
    }
    if let Some(q) = last(params, "search")
        && !q.trim().is_empty()
        && !meta.admin.search_fields.is_empty()
    {
        parts.push(query::search_filter(app, meta, &meta.admin.search_fields, q).await?);
    }
    Ok(query::and(parts))
}

pub async fn list(
    State(app): State<App>,
    Path(route): Path<String>,
    identity: Identity,
    uri: Uri,
    headers: HeaderMap,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::GET)?;
    let reveal = identity.reveals_secrets();
    let page_size = last(&params, "page_size")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|n| *n > 0)
        .map(|n| n.min(app.settings.max_page_size))
        .unwrap_or(app.settings.page_size);
    let page = match last(&params, "page") {
        None | Some("") => 1,
        Some("last") => 0,
        Some(p) => p
            .parse::<u64>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "Invalid page."))?,
    };
    let base = base_url(&headers);

    // FilteredCacheMixin: key on allowed params + page + version token.
    let cache_key = if meta.api.cache {
        let allowed: BTreeMap<&str, Vec<&str>> = params
            .iter()
            .filter(|(k, _)| {
                meta.api.filter_fields.contains(&k.as_str())
                    || ["page", "page_size", "search", "ordering"].contains(&k.as_str())
            })
            .fold(BTreeMap::new(), |mut m, (k, v)| {
                m.entry(k.as_str())
                    .or_insert_with(Vec::new)
                    .push(v.as_str());
                m
            });
        let payload =
            json!({"path": uri.path(), "base": base, "params": allowed, "reveal": reveal});
        let h = hex::encode(Sha256::digest(payload.to_string().as_bytes()));
        let version = app
            .cache
            .get_raw(&version_key(&meta))
            .await
            .unwrap_or_default();
        let key = format!("fcache:{}:{h}:v={version}", meta.label);
        if let Some(hit) = app.cache.get_json(&key).await {
            return Ok(Json(hit).into_response());
        }
        Some(key)
    } else {
        None
    };

    let filter = list_filter(&app, &meta, &params).await?;
    let objects = Objects::new(app.clone(), meta.clone());
    let count = objects.count(filter.clone()).await?;
    let pages = count.div_ceil(page_size).max(1);
    let page = if page == 0 { pages } else { page };
    if page > pages {
        return Err(ApiError::new(StatusCode::NOT_FOUND, "Invalid page."));
    }
    let sort = ordering(&meta, &params);
    let docs = objects
        .find(
            filter,
            FindOptions {
                sort,
                skip: Some((page - 1) * page_size),
                limit: Some(page_size as i64),
            },
        )
        .await?;
    let results = serialize(&app, &meta, &docs, reveal).await?;
    let body = json!({
        "count": count,
        "next": (page < pages).then(|| page_url(&base, uri.path(), &params, Some(page + 1))),
        "previous": (page > 1).then(|| page_url(
            &base,
            uri.path(),
            &params,
            if page == 2 { None } else { Some(page - 1) },
        )),
        "results": results,
    });
    if let Some(key) = cache_key {
        app.cache
            .set_json(&key, &body, Some(app.settings.cache_timeout))
            .await;
    }
    Ok(Json(body).into_response())
}

pub async fn retrieve(
    State(app): State<App>,
    Path((route, id)): Path<(String, String)>,
    identity: Identity,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::GET)?;
    let d = Objects::new(app.clone(), meta.clone())
        .get(parse_id(&id)?)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let v = serialize(&app, &meta, &[d], identity.reveals_secrets()).await?;
    Ok(Json(v.into_iter().next().unwrap()).into_response())
}

/// Parse a JSON object body, with DRF's error messages.
pub fn json_object(body: &[u8]) -> ApiResult<Map<String, Value>> {
    if body.is_empty() {
        return Ok(Map::new());
    }
    match serde_json::from_slice::<Value>(body) {
        Ok(Value::Object(o)) => Ok(o),
        Ok(_) => Err(ApiError::validation(BTreeMap::from([(
            "non_field_errors".to_string(),
            vec!["Invalid data. Expected a dictionary.".to_string()],
        )]))),
        Err(e) => Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            format!("JSON parse error - {e}"),
        )),
    }
}

fn require_json(headers: &HeaderMap) -> ApiResult<()> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.is_empty() || ct.starts_with("application/json") {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("Unsupported media type \"{ct}\" in request."),
        ))
    }
}

pub async fn create(
    State(app): State<App>,
    Path(route): Path<String>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::POST)?;
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let data = json_object(&body)?;
    let inputs: BTreeMap<String, Input> = data
        .iter()
        .map(|(k, v)| (k.clone(), Input::Json(v)))
        .collect();
    let set = clean(&app, &meta, &inputs, Mode::Create)
        .await
        .map_err(ApiError::validation)?;
    let d = Objects::new(app.clone(), meta.clone()).create(set).await?;
    if let Ok(id) = d.get_object_id("_id") {
        audit::record(
            &app,
            &actor(&identity),
            &meta,
            Some((id, meta.str_of(&d))),
            audit::ADD,
            "Added through the API.",
        )
        .await;
    }
    let v = serialize(&app, &meta, &[d], identity.reveals_secrets()).await?;
    Ok((StatusCode::CREATED, Json(v.into_iter().next().unwrap())).into_response())
}

pub async fn update(
    State(app): State<App>,
    method: Method,
    Path((route, id)): Path<(String, String)>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &method)?;
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let objects = Objects::new(app.clone(), meta.clone());
    let id = parse_id(&id)?;
    let existing = objects.get(id).await?.ok_or_else(ApiError::not_found)?;
    let data = json_object(&body)?;
    // Non-superusers only ever see secrets masked: a masked value sent back
    // (a fetched object saved again) must not replace the real one. Their
    // updates leave sensitive fields as they are.
    let keep_secrets = !identity.reveals_secrets() && meta.fields.iter().any(|f| f.sensitive);
    let inputs: BTreeMap<String, Input> = data
        .iter()
        .filter(|(k, _)| !keep_secrets || !meta.field_named(k).is_some_and(|f| f.sensitive))
        .map(|(k, v)| (k.clone(), Input::Json(v)))
        .collect();
    let set = clean(
        &app,
        &meta,
        &inputs,
        Mode::Update {
            existing: &existing,
            partial: method == Method::PATCH || keep_secrets,
        },
    )
    .await
    .map_err(ApiError::validation)?;
    let note = audit::changed_fields(&meta, &existing, &set);
    let d = objects
        .update(id, set)
        .await?
        .ok_or_else(ApiError::not_found)?;
    audit::record(
        &app,
        &actor(&identity),
        &meta,
        Some((id, meta.str_of(&d))),
        audit::CHANGE,
        format!("{note} (API)"),
    )
    .await;
    let v = serialize(&app, &meta, &[d], identity.reveals_secrets()).await?;
    Ok(Json(v.into_iter().next().unwrap()).into_response())
}

pub async fn destroy(
    State(app): State<App>,
    Path((route, id)): Path<(String, String)>,
    identity: Identity,
    headers: HeaderMap,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::DELETE)?;
    identity.enforce_csrf(&app, &headers)?;
    let objects = Objects::new(app.clone(), meta.clone());
    let id = parse_id(&id)?;
    let before = objects.get(id).await?;
    let n = objects.delete(id).await?;
    if n == 0 {
        return Err(ApiError::not_found());
    }
    let repr = before.map(|d| meta.str_of(&d)).unwrap_or_default();
    audit::record(
        &app,
        &actor(&identity),
        &meta,
        Some((id, repr)),
        audit::DELETE,
        "Deleted through the API.",
    )
    .await;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// API root: links to every model endpoint (`DefaultRouter`'s root view).
pub async fn root(
    State(app): State<App>,
    identity: Identity,
    uri: Uri,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    if !identity.is_authenticated() && !app.settings.api_anon_read {
        return Err(ApiError::not_authenticated());
    }
    let base = base_url(&headers);
    let prefix = uri.path().trim_end_matches('/');
    let mut o = Map::new();
    for m in app.registry.all() {
        if let Some(r) = m.api.route {
            o.insert(r.to_string(), Value::String(format!("{base}{prefix}/{r}/")));
        }
    }
    Ok(Json(Value::Object(o)))
}

/// `GET <prefix>/<route>/<id>/notes/`: the notes on an object, oldest first.
pub async fn list_notes(
    State(app): State<App>,
    Path((route, id)): Path<(String, String)>,
    identity: Identity,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    if !meta.admin.notes {
        return Err(ApiError::not_found());
    }
    check_permission(&app, &meta, &identity, &Method::GET)?;
    let oid = parse_id(&id)?;
    Objects::new(app.clone(), meta.clone())
        .get(oid)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let list: Vec<Value> = super::notes::for_object(&app, &meta, oid)
        .await
        .iter()
        .map(super::notes::to_json)
        .collect();
    Ok(Json(Value::Array(list)).into_response())
}

/// `POST <prefix>/<route>/<id>/notes/` with `{"text": "..."}`: add a note
/// (needs the permission to change the object).
pub async fn add_note(
    State(app): State<App>,
    Path((route, id)): Path<(String, String)>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    if !meta.admin.notes {
        return Err(ApiError::not_found());
    }
    check_permission(&app, &meta, &identity, &Method::PATCH)?;
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let data = json_object(&body)?;
    let field_error =
        |m: String| ApiError::validation(BTreeMap::from([("text".to_string(), vec![m])]));
    let text = data
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| field_error("This field is required.".into()))?;
    let user = identity.user().ok_or_else(ApiError::not_authenticated)?;
    let d = Objects::new(app.clone(), meta.clone())
        .get(parse_id(&id)?)
        .await?
        .ok_or_else(ApiError::not_found)?;
    let note = super::notes::add(&app, &meta, &d, user, text)
        .await
        .map_err(field_error)?;
    Ok((StatusCode::CREATED, Json(super::notes::to_json(&note))).into_response())
}

/// `GET <prefix>/search/?q=...&limit=5`: search every model the caller may
/// see, with each model's admin search fields (the admin's site search).
pub async fn search(
    State(app): State<App>,
    identity: Identity,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult {
    if !identity.is_authenticated() {
        return Err(ApiError::not_authenticated());
    }
    let q: String = last(&params, "q")
        .unwrap_or("")
        .trim()
        .chars()
        .take(200)
        .collect();
    if q.is_empty() {
        return Err(ApiError::validation(BTreeMap::from([(
            "q".to_string(),
            vec!["This field is required.".to_string()],
        )])));
    }
    let limit = last(&params, "limit")
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(5)
        .clamp(1, 50);
    let mut groups = Vec::new();
    let mut total = 0;
    for meta in app.registry.all() {
        let Some(route) = meta.api.route else {
            continue;
        };
        if meta.admin.search_fields.is_empty()
            || !(identity.has_perm(&meta.perm("view")) || identity.has_perm(&meta.perm("change")))
        {
            continue;
        }
        let Ok(filter) =
            super::admin::changelist_filter(&app, meta, &[("q".into(), q.clone())]).await
        else {
            continue;
        };
        let objects = Objects::new(app.clone(), meta.clone());
        let count = objects.count(filter.clone()).await?;
        if count == 0 {
            continue;
        }
        total += count;
        let docs = objects
            .find(
                filter,
                FindOptions {
                    limit: Some(limit),
                    sort: (!meta.ordering.is_empty())
                        .then(|| query::sort_doc(meta, &meta.ordering)),
                    ..Default::default()
                },
            )
            .await?;
        groups.push(json!({
            "model": route,
            "name": meta.verbose_name_plural,
            "count": count,
            "results": serialize(&app, meta, &docs, identity.reveals_secrets()).await?,
        }));
    }
    Ok(Json(json!({"q": q, "count": total, "groups": groups})).into_response())
}

/// `GET <prefix>/<route>/actions/`: the bulk actions of a model (the
/// admin's actions, such as triage), with the permission each needs and
/// whether the caller has it.
pub async fn list_actions(
    State(app): State<App>,
    Path(route): Path<String>,
    identity: Identity,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    check_permission(&app, &meta, &identity, &Method::GET)?;
    let mut list: Vec<Value> = meta
        .admin
        .actions
        .iter()
        .map(|a| {
            json!({"name": a.name, "label": a.label, "permission": meta.perm(a.permission),
                   "allowed": identity.has_perm(&meta.perm(a.permission))})
        })
        .collect();
    list.push(json!({"name": "delete_selected", "label": format!("Delete selected {}", meta.verbose_name_plural),
                     "permission": meta.perm("delete"), "allowed": identity.has_perm(&meta.perm("delete"))}));
    Ok(Json(Value::Array(list)).into_response())
}

/// `POST <prefix>/<route>/actions/<name>/` with `{"ids": [...]}`: run a
/// bulk action on objects, as the admin's action menu does (audited the
/// same way).
pub async fn run_action(
    State(app): State<App>,
    Path((route, name)): Path<(String, String)>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let meta = meta_for(&app, &route)?;
    if !identity.is_authenticated() {
        return Err(ApiError::not_authenticated());
    }
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let custom = meta.admin.actions.iter().find(|a| a.name == name);
    if custom.is_none() && name != "delete_selected" {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            format!("No action \"{name}\" on {}.", meta.verbose_name_plural),
        ));
    }
    let permission = custom.map_or("delete", |a| a.permission);
    if !identity.has_perm(&meta.perm(permission)) {
        return Err(ApiError::forbidden());
    }
    let data = json_object(&body)?;
    let ids: Vec<ObjectId> = match data.get("ids") {
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().and_then(|s| ObjectId::parse_str(s).ok()))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| {
                ApiError::validation(BTreeMap::from([(
                    "ids".to_string(),
                    vec!["Every id must be an object id string.".to_string()],
                )]))
            })?,
        _ => {
            return Err(ApiError::validation(BTreeMap::from([(
                "ids".to_string(),
                vec!["A list of ids is required.".to_string()],
            )])));
        }
    };
    if ids.is_empty() || ids.len() > 1000 {
        return Err(ApiError::validation(BTreeMap::from([(
            "ids".to_string(),
            vec!["Give between 1 and 1000 ids.".to_string()],
        )])));
    }
    let objects = Objects::new(app.clone(), meta.clone());
    let targets = objects.all(doc! {"_id": {"$in": ids.clone()}}).await?;
    let username = actor(&identity);
    match custom {
        Some(a) => {
            let req = super::orm::meta::ActionRequest {
                app: app.clone(),
                ids: targets
                    .iter()
                    .filter_map(|d| d.get_object_id("_id").ok())
                    .collect(),
                username: username.clone(),
            };
            match (a.run)(req).await {
                Ok(msg) => {
                    audit::record_many(&app, &username, &meta, &targets, a.name, &msg).await;
                    Ok(
                        Json(json!({"action": a.name, "count": targets.len(), "message": msg}))
                            .into_response(),
                    )
                }
                Err(e) => Err(ApiError::new(StatusCode::BAD_REQUEST, format!("{e}"))),
            }
        }
        None => {
            let n = objects
                .delete_where(doc! {"_id": {"$in": ids}})
                .await
                .map_err(|e| match e {
                    OrmError::Protected(m) => ApiError::new(StatusCode::CONFLICT, m),
                    e => e.into(),
                })?;
            audit::record_many(
                &app,
                &username,
                &meta,
                &targets,
                audit::DELETE,
                "Deleted through the API.",
            )
            .await;
            Ok(Json(json!({"action": "delete_selected", "count": n,
                           "message": format!("Deleted {n} {}.", if n == 1 { &meta.verbose_name } else { &meta.verbose_name_plural })}))
            .into_response())
        }
    }
}

/// Routes for every model with an API route, under `prefix` (`/api/core`).
pub fn model_routes(prefix: &str) -> axum::Router<App> {
    let collection = get(list).post(create);
    let item = get(retrieve).put(update).patch(update).delete(destroy);
    axum::Router::new()
        .route(&format!("{prefix}/"), get(root))
        .route(
            &format!("{prefix}/views/"),
            get(saved_views::list).post(saved_views::create),
        )
        .route(
            &format!("{prefix}/views/{{id}}/"),
            get(saved_views::retrieve)
                .patch(saved_views::update)
                .delete(saved_views::destroy),
        )
        .route(&format!("{prefix}/search/"), get(search))
        .route(&format!("{prefix}/{{route}}/export/"), get(export))
        .route(&format!("{prefix}/{{route}}/"), collection.clone())
        .route(&format!("{prefix}/{{route}}"), collection)
        .route(&format!("{prefix}/{{route}}/actions/"), get(list_actions))
        .route(
            &format!("{prefix}/{{route}}/actions/{{name}}/"),
            axum::routing::post(run_action),
        )
        .route(
            &format!("{prefix}/{{route}}/{{id}}/notes/"),
            get(list_notes).post(add_note),
        )
        .route(&format!("{prefix}/{{route}}/{{id}}/"), item.clone())
        .route(&format!("{prefix}/{{route}}/{{id}}"), item)
}

fn actor(identity: &Identity) -> String {
    identity
        .user()
        .map(|u| u.username.clone())
        .unwrap_or_else(|| "anonymous".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_urls_keep_filters() {
        let params = vec![
            ("owner__name".to_string(), "acme".to_string()),
            ("page".to_string(), "2".to_string()),
        ];
        assert_eq!(
            page_url("http://h", "/api/core/repos/", &params, Some(3)),
            "http://h/api/core/repos/?owner__name=acme&page=3"
        );
        assert_eq!(
            page_url("http://h", "/api/core/repos/", &params, None),
            "http://h/api/core/repos/?owner__name=acme"
        );
    }

    #[test]
    fn redaction_masks_nested_strings() {
        let v = redact_json(json!({"secret": "abcdefghijklmnopqrstuvwxyz", "n": 1}));
        assert_eq!(v, json!({"secret": "abcd********yz", "n": 1}));
    }
}
