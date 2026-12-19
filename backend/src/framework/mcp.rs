//! A Model Context Protocol server, so assistants and agents can do what
//! people do in the admin: find and triage findings, run actions (revoke a
//! secret), keep notes and saved views, read the overview, queue tasks.
//!
//! Two transports share one implementation:
//!
//! * Streamable HTTP at `POST /mcp` (JSON responses, no server-sent
//!   events; stateless). Clients authenticate with an API token
//!   (`Authorization: Bearer <key>` or `Token <key>`); cookies are not
//!   accepted, and a browser `Origin` must be one of `CSRF_TRUSTED_ORIGINS`.
//! * stdio (`chitragupta mcp --username <name>`), for a local client that
//!   starts the process itself.
//!
//! Tools do not reimplement anything: each one is a request to the REST API
//! made in-process as the caller, so permissions, validation, the audit log
//! and redaction are exactly the API's. Through MCP, secret values are
//! always masked, superusers included: results go into a model's context.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use super::app::App;
use super::auth::{AuthError, Identity};

/// Protocol revisions this server speaks, newest first.
pub const PROTOCOL_VERSIONS: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
/// Longest tool result text, in bytes (the structured result is complete).
const MAX_TEXT: usize = 200_000;

/// An HTTP request a tool makes to the REST API.
pub struct Call {
    pub method: Method,
    pub path: String,
    pub query: Vec<(String, String)>,
    pub body: Option<Value>,
}

impl Call {
    pub fn get(path: impl Into<String>) -> Self {
        Self {
            method: Method::GET,
            path: path.into(),
            query: Vec::new(),
            body: None,
        }
    }
    pub fn send(method: Method, path: impl Into<String>, body: Value) -> Self {
        Self {
            method,
            path: path.into(),
            query: Vec::new(),
            body: Some(body),
        }
    }
    pub fn query(mut self, k: &str, v: impl ToString) -> Self {
        self.query.push((k.to_string(), v.to_string()));
        self
    }
}

type HttpFn = Arc<dyn Fn(&Map<String, Value>) -> Result<Call, String> + Send + Sync>;
type LocalFn =
    Arc<dyn Fn(&App, &Identity, &Map<String, Value>) -> Result<Value, String> + Send + Sync>;

pub enum Handler {
    /// A REST API request.
    Http(HttpFn),
    /// Answered here (descriptions of what exists).
    Local(LocalFn),
}

pub struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: String,
    pub input_schema: Value,
    pub read_only: bool,
    pub destructive: bool,
    pub handler: Handler,
}

impl Tool {
    pub fn http(
        name: &'static str,
        title: &'static str,
        description: impl Into<String>,
        input_schema: Value,
        f: impl Fn(&Map<String, Value>) -> Result<Call, String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            name,
            title,
            description: description.into(),
            input_schema,
            read_only: true,
            destructive: false,
            handler: Handler::Http(Arc::new(f)),
        }
    }
    pub fn local(
        name: &'static str,
        title: &'static str,
        description: impl Into<String>,
        input_schema: Value,
        f: impl Fn(&App, &Identity, &Map<String, Value>) -> Result<Value, String>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        Self {
            name,
            title,
            description: description.into(),
            input_schema,
            read_only: true,
            destructive: false,
            handler: Handler::Local(Arc::new(f)),
        }
    }
    /// The tool changes data.
    pub fn writes(mut self) -> Self {
        self.read_only = false;
        self
    }
    /// The tool deletes or irreversibly changes data.
    pub fn destructive(mut self) -> Self {
        self.read_only = false;
        self.destructive = true;
        self
    }

    fn describe(&self) -> Value {
        json!({
            "name": self.name,
            "title": self.title,
            "description": self.description,
            "inputSchema": self.input_schema,
            "annotations": {
                "title": self.title,
                "readOnlyHint": self.read_only,
                "destructiveHint": self.destructive,
                "openWorldHint": false,
            },
        })
    }
}

/// The server: its tools and the API router they call.
pub struct Server {
    pub name: &'static str,
    pub instructions: String,
    tools: Vec<Tool>,
    api: axum::Router<App>,
}

/// A JSON-RPC error.
fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

fn rpc_result(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

impl Server {
    pub fn new(
        name: &'static str,
        instructions: impl Into<String>,
        api: axum::Router<App>,
    ) -> Self {
        Self {
            name,
            instructions: instructions.into(),
            tools: Vec::new(),
            api,
        }
    }

    pub fn tool(mut self, t: Tool) -> Self {
        self.tools.push(t);
        self
    }

    pub fn tools(mut self, ts: impl IntoIterator<Item = Tool>) -> Self {
        self.tools.extend(ts);
        self
    }

    pub fn tool_names(&self) -> Vec<&'static str> {
        self.tools.iter().map(|t| t.name).collect()
    }

    /// Answer one JSON-RPC message; `None` for notifications and responses.
    pub async fn handle(&self, app: &App, identity: &Identity, msg: &Value) -> Option<Value> {
        let Some(obj) = msg.as_object() else {
            return Some(rpc_error(Value::Null, -32600, "Invalid Request"));
        };
        let id = obj.get("id").cloned();
        let Some(method) = obj.get("method").and_then(Value::as_str) else {
            // A response from the client (we send no requests): ignore.
            return id
                .map(|id| rpc_error(id, -32600, "Invalid Request"))
                .filter(|_| !obj.contains_key("result") && !obj.contains_key("error"));
        };
        let id = id?; // notifications get no answer
        let params = obj.get("params").cloned().unwrap_or(json!({}));
        Some(match method {
            "initialize" => {
                let asked = params["protocolVersion"].as_str().unwrap_or("");
                let version = if PROTOCOL_VERSIONS.contains(&asked) {
                    asked
                } else {
                    PROTOCOL_VERSIONS[0]
                };
                rpc_result(
                    id,
                    json!({
                        "protocolVersion": version,
                        "capabilities": {"tools": {"listChanged": false}},
                        "serverInfo": {"name": self.name, "title": "Chitragupta", "version": env!("CARGO_PKG_VERSION")},
                        "instructions": self.instructions,
                    }),
                )
            }
            "ping" => rpc_result(id, json!({})),
            "tools/list" => rpc_result(
                id,
                json!({"tools": self.tools.iter().map(Tool::describe).collect::<Vec<_>>()}),
            ),
            "tools/call" => {
                let name = params["name"].as_str().unwrap_or("");
                let args = match &params["arguments"] {
                    Value::Object(m) => m.clone(),
                    Value::Null => Map::new(),
                    _ => return Some(rpc_error(id, -32602, "arguments must be an object")),
                };
                match self.tools.iter().find(|t| t.name == name) {
                    None => rpc_error(id, -32602, format!("Unknown tool: {name}")),
                    Some(t) => rpc_result(id, self.call(app, identity, t, &args).await),
                }
            }
            "resources/list" => rpc_result(id, json!({"resources": []})),
            "prompts/list" => rpc_result(id, json!({"prompts": []})),
            other => rpc_error(id, -32601, format!("Method not found: {other}")),
        })
    }

    async fn call(
        &self,
        app: &App,
        identity: &Identity,
        t: &Tool,
        args: &Map<String, Value>,
    ) -> Value {
        let (ok, value) = match &t.handler {
            Handler::Local(f) => match f(app, identity, args) {
                Ok(v) => (true, v),
                Err(e) => (false, json!({"detail": e})),
            },
            Handler::Http(f) => match f(args) {
                Err(e) => (false, json!({"detail": e})),
                Ok(call) => match self.dispatch(app, identity, call).await {
                    Ok((status, v)) if status.is_success() => (true, v),
                    Ok((status, v)) => (false, json!({"status": status.as_u16(), "error": v})),
                    Err(e) => (false, json!({"detail": e})),
                },
            },
        };
        tool_result(ok, value)
    }

    /// Run a REST API request in-process, as `identity` (marked as MCP).
    async fn dispatch(
        &self,
        app: &App,
        identity: &Identity,
        call: Call,
    ) -> Result<(StatusCode, Value), String> {
        let mut uri = call.path;
        if !call.query.is_empty() {
            uri.push('?');
            uri.push_str(
                &url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(call.query.iter())
                    .finish(),
            );
        }
        let mut req = Request::builder()
            .method(call.method)
            .uri(&uri)
            .header(header::HOST, "localhost");
        let body = match call.body {
            Some(b) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(b.to_string())
            }
            None => Body::empty(),
        };
        let mut req = req.body(body).map_err(|e| e.to_string())?;
        req.extensions_mut().insert(identity.for_mcp());
        let router = self
            .api
            .clone()
            .layer(axum::middleware::from_fn_with_state(
                app.clone(),
                super::middleware::sanitizer,
            ))
            .layer(tower_http::limit::RequestBodyLimitLayer::new(
                super::middleware::MAX_BODY,
            ))
            .with_state(app.clone());
        let res = router.oneshot(req).await.map_err(|e| e.to_string())?;
        let status = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
            .await
            .map_err(|e| e.to_string())?;
        let v = if bytes.is_empty() {
            json!({"status": status.as_u16()})
        } else {
            serde_json::from_slice(&bytes)
                .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
        };
        Ok((status, v))
    }
}

fn tool_result(ok: bool, value: Value) -> Value {
    let mut text = serde_json::to_string_pretty(&value).unwrap_or_default();
    if text.len() > MAX_TEXT {
        let mut cut = MAX_TEXT;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n… (truncated; use a smaller page_size or limit)");
    }
    let structured = if value.is_object() {
        value
    } else {
        json!({"result": value})
    };
    json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": structured,
        "isError": !ok,
    })
}

// ------------------------------------------------------------------ HTTP

fn unauthorized(msg: &str) -> Response {
    let mut res = (StatusCode::UNAUTHORIZED, Json(json!({"detail": msg}))).into_response();
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Bearer realm=\"chitragupta\""),
    );
    res
}

/// A browser page may only call the server from a trusted origin (DNS
/// rebinding); clients outside browsers send no `Origin`.
fn origin_allowed(app: &App, headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let origin = origin.trim_end_matches('/');
    app.settings
        .csrf_trusted_origins
        .iter()
        .any(|o| o.trim_end_matches('/').eq_ignore_ascii_case(origin))
}

async fn http_post(
    State(app): State<App>,
    axum::Extension(server): axum::Extension<Arc<Server>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !origin_allowed(&app, &headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"detail": "Origin not allowed."})),
        )
            .into_response();
    }
    if let Some(v) = headers
        .get("mcp-protocol-version")
        .and_then(|v| v.to_str().ok())
        && !PROTOCOL_VERSIONS.contains(&v)
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"detail": format!("Unsupported MCP-Protocol-Version: {v}")})),
        )
            .into_response();
    }
    // Tokens only: a cookie must not let another site drive the server.
    let scheme = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_whitespace().next())
        .map(str::to_ascii_lowercase);
    if !matches!(scheme.as_deref(), Some("bearer" | "token")) {
        return unauthorized("Send an API token: Authorization: Bearer <key>.");
    }
    let identity = match Identity::from_headers(&app, &headers).await {
        Ok(i) if i.is_authenticated() => i,
        Ok(_) => return unauthorized("Authentication credentials were not provided."),
        Err(AuthError::Invalid(m)) | Err(AuthError::Csrf(m)) => return unauthorized(m),
    };
    let msg: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(rpc_error(Value::Null, -32700, "Parse error")),
            )
                .into_response();
        }
    };
    let answer = match &msg {
        // Batches (older revisions).
        Value::Array(items) if !items.is_empty() => {
            let mut out = Vec::new();
            for m in items {
                if let Some(a) = server.handle(&app, &identity, m).await {
                    out.push(a);
                }
            }
            (!out.is_empty()).then_some(Value::Array(out))
        }
        m => server.handle(&app, &identity, m).await,
    };
    match answer {
        Some(a) => Json(a).into_response(),
        None => StatusCode::ACCEPTED.into_response(),
    }
}

async fn http_other() -> Response {
    let mut res = StatusCode::METHOD_NOT_ALLOWED.into_response();
    res.headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static("POST"));
    res
}

/// `POST /mcp` (and 405 for the optional GET stream and DELETE).
pub fn routes(server: Arc<Server>) -> axum::Router<App> {
    axum::Router::new()
        .route("/mcp", post(http_post).get(http_other).delete(http_other))
        .layer(axum::Extension(server))
}

// ------------------------------------------------------------------ stdio

/// Serve newline-delimited JSON-RPC on stdin/stdout as `identity`. Logs go
/// to stderr, never stdout.
pub async fn serve_stdio(app: App, server: Arc<Server>, identity: Identity) -> anyhow::Result<()> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => server.handle(&app, &identity, &msg).await,
            Err(_) => Some(rpc_error(Value::Null, -32700, "Parse error")),
        };
        if let Some(a) = answer {
            out.write_all(a.to_string().as_bytes()).await?;
            out.write_all(b"\n").await?;
            out.flush().await?;
        }
    }
    Ok(())
}

// ------------------------------------------------------------- arguments

pub fn arg_str<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    match a.get(k) {
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(s),
        Some(_) => Err(format!("`{k}` must be a non-empty string")),
        None => Err(format!("`{k}` is required")),
    }
}

pub fn arg_opt_str<'a>(a: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    a.get(k).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn arg_object(a: &Map<String, Value>, k: &str) -> Result<Value, String> {
    match a.get(k) {
        Some(v @ Value::Object(_)) => Ok(v.clone()),
        Some(_) => Err(format!("`{k}` must be an object")),
        None => Err(format!("`{k}` is required")),
    }
}

/// A path segment (model route, id, action name): letters, digits, `-`, `_`.
pub fn segment<'a>(a: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    let s = arg_str(a, k)?;
    if s.len() <= 100
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        Ok(s)
    } else {
        Err(format!("`{k}` is not valid"))
    }
}

// ----------------------------------------------------- the generic tools

fn model_schema(routes: &[&'static str]) -> Value {
    json!({"type": "string", "enum": routes, "description": "The model's API route (see list_models)."})
}

fn schema(props: Value, required: &[&str]) -> Value {
    json!({"type": "object", "properties": props, "required": required, "additionalProperties": false})
}

/// Describe the models the caller may see (fields, filters, actions).
fn list_models(app: &App, identity: &Identity) -> Value {
    let mut out = Vec::new();
    for m in app.registry.all() {
        let Some(route) = m.api.route else { continue };
        let view = identity.has_perm(&m.perm("view")) || identity.has_perm(&m.perm("change"));
        if !view {
            continue;
        }
        let fields: BTreeMap<&str, Value> = m
            .fields
            .iter()
            .filter(|f| !f.hidden && !m.api.exclude.contains(&f.name))
            .map(|f| {
                let mut s = super::api::openapi::field_schema(app, f, false);
                if f.sensitive {
                    s["description"] = json!("Sensitive: always masked through MCP.");
                }
                if f.required() {
                    s["x-required"] = json!(true);
                }
                (f.name, s)
            })
            .collect();
        let actions: Vec<Value> = m
            .admin
            .actions
            .iter()
            .map(|a| json!({"name": a.name, "label": a.label, "allowed": identity.has_perm(&m.perm(a.permission))}))
            .collect();
        out.push(json!({
            "model": route,
            "label": m.label,
            "name": m.verbose_name,
            "plural": m.verbose_name_plural,
            "fields": fields,
            "filters": m.api.filter_fields,
            "searchable": !m.admin.search_fields.is_empty(),
            "default_ordering": m.ordering,
            "notes": m.admin.notes,
            "actions": actions,
            "permissions": {
                "view": true,
                "add": identity.has_perm(&m.perm("add")),
                "change": identity.has_perm(&m.perm("change")),
                "delete": identity.has_perm(&m.perm("delete")),
            },
            "admin_list_filters": m.admin.list_filter,
        }));
    }
    json!({"models": out})
}

/// Tools over every model with an API route under `prefix`: list, get,
/// create, update, delete, actions, notes, search and saved views.
pub fn model_tools(app_routes: &[&'static str], prefix: &'static str) -> Vec<Tool> {
    let model = model_schema(app_routes);
    let id = json!({"type": "string", "pattern": "^[0-9a-f]{24}$", "description": "Object id."});
    vec![
        Tool::local(
            "list_models",
            "List models",
            "What can be read and changed: each model's API route (the `model` argument of the other tools), fields, exact-match filters, whether it is searchable, its bulk actions (and whether you may run them) and your permissions.",
            schema(json!({}), &[]),
            |app, identity, _| Ok(list_models(app, identity)),
        ),
        Tool::http(
            "list_objects",
            "List objects",
            "List a model's objects, newest first unless `ordering` says otherwise. `filters` takes the model's exact-match filters (see list_models), e.g. {\"is_verified\": \"true\", \"repo__name\": \"api\"}; `search` matches the model's search fields. Paginated: `page` (from 1) and `page_size` (at most 100).",
            schema(
                json!({
                    "model": model.clone(),
                    "filters": {"type": "object", "additionalProperties": {"type": ["string", "number", "boolean"]}},
                    "search": {"type": "string"},
                    "ordering": {"type": "string", "description": "Comma-separated fields, `-` for descending, e.g. `-created_at`."},
                    "page": {"type": "integer", "minimum": 1},
                    "page_size": {"type": "integer", "minimum": 1, "maximum": 100},
                }),
                &["model"],
            ),
            move |a| {
                let mut c = Call::get(format!("{prefix}/{}/", segment(a, "model")?));
                if let Some(Value::Object(f)) = a.get("filters") {
                    for (k, v) in f {
                        let v = match v {
                            Value::String(s) => s.clone(),
                            other => other.to_string(),
                        };
                        c = c.query(k, v);
                    }
                }
                for k in ["search", "ordering"] {
                    if let Some(v) = arg_opt_str(a, k) {
                        c = c.query(k, v);
                    }
                }
                for k in ["page", "page_size"] {
                    if let Some(v) = a.get(k).and_then(Value::as_u64) {
                        c = c.query(k, v);
                    }
                }
                Ok(c)
            },
        ),
        Tool::http(
            "get_object",
            "Get an object",
            "One object by id, with its related objects expanded where the API does.",
            schema(json!({"model": model.clone(), "id": id.clone()}), &["model", "id"]),
            move |a| Ok(Call::get(format!("{prefix}/{}/{}/", segment(a, "model")?, segment(a, "id")?))),
        ),
        Tool::http(
            "create_object",
            "Create an object",
            "Create an object from `data` (field name to value; related objects by id). Validation errors come back per field.",
            schema(json!({"model": model.clone(), "data": {"type": "object"}}), &["model", "data"]),
            move |a| Ok(Call::send(Method::POST, format!("{prefix}/{}/", segment(a, "model")?), arg_object(a, "data")?)),
        )
        .writes(),
        Tool::http(
            "update_object",
            "Update an object",
            "Change some fields of an object (a partial update): e.g. assign a finding with {\"assignee\": \"<user id>\"}, or set a vulnerability's state.",
            schema(json!({"model": model.clone(), "id": id.clone(), "data": {"type": "object"}}), &["model", "id", "data"]),
            move |a| Ok(Call::send(Method::PATCH, format!("{prefix}/{}/{}/", segment(a, "model")?, segment(a, "id")?), arg_object(a, "data")?)),
        )
        .writes(),
        Tool::http(
            "delete_object",
            "Delete an object",
            "Delete an object. Objects that others depend on are protected and refused.",
            schema(json!({"model": model.clone(), "id": id.clone()}), &["model", "id"]),
            move |a| Ok(Call { method: Method::DELETE, path: format!("{prefix}/{}/{}/", segment(a, "model")?, segment(a, "id")?), query: vec![], body: None }),
        )
        .destructive(),
        Tool::http(
            "list_actions",
            "List bulk actions",
            "A model's bulk actions (triage, assignment, re-verification, revocation, delete_selected), the permission each needs and whether you have it.",
            schema(json!({"model": model.clone()}), &["model"]),
            move |a| Ok(Call::get(format!("{prefix}/{}/actions/", segment(a, "model")?))),
        ),
        Tool::http(
            "run_action",
            "Run a bulk action",
            "Run a bulk action on up to 1000 objects, as the admin's action menu does (audited). For secrets: mark_false_positive, mark_rotated, reopen, reverify, revoke (asks the platform to revoke each live secret whose detector supports it, then closes it), assign_to_me, unassign. `delete_selected` deletes.",
            schema(
                json!({
                    "model": model.clone(),
                    "action": {"type": "string"},
                    "ids": {"type": "array", "items": id.clone(), "minItems": 1, "maxItems": 1000},
                }),
                &["model", "action", "ids"],
            ),
            move |a| {
                let ids = a.get("ids").cloned().ok_or("`ids` is required")?;
                Ok(Call::send(
                    Method::POST,
                    format!("{prefix}/{}/actions/{}/", segment(a, "model")?, segment(a, "action")?),
                    json!({"ids": ids}),
                ))
            },
        )
        .destructive(),
        Tool::http(
            "list_notes",
            "List notes",
            "The notes people left on an object (findings), oldest first.",
            schema(json!({"model": model.clone(), "id": id.clone()}), &["model", "id"]),
            move |a| Ok(Call::get(format!("{prefix}/{}/{}/notes/", segment(a, "model")?, segment(a, "id")?))),
        ),
        Tool::http(
            "add_note",
            "Add a note",
            "Leave a note on an object, such as why a finding is a false positive or who was asked to fix it. Never paste a secret into a note.",
            schema(json!({"model": model.clone(), "id": id.clone(), "text": {"type": "string", "maxLength": 5000}}), &["model", "id", "text"]),
            move |a| Ok(Call::send(
                Method::POST,
                format!("{prefix}/{}/{}/notes/", segment(a, "model")?, segment(a, "id")?),
                json!({"text": arg_str(a, "text")?}),
            )),
        )
        .writes(),
        Tool::http(
            "search",
            "Search everything",
            "Search every model you may see (repositories, file paths, detectors, CVEs, advisories, users). Returns matches grouped by model.",
            schema(json!({"q": {"type": "string"}, "limit": {"type": "integer", "minimum": 1, "maximum": 50}}), &["q"]),
            move |a| {
                let mut c = Call::get(format!("{prefix}/search/")).query("q", arg_str(a, "q")?);
                if let Some(l) = a.get("limit").and_then(Value::as_u64) {
                    c = c.query("limit", l);
                }
                Ok(c)
            },
        ),
        Tool::http(
            "list_saved_views",
            "List saved views",
            "Your saved views (named filters of a list) with how many objects each shows now.",
            schema(json!({}), &[]),
            move |_| Ok(Call::get(format!("{prefix}/views/"))),
        ),
        Tool::http(
            "get_saved_view",
            "Open a saved view",
            "A saved view and the objects it shows now (`limit`, default 25).",
            schema(json!({"id": id.clone(), "limit": {"type": "integer", "minimum": 1, "maximum": 100}}), &["id"]),
            move |a| {
                let mut c = Call::get(format!("{prefix}/views/{}/", segment(a, "id")?));
                if let Some(l) = a.get("limit").and_then(Value::as_u64) {
                    c = c.query("limit", l);
                }
                Ok(c)
            },
        ),
        Tool::http(
            "save_view",
            "Save a view",
            "Save a named view of a list for yourself; a view of the same name is replaced. `query` is an admin list query string, e.g. `is_verified=True&is_rotated=False` or `due_at__range=overdue` (see admin_list_filters in list_models; date filters take ranges such as today, past7, overdue, next7). Pinned views show on the admin home page.",
            schema(
                json!({"name": {"type": "string", "maxLength": 100}, "model": model.clone(), "query": {"type": "string"}, "pinned": {"type": "boolean"}}),
                &["name", "model"],
            ),
            move |a| Ok(Call::send(
                Method::POST,
                format!("{prefix}/views/"),
                json!({
                    "name": arg_str(a, "name")?,
                    "model": segment(a, "model")?,
                    "query": arg_opt_str(a, "query").unwrap_or(""),
                    "pinned": a.get("pinned").and_then(Value::as_bool).unwrap_or(true),
                }),
            )),
        )
        .writes(),
        Tool::http(
            "delete_saved_view",
            "Delete a saved view",
            "Delete one of your saved views.",
            schema(json!({"id": id}), &["id"]),
            move |a| Ok(Call { method: Method::DELETE, path: format!("{prefix}/views/{}/", segment(a, "id")?), query: vec![], body: None }),
        )
        .destructive(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_are_marked_and_capped() {
        let r = tool_result(true, json!([1, 2]));
        assert_eq!(r["structuredContent"], json!({"result": [1, 2]}));
        assert_eq!(r["isError"], false);
        let big = "x".repeat(MAX_TEXT + 10);
        let r = tool_result(false, json!({"a": big}));
        assert!(
            r["content"][0]["text"]
                .as_str()
                .unwrap()
                .ends_with("limit)")
        );
        assert_eq!(r["isError"], true);
    }

    #[test]
    fn path_segments_are_checked() {
        let a: Map<String, Value> =
            serde_json::from_value(json!({"m": "secret-scan-results", "bad": "../x", "n": 3}))
                .unwrap();
        assert_eq!(segment(&a, "m").unwrap(), "secret-scan-results");
        assert!(segment(&a, "bad").is_err());
        assert!(segment(&a, "n").is_err());
        assert!(segment(&a, "missing").is_err());
    }
}
