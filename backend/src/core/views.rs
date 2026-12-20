//! `/api/core/`: the model endpoints, `trigger-task/` (queue a background
//! task by name, as the Django view did), task results and the OpenAPI
//! schema.

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use serde_json::{Map, Value, json};

use crate::framework::App;
use crate::framework::admin::RUN_TASK_PERM;
use crate::framework::api::{self, ApiError, ApiResult};
use crate::framework::auth::Identity;

pub const PREFIX: &str = "/api/core";

/// The core app's routes: the REST API under [`PREFIX`], the overview, the
/// MCP server (`/mcp`), the GitHub webhook (`/webhooks/github`) and the
/// Prometheus metrics (`/metrics`).
pub fn router() -> axum::Router<App> {
    api_router()
        .merge(crate::framework::mcp::routes(std::sync::Arc::new(
            super::mcp::server(),
        )))
        .merge(super::webhooks::routes())
        .merge(super::metrics::routes())
}

/// The REST API (what MCP tools call).
pub fn api_router() -> axum::Router<App> {
    let p = PREFIX;
    axum::Router::new()
        .route(&format!("{p}/detectors/"), get(detectors))
        .route(&format!("{p}/trigger-task/"), post(trigger_task))
        .route(&format!("{p}/trigger-task"), post(trigger_task))
        .route(&format!("{p}/tasks/"), get(task_list))
        .route(&format!("{p}/tasks/{{id}}/"), get(task_detail))
        .route(&format!("{p}/schema.json"), get(schema))
        .merge(api::model_routes(p))
        .merge(super::dashboard::routes())
}

/// `GET /api/core/detectors/`: the secret detectors Kubera loaded, and
/// which can verify and revoke what they find.
async fn detectors(State(app): State<App>, identity: Identity) -> ApiResult {
    if !identity.is_authenticated() {
        return Err(ApiError::not_authenticated());
    }
    let scanner = super::services::scanner(&app)
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(Value::Array(scanner.detector_list())).into_response())
}

fn require_staff(identity: &Identity) -> ApiResult<()> {
    if !identity.is_authenticated() {
        Err(ApiError::not_authenticated())
    } else if !identity.is_staff() {
        Err(ApiError::forbidden())
    } else {
        Ok(())
    }
}

/// Parse `{task_name, args, kwargs}` from JSON or a form (where `args` and
/// `kwargs` are JSON text).
fn trigger_body(
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<(String, Vec<Value>, Map<String, Value>)> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let data: Map<String, Value> = if ct.starts_with("application/x-www-form-urlencoded") {
        let mut m = Map::new();
        for (k, v) in serde_urlencoded::from_bytes::<Vec<(String, String)>>(body)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e.to_string()))?
        {
            let v = match k.as_str() {
                "args" | "kwargs" if !v.trim().is_empty() => {
                    serde_json::from_str(&v).map_err(|e| {
                        ApiError::new(
                            StatusCode::BAD_REQUEST,
                            format!("{k}: JSON parse error - {e}"),
                        )
                    })?
                }
                "args" | "kwargs" => continue,
                _ => Value::String(v),
            };
            m.insert(k, v);
        }
        m
    } else if ct.is_empty() || ct.starts_with("application/json") {
        api::json_object(body)?
    } else {
        return Err(ApiError::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            format!("Unsupported media type \"{ct}\" in request."),
        ));
    };
    let field_error = |field: &str, msg: &str| {
        ApiError::validation([(field.to_string(), vec![msg.to_string()])].into())
    };
    let name = match data.get("task_name") {
        Some(Value::String(s)) if !s.is_empty() => s.clone(),
        Some(Value::String(_)) => {
            return Err(field_error("task_name", "This field may not be blank."));
        }
        Some(_) => return Err(field_error("task_name", "Not a valid string.")),
        None => return Err(field_error("task_name", "This field is required.")),
    };
    let args = match data.get("args") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(a)) => a.clone(),
        Some(_) => return Err(field_error("args", "Expected a list of items.")),
    };
    let kwargs = match data.get("kwargs") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(o)) => o.clone(),
        Some(_) => return Err(field_error("kwargs", "Expected a dictionary of items.")),
    };
    Ok((name, args, kwargs))
}

async fn trigger_task(
    State(app): State<App>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    require_staff(&identity)?;
    if !identity.has_perm(RUN_TASK_PERM) {
        return Err(ApiError::forbidden());
    }
    identity.enforce_csrf(&app, &headers)?;
    let (name, args, kwargs) = trigger_body(&headers, &body)?;
    if app.tasks.get(&name).is_none() {
        return Err(ApiError {
            status: StatusCode::BAD_REQUEST,
            body: json!({"error": format!("Task '{name}' is not allowed or does not exist.")}),
        });
    }
    let bound = app
        .tasks
        .bind(&name, &args, &kwargs)
        .map_err(|e| ApiError {
            status: StatusCode::BAD_REQUEST,
            body: json!({"error": e}),
        })?;
    let id = app
        .queue
        .enqueue(&app.tasks.canonical(&name), bound)
        .await
        .map_err(ApiError::internal)?;
    let user = identity
        .user()
        .map(|u| u.username.clone())
        .unwrap_or_default();
    tracing::info!(task = %name, id, user, "task queued from the API");
    Ok(Json(json!({"task_id": id, "status": "Task triggered successfully"})).into_response())
}

async fn task_list(
    State(app): State<App>,
    identity: Identity,
    Query(q): Query<std::collections::HashMap<String, String>>,
) -> ApiResult {
    require_staff(&identity)?;
    let limit = q
        .get("limit")
        .and_then(|v| v.parse().ok())
        .unwrap_or(app.settings.page_size)
        .clamp(1, app.settings.max_page_size);
    let offset = q.get("offset").and_then(|v| v.parse().ok()).unwrap_or(0);
    let (records, total) = app
        .queue
        .recent(offset, limit as usize)
        .await
        .map_err(ApiError::internal)?;
    let tasks: Vec<Value> = app
        .tasks
        .all()
        .map(|t| {
            json!({
                "name": t.name,
                "description": t.description,
                "params": t.params.iter().map(|p| json!({"name": p.name, "default": p.default, "required": p.default.is_none(), "help": p.help})).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({"count": total, "results": records, "tasks": tasks})).into_response())
}

async fn task_detail(
    State(app): State<App>,
    identity: Identity,
    Path(id): Path<String>,
) -> ApiResult {
    require_staff(&identity)?;
    let r = app
        .queue
        .record(&id)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(r).into_response())
}

async fn schema(State(app): State<App>) -> Response {
    Json(openapi(&app)).into_response()
}

/// The OpenAPI schema of `/api/core/`.
pub fn openapi(app: &App) -> Value {
    let mut extra = Map::new();
    extra.insert(
        format!("{PREFIX}/detectors/"),
        json!({"get": {
            "summary": "The secret detectors in use, and which can verify and revoke",
            "tags": ["secret scan results"],
            "responses": {"200": {"description": "[{id, name, platform, severity, verifies, revocable}]"}}
        }}),
    );
    extra.insert(
        format!("{PREFIX}/trigger-task/"),
        json!({"post": {
            "summary": "Queue a background task",
            "tags": ["tasks"],
            "requestBody": {"required": true, "content": {"application/json": {"schema": {
                "type": "object", "required": ["task_name"],
                "properties": {
                    "task_name": {"type": "string", "enum": app.tasks.names()},
                    "args": {"type": "array", "items": {}},
                    "kwargs": {"type": "object"}
                }
            }}}},
            "responses": {
                "200": {"description": "Queued", "content": {"application/json": {"schema": {
                    "type": "object", "properties": {"task_id": {"type": "string"}, "status": {"type": "string"}}
                }}}},
                "400": {"description": "Unknown task or bad arguments"},
                "403": {"description": "Not allowed"}
            }
        }}),
    );
    extra.insert(
        format!("{PREFIX}/tasks/"),
        json!({"get": {"summary": "Recent task results", "tags": ["tasks"],
            "parameters": [{"name": "offset", "in": "query", "schema": {"type": "integer"}},
                           {"name": "limit", "in": "query", "schema": {"type": "integer"}}],
            "responses": {"200": {"description": "Task records"}}}}),
    );
    extra.insert(
        format!("{PREFIX}/tasks/{{id}}/"),
        json!({"get": {"summary": "A task result", "tags": ["tasks"],
            "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}],
            "responses": {"200": {"description": "Task record"}, "404": {"description": "Unknown or expired"}}}}),
    );
    api::openapi::schema(app, PREFIX, extra)
}
