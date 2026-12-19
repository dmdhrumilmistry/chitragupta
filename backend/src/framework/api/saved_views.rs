//! Saved views over the API: `GET/POST <prefix>/views/`,
//! `GET/PATCH/DELETE <prefix>/views/<id>/`. A view's detail also returns
//! the objects it shows now (`?limit=`, default 25, at most 100).

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use serde_json::{Value, json};

use super::{ApiError, ApiResult, json_object, parse_id, require_json, serialize};
use crate::framework::app::App;
use crate::framework::auth::{Identity, User};
use crate::framework::orm::{FindOptions, Objects, query};
use crate::framework::saved_views;

fn user(identity: &Identity) -> ApiResult<&User> {
    identity.user().ok_or_else(ApiError::not_authenticated)
}

fn field_error(field: &str, m: impl Into<String>) -> ApiError {
    ApiError::validation(BTreeMap::from([(field.to_string(), vec![m.into()])]))
}

/// `GET <prefix>/views/`: the caller's views with live counts.
pub async fn list(State(app): State<App>, identity: Identity) -> ApiResult {
    let u = user(&identity)?;
    let views = saved_views::for_user(&app, u, false).await;
    Ok(Json(Value::Array(
        saved_views::with_counts(&app, u, &views).await,
    ))
    .into_response())
}

/// `POST <prefix>/views/` with `{"name", "model", "query", "pinned"}`;
/// `model` is a label (`core.vulnerability`) or an API route
/// (`vulnerabilities`), `query` the admin change list's query string.
pub async fn create(
    State(app): State<App>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let u = user(&identity)?;
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let data = json_object(&body)?;
    let s = |k: &str| {
        data.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let model = s("model");
    let label = app
        .registry
        .by_route(&model)
        .map(|m| m.label.clone())
        .unwrap_or(model);
    let pinned = data.get("pinned").and_then(Value::as_bool).unwrap_or(true);
    let d = saved_views::save(&app, u, &label, &s("name"), &s("query"), pinned)
        .await
        .map_err(|e| {
            let field = if e.starts_with("No model") {
                "model"
            } else if e.starts_with("Invalid filter") {
                "query"
            } else {
                "name"
            };
            field_error(field, e)
        })?;
    let v = saved_views::to_json(&app, u, &d)
        .await
        .ok_or_else(ApiError::not_found)?;
    Ok((StatusCode::CREATED, Json(v)).into_response())
}

/// `GET <prefix>/views/<id>/`: the view and the objects it shows now.
pub async fn retrieve(
    State(app): State<App>,
    Path(id): Path<String>,
    identity: Identity,
    Query(params): Query<Vec<(String, String)>>,
) -> ApiResult {
    let u = user(&identity)?;
    let d = saved_views::get(&app, u, parse_id(&id)?)
        .await
        .ok_or_else(ApiError::not_found)?;
    let mut v = saved_views::to_json(&app, u, &d)
        .await
        .ok_or_else(ApiError::not_found)?;
    let meta = app
        .model(d.get_str("model").unwrap_or(""))
        .map_err(|_| ApiError::not_found())?;
    let q: Vec<(String, String)> =
        url::form_urlencoded::parse(d.get_str("query").unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    let filter = crate::framework::admin::changelist_filter(&app, &meta, &q)
        .await
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, e))?;
    let limit = params
        .iter()
        .find(|(k, _)| k == "limit")
        .and_then(|(_, v)| v.parse::<i64>().ok())
        .unwrap_or(25)
        .clamp(1, 100);
    let sort = q
        .iter()
        .find(|(k, _)| k == "o")
        .map(|(_, o)| query::sort_doc(&meta, &[o.as_str()]))
        .or_else(|| (!meta.ordering.is_empty()).then(|| query::sort_doc(&meta, &meta.ordering)));
    let docs = Objects::new(app.clone(), meta.clone())
        .find(
            filter,
            FindOptions {
                sort,
                limit: Some(limit),
                ..Default::default()
            },
        )
        .await?;
    v["results"] = Value::Array(serialize(&app, &meta, &docs, false).await?);
    v["route"] = json!(meta.api.route);
    Ok(Json(v).into_response())
}

/// `PATCH <prefix>/views/<id>/` with `{"pinned": bool}`.
pub async fn update(
    State(app): State<App>,
    Path(id): Path<String>,
    identity: Identity,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> ApiResult {
    let u = user(&identity)?;
    identity.enforce_csrf(&app, &headers)?;
    require_json(&headers)?;
    let data = json_object(&body)?;
    let oid = parse_id(&id)?;
    let pinned = data
        .get("pinned")
        .and_then(Value::as_bool)
        .ok_or_else(|| field_error("pinned", "Must be true or false."))?;
    if !saved_views::set_pinned(&app, u, oid, pinned).await
        && saved_views::get(&app, u, oid).await.is_none()
    {
        return Err(ApiError::not_found());
    }
    let d = saved_views::get(&app, u, oid)
        .await
        .ok_or_else(ApiError::not_found)?;
    let v = saved_views::to_json(&app, u, &d)
        .await
        .ok_or_else(ApiError::not_found)?;
    Ok(Json(v).into_response())
}

/// `DELETE <prefix>/views/<id>/`
pub async fn destroy(
    State(app): State<App>,
    Path(id): Path<String>,
    identity: Identity,
    headers: HeaderMap,
) -> ApiResult {
    let u = user(&identity)?;
    identity.enforce_csrf(&app, &headers)?;
    if saved_views::delete(&app, u, parse_id(&id)?).await {
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        Err(ApiError::not_found())
    }
}
