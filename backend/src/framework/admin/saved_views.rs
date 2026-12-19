//! Saved views in the admin: save a change list's filters from its page,
//! list, pin and delete them at `/admin/saved_views/`.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect};
use mongodb::bson::oid::ObjectId;
use serde_json::json;

use super::{AdminResult, Ctx, Form, not_found, safe_next};
use crate::framework::app::App;
use crate::framework::saved_views;

pub const PATH: &str = "/admin/saved_views/";

/// `GET /admin/saved_views/`
pub async fn page(State(app): State<App>, headers: HeaderMap) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, PATH).await?;
    let views = saved_views::for_user(&app, &ctx.user, false).await;
    let views = saved_views::with_counts(&app, &ctx.user, &views).await;
    Ok(ctx
        .render(
            "saved_views.html",
            json!({"title": "Saved views", "heading": "Saved views", "views": views,
                   "max": saved_views::MAX_PER_USER}),
        )
        .await)
}

/// `POST /admin/saved_views/`: save the change list the form came from.
pub async fn save(State(app): State<App>, headers: HeaderMap, body: Bytes) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, PATH).await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let model = form.get("model").unwrap_or("");
    let query = form.get("query").unwrap_or("");
    let pinned = form.get("pinned").is_some();
    match saved_views::save(
        &app,
        &ctx.user,
        model,
        form.get("name").unwrap_or(""),
        query,
        pinned,
    )
    .await
    {
        Ok(d) => {
            let name = d.get_str("name").unwrap_or("");
            let note = if pinned {
                " and pinned to the home page"
            } else {
                ""
            };
            ctx.message("success", format!("The view “{name}” was saved{note}."))
                .await;
            let back = app
                .model(model)
                .map(|m| saved_views::list_url(&m, d.get_str("query").unwrap_or("")))
                .unwrap_or_else(|_| PATH.into());
            Ok(Redirect::to(&back).into_response())
        }
        Err(e) => {
            ctx.message("error", e).await;
            let back = app
                .model(model)
                .ok()
                .filter(|m| !m.admin.hidden)
                .map(|m| saved_views::list_url(&m, &saved_views::clean_query(&m, query)))
                .unwrap_or_else(|| PATH.into());
            Ok(Redirect::to(&back).into_response())
        }
    }
}

async fn change(
    app: App,
    headers: HeaderMap,
    id: String,
    body: Bytes,
    op: &'static str,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, PATH).await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let id = ObjectId::parse_str(&id).map_err(|_| not_found())?;
    let view = saved_views::get(&app, &ctx.user, id)
        .await
        .ok_or_else(not_found)?;
    let name = view.get_str("name").unwrap_or("").to_string();
    let msg = match op {
        "delete" => {
            saved_views::delete(&app, &ctx.user, id).await;
            format!("The view “{name}” was deleted.")
        }
        _ => {
            let pin = !view.get_bool("pinned").unwrap_or(false);
            saved_views::set_pinned(&app, &ctx.user, id, pin).await;
            if pin {
                format!("“{name}” is pinned to the home page.")
            } else {
                format!("“{name}” is no longer on the home page.")
            }
        }
    };
    ctx.message("success", msg).await;
    Ok(Redirect::to(&safe_next(form.get("next").or(Some(PATH)))).into_response())
}

/// `POST /admin/saved_views/<id>/delete/`
pub async fn delete(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    change(app, headers, id, body, "delete").await
}

/// `POST /admin/saved_views/<id>/pin/`: pin or unpin.
pub async fn pin(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    change(app, headers, id, body, "pin").await
}
