//! Adding and deleting notes from an object's admin page.

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect};
use mongodb::bson::oid::ObjectId;

use super::{AdminResult, Ctx, Form, change_url, forbidden, load_object, model_or_404, not_found};
use crate::framework::app::App;
use crate::framework::notes;

fn back(meta: &crate::framework::orm::meta::ModelMeta, id: &ObjectId) -> axum::response::Response {
    Redirect::to(&format!("{}#notes", change_url(meta, id))).into_response()
}

/// `POST /admin/<app>/<model>/<id>/notes/`
pub async fn add(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let path = format!("/admin/{a}/{m}/{id}/change/");
    let ctx = Ctx::staff(&app, &headers, &path).await?;
    let meta = model_or_404(&app, &a, &m)?;
    if !meta.admin.notes {
        return Err(not_found());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    if !ctx.can(&meta, "change") {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    let oid = d.get_object_id("_id").map_err(|_| not_found())?;
    match notes::add(&app, &meta, &d, &ctx.user, form.get("text").unwrap_or("")).await {
        Ok(_) => ctx.message("success", "The note was added.").await,
        Err(e) => ctx.message("error", e).await,
    }
    Ok(back(&meta, &oid))
}

/// `POST /admin/<app>/<model>/<id>/notes/<note>/delete/`
pub async fn delete(
    State(app): State<App>,
    Path((a, m, id, note)): Path<(String, String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let path = format!("/admin/{a}/{m}/{id}/change/");
    let ctx = Ctx::staff(&app, &headers, &path).await?;
    let meta = model_or_404(&app, &a, &m)?;
    if !meta.admin.notes {
        return Err(not_found());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    if !ctx.can(&meta, "change") {
        return Err(forbidden());
    }
    let d = load_object(&app, &meta, &id).await?;
    let oid = d.get_object_id("_id").map_err(|_| not_found())?;
    let note = ObjectId::parse_str(&note).map_err(|_| not_found())?;
    match notes::delete(&app, &meta, oid, note, &ctx.user).await {
        Ok(()) => ctx.message("success", "The note was deleted.").await,
        Err(e) => ctx.message("error", e).await,
    }
    Ok(back(&meta, &oid))
}
