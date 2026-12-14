//! Managing users: who may change whom, and the permissions page
//! (`/admin/auth/user/<id>/permissions/`): status flags, role presets and a
//! permission grid per model.
//!
//! Rules, wherever a user is changed:
//! - only a superuser changes a superuser, or makes someone one;
//! - nobody grants a permission they do not hold themselves;
//! - nobody takes away their own active, staff or superuser status.

use std::collections::{BTreeMap, BTreeSet};

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect};
use mongodb::bson::{Bson, Document, doc};
use serde_json::{Value, json};

use super::{
    AdminResult, Ctx, Form, RUN_TASK_PERM, crumbs, forbidden, load_object, model_or_404, not_found,
    server_error,
};
use crate::framework::App;
use crate::framework::auth::{self, User};
use crate::framework::orm::Objects;

/// Whether `actor` may change `target` at all.
pub(super) fn may_manage(actor: &User, target: &Document) -> bool {
    actor.is_superuser || !target.get_bool("is_superuser").unwrap_or(false)
}

/// Whether `actor` may hand out `perm`.
pub(super) fn grantable(actor: &User, perm: &str) -> bool {
    // `has_perm("core.*")` holds only with the wildcard itself.
    actor.has_perm(perm)
}

fn perms_of(d: &Document) -> BTreeSet<String> {
    d.get_array("permissions")
        .map(|a| {
            a.iter()
                .filter_map(|b| b.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Problems with changing `target` into `new` (the fields being written).
pub(super) fn check_change(actor: &User, target: &Document, new: &Document) -> Vec<String> {
    let mut problems = Vec::new();
    let flag = |d: &Document, k: &str| d.get_bool(k).unwrap_or(false);
    if !may_manage(actor, target) {
        problems.push("Only a superuser can change a superuser.".into());
        return problems;
    }
    if !actor.is_superuser && new.get_bool("is_superuser") == Ok(true) {
        problems.push("Only a superuser can make someone a superuser.".into());
    }
    let is_self = target.get_object_id("_id").ok() == Some(actor.id);
    if is_self {
        for (k, what) in [
            ("is_active", "active"),
            ("is_staff", "staff"),
            ("is_superuser", "superuser"),
        ] {
            if flag(target, k) && new.get_bool(k) == Ok(false) {
                problems.push(format!("You cannot remove your own {what} status."));
            }
        }
    }
    if new.contains_key("permissions") {
        let old = perms_of(target);
        let added: Vec<String> = perms_of(new)
            .difference(&old)
            .filter(|p| !grantable(actor, p))
            .cloned()
            .collect();
        if !added.is_empty() {
            problems.push(format!(
                "You cannot grant permissions you do not have: {}.",
                added.join(", ")
            ));
        }
    }
    problems
}

/// One row of the permission grid.
fn grid(app: &App, held: &BTreeSet<String>, actor: &User) -> Vec<Value> {
    let mut apps: BTreeMap<&str, Vec<Value>> = BTreeMap::new();
    for m in app.registry.all() {
        let cell = |perm: String| {
            json!({
                "perm": &perm,
                "checked": held.contains(&perm),
                "locked": !grantable(actor, &perm) && !held.contains(&perm),
            })
        };
        let actions: Vec<Value> = ["view", "add", "change", "delete"]
            .iter()
            .map(|a| cell(m.perm(a)))
            .collect();
        let extra: Vec<Value> = m
            .extra_permissions
            .iter()
            .map(|(c, label)| {
                let mut v = cell(format!("{}.{c}", m.app_label));
                v["label"] = json!(label);
                v
            })
            .collect();
        apps.entry(m.app_label).or_default().push(json!({
            "name": super::capitalize(&m.verbose_name_plural),
            "actions": actions,
            "extra": extra,
        }));
    }
    apps.into_iter()
        .map(|(label, models)| {
            let all = format!("{label}.*");
            json!({
                "label": label,
                "name": super::app_name(label),
                "all": {"perm": &all, "checked": held.contains(&all), "locked": !grantable(actor, &all) && !held.contains(&all)},
                "models": models,
            })
        })
        .collect()
}

fn page_url(id: &str) -> String {
    format!("/admin/auth/user/{id}/permissions/")
}

async fn load_user(
    app: &App,
    a: &str,
    m: &str,
    id: &str,
) -> Result<
    (
        std::sync::Arc<crate::framework::orm::meta::ModelMeta>,
        Document,
    ),
    axum::response::Response,
> {
    if (a, m) != ("auth", "user") {
        return Err(not_found());
    }
    let meta = model_or_404(app, a, m)?;
    let d = load_object(app, &meta, id).await?;
    Ok((meta, d))
}

pub(super) async fn permissions_form(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, &page_url(&id)).await?;
    let (meta, d) = load_user(&app, &a, &m, &id).await?;
    if !ctx.can(&meta, "change") || !may_manage(&ctx.user, &d) {
        return Err(forbidden());
    }
    render(&ctx, &meta, &d, &[]).await
}

async fn render(
    ctx: &Ctx,
    meta: &crate::framework::orm::meta::ModelMeta,
    d: &Document,
    errors: &[String],
) -> AdminResult {
    let app = &ctx.app;
    let held = perms_of(d);
    let known: BTreeSet<String> = app
        .registry
        .all()
        .flat_map(|m| m.all_permissions().into_iter().map(|(p, _)| p))
        .chain(app.registry.all().map(|m| format!("{}.*", m.app_label)))
        .chain([RUN_TASK_PERM.to_string()])
        .collect();
    let other: Vec<&String> = held.iter().filter(|p| !known.contains(*p)).collect();
    let current_role = app.roles.iter().find(|r| {
        let set: BTreeSet<String> = r.permissions.iter().map(|p| p.to_string()).collect();
        set == held
    });
    let roles: Vec<Value> = app
        .roles
        .iter()
        .map(|r| {
            json!({
                "name": r.name,
                "description": r.description,
                "permissions": r.permissions,
                "current": current_role.is_some_and(|c| c.name == r.name),
                "allowed": r.permissions.iter().all(|p| grantable(&ctx.user, p) || held.contains(*p)),
            })
        })
        .collect();
    let id = d.get_object_id("_id").map_err(server_error)?;
    let username = d.get_str("username").unwrap_or_default();
    let tokens = Objects::new(
        app.clone(),
        app.registry
            .get(auth::TOKEN)
            .cloned()
            .ok_or_else(not_found)?,
    )
    .count(doc! {"user_id": id})
    .await
    .unwrap_or(0);
    let is_self = id == ctx.user.id;
    let date = |k: &str| {
        d.get_datetime(k)
            .ok()
            .map(|t| t.to_chrono().format("%Y-%m-%d %H:%M UTC").to_string())
    };
    Ok(ctx
        .render(
            "user_permissions.html",
            json!({
                "title": format!("Permissions: {username}"),
                "heading": format!("Permissions of {username}"),
                "breadcrumbs": crumbs(meta, Some(&format!("{username}: permissions"))),
                "errors": errors,
                "target": {
                    "id": id.to_hex(),
                    "username": username,
                    "email": d.get_str("email").unwrap_or_default(),
                    "is_active": d.get_bool("is_active").unwrap_or(true),
                    "is_staff": d.get_bool("is_staff").unwrap_or(false),
                    "is_superuser": d.get_bool("is_superuser").unwrap_or(false),
                    "last_login": date("last_login"),
                    "date_joined": date("date_joined"),
                    "tokens": tokens,
                    "change_url": format!("/admin/auth/user/{}/change/", id.to_hex()),
                    "password_url": format!("/admin/auth/user/{}/password/", id.to_hex()),
                    "tokens_url": format!("/admin/framework/apitoken/?user={}", id.to_hex()),
                },
                "is_self": is_self,
                "can_superuser": ctx.user.is_superuser,
                "apps": grid(app, &held, &ctx.user),
                "special": [{
                    "perm": RUN_TASK_PERM,
                    "label": "Queue background tasks (scans, imports, syncs)",
                    "checked": held.contains(RUN_TASK_PERM),
                    "locked": !grantable(&ctx.user, RUN_TASK_PERM) && !held.contains(RUN_TASK_PERM),
                }],
                "other": other,
                "roles": roles,
                "current_role": current_role.map(|r| r.name),
                "action_url": page_url(&id.to_hex()),
            }),
        )
        .await)
}

pub(super) async fn permissions_save(
    State(app): State<App>,
    Path((a, m, id)): Path<(String, String, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, &page_url(&id)).await?;
    let (meta, d) = load_user(&app, &a, &m, &id).await?;
    if !ctx.can(&meta, "change") || !may_manage(&ctx.user, &d) {
        return Err(forbidden());
    }
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let mut perms: BTreeSet<String> = match form.get("role").filter(|r| !r.is_empty()) {
        Some(name) => match app.roles.iter().find(|r| r.name == name) {
            Some(r) => r.permissions.iter().map(|p| p.to_string()).collect(),
            None => return render(&ctx, &meta, &d, &[format!("Unknown role “{name}”.")]).await,
        },
        None => form
            .get_all("perm")
            .into_iter()
            .map(str::to_string)
            .collect(),
    };
    // Codenames the grid does not show are kept as they were.
    perms.extend(
        form.get_all("other")
            .into_iter()
            .map(str::to_string)
            .filter(|p| perms_of(&d).contains(p)),
    );
    let flag = |k: &str| form.get(k).is_some_and(|v| v == "on" || v == "true");
    let mut set = doc! {
        "permissions": perms.iter().map(|p| Bson::String(p.clone())).collect::<Vec<_>>(),
        "is_active": flag("is_active"),
        // A role is meant for the admin site: it needs staff status.
        "is_staff": flag("is_staff") || form.get("role").is_some_and(|r| !r.is_empty()),
    };
    if ctx.user.is_superuser {
        set.insert("is_superuser", flag("is_superuser"));
    }
    let problems = check_change(&ctx.user, &d, &set);
    if !problems.is_empty() {
        return render(&ctx, &meta, &d, &problems).await;
    }
    let oid = d.get_object_id("_id").map_err(server_error)?;
    let note = permission_change(&d, &set, form.get("role").unwrap_or_default());
    Objects::new(app.clone(), meta.clone())
        .update(oid, set)
        .await
        .map_err(server_error)?;
    crate::framework::audit::record(
        &app,
        &ctx.user.username,
        &meta,
        Some((oid, d.get_str("username").unwrap_or_default().to_string())),
        "permissions",
        note,
    )
    .await;
    ctx.message(
        "success",
        format!(
            "The permissions of “{}” were saved.",
            d.get_str("username").unwrap_or_default()
        ),
    )
    .await;
    Ok(Redirect::to(&page_url(&id)).into_response())
}

/// What a permissions save changed, for the audit log.
fn permission_change(before: &Document, set: &Document, role: &str) -> String {
    let list = |d: &Document| -> BTreeSet<String> {
        d.get_array("permissions")
            .map(|a| {
                a.iter()
                    .filter_map(|b| b.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let (old, new) = (list(before), list(set));
    let mut parts = Vec::new();
    if !role.is_empty() {
        parts.push(format!("Role {role}."));
    }
    let added: Vec<_> = new.difference(&old).cloned().collect();
    let removed: Vec<_> = old.difference(&new).cloned().collect();
    if !added.is_empty() {
        parts.push(format!("Granted {}.", added.join(", ")));
    }
    if !removed.is_empty() {
        parts.push(format!("Revoked {}.", removed.join(", ")));
    }
    for flag in ["is_active", "is_staff", "is_superuser"] {
        if let Ok(v) = set.get_bool(flag)
            && before.get_bool(flag).unwrap_or(false) != v
        {
            parts.push(format!("{flag} set to {v}."));
        }
    }
    if parts.is_empty() {
        "No changes.".into()
    } else {
        parts.join(" ")
    }
}
