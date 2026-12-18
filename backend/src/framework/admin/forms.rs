//! Admin add/change forms generated from model fields (`ModelForm`).

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::header;
use axum::response::{IntoResponse, Redirect};
use mongodb::bson::{Bson, Document};
use serde_json::{Value, json};

use super::{AdminResult, Ctx, Form, capitalize, change_url, crumbs, list_url, server_error};
use crate::framework::auth::{self, hashers};
use crate::framework::orm::clean::{Mode, clean};
use crate::framework::orm::meta::{Field, FieldKind, ModelMeta};
use crate::framework::orm::value::{Input, display_value, form_value};
use crate::framework::orm::{FindOptions, Objects, OrmError, ValidationErrors};

/// Relations with more targets than this are edited as an id text box.
const MAX_SELECT_OPTIONS: u64 = 500;

async fn widget(ctx: &Ctx, f: &Field, value: &str) -> Value {
    let mut w = json!({"widget": "text", "value": value});
    match &f.kind {
        FieldKind::Bool => {
            w["widget"] = json!("checkbox");
            w["checked"] = json!(matches!(value, "true" | "on" | "True"));
        }
        FieldKind::Text => {
            w["widget"] = json!("textarea");
            w["rows"] = json!(6);
        }
        FieldKind::Json => {
            w["widget"] = json!("textarea");
            w["rows"] = json!(8);
            w["mono"] = json!(true);
        }
        FieldKind::StringList => {
            w["widget"] = json!("textarea");
            w["rows"] = json!(4);
            w["mono"] = json!(true);
        }
        FieldKind::Int => w["widget"] = json!("number"),
        FieldKind::Float => {
            w["widget"] = json!("number");
            w["step"] = json!("any");
        }
        FieldKind::DateTime => {
            w["widget"] = json!("datetime-local");
            w["step"] = json!(1);
        }
        FieldKind::Url { max_length } => {
            w["widget"] = json!("url");
            w["maxlength"] = json!(max_length);
        }
        FieldKind::Email { max_length } => {
            w["widget"] = json!("email");
            w["maxlength"] = json!(max_length);
        }
        FieldKind::Char { max_length } => w["maxlength"] = json!(max_length),
        FieldKind::ForeignKey { to, .. } => {
            let target = ctx.app.registry.get(to).unwrap().clone();
            let objects = Objects::new(ctx.app.clone(), target.clone());
            if objects.count(Document::new()).await.unwrap_or(u64::MAX) <= MAX_SELECT_OPTIONS {
                let docs = objects
                    .find(Document::new(), FindOptions::default())
                    .await
                    .unwrap_or_default();
                let mut options =
                    vec![json!({"value": "", "label": "---------", "selected": value.is_empty()})];
                for d in docs {
                    let id = d
                        .get_object_id("_id")
                        .map(|o| o.to_hex())
                        .unwrap_or_default();
                    options.push(
                        json!({"label": target.str_of(&d), "selected": id == value, "value": id}),
                    );
                }
                w["widget"] = json!("select");
                w["options"] = json!(options);
            } else {
                w["maxlength"] = json!(24);
            }
        }
        FieldKind::ObjectId | FieldKind::IpAddr => {}
    }
    if let (Some(choices), false) = (f.choices, f.is_fk()) {
        let mut options = Vec::new();
        if f.blank || f.null || f.default.is_none() {
            options.push(json!({"value": "", "label": "---------", "selected": value.is_empty()}));
        }
        for (v, l) in choices {
            options.push(json!({"value": v, "label": l, "selected": *v == value}));
        }
        w["widget"] = json!("select");
        w["options"] = json!(options);
    }
    w
}

async fn readonly_display(ctx: &Ctx, f: &Field, v: &Bson) -> (String, Option<String>) {
    if let (FieldKind::ForeignKey { to, .. }, Bson::ObjectId(id)) = (&f.kind, v) {
        let target = ctx.app.registry.get(to).unwrap().clone();
        if let Ok(Some(d)) = Objects::new(ctx.app.clone(), target.clone()).get(*id).await {
            return (target.str_of(&d), Some(change_url(&target, id)));
        }
    }
    let mut s = display_value(f, v);
    if f.sensitive && !ctx.user.is_superuser {
        s = crate::framework::api::redact(&s);
    }
    let link =
        (matches!(f.kind, FieldKind::Url { .. }) && super::is_web_url(&s)).then(|| s.clone());
    (s, link)
}

fn is_user(meta: &ModelMeta) -> bool {
    meta.label == auth::USER
}
fn is_token(meta: &ModelMeta) -> bool {
    meta.label == auth::TOKEN
}

/// Render the add (no `existing`) or change form.
pub async fn render_form(
    ctx: &Ctx,
    meta: &Arc<ModelMeta>,
    existing: Option<&Document>,
    submitted: Option<&Form>,
    errors: &ValidationErrors,
) -> AdminResult {
    let can_change = match existing {
        Some(_) => ctx.can(meta, "change"),
        None => ctx.can(meta, "add"),
    };
    let mut fields = Vec::new();
    if existing.is_none() && is_user(meta) {
        // UserCreationForm: username and password twice.
        for (name, label, widget) in [
            ("username", "Username", "text"),
            ("password1", "Password", "password"),
            ("password2", "Password confirmation", "password"),
        ] {
            fields.push(json!({
                "name": name, "label": label, "widget": widget, "required": true,
                "value": if widget == "text" { submitted.and_then(|f| f.get(name)).unwrap_or("") } else { "" },
                "errors": errors.get(name).cloned().unwrap_or_default(),
                "help": if name == "password1" { "At least 8 characters, not entirely numeric, not too common." } else { "" },
            }));
        }
    } else {
        for f in &meta.fields {
            if f.column == "_id" || (existing.is_none() && !f.editable) {
                continue;
            }
            if f.hidden {
                // The password hash: shown as a summary with a change link.
                if let (true, Some(d), "password") = (is_user(meta), existing, f.name) {
                    let hash = d.get_str("password").unwrap_or("");
                    let summary = if !hashers::is_usable(hash) {
                        "No password set.".to_string()
                    } else {
                        format!("algorithm: {}", hash.split('$').next().unwrap_or("unknown"))
                    };
                    fields.push(json!({
                        "name": "password", "label": "Password", "readonly": true,
                        "display": format!("{summary} — change it with this form"),
                        "link": format!("/admin/auth/user/{}/password/", d.get_object_id("_id").unwrap().to_hex()),
                        "errors": [],
                    }));
                }
                continue;
            }
            let label = capitalize(&f.verbose_name);
            // Secrets stay masked for everyone but superusers.
            let masked = f.sensitive && existing.is_some() && !ctx.user.is_superuser;
            if !f.editable || !can_change || masked {
                let v = existing
                    .and_then(|d| d.get(f.column))
                    .cloned()
                    .unwrap_or(Bson::Null);
                let (display, link) = readonly_display(ctx, f, &v).await;
                fields.push(
                    json!({"name": f.name, "label": label, "readonly": true, "display": display,
                                   "link": link, "help": f.help_text, "errors": []}),
                );
                continue;
            }
            let value = match (submitted, existing) {
                (Some(form), _) if matches!(f.kind, FieldKind::Bool) => {
                    if form.has(f.name) {
                        "true".into()
                    } else {
                        "false".into()
                    }
                }
                (Some(form), _) => form.get(f.name).unwrap_or("").to_string(),
                (None, Some(d)) => form_value(f, d.get(f.column)),
                (None, None) => form_value(f, f.default.as_ref().map(|d| d()).as_ref()),
            };
            let mut row = widget(ctx, f, &value).await;
            let o = row.as_object_mut().unwrap();
            o.insert("name".into(), json!(f.name));
            o.insert("label".into(), json!(label));
            o.insert("required".into(), json!(f.required()));
            o.insert("help".into(), json!(f.help_text));
            o.insert(
                "errors".into(),
                json!(errors.get(f.name).cloned().unwrap_or_default()),
            );
            fields.push(row);
        }
    }
    let (heading, crumb, tools, delete_url) = match existing {
        Some(d) => {
            let id = d.get_object_id("_id").unwrap();
            let name = meta.str_of(d);
            let verb = if can_change { "Change" } else { "View" };
            let delete = ctx
                .can(meta, "delete")
                .then(|| format!("{}{}/delete/", list_url(meta), id.to_hex()));
            let mut tools = Vec::new();
            if meta.label == auth::USER && can_change && super::users::may_manage(&ctx.user, d) {
                tools.push(json!({"label": "Permissions", "url": format!("{}{}/permissions/", list_url(meta), id.to_hex())}));
                tools.push(json!({"label": "Change password", "url": format!("{}{}/password/", list_url(meta), id.to_hex())}));
            }
            if let Some(links) = meta.admin.links {
                for (label, url) in links(d) {
                    tools.push(json!({"label": label, "url": url}));
                }
            }
            tools.push(json!({"label": "History", "url": format!("{}{}/history/", list_url(meta), id.to_hex())}));
            (format!("{verb} {}", meta.verbose_name), name, tools, delete)
        }
        None => (
            format!("Add {}", meta.verbose_name),
            format!("Add {}", meta.verbose_name),
            vec![],
            None,
        ),
    };
    // Notes on the object, newest last, with a form to add one.
    let notes = match existing {
        Some(d) if meta.admin.notes => {
            let id = d.get_object_id("_id").unwrap();
            let base = format!("{}{}/notes/", list_url(meta), id.to_hex());
            let list: Vec<Value> = crate::framework::notes::for_object(&ctx.app, meta, id)
                .await
                .iter()
                .map(|n| {
                    let mut v = crate::framework::notes::to_json(n);
                    if crate::framework::notes::may_delete(&ctx.user, n) {
                        v["delete_url"] =
                            json!(format!("{base}{}/delete/", v["id"].as_str().unwrap_or("")));
                    }
                    v
                })
                .collect();
            json!({"list": list, "url": base, "can_add": ctx.can(meta, "change"),
                   "max": crate::framework::notes::MAX_LEN})
        }
        _ => Value::Null,
    };
    let mut res = ctx
        .render(
            "change_form.html",
            json!({
                "notes": notes,
                "title": heading, "heading": heading,
                "breadcrumbs": crumbs(meta, Some(&crumb)),
                "fields": fields,
                "errors": errors.keys().collect::<Vec<_>>(),
                "non_field_errors": errors.get("non_field_errors").cloned().unwrap_or_default(),
                "can_save": can_change,
                "show_save_and_add": ctx.can(meta, "add") && !meta.admin.no_add && !is_token(meta),
                "delete_url": delete_url,
                "object_tools": tools,
            }),
        )
        .await;
    if !errors.is_empty() {
        // Still a 200, as Django renders invalid forms.
        res.headers_mut()
            .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    }
    Ok(res)
}

/// The submitted values; `skip_sensitive` leaves secrets out (they were
/// shown masked, so the form does not carry them).
fn form_inputs<'a>(
    meta: &ModelMeta,
    form: &'a Form,
    skip_sensitive: bool,
) -> BTreeMap<String, Input<'a>> {
    let mut inputs = BTreeMap::new();
    for f in meta
        .fields
        .iter()
        .filter(|f| f.editable && !f.hidden && !(skip_sensitive && f.sensitive))
    {
        let v = match f.kind {
            FieldKind::Bool => {
                if form.has(f.name) {
                    "on"
                } else {
                    ""
                }
            }
            _ => form.get(f.name).unwrap_or(""),
        };
        inputs.insert(f.name.to_string(), Input::Form(v));
    }
    inputs
}

async fn add_user(ctx: &Ctx, meta: &Arc<ModelMeta>, form: &Form) -> AdminResult {
    let username = form.get("username").unwrap_or("").trim();
    let mut errors = ValidationErrors::new();
    let fake = auth::User {
        id: Default::default(),
        username: username.into(),
        password: String::new(),
        email: String::new(),
        first_name: String::new(),
        last_name: String::new(),
        is_staff: false,
        is_superuser: false,
        is_active: true,
        last_login: None,
        date_joined: None,
        permissions: vec![],
        otp_enabled: false,
    };
    for (k, v) in super::check_new_password(form, &fake).errors {
        errors.insert(k.to_string(), v);
    }
    if username.is_empty() {
        errors
            .entry("username".into())
            .or_default()
            .push("This field is required.".into());
    }
    if errors.is_empty() {
        match auth::create_user(&ctx.app, username, "", form.get("password1"), false).await {
            Ok(u) => {
                ctx.message(
                    "success",
                    format!(
                        "The user “{}” was added successfully. You may edit it again below.",
                        u.username
                    ),
                )
                .await;
                return Ok(Redirect::to(&change_url(meta, &u.id)).into_response());
            }
            Err(auth::CreateUserError::Invalid(m)) => {
                errors.entry("username".into()).or_default().push(m);
            }
            Err(auth::CreateUserError::Orm(e)) => return Err(server_error(e)),
        }
    }
    render_form(ctx, meta, None, Some(form), &errors).await
}

async fn add_token(ctx: &Ctx, meta: &Arc<ModelMeta>, form: &Form) -> AdminResult {
    let inputs = form_inputs(meta, form, false);
    let set = match clean(&ctx.app, meta, &inputs, Mode::Create).await {
        Ok(s) => s,
        Err(errors) => return render_form(ctx, meta, None, Some(form), &errors).await,
    };
    let user_id = set.get_object_id("user_id").map_err(server_error)?;
    // Only superusers may mint tokens for someone else.
    if user_id != ctx.user.id && !ctx.user.is_superuser {
        let mut errors = ValidationErrors::new();
        errors.insert(
            "user".into(),
            vec!["You can only create tokens for yourself.".into()],
        );
        return render_form(ctx, meta, None, Some(form), &errors).await;
    }
    let name = set.get_str("name").unwrap_or("token");
    let expires_at = set.get_datetime("expires_at").ok().copied();
    if expires_at.is_some_and(|e| e <= mongodb::bson::DateTime::now()) {
        let mut errors = ValidationErrors::new();
        errors.insert(
            "expires_at".into(),
            vec!["Choose a time in the future.".into()],
        );
        return render_form(ctx, meta, None, Some(form), &errors).await;
    }
    let expiry = expires_at.map_or(auth::Expiry::Default, auth::Expiry::At);
    let key = auth::create_token_until(&ctx.app, user_id, name, expiry)
        .await
        .map_err(server_error)?;
    let expires_at = expires_at.or_else(|| auth::default_token_expiry(&ctx.app));
    let until = match expires_at {
        Some(e) => format!(
            " It works until {}.",
            e.to_chrono().format("%Y-%m-%d %H:%M UTC")
        ),
        None => " It does not expire.".into(),
    };
    Ok(ctx
        .render(
            "notice.html",
            json!({
                "title": "API token created", "heading": "API token created",
                "breadcrumbs": crumbs(meta, Some("Created")),
                "text": format!("The API token “{name}” was created.{until} Send it as `Authorization: Token <key>`."),
                "secret": key,
                "links": [{"label": "Back to API tokens", "url": list_url(meta)}],
            }),
        )
        .await)
}

/// Validate and save the add (no `existing`) or change form.
pub async fn save(
    ctx: &Ctx,
    meta: &Arc<ModelMeta>,
    existing: Option<&Document>,
    form: &Form,
) -> AdminResult {
    if existing.is_none() && is_user(meta) {
        return add_user(ctx, meta, form).await;
    }
    if existing.is_none() && is_token(meta) {
        return add_token(ctx, meta, form).await;
    }
    let masked =
        existing.is_some() && !ctx.user.is_superuser && meta.fields.iter().any(|f| f.sensitive);
    let inputs = form_inputs(meta, form, masked);
    let mode = match existing {
        Some(d) => Mode::Update {
            existing: d,
            // Every other editable field is submitted; secrets keep their value.
            partial: masked,
        },
        None => Mode::Create,
    };
    let set = match clean(&ctx.app, meta, &inputs, mode).await {
        Ok(s) => s,
        Err(errors) => return render_form(ctx, meta, existing, Some(form), &errors).await,
    };
    if let Some(d) = existing {
        let mut problems = Vec::new();
        if is_user(meta) {
            if !super::users::may_manage(&ctx.user, d) {
                return Err(super::forbidden());
            }
            problems = super::users::check_change(&ctx.user, d, &set);
        }
        // A token belongs to the user it was made for, for good.
        if is_token(meta)
            && set
                .get("user_id")
                .is_some_and(|u| Some(u) != d.get("user_id"))
        {
            problems.push("The user of an API token cannot be changed.".into());
        }
        if !problems.is_empty() {
            let mut errors = ValidationErrors::new();
            errors.insert("non_field_errors".into(), problems);
            return render_form(ctx, meta, existing, Some(form), &errors).await;
        }
    }
    let objects = Objects::new(ctx.app.clone(), meta.clone());
    let set_for_log = set.clone();
    let saved = match existing {
        Some(d) => objects
            .update(d.get_object_id("_id").unwrap(), set)
            .await
            .map(|o| o.unwrap_or_else(|| d.clone())),
        None => objects.create(set).await,
    };
    let saved = match saved {
        Ok(d) => d,
        Err(OrmError::Integrity(m)) => {
            let mut errors = ValidationErrors::new();
            errors.insert(
                "non_field_errors".into(),
                vec![format!("Integrity error: {m}")],
            );
            return render_form(ctx, meta, existing, Some(form), &errors).await;
        }
        Err(e) => return Err(server_error(e)),
    };
    let id = saved.get_object_id("_id").unwrap();
    let name = meta.str_of(&saved);
    let (action, note) = match existing {
        Some(d) => (
            crate::framework::audit::CHANGE,
            crate::framework::audit::changed_fields(meta, d, &set_for_log),
        ),
        None => (crate::framework::audit::ADD, "Added.".to_string()),
    };
    crate::framework::audit::record(
        &ctx.app,
        &ctx.user.username,
        meta,
        Some((id, name.clone())),
        action,
        note,
    )
    .await;
    let verb = if existing.is_some() {
        "changed"
    } else {
        "added"
    };
    let (msg, to) = if form.has("_continue") {
        (
            format!(
                "The {} “{name}” was {verb} successfully. You may edit it again below.",
                meta.verbose_name
            ),
            change_url(meta, &id),
        )
    } else if form.has("_addanother") {
        (
            format!(
                "The {} “{name}” was {verb} successfully. You may add another {} below.",
                meta.verbose_name, meta.verbose_name
            ),
            format!("{}add/", list_url(meta)),
        )
    } else {
        (
            format!(
                "The {} “{name}” was {verb} successfully.",
                meta.verbose_name
            ),
            list_url(meta),
        )
    };
    ctx.message("success", msg).await;
    Ok(Redirect::to(&to).into_response())
}
