//! Saved views: a change list's filters, search and ordering kept under a
//! name, per user. Pinned views show on the admin home page with a live
//! count; the API serves them at `/api/views/`.
//!
//! Only the query is stored, never a URL: a view always opens its model's
//! change list, and unknown parameters are dropped when it is saved.

use std::sync::Arc;

use mongodb::bson::{Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::app::{App, AppBuilder};
use super::auth::{USER, User};
use super::orm::meta::{AdminOptions, Field, ModelMeta, OnDelete};
use super::orm::{FindOptions, Objects};

pub const SAVED_VIEW: &str = "framework.savedview";
/// Views one user can keep.
pub const MAX_PER_USER: u64 = 50;
const MAX_NAME: usize = 100;

pub fn install(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("framework", "savedview", "saved view")
            .field(Field::foreign_key("owner", USER, OnDelete::Cascade).read_only())
            .field(Field::char("name", MAX_NAME))
            .field(Field::char("model", 100).read_only())
            .field(Field::text("query").blank().read_only())
            .field(Field::bool("pinned").default(mongodb::bson::Bson::Boolean(true)))
            .field(Field::datetime("created_at").auto_now_add())
            .index(&["owner", "name"])
            .ordering(&["name"])
            .display(|d| d.get_str("name").unwrap_or("").to_string())
            .admin(AdminOptions {
                hidden: true,
                no_add: true,
                ..Default::default()
            }),
    );
}

fn objects(app: &App) -> anyhow::Result<Objects> {
    app.objects(SAVED_VIEW)
}

/// The query parameters a change list understands: filters, search and
/// ordering, re-encoded in a stable form. The page number is dropped.
pub fn clean_query(meta: &ModelMeta, raw: &str) -> String {
    let raw = raw.trim_start_matches('?');
    let mut keep = Vec::new();
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        let allowed = k == "q"
            || k == "o"
            || meta.admin.list_filter.iter().any(|p| {
                k == *p
                    || k.strip_prefix(p)
                        .is_some_and(|rest| matches!(rest, "__in" | "__isnull" | "__range"))
            });
        if allowed && !v.is_empty() {
            keep.push((k.into_owned(), v.into_owned()));
        }
    }
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(keep)
        .finish()
}

pub fn list_url(meta: &ModelMeta, query: &str) -> String {
    let base = format!("/admin/{}/{}/", meta.app_label, meta.model_name);
    if query.is_empty() {
        base
    } else {
        format!("{base}?{query}")
    }
}

fn may_view(user: &User, meta: &ModelMeta) -> bool {
    user.has_perm(&meta.perm("view")) || user.has_perm(&meta.perm("change"))
}

/// Save a view of `model` for `user`; a view of the same name is replaced.
pub async fn save(
    app: &App,
    user: &User,
    model: &str,
    name: &str,
    query: &str,
    pinned: bool,
) -> Result<Document, String> {
    let meta = app
        .model(model)
        .ok()
        .filter(|m| !m.admin.hidden && may_view(user, m))
        .ok_or_else(|| format!("No model named {model}."))?;
    let name = name.trim();
    if name.is_empty() {
        return Err("Give the view a name.".into());
    }
    if name.chars().count() > MAX_NAME {
        return Err(format!("A name can be at most {MAX_NAME} characters."));
    }
    let query = clean_query(&meta, query);
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    super::admin::changelist_filter(app, &meta, &params)
        .await
        .map_err(|e| format!("Invalid filter: {e}"))?;
    let o = objects(app).map_err(|e| e.to_string())?;
    let existing = o
        .find_one(doc! {"owner_id": user.id, "name": name})
        .await
        .map_err(|e| e.to_string())?;
    let set = doc! {"model": &meta.label, "query": &query, "pinned": pinned};
    if let Some(d) = existing {
        let id = d.get_object_id("_id").map_err(|e| e.to_string())?;
        return o
            .update(id, set)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "The view was deleted.".into());
    }
    if o.count(doc! {"owner_id": user.id}).await.unwrap_or(0) >= MAX_PER_USER {
        return Err(format!(
            "You can keep at most {MAX_PER_USER} views; delete one first."
        ));
    }
    let mut d = set;
    d.insert("owner_id", user.id);
    d.insert("name", name);
    o.create(d).await.map_err(|e| e.to_string())
}

/// `user`'s views (pinned only, or all), by name.
pub async fn for_user(app: &App, user: &User, pinned_only: bool) -> Vec<Document> {
    let Ok(o) = objects(app) else { return vec![] };
    let mut filter = doc! {"owner_id": user.id};
    if pinned_only {
        filter.insert("pinned", true);
    }
    o.find(
        filter,
        FindOptions {
            sort: Some(doc! {"name": 1}),
            limit: Some(MAX_PER_USER as i64),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default()
}

/// One of `user`'s views.
pub async fn get(app: &App, user: &User, id: ObjectId) -> Option<Document> {
    objects(app)
        .ok()?
        .find_one(doc! {"_id": id, "owner_id": user.id})
        .await
        .ok()?
}

pub async fn delete(app: &App, user: &User, id: ObjectId) -> bool {
    match objects(app) {
        Ok(o) => o
            .delete_where(doc! {"_id": id, "owner_id": user.id})
            .await
            .is_ok_and(|n| n > 0),
        Err(_) => false,
    }
}

pub async fn set_pinned(app: &App, user: &User, id: ObjectId, pinned: bool) -> bool {
    let Ok(o) = objects(app) else { return false };
    o.update_where(
        doc! {"_id": id, "owner_id": user.id},
        doc! {"pinned": pinned},
    )
    .await
    .is_ok_and(|n| n > 0)
}

/// A view with its model's name, its link and how many objects it shows
/// now; `None` when the user may no longer see the model.
pub async fn to_json(app: &App, user: &User, d: &Document) -> Option<Value> {
    let meta: Arc<ModelMeta> = app.model(d.get_str("model").ok()?).ok()?;
    if !may_view(user, &meta) {
        return None;
    }
    let query = d.get_str("query").unwrap_or("");
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect();
    let count = match super::admin::changelist_filter(app, &meta, &params).await {
        Ok(filter) => Objects::new(app.clone(), meta.clone())
            .count(filter)
            .await
            .ok(),
        Err(_) => None,
    };
    Some(json!({
        "id": d.get_object_id("_id").ok()?.to_hex(),
        "name": d.get_str("name").unwrap_or(""),
        "model": meta.label,
        "model_name": super::admin::capitalize(&meta.verbose_name_plural),
        "query": query,
        "url": list_url(&meta, query),
        "pinned": d.get_bool("pinned").unwrap_or(false),
        "count": count,
    }))
}

/// [`to_json`] of each view.
pub async fn with_counts(app: &App, user: &User, views: &[Document]) -> Vec<Value> {
    let mut out = Vec::new();
    for v in views {
        if let Some(j) = to_json(app, user, v).await {
            out.push(j);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_keep_only_what_a_change_list_reads() {
        let meta = ModelMeta::new("core", "thing", "thing")
            .field(Field::char("state", 20))
            .field(Field::datetime("due_at"))
            .admin(AdminOptions {
                list_filter: vec!["state", "due_at"],
                ..Default::default()
            });
        assert_eq!(
            clean_query(
                &meta,
                "?state=open&p=3&due_at__range=overdue&evil=1&q=aws&o=-due_at&state__in="
            ),
            "state=open&due_at__range=overdue&q=aws&o=-due_at"
        );
        assert_eq!(clean_query(&meta, "state__inx=1&next=//evil.example"), "");
        assert_eq!(list_url(&meta, ""), "/admin/core/thing/");
        assert_eq!(list_url(&meta, "q=a"), "/admin/core/thing/?q=a");
    }
}
