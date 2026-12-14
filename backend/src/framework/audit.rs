//! The audit log (Django's `admin.LogEntry`): who added, changed, deleted
//! or ran an action on what, and when. Entries are written by the admin and
//! the REST API; the admin shows them as an object's history and as recent
//! actions on its home page.

use mongodb::bson::{Bson, Document, doc, oid::ObjectId};

use super::app::{App, AppBuilder};
use super::orm::meta::{AdminOptions, Field, ModelMeta, OnDelete};

pub const LOG_ENTRY: &str = "framework.logentry";

pub const ADD: &str = "add";
pub const CHANGE: &str = "change";
pub const DELETE: &str = "delete";

pub fn install(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("framework", "logentry", "log entry")
            .plural("log entries")
            .field(Field::datetime("action_time").auto_now_add())
            .field(
                Field::foreign_key("user", super::auth::USER, OnDelete::SetNull)
                    .optional()
                    .read_only(),
            )
            .field(Field::char("username", 150).read_only())
            .field(
                Field::char("model", 100)
                    .read_only()
                    .help("The model's label, e.g. core.repo."),
            )
            .field(Field::char("object_id", 24).optional().read_only())
            .field(Field::char("object_repr", 200).blank().read_only())
            .field(
                Field::char("action", 60)
                    .read_only()
                    .help("add, change, delete, or the name of a bulk action."),
            )
            .field(Field::text("message").optional().read_only())
            .ordering(&["-action_time"])
            .index(&["model", "object_id"])
            .index(&["action_time"])
            .display(|d| {
                format!(
                    "{} {} {}",
                    d.get_str("username").unwrap_or(""),
                    d.get_str("action").unwrap_or(""),
                    d.get_str("object_repr").unwrap_or("")
                )
            })
            .admin(AdminOptions {
                list_display: vec![
                    "action_time",
                    "username",
                    "action",
                    "model",
                    "object_repr",
                    "message",
                ],
                search_fields: vec!["username", "object_repr", "message", "object_id"],
                list_filter: vec!["action", "model", "username", "action_time"],
                list_per_page: 100,
                no_add: true,
                ..Default::default()
            }),
    );
}

/// One audit entry. `object` is `(id, repr)` of the object acted on (none
/// for an action on several objects). Failing to write is logged, never
/// raised: the change it records has already happened.
pub async fn record(
    app: &App,
    username: &str,
    model: &ModelMeta,
    object: Option<(ObjectId, String)>,
    action: &str,
    message: impl Into<String>,
) {
    let user_id = match app.objects(super::auth::USER) {
        Ok(users) => users
            .find_one(doc! {"username": username})
            .await
            .ok()
            .flatten()
            .and_then(|u| u.get_object_id("_id").ok()),
        Err(_) => None,
    };
    let (object_id, repr) = match object {
        Some((id, repr)) => (Bson::String(id.to_hex()), repr),
        None => (Bson::Null, String::new()),
    };
    let entry = doc! {
        "user_id": user_id.map_or(Bson::Null, Bson::ObjectId),
        "username": username,
        "model": &model.label,
        "object_id": object_id,
        "object_repr": truncate(&repr, 200),
        "action": action,
        "message": message.into(),
    };
    let res = match app.objects(LOG_ENTRY) {
        Ok(o) => o.create(entry).await.map(|_| ()).map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    if let Err(e) = res {
        tracing::warn!(error = %e, model = %model.label, action, "writing the audit log failed");
    }
}

/// One entry per object for an action on several objects.
pub async fn record_many(
    app: &App,
    username: &str,
    model: &ModelMeta,
    docs: &[Document],
    action: &str,
    message: &str,
) {
    for d in docs {
        if let Ok(id) = d.get_object_id("_id") {
            record(
                app,
                username,
                model,
                Some((id, model.str_of(d))),
                action,
                message,
            )
            .await;
        }
    }
}

/// What a change changed: the names of the fields whose value differs.
/// Values are left out, so secrets never reach the log.
pub fn changed_fields(model: &ModelMeta, before: &Document, set: &Document) -> String {
    let names: Vec<&str> = model
        .fields
        .iter()
        .filter(|f| {
            set.get(f.column)
                .is_some_and(|v| before.get(f.column) != Some(v))
        })
        .filter(|f| !f.auto_now)
        .map(|f| f.verbose_name.as_str())
        .collect();
    if names.is_empty() {
        "No fields changed.".into()
    } else {
        format!("Changed {}.", names.join(", "))
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).collect::<String>() + "…"
    }
}

/// The latest entries: of one object, or (with `object_id` None) of any
/// of `models`.
pub async fn recent(
    app: &App,
    models: &[String],
    object_id: Option<&str>,
    limit: i64,
) -> Vec<Document> {
    let Ok(o) = app.objects(LOG_ENTRY) else {
        return vec![];
    };
    let mut filter = doc! {"model": {"$in": models}};
    if let Some(id) = object_id {
        filter.insert("object_id", id);
    }
    use futures::TryStreamExt;
    match o
        .collection()
        .find(filter)
        .sort(doc! {"action_time": -1, "_id": -1})
        .limit(limit)
        .await
    {
        Ok(c) => c.try_collect().await.unwrap_or_default(),
        Err(_) => vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::orm::meta::Field;

    #[test]
    fn changed_fields_names_fields_not_values() {
        let m = ModelMeta::new("x", "y", "y")
            .field(Field::char("name", 10))
            .field(Field::text("secret").sensitive());
        let before = doc! {"name": "a", "secret": "old"};
        let set = doc! {"name": "a", "secret": "new"};
        let msg = changed_fields(&m, &before, &set);
        assert_eq!(msg, "Changed secret.");
        assert!(!msg.contains("new"));
        assert_eq!(changed_fields(&m, &before, &before), "No fields changed.");
    }
}
