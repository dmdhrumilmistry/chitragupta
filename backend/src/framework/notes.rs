//! Notes on objects (in the spirit of `django.contrib.comments`): a short
//! running discussion on a finding, such as why it is a false positive or
//! who was asked to rotate it. Models opt in with `AdminOptions::notes`;
//! their admin pages show the notes and the API serves them at
//! `/api/<prefix>/<route>/<id>/notes/`.
//!
//! Notes cannot be edited, so they stay a faithful record; their author (or
//! a superuser) can delete one. Adding a note needs the permission to change
//! the object; reading needs the permission to see it.

use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use serde_json::{Value, json};

use super::app::{App, AppBuilder};
use super::audit;
use super::auth::{USER, User};
use super::orm::meta::{AdminOptions, Field, ModelMeta, OnDelete};
use super::orm::{FindOptions, Objects};
use super::signals::{Event, Signal};

pub const NOTE: &str = "framework.note";
/// Longest note, in characters.
pub const MAX_LEN: usize = 5000;

pub fn install(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("framework", "note", "note")
            .field(
                Field::char("model", 100)
                    .read_only()
                    .help("The model of the object, e.g. core.secretscanresult."),
            )
            .field(Field::char("object_id", 24).read_only())
            .field(
                Field::char("object_repr", 200)
                    .blank()
                    .read_only()
                    .verbose("object"),
            )
            .field(
                Field::foreign_key("author", USER, OnDelete::SetNull)
                    .optional()
                    .read_only(),
            )
            .field(Field::char("author_name", 150).read_only().verbose("by"))
            .field(Field::text("text").read_only())
            .field(Field::datetime("created_at").auto_now_add())
            .index(&["model", "object_id"])
            .index(&["created_at"])
            .ordering(&["-created_at"])
            .display(|d| {
                let text = d.get_str("text").unwrap_or("");
                let short: String = text.chars().take(60).collect();
                format!(
                    "{}: {short}{}",
                    d.get_str("author_name").unwrap_or(""),
                    if text.chars().count() > 60 { "…" } else { "" }
                )
            })
            .admin(AdminOptions {
                list_display: vec!["created_at", "author_name", "object_repr", "model", "text"],
                search_fields: vec!["text", "author_name", "object_repr"],
                list_filter: vec!["model", "author", "created_at"],
                list_per_page: 100,
                no_add: true,
                ..Default::default()
            }),
    );
}

/// Delete the notes of deleted objects. Call once every model is registered.
pub fn connect(b: &mut AppBuilder) {
    let labels: Vec<String> = b
        .registry
        .all()
        .filter(|m| m.admin.notes)
        .map(|m| m.label.clone())
        .collect();
    for label in labels {
        b.signals.connect(
            Signal::PostDelete,
            &label,
            |app: App, ev: Event| async move {
                if let Ok(id) = ev.doc.get_object_id("_id") {
                    app.objects(NOTE)?
                        .delete_where(doc! {"model": &ev.model, "object_id": id.to_hex()})
                        .await?;
                }
                Ok(())
            },
        );
    }
}

fn objects(app: &App) -> anyhow::Result<Objects> {
    app.objects(NOTE)
}

/// The notes on an object, oldest first.
pub async fn for_object(app: &App, model: &ModelMeta, id: ObjectId) -> Vec<Document> {
    let Ok(o) = objects(app) else { return vec![] };
    o.find(
        doc! {"model": &model.label, "object_id": id.to_hex()},
        FindOptions {
            sort: Some(doc! {"created_at": 1, "_id": 1}),
            limit: Some(500),
            ..Default::default()
        },
    )
    .await
    .unwrap_or_default()
}

/// Add a note by `user` on `object`; the error says what is wrong with it.
pub async fn add(
    app: &App,
    model: &ModelMeta,
    object: &Document,
    user: &User,
    text: &str,
) -> Result<Document, String> {
    let text = text.trim().replace("\r\n", "\n");
    if text.is_empty() {
        return Err("Write something first.".into());
    }
    if text.chars().count() > MAX_LEN {
        return Err(format!("A note can be at most {MAX_LEN} characters."));
    }
    let id = object
        .get_object_id("_id")
        .map_err(|_| "This object has no id.".to_string())?;
    let repr: String = model.str_of(object).chars().take(200).collect();
    let d = objects(app)
        .map_err(|e| e.to_string())?
        .create(doc! {
            "model": &model.label,
            "object_id": id.to_hex(),
            "object_repr": &repr,
            "author_id": user.id,
            "author_name": &user.username,
            "text": &text,
        })
        .await
        .map_err(|e| e.to_string())?;
    // The log names the note, not its text (which may quote a secret).
    audit::record(
        app,
        &user.username,
        model,
        Some((id, repr)),
        "note",
        "Added a note.",
    )
    .await;
    Ok(d)
}

/// Whether `user` may delete `note`: its author, or a superuser.
pub fn may_delete(user: &User, note: &Document) -> bool {
    user.is_superuser || note.get_object_id("author_id").ok() == Some(user.id)
}

/// Delete one of an object's notes, if `user` may.
pub async fn delete(
    app: &App,
    model: &ModelMeta,
    object_id: ObjectId,
    note_id: ObjectId,
    user: &User,
) -> Result<(), &'static str> {
    let o = objects(app).map_err(|_| "Notes are not available.")?;
    let note = o
        .find_one(doc! {"_id": note_id, "model": &model.label, "object_id": object_id.to_hex()})
        .await
        .ok()
        .flatten()
        .ok_or("No such note.")?;
    if !may_delete(user, &note) {
        return Err("Only its author or a superuser can delete a note.");
    }
    o.delete(note_id)
        .await
        .map_err(|_| "The note could not be deleted.")?;
    audit::record(
        app,
        &user.username,
        model,
        Some((
            object_id,
            note.get_str("object_repr").unwrap_or("").to_string(),
        )),
        "note_deleted",
        format!(
            "Deleted a note by {}.",
            note.get_str("author_name").unwrap_or("someone")
        ),
    )
    .await;
    Ok(())
}

/// A note as the admin and the API show it.
pub fn to_json(d: &Document) -> Value {
    let created = d.get_datetime("created_at").ok().map(|t| t.to_chrono());
    json!({
        "id": d.get_object_id("_id").map(|i| i.to_hex()).unwrap_or_default(),
        "author": d.get_str("author_name").unwrap_or(""),
        "text": d.get_str("text").unwrap_or(""),
        "created_at": created.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "created": created.map(|t| t.format("%Y-%m-%d %H:%M UTC").to_string()),
        "author_id": match d.get("author_id") { Some(Bson::ObjectId(i)) => Value::String(i.to_hex()), _ => Value::Null },
    })
}
