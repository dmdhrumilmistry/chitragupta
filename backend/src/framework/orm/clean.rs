//! Model validation (Django's `full_clean` / DRF serializer validation):
//! type coercion, required fields, relation existence, `unique` and
//! `unique_together`.

use std::collections::BTreeMap;
use std::sync::Arc;

use mongodb::bson::{Bson, Document, doc};

use super::meta::ModelMeta;
use super::value::{Input, coerce};
use super::{Objects, ValidationErrors};
use crate::framework::app::App;

pub enum Mode<'a> {
    Create,
    /// `partial`: absent fields keep their value (PATCH); otherwise required
    /// fields must be supplied (PUT).
    Update {
        existing: &'a Document,
        partial: bool,
    },
}

fn push(errors: &mut ValidationErrors, field: &str, msg: impl Into<String>) {
    errors
        .entry(field.to_string())
        .or_default()
        .push(msg.into());
}

/// Validate client input against `meta` and return the columns to write.
pub async fn clean(
    app: &App,
    meta: &Arc<ModelMeta>,
    inputs: &BTreeMap<String, Input<'_>>,
    mode: Mode<'_>,
) -> Result<Document, ValidationErrors> {
    let mut errors = ValidationErrors::new();
    let mut out = Document::new();
    let (existing, partial) = match &mode {
        Mode::Create => (None, false),
        Mode::Update { existing, partial } => (Some(*existing), *partial),
    };
    for f in meta.fields.iter().filter(|f| f.editable && !f.hidden) {
        let input = inputs
            .get(f.name)
            .or_else(|| (f.column != f.name).then(|| inputs.get(f.column)).flatten());
        match input {
            Some(i) => match coerce(f, *i) {
                Ok(v) => {
                    for check in &f.validators {
                        if let Err(e) = check(&v) {
                            push(&mut errors, f.name, e);
                        }
                    }
                    out.insert(f.column, v);
                }
                Err(e) => push(&mut errors, f.name, e),
            },
            None if partial => {}
            None if f.required() => push(&mut errors, f.name, "This field is required."),
            None => {}
        }
    }
    if !errors.is_empty() {
        return Err(errors);
    }

    // Relations must exist.
    for f in meta.fields.iter().filter(|f| f.is_fk()) {
        let Some(Bson::ObjectId(id)) = out.get(f.column) else {
            continue;
        };
        let target = app.registry.get(f.fk_target().unwrap()).unwrap().clone();
        match Objects::new(app.clone(), target)
            .count(doc! {"_id": id})
            .await
        {
            Ok(0) => push(
                &mut errors,
                f.name,
                format!("Invalid pk \"{}\" - object does not exist.", id.to_hex()),
            ),
            Ok(_) => {}
            Err(e) => push(&mut errors, f.name, format!("lookup failed: {e}")),
        }
    }

    let objects = Objects::new(app.clone(), meta.clone());
    let not_self = |mut filter: Document| {
        if let Some(Ok(id)) = existing.map(|d| d.get_object_id("_id")) {
            filter.insert("_id", doc! {"$ne": id});
        }
        filter
    };
    for f in meta.fields.iter().filter(|f| f.unique) {
        let Some(v) = out.get(f.column) else { continue };
        if matches!(v, Bson::Null) {
            continue;
        }
        match objects.count(not_self(doc! {f.column: v.clone()})).await {
            Ok(0) => {}
            Ok(_) => push(
                &mut errors,
                f.name,
                format!(
                    "{} with this {} already exists.",
                    meta.verbose_name, f.verbose_name
                ),
            ),
            Err(e) => push(&mut errors, f.name, format!("lookup failed: {e}")),
        }
    }
    for group in &meta.unique_together {
        let mut filter = Document::new();
        let mut touched = false;
        for name in group {
            let f = meta.field_named(name).unwrap();
            let v = out
                .get(f.column)
                .or_else(|| existing.and_then(|e| e.get(f.column)))
                .cloned()
                .unwrap_or(Bson::Null);
            touched |= out.contains_key(f.column);
            filter.insert(f.column, v);
        }
        if !touched {
            continue;
        }
        match objects.count(not_self(filter)).await {
            Ok(0) => {}
            Ok(_) => push(
                &mut errors,
                "non_field_errors",
                format!("The fields {} must make a unique set.", group.join(", ")),
            ),
            Err(e) => push(
                &mut errors,
                "non_field_errors",
                format!("lookup failed: {e}"),
            ),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}
