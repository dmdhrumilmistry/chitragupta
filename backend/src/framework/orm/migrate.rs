//! `migrate`: MongoDB has no schema, so migrating means creating every
//! model's collection and indexes (unique fields, `unique_together`, foreign
//! keys, default ordering). It is idempotent and safe to run on every start.
//!
//! Databases created by the Django version already have some of these
//! indexes under other names; MongoDB then reports a name conflict, which is
//! treated as "already there".

use mongodb::IndexModel;
use mongodb::bson::{Document, doc};
use mongodb::error::ErrorKind;
use mongodb::options::IndexOptions;

use crate::framework::app::App;

#[derive(Debug, Default)]
pub struct Report {
    pub created: Vec<String>,
    pub existing: usize,
}

fn index_conflict(e: &mongodb::error::Error) -> bool {
    // IndexOptionsConflict, IndexKeySpecsConflict, IndexAlreadyExists.
    matches!(e.kind.as_ref(), ErrorKind::Command(c) if matches!(c.code, 85 | 86 | 68))
}

pub async fn migrate(app: &App) -> anyhow::Result<Report> {
    let mut report = Report::default();
    let existing: Vec<String> = app.db.list_collection_names().await?;
    for meta in app.registry.all() {
        if !existing.contains(&meta.collection) {
            app.db.create_collection(&meta.collection).await?;
            report
                .created
                .push(format!("collection {}", meta.collection));
        }
        let mut wanted: Vec<(Document, bool, String)> = Vec::new();
        for f in &meta.fields {
            if f.column == "_id" {
                continue;
            }
            if f.unique {
                wanted.push((doc! {f.column: 1}, true, format!("{}_unique", f.column)));
            } else if f.is_fk() {
                wanted.push((doc! {f.column: 1}, false, format!("{}_idx", f.column)));
            }
        }
        for group in &meta.unique_together {
            let mut keys = Document::new();
            for n in group {
                keys.insert(meta.field_named(n).unwrap().column, 1);
            }
            let name = format!(
                "{}_uniq",
                keys.keys().cloned().collect::<Vec<_>>().join("_")
            );
            wanted.push((keys, true, name));
        }
        for group in &meta.indexes {
            let mut keys = Document::new();
            for n in group {
                keys.insert(meta.field_named(n).unwrap().column, 1);
            }
            let name = format!("{}_idx", keys.keys().cloned().collect::<Vec<_>>().join("_"));
            wanted.push((keys, false, name));
        }
        if let Some(first) = meta.ordering.first() {
            let name = first.trim_start_matches('-');
            if let Some(f) = meta.field_named(name)
                && f.column != "_id"
            {
                let dir = if first.starts_with('-') { -1 } else { 1 };
                wanted.push((
                    doc! {f.column: dir},
                    false,
                    format!("{}_ordering", f.column),
                ));
            }
        }

        let coll = app.db.collection::<Document>(&meta.collection);
        let have: Vec<String> = coll.list_index_names().await.unwrap_or_default();
        for (keys, unique, name) in wanted {
            if have.contains(&name) {
                report.existing += 1;
                continue;
            }
            let model = IndexModel::builder()
                .keys(keys)
                .options(
                    IndexOptions::builder()
                        .unique(unique)
                        .name(name.clone())
                        .build(),
                )
                .build();
            match coll.create_index(model).await {
                Ok(_) => report
                    .created
                    .push(format!("index {}.{name}", meta.collection)),
                Err(e) if index_conflict(&e) => report.existing += 1,
                Err(e) => {
                    return Err(anyhow::anyhow!(e).context(format!(
                        "creating index {name} on {} (duplicate data?)",
                        meta.collection
                    )));
                }
            }
        }
    }
    crate::framework::auth::session::ensure_indexes(app).await?;
    Ok(report)
}
