//! Query helpers: exact lookups across relations (`repo__owner__name=x`),
//! the admin's search (`icontains` over several fields) and ordering.

use std::sync::Arc;

use mongodb::bson::{Bson, Document, doc};

use super::meta::{Field, FieldKind, ModelMeta};
use super::{Objects, OrmResult};
use crate::framework::app::App;

/// Translate a lookup path ending in `field` with condition `cond` on the
/// target column into a filter on `meta`'s collection, resolving relations
/// to id lists from the last hop backwards.
async fn chain_filter(
    app: &App,
    chain: &[(Arc<ModelMeta>, Field)],
    cond: Bson,
) -> OrmResult<Document> {
    let (_, last) = chain.last().expect("non-empty lookup");
    let mut filter = doc! {last.column: cond};
    for (_, field) in chain[..chain.len() - 1].iter().rev() {
        let target = app
            .registry
            .get(field.fk_target().expect("relation"))
            .expect("validated relation")
            .clone();
        let ids = Objects::new(app.clone(), target).ids(filter).await?;
        filter = doc! {field.column: {"$in": ids}};
    }
    Ok(filter)
}

/// Exact filter `path=raw` (`?owner__name=acme`), typed by the target field.
pub async fn exact_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    path: &str,
    raw: &str,
) -> Result<Document, String> {
    let chain = app
        .registry
        .resolve_lookup(meta, path)
        .map_err(|e| e.to_string())?;
    let (_, field) = chain.last().unwrap();
    // `?field__isnull=true` style values for relations shown by the admin.
    let cond = match super::value::query_value(field, raw)? {
        // Documents written before the field existed have no value: they
        // count as false, as the field's default says.
        Bson::Boolean(false) => Bson::Document(doc! {"$ne": true}),
        v => v,
    };
    chain_filter(app, &chain, cond)
        .await
        .map_err(|e| e.to_string())
}

/// `path` is one of the comma-separated values (`?state__in=open,in_progress`).
pub async fn in_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    path: &str,
    raw: &str,
) -> Result<Document, String> {
    let chain = app
        .registry
        .resolve_lookup(meta, path)
        .map_err(|e| e.to_string())?;
    let (_, field) = chain.last().unwrap();
    let values = raw
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|v| super::value::query_value(field, v))
        .collect::<Result<Vec<Bson>, String>>()?;
    chain_filter(app, &chain, Bson::Document(doc! {"$in": values}))
        .await
        .map_err(|e| e.to_string())
}

/// `path` is null (`true`) or set (`false`).
pub async fn isnull_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    path: &str,
    isnull: bool,
) -> Result<Document, String> {
    let chain = app
        .registry
        .resolve_lookup(meta, path)
        .map_err(|e| e.to_string())?;
    let cond = if isnull {
        doc! {"$in": [Bson::Null, ""]}
    } else {
        doc! {"$nin": [Bson::Null, ""]}
    };
    chain_filter(app, &chain, Bson::Document(cond))
        .await
        .map_err(|e| e.to_string())
}

/// Date range filter (`since <= path < until`) for the admin's date filters.
pub async fn range_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    path: &str,
    since: Option<mongodb::bson::DateTime>,
    until: Option<mongodb::bson::DateTime>,
) -> Result<Document, String> {
    let chain = app
        .registry
        .resolve_lookup(meta, path)
        .map_err(|e| e.to_string())?;
    let mut cond = Document::new();
    if let Some(s) = since {
        cond.insert("$gte", s);
    }
    if let Some(u) = until {
        cond.insert("$lt", u);
    }
    chain_filter(app, &chain, Bson::Document(cond))
        .await
        .map_err(|e| e.to_string())
}

pub fn escape_regex(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\^$.|?*+()[]{}/-".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Django admin search: every whitespace-separated term must match at least
/// one of `fields` (case-insensitive substring).
pub async fn search_filter(
    app: &App,
    meta: &Arc<ModelMeta>,
    fields: &[&str],
    q: &str,
) -> OrmResult<Document> {
    let mut and = Vec::new();
    for term in q.split_whitespace().take(10) {
        let rx = Bson::RegularExpression(mongodb::bson::Regex {
            pattern: escape_regex(term),
            options: "i".into(),
        });
        let mut or = Vec::new();
        for path in fields {
            let Ok(chain) = app.registry.resolve_lookup(meta, path) else {
                continue;
            };
            let target = &chain.last().unwrap().1;
            let cond = match target.kind {
                // Ids and relations: exact match when the term is an id.
                FieldKind::ObjectId | FieldKind::ForeignKey { .. } => {
                    match mongodb::bson::oid::ObjectId::parse_str(term) {
                        Ok(id) => Bson::ObjectId(id),
                        Err(_) => continue,
                    }
                }
                FieldKind::Bool | FieldKind::DateTime | FieldKind::Json => continue,
                FieldKind::Int | FieldKind::Float => match term.parse::<i64>() {
                    Ok(n) => Bson::Int64(n),
                    Err(_) => continue,
                },
                _ => rx.clone(),
            };
            or.push(Bson::Document(chain_filter(app, &chain, cond).await?));
        }
        if or.is_empty() {
            // Nothing can match this term.
            return Ok(doc! {"_id": {"$exists": false}});
        }
        and.push(Bson::Document(doc! {"$or": or}));
    }
    Ok(if and.is_empty() {
        Document::new()
    } else {
        doc! {"$and": and}
    })
}

/// Sort document for `ordering` (`["-created_at", "name"]`) on direct
/// fields; unknown names are ignored. `_id` breaks ties so pages are stable.
pub fn sort_doc(meta: &ModelMeta, ordering: &[impl AsRef<str>]) -> Document {
    let mut d = Document::new();
    let mut last_dir = -1;
    for o in ordering {
        let o = o.as_ref();
        let (name, dir) = match o.strip_prefix('-') {
            Some(n) => (n, -1),
            None => (o, 1),
        };
        // Never by hidden or secret values: the order would reveal them.
        if let Some(f) = meta.field_named(name)
            && !f.hidden
            && !f.sensitive
            && !d.contains_key(f.column)
        {
            d.insert(f.column, dir);
            last_dir = dir;
        }
    }
    if !d.contains_key("_id") {
        d.insert("_id", last_dir);
    }
    d
}

/// Combine filters with `$and`, dropping empty ones.
pub fn and(filters: Vec<Document>) -> Document {
    let mut v: Vec<Document> = filters.into_iter().filter(|d| !d.is_empty()).collect();
    match v.len() {
        0 => Document::new(),
        1 => v.pop().unwrap(),
        _ => doc! {"$and": v},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::orm::meta::Field;

    #[test]
    fn regex_is_escaped() {
        assert_eq!(escape_regex("a.b*(c)"), "a\\.b\\*\\(c\\)");
    }

    #[test]
    fn sort_has_stable_tiebreak() {
        let m = ModelMeta::new("t", "x", "x")
            .field(Field::char("name", 5))
            .timestamps();
        assert_eq!(
            sort_doc(&m, &["-created_at"]),
            doc! {"created_at": -1, "_id": -1}
        );
        assert_eq!(sort_doc(&m, &["name", "bogus"]), doc! {"name": 1, "_id": 1});
        assert_eq!(sort_doc(&m, &["-id"]), doc! {"_id": -1});
    }

    #[test]
    fn and_drops_empty() {
        assert_eq!(and(vec![doc! {}, doc! {"a": 1}]), doc! {"a": 1});
        assert_eq!(and(vec![]), doc! {});
        assert_eq!(
            and(vec![doc! {"a": 1}, doc! {"b": 2}]),
            doc! {"$and": [{"a": 1}, {"b": 2}]}
        );
    }
}
