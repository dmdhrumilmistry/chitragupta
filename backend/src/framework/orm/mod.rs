//! A small ORM over MongoDB, modelled on Django's: model metadata, managers
//! (`objects`), lookups across relations, validation, signals, cascading
//! deletes and index migrations.

pub mod clean;
pub mod meta;
pub mod migrate;
pub mod query;
pub mod value;

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::sync::Arc;

use futures::TryStreamExt;
use mongodb::bson::{self, Bson, Document, doc, oid::ObjectId};
use mongodb::options::ReturnDocument;
use mongodb::{Collection, error::ErrorKind};
use serde::{Serialize, de::DeserializeOwned};

use self::meta::{FieldKind, ModelMeta, OnDelete};
use super::app::App;
use super::signals::{Event, Signal};

/// Field -> messages, as Django REST framework reports validation errors.
pub type ValidationErrors = BTreeMap<String, Vec<String>>;

#[derive(Debug, thiserror::Error)]
pub enum OrmError {
    #[error("database error: {0}")]
    Db(#[from] mongodb::error::Error),
    #[error("integrity error: {0}")]
    Integrity(String),
    /// Deleting would orphan protected objects.
    #[error("{0}")]
    Protected(String),
    #[error("validation failed: {0:?}")]
    Validation(ValidationErrors),
    #[error("bson: {0}")]
    Bson(String),
}

pub type OrmResult<T> = Result<T, OrmError>;

impl From<bson::ser::Error> for OrmError {
    fn from(e: bson::ser::Error) -> Self {
        OrmError::Bson(e.to_string())
    }
}
impl From<bson::de::Error> for OrmError {
    fn from(e: bson::de::Error) -> Self {
        OrmError::Bson(e.to_string())
    }
}

pub fn is_duplicate_key(e: &mongodb::error::Error) -> bool {
    use mongodb::error::WriteFailure;
    match e.kind.as_ref() {
        ErrorKind::Write(WriteFailure::WriteError(w)) => w.code == 11000,
        ErrorKind::Command(c) => c.code == 11000,
        ErrorKind::InsertMany(m) => m
            .write_errors
            .as_ref()
            .is_some_and(|v| v.iter().any(|w| w.code == 11000)),
        _ => false,
    }
}

fn db_error(e: mongodb::error::Error) -> OrmError {
    if is_duplicate_key(&e) {
        OrmError::Integrity(e.to_string())
    } else {
        OrmError::Db(e)
    }
}

#[derive(Debug, Clone, Default)]
pub struct FindOptions {
    pub sort: Option<Document>,
    pub skip: Option<u64>,
    pub limit: Option<i64>,
}

/// Document-level manager of one model.
#[derive(Clone)]
pub struct Objects {
    pub app: App,
    pub meta: Arc<ModelMeta>,
}

impl Objects {
    pub fn new(app: App, meta: Arc<ModelMeta>) -> Self {
        Self { app, meta }
    }

    pub fn collection(&self) -> Collection<Document> {
        self.app.db.collection(&self.meta.collection)
    }

    /// The model's default ordering as a sort document.
    pub fn default_sort(&self) -> Document {
        query::sort_doc(&self.meta, &self.meta.ordering)
    }

    pub async fn find(&self, filter: Document, opts: FindOptions) -> OrmResult<Vec<Document>> {
        let sort = opts.sort.unwrap_or_else(|| self.default_sort());
        let coll = self.collection();
        let mut f = coll.find(filter).sort(sort);
        if let Some(s) = opts.skip {
            f = f.skip(s);
        }
        if let Some(l) = opts.limit {
            f = f.limit(l);
        }
        Ok(f.await?.try_collect().await?)
    }

    pub async fn all(&self, filter: Document) -> OrmResult<Vec<Document>> {
        self.find(filter, FindOptions::default()).await
    }

    pub async fn find_one(&self, filter: Document) -> OrmResult<Option<Document>> {
        Ok(self.collection().find_one(filter).await?)
    }

    pub async fn get(&self, id: ObjectId) -> OrmResult<Option<Document>> {
        self.find_one(doc! {"_id": id}).await
    }

    pub async fn count(&self, filter: Document) -> OrmResult<u64> {
        Ok(self.collection().count_documents(filter).await?)
    }

    pub async fn ids(&self, filter: Document) -> OrmResult<Vec<Bson>> {
        Ok(self.collection().distinct("_id", filter).await?)
    }

    /// Fill defaults and timestamps of a new document.
    pub fn prepare_new(&self, mut d: Document) -> Document {
        let now = value::now();
        for f in &self.meta.fields {
            if f.auto_now || f.auto_now_add {
                d.insert(f.column, now.clone());
                continue;
            }
            if d.contains_key(f.column) {
                continue;
            }
            match (&f.kind, &f.default) {
                (FieldKind::ObjectId, _) => {
                    d.insert("_id", ObjectId::new());
                }
                (_, Some(def)) => {
                    d.insert(f.column, def());
                }
                _ if f.null => {
                    d.insert(f.column, Bson::Null);
                }
                // Django stores "" for a CharField without default.
                (
                    FieldKind::Char { .. }
                    | FieldKind::Text
                    | FieldKind::Url { .. }
                    | FieldKind::Email { .. },
                    None,
                ) => {
                    d.insert(f.column, "");
                }
                _ => {}
            }
        }
        d
    }

    /// Insert a document (`Model.objects.create`).
    pub async fn create(&self, d: Document) -> OrmResult<Document> {
        let d = self.prepare_new(d);
        self.collection().insert_one(&d).await.map_err(db_error)?;
        self.after_write(&d, true).await;
        Ok(d)
    }

    /// Set fields of one object; returns the updated document.
    pub async fn update(&self, id: ObjectId, mut set: Document) -> OrmResult<Option<Document>> {
        set.remove("_id");
        for f in &self.meta.fields {
            if f.auto_now {
                set.insert(f.column, value::now());
            }
            if f.auto_now_add {
                set.remove(f.column);
            }
        }
        let updated = self
            .collection()
            .find_one_and_update(doc! {"_id": id}, doc! {"$set": set})
            .return_document(ReturnDocument::After)
            .await
            .map_err(db_error)?;
        if let Some(d) = &updated {
            self.after_write(d, false).await;
        }
        Ok(updated)
    }

    /// Set fields of every matching object (`QuerySet.update`): one write,
    /// no `post_save` signals; cached lists are invalidated. Returns the
    /// number of objects changed.
    pub async fn update_where(&self, filter: Document, mut set: Document) -> OrmResult<u64> {
        set.remove("_id");
        for f in &self.meta.fields {
            if f.auto_now {
                set.insert(f.column, value::now());
            }
            if f.auto_now_add {
                set.remove(f.column);
            }
        }
        let r = self
            .collection()
            .update_many(filter, doc! {"$set": set})
            .await
            .map_err(db_error)?;
        if r.modified_count > 0 {
            self.bump_cache().await;
        }
        Ok(r.modified_count)
    }

    /// `get_or_create(**lookup, defaults=defaults)`.
    pub async fn get_or_create(
        &self,
        lookup: Document,
        defaults: Document,
    ) -> OrmResult<(Document, bool)> {
        if let Some(d) = self.find_one(lookup.clone()).await? {
            return Ok((d, false));
        }
        let mut new = lookup.clone();
        for (k, v) in defaults {
            new.entry(k).or_insert(v);
        }
        match self.create(new).await {
            Ok(d) => Ok((d, true)),
            // Lost a race with another writer: return the winner.
            Err(OrmError::Integrity(msg)) => match self.find_one(lookup).await? {
                Some(d) => Ok((d, false)),
                None => Err(OrmError::Integrity(msg)),
            },
            Err(e) => Err(e),
        }
    }

    /// `update_or_create(**lookup, defaults=defaults)`.
    pub async fn update_or_create(
        &self,
        lookup: Document,
        defaults: Document,
    ) -> OrmResult<(Document, bool)> {
        let (d, created) = self.get_or_create(lookup, defaults.clone()).await?;
        if created || defaults.is_empty() {
            return Ok((d, created));
        }
        let id = d
            .get_object_id("_id")
            .map_err(|e| OrmError::Bson(e.to_string()))?;
        let d = self.update(id, defaults).await?.unwrap_or(d);
        Ok((d, false))
    }

    pub async fn delete(&self, id: ObjectId) -> OrmResult<u64> {
        self.delete_where(doc! {"_id": id}).await
    }

    /// Delete matching objects and, following `on_delete`, the objects that
    /// reference them. Returns the number of objects of this model deleted.
    pub async fn delete_where(&self, filter: Document) -> OrmResult<u64> {
        let ids = self.ids(filter).await?;
        if ids.is_empty() {
            return Ok(0);
        }
        self.check_protected(&ids).await?;
        Box::pin(self.delete_ids(ids)).await
    }

    async fn check_protected(&self, ids: &[Bson]) -> OrmResult<()> {
        for (m, f) in self.app.registry.dependents(&self.meta.label) {
            let child = Objects::new(self.app.clone(), m.clone());
            let filter = doc! {f.column: {"$in": ids.to_vec()}};
            match f.kind {
                FieldKind::ForeignKey {
                    on_delete: OnDelete::Protect,
                    ..
                } if child.count(filter.clone()).await? > 0 => {
                    return Err(OrmError::Protected(format!(
                        "Cannot delete {}: referenced by protected {}",
                        self.meta.verbose_name_plural, m.verbose_name_plural
                    )));
                }
                FieldKind::ForeignKey {
                    on_delete: OnDelete::Cascade,
                    ..
                } => {
                    let child_ids = child.ids(filter).await?;
                    if !child_ids.is_empty() {
                        Box::pin(child.check_protected(&child_ids)).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn delete_ids(&self, ids: Vec<Bson>) -> OrmResult<u64> {
        for (m, f) in self.app.registry.dependents(&self.meta.label) {
            let child = Objects::new(self.app.clone(), m.clone());
            let filter = doc! {f.column: {"$in": ids.clone()}};
            match f.kind {
                FieldKind::ForeignKey {
                    on_delete: OnDelete::Cascade,
                    ..
                } => {
                    let child_ids = child.ids(filter).await?;
                    if !child_ids.is_empty() {
                        Box::pin(child.delete_ids(child_ids)).await?;
                    }
                }
                FieldKind::ForeignKey {
                    on_delete: OnDelete::SetNull,
                    ..
                } => {
                    let r = child
                        .collection()
                        .update_many(filter, doc! {"$set": {f.column: Bson::Null}})
                        .await?;
                    if r.modified_count > 0 {
                        child.bump_cache().await;
                    }
                }
                _ => {}
            }
        }
        let filter = doc! {"_id": {"$in": ids}};
        let deleted_docs = if self
            .app
            .signals
            .has_receivers(Signal::PostDelete, &self.meta.label)
        {
            self.all(filter.clone()).await?
        } else {
            vec![]
        };
        let n = self.collection().delete_many(filter).await?.deleted_count;
        self.bump_cache().await;
        for d in deleted_docs {
            self.app
                .signals
                .send(
                    &self.app,
                    Signal::PostDelete,
                    Event {
                        model: self.meta.label.clone(),
                        doc: d,
                        created: false,
                    },
                )
                .await;
        }
        Ok(n)
    }

    /// Objects that deleting `id` would delete too: (verbose name, count).
    pub async fn delete_preview(&self, ids: Vec<Bson>) -> OrmResult<Vec<(String, u64)>> {
        let mut out: Vec<(String, u64)> = Vec::new();
        let mut todo = vec![(self.meta.clone(), ids)];
        while let Some((m, ids)) = todo.pop() {
            for (child_meta, f) in self.app.registry.dependents(&m.label) {
                if !matches!(
                    f.kind,
                    FieldKind::ForeignKey {
                        on_delete: OnDelete::Cascade,
                        ..
                    }
                ) {
                    continue;
                }
                let child = Objects::new(self.app.clone(), child_meta.clone());
                let child_ids = child.ids(doc! {f.column: {"$in": ids.clone()}}).await?;
                if child_ids.is_empty() {
                    continue;
                }
                let name = child_meta.verbose_name_plural.clone();
                match out.iter_mut().find(|(n, _)| *n == name) {
                    Some(e) => e.1 += child_ids.len() as u64,
                    None => out.push((name, child_ids.len() as u64)),
                }
                todo.push((child_meta, child_ids));
            }
        }
        Ok(out)
    }

    async fn after_write(&self, d: &Document, created: bool) {
        self.bump_cache().await;
        self.app
            .signals
            .send(
                &self.app,
                Signal::PostSave,
                Event {
                    model: self.meta.label.clone(),
                    doc: d.clone(),
                    created,
                },
            )
            .await;
    }

    /// Invalidate cached lists of this model and of models embedding it.
    pub async fn bump_cache(&self) {
        for m in self.app.registry.cache_dependents(&self.meta.label) {
            if m.api.cache {
                self.app.cache.incr(&version_key(&m)).await;
            }
        }
    }
}

pub fn version_key(m: &ModelMeta) -> String {
    format!("{}_version", m.model_name)
}

/// A model with a typed representation (`#[serde(rename = "_id")] id`).
pub trait Model: Serialize + DeserializeOwned + Send + Sync + Unpin + 'static {
    /// The registry label (`core.repo`).
    const LABEL: &'static str;

    fn id(&self) -> ObjectId;

    fn objects(app: &App) -> Manager<Self> {
        Manager {
            objects: app
                .objects(Self::LABEL)
                .unwrap_or_else(|_| panic!("model {} is not registered", Self::LABEL)),
            _t: PhantomData,
        }
    }
}

/// Typed manager (`Repo::objects(&app)`).
pub struct Manager<T> {
    pub objects: Objects,
    _t: PhantomData<T>,
}

impl<T: Model> Manager<T> {
    fn decode(d: Document) -> OrmResult<T> {
        Ok(bson::from_document(d)?)
    }

    pub async fn get(&self, id: ObjectId) -> OrmResult<Option<T>> {
        self.objects.get(id).await?.map(Self::decode).transpose()
    }

    /// `get` by a hex id; `None` for a malformed id.
    pub async fn get_str(&self, id: &str) -> OrmResult<Option<T>> {
        match ObjectId::parse_str(id) {
            Ok(id) => self.get(id).await,
            Err(_) => Ok(None),
        }
    }

    pub async fn filter(&self, filter: Document) -> OrmResult<Vec<T>> {
        self.objects
            .all(filter)
            .await?
            .into_iter()
            .map(Self::decode)
            .collect()
    }

    pub async fn find_one(&self, filter: Document) -> OrmResult<Option<T>> {
        self.objects
            .find_one(filter)
            .await?
            .map(Self::decode)
            .transpose()
    }

    pub async fn count(&self, filter: Document) -> OrmResult<u64> {
        self.objects.count(filter).await
    }

    pub async fn create(&self, value: &T) -> OrmResult<T> {
        Self::decode(self.objects.create(bson::to_document(value)?).await?)
    }

    pub async fn get_or_create(
        &self,
        lookup: Document,
        defaults: Document,
    ) -> OrmResult<(T, bool)> {
        let (d, c) = self.objects.get_or_create(lookup, defaults).await?;
        Ok((Self::decode(d)?, c))
    }

    pub async fn update(&self, id: ObjectId, set: Document) -> OrmResult<Option<T>> {
        self.objects
            .update(id, set)
            .await?
            .map(Self::decode)
            .transpose()
    }

    pub async fn delete(&self, id: ObjectId) -> OrmResult<u64> {
        self.objects.delete(id).await
    }
}
