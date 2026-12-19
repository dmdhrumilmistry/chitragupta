//! Model metadata: the equivalent of Django's `Model._meta`.
//!
//! Every model is described once (fields, constraints, ordering, admin and
//! API options) and the generic layers (validation, REST API, admin site,
//! migrations, cascade deletes) work from that description.
//!
//! Collections and columns use Django's naming (`core_repo`, `owner_id`,
//! `_id`), so a database written by the Django version is read unchanged.

use std::collections::BTreeMap;
use std::sync::Arc;

use mongodb::bson::{Bson, Document};

pub type Choices = &'static [(&'static str, &'static str)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnDelete {
    Cascade,
    SetNull,
    Protect,
}

#[derive(Debug, Clone, PartialEq)]
pub enum FieldKind {
    /// The primary key (`_id`).
    ObjectId,
    Char {
        max_length: usize,
    },
    Text,
    Url {
        max_length: usize,
    },
    Email {
        max_length: usize,
    },
    Bool,
    Int,
    Float,
    DateTime,
    /// Arbitrary JSON, stored as BSON.
    Json,
    IpAddr,
    /// Reference to another model's `_id`; `to` is its `app.model` label.
    ForeignKey {
        to: &'static str,
        on_delete: OnDelete,
    },
    /// List of strings.
    StringList,
}

impl FieldKind {
    pub fn type_name(&self) -> &'static str {
        match self {
            FieldKind::ObjectId => "id",
            FieldKind::Char { .. } => "string",
            FieldKind::Text => "text",
            FieldKind::Url { .. } => "url",
            FieldKind::Email { .. } => "email",
            FieldKind::Bool => "boolean",
            FieldKind::Int => "integer",
            FieldKind::Float => "number",
            FieldKind::DateTime => "datetime",
            FieldKind::Json => "json",
            FieldKind::IpAddr => "ip",
            FieldKind::ForeignKey { .. } => "foreign key",
            FieldKind::StringList => "list",
        }
    }
}

#[derive(Clone)]
pub struct Field {
    /// Name used by the API and admin (`owner`).
    pub name: &'static str,
    /// Name of the BSON key (`owner_id`, `_id`).
    pub column: &'static str,
    pub kind: FieldKind,
    pub verbose_name: String,
    pub null: bool,
    pub blank: bool,
    pub default: Option<Arc<dyn Fn() -> Bson + Send + Sync>>,
    pub choices: Option<Choices>,
    pub unique: bool,
    pub auto_now: bool,
    pub auto_now_add: bool,
    /// Shown in forms and accepted from the API.
    pub editable: bool,
    /// Never sent to clients (password hashes).
    pub hidden: bool,
    /// Redacted for clients that are not superusers (secret values).
    pub sensitive: bool,
    pub help_text: &'static str,
    /// Checks of a cleaned value (Django's `validators`): an error message,
    /// or nothing.
    pub validators: Vec<Validator>,
    /// A date in the future that work is due by: the admin filters it by
    /// overdue and upcoming instead of by how long ago.
    pub deadline: bool,
    /// A deadline after which the object stops working (an expiry date):
    /// filtered and marked as expired rather than overdue.
    pub expiry: bool,
}

pub type Validator = fn(&Bson) -> Result<(), String>;

impl std::fmt::Debug for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Field")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish()
    }
}

impl Field {
    pub fn new(name: &'static str, kind: FieldKind) -> Self {
        let column: &'static str = match &kind {
            FieldKind::ObjectId => "_id",
            FieldKind::ForeignKey { .. } => Box::leak(format!("{name}_id").into_boxed_str()),
            _ => name,
        };
        Self {
            name,
            column,
            verbose_name: name.replace('_', " "),
            editable: !matches!(kind, FieldKind::ObjectId),
            kind,
            null: false,
            blank: false,
            default: None,
            choices: None,
            unique: false,
            auto_now: false,
            auto_now_add: false,
            hidden: false,
            sensitive: false,
            help_text: "",
            validators: Vec::new(),
            deadline: false,
            expiry: false,
        }
    }

    /// See [`Field::expiry`](Self#structfield.expiry).
    pub fn expiry(mut self) -> Self {
        self.expiry = true;
        self.deadline = true;
        self
    }

    /// See [`Field::deadline`](Self#structfield.deadline).
    pub fn deadline(mut self) -> Self {
        self.deadline = true;
        self
    }

    pub fn validator(mut self, v: Validator) -> Self {
        self.validators.push(v);
        self
    }

    pub fn id() -> Self {
        Self::new("id", FieldKind::ObjectId)
    }
    pub fn char(name: &'static str, max_length: usize) -> Self {
        Self::new(name, FieldKind::Char { max_length })
    }
    pub fn text(name: &'static str) -> Self {
        Self::new(name, FieldKind::Text)
    }
    pub fn url(name: &'static str) -> Self {
        Self::new(name, FieldKind::Url { max_length: 200 })
    }
    pub fn email(name: &'static str) -> Self {
        Self::new(name, FieldKind::Email { max_length: 254 })
    }
    pub fn bool(name: &'static str) -> Self {
        Self::new(name, FieldKind::Bool).default(Bson::Boolean(false))
    }
    pub fn int(name: &'static str) -> Self {
        Self::new(name, FieldKind::Int)
    }
    pub fn float(name: &'static str) -> Self {
        Self::new(name, FieldKind::Float)
    }
    pub fn datetime(name: &'static str) -> Self {
        Self::new(name, FieldKind::DateTime)
    }
    pub fn json(name: &'static str) -> Self {
        Self::new(name, FieldKind::Json)
    }
    pub fn ip(name: &'static str) -> Self {
        Self::new(name, FieldKind::IpAddr)
    }
    pub fn string_list(name: &'static str) -> Self {
        Self::new(name, FieldKind::StringList).default_fn(|| Bson::Array(vec![]))
    }
    pub fn foreign_key(name: &'static str, to: &'static str, on_delete: OnDelete) -> Self {
        Self::new(name, FieldKind::ForeignKey { to, on_delete })
    }

    /// `null=True, blank=True`.
    pub fn optional(mut self) -> Self {
        self.null = true;
        self.blank = true;
        self
    }
    pub fn blank(mut self) -> Self {
        self.blank = true;
        self
    }
    pub fn unique(mut self) -> Self {
        self.unique = true;
        self
    }
    pub fn choices(mut self, c: Choices) -> Self {
        self.choices = Some(c);
        self
    }
    pub fn default(self, v: Bson) -> Self {
        self.default_fn(move || v.clone())
    }
    pub fn default_fn(mut self, f: impl Fn() -> Bson + Send + Sync + 'static) -> Self {
        self.default = Some(Arc::new(f));
        self
    }
    pub fn auto_now(mut self) -> Self {
        self.auto_now = true;
        self.editable = false;
        self
    }
    pub fn auto_now_add(mut self) -> Self {
        self.auto_now_add = true;
        self.editable = false;
        self
    }
    pub fn read_only(mut self) -> Self {
        self.editable = false;
        self
    }
    pub fn hidden(mut self) -> Self {
        self.hidden = true;
        self
    }
    pub fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }
    pub fn verbose(mut self, v: &str) -> Self {
        self.verbose_name = v.to_string();
        self
    }
    pub fn help(mut self, h: &'static str) -> Self {
        self.help_text = h;
        self
    }

    pub fn is_fk(&self) -> bool {
        matches!(self.kind, FieldKind::ForeignKey { .. })
    }

    pub fn fk_target(&self) -> Option<&'static str> {
        match self.kind {
            FieldKind::ForeignKey { to, .. } => Some(to),
            _ => None,
        }
    }

    pub fn choice_label(&self, value: &str) -> Option<&'static str> {
        self.choices
            .and_then(|c| c.iter().find(|(v, _)| *v == value).map(|(_, l)| *l))
    }

    /// Whether a value must be supplied when creating an object.
    pub fn required(&self) -> bool {
        self.editable && !self.blank && !self.null && self.default.is_none()
    }
}

/// Extra links on an object's change page: (label, url).
pub type LinksFn = fn(&Document) -> Vec<(String, String)>;

/// Options of the model's page in the admin site (Django's `ModelAdmin`).
#[derive(Debug, Clone, Default)]
pub struct AdminOptions {
    /// Columns of the change list (field names, `fk__field` lookups allowed).
    pub list_display: Vec<&'static str>,
    /// Fields searched by the change list's search box (`icontains`).
    pub search_fields: Vec<&'static str>,
    /// Fields with a filter in the change list's sidebar.
    pub list_filter: Vec<&'static str>,
    pub list_per_page: u64,
    /// The model is not shown in the admin.
    pub hidden: bool,
    /// Objects cannot be created from the admin.
    pub no_add: bool,
    /// Bulk actions of the change list, besides "Delete selected".
    pub actions: Vec<AdminAction>,
    /// Links shown on an object's page: (label, url).
    pub links: Option<LinksFn>,
    /// The change list's query string for objects that still need work
    /// (`state__in=open,in_progress`): the home page counts the open ones
    /// assigned to each user (models with an `assignee` user field).
    pub open_query: &'static str,
    /// Objects carry notes (see `framework::notes`).
    pub notes: bool,
}

/// What an admin action receives.
pub struct ActionRequest {
    pub app: crate::framework::App,
    /// The selected objects.
    pub ids: Vec<mongodb::bson::oid::ObjectId>,
    /// Who ran the action.
    pub username: String,
}

pub type ActionFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<String>> + Send>>;

/// A bulk action of the change list (Django's `ModelAdmin.actions`). `run`
/// returns the message shown to the user.
#[derive(Clone)]
pub struct AdminAction {
    pub name: &'static str,
    pub label: &'static str,
    /// Model permission needed (`change`, `delete`, ...).
    pub permission: &'static str,
    pub run: Arc<dyn Fn(ActionRequest) -> ActionFuture + Send + Sync>,
}

impl AdminAction {
    pub fn new<F, Fut>(name: &'static str, label: &'static str, run: F) -> Self
    where
        F: Fn(ActionRequest) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = anyhow::Result<String>> + Send + 'static,
    {
        Self {
            name,
            label,
            permission: "change",
            run: Arc::new(move |r| Box::pin(run(r))),
        }
    }

    pub fn permission(mut self, p: &'static str) -> Self {
        self.permission = p;
        self
    }
}

impl std::fmt::Debug for AdminAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminAction")
            .field("name", &self.name)
            .finish()
    }
}

/// Options of the model's REST endpoints (DRF `ModelViewSet`).
#[derive(Debug, Clone, Default)]
pub struct ApiOptions {
    /// URL segment under the API prefix (`repos`); `None`: no endpoint.
    pub route: Option<&'static str>,
    /// Query parameters allowed as exact filters (`owner__name`).
    pub filter_fields: Vec<&'static str>,
    /// Foreign keys serialized as nested objects instead of ids.
    pub expand: Vec<&'static str>,
    /// Fields left out of responses.
    pub exclude: Vec<&'static str>,
    /// Cache list responses (keyed by filters, page and a version bumped on
    /// every write to the model or a model it embeds).
    pub cache: bool,
}

pub type DisplayFn = Arc<dyn Fn(&Document) -> String + Send + Sync>;

#[derive(Clone)]
pub struct ModelMeta {
    pub app_label: &'static str,
    /// Lowercase model name (`repoowner`).
    pub model_name: &'static str,
    /// `app_label.model_name`.
    pub label: String,
    pub verbose_name: String,
    pub verbose_name_plural: String,
    pub collection: String,
    pub fields: Vec<Field>,
    /// Default ordering (`-created_at`).
    pub ordering: Vec<&'static str>,
    pub unique_together: Vec<Vec<&'static str>>,
    /// Extra (non-unique) indexes, by field name.
    pub indexes: Vec<Vec<&'static str>>,
    /// `__str__`: receives the document, with expanded foreign keys stored
    /// under the field name when they were loaded.
    pub display: DisplayFn,
    pub admin: AdminOptions,
    pub api: ApiOptions,
    /// Extra permission codenames (besides add/change/delete/view).
    pub extra_permissions: Vec<(&'static str, &'static str)>,
}

impl std::fmt::Debug for ModelMeta {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelMeta")
            .field("label", &self.label)
            .finish()
    }
}

impl ModelMeta {
    pub fn new(app_label: &'static str, model_name: &'static str, verbose_name: &str) -> Self {
        Self {
            app_label,
            model_name,
            label: format!("{app_label}.{model_name}"),
            verbose_name: verbose_name.to_string(),
            verbose_name_plural: format!("{verbose_name}s"),
            collection: format!("{app_label}_{model_name}"),
            fields: vec![Field::id()],
            ordering: vec![],
            unique_together: vec![],
            indexes: vec![],
            display: Arc::new(|d| {
                d.get_object_id("_id")
                    .map(|i| i.to_hex())
                    .unwrap_or_default()
            }),
            admin: AdminOptions {
                list_per_page: 100,
                ..Default::default()
            },
            api: ApiOptions::default(),
            extra_permissions: vec![],
        }
    }

    pub fn plural(mut self, p: &str) -> Self {
        self.verbose_name_plural = p.to_string();
        self
    }
    pub fn collection(mut self, c: &str) -> Self {
        self.collection = c.to_string();
        self
    }
    pub fn field(mut self, f: Field) -> Self {
        self.fields.push(f);
        self
    }
    /// `created_at` (auto_now_add) and `updated_at` (auto_now).
    pub fn timestamps(self) -> Self {
        self.field(Field::datetime("created_at").auto_now_add())
            .field(Field::datetime("updated_at").auto_now())
    }
    pub fn ordering(mut self, o: &[&'static str]) -> Self {
        self.ordering = o.to_vec();
        self
    }
    pub fn unique_together(mut self, f: &[&'static str]) -> Self {
        self.unique_together.push(f.to_vec());
        self
    }
    pub fn index(mut self, f: &[&'static str]) -> Self {
        self.indexes.push(f.to_vec());
        self
    }
    pub fn display(mut self, f: impl Fn(&Document) -> String + Send + Sync + 'static) -> Self {
        self.display = Arc::new(f);
        self
    }
    pub fn admin(mut self, a: AdminOptions) -> Self {
        self.admin = a;
        self
    }
    pub fn api(mut self, a: ApiOptions) -> Self {
        self.api = a;
        self
    }
    pub fn permission(mut self, codename: &'static str, name: &'static str) -> Self {
        self.extra_permissions.push((codename, name));
        self
    }

    pub fn field_named(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }

    pub fn field_by_column(&self, column: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.column == column)
    }

    /// Permission codename for an action (`core.add_repo`).
    pub fn perm(&self, action: &str) -> String {
        format!("{}.{action}_{}", self.app_label, self.model_name)
    }

    /// Every permission codename of the model, with a description.
    pub fn all_permissions(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = ["add", "change", "delete", "view"]
            .iter()
            .map(|a| (self.perm(a), format!("Can {a} {}", self.verbose_name)))
            .collect();
        for (c, n) in &self.extra_permissions {
            v.push((format!("{}.{c}", self.app_label), n.to_string()));
        }
        v
    }

    pub fn str_of(&self, doc: &Document) -> String {
        (self.display)(doc)
    }
}

/// All registered models, by label.
#[derive(Debug, Default, Clone)]
pub struct Registry {
    models: BTreeMap<String, Arc<ModelMeta>>,
}

impl Registry {
    pub fn register(&mut self, m: ModelMeta) -> Arc<ModelMeta> {
        let m = Arc::new(m);
        self.models.insert(m.label.clone(), m.clone());
        m
    }

    pub fn get(&self, label: &str) -> Option<&Arc<ModelMeta>> {
        self.models.get(label)
    }

    /// Look up by app label and model name (admin URLs).
    pub fn get_model(&self, app: &str, model: &str) -> Option<&Arc<ModelMeta>> {
        self.models.get(&format!("{app}.{model}"))
    }

    pub fn by_route(&self, route: &str) -> Option<&Arc<ModelMeta>> {
        self.models.values().find(|m| m.api.route == Some(route))
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<ModelMeta>> {
        self.models.values()
    }

    /// Models with a foreign key to `label`: (model, field).
    pub fn dependents(&self, label: &str) -> Vec<(Arc<ModelMeta>, Field)> {
        let mut v = Vec::new();
        for m in self.models.values() {
            for f in &m.fields {
                if f.fk_target() == Some(label) {
                    v.push((m.clone(), f.clone()));
                }
            }
        }
        v
    }

    /// `label` and every model that embeds it through API expansion,
    /// transitively: their cached lists show its data.
    pub fn cache_dependents(&self, label: &str) -> Vec<Arc<ModelMeta>> {
        let mut out: Vec<Arc<ModelMeta>> = Vec::new();
        let mut todo = vec![label.to_string()];
        while let Some(l) = todo.pop() {
            if out.iter().any(|m| m.label == l) {
                continue;
            }
            if let Some(m) = self.models.get(&l) {
                out.push(m.clone());
            }
            for m in self.models.values() {
                let embeds = m
                    .api
                    .expand
                    .iter()
                    .any(|f| m.field_named(f).and_then(|f| f.fk_target()) == Some(l.as_str()));
                if embeds {
                    todo.push(m.label.clone());
                }
            }
        }
        out
    }

    /// Check that every foreign key, lookup and option names a real field.
    pub fn validate(&self) -> anyhow::Result<()> {
        for m in self.models.values() {
            for f in &m.fields {
                if let Some(to) = f.fk_target()
                    && !self.models.contains_key(to)
                {
                    anyhow::bail!("{}.{} points to unknown model {to}", m.label, f.name);
                }
            }
            let names = m
                .admin
                .list_display
                .iter()
                .chain(&m.admin.search_fields)
                .chain(&m.admin.list_filter)
                .chain(&m.api.filter_fields);
            for n in names {
                self.resolve_lookup(m, n)
                    .map_err(|e| anyhow::anyhow!("{}: {e}", m.label))?;
            }
            for n in m.api.expand.iter().chain(&m.api.exclude).chain(&m.ordering) {
                let n = n.trim_start_matches('-');
                if m.field_named(n).is_none() {
                    anyhow::bail!("{}: unknown field {n}", m.label);
                }
            }
            for group in m.unique_together.iter().chain(&m.indexes) {
                for n in group {
                    if m.field_named(n).is_none() {
                        anyhow::bail!("{}: unknown field {n} in index", m.label);
                    }
                }
            }
        }
        Ok(())
    }

    /// Resolve `repo__owner__name` from `meta` into the chain of
    /// (model, field) it traverses; the last element is the target field.
    pub fn resolve_lookup(
        &self,
        meta: &Arc<ModelMeta>,
        path: &str,
    ) -> anyhow::Result<Vec<(Arc<ModelMeta>, Field)>> {
        let mut chain = Vec::new();
        let mut current = meta.clone();
        let parts: Vec<&str> = path.split("__").collect();
        for (i, part) in parts.iter().enumerate() {
            let f = current
                .field_named(part)
                .ok_or_else(|| anyhow::anyhow!("unknown field `{part}` in `{path}`"))?
                .clone();
            let next = if i + 1 < parts.len() {
                let to = f
                    .fk_target()
                    .ok_or_else(|| anyhow::anyhow!("`{part}` in `{path}` is not a relation"))?;
                Some(
                    self.models
                        .get(to)
                        .ok_or_else(|| anyhow::anyhow!("unknown model {to}"))?
                        .clone(),
                )
            } else {
                None
            };
            chain.push((current.clone(), f));
            if let Some(n) = next {
                current = n;
            }
        }
        Ok(chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Registry {
        let mut r = Registry::default();
        r.register(
            ModelMeta::new("t", "owner", "owner")
                .field(Field::char("name", 10))
                .api(ApiOptions::default()),
        );
        r.register(
            ModelMeta::new("t", "repo", "repo")
                .field(Field::char("name", 10))
                .field(Field::foreign_key("owner", "t.owner", OnDelete::Cascade))
                .api(ApiOptions {
                    expand: vec!["owner"],
                    ..Default::default()
                }),
        );
        r.register(
            ModelMeta::new("t", "result", "result")
                .field(Field::foreign_key("repo", "t.repo", OnDelete::Cascade))
                .api(ApiOptions {
                    expand: vec!["repo"],
                    ..Default::default()
                }),
        );
        r
    }

    #[test]
    fn foreign_keys_use_django_columns() {
        let f = Field::foreign_key("owner", "t.owner", OnDelete::Cascade);
        assert_eq!(f.column, "owner_id");
        assert_eq!(Field::id().column, "_id");
        assert_eq!(Field::char("name", 3).column, "name");
    }

    #[test]
    fn lookups_traverse_relations() {
        let r = registry();
        let m = r.get("t.result").unwrap().clone();
        let chain = r.resolve_lookup(&m, "repo__owner__name").unwrap();
        assert_eq!(chain.len(), 3);
        assert_eq!(chain[2].0.label, "t.owner");
        assert_eq!(chain[2].1.name, "name");
        assert!(r.resolve_lookup(&m, "repo__name__x").is_err());
        assert!(r.resolve_lookup(&m, "nope").is_err());
        r.validate().unwrap();
    }

    #[test]
    fn cache_dependents_follow_expansion() {
        let r = registry();
        let mut labels: Vec<String> = r
            .cache_dependents("t.owner")
            .iter()
            .map(|m| m.label.clone())
            .collect();
        labels.sort();
        assert_eq!(labels, ["t.owner", "t.repo", "t.result"]);
        assert_eq!(r.dependents("t.repo").len(), 1);
    }

    #[test]
    fn required_follows_null_blank_default() {
        assert!(Field::char("a", 1).required());
        assert!(!Field::char("a", 1).optional().required());
        assert!(!Field::bool("a").required());
        assert!(!Field::datetime("a").auto_now().required());
        assert!(!Field::id().required());
    }
}
