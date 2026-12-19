//! The application object: settings, database, model registry, signals,
//! cache, task queue and templates, shared by the web server, the worker and
//! the scheduler. Apps (`crate::core`) install their models, signals, tasks
//! and services into an [`AppBuilder`].

use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use mongodb::{Client, Database};

use super::cache::Cache;
use super::orm::meta::{ModelMeta, Registry};
use super::signals::Signals;
use super::tasks::{TaskQueue, TaskRegistry};
use crate::settings::Settings;

#[derive(Clone)]
pub struct App(Arc<AppInner>);

/// A named set of permissions offered when managing a user.
#[derive(Debug, Clone)]
pub struct Role {
    pub name: &'static str,
    pub description: &'static str,
    pub permissions: Vec<&'static str>,
}

pub struct AppInner {
    pub settings: Settings,
    pub client: Client,
    pub db: Database,
    pub registry: Registry,
    pub signals: Signals,
    pub cache: Cache,
    pub queue: TaskQueue,
    pub tasks: TaskRegistry,
    pub templates: minijinja::Environment<'static>,
    /// Extra admin pages linked from the header and the index: (label, url).
    pub admin_links: Vec<(&'static str, &'static str)>,
    pub roles: Vec<Role>,
    extensions: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
}

impl std::ops::Deref for App {
    type Target = AppInner;
    fn deref(&self) -> &AppInner {
        &self.0
    }
}

pub struct AppBuilder {
    pub settings: Settings,
    pub registry: Registry,
    pub signals: Signals,
    pub tasks: TaskRegistry,
    /// Templates added to the admin's (name, source); they can extend `base.html`.
    pub templates: Vec<(&'static str, &'static str)>,
    pub admin_links: Vec<(&'static str, &'static str)>,
    pub roles: Vec<Role>,
    extensions: HashMap<TypeId, Arc<dyn Any + Send + Sync>>,
    /// Use the in-process cache and queue even if Redis URLs are set (tests).
    local_services: bool,
}

impl AppBuilder {
    pub fn new(settings: Settings) -> Self {
        let mut b = Self {
            settings,
            registry: Registry::default(),
            signals: Signals::default(),
            tasks: TaskRegistry::default(),
            templates: Vec::new(),
            admin_links: Vec::new(),
            roles: Vec::new(),
            extensions: HashMap::new(),
            local_services: false,
        };
        super::auth::install(&mut b);
        super::audit::install(&mut b);
        super::notes::install(&mut b);
        super::mail::install(&mut b);
        super::saved_views::install(&mut b);
        b
    }

    pub fn install(mut self, f: impl FnOnce(&mut AppBuilder)) -> Self {
        f(&mut self);
        self
    }

    pub fn register(&mut self, m: ModelMeta) {
        self.registry.register(m);
    }

    pub fn extension<T: Any + Send + Sync>(&mut self, value: T) {
        self.extensions.insert(TypeId::of::<T>(), Arc::new(value));
    }

    /// Add a template to the admin's environment.
    pub fn template(&mut self, name: &'static str, source: &'static str) {
        self.templates.push((name, source));
    }

    /// Link an extra admin page (for staff) from the header and the index.
    pub fn admin_link(&mut self, label: &'static str, url: &'static str) {
        self.admin_links.push((label, url));
    }

    /// Offer a role (a permission preset) on the user permissions page.
    pub fn role(
        &mut self,
        name: &'static str,
        description: &'static str,
        permissions: &[&'static str],
    ) {
        self.roles.push(Role {
            name,
            description,
            permissions: permissions.to_vec(),
        });
    }

    pub fn local_services(mut self) -> Self {
        self.local_services = true;
        self
    }

    pub async fn build(self) -> Result<App> {
        self.registry.validate()?;
        self.tasks.validate()?;
        let s = &self.settings;
        let mut opts = mongodb::options::ClientOptions::parse(&s.mongodb_uri)
            .await
            .context("parsing the MongoDB connection string")?;
        opts.app_name.get_or_insert_with(|| "chitragupta".into());
        let client = Client::with_options(opts)?;
        let db = client.database(&s.db_name);

        let cache = match (&s.cache_url, self.local_services) {
            (Some(url), false) => Cache::redis(url)
                .await
                .context("connecting to the Redis cache")?,
            _ => Cache::memory(),
        };
        let queue = match (&s.broker_url, self.local_services) {
            (Some(url), false) => TaskQueue::redis(url, s.task_result_ttl)
                .await
                .context("connecting to the Redis broker")?,
            _ => TaskQueue::memory(),
        };
        Ok(App(Arc::new(AppInner {
            templates: super::admin::templates_with(&self.templates)?,
            admin_links: self.admin_links,
            roles: self.roles,
            settings: self.settings,
            client,
            db,
            registry: self.registry,
            signals: self.signals,
            cache,
            queue,
            tasks: self.tasks,
            extensions: self.extensions,
        })))
    }
}

impl App {
    pub fn builder(settings: Settings) -> AppBuilder {
        AppBuilder::new(settings)
    }

    /// A service installed with [`AppBuilder::extension`].
    pub fn ext<T: Any + Send + Sync>(&self) -> Option<&T> {
        self.extensions
            .get(&TypeId::of::<T>())
            .and_then(|v| v.downcast_ref::<T>())
    }

    pub fn model(&self, label: &str) -> Result<Arc<ModelMeta>> {
        self.registry
            .get(label)
            .cloned()
            .with_context(|| format!("model {label} is not registered"))
    }

    /// Manager for a model by label (`app.objects("core.repo")`).
    pub fn objects(&self, label: &str) -> Result<super::orm::Objects> {
        Ok(super::orm::Objects::new(self.clone(), self.model(label)?))
    }

    /// Queue a task by name with keyword arguments; returns the task id.
    pub async fn delay(&self, task: &str, kwargs: serde_json::Value) -> Result<String> {
        let kwargs = match kwargs {
            serde_json::Value::Object(m) => m,
            serde_json::Value::Null => Default::default(),
            _ => anyhow::bail!("task keyword arguments must be an object"),
        };
        let bound = self
            .tasks
            .bind(task, &[], &kwargs)
            .map_err(|e| anyhow::anyhow!(e))?;
        self.queue.enqueue(&self.tasks.canonical(task), bound).await
    }

    /// Check the database connection.
    pub async fn ping(&self) -> Result<()> {
        self.db
            .run_command(mongodb::bson::doc! {"ping": 1})
            .await
            .context("MongoDB is not reachable")?;
        Ok(())
    }
}
