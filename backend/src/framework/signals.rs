//! Model signals (`post_save`, `post_delete`), like `django.db.models.signals`.
//!
//! Receivers run after the write, in the caller's task. A failing receiver
//! is logged and does not undo or fail the write.

use std::collections::HashMap;
use std::sync::Arc;

use futures::future::BoxFuture;
use mongodb::bson::Document;

use super::app::App;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signal {
    PostSave,
    PostDelete,
}

#[derive(Debug, Clone)]
pub struct Event {
    /// Model label (`core.repo`).
    pub model: String,
    /// The saved or deleted document.
    pub doc: Document,
    /// `post_save`: the object was just created.
    pub created: bool,
}

pub type Receiver = Arc<dyn Fn(App, Event) -> BoxFuture<'static, anyhow::Result<()>> + Send + Sync>;

#[derive(Default, Clone)]
pub struct Signals {
    receivers: HashMap<(Signal, String), Vec<Receiver>>,
}

impl Signals {
    pub fn connect<F, Fut>(&mut self, signal: Signal, model: &str, f: F)
    where
        F: Fn(App, Event) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = anyhow::Result<()>> + Send + 'static,
    {
        self.receivers
            .entry((signal, model.to_string()))
            .or_default()
            .push(Arc::new(move |app, ev| Box::pin(f(app, ev))));
    }

    pub fn has_receivers(&self, signal: Signal, model: &str) -> bool {
        self.receivers
            .get(&(signal, model.to_string()))
            .is_some_and(|v| !v.is_empty())
    }

    pub async fn send(&self, app: &App, signal: Signal, event: Event) {
        let Some(receivers) = self.receivers.get(&(signal, event.model.clone())) else {
            return;
        };
        for r in receivers {
            if let Err(e) = r(app.clone(), event.clone()).await {
                tracing::error!(
                    model = %event.model,
                    signal = ?signal,
                    error = format!("{e:#}"),
                    "signal receiver failed"
                );
            }
        }
    }
}
