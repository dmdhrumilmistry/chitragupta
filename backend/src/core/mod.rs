//! The core app: repository owners, repositories, assets, secret scan
//! results and vulnerabilities; GitHub sync, Kubera secret scanning and
//! Dependabot import as background tasks; the `/api/core/` endpoints.

pub mod alerts;
pub mod dashboard;
pub mod digest;
pub mod github;
pub mod ignore;
pub mod issues;
pub mod mcp;
pub mod metrics;
pub mod models;
pub mod notify;
pub mod repo_actions;
pub mod repo_stats;
pub mod scanner;
pub mod sla;
pub mod sources;
pub mod tasks;
pub mod triage;
pub mod views;
pub mod webhooks;

use std::sync::Arc;

use anyhow::Result;
use mongodb::bson::doc;
use serde_json::json;
use tokio::sync::OnceCell;

use crate::framework::signals::{Event, Signal};
use crate::framework::{App, AppBuilder};

pub fn install(b: &mut AppBuilder) {
    models::register(b);
    ignore::register(b);
    sla::register(b);
    notify::register(b);
    crate::framework::notes::connect(b);
    tasks::register(&mut b.tasks);
    sources::register(&mut b.tasks);
    triage::register(&mut b.tasks);
    issues::register(&mut b.tasks);
    repo_stats::register(&mut b.tasks);
    digest::register(&mut b.tasks);
    b.template("dashboard.html", include_str!("templates/dashboard.html"));
    b.admin_link("Security overview", dashboard::URL);
    b.role(
        "Viewer",
        "Read-only: sees repositories, findings and the security overview.",
        &[
            "core.view_repoowner",
            "core.view_repo",
            "core.view_asset",
            "core.view_secretscanresult",
            "core.view_vulnerability",
        ],
    );
    b.role(
        "Triager",
        "A viewer who can also triage secrets and vulnerabilities and queue re-verification.",
        &[
            "core.view_repoowner",
            "core.view_repo",
            "core.view_asset",
            "core.view_secretscanresult",
            "core.change_secretscanresult",
            "core.view_vulnerability",
            "core.change_vulnerability",
        ],
    );
    b.role(
        "Operator",
        "Everything in the core app, and running background tasks (scans, imports, syncs).",
        &["core.*", crate::framework::admin::RUN_TASK_PERM],
    );
    b.signals
        .connect(Signal::PostSave, models::REPO_OWNER, owner_saved);
    b.signals
        .connect(Signal::PostSave, models::REPO, repo_saved);
    b.extension(Services::default());
}

/// A new GitHub owner: fetch its repositories in the background.
async fn owner_saved(app: App, ev: Event) -> Result<()> {
    if ev.created && ev.doc.get_str("platform").unwrap_or("github") == "github" {
        let id = ev.doc.get_object_id("_id")?.to_hex();
        app.delay(tasks::FETCH_OWNER_REPOS, json!({"instance_pk": id}))
            .await?;
    }
    Ok(())
}

/// A new repository: track it as an asset.
async fn repo_saved(app: App, ev: Event) -> Result<()> {
    if !ev.created {
        return Ok(());
    }
    let id = ev.doc.get_object_id("_id")?;
    app.objects(models::ASSET)?
        .get_or_create(
            doc! {"repo_id": id},
            doc! {
                "name": ev.doc.get_str("name").unwrap_or_default(),
                "domain": ev.doc.get_str("https_url").unwrap_or_default(),
            },
        )
        .await?;
    Ok(())
}

/// Clients built on first use (and replaceable in tests).
#[derive(Default)]
pub struct Services {
    github: OnceCell<Arc<github::GitHub>>,
    scanner: OnceCell<Arc<scanner::Scanner>>,
}

impl Services {
    /// Use these clients instead of building them from the settings.
    pub fn preset(github: Option<github::GitHub>, scanner: Option<scanner::Scanner>) -> Self {
        Self {
            github: github
                .map(|g| OnceCell::new_with(Some(Arc::new(g))))
                .unwrap_or_default(),
            scanner: scanner
                .map(|s| OnceCell::new_with(Some(Arc::new(s))))
                .unwrap_or_default(),
        }
    }
}

fn svc(app: &App) -> &Services {
    app.ext::<Services>()
        .expect("core::install registers the core services")
}

pub mod services {
    use std::sync::Arc;

    use anyhow::Result;

    use crate::core::github::GitHub;
    use crate::core::scanner::Scanner;
    use crate::framework::App;

    pub async fn github(app: &App) -> Result<Arc<GitHub>> {
        super::svc(app)
            .github
            .get_or_try_init(|| async { GitHub::from_settings(&app.settings.github).map(Arc::new) })
            .await
            .cloned()
    }

    pub async fn scanner(app: &App) -> Result<Arc<Scanner>> {
        let settings = app.settings.scan.clone();
        super::svc(app)
            .scanner
            .get_or_try_init(|| async move {
                tokio::task::spawn_blocking(move || Scanner::new(&settings).map(Arc::new)).await?
            })
            .await
            .cloned()
    }
}
