//! Chitragupta: vulnerability management and analysis.
//!
//! * [`framework`]: a Django-like web framework (models, admin, REST API,
//!   auth, tasks) on axum and MongoDB.
//! * [`core`]: the application: GitHub owners and repositories, secret
//!   scanning with Kubera, Dependabot alerts.

pub mod core;
pub mod framework;
pub mod settings;

pub use framework::App;
pub use settings::Settings;

/// Build the application with every app installed.
pub async fn build_app(settings: Settings) -> anyhow::Result<App> {
    App::builder(settings).install(core::install).build().await
}

/// Build the application with the in-process cache and queue (tests).
pub async fn build_local_app(settings: Settings) -> anyhow::Result<App> {
    App::builder(settings)
        .install(core::install)
        .local_services()
        .build()
        .await
}
