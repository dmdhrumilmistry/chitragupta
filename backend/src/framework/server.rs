//! The HTTP server: routes and the middleware stack.

use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect};
use axum::routing::get;
use tower_http::trace::TraceLayer;

use super::app::App;
use super::middleware;

async fn health(State(app): State<App>) -> impl IntoResponse {
    match app.ping().await {
        Ok(()) => (
            StatusCode::OK,
            axum::Json(serde_json::json!({"status": "ok"})),
        ),
        Err(e) => {
            tracing::error!(error = %e, "health check failed");
            (
                StatusCode::SERVICE_UNAVAILABLE,
                axum::Json(serde_json::json!({"status": "unavailable"})),
            )
        }
    }
}

/// The full application: `/admin/`, the app's routes (`extra`), `/healthz`,
/// wrapped in the middleware stack.
pub fn router(app: App, extra: Router<App>) -> Router {
    Router::new()
        .route("/", get(|| async { Redirect::to("/admin/") }))
        .route("/healthz", get(health))
        .route("/admin", get(|| async { Redirect::permanent("/admin/") }))
        .merge(super::admin::routes())
        .merge(extra)
        // Innermost first: the sanitizer sees bodies within the size limit.
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            middleware::sanitizer,
        ))
        .layer(tower_http::limit::RequestBodyLimitLayer::new(
            middleware::MAX_BODY,
        ))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            middleware::security_headers,
        ))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            middleware::allowed_hosts,
        ))
        .layer(tower_http::timeout::TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(60),
        ))
        .layer(TraceLayer::new_for_http())
        .with_state(app)
}

pub async fn serve(
    app: App,
    extra: Router<App>,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> anyhow::Result<()> {
    let listener = tokio::net::TcpListener::bind(&app.settings.bind).await?;
    tracing::info!(addr = %listener.local_addr()?, "listening");
    axum::serve(listener, router(app, extra))
        .with_graceful_shutdown(shutdown)
        .await?;
    Ok(())
}
