//! `POST /webhooks/github`: GitHub tells us when something changed, so a
//! push is scanned and an alert is imported within moments instead of at
//! the next nightly run.
//!
//! Every delivery must carry `X-Hub-Signature-256`, the HMAC-SHA256 of the
//! body under `GITHUB_WEBHOOK_SECRET`; without the secret the endpoint is
//! off (404). Deliveries are handled once (`X-GitHub-Delivery`), and the
//! answer lists the tasks queued, so GitHub's delivery log says what each
//! did.
//!
//! | event | action |
//! |---|---|
//! | `push` | scan the repository (only new commits) |
//! | `secret_scanning_alert` | import its secret scanning alerts |
//! | `code_scanning_alert` | import its code scanning alerts |
//! | `dependabot_alert` | import its Dependabot alerts |
//! | `repository`, `installation_repositories` | fetch the owner's repositories |
//! | `ping` | answer `pong` |
//!
//! A repository we do not know yet, of an owner we do, has the owner's
//! repositories fetched first.

use std::time::Duration;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use hmac::{Hmac, Mac};
use mongodb::bson::{Document, doc};
use serde_json::{Value, json};
use sha2::Sha256;

use super::models::{ASSET, REPO, REPO_OWNER};
use super::sources::{FETCH_CODE_SCANNING, FETCH_SECRET_SCANNING};
use super::tasks::{FETCH_DEPENDABOT, FETCH_OWNER_REPOS, SCAN_REPO};
use crate::framework::App;
use crate::framework::tasks::Kwargs;

pub const PATH: &str = "/webhooks/github";

/// How long a delivery id is remembered (GitHub redelivers on request).
const SEEN_FOR: Duration = Duration::from_secs(3 * 24 * 3600);

pub fn routes() -> axum::Router<App> {
    axum::Router::new().route(PATH, post(receive))
}

/// Whether `signature` (`sha256=<hex>`) is the HMAC of `body` under
/// `secret`, compared in constant time.
pub fn signature_ok(secret: &str, body: &[u8], signature: &str) -> bool {
    let Some(hex_sig) = signature.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("any key length");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

fn answer(status: StatusCode, body: Value) -> Response {
    (status, Json(body)).into_response()
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> &'a str {
    h.get(name).and_then(|v| v.to_str().ok()).unwrap_or("")
}

async fn receive(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Some(secret) = app.settings.github.webhook_secret.as_deref() else {
        return answer(StatusCode::NOT_FOUND, json!({"detail": "Not found."}));
    };
    if !signature_ok(secret, &body, header(&headers, "x-hub-signature-256")) {
        tracing::warn!("GitHub webhook with a missing or wrong signature");
        return answer(
            StatusCode::UNAUTHORIZED,
            json!({"detail": "Bad or missing X-Hub-Signature-256."}),
        );
    }
    let event = header(&headers, "x-github-event").to_string();
    let delivery = header(&headers, "x-github-delivery").to_string();
    if !delivery.is_empty() {
        let key = format!("webhook:github:{delivery}");
        if app.cache.incr_expiring(&key, SEEN_FOR).await > 1 {
            return answer(StatusCode::OK, json!({"ok": true, "duplicate": true}));
        }
    }
    let Ok(payload) = serde_json::from_slice::<Value>(&body) else {
        return answer(
            StatusCode::BAD_REQUEST,
            json!({"detail": "The body is not JSON."}),
        );
    };
    match handle(&app, &event, &payload).await {
        Ok(out) => {
            tracing::info!(
                event,
                delivery,
                queued = out["queued"].as_array().map_or(0, Vec::len),
                "GitHub webhook"
            );
            let status = if out["queued"].as_array().is_some_and(|q| !q.is_empty()) {
                StatusCode::ACCEPTED
            } else {
                StatusCode::OK
            };
            answer(status, out)
        }
        Err(e) => {
            tracing::error!(
                event,
                delivery,
                error = format!("{e:#}"),
                "GitHub webhook failed"
            );
            // Let GitHub's log show the failure, so it can be redelivered.
            if !delivery.is_empty() {
                app.cache
                    .delete(&format!("webhook:github:{delivery}"))
                    .await;
            }
            answer(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({"detail": "The delivery could not be handled."}),
            )
        }
    }
}

/// A queued task, as the answer reports it.
async fn queue(app: &App, task: &str, kwargs: Value) -> anyhow::Result<Value> {
    let kw: Kwargs = kwargs.as_object().cloned().unwrap_or_default();
    let bound = app.tasks.bind(task, &[], &kw).map_err(anyhow::Error::msg)?;
    let id = app.queue.enqueue(task, bound).await?;
    Ok(json!({"task": task, "id": id}))
}

fn ignored(why: &str) -> Value {
    json!({"ok": true, "queued": [], "ignored": why})
}

/// The repository a payload is about, by clone URL (how repositories are
/// stored) or by owner and name.
async fn find_repo(app: &App, repo: &Value) -> anyhow::Result<Option<Document>> {
    let repos = app.objects(REPO)?;
    for key in ["clone_url", "html_url"] {
        if let Some(url) = repo[key].as_str() {
            let url = if url.ends_with(".git") {
                url.to_string()
            } else {
                format!("{url}.git")
            };
            if let Some(d) = repos.find_one(doc! {"https_url": url}).await? {
                return Ok(Some(d));
            }
        }
    }
    let (Some(owner), Some(name)) = (repo["owner"]["login"].as_str(), repo["name"].as_str()) else {
        return Ok(None);
    };
    let Some(o) = find_owner(app, owner).await? else {
        return Ok(None);
    };
    Ok(repos
        .find_one(doc! {"owner_id": o.get_object_id("_id")?, "name": name})
        .await?)
}

async fn find_owner(app: &App, login: &str) -> anyhow::Result<Option<Document>> {
    Ok(app
        .objects(REPO_OWNER)?
        .find_one(doc! {"name": login})
        .await?)
}

/// Queue a fetch of `login`'s repositories, if we know the owner.
async fn fetch_owner(app: &App, login: &str) -> anyhow::Result<Option<Value>> {
    match find_owner(app, login).await? {
        Some(o) => Ok(Some(
            queue(
                app,
                FETCH_OWNER_REPOS,
                json!({"instance_pk": o.get_object_id("_id")?.to_hex()}),
            )
            .await?,
        )),
        None => Ok(None),
    }
}

async fn assets_of(app: &App, repo: &Document) -> anyhow::Result<Vec<String>> {
    Ok(app
        .objects(ASSET)?
        .all(doc! {"repo_id": repo.get_object_id("_id")?})
        .await?
        .iter()
        .filter_map(|a| a.get_object_id("_id").ok().map(|i| i.to_hex()))
        .collect())
}

pub async fn handle(app: &App, event: &str, p: &Value) -> anyhow::Result<Value> {
    match event {
        "ping" => return Ok(json!({"ok": true, "queued": [], "pong": true})),
        "repository" | "installation_repositories" => {
            let logins: Vec<&str> = if event == "repository" {
                p["repository"]["owner"]["login"]
                    .as_str()
                    .into_iter()
                    .collect()
            } else {
                p["installation"]["account"]["login"]
                    .as_str()
                    .into_iter()
                    .collect()
            };
            let mut queued = vec![];
            for login in logins {
                queued.extend(fetch_owner(app, login).await?);
            }
            if queued.is_empty() {
                return Ok(ignored("unknown owner"));
            }
            return Ok(json!({"ok": true, "queued": queued}));
        }
        "push" | "secret_scanning_alert" | "code_scanning_alert" | "dependabot_alert" => {}
        _ => return Ok(ignored("event not handled")),
    }
    if event == "push" && p["deleted"].as_bool() == Some(true) {
        return Ok(ignored("a branch or tag was deleted"));
    }
    let Some(repo) = find_repo(app, &p["repository"]).await? else {
        // A repository we have not fetched yet: fetch its owner's, and let
        // the nightly runs (or the next push) take it from there.
        let login = p["repository"]["owner"]["login"].as_str().unwrap_or("");
        return Ok(match fetch_owner(app, login).await? {
            Some(q) => {
                json!({"ok": true, "queued": [q], "note": "unknown repository: fetching its owner's repositories"})
            }
            None => ignored("unknown repository"),
        });
    };
    let repo_pk = repo.get_object_id("_id")?.to_hex();
    let mut queued = vec![];
    match event {
        "push" => queued.push(queue(app, SCAN_REPO, json!({"repo_pk": &repo_pk})).await?),
        "secret_scanning_alert" => {
            queued.push(queue(app, FETCH_SECRET_SCANNING, json!({"repo_pk": &repo_pk})).await?)
        }
        _ => {
            let task = if event == "code_scanning_alert" {
                FETCH_CODE_SCANNING
            } else {
                FETCH_DEPENDABOT
            };
            for asset in assets_of(app, &repo).await? {
                queued.push(queue(app, task, json!({"asset_pk": asset})).await?);
            }
            if queued.is_empty() {
                return Ok(ignored("the repository has no asset to import into"));
            }
        }
    }
    Ok(json!({"ok": true, "repo": repo_pk, "queued": queued}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, body: &[u8]) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn signatures() {
        let secret = format!("s-{}", std::process::id());
        let body = br#"{"zen":"<b>keep it logically awesome</b>"}"#;
        let good = sign(&secret, body);
        assert!(signature_ok(&secret, body, &good));
        assert!(!signature_ok(&secret, b"{}", &good));
        assert!(!signature_ok("other", body, &good));
        assert!(!signature_ok(
            &secret,
            body,
            good.trim_start_matches("sha256=")
        ));
        assert!(!signature_ok(&secret, body, "sha256=zz"));
        assert!(!signature_ok(&secret, body, ""));
    }
}
