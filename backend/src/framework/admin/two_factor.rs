//! Two-factor sign-in in the admin: the code step after the password, and
//! each user's page to turn it on, get new recovery codes or turn it off.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use mongodb::bson::oid::ObjectId;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{AdminResult, Ctx, Form, login_page, render, server_error, start_session};
use crate::framework::app::App;
use crate::framework::audit;
use crate::framework::auth::two_factor::{self, Checked};
use crate::framework::auth::{self, User, hashers, session, totp};
use crate::framework::orm::Model;

pub const PATH: &str = "/admin/two_factor/";
const ISSUER: &str = "Chitragupta";
const CHALLENGE_TTL: std::time::Duration = std::time::Duration::from_secs(5 * 60);
const LOCKED: &str =
    "Too many failed attempts. This account is locked for a while; try again later.";

fn challenge_key(token: &str) -> String {
    format!(
        "2fa-login:{}",
        hex::encode(Sha256::digest(token.as_bytes()))
    )
}

fn forbidden_csrf(e: &str) -> Response {
    (
        StatusCode::FORBIDDEN,
        Html(format!("<h1>403 Forbidden</h1><p>{e}</p>")),
    )
        .into_response()
}

/// After the right password: ask for the code. The pending login waits in
/// the cache under a random token for a few minutes.
pub(super) async fn challenge(
    app: &App,
    headers: &HeaderMap,
    user: &User,
    next: &str,
    error: Option<&str>,
) -> Response {
    let token = session::random_token(40);
    app.cache
        .set_json(
            &challenge_key(&token),
            &json!({"user": user.id.to_hex(), "username": user.username, "next": next}),
            Some(CHALLENGE_TTL),
        )
        .await;
    code_page(app, headers, &token, error)
}

fn code_page(app: &App, headers: &HeaderMap, token: &str, error: Option<&str>) -> Response {
    let (csrf, new) = session::csrf_token(headers);
    let mut res = render(
        app,
        "login_2fa.html",
        json!({"title": "Two-factor sign-in", "heading": "Two-factor sign-in",
               "csrf_token": csrf, "challenge": token, "error": error}),
    );
    if new {
        res.headers_mut()
            .append(header::SET_COOKIE, session::csrf_cookie(app, &csrf));
    }
    res
}

/// `POST /admin/login/verify/`: the code, then the session.
pub async fn verify(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let form = Form::parse(&body);
    if let Err(e) = session::check_csrf(&app, &headers, form.get(session::CSRF_FIELD)) {
        return forbidden_csrf(e);
    }
    let token = form.get("challenge").unwrap_or("");
    let key = challenge_key(token);
    let pending = app.cache.get_json(&key).await;
    let Some((user_id, username, next)) = pending.as_ref().and_then(|p| {
        Some((
            ObjectId::parse_str(p["user"].as_str()?).ok()?,
            p["username"].as_str()?.to_string(),
            p["next"].as_str().unwrap_or("").to_string(),
        ))
    }) else {
        return login_page(
            &app,
            &headers,
            String::new(),
            "",
            Some("Your sign-in timed out. Please log in again."),
        );
    };
    if auth::is_locked(&app, &username).await {
        app.cache.delete(&key).await;
        return login_page(&app, &headers, next, &username, Some(LOCKED));
    }
    let checked = two_factor::check(&app, user_id, form.get("code").unwrap_or("")).await;
    if checked == Checked::Wrong {
        tracing::warn!(username, "two-factor code wrong");
        auth::login_failed(&app, &username).await;
        if auth::is_locked(&app, &username).await {
            app.cache.delete(&key).await;
            return login_page(&app, &headers, next, &username, Some(LOCKED));
        }
        return code_page(
            &app,
            &headers,
            token,
            Some("That code is not right. Enter the code your app shows now, or a recovery code."),
        );
    }
    app.cache.delete(&key).await;
    auth::clear_failures(&app, &username).await;
    let user = match User::objects(&app).get(user_id).await {
        Ok(Some(u)) if u.is_active && u.is_staff => u,
        Ok(_) => {
            return login_page(
                &app,
                &headers,
                next,
                &username,
                Some("This account cannot log in."),
            );
        }
        Err(e) => return server_error(e),
    };
    let message = match checked {
        Checked::Recovery { left } => Some(format!(
            "You signed in with a recovery code. You have {left} left{}",
            if left <= 3 {
                ": get new ones on your two-factor page."
            } else {
                "."
            }
        )),
        _ => None,
    };
    start_session(&app, &headers, &user, &next, message).await
}

// ------------------------------------------------------------ own page

pub async fn page(State(app): State<App>, headers: HeaderMap) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, PATH).await?;
    render_page(&ctx, None, None).await
}

/// Group a secret in fours, for typing it in by hand.
fn grouped(secret: &str) -> String {
    secret
        .as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

async fn render_page(
    ctx: &Ctx,
    error: Option<&str>,
    codes: Option<(Vec<String>, &str)>,
) -> AdminResult {
    let app = &ctx.app;
    let mut v = json!({
        "title": "Two-factor sign-in", "heading": "Two-factor sign-in",
        "breadcrumbs": [{"label": "Two-factor sign-in", "url": Value::Null}],
        "enabled": ctx.user.otp_enabled,
        "required": app.settings.require_two_factor,
        "error": error,
    });
    let o = v.as_object_mut().unwrap();
    if let Some((codes, text)) = codes {
        o.insert("codes".into(), json!(codes));
        o.insert("codes_text".into(), json!(text));
    } else if ctx.user.otp_enabled {
        o.insert(
            "left".into(),
            json!(two_factor::recovery_left(app, ctx.user.id).await),
        );
    } else {
        let secret = two_factor::pending_secret(app, ctx.user.id).await;
        let uri = totp::uri(&secret, ISSUER, &ctx.user.username);
        let svg = totp::qr_svg(&uri);
        // Inline SVG, without its XML prolog.
        let svg = svg
            .find("<svg")
            .map(|i| svg[i..].to_string())
            .unwrap_or_default();
        o.insert("qr".into(), json!(svg));
        o.insert("secret".into(), json!(grouped(&secret)));
    }
    Ok(ctx.render("two_factor.html", v).await)
}

async fn log(ctx: &Ctx, action: &str, message: &str) {
    if let Some(meta) = ctx.app.registry.get(auth::USER) {
        audit::record(
            &ctx.app,
            &ctx.user.username,
            meta,
            Some((ctx.user.id, ctx.user.username.clone())),
            action,
            message,
        )
        .await;
    }
}

/// Check a code typed on this page; wrong codes count towards the lock,
/// as at login, so the page cannot be used to guess them.
async fn code_ok(ctx: &Ctx, code: &str) -> Result<Checked, &'static str> {
    if auth::is_locked(&ctx.app, &ctx.user.username).await {
        return Err(LOCKED);
    }
    match two_factor::check(&ctx.app, ctx.user.id, code).await {
        Checked::Wrong => {
            auth::login_failed(&ctx.app, &ctx.user.username).await;
            Err("That code is not right.")
        }
        ok => {
            auth::clear_failures(&ctx.app, &ctx.user.username).await;
            Ok(ok)
        }
    }
}

pub async fn save(State(app): State<App>, headers: HeaderMap, body: Bytes) -> AdminResult {
    let ctx = Ctx::staff(&app, &headers, PATH).await?;
    let form = Form::parse(&body);
    ctx.check_csrf(&headers, &form)?;
    let code = form.get("code").unwrap_or("");
    match form.get("action") {
        Some("enable") if !ctx.user.otp_enabled => {
            if auth::is_locked(&app, &ctx.user.username).await {
                return render_page(&ctx, Some(LOCKED), None).await;
            }
            match two_factor::enable(&app, ctx.user.id, code).await {
                Ok(codes) => {
                    tracing::info!(username = %ctx.user.username, "two-factor turned on");
                    log(&ctx, "two_factor_on", "Turned on two-factor sign-in.").await;
                    // Sessions that only had the password end.
                    session::delete_for_user(&app, ctx.user.id, ctx.identity.session_key()).await;
                    render_page(
                        &ctx,
                        None,
                        Some((
                            codes,
                            "Two-factor sign-in is on. From now on you will be asked for a code from your app after your password.",
                        )),
                    )
                    .await
                }
                Err(e) => {
                    auth::login_failed(&app, &ctx.user.username).await;
                    render_page(&ctx, Some(e), None).await
                }
            }
        }
        Some("recovery") if ctx.user.otp_enabled => match code_ok(&ctx, code).await {
            Ok(_) => {
                let codes = two_factor::new_recovery_codes(&app, ctx.user.id)
                    .await
                    .map_err(server_error)?;
                log(
                    &ctx,
                    "recovery_codes",
                    "Made new two-factor recovery codes.",
                )
                .await;
                render_page(
                    &ctx,
                    None,
                    Some((
                        codes,
                        "Your new recovery codes. The old ones no longer work.",
                    )),
                )
                .await
            }
            Err(e) => render_page(&ctx, Some(e), None).await,
        },
        Some("disable") if ctx.user.otp_enabled && !app.settings.require_two_factor => {
            let password = form.get("password").unwrap_or("");
            if !hashers::check_password(password, &ctx.user.password).valid {
                auth::login_failed(&app, &ctx.user.username).await;
                return render_page(&ctx, Some("Your password is not right."), None).await;
            }
            if let Err(e) = code_ok(&ctx, code).await {
                return render_page(&ctx, Some(e), None).await;
            }
            two_factor::disable(&app, ctx.user.id)
                .await
                .map_err(server_error)?;
            tracing::warn!(username = %ctx.user.username, "two-factor turned off");
            log(&ctx, "two_factor_off", "Turned off two-factor sign-in.").await;
            ctx.message(
                "warning",
                "Two-factor sign-in is off: your password alone now signs you in.",
            )
            .await;
            Ok(Redirect::to(PATH).into_response())
        }
        _ => Ok(Redirect::to(PATH).into_response()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secrets_are_grouped_in_fours() {
        assert_eq!(super::grouped("ABCDEFGHIJ"), "ABCD EFGH IJ");
    }
}
