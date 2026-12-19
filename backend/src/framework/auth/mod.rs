//! Users, permissions, API tokens and request authentication
//! (`django.contrib.auth` plus Django REST framework's Basic, Token and
//! Session authentication).
//!
//! Users live in Django's `auth_user` collection with the same fields, so
//! accounts made with `manage.py createsuperuser` keep working. Model
//! permissions are codenames (`core.add_repo`) stored on the user in
//! `permissions`; superusers have every permission.

pub mod hashers;
pub mod session;
pub mod totp;
pub mod two_factor;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use mongodb::bson::{self, Bson, doc, oid::ObjectId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::app::{App, AppBuilder};
use super::orm::meta::{ActionRequest, AdminAction, AdminOptions, Field, ModelMeta, OnDelete};
use super::orm::{Model, OrmError};

pub const USER: &str = "auth.user";
pub const TOKEN: &str = "framework.apitoken";

pub fn install(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("auth", "user", "user")
            .field(Field::char("password", 128).hidden().read_only())
            .field(Field::datetime("last_login").optional().read_only())
            .field(
                Field::bool("is_superuser")
                    .verbose("superuser status")
                    .help("Designates that this user has all permissions without explicitly assigning them."),
            )
            .field(Field::char("username", 150).unique())
            .field(Field::char("first_name", 150).blank())
            .field(Field::char("last_name", 150).blank())
            .field(Field::email("email").blank().verbose("email address"))
            .field(
                Field::bool("is_staff")
                    .verbose("staff status")
                    .help("Designates whether the user can log into the admin site."),
            )
            .field(
                Field::bool("is_active")
                    .default(Bson::Boolean(true))
                    .verbose("active"),
            )
            .field(
                Field::datetime("date_joined")
                    .default_fn(super::orm::value::now)
                    .read_only(),
            )
            .field(
                Field::string_list("permissions")
                    .blank()
                    .verbose("user permissions")
                    .help("Permission codenames, one per line (e.g. core.change_repo, or core.* for every core permission)."),
            )
            .field(
                Field::bool("otp_enabled")
                    .read_only()
                    .verbose("two-factor")
                    .help("Signs in with a code from an authenticator app as well as the password."),
            )
            .field(Field::char("otp_secret", 64).optional().hidden().read_only())
            .field(Field::string_list("otp_recovery").blank().hidden().read_only())
            .field(Field::int("otp_last_step").optional().hidden().read_only())
            .ordering(&["username"])
            .display(|d| d.get_str("username").unwrap_or("").to_string())
            .admin(AdminOptions {
                list_display: vec![
                    "username",
                    "email",
                    "first_name",
                    "last_name",
                    "is_active",
                    "is_staff",
                    "is_superuser",
                    "otp_enabled",
                    "last_login",
                    "date_joined",
                ],
                search_fields: vec!["username", "first_name", "last_name", "email"],
                list_filter: vec![
                    "is_active",
                    "is_staff",
                    "is_superuser",
                    "otp_enabled",
                    "last_login",
                    "date_joined",
                ],
                list_per_page: 100,
                actions: vec![
                    AdminAction::new("activate", "Activate selected users", |r| async move {
                        set_active(r, true).await
                    }),
                    AdminAction::new("deactivate", "Deactivate selected users", |r| async move {
                        set_active(r, false).await
                    }),
                    AdminAction::new(
                        "reset_two_factor",
                        "Turn off two-factor for selected users",
                        reset_two_factor,
                    ),
                ],
                ..Default::default()
            }),
    );
    b.register(
        ModelMeta::new("framework", "apitoken", "API token")
            .field(Field::foreign_key("user", USER, OnDelete::Cascade))
            .field(Field::char("name", 100))
            .field(Field::char("prefix", 16).read_only())
            .field(Field::char("key_hash", 64).hidden().read_only().unique())
            .field(Field::datetime("created_at").auto_now_add())
            .field(Field::datetime("last_used_at").optional().read_only())
            .field(
                Field::datetime("expires_at")
                    .optional()
                    .expiry()
                    .verbose("expires")
                    .help("When the token stops working. Left empty, a new token expires after API_TOKEN_TTL_DAYS (90 days unless set otherwise)."),
            )
            .index(&["expires_at"])
            .ordering(&["-created_at"])
            .display(|d| {
                format!(
                    "{} ({}…)",
                    d.get_str("name").unwrap_or(""),
                    d.get_str("prefix").unwrap_or("")
                )
            })
            .admin(AdminOptions {
                list_display: vec![
                    "name",
                    "user",
                    "prefix",
                    "created_at",
                    "last_used_at",
                    "expires_at",
                ],
                search_fields: vec!["name", "prefix", "user__username"],
                list_filter: vec!["user", "expires_at", "created_at", "last_used_at"],
                list_per_page: 100,
                ..Default::default()
            }),
    );
}

/// Bulk (de)activation, never of oneself, and of superusers only by a
/// superuser.
async fn set_active(r: ActionRequest, active: bool) -> anyhow::Result<String> {
    let users = r.app.objects(USER)?;
    let actor = users
        .find_one(doc! {"username": &r.username})
        .await?
        .ok_or_else(|| anyhow::anyhow!("unknown user"))?;
    let mut filter = doc! {
        "_id": {"$in": r.ids.iter().filter(|i| Some(**i) != actor.get_object_id("_id").ok()).collect::<Vec<_>>()},
    };
    if !actor.get_bool("is_superuser").unwrap_or(false) {
        filter.insert("is_superuser", doc! {"$ne": true});
    }
    let n = users
        .update_where(filter, doc! {"is_active": active})
        .await?;
    let skipped = r.ids.len() as u64 - n.min(r.ids.len() as u64);
    let mut msg = format!(
        "{n} user{} {}.",
        if n == 1 { " was" } else { "s were" },
        if active { "activated" } else { "deactivated" }
    );
    if skipped > 0 {
        msg.push_str(&format!(
            " {skipped} left as they were (already so, yourself, or a superuser)."
        ));
    }
    Ok(msg)
}

/// For someone who lost their phone and their recovery codes: superusers
/// only, and never for oneself (that is done on one's own two-factor page).
async fn reset_two_factor(r: ActionRequest) -> anyhow::Result<String> {
    let users = r.app.objects(USER)?;
    let actor = users
        .find_one(doc! {"username": &r.username})
        .await?
        .ok_or_else(|| anyhow::anyhow!("unknown user"))?;
    anyhow::ensure!(
        actor.get_bool("is_superuser").unwrap_or(false),
        "Only superusers can turn off someone else's two-factor sign-in."
    );
    let me = actor.get_object_id("_id").ok();
    let mut n = 0;
    for id in r.ids.iter().filter(|i| Some(**i) != me) {
        if users.count(doc! {"_id": id, "otp_enabled": true}).await? > 0 {
            two_factor::disable(&r.app, *id).await?;
            session::delete_for_user(&r.app, *id, None).await;
            n += 1;
        }
    }
    tracing::warn!(by = %r.username, users = n, "two-factor turned off by a superuser");
    Ok(format!(
        "Two-factor sign-in was turned off for {n} user{}; they were logged out and can set it up again.",
        if n == 1 { "" } else { "s" }
    ))
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub first_name: String,
    #[serde(default)]
    pub last_name: String,
    #[serde(default)]
    pub is_staff: bool,
    #[serde(default)]
    pub is_superuser: bool,
    #[serde(default = "default_true")]
    pub is_active: bool,
    #[serde(default)]
    pub last_login: Option<bson::DateTime>,
    #[serde(default)]
    pub date_joined: Option<bson::DateTime>,
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub otp_enabled: bool,
}

impl Model for User {
    const LABEL: &'static str = USER;
    fn id(&self) -> ObjectId {
        self.id
    }
}

impl User {
    /// `user.has_perm("core.add_repo")`.
    pub fn has_perm(&self, perm: &str) -> bool {
        if !self.is_active {
            return false;
        }
        if self.is_superuser {
            return true;
        }
        let app = perm.split('.').next().unwrap_or("");
        self.permissions
            .iter()
            .any(|p| p == perm || *p == format!("{app}.*"))
    }

    /// Any permission on the model (whether the admin lists it).
    pub fn has_module_perms(&self, app_label: &str) -> bool {
        self.is_active
            && (self.is_superuser
                || self
                    .permissions
                    .iter()
                    .any(|p| p.starts_with(&format!("{app_label}."))))
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CreateUserError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Orm(#[from] OrmError),
}

/// `User.objects.create_user` / `create_superuser`.
pub async fn create_user(
    app: &App,
    username: &str,
    email: &str,
    password: Option<&str>,
    superuser: bool,
) -> Result<User, CreateUserError> {
    let username = username.trim();
    if username.is_empty() || username.chars().count() > 150 {
        return Err(CreateUserError::Invalid(
            "username must be 1-150 characters".into(),
        ));
    }
    if !username
        .chars()
        .all(|c| c.is_alphanumeric() || "@.+-_".contains(c))
    {
        return Err(CreateUserError::Invalid(
            "username may contain only letters, numbers, and @/./+/-/_ characters".into(),
        ));
    }
    let objects = User::objects(app);
    if objects.count(doc! {"username": username}).await? > 0 {
        return Err(CreateUserError::Invalid(
            "A user with that username already exists.".into(),
        ));
    }
    let password = match password {
        Some(p) => hashers::make_password(p),
        None => hashers::make_unusable_password(),
    };
    let d = doc! {
        "username": username,
        "email": email.trim(),
        "password": password,
        "is_staff": superuser,
        "is_superuser": superuser,
        "is_active": true,
    };
    let d = objects.objects.create(d).await?;
    Ok(bson::from_document(d).map_err(OrmError::from)?)
}

pub async fn set_password(app: &App, user_id: ObjectId, raw: &str) -> Result<(), OrmError> {
    User::objects(app)
        .update(user_id, doc! {"password": hashers::make_password(raw)})
        .await?;
    Ok(())
}

fn failures_key(username: &str) -> String {
    format!("login-failures:{}", hash_key(&username.to_lowercase()))
}

/// Whether `username` is locked after too many failed logins
/// (`LOGIN_MAX_FAILURES` within `LOGIN_LOCKOUT_SECONDS`).
pub async fn is_locked(app: &App, username: &str) -> bool {
    let max = app.settings.login_max_failures;
    max > 0
        && app
            .cache
            .get_raw(&failures_key(username))
            .await
            .and_then(|v| v.parse::<i64>().ok())
            .is_some_and(|n| n >= max as i64)
}

/// Count a failed login (a wrong password or a wrong two-factor code).
pub async fn login_failed(app: &App, username: &str) {
    if app.settings.login_max_failures == 0 {
        return;
    }
    let n = app
        .cache
        .incr_expiring(&failures_key(username), app.settings.login_lockout)
        .await;
    if n == app.settings.login_max_failures as i64 {
        tracing::warn!(
            username,
            minutes = app.settings.login_lockout.as_secs() / 60,
            "too many failed logins: username locked"
        );
    }
}

/// Forget a username's failed logins, once it has fully signed in.
pub async fn clear_failures(app: &App, username: &str) {
    app.cache.delete(&failures_key(username)).await;
}

/// Check a username and password. Failures are counted per username; once
/// it is locked, even the right password is refused until the lock expires.
/// With two-factor on, the count is kept until the code is right too, so the
/// password cannot be used to reset guesses at the code.
pub async fn authenticate(app: &App, username: &str, password: &str) -> Option<User> {
    if is_locked(app, username).await {
        let _ = hashers::check_password(password, DUMMY_HASH.as_str());
        return None;
    }
    let objects = User::objects(app);
    let Ok(Some(user)) = objects.find_one(doc! {"username": username}).await else {
        // Spend the same time as a real check so usernames cannot be probed.
        let _ = hashers::check_password(password, DUMMY_HASH.as_str());
        login_failed(app, username).await;
        return None;
    };
    let checked = hashers::check_password(password, &user.password);
    if !checked.valid || !user.is_active {
        login_failed(app, username).await;
        return None;
    }
    if !user.otp_enabled {
        clear_failures(app, username).await;
    }
    let mut set = doc! {"last_login": bson::DateTime::now()};
    if checked.needs_upgrade {
        set.insert("password", hashers::make_password(password));
    }
    // Direct write: logging in is not an edit of the user (no signals).
    let _ = app
        .db
        .collection::<bson::Document>("auth_user")
        .update_one(doc! {"_id": user.id}, doc! {"$set": set})
        .await;
    Some(user)
}

static DUMMY_HASH: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| hashers::make_password("dummy password for timing"));

fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

/// Create an API token that expires after `API_TOKEN_TTL_DAYS`; the key is
/// returned once and only its hash stored.
pub async fn create_token(app: &App, user_id: ObjectId, name: &str) -> Result<String, OrmError> {
    create_token_until(app, user_id, name, Expiry::Default).await
}

/// When a new token stops working.
#[derive(Debug, Clone, Copy)]
pub enum Expiry {
    /// After `API_TOKEN_TTL_DAYS`.
    Default,
    At(bson::DateTime),
    Never,
}

/// When a token made now expires by default (`None`: never).
pub fn default_token_expiry(app: &App) -> Option<bson::DateTime> {
    app.settings.api_token_ttl.map(|ttl| {
        bson::DateTime::from_millis(
            bson::DateTime::now().timestamp_millis() + ttl.as_millis() as i64,
        )
    })
}

/// Create an API token that expires as chosen.
pub async fn create_token_until(
    app: &App,
    user_id: ObjectId,
    name: &str,
    expires: Expiry,
) -> Result<String, OrmError> {
    let expires_at = match expires {
        Expiry::Default => default_token_expiry(app),
        Expiry::At(t) => Some(t),
        Expiry::Never => None,
    };
    let key = format!("cg_{}", session::random_token(40));
    let prefix: String = key.chars().take(10).collect();
    app.objects(TOKEN)
        .map_err(|e| OrmError::Bson(e.to_string()))?
        .create(doc! {
            "user_id": user_id,
            "name": name,
            "prefix": prefix,
            "key_hash": hash_key(&key),
            "last_used_at": Bson::Null,
            "expires_at": expires_at.map_or(Bson::Null, Bson::DateTime),
        })
        .await?;
    Ok(key)
}

async fn user_for_token(app: &App, key: &str) -> Option<User> {
    let coll = app.db.collection::<bson::Document>("framework_apitoken");
    let t = coll
        .find_one_and_update(
            // Tokens made before expiry dates existed have none.
            doc! {"key_hash": hash_key(key),
            "$or": [{"expires_at": Bson::Null}, {"expires_at": {"$gt": bson::DateTime::now()}}]},
            doc! {"$set": {"last_used_at": bson::DateTime::now()}},
        )
        .await
        .ok()
        .flatten()?;
    let user = User::objects(app)
        .get(t.get_object_id("user_id").ok()?)
        .await
        .ok()
        .flatten()?;
    user.is_active.then_some(user)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    Basic,
    Token,
    Session,
    /// A tool call of the MCP server (itself token-authenticated, or the
    /// local `chitragupta mcp` process): secrets are never revealed, since
    /// results go into a model's context.
    Mcp,
}

/// Who made the request.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // built once per request
pub enum Identity {
    Anonymous,
    User {
        user: User,
        method: Method,
        session_key: Option<String>,
    },
}

impl Identity {
    pub fn user(&self) -> Option<&User> {
        match self {
            Identity::User { user, .. } => Some(user),
            Identity::Anonymous => None,
        }
    }

    pub fn is_authenticated(&self) -> bool {
        self.user().is_some()
    }

    pub fn has_perm(&self, perm: &str) -> bool {
        self.user().is_some_and(|u| u.has_perm(perm))
    }

    pub fn is_staff(&self) -> bool {
        self.user().is_some_and(|u| u.is_active && u.is_staff)
    }

    pub fn is_superuser(&self) -> bool {
        self.user().is_some_and(|u| u.is_active && u.is_superuser)
    }

    /// Whether sensitive values (secrets) are shown unmasked: to superusers,
    /// except through MCP.
    pub fn reveals_secrets(&self) -> bool {
        self.is_superuser()
            && !matches!(
                self,
                Identity::User {
                    method: Method::Mcp,
                    ..
                }
            )
    }

    /// The same user, as an MCP tool call.
    pub fn for_mcp(&self) -> Identity {
        match self {
            Identity::User { user, .. } => Identity::User {
                user: user.clone(),
                method: Method::Mcp,
                session_key: None,
            },
            Identity::Anonymous => Identity::Anonymous,
        }
    }

    pub fn session_key(&self) -> Option<&str> {
        match self {
            Identity::User { session_key, .. } => session_key.as_deref(),
            Identity::Anonymous => None,
        }
    }

    /// Session-authenticated unsafe requests must carry the CSRF token
    /// (API clients using Basic or Token auth are exempt, as in DRF).
    pub fn enforce_csrf(&self, app: &App, headers: &HeaderMap) -> Result<(), AuthError> {
        match self {
            Identity::User {
                method: Method::Session,
                ..
            } => session::check_csrf(app, headers, None).map_err(AuthError::Csrf),
            _ => Ok(()),
        }
    }

    /// Resolve the identity of a request.
    pub async fn from_headers(app: &App, headers: &HeaderMap) -> Result<Identity, AuthError> {
        if let Some(auth) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        {
            let (scheme, rest) = auth.split_once(' ').unwrap_or((auth, ""));
            match scheme.to_ascii_lowercase().as_str() {
                "basic" => {
                    let decoded = base64::engine::general_purpose::STANDARD
                        .decode(rest.trim())
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .ok_or(AuthError::Invalid(
                            "Invalid basic header. Credentials not correctly base64 encoded.",
                        ))?;
                    let (u, p) = decoded.split_once(':').ok_or(AuthError::Invalid(
                        "Invalid basic header. Credentials string should not contain spaces.",
                    ))?;
                    return match authenticate(app, u, p).await {
                        // A password alone is not enough for these accounts.
                        Some(user) if user.otp_enabled || app.settings.require_two_factor => {
                            Err(AuthError::Invalid(
                                "Two-factor sign-in is required: use an API token instead of a password.",
                            ))
                        }
                        Some(user) => Ok(Identity::User {
                            user,
                            method: Method::Basic,
                            session_key: None,
                        }),
                        None => Err(AuthError::Invalid("Invalid username/password.")),
                    };
                }
                "token" | "bearer" => {
                    return match user_for_token(app, rest.trim()).await {
                        Some(user) => Ok(Identity::User {
                            user,
                            method: Method::Token,
                            session_key: None,
                        }),
                        None => Err(AuthError::Invalid("Invalid or expired token.")),
                    };
                }
                _ => {}
            }
        }
        let cookies = session::parse_cookies(headers);
        if let Some(key) = cookies.get(session::SESSION_COOKIE)
            && let Some(s) = session::load(app, key).await
            && let Ok(Some(user)) = User::objects(app).get(s.user_id).await
            && user.is_active
        {
            return Ok(Identity::User {
                user,
                method: Method::Session,
                session_key: Some(s.key),
            });
        }
        Ok(Identity::Anonymous)
    }
}

#[derive(Debug)]
pub enum AuthError {
    /// Credentials were sent but are wrong.
    Invalid(&'static str),
    Csrf(&'static str),
}

impl IntoResponse for AuthError {
    fn into_response(self) -> Response {
        match self {
            AuthError::Invalid(m) => (
                StatusCode::UNAUTHORIZED,
                [(header::WWW_AUTHENTICATE, "Basic realm=\"api\"")],
                axum::Json(serde_json::json!({"detail": m})),
            )
                .into_response(),
            AuthError::Csrf(m) => (
                StatusCode::FORBIDDEN,
                axum::Json(serde_json::json!({"detail": m})),
            )
                .into_response(),
        }
    }
}

impl FromRequestParts<App> for Identity {
    type Rejection = AuthError;

    async fn from_request_parts(parts: &mut Parts, app: &App) -> Result<Self, Self::Rejection> {
        if let Some(id) = parts.extensions.get::<Identity>() {
            return Ok(id.clone());
        }
        let id = Identity::from_headers(app, &parts.headers).await?;
        parts.extensions.insert(id.clone());
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(perms: &[&str]) -> User {
        User {
            id: ObjectId::new(),
            username: "u".into(),
            password: String::new(),
            email: String::new(),
            first_name: String::new(),
            last_name: String::new(),
            is_staff: false,
            is_superuser: false,
            is_active: true,
            last_login: None,
            date_joined: None,
            permissions: perms.iter().map(|s| s.to_string()).collect(),
            otp_enabled: false,
        }
    }

    #[test]
    fn permissions() {
        let u = user(&["core.add_repo", "auth.*"]);
        assert!(u.has_perm("core.add_repo"));
        assert!(!u.has_perm("core.delete_repo"));
        assert!(u.has_perm("auth.change_user"));
        assert!(u.has_module_perms("core"));
        assert!(!u.has_module_perms("framework"));
        let mut s = user(&[]);
        s.is_superuser = true;
        assert!(s.has_perm("anything.at_all"));
        s.is_active = false;
        assert!(!s.has_perm("anything.at_all"));
    }

    #[test]
    fn token_hash_is_stable_hex() {
        assert_eq!(hash_key("abc").len(), 64);
        assert_eq!(hash_key("abc"), hash_key("abc"));
    }
}
