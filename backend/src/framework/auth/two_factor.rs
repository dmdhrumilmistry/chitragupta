//! Two-factor sign-in: enrolling an authenticator app, checking its codes
//! (each accepted once) and single-use recovery codes.
//!
//! The secret lives on the user (`otp_secret`, never shown or exported);
//! recovery codes are stored hashed. A secret being set up waits in the
//! cache until the first code proves the app has it.

use std::time::Duration;

use mongodb::bson::{Bson, Document, doc, oid::ObjectId};
use mongodb::options::ReturnDocument;

use super::{User, totp};
use crate::framework::app::App;
use crate::framework::orm::Model;

const SETUP_TTL: Duration = Duration::from_secs(15 * 60);

fn users(app: &App) -> mongodb::Collection<Document> {
    app.db.collection("auth_user")
}

fn setup_key(user_id: ObjectId) -> String {
    format!("2fa-setup:{}", user_id.to_hex())
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The secret being set up for a user: the same one until it expires, so
/// reloading the page does not invalidate a code already scanned.
pub async fn pending_secret(app: &App, user_id: ObjectId) -> String {
    let key = setup_key(user_id);
    if let Some(s) = app.cache.get_raw(&key).await {
        return s;
    }
    let s = totp::new_secret();
    app.cache.set_raw(&key, s.clone(), Some(SETUP_TTL)).await;
    s
}

/// Turn two-factor on once `code` matches the pending secret; returns the
/// recovery codes, shown once.
pub async fn enable(app: &App, user_id: ObjectId, code: &str) -> Result<Vec<String>, &'static str> {
    let key = setup_key(user_id);
    let secret = app
        .cache
        .get_raw(&key)
        .await
        .ok_or("The setup timed out. Scan the new code and try again.")?;
    let step = totp::verify(&secret, code, now(), None).ok_or(
        "That code is not right. Check that your phone's clock is set automatically, then enter the code shown now.",
    )?;
    let codes = totp::recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    User::objects(app)
        .update(
            user_id,
            doc! {"otp_enabled": true, "otp_secret": &secret, "otp_last_step": step, "otp_recovery": hashes},
        )
        .await
        .map_err(|_| "The setup could not be saved. Try again.")?;
    app.cache.delete(&key).await;
    Ok(codes)
}

/// Turn two-factor off (by the user, or for them by a superuser).
pub async fn disable(app: &App, user_id: ObjectId) -> anyhow::Result<()> {
    User::objects(app)
        .update(
            user_id,
            doc! {"otp_enabled": false, "otp_secret": Bson::Null, "otp_last_step": Bson::Null,
            "otp_recovery": Bson::Array(vec![])},
        )
        .await?;
    Ok(())
}

/// Replace a user's recovery codes; returns the new ones.
pub async fn new_recovery_codes(app: &App, user_id: ObjectId) -> anyhow::Result<Vec<String>> {
    let codes = totp::recovery_codes();
    let hashes: Vec<String> = codes.iter().map(|c| totp::recovery_hash(c)).collect();
    users(app)
        .update_one(
            doc! {"_id": user_id, "otp_enabled": true},
            doc! {"$set": {"otp_recovery": hashes}},
        )
        .await?;
    Ok(codes)
}

/// Recovery codes a user has left.
pub async fn recovery_left(app: &App, user_id: ObjectId) -> usize {
    users(app)
        .find_one(doc! {"_id": user_id})
        .await
        .ok()
        .flatten()
        .and_then(|d| d.get_array("otp_recovery").ok().map(|a| a.len()))
        .unwrap_or(0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Checked {
    /// A code from the authenticator app.
    Code,
    /// A recovery code, now used up; this many are left.
    Recovery {
        left: usize,
    },
    Wrong,
}

/// Check a code from the app, or a recovery code, for a user with
/// two-factor on. Both are used up atomically, so a code works once even
/// when two requests race.
pub async fn check(app: &App, user_id: ObjectId, code: &str) -> Checked {
    let Ok(Some(d)) = users(app)
        .find_one(doc! {"_id": user_id, "otp_enabled": true})
        .await
    else {
        return Checked::Wrong;
    };
    let secret = d.get_str("otp_secret").unwrap_or("");
    let last = match d.get("otp_last_step") {
        Some(Bson::Int64(n)) => Some(*n),
        Some(Bson::Int32(n)) => Some(*n as i64),
        _ => None,
    };
    if let Some(step) = totp::verify(secret, code, now(), last) {
        let claimed = users(app)
            .update_one(
                doc! {"_id": user_id, "$or": [{"otp_last_step": {"$lt": step}}, {"otp_last_step": Bson::Null}]},
                doc! {"$set": {"otp_last_step": step}},
            )
            .await
            .is_ok_and(|r| r.modified_count == 1);
        return if claimed {
            Checked::Code
        } else {
            Checked::Wrong
        };
    }
    let h = totp::recovery_hash(code);
    if code.chars().filter(char::is_ascii_alphanumeric).count() != 12 {
        return Checked::Wrong;
    }
    match users(app)
        .find_one_and_update(
            doc! {"_id": user_id, "otp_recovery": &h},
            doc! {"$pull": {"otp_recovery": &h}},
        )
        .return_document(ReturnDocument::After)
        .await
    {
        Ok(Some(after)) => Checked::Recovery {
            left: after
                .get_array("otp_recovery")
                .map(|a| a.len())
                .unwrap_or(0),
        },
        _ => Checked::Wrong,
    }
}
