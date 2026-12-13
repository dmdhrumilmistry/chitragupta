//! Password hashing in Django's storage format, so users created by the
//! Django version can still log in.
//!
//! New hashes use Argon2id, written as Django's `Argon2PasswordHasher` does
//! (`argon2$argon2id$v=19$m=..,t=..,p=..$salt$hash`). Django's default
//! `pbkdf2_sha256$<iterations>$<salt>$<hash>` is verified and reported as
//! needing an upgrade, so it is re-hashed at the next successful login.

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use rand::Rng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

/// Prefix of a password that can never match (Django's `UNUSABLE_PASSWORD_PREFIX`).
pub const UNUSABLE_PREFIX: char = '!';

fn argon2() -> Argon2<'static> {
    // OWASP's recommended minimum: 19 MiB, 2 iterations, 1 lane.
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(19 * 1024, 2, 1, None).expect("valid argon2 params"),
    )
}

pub fn make_password(raw: &str) -> String {
    let salt = SaltString::generate(&mut rand::rngs::OsRng);
    let phc = argon2()
        .hash_password(raw.as_bytes(), &salt)
        .expect("argon2 hashing")
        .to_string();
    // "$argon2id$..." -> "argon2$argon2id$..."
    format!("argon2{phc}")
}

/// A password that never matches (users created without one).
pub fn make_unusable_password() -> String {
    let suffix: String = rand::thread_rng()
        .sample_iter(&rand::distributions::Alphanumeric)
        .take(40)
        .map(char::from)
        .collect();
    format!("{UNUSABLE_PREFIX}{suffix}")
}

pub fn is_usable(encoded: &str) -> bool {
    !encoded.is_empty() && !encoded.starts_with(UNUSABLE_PREFIX)
}

#[derive(Debug, PartialEq, Eq)]
pub struct Checked {
    pub valid: bool,
    /// Valid, but stored with an older algorithm or weaker parameters.
    pub needs_upgrade: bool,
}

pub fn check_password(raw: &str, encoded: &str) -> Checked {
    let invalid = Checked {
        valid: false,
        needs_upgrade: false,
    };
    if !is_usable(encoded) {
        return invalid;
    }
    if let Some(phc) = encoded.strip_prefix("argon2") {
        let Ok(hash) = PasswordHash::new(phc) else {
            return invalid;
        };
        // Verify with the parameters stored in the hash.
        let valid = Argon2::default()
            .verify_password(raw.as_bytes(), &hash)
            .is_ok();
        let current = hash.algorithm.as_str() == "argon2id"
            && Params::try_from(&hash).is_ok_and(|p| p.m_cost() >= 19 * 1024 && p.t_cost() >= 2);
        return Checked {
            valid,
            needs_upgrade: valid && !current,
        };
    }
    if let Some(rest) = encoded.strip_prefix("pbkdf2_sha256$") {
        let mut it = rest.splitn(3, '$');
        let (Some(iter), Some(salt), Some(expected)) = (it.next(), it.next(), it.next()) else {
            return invalid;
        };
        let Ok(iterations) = iter.parse::<u32>() else {
            return invalid;
        };
        if iterations == 0 || iterations > 10_000_000 {
            return invalid;
        }
        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(raw.as_bytes(), salt.as_bytes(), iterations, &mut out);
        let got = base64::engine::general_purpose::STANDARD.encode(out);
        let valid = got.as_bytes().ct_eq(expected.as_bytes()).into();
        return Checked {
            valid,
            needs_upgrade: valid,
        };
    }
    invalid
}

/// A small sample of the most common passwords (Django checks 20,000).
const COMMON: &[&str] = &[
    "password",
    "password1",
    "password123",
    "123456",
    "12345678",
    "123456789",
    "1234567890",
    "qwerty",
    "qwerty123",
    "abc123",
    "111111",
    "123123",
    "admin",
    "admin123",
    "letmein",
    "welcome",
    "iloveyou",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "passw0rd",
    "master",
    "shadow",
    "superman",
    "trustno1",
    "changeme",
    "secret",
    "root",
    "toor",
    "administrator",
    "default",
    "guest",
    "test1234",
    "qwertyuiop",
    "1q2w3e4r",
    "zaq12wsx",
    "p@ssw0rd",
    "starwars",
    "whatever",
    "hello123",
    "computer",
];

/// Django's default `AUTH_PASSWORD_VALIDATORS`.
pub fn validate_password(raw: &str, username: &str, email: &str) -> Vec<String> {
    let mut errors = Vec::new();
    if raw.chars().count() < 8 {
        errors
            .push("This password is too short. It must contain at least 8 characters.".to_string());
    }
    if !raw.is_empty() && raw.chars().all(|c| c.is_ascii_digit()) {
        errors.push("This password is entirely numeric.".to_string());
    }
    if COMMON.contains(&raw.to_lowercase().as_str()) {
        errors.push("This password is too common.".to_string());
    }
    let lower = raw.to_lowercase();
    let local = email.split('@').next().unwrap_or("");
    for attr in [username, local] {
        let a = attr.to_lowercase();
        if a.len() >= 3 && (lower.contains(&a) || a.contains(&lower)) {
            errors.push("The password is too similar to the username or email.".to_string());
            break;
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2_roundtrip_in_django_format() {
        let h = make_password("correct horse battery");
        assert!(h.starts_with("argon2$argon2id$v=19$"));
        assert_eq!(
            check_password("correct horse battery", &h),
            Checked {
                valid: true,
                needs_upgrade: false
            }
        );
        assert!(!check_password("wrong", &h).valid);
    }

    #[test]
    fn verifies_django_pbkdf2_hashes() {
        let mut out = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"hunter22", b"seasalt", 1000, &mut out);
        let encoded = format!(
            "pbkdf2_sha256$1000$seasalt${}",
            base64::engine::general_purpose::STANDARD.encode(out)
        );
        let c = check_password("hunter22", &encoded);
        assert!(c.valid && c.needs_upgrade);
        assert!(!check_password("hunter23", &encoded).valid);
        // Django 5.2's documented vector (also reproduced with hashlib).
        assert!(
            check_password(
                "lètmein",
                "pbkdf2_sha256$870000$seasalt$wJSpLMQRQz0Dhj/pFpbyjMj71B2gUYp6HJS5AU+32Ac="
            )
            .valid
        );
    }

    #[test]
    fn unusable_and_malformed_never_match() {
        let u = make_unusable_password();
        assert!(!is_usable(&u));
        assert!(!check_password("", &u).valid);
        assert!(!check_password("x", "").valid);
        assert!(!check_password("x", "md5$abc$def").valid);
        assert!(!check_password("x", "pbkdf2_sha256$0$s$h").valid);
        assert!(!check_password("x", "argon2$garbage").valid);
    }

    #[test]
    fn password_validators() {
        assert!(validate_password("Xk9#mP2$vL", "alice", "alice@x.io").is_empty());
        assert_eq!(validate_password("short", "a", "").len(), 1);
        assert!(!validate_password("12345678901", "a", "").is_empty());
        assert!(!validate_password("password", "a", "").is_empty());
        assert!(!validate_password("alice-rocks-9", "alice", "").is_empty());
    }
}
