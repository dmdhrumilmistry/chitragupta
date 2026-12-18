//! Time-based one-time passwords (RFC 6238, HMAC-SHA1, 6 digits, 30
//! seconds), the codes authenticator apps show, and recovery codes.

use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha1::Sha1;
use sha2::{Digest, Sha256};

/// Seconds a code is valid for.
pub const STEP: i64 = 30;
const DIGITS: u32 = 6;
const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// A new random secret, base32 encoded (160 bits, as RFC 4226 advises).
pub fn new_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::thread_rng().fill_bytes(&mut bytes);
    base32(&bytes)
}

/// RFC 4648 base32 without padding.
pub fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for b in bytes {
        buf = (buf << 8) | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn from_base32(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for c in s.chars().filter(|c| !c.is_whitespace() && *c != '=') {
        let v = ALPHABET
            .iter()
            .position(|a| *a as char == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// The code for time step `counter` (RFC 4226 dynamic truncation).
pub fn code_at(secret: &[u8], counter: i64) -> u32 {
    let mut mac = Hmac::<Sha1>::new_from_slice(secret).expect("HMAC takes any key length");
    mac.update(&(counter as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0xf) as usize;
    let n = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    n % 10u32.pow(DIGITS)
}

/// The time step a code typed at `now` (Unix seconds) belongs to: the
/// current one or either neighbour, for clocks a little off. `None` when
/// the code is wrong or its step is not after `last_step` (each code is
/// accepted once).
pub fn verify(secret_b32: &str, code: &str, now: i64, last_step: Option<i64>) -> Option<i64> {
    let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    if code.len() != DIGITS as usize || !code.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let want: u32 = code.parse().ok()?;
    let secret = from_base32(secret_b32)?;
    let now_step = now.div_euclid(STEP);
    let mut found = None;
    // Check every candidate so timing does not say which one matched.
    for step in [now_step - 1, now_step, now_step + 1] {
        let ok = subtle::ConstantTimeEq::ct_eq(&code_at(&secret, step), &want);
        if bool::from(ok) {
            found = Some(step);
        }
    }
    found.filter(|s| last_step.is_none_or(|l| *s > l))
}

/// The `otpauth://` URI authenticator apps import (usually as a QR code).
pub fn uri(secret_b32: &str, issuer: &str, account: &str) -> String {
    let enc = |s: &str| -> String { url::form_urlencoded::byte_serialize(s.as_bytes()).collect() };
    format!(
        "otpauth://totp/{}:{}?secret={secret_b32}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP}",
        enc(issuer).replace('+', "%20"),
        enc(account).replace('+', "%20"),
        enc(issuer).replace('+', "%20"),
    )
}

/// The URI as an SVG QR code.
pub fn qr_svg(data: &str) -> String {
    match qrcode::QrCode::new(data.as_bytes()) {
        Ok(code) => code
            .render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
        Err(_) => String::new(),
    }
}

/// Ten single-use recovery codes, like `k7pq-3mzt-w9xa`.
pub fn recovery_codes() -> Vec<String> {
    // No 0/o or 1/l, which read alike.
    const CHARS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut rng = rand::thread_rng();
    (0..10)
        .map(|_| {
            (0..3)
                .map(|_| {
                    (0..4)
                        .map(|_| CHARS[rng.gen_range(0..CHARS.len())] as char)
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("-")
        })
        .collect()
}

/// How a recovery code is stored: hashed, ignoring case, spaces and dashes.
pub fn recovery_hash(code: &str) -> String {
    let norm: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    hex::encode(Sha256::digest(norm.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_vectors() {
        // RFC 6238 appendix B (SHA1), last six of the eight digits.
        let secret = b"12345678901234567890";
        assert_eq!(code_at(secret, 59 / STEP), 287082);
        assert_eq!(code_at(secret, 1111111109 / STEP), 81804);
        assert_eq!(code_at(secret, 1234567890 / STEP), 5924);
        assert_eq!(code_at(secret, 2000000000 / STEP), 279037);
    }

    #[test]
    fn base32_round_trip() {
        assert_eq!(
            base32(b"12345678901234567890"),
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        );
        let s = new_secret();
        assert_eq!(s.len(), 32);
        assert_eq!(base32(&from_base32(&s).unwrap()), s);
        assert_eq!(from_base32("gezd gnbv"), from_base32("GEZDGNBV"));
        assert!(from_base32("not base32!").is_none());
    }

    #[test]
    fn codes_are_checked_with_a_window_and_only_once() {
        let s = base32(b"12345678901234567890");
        let now = 1111111109;
        let step = now / STEP;
        let code = format!("{:06}", code_at(b"12345678901234567890", step));
        assert_eq!(verify(&s, &code, now, None), Some(step));
        assert_eq!(verify(&s, &code, now + STEP, None), Some(step));
        assert_eq!(verify(&s, &code, now + 3 * STEP, None), None);
        assert_eq!(verify(&s, &code, now, Some(step)), None, "replayed");
        assert_eq!(verify(&s, &code, now, Some(step - 1)), Some(step));
        assert_eq!(verify(&s, "12345", now, None), None);
        assert_eq!(verify(&s, "abcdef", now, None), None);
        let spaced = format!("{} {}", &code[..3], &code[3..]);
        assert_eq!(verify(&s, &spaced, now, None), Some(step));
    }

    #[test]
    fn recovery_codes_are_distinct_and_hashed_loosely() {
        let codes = recovery_codes();
        assert_eq!(codes.len(), 10);
        assert_eq!(codes[0].len(), 14);
        let mut d = codes.clone();
        d.sort();
        d.dedup();
        assert_eq!(d.len(), 10);
        assert_eq!(
            recovery_hash(&codes[0]),
            recovery_hash(&codes[0].replace('-', " ").to_uppercase())
        );
    }

    #[test]
    fn uri_and_qr() {
        let u = uri("ABC", "Chitragupta", "a b@x");
        assert!(
            u.starts_with("otpauth://totp/Chitragupta:a%20b%40x?secret=ABC&issuer=Chitragupta")
        );
        assert!(qr_svg(&u).starts_with("<?xml"));
    }
}
