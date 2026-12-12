//! Conversions between client input, BSON, JSON and display strings, with
//! Django's field validation rules and messages.

use chrono::{DateTime, NaiveDateTime, SecondsFormat, TimeZone, Utc};
use mongodb::bson::{Bson, Document, oid::ObjectId};
use serde_json::Value;

use super::meta::{Field, FieldKind};

/// A raw value supplied by a client.
#[derive(Debug, Clone, Copy)]
pub enum Input<'a> {
    /// From a JSON body.
    Json(&'a Value),
    /// From an HTML form (an empty string means "no value").
    Form(&'a str),
}

impl Input<'_> {
    fn is_empty(&self) -> bool {
        match self {
            Input::Json(Value::Null) => true,
            Input::Json(Value::String(s)) => s.trim().is_empty(),
            Input::Json(_) => false,
            Input::Form(s) => s.trim().is_empty(),
        }
    }

    /// The value as text, for string-like fields (numbers are accepted, as
    /// Django REST framework's `CharField` does).
    fn text(&self) -> Result<String, String> {
        match self {
            Input::Json(Value::String(s)) => Ok(s.trim().to_string()),
            Input::Json(Value::Number(n)) => Ok(n.to_string()),
            Input::Json(Value::Bool(b)) => Ok(b.to_string()),
            Input::Json(_) => Err("Not a valid string.".into()),
            Input::Form(s) => Ok(s.trim().to_string()),
        }
    }
}

pub fn now() -> Bson {
    Bson::DateTime(mongodb::bson::DateTime::now())
}

/// Convert and validate one input value for `field`. Relation existence and
/// uniqueness need the database and are checked by the caller.
pub fn coerce(field: &Field, input: Input<'_>) -> Result<Bson, String> {
    if let FieldKind::Bool = field.kind {
        let text = match input {
            Input::Json(Value::String(s)) => Some(s.as_str()),
            Input::Form(s) => Some(s),
            _ => None,
        };
        return match (input, text) {
            (Input::Json(Value::Bool(b)), _) => Ok(Bson::Boolean(*b)),
            (Input::Json(Value::Null), _) if field.null => Ok(Bson::Null),
            (Input::Json(Value::Number(n)), _) if n.as_i64() == Some(0) => Ok(Bson::Boolean(false)),
            (Input::Json(Value::Number(n)), _) if n.as_i64() == Some(1) => Ok(Bson::Boolean(true)),
            // An unchecked checkbox is not submitted at all.
            (Input::Form(""), _) => Ok(Bson::Boolean(false)),
            (_, Some(s)) => crate::settings::parse_bool(s)
                .map(Bson::Boolean)
                .map_err(|_| "Must be a valid boolean.".into()),
            _ => Err("Must be a valid boolean.".into()),
        };
    }
    if input.is_empty() {
        let string_like = matches!(
            field.kind,
            FieldKind::Char { .. }
                | FieldKind::Text
                | FieldKind::Url { .. }
                | FieldKind::Email { .. }
        );
        if field.null {
            return Ok(Bson::Null);
        }
        if field.blank && string_like {
            return Ok(Bson::String(String::new()));
        }
        if field.blank && matches!(field.kind, FieldKind::StringList) {
            return Ok(Bson::Array(vec![]));
        }
        if let (FieldKind::Json, true) = (&field.kind, field.blank) {
            return Ok(Bson::Null);
        }
        return Err(match input {
            Input::Json(Value::Null) => "This field may not be null.".into(),
            _ => "This field is required.".into(),
        });
    }
    let value = match &field.kind {
        FieldKind::ObjectId => Bson::ObjectId(parse_object_id(&input.text()?)?),
        FieldKind::Char { max_length }
        | FieldKind::Url { max_length }
        | FieldKind::Email { max_length } => {
            let s = input.text()?;
            let n = s.chars().count();
            if n > *max_length {
                return Err(format!(
                    "Ensure this field has no more than {max_length} characters."
                ));
            }
            match field.kind {
                FieldKind::Url { .. } if !valid_url(&s) => return Err("Enter a valid URL.".into()),
                FieldKind::Email { .. } if !valid_email(&s) => {
                    return Err("Enter a valid email address.".into());
                }
                _ => {}
            }
            Bson::String(s)
        }
        FieldKind::Text => Bson::String(input.text()?),
        FieldKind::IpAddr => {
            let s = input.text()?;
            let ip: std::net::IpAddr = s
                .parse()
                .map_err(|_| "Enter a valid IPv4 or IPv6 address.".to_string())?;
            Bson::String(ip.to_string())
        }
        FieldKind::Int => match input {
            Input::Json(Value::Number(n)) => Bson::Int64(
                n.as_i64()
                    .ok_or_else(|| "A valid integer is required.".to_string())?,
            ),
            _ => Bson::Int64(
                input
                    .text()?
                    .parse()
                    .map_err(|_| "A valid integer is required.".to_string())?,
            ),
        },
        FieldKind::Float => match input {
            Input::Json(Value::Number(n)) => Bson::Double(
                n.as_f64()
                    .ok_or_else(|| "A valid number is required.".to_string())?,
            ),
            _ => {
                let f: f64 = input
                    .text()?
                    .parse()
                    .map_err(|_| "A valid number is required.".to_string())?;
                if !f.is_finite() {
                    return Err("A valid number is required.".into());
                }
                Bson::Double(f)
            }
        },
        FieldKind::DateTime => {
            let dt = parse_datetime(&input.text()?).ok_or_else(|| {
                "Datetime has wrong format. Use ISO 8601 (YYYY-MM-DDThh:mm[:ss][Z])".to_string()
            })?;
            Bson::DateTime(mongodb::bson::DateTime::from_chrono(dt))
        }
        FieldKind::Json => {
            let v: Value = match input {
                Input::Json(v) => v.clone(),
                Input::Form(s) => {
                    serde_json::from_str(s).map_err(|_| "Enter a valid JSON.".to_string())?
                }
            };
            json_to_bson(v)
        }
        FieldKind::StringList => match input {
            Input::Json(Value::Array(items)) => Bson::Array(
                items
                    .iter()
                    .map(|v| match v {
                        Value::String(s) => Ok(Bson::String(s.clone())),
                        _ => Err("Expected a list of strings.".to_string()),
                    })
                    .collect::<Result<_, _>>()?,
            ),
            Input::Json(_) => return Err("Expected a list of strings.".into()),
            Input::Form(s) => Bson::Array(
                s.split(['\n', ','])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|s| Bson::String(s.to_string()))
                    .collect(),
            ),
        },
        FieldKind::ForeignKey { .. } => {
            let raw = match input {
                // Accept a nested object as sent back by our own responses.
                Input::Json(Value::Object(o)) => match o.get("id") {
                    Some(Value::String(s)) => s.clone(),
                    _ => return Err("Incorrect type. Expected pk value.".into()),
                },
                _ => input.text()?,
            };
            Bson::ObjectId(
                parse_object_id(&raw)
                    .map_err(|_| "Incorrect type. Expected pk value.".to_string())?,
            )
        }
        FieldKind::Bool => unreachable!(),
    };
    if let (Some(choices), Bson::String(s)) = (field.choices, &value)
        && !choices.iter().any(|(v, _)| v == s)
    {
        return Err(format!("\"{s}\" is not a valid choice."));
    }
    Ok(value)
}

pub fn parse_object_id(s: &str) -> Result<ObjectId, String> {
    ObjectId::parse_str(s.trim()).map_err(|_| format!("\"{s}\" is not a valid id."))
}

fn valid_url(s: &str) -> bool {
    match url::Url::parse(s) {
        Ok(u) => {
            matches!(
                u.scheme(),
                "http" | "https" | "ftp" | "ftps" | "ssh" | "git"
            ) && u.host_str().is_some_and(|h| !h.is_empty())
        }
        Err(_) => false,
    }
}

fn valid_email(s: &str) -> bool {
    match s.rsplit_once('@') {
        Some((user, domain)) => {
            !user.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !s.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

/// ISO 8601 with offset, or a naive date-time (taken as UTC), or a date.
pub fn parse_datetime(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M",
    ] {
        if let Ok(n) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(Utc.from_utc_datetime(&n));
        }
    }
    chrono::NaiveDate::parse_from_str(s, "%Y-%m-%d")
        .ok()
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|n| Utc.from_utc_datetime(&n))
}

pub fn json_to_bson(v: Value) -> Bson {
    match v {
        Value::Null => Bson::Null,
        Value::Bool(b) => Bson::Boolean(b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => Bson::Int64(i),
            None => Bson::Double(n.as_f64().unwrap_or(0.0)),
        },
        Value::String(s) => Bson::String(s),
        Value::Array(a) => Bson::Array(a.into_iter().map(json_to_bson).collect()),
        Value::Object(o) => Bson::Document(
            o.into_iter()
                .map(|(k, v)| (k, json_to_bson(v)))
                .collect::<Document>(),
        ),
    }
}

pub fn format_datetime(dt: &mongodb::bson::DateTime) -> String {
    dt.to_chrono().to_rfc3339_opts(SecondsFormat::Micros, true)
}

/// Plain JSON for any BSON value: ids as hex strings, dates as ISO 8601.
pub fn bson_to_json(b: &Bson) -> Value {
    match b {
        Bson::Null | Bson::Undefined => Value::Null,
        Bson::Boolean(v) => Value::Bool(*v),
        Bson::Int32(v) => Value::from(*v),
        Bson::Int64(v) => Value::from(*v),
        Bson::Double(v) => serde_json::Number::from_f64(*v).map_or(Value::Null, Value::Number),
        Bson::String(s) => Value::String(s.clone()),
        Bson::ObjectId(o) => Value::String(o.to_hex()),
        Bson::DateTime(d) => Value::String(format_datetime(d)),
        Bson::Array(a) => Value::Array(a.iter().map(bson_to_json).collect()),
        Bson::Document(d) => Value::Object(
            d.iter()
                .map(|(k, v)| (k.clone(), bson_to_json(v)))
                .collect(),
        ),
        Bson::Decimal128(d) => Value::String(d.to_string()),
        Bson::Timestamp(t) => Value::from(t.time),
        other => Value::String(other.to_string()),
    }
}

/// How a value is shown in the admin change list and read-only fields.
pub fn display_value(field: &Field, b: &Bson) -> String {
    match b {
        Bson::Null | Bson::Undefined => "-".into(),
        Bson::String(s) if s.is_empty() => "-".into(),
        Bson::String(s) => field
            .choice_label(s)
            .map_or_else(|| s.clone(), str::to_string),
        Bson::DateTime(d) => d.to_chrono().format("%Y-%m-%d %H:%M:%S UTC").to_string(),
        Bson::Boolean(v) => if *v { "Yes" } else { "No" }.into(),
        Bson::Array(a) if matches!(field.kind, FieldKind::StringList) => a
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join(", "),
        Bson::Double(f) => format!("{f}"),
        other => match bson_to_json(other) {
            Value::String(s) => s,
            v => v.to_string(),
        },
    }
}

/// The initial value of a form input.
pub fn form_value(field: &Field, b: Option<&Bson>) -> String {
    let Some(b) = b else {
        return String::new();
    };
    match (&field.kind, b) {
        (_, Bson::Null | Bson::Undefined) => String::new(),
        (_, Bson::DateTime(d)) => d.to_chrono().format("%Y-%m-%dT%H:%M:%S").to_string(),
        (FieldKind::Json, v) => serde_json::to_string_pretty(&bson_to_json(v)).unwrap_or_default(),
        (FieldKind::StringList, Bson::Array(a)) => a
            .iter()
            .filter_map(|v| v.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        (_, Bson::String(s)) => s.clone(),
        (_, Bson::ObjectId(o)) => o.to_hex(),
        (_, Bson::Boolean(v)) => v.to_string(),
        (_, v) => match bson_to_json(v) {
            Value::String(s) => s,
            v => v.to_string(),
        },
    }
}

/// Typed query value for an exact filter on `field` (`?is_private=true`).
pub fn query_value(field: &Field, raw: &str) -> Result<Bson, String> {
    match field.kind {
        FieldKind::ObjectId | FieldKind::ForeignKey { .. } => {
            Ok(Bson::ObjectId(parse_object_id(raw)?))
        }
        FieldKind::Bool => crate::settings::parse_bool(raw)
            .map(Bson::Boolean)
            .map_err(|_| format!("\"{raw}\" is not a valid boolean.")),
        FieldKind::Int => raw
            .parse::<i64>()
            .map(Bson::Int64)
            .map_err(|_| format!("\"{raw}\" is not a valid integer.")),
        FieldKind::Float => raw
            .parse::<f64>()
            .map(Bson::Double)
            .map_err(|_| format!("\"{raw}\" is not a valid number.")),
        FieldKind::DateTime => parse_datetime(raw)
            .map(|d| Bson::DateTime(mongodb::bson::DateTime::from_chrono(d)))
            .ok_or_else(|| format!("\"{raw}\" is not a valid datetime.")),
        _ => Ok(Bson::String(raw.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framework::orm::meta::Field;
    use serde_json::json;

    #[test]
    fn char_fields_validate_length_and_choices() {
        let f = Field::char("name", 3);
        assert_eq!(
            coerce(&f, Input::Json(&json!(" ab "))).unwrap(),
            Bson::String("ab".into())
        );
        assert!(coerce(&f, Input::Json(&json!("abcd"))).is_err());
        assert_eq!(
            coerce(&f, Input::Json(&json!(null))).unwrap_err(),
            "This field may not be null."
        );
        assert_eq!(
            coerce(&f, Input::Form("")).unwrap_err(),
            "This field is required."
        );
        let f = Field::char("p", 10).choices(&[("github", "GitHub")]);
        assert!(coerce(&f, Input::Form("github")).is_ok());
        assert_eq!(
            coerce(&f, Input::Form("gitlab")).unwrap_err(),
            "\"gitlab\" is not a valid choice."
        );
    }

    #[test]
    fn optional_and_blank_fields() {
        let f = Field::char("x", 5).optional();
        assert_eq!(coerce(&f, Input::Form("")).unwrap(), Bson::Null);
        let f = Field::char("x", 5).blank();
        assert_eq!(
            coerce(&f, Input::Form("")).unwrap(),
            Bson::String("".into())
        );
    }

    #[test]
    fn booleans_from_json_and_forms() {
        let f = Field::bool("b");
        assert_eq!(
            coerce(&f, Input::Json(&json!(true))).unwrap(),
            Bson::Boolean(true)
        );
        assert_eq!(
            coerce(&f, Input::Json(&json!("False"))).unwrap(),
            Bson::Boolean(false)
        );
        assert_eq!(coerce(&f, Input::Form("on")).unwrap(), Bson::Boolean(true));
        assert_eq!(coerce(&f, Input::Form("")).unwrap(), Bson::Boolean(false));
        assert!(coerce(&f, Input::Json(&json!("maybe"))).is_err());
    }

    #[test]
    fn numbers_urls_ips_dates() {
        assert_eq!(
            coerce(&Field::int("n"), Input::Form("42")).unwrap(),
            Bson::Int64(42)
        );
        assert!(coerce(&Field::int("n"), Input::Json(&json!(1.5))).is_err());
        assert!(coerce(&Field::url("u"), Input::Form("https://github.com/a/b.git")).is_ok());
        assert!(coerce(&Field::url("u"), Input::Form("javascript:alert(1)")).is_err());
        assert_eq!(
            coerce(&Field::ip("i"), Input::Form("::0001")).unwrap(),
            Bson::String("::1".into())
        );
        assert!(coerce(&Field::ip("i"), Input::Form("1.2.3")).is_err());
        let d = coerce(&Field::datetime("d"), Input::Form("2024-05-01T10:30")).unwrap();
        assert_eq!(bson_to_json(&d), json!("2024-05-01T10:30:00.000000Z"));
        assert!(parse_datetime("2024-05-01T10:30:00+05:30").is_some());
        assert!(parse_datetime("yesterday").is_none());
    }

    #[test]
    fn json_and_relations() {
        let f = Field::json("j").optional();
        assert_eq!(coerce(&f, Input::Form("")).unwrap(), Bson::Null);
        assert!(coerce(&f, Input::Form("{bad")).is_err());
        let b = coerce(&f, Input::Json(&json!({"a": [1, "x"]}))).unwrap();
        assert_eq!(bson_to_json(&b), json!({"a": [1, "x"]}));
        let fk = Field::foreign_key("owner", "a.b", super::super::meta::OnDelete::Cascade);
        let id = ObjectId::new();
        assert_eq!(
            coerce(&fk, Input::Json(&json!({"id": id.to_hex()}))).unwrap(),
            Bson::ObjectId(id)
        );
        assert!(coerce(&fk, Input::Form("nope")).is_err());
    }

    #[test]
    fn display_uses_choice_labels() {
        let f = Field::char("p", 10).choices(&[("github", "GitHub")]);
        assert_eq!(display_value(&f, &Bson::String("github".into())), "GitHub");
        assert_eq!(display_value(&f, &Bson::Null), "-");
    }
}
