//! CSV and JSON downloads of change lists and API lists.

use axum::http::header;
use axum::response::{IntoResponse, Response};
use serde_json::Value;

/// Most rows in one download.
pub const MAX_ROWS: u64 = 100_000;

/// One CSV cell. Text a spreadsheet would run as a formula (`=`, `+`, `-`,
/// `@`, tab, carriage return first) is prefixed with `'` (OWASP CSV
/// injection advice); cells with separators, quotes or line breaks are
/// quoted.
pub fn csv_cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// One CSV line (CRLF-terminated, as RFC 4180 says).
pub fn csv_line<I, S>(cells: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut line = cells
        .into_iter()
        .map(|c| csv_cell(c.as_ref()))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

/// A JSON value as CSV text: strings as is, null empty, related objects by
/// their id, anything else as compact JSON.
pub fn json_text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Object(o) if o.get("id").is_some_and(Value::is_string) => {
            o["id"].as_str().unwrap_or_default().to_string()
        }
        other => other.to_string(),
    }
}

/// A download response.
pub fn attachment(filename: &str, content_type: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        body,
    )
        .into_response()
}

/// `name-YYYYMMDD.ext`.
pub fn filename(name: &str, ext: &str) -> String {
    format!("{name}-{}.{ext}", chrono::Utc::now().format("%Y%m%d"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_are_quoted_and_defused() {
        assert_eq!(csv_cell("plain"), "plain");
        assert_eq!(csv_cell("a,b"), "\"a,b\"");
        assert_eq!(csv_cell("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"");
        assert_eq!(csv_cell("-1"), "'-1");
        assert_eq!(csv_line(["a", "b\nc"]), "a,\"b\nc\"\r\n");
        assert_eq!(
            json_text(&serde_json::json!({"id": "abc", "name": "x"})),
            "abc"
        );
        assert_eq!(json_text(&serde_json::json!(["a"])), "[\"a\"]");
    }
}
