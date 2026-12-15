//! Notifications of new findings: a Slack incoming webhook and a generic
//! JSON webhook (signed with HMAC-SHA256). Each task run sends at most one
//! message per channel. Secret values are never sent, only their redacted
//! form.

use std::time::Duration;

use anyhow::{Result, bail};
use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::Sha256;

use crate::framework::App;
use crate::settings::{AlertSettings, SecretAlerts};

/// Items listed in one Slack message; the rest are counted.
const SLACK_MAX_ITEMS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Secret,
    Vulnerability,
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub kind: Kind,
    /// `low` ... `critical`, `info` or `unknown`.
    pub severity: String,
    pub title: String,
    /// `owner/name`.
    pub repository: String,
    /// Where: `path:line`, a package, ...
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    /// Where the finding came from: `kubera`, `dependabot`, `codeql`, `github-secret-scanning`.
    pub source: String,
    /// Secrets: whether the secret is confirmed live.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub live: Option<bool>,
}

pub fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// Whether the settings announce `a`.
pub fn wanted(s: &AlertSettings, a: &Alert) -> bool {
    match a.kind {
        Kind::Secret => match s.secrets {
            SecretAlerts::Off => false,
            SecretAlerts::All => true,
            SecretAlerts::Live => a.live == Some(true),
        },
        Kind::Vulnerability => severity_rank(&a.severity) >= severity_rank(&s.min_severity),
    }
}

fn icon(a: &Alert) -> &'static str {
    match (a.kind, a.live) {
        (Kind::Secret, Some(true)) => "🔴",
        (Kind::Secret, _) => "🔑",
        (Kind::Vulnerability, _) if severity_rank(&a.severity) >= 5 => "🔴",
        (Kind::Vulnerability, _) if severity_rank(&a.severity) == 4 => "🟠",
        _ => "🟡",
    }
}

/// Slack `mrkdwn` escaping.
pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

pub fn slack_message(alerts: &[Alert]) -> Value {
    let secrets = alerts.iter().filter(|a| a.kind == Kind::Secret).count();
    let vulns = alerts.len() - secrets;
    let mut parts = Vec::new();
    if secrets > 0 {
        parts.push(format!(
            "{secrets} new secret{}",
            if secrets == 1 { "" } else { "s" }
        ));
    }
    if vulns > 0 {
        parts.push(format!(
            "{vulns} new vulnerabilit{}",
            if vulns == 1 { "y" } else { "ies" }
        ));
    }
    let summary = format!("Chitragupta: {}", parts.join(" and "));
    let mut lines = vec![format!("*{}*", esc(&summary))];
    for a in alerts.iter().take(SLACK_MAX_ITEMS) {
        let title = match &a.link {
            Some(l) => format!("<{}|{}>", l, esc(&a.title)),
            None => esc(&a.title),
        };
        let mut line = format!(
            "{} *{}* {} — `{}`",
            icon(a),
            esc(&a.severity),
            title,
            esc(&a.repository)
        );
        if let Some(loc) = &a.location {
            line.push_str(&format!(" {}", esc(loc)));
        }
        if a.live == Some(true) {
            line.push_str(" (live)");
        }
        lines.push(line);
    }
    if alerts.len() > SLACK_MAX_ITEMS {
        lines.push(format!("…and {} more", alerts.len() - SLACK_MAX_ITEMS));
    }
    json!({"text": summary, "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": lines.join("\n")}}]})
}

pub fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

fn client() -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("chitragupta/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?)
}

async fn post(http: &reqwest::Client, url: &str, body: Vec<u8>, sig: Option<String>) -> Result<()> {
    let mut last = String::new();
    for attempt in 0..3u32 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
        }
        let mut req = http
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body.clone());
        if let Some(s) = &sig {
            req = req.header("X-Chitragupta-Signature", s);
        }
        match req.send().await {
            Ok(r) if r.status().is_success() => return Ok(()),
            Ok(r) if r.status().is_client_error() && r.status().as_u16() != 429 => {
                bail!("{}", r.status())
            }
            Ok(r) => last = r.status().to_string(),
            Err(e) => last = e.without_url().to_string(),
        }
    }
    bail!("{last}")
}

/// Send the alerts the settings ask for. Delivery failures are logged, not
/// returned: a scan does not fail because Slack is down. Returns how many
/// alerts were sent.
pub async fn notify(app: &App, alerts: Vec<Alert>) -> usize {
    let s = &app.settings.alerts;
    if !s.enabled() {
        return 0;
    }
    let mut alerts: Vec<Alert> = alerts.into_iter().filter(|a| wanted(s, a)).collect();
    if alerts.is_empty() {
        return 0;
    }
    alerts.sort_by_key(|a| std::cmp::Reverse((a.live == Some(true), severity_rank(&a.severity))));
    match deliver(s, &alerts).await {
        Ok(()) => {
            tracing::info!(count = alerts.len(), "alerts sent");
            alerts.len()
        }
        Err(e) => {
            tracing::error!(error = format!("{e:#}"), "sending alerts failed");
            0
        }
    }
}

/// Send `alerts` to every configured channel.
pub async fn deliver(s: &AlertSettings, alerts: &[Alert]) -> Result<()> {
    send(
        s,
        &slack_message(alerts),
        json!({
            "event": "chitragupta.findings",
            "sent_at": chrono::Utc::now().to_rfc3339(),
            "items": alerts,
        }),
    )
    .await
}

/// Post `slack` to the Slack webhook and `webhook` (signed) to the JSON
/// webhook, whichever are configured.
pub async fn send(s: &AlertSettings, slack: &Value, webhook: Value) -> Result<()> {
    let http = client()?;
    let mut errors = Vec::new();
    if let Some(url) = &s.slack_webhook_url {
        let body = serde_json::to_vec(slack)?;
        if let Err(e) = post(&http, url, body, None).await {
            errors.push(format!("Slack: {e}"));
        }
    }
    if let Some(url) = &s.webhook_url {
        let body = serde_json::to_vec(&webhook)?;
        let sig = s.webhook_secret.as_deref().map(|k| signature(k, &body));
        if let Err(e) = post(&http, url, body, sig).await {
            errors.push(format!("webhook: {e}"));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        bail!("{}", errors.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(kind: Kind, severity: &str, live: Option<bool>) -> Alert {
        Alert {
            kind,
            severity: severity.into(),
            title: "t".into(),
            repository: "acme/api".into(),
            location: None,
            link: None,
            source: "x".into(),
            live,
        }
    }

    #[test]
    fn thresholds() {
        let mut s = AlertSettings::default();
        assert!(wanted(&s, &alert(Kind::Vulnerability, "critical", None)));
        assert!(wanted(&s, &alert(Kind::Vulnerability, "high", None)));
        assert!(!wanted(&s, &alert(Kind::Vulnerability, "medium", None)));
        assert!(!wanted(&s, &alert(Kind::Vulnerability, "unknown", None)));
        assert!(wanted(&s, &alert(Kind::Secret, "high", Some(true))));
        assert!(!wanted(&s, &alert(Kind::Secret, "high", Some(false))));
        s.secrets = SecretAlerts::All;
        assert!(wanted(&s, &alert(Kind::Secret, "low", None)));
        s.secrets = SecretAlerts::Off;
        assert!(!wanted(&s, &alert(Kind::Secret, "critical", Some(true))));
    }

    #[test]
    fn slack_text_is_escaped_and_capped() {
        let mut a = alert(Kind::Vulnerability, "high", None);
        a.title = "<script> & co".into();
        let many: Vec<Alert> = std::iter::repeat_n(a, 25).collect();
        let m = slack_message(&many);
        assert_eq!(m["text"], "Chitragupta: 25 new vulnerabilities");
        let body = m["blocks"][0]["text"]["text"].as_str().unwrap();
        assert!(body.contains("&lt;script&gt; &amp; co"));
        assert!(body.ends_with("…and 5 more"));
    }

    #[test]
    fn webhook_signature() {
        // Known HMAC-SHA256 vector (RFC 4231 test case 2).
        assert_eq!(
            signature("Jefe", b"what do ya want for nothing?"),
            "sha256=5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }
}
