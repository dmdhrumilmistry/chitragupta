//! Email to people (Django's `send_mail`): an SMTP transport configured by
//! `EMAIL_URL`, or an in-memory outbox (`memory://`, for tests and demos).
//! Without `EMAIL_URL` nothing is sent.
//!
//! `EMAIL_URL` takes lettre's forms: `smtps://user:pass@host:465` (TLS),
//! `smtp://user:pass@host:587?tls=required` (STARTTLS) or `smtp://host:25`
//! (plain, for a local relay).

use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use lettre::message::{Mailbox, header::ContentType};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use super::{App, AppBuilder};

/// One plain-text message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Email {
    pub to: String,
    pub subject: String,
    pub body: String,
}

enum Backend {
    Off,
    Memory(Arc<Mutex<Vec<Email>>>),
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
}

/// The configured transport (an [`App`] extension).
pub struct Mailer {
    backend: Backend,
    from: Mailbox,
}

impl Mailer {
    pub fn from_settings(url: Option<&str>, from: &str) -> Result<Self> {
        let from: Mailbox = from
            .parse()
            .with_context(|| format!("EMAIL_FROM is not an address: {from}"))?;
        let backend = match url.map(str::trim).filter(|u| !u.is_empty()) {
            None => Backend::Off,
            Some("memory://") => Backend::Memory(Arc::default()),
            Some(u) => Backend::Smtp(
                AsyncSmtpTransport::<Tokio1Executor>::from_url(u)
                    // The URL may hold a password: never echo it.
                    .map_err(|e| anyhow::anyhow!("EMAIL_URL is not valid: {e}"))?
                    .timeout(Some(std::time::Duration::from_secs(20)))
                    .build(),
            ),
        };
        Ok(Self { backend, from })
    }

    pub fn enabled(&self) -> bool {
        !matches!(self.backend, Backend::Off)
    }
}

pub(crate) fn install(b: &mut AppBuilder) {
    let s = &b.settings;
    let mailer = Mailer::from_settings(s.email_url.as_deref(), &s.email_from).unwrap_or_else(|e| {
        tracing::error!(error = format!("{e:#}"), "email is off");
        Mailer::from_settings(None, "chitragupta@localhost").expect("a valid address")
    });
    b.extension(mailer);
}

/// Whether email is configured.
pub fn enabled(app: &App) -> bool {
    app.ext::<Mailer>().is_some_and(Mailer::enabled)
}

/// Messages kept by the `memory://` backend (empty for the others).
pub fn outbox(app: &App) -> Vec<Email> {
    match app.ext::<Mailer>().map(|m| &m.backend) {
        Some(Backend::Memory(o)) => o.lock().map(|o| o.clone()).unwrap_or_default(),
        _ => Vec::new(),
    }
}

/// Send each message; returns how many went out. Failures are logged
/// (without the body, which may name findings) and do not stop the rest.
pub async fn send(app: &App, emails: Vec<Email>) -> usize {
    match app.ext::<Mailer>() {
        Some(m) => m.send(emails).await,
        None => 0,
    }
}

impl Mailer {
    pub async fn send(&self, emails: Vec<Email>) -> usize {
        let mut sent = 0;
        for e in emails {
            if e.to.trim().is_empty() {
                continue;
            }
            match &self.backend {
                Backend::Off => return 0,
                Backend::Memory(o) => {
                    if let Ok(mut o) = o.lock() {
                        o.push(e);
                        sent += 1;
                    }
                }
                Backend::Smtp(t) => match build(&self.from, &e) {
                    Ok(msg) => match t.send(msg).await {
                        Ok(_) => sent += 1,
                        Err(err) => tracing::warn!(error = %err, "email not sent"),
                    },
                    Err(err) => tracing::warn!(error = format!("{err:#}"), "email not built"),
                },
            }
        }
        sent
    }
}

fn build(from: &Mailbox, e: &Email) -> Result<Message> {
    let to: Mailbox = e.to.parse().context("recipient is not an address")?;
    Ok(Message::builder()
        .from(from.clone())
        .to(to)
        .subject(e.subject.replace(['\r', '\n'], " "))
        .header(ContentType::TEXT_PLAIN)
        .body(e.body.clone())?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_and_addresses() {
        assert!(!Mailer::from_settings(None, "a@b.c").unwrap().enabled());
        assert!(
            Mailer::from_settings(Some("memory://"), "a@b.c")
                .unwrap()
                .enabled()
        );
        assert!(
            Mailer::from_settings(Some("smtp://127.0.0.1:2525"), "Chitragupta <a@b.c>")
                .unwrap()
                .enabled()
        );
        assert!(Mailer::from_settings(None, "not an address").is_err());
        assert!(Mailer::from_settings(Some("ftp://x"), "a@b.c").is_err());
    }

    #[test]
    fn subject_has_no_header_injection() {
        let from: Mailbox = "a@b.c".parse().unwrap();
        let m = build(
            &from,
            &Email {
                to: "d@e.f".into(),
                subject: "hi\r\nBcc: x@y.z".into(),
                body: "b".into(),
            },
        )
        .unwrap();
        let raw = String::from_utf8(m.formatted()).unwrap();
        assert!(!raw.contains("\r\nBcc:"));
    }

    /// A minimal SMTP server: accepts one session and returns its DATA.
    async fn fake_smtp() -> (u16, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let h = tokio::spawn(async move {
            let (sock, _) = l.accept().await.unwrap();
            let (r, mut w) = sock.into_split();
            let mut r = BufReader::new(r);
            w.write_all(b"220 fake ESMTP\r\n").await.unwrap();
            let (mut data, mut in_data) = (String::new(), false);
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).await.unwrap() == 0 {
                    break;
                }
                if in_data {
                    if line == ".\r\n" {
                        in_data = false;
                        w.write_all(b"250 queued\r\n").await.unwrap();
                    } else {
                        data.push_str(&line);
                    }
                    continue;
                }
                let cmd = line.to_ascii_uppercase();
                let reply: &[u8] = if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                    b"250 fake\r\n"
                } else if cmd.starts_with("DATA") {
                    in_data = true;
                    b"354 go\r\n"
                } else if cmd.starts_with("QUIT") {
                    w.write_all(b"221 bye\r\n").await.unwrap();
                    break;
                } else {
                    b"250 ok\r\n"
                };
                w.write_all(reply).await.unwrap();
            }
            data
        });
        (port, h)
    }

    #[tokio::test]
    async fn sends_through_smtp() {
        let (port, server) = fake_smtp().await;
        let m = Mailer::from_settings(
            Some(&format!("smtp://127.0.0.1:{port}")),
            "Chitragupta <cg@example.test>",
        )
        .unwrap();
        let n = m
            .send(vec![Email {
                to: "dev@example.test".into(),
                subject: "Assigned to you".into(),
                body: "Hello".into(),
            }])
            .await;
        assert_eq!(n, 1);
        drop(m);
        let data = server.await.unwrap();
        assert!(data.contains("Subject: Assigned to you"), "{data}");
        assert!(data.contains("To: dev@example.test"));
        assert!(data.contains("Hello"));
    }
}
