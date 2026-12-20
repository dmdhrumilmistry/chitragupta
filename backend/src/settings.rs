//! Application settings, read from the environment (and `.env` files).
//!
//! Variable names follow the old Django deployment where one existed
//! (`DJANGO_DEBUG`, `ALLOWED_HOSTS`, `DB_HOST`, `CELERY_BROKER_URL`, ...), so
//! an existing `.env` keeps working.

use std::collections::BTreeMap;
use std::env;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail};

#[derive(Debug, Clone)]
pub struct Settings {
    pub debug: bool,
    /// Address `serve` binds to.
    pub bind: String,
    /// `Host` header values accepted; `*` accepts any, `.example.com` also
    /// matches subdomains.
    pub allowed_hosts: Vec<String>,
    /// Origins allowed to send unsafe requests with session cookies.
    pub csrf_trusted_origins: Vec<String>,

    pub mongodb_uri: String,
    pub db_name: String,

    /// Redis URL of the cache; an in-process cache is used when unset.
    pub cache_url: Option<String>,
    /// Redis URL of the task queue; an in-process queue is used when unset
    /// (only useful with `chitragupta all`).
    pub broker_url: Option<String>,

    /// Default page size of list endpoints.
    pub page_size: u64,
    /// Upper bound of `?page_size=`.
    pub max_page_size: u64,
    /// List responses are cached this long (when filtered by allowed params).
    pub cache_timeout: Duration,
    /// Anonymous users may read the API (Django REST framework's
    /// `DjangoModelPermissionsOrAnonReadOnly`). Off by default: the API holds
    /// secret scan results.
    pub api_anon_read: bool,

    pub session_cookie_age: Duration,
    pub session_cookie_secure: bool,
    pub hsts_seconds: u64,

    /// Strip HTML from request input (query strings, JSON and form bodies).
    pub sanitizer_enabled: bool,

    pub worker_concurrency: usize,
    pub task_time_limit: Duration,
    /// Task results are kept this long.
    pub task_result_ttl: Duration,
    /// Beat schedule: entry name -> (task, cron expression).
    pub schedule: BTreeMap<String, (String, String)>,

    /// Days an open finding has to be fixed, by severity (`SLA_DAYS`). A live
    /// secret counts as critical; a severity missing here has no deadline.
    pub sla_days: BTreeMap<String, u32>,
    /// Failed logins of one username before it is locked (0: never).
    pub login_max_failures: u32,
    /// How long a locked username stays locked.
    pub login_lockout: Duration,
    /// Staff must set up two-factor sign-in before using the admin, and the
    /// API takes tokens rather than passwords (`REQUIRE_2FA`).
    pub require_two_factor: bool,
    /// API tokens expire this long after they are made, unless a date is
    /// chosen (`API_TOKEN_TTL_DAYS`; `None`: they do not expire).
    pub api_token_ttl: Option<Duration>,

    /// SMTP server for email to people (`EMAIL_URL`); `memory://` keeps
    /// messages in memory. Unset: no email.
    pub email_url: Option<String>,
    /// Sender of email (`EMAIL_FROM`).
    pub email_from: String,
    /// Email assignees when a finding is assigned to them
    /// (`NOTIFY_ASSIGNEES`).
    pub notify_assignees: bool,
    /// Deadline reminders cover findings due within this many days
    /// (`REMINDER_DAYS`).
    pub reminder_days: u32,

    /// Bearer token for `GET /metrics` (`METRICS_TOKEN`). Unset: no metrics.
    pub metrics_token: Option<String>,
    /// Labels put on GitHub issues opened for findings (`ISSUE_LABELS`).
    pub issue_labels: Vec<String>,

    pub github: GitHubSettings,
    pub scan: ScanSettings,
    pub alerts: AlertSettings,

    pub log_json: bool,
}

/// Which secret findings are announced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretAlerts {
    /// Only secrets confirmed live.
    Live,
    /// Every new secret.
    All,
    Off,
}

/// Notifications of new findings (Slack, a generic webhook).
#[derive(Debug, Clone)]
pub struct AlertSettings {
    /// Slack incoming webhook URL.
    pub slack_webhook_url: Option<String>,
    /// Generic webhook: receives a JSON list of new findings.
    pub webhook_url: Option<String>,
    /// Signs webhook bodies (`X-Chitragupta-Signature: sha256=<hmac>`).
    pub webhook_secret: Option<String>,
    /// Lowest vulnerability severity announced (`info` ... `critical`).
    pub min_severity: String,
    pub secrets: SecretAlerts,
    /// Public address of this site (`https://chitragupta.example.com`):
    /// digests link to its pages.
    pub site_url: Option<String>,
}

impl Default for AlertSettings {
    fn default() -> Self {
        Self {
            slack_webhook_url: None,
            webhook_url: None,
            webhook_secret: None,
            min_severity: "high".into(),
            secrets: SecretAlerts::Live,
            site_url: None,
        }
    }
}

impl AlertSettings {
    pub fn enabled(&self) -> bool {
        self.slack_webhook_url.is_some() || self.webhook_url.is_some()
    }
}

#[derive(Debug, Clone, Default)]
pub struct GitHubSettings {
    pub api_url: String,
    pub app_id: Option<String>,
    pub client_id: Option<String>,
    pub private_key: Option<String>,
    pub installation_id: Option<u64>,
    /// A personal access token, used when no GitHub App is configured.
    pub token: Option<String>,
    /// Secret of the GitHub webhook (`GITHUB_WEBHOOK_SECRET`). Unset: the
    /// webhook endpoint is off.
    pub webhook_secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ScanSettings {
    /// Ask each platform whether found secrets are live.
    pub verify: bool,
    /// Concurrent verification requests (`concurrency` of `scan_repo`).
    pub concurrency: usize,
    /// Parallel `git log` processes per scan (0: one per CPU).
    pub git_jobs: usize,
    pub max_file_size: u64,
    /// Extra Kubera template files or directories.
    pub templates: Vec<PathBuf>,
    /// Only run these detectors (empty: all).
    pub detectors: Vec<String>,
    /// Never run these detectors.
    pub exclude_detectors: Vec<String>,
    /// Extra path globs to skip.
    pub exclude_paths: Vec<String>,
}

/// The default beat schedule, the same times as the Celery deployment (UTC).
pub const DEFAULT_SCHEDULE: &[(&str, &str, &str)] = &[
    ("refresh_repo_stats", "refresh_repo_stats", "0 4 * * *"),
    ("sync_user_repos", "sync_user_repos", "0 0 * * *"),
    (
        "sync_github_org_users",
        "sync_github_org_users",
        "0 0 * * *",
    ),
    ("sync_org_repos", "sync_org_repos", "0 0 * * *"),
    (
        "trigger_secret_scan_for_all_repos",
        "trigger_secret_scan_for_all_repos",
        "30 0 * * *",
    ),
    (
        "sync_dependabot_alerts",
        "sync_dependabot_alerts",
        "0 2 * * *",
    ),
    (
        "sync_code_scanning_alerts",
        "sync_code_scanning_alerts",
        "15 2 * * *",
    ),
    (
        "sync_secret_scanning_alerts",
        "sync_secret_scanning_alerts",
        "30 2 * * *",
    ),
    (
        "reverify_open_secrets",
        "reverify_open_secrets",
        "0 3 * * *",
    ),
    ("reopen_expired_risks", "reopen_expired_risks", "15 4 * * *"),
    ("update_due_dates", "update_due_dates", "30 4 * * *"),
    (
        "close_resolved_issues",
        "close_resolved_issues",
        "45 4 * * *",
    ),
    // Mondays at 08:00 UTC.
    ("send_digest", "send_digest", "0 8 * * 1"),
    // Weekdays at 07:00 UTC.
    ("remind_deadlines", "remind_deadlines", "0 7 * * 1-5"),
];

/// The default `SLA_DAYS`.
pub const DEFAULT_SLA_DAYS: &str = "critical=7,high=30,medium=90,low=180";

/// `critical=7,high=30,...`; `off` (or empty) for no deadlines.
pub fn parse_sla_days(v: &str) -> Result<BTreeMap<String, u32>> {
    let mut out = BTreeMap::new();
    let v = v.trim();
    if v.is_empty() || v.eq_ignore_ascii_case("off") {
        return Ok(out);
    }
    for part in v.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (sev, days) = part
            .split_once('=')
            .with_context(|| format!("SLA_DAYS: `{part}` is not severity=days"))?;
        let sev = sev.trim().to_ascii_lowercase();
        if !["critical", "high", "medium", "low", "info", "unknown"].contains(&sev.as_str()) {
            bail!("SLA_DAYS: unknown severity `{sev}`");
        }
        let days: u32 = days
            .trim()
            .parse()
            .with_context(|| format!("SLA_DAYS: `{part}` needs a whole number of days"))?;
        out.insert(sev, days);
    }
    Ok(out)
}

fn var(names: &[&str]) -> Option<String> {
    names
        .iter()
        .find_map(|n| env::var(n).ok())
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn flag(names: &[&str], default: bool) -> Result<bool> {
    match var(names) {
        None => Ok(default),
        Some(v) => parse_bool(&v).with_context(|| format!("{} must be true or false", names[0])),
    }
}

pub fn parse_bool(v: &str) -> Result<bool> {
    match v.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => bail!("not a boolean: {v}"),
    }
}

fn number<T: std::str::FromStr>(names: &[&str], default: T) -> Result<T> {
    match var(names) {
        None => Ok(default),
        Some(v) => v
            .parse()
            .ok()
            .with_context(|| format!("{} must be a number, got `{v}`", names[0])),
    }
}

fn list(names: &[&str], default: &str) -> Vec<String> {
    var(names)
        .unwrap_or_else(|| default.to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Percent-encode a userinfo component of a connection string.
fn encode_userinfo(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes())
        .collect::<String>()
        .replace('+', "%20")
}

impl Settings {
    /// Load `.env` (if present) then read the environment.
    pub fn from_env() -> Result<Self> {
        let _ = dotenvy::dotenv();
        Self::from_current_env()
    }

    /// Read the environment as it is.
    pub fn from_current_env() -> Result<Self> {
        let debug = flag(&["DEBUG", "DJANGO_DEBUG"], false)?;

        let db_name = var(&["DB_NAME"]).unwrap_or_else(|| "chitragupta".into());
        let mongodb_uri = match var(&["MONGODB_URI", "DATABASE_URL"]) {
            Some(uri) => uri,
            None => {
                let host = var(&["DB_HOST"]).unwrap_or_else(|| "localhost".into());
                let port = var(&["DB_PORT"]).unwrap_or_else(|| "27017".into());
                let timeout: u64 = number(&["DB_QUERY_TIMEOUT"], 5)?;
                let creds = match (var(&["DB_USERNAME"]), var(&["DB_PASSWORD"])) {
                    (Some(u), Some(p)) => {
                        format!("{}:{}@", encode_userinfo(&u), encode_userinfo(&p))
                    }
                    (Some(u), None) => format!("{}@", encode_userinfo(&u)),
                    _ => String::new(),
                };
                let auth_source = if creds.is_empty() {
                    String::new()
                } else {
                    "&authSource=admin".into()
                };
                format!(
                    "mongodb://{creds}{host}:{port}/?serverSelectionTimeoutMS={}{auth_source}",
                    timeout * 1000
                )
            }
        };

        let mut schedule: BTreeMap<String, (String, String)> = DEFAULT_SCHEDULE
            .iter()
            .map(|(n, t, c)| (n.to_string(), (t.to_string(), c.to_string())))
            .collect();
        // SCHEDULE_<ENTRY>=<cron> overrides a default entry; `off` disables it.
        for (k, v) in env::vars() {
            let Some(entry) = k.strip_prefix("SCHEDULE_") else {
                continue;
            };
            let entry = entry.to_ascii_lowercase();
            let v = v.trim().to_string();
            if v.eq_ignore_ascii_case("off") || v.is_empty() {
                schedule.remove(&entry);
            } else if let Some(e) = schedule.get_mut(&entry) {
                e.1 = v;
            } else {
                schedule.insert(entry.clone(), (entry, v));
            }
        }

        let private_key = match var(&["GITHUB_APP_PRIVATE_KEY_PATH"]) {
            Some(p) => Some(
                std::fs::read_to_string(&p)
                    .with_context(|| format!("reading GITHUB_APP_PRIVATE_KEY_PATH {p}"))?,
            ),
            // `.env` files often carry the PEM on one line with literal \n.
            None => var(&["GITHUB_APP_PRIVATE_KEY"]).map(|k| k.replace("\\n", "\n")),
        };
        let installation_id = match var(&["GITHUB_APP_INSTALLATION_ID"]) {
            Some(v) => Some(
                v.parse()
                    .context("GITHUB_APP_INSTALLATION_ID must be a number")?,
            ),
            None => None,
        };

        let page_size = number(&["PAGE_SIZE"], 10u64)?.max(1);
        Ok(Self {
            debug,
            bind: var(&["BIND"]).unwrap_or_else(|| "0.0.0.0:8000".into()),
            allowed_hosts: list(&["ALLOWED_HOSTS"], if debug { "*" } else { "localhost" }),
            csrf_trusted_origins: list(&["CSRF_TRUSTED_ORIGINS"], "http://localhost:8000"),
            mongodb_uri,
            db_name,
            cache_url: var(&["CACHE_URL", "REDIS_URL"]),
            broker_url: var(&["BROKER_URL", "CELERY_BROKER_URL"]),
            page_size,
            max_page_size: number(&["MAX_PAGE_SIZE"], 100u64)?.max(page_size),
            cache_timeout: Duration::from_secs(number(&["CACHE_TIMEOUT"], 15 * 60)?),
            api_anon_read: flag(&["API_ANON_READ"], false)?,
            session_cookie_age: Duration::from_secs(number(
                &["SESSION_COOKIE_AGE"],
                14 * 24 * 3600,
            )?),
            session_cookie_secure: flag(&["SESSION_COOKIE_SECURE"], !debug)?,
            hsts_seconds: number(&["SECURE_HSTS_SECONDS"], 0)?,
            sanitizer_enabled: flag(&["SANITIZER_ENABLED"], true)?,
            worker_concurrency: number(&["WORKER_CONCURRENCY"], 4usize)?.max(1),
            task_time_limit: Duration::from_secs(number(&["TASK_TIME_LIMIT"], 30 * 60)?),
            task_result_ttl: Duration::from_secs(number(&["TASK_RESULT_TTL"], 7 * 24 * 3600)?),
            schedule,
            sla_days: parse_sla_days(
                &var(&["SLA_DAYS"]).unwrap_or_else(|| DEFAULT_SLA_DAYS.into()),
            )?,
            login_max_failures: number(&["LOGIN_MAX_FAILURES"], 5u32)?,
            login_lockout: Duration::from_secs(number(&["LOGIN_LOCKOUT_SECONDS"], 15 * 60)?),
            require_two_factor: flag(&["REQUIRE_2FA"], false)?,
            api_token_ttl: match number(&["API_TOKEN_TTL_DAYS"], 90u64)? {
                0 => None,
                d => Some(Duration::from_secs(d * 24 * 3600)),
            },
            email_url: var(&["EMAIL_URL"]),
            email_from: var(&["EMAIL_FROM"])
                .unwrap_or_else(|| "Chitragupta <chitragupta@localhost>".into()),
            notify_assignees: flag(&["NOTIFY_ASSIGNEES"], true)?,
            reminder_days: number(&["REMINDER_DAYS"], 3u32)?,
            metrics_token: var(&["METRICS_TOKEN"]),
            issue_labels: list(&["ISSUE_LABELS"], "security"),
            github: GitHubSettings {
                api_url: var(&["GITHUB_API_URL"])
                    .unwrap_or_else(|| "https://api.github.com".into())
                    .trim_end_matches('/')
                    .to_string(),
                app_id: var(&["GITHUB_APP_ID"]),
                client_id: var(&["GITHUB_APP_CLIENT_ID"]),
                private_key,
                installation_id,
                token: var(&["GITHUB_TOKEN"]),
                webhook_secret: var(&["GITHUB_WEBHOOK_SECRET"]),
            },
            scan: ScanSettings {
                verify: flag(&["SCAN_VERIFY"], true)?,
                concurrency: number(&["SCAN_CONCURRENCY"], 10usize)?.max(1),
                git_jobs: number(&["SCAN_GIT_JOBS"], 0usize)?,
                max_file_size: number(&["SCAN_MAX_FILE_SIZE"], 10 * 1024 * 1024u64)?,
                templates: list(&["KUBERA_TEMPLATES"], "")
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                detectors: list(&["KUBERA_DETECTORS"], ""),
                exclude_detectors: list(&["KUBERA_EXCLUDE_DETECTORS"], ""),
                exclude_paths: list(&["SCAN_EXCLUDE_PATHS"], ""),
            },
            alerts: AlertSettings {
                slack_webhook_url: var(&["ALERT_SLACK_WEBHOOK_URL"]),
                webhook_url: var(&["ALERT_WEBHOOK_URL"]),
                webhook_secret: var(&["ALERT_WEBHOOK_SECRET"]),
                min_severity: {
                    let v = var(&["ALERT_MIN_SEVERITY"])
                        .unwrap_or_else(|| "high".into())
                        .to_ascii_lowercase();
                    anyhow::ensure!(
                        ["info", "low", "medium", "high", "critical"].contains(&v.as_str()),
                        "ALERT_MIN_SEVERITY must be info, low, medium, high or critical"
                    );
                    v
                },
                secrets: match var(&["ALERT_SECRETS"])
                    .unwrap_or_else(|| "live".into())
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "live" => SecretAlerts::Live,
                    "all" => SecretAlerts::All,
                    "off" => SecretAlerts::Off,
                    _ => anyhow::bail!("ALERT_SECRETS must be live, all or off"),
                },
                site_url: var(&["SITE_URL"]).map(|u| u.trim_end_matches('/').to_string()),
            },
            log_json: var(&["LOG_FORMAT"]).is_some_and(|v| v.eq_ignore_ascii_case("json")),
        })
    }

    /// Settings for tests: local services, nothing from the environment.
    pub fn for_tests(db_name: &str) -> Self {
        Self {
            debug: true,
            bind: "127.0.0.1:0".into(),
            allowed_hosts: vec!["*".into()],
            csrf_trusted_origins: vec!["http://localhost".into()],
            mongodb_uri: env::var("TEST_MONGODB_URI").unwrap_or_else(|_| {
                "mongodb://127.0.0.1:27017/?serverSelectionTimeoutMS=3000".into()
            }),
            db_name: db_name.into(),
            cache_url: None,
            broker_url: None,
            page_size: 10,
            max_page_size: 100,
            cache_timeout: Duration::from_secs(900),
            api_anon_read: false,
            session_cookie_age: Duration::from_secs(3600),
            session_cookie_secure: false,
            hsts_seconds: 0,
            sanitizer_enabled: true,
            worker_concurrency: 2,
            task_time_limit: Duration::from_secs(60),
            task_result_ttl: Duration::from_secs(3600),
            schedule: BTreeMap::new(),
            sla_days: parse_sla_days(DEFAULT_SLA_DAYS).unwrap(),
            login_max_failures: 5,
            login_lockout: Duration::from_secs(900),
            require_two_factor: false,
            api_token_ttl: Some(Duration::from_secs(90 * 24 * 3600)),
            email_url: Some("memory://".into()),
            email_from: "Chitragupta <chitragupta@localhost>".into(),
            notify_assignees: true,
            reminder_days: 3,
            metrics_token: None,
            issue_labels: vec!["security".into()],
            github: GitHubSettings {
                api_url: "https://api.github.com".into(),
                ..Default::default()
            },
            scan: ScanSettings {
                verify: false,
                concurrency: 2,
                git_jobs: 1,
                max_file_size: 10 * 1024 * 1024,
                templates: vec![],
                detectors: vec![],
                exclude_detectors: vec![],
                exclude_paths: vec![],
            },
            alerts: AlertSettings::default(),
            log_json: false,
        }
    }

    /// Whether `host` (a `Host` header value, maybe with a port) is allowed.
    pub fn host_allowed(&self, host: &str) -> bool {
        let host = strip_port(host).to_ascii_lowercase();
        self.allowed_hosts.iter().any(|pattern| {
            let p = pattern.to_ascii_lowercase();
            p == "*" || p == host || (p.starts_with('.') && (host.ends_with(&p) || host == p[1..]))
        })
    }

    /// Human-readable problems with the configuration (`chitragupta check`).
    pub fn check(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.debug && self.allowed_hosts.iter().any(|h| h == "*") {
            out.push("ALLOWED_HOSTS=* with DEBUG off accepts any Host header".into());
        }
        if self.broker_url.is_none() {
            out.push(
                "BROKER_URL/CELERY_BROKER_URL is not set: tasks only run inside `chitragupta all`"
                    .into(),
            );
        }
        let gh = &self.github;
        let app = gh.app_id.is_some() && gh.private_key.is_some() && gh.installation_id.is_some();
        if !app && gh.token.is_none() {
            out.push(
                "GitHub is not configured (GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and \
                 GITHUB_APP_INSTALLATION_ID, or GITHUB_TOKEN): sync and private-repository scans will fail"
                    .into(),
            );
        }
        for (name, (_, cron)) in &self.schedule {
            if let Err(e) = crate::framework::tasks::beat::parse_cron(cron) {
                out.push(format!("SCHEDULE_{}: {e}", name.to_ascii_uppercase()));
            }
        }
        out
    }
}

fn strip_port(host: &str) -> &str {
    if host.starts_with('[') {
        // [::1]:8000
        return host.split(']').next().map_or(host, |h| &h[1..]);
    }
    match host.rsplit_once(':') {
        Some((h, port)) if port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sla_days_parse() {
        let d = parse_sla_days(DEFAULT_SLA_DAYS).unwrap();
        assert_eq!(d.get("critical"), Some(&7));
        assert_eq!(d.get("low"), Some(&180));
        assert!(!d.contains_key("info"));
        assert_eq!(
            parse_sla_days(" High = 14 ").unwrap().get("high"),
            Some(&14)
        );
        assert!(parse_sla_days("off").unwrap().is_empty());
        assert!(parse_sla_days("").unwrap().is_empty());
        assert!(parse_sla_days("urgent=1").is_err());
        assert!(parse_sla_days("high=soon").is_err());
        assert!(parse_sla_days("high").is_err());
    }

    #[test]
    fn allowed_hosts_match_like_django() {
        let mut s = Settings::for_tests("x");
        s.allowed_hosts = vec!["example.com".into(), ".corp.io".into()];
        assert!(s.host_allowed("example.com"));
        assert!(s.host_allowed("EXAMPLE.com:8000"));
        assert!(!s.host_allowed("evil.com"));
        assert!(!s.host_allowed("example.com.evil.com"));
        assert!(s.host_allowed("a.corp.io"));
        assert!(s.host_allowed("corp.io"));
        assert!(!s.host_allowed("notcorp.io"));
        s.allowed_hosts = vec!["*".into()];
        assert!(s.host_allowed("anything"));
    }

    #[test]
    fn strip_port_handles_ipv6() {
        assert_eq!(strip_port("[::1]:8000"), "::1");
        assert_eq!(strip_port("localhost:80"), "localhost");
        assert_eq!(strip_port("localhost"), "localhost");
    }

    #[test]
    fn userinfo_is_encoded() {
        assert_eq!(encode_userinfo("p@ss:w/rd"), "p%40ss%3Aw%2Frd");
    }
}
