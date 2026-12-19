//! GitHub REST client: GitHub App authentication (JWT exchanged for an
//! installation token, cached until shortly before it expires) or a plain
//! token, `Link`-header pagination, and waiting out rate limits.

use std::time::Duration;

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use reqwest::{Method, StatusCode, header};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::settings::GitHubSettings;

const USER_AGENT: &str = concat!("chitragupta/", env!("CARGO_PKG_VERSION"));
/// Longest single wait for a rate limit to reset.
const MAX_RATE_WAIT: Duration = Duration::from_secs(15 * 60);

pub enum Credentials {
    App {
        app_id: String,
        key: jsonwebtoken::EncodingKey,
        installation_id: u64,
    },
    /// A personal access or installation token (`GITHUB_TOKEN`).
    Token(String),
}

pub struct GitHub {
    http: reqwest::Client,
    api: String,
    creds: Credentials,
    token: Mutex<Option<(String, DateTime<Utc>)>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GhAccount {
    pub login: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct GhRepo {
    pub name: String,
    pub full_name: String,
    pub clone_url: String,
    #[serde(default)]
    pub ssh_url: String,
    #[serde(default)]
    pub fork: bool,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub size: i64,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub archived: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("GitHub API {method} {path}: {status} {message}")]
pub struct ApiError {
    pub method: String,
    pub path: String,
    pub status: u16,
    pub message: String,
}

impl GitHub {
    pub fn from_settings(s: &GitHubSettings) -> Result<Self> {
        let creds = match (&s.app_id, &s.private_key, s.installation_id) {
            (Some(app_id), Some(pem), Some(installation_id)) => Credentials::App {
                app_id: app_id.clone(),
                key: jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())
                    .context("GITHUB_APP_PRIVATE_KEY is not an RSA private key in PEM format")?,
                installation_id,
            },
            _ => match &s.token {
                Some(t) => Credentials::Token(t.clone()),
                None => bail!(
                    "GitHub is not configured: set GITHUB_APP_ID, GITHUB_APP_PRIVATE_KEY and \
                     GITHUB_APP_INSTALLATION_ID (or GITHUB_TOKEN)"
                ),
            },
        };
        Self::new(&s.api_url, creds)
    }

    pub fn new(api_url: &str, creds: Credentials) -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .timeout(Duration::from_secs(60))
                // Never forward credentials to another host.
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            api: api_url.trim_end_matches('/').to_string(),
            creds,
            token: Mutex::new(None),
        })
    }

    fn app_jwt(app_id: &str, key: &jsonwebtoken::EncodingKey) -> Result<String> {
        #[derive(serde::Serialize)]
        struct Claims<'a> {
            iat: i64,
            exp: i64,
            iss: &'a str,
        }
        let now = Utc::now().timestamp();
        // Backdated for clock drift; GitHub allows at most 10 minutes.
        let claims = Claims {
            iat: now - 60,
            exp: now + 9 * 60,
            iss: app_id,
        };
        Ok(jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
            &claims,
            key,
        )?)
    }

    /// A token for API calls and clones (an installation token is renewed
    /// five minutes before it expires).
    pub async fn token(&self) -> Result<String> {
        let (app_id, key, installation_id) = match &self.creds {
            Credentials::Token(t) => return Ok(t.clone()),
            Credentials::App {
                app_id,
                key,
                installation_id,
            } => (app_id, key, *installation_id),
        };
        let mut cached = self.token.lock().await;
        if let Some((t, exp)) = cached.as_ref()
            && *exp - chrono::Duration::minutes(5) > Utc::now()
        {
            return Ok(t.clone());
        }
        #[derive(Deserialize)]
        struct InstallationToken {
            token: String,
            expires_at: DateTime<Utc>,
        }
        let jwt = Self::app_jwt(app_id, key)?;
        let url = format!(
            "{}/app/installations/{installation_id}/access_tokens",
            self.api
        );
        let res = self
            .http
            .post(&url)
            .bearer_auth(jwt)
            .header(header::ACCEPT, "application/vnd.github+json")
            .header("X-GitHub-Api-Version", "2022-11-28")
            .send()
            .await
            .context("requesting a GitHub App installation token")?;
        let status = res.status();
        if !status.is_success() {
            let body = res.text().await.unwrap_or_default();
            bail!(
                "GitHub App installation token: {status} {}",
                message_of(&body)
            );
        }
        let t: InstallationToken = res.json().await?;
        *cached = Some((t.token.clone(), t.expires_at));
        Ok(t.token)
    }

    fn url(&self, path_or_url: &str) -> String {
        if path_or_url.starts_with("https://") || path_or_url.starts_with("http://") {
            path_or_url.to_string()
        } else {
            format!("{}{path_or_url}", self.api)
        }
    }

    /// One request, retried on rate limits and server errors.
    async fn request(&self, method: Method, path_or_url: &str) -> Result<reqwest::Response> {
        self.request_with(method, path_or_url, None).await
    }

    /// A request with a JSON body; the answer's JSON (`null` when empty).
    pub async fn send_json(&self, method: Method, path: &str, body: &Value) -> Result<Value> {
        let res = self.request_with(method, path, Some(body)).await?;
        let bytes = res.bytes().await?;
        if bytes.is_empty() {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn request_with(
        &self,
        method: Method,
        path_or_url: &str,
        body: Option<&Value>,
    ) -> Result<reqwest::Response> {
        let url = self.url(path_or_url);
        // Pagination links must stay on the API host.
        if !url.starts_with(&self.api) {
            bail!("refusing to send GitHub credentials to {url}");
        }
        let mut attempt = 0u32;
        loop {
            attempt += 1;
            let mut req = self
                .http
                .request(method.clone(), &url)
                .bearer_auth(self.token().await?)
                .header(header::ACCEPT, "application/vnd.github+json")
                .header("X-GitHub-Api-Version", "2022-11-28");
            if let Some(b) = body {
                req = req.json(b);
            }
            let res = req.send().await;
            let res = match res {
                Ok(r) => r,
                Err(e) if attempt < 4 => {
                    tracing::warn!(error = %e, url, "GitHub request failed; retrying");
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                    continue;
                }
                Err(e) => return Err(e.into()),
            };
            let status = res.status();
            if status.is_success() {
                return Ok(res);
            }
            if let Some(wait) = retry_wait(status, res.headers())
                && attempt < 4
            {
                tracing::warn!(status = %status, wait_secs = wait.as_secs(), url, "GitHub rate limit; waiting");
                tokio::time::sleep(wait).await;
                continue;
            }
            if status.is_server_error() && attempt < 4 {
                tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                continue;
            }
            let body = res.text().await.unwrap_or_default();
            return Err(ApiError {
                method: method.to_string(),
                path: url.trim_start_matches(&self.api).to_string(),
                status: status.as_u16(),
                message: message_of(&body),
            }
            .into());
        }
    }

    pub async fn get_json(&self, path: &str) -> Result<Value> {
        Ok(self.request(Method::GET, path).await?.json().await?)
    }

    /// Every item of a paginated list endpoint.
    pub async fn paginate(&self, path: &str) -> Result<Vec<Value>> {
        let sep = if path.contains('?') { '&' } else { '?' };
        let mut next = Some(format!("{path}{sep}per_page=100"));
        let mut out = Vec::new();
        let mut pages = 0;
        while let Some(url) = next.take() {
            pages += 1;
            if pages > 1000 {
                bail!("more than 1000 pages from {path}");
            }
            let res = self.request(Method::GET, &url).await?;
            next = res
                .headers()
                .get(header::LINK)
                .and_then(|v| v.to_str().ok())
                .and_then(next_link);
            match res.json::<Value>().await? {
                Value::Array(items) => out.extend(items),
                other => bail!("expected a list from {path}, got {}", short(&other)),
            }
        }
        Ok(out)
    }

    async fn paginate_as<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Vec<T>> {
        self.paginate(path)
            .await?
            .into_iter()
            .map(|v| serde_json::from_value(v).map_err(Into::into))
            .collect()
    }

    pub async fn org_repos(&self, org: &str) -> Result<Vec<GhRepo>> {
        self.paginate_as(&format!("/orgs/{}/repos?type=all", seg(org)))
            .await
    }

    pub async fn user_repos(&self, user: &str) -> Result<Vec<GhRepo>> {
        self.paginate_as(&format!("/users/{}/repos?type=owner", seg(user)))
            .await
    }

    pub async fn org_members(&self, org: &str) -> Result<Vec<GhAccount>> {
        self.paginate_as(&format!("/orgs/{}/members", seg(org)))
            .await
    }

    /// Every code scanning alert of a repository (all states and tools).
    pub async fn code_scanning_alerts(&self, owner: &str, repo: &str) -> Result<Vec<Value>> {
        self.paginate(&format!(
            "/repos/{}/{}/code-scanning/alerts",
            seg(owner),
            seg(repo)
        ))
        .await
    }

    /// Every secret scanning alert of a repository, with the secret.
    pub async fn secret_scanning_alerts(&self, owner: &str, repo: &str) -> Result<Vec<Value>> {
        self.paginate(&format!(
            "/repos/{}/{}/secret-scanning/alerts",
            seg(owner),
            seg(repo)
        ))
        .await
    }

    /// The first place a secret scanning alert's secret was found.
    pub async fn secret_scanning_location(
        &self,
        owner: &str,
        repo: &str,
        number: u64,
    ) -> Result<Option<Value>> {
        let v = self
            .get_json(&format!(
                "/repos/{}/{}/secret-scanning/alerts/{number}/locations?per_page=1",
                seg(owner),
                seg(repo)
            ))
            .await?;
        Ok(v.as_array().and_then(|a| a.first()).cloned())
    }

    /// Every Dependabot alert of a repository (all states).
    pub async fn dependabot_alerts(&self, owner: &str, repo: &str) -> Result<Vec<Value>> {
        self.paginate(&format!(
            "/repos/{}/{}/dependabot/alerts",
            seg(owner),
            seg(repo)
        ))
        .await
    }
}

/// Percent-encode one path segment.
fn seg(s: &str) -> String {
    percent_encode(s)
}

fn percent_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn short(v: &Value) -> String {
    let s = v.to_string();
    s.chars().take(200).collect()
}

fn message_of(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| {
            v.get("message")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| body.chars().take(200).collect())
}

/// How long to wait before retrying a rate-limited response.
fn retry_wait(status: StatusCode, headers: &header::HeaderMap) -> Option<Duration> {
    if status != StatusCode::FORBIDDEN && status != StatusCode::TOO_MANY_REQUESTS {
        return None;
    }
    let get = |k: &str| headers.get(k).and_then(|v| v.to_str().ok());
    if let Some(secs) = get("retry-after").and_then(|v| v.parse::<u64>().ok()) {
        return Some(Duration::from_secs(secs.max(1)).min(MAX_RATE_WAIT));
    }
    if get("x-ratelimit-remaining") == Some("0") {
        let reset = get("x-ratelimit-reset")?.parse::<i64>().ok()?;
        let secs = (reset - Utc::now().timestamp()).max(1) as u64 + 1;
        return Some(Duration::from_secs(secs).min(MAX_RATE_WAIT));
    }
    None
}

/// The `rel="next"` URL of a `Link` header.
pub fn next_link(link: &str) -> Option<String> {
    link.split(',').find_map(|part| {
        let mut it = part.split(';');
        let url = it.next()?.trim();
        let is_next = it.any(|p| p.trim() == "rel=\"next\"");
        (is_next && url.starts_with('<') && url.ends_with('>'))
            .then(|| url[1..url.len() - 1].to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header as h, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// The GitHub App JWT is RS256-signed and verifies with the public key.
    /// The key pair is generated for the test, so no key lives in the repo.
    #[test]
    fn app_jwt_is_rs256_signed() {
        let dir = tempfile::tempdir().unwrap();
        let (private, public) = (dir.path().join("k.pem"), dir.path().join("k.pub"));
        let run = |args: &[&str]| {
            let out = std::process::Command::new("openssl")
                .args(args)
                .output()
                .expect("openssl is needed for this test");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&[
            "genrsa",
            "-traditional",
            "-out",
            private.to_str().unwrap(),
            "2048",
        ]);
        run(&[
            "rsa",
            "-in",
            private.to_str().unwrap(),
            "-pubout",
            "-out",
            public.to_str().unwrap(),
        ]);
        let pem = std::fs::read(&private).unwrap();
        let key = jsonwebtoken::EncodingKey::from_rsa_pem(&pem).unwrap();
        let jwt = GitHub::app_jwt("12345", &key).unwrap();

        let public = std::fs::read(&public).unwrap();
        let mut v = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::RS256);
        v.set_required_spec_claims(&["exp", "iat", "iss"]);
        v.set_issuer(&["12345"]);
        let data = jsonwebtoken::decode::<serde_json::Value>(
            &jwt,
            &jsonwebtoken::DecodingKey::from_rsa_pem(&public).unwrap(),
            &v,
        )
        .unwrap();
        let (iat, exp) = (
            data.claims["iat"].as_i64().unwrap(),
            data.claims["exp"].as_i64().unwrap(),
        );
        assert!(exp - iat <= 600, "GitHub allows at most 10 minutes");
    }

    #[test]
    fn link_header_parsing() {
        let l = r#"<https://api.github.com/x?page=2>; rel="next", <https://api.github.com/x?page=5>; rel="last""#;
        assert_eq!(
            next_link(l).as_deref(),
            Some("https://api.github.com/x?page=2")
        );
        assert_eq!(next_link(r#"<https://a/x?page=1>; rel="prev""#), None);
    }

    #[test]
    fn rate_limit_waits() {
        let mut hm = header::HeaderMap::new();
        hm.insert("retry-after", "3".parse().unwrap());
        assert_eq!(
            retry_wait(StatusCode::FORBIDDEN, &hm),
            Some(Duration::from_secs(3))
        );
        assert_eq!(retry_wait(StatusCode::NOT_FOUND, &hm), None);
        let mut hm = header::HeaderMap::new();
        hm.insert("x-ratelimit-remaining", "0".parse().unwrap());
        hm.insert(
            "x-ratelimit-reset",
            (Utc::now().timestamp() + 10).to_string().parse().unwrap(),
        );
        let w = retry_wait(StatusCode::FORBIDDEN, &hm).unwrap();
        assert!(w.as_secs() >= 9 && w.as_secs() <= 12);
        assert_eq!(
            retry_wait(StatusCode::FORBIDDEN, &header::HeaderMap::new()),
            None
        );
    }

    #[test]
    fn path_segments_are_encoded() {
        assert_eq!(seg("acme"), "acme");
        assert_eq!(seg("a/../b"), "a%2F..%2Fb");
    }

    #[tokio::test]
    async fn paginates_with_token_auth() {
        let server = MockServer::start().await;
        let page2 = format!(
            "{}/orgs/acme/repos?type=all&per_page=100&page=2",
            server.uri()
        );
        Mock::given(method("GET"))
            .and(path("/orgs/acme/repos"))
            .and(query_param("page", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
                {"name": "b", "full_name": "acme/b", "clone_url": "https://github.com/acme/b.git", "private": true}
            ])))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/orgs/acme/repos"))
            .and(h("authorization", "Bearer t0k"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("link", format!("<{page2}>; rel=\"next\"").as_str())
                    .set_body_json(serde_json::json!([
                        {"name": "a", "full_name": "acme/a", "clone_url": "https://github.com/acme/a.git", "ssh_url": "git@github.com:acme/a.git", "size": 12}
                    ])),
            )
            .mount(&server)
            .await;
        let gh = GitHub::new(&server.uri(), Credentials::Token("t0k".into())).unwrap();
        let repos = gh.org_repos("acme").await.unwrap();
        assert_eq!(repos.len(), 2);
        assert_eq!(repos[0].size, 12);
        assert!(repos[1].private);
    }

    #[tokio::test]
    async fn api_errors_carry_status_and_message() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(404)
                    .set_body_json(serde_json::json!({"message": "Not Found"})),
            )
            .mount(&server)
            .await;
        let gh = GitHub::new(&server.uri(), Credentials::Token("t".into())).unwrap();
        let e = gh.org_members("nope").await.unwrap_err();
        let api = e.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.status, 404);
        assert_eq!(api.message, "Not Found");
    }

    #[tokio::test]
    async fn refuses_foreign_pagination_hosts() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("link", "<https://evil.example/steal>; rel=\"next\"")
                    .set_body_json(serde_json::json!([])),
            )
            .mount(&server)
            .await;
        let gh = GitHub::new(&server.uri(), Credentials::Token("t".into())).unwrap();
        assert!(gh.org_members("acme").await.is_err());
    }

    #[tokio::test]
    async fn app_installation_tokens_are_cached() {
        // Needs openssl to make a throwaway key; skipped without it.
        let Ok(out) = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
        else {
            return;
        };
        if !out.status.success() {
            return;
        }
        let pem = String::from_utf8(out.stdout).unwrap();
        let server = MockServer::start().await;
        let expires = (Utc::now() + chrono::Duration::hours(1)).to_rfc3339();
        Mock::given(method("POST"))
            .and(path("/app/installations/7/access_tokens"))
            .respond_with(
                ResponseTemplate::new(201)
                    .set_body_json(serde_json::json!({"token": "ghs_inst", "expires_at": expires})),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/orgs/acme/members"))
            .and(h("authorization", "Bearer ghs_inst"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!([{"login": "a"}])),
            )
            .expect(2)
            .mount(&server)
            .await;
        let s = GitHubSettings {
            api_url: server.uri(),
            app_id: Some("123".into()),
            private_key: Some(pem),
            installation_id: Some(7),
            ..Default::default()
        };
        let gh = GitHub::from_settings(&s).unwrap();
        assert_eq!(gh.org_members("acme").await.unwrap().len(), 1);
        assert_eq!(gh.org_members("acme").await.unwrap().len(), 1);
        assert!(GitHub::from_settings(&GitHubSettings::default()).is_err());
    }
}
