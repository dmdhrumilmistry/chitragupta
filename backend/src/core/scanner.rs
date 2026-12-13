//! Secret scanning with Kubera, used as a library: the detector engine is
//! built once per process and git scans run on the blocking pool.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use anyhow::{Context, Result};
use kubera::config::{Allowlist, DEFAULT_EXCLUDES, Filter};
use kubera::detect::Engine;
use kubera::finding::{Finding, Status};
use kubera::http::{Http, HttpOptions};
use kubera::scan::{Outcome, Target};
use kubera::sources::git::GitOptions;
use kubera::sources::remote::Auth;
use kubera::template::Template;

use crate::settings::ScanSettings;

pub struct Scanner {
    engine: Arc<Engine>,
    filter: Arc<Filter>,
    templates: HashMap<String, Arc<Template>>,
    http: Http,
    max_file_size: u64,
    git_jobs: usize,
    verify: bool,
}

/// One git scan.
#[derive(Debug, Clone, Default)]
pub struct GitScan {
    /// Clone URL, or a local repository path.
    pub repo: String,
    /// Token for cloning a private repository over HTTPS.
    pub token: Option<String>,
    /// Ref tips already scanned: only newer commits are read.
    pub baseline: Option<BTreeMap<String, String>>,
    /// Concurrent verification requests.
    pub verify_concurrency: usize,
}

impl Scanner {
    pub fn new(s: &ScanSettings) -> Result<Self> {
        Self::with_http(s, HttpOptions::default())
    }

    /// With other HTTP options for verification (tests point verifiers at a
    /// local `http://` server; never allow plain HTTP for real secrets).
    pub fn with_http(s: &ScanSettings, http: HttpOptions) -> Result<Self> {
        let loaded =
            kubera::template::load_set(&s.templates, true, &s.detectors, &s.exclude_detectors)
                .context("loading Kubera templates")?;
        anyhow::ensure!(!loaded.is_empty(), "no Kubera detectors are enabled");
        let templates: Vec<Template> = loaded.into_iter().map(|l| l.template).collect();
        let engine = Engine::new(templates).context("compiling Kubera detectors")?;
        let by_id = engine
            .detectors
            .iter()
            .map(|d| (d.template.id.clone(), d.template.clone()))
            .collect();
        let mut excludes: Vec<String> = DEFAULT_EXCLUDES.iter().map(|s| s.to_string()).collect();
        excludes.extend(s.exclude_paths.iter().cloned());
        let filter = Filter::new(&excludes, &Allowlist::default())?;
        Ok(Self {
            engine: Arc::new(engine),
            filter: Arc::new(filter),
            templates: by_id,
            http: Http::new(http)?,
            max_file_size: s.max_file_size,
            git_jobs: s.git_jobs,
            verify: s.verify,
        })
    }

    /// Ask the issuing platform whether a stored secret is still live.
    /// `None`: no detector with that id is loaded.
    pub async fn verify_parts(
        &self,
        detector: &str,
        parts: &BTreeMap<String, String>,
    ) -> Option<kubera::finding::Verification> {
        let t = self.templates.get(detector)?;
        Some(kubera::verify::verify_cached(&self.http, t, parts, None, true).await)
    }

    pub fn detectors(&self) -> usize {
        self.engine.detectors.len()
    }

    /// Scan a repository's history (all branches and tags) and, when
    /// enabled, verify the findings.
    pub async fn scan_git(&self, req: GitScan) -> Result<Outcome> {
        let engine = self.engine.clone();
        let filter = self.filter.clone();
        let max = self.max_file_size;
        let target = Target::Git {
            repo: req.repo.clone(),
            options: GitOptions {
                jobs: self.git_jobs,
                ..Default::default()
            },
            auth: Auth {
                token: req.token,
                user: None,
                allow_http: false,
                interactive: false,
            },
            baseline: req.baseline,
            mirror: None,
        };
        let mut outcome = tokio::task::spawn_blocking(move || {
            kubera::scan::run_detailed(&engine, &filter, &target, max, &|_| {})
        })
        .await
        .context("the scan panicked")?
        // Clone URLs never embed credentials (the token is passed apart).
        .with_context(|| format!("scanning {}", req.repo))?;
        if self.verify && !outcome.findings.is_empty() {
            kubera::verify::verify_findings(
                &self.http,
                &self.templates,
                &mut outcome.findings,
                req.verify_concurrency.max(1),
                None,
            )
            .await;
        }
        Ok(outcome)
    }
}

/// The value stored as `secret_value`: the only part, or the first
/// sensitive one.
pub fn primary_secret(f: &Finding) -> String {
    if f.secret.len() == 1 {
        return f.secret.values().next().cloned().unwrap_or_default();
    }
    f.secret
        .iter()
        .find(|(k, _)| f.sensitive.contains(*k))
        .or_else(|| f.secret.iter().next())
        .map(|(_, v)| v.clone())
        .unwrap_or_default()
}

pub fn verification_status(f: &Finding) -> Option<Status> {
    f.verification.as_ref().map(|v| v.status)
}

pub fn is_live(f: &Finding) -> bool {
    verification_status(f) == Some(Status::Verified)
}
