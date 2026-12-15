//! Ignore rules: findings that are known noise (test fixtures, example
//! keys, a vendored directory) are closed as false positives as they are
//! found, and never announced. A rule matches on a path glob, a detector,
//! a repository, or any combination; every part it sets must match.

use anyhow::Result;
use globset::{GlobBuilder, GlobMatcher};
use mongodb::bson::{Bson, DateTime, Document, doc, oid::ObjectId};

use super::models::{REPO, SECRET_SCAN_RESULT};
use crate::framework::App;
use crate::framework::AppBuilder;
use crate::framework::orm::FindOptions;
use crate::framework::orm::meta::{
    ActionRequest, AdminAction, AdminOptions, ApiOptions, Field, ModelMeta, OnDelete,
};

pub const IGNORE_RULE: &str = "core.ignorerule";

fn glob(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    // `*` stays within a directory; `**` crosses directories.
    Ok(GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()?
        .compile_matcher())
}

fn valid_glob(v: &Bson) -> Result<(), String> {
    match v {
        Bson::String(p) if !p.is_empty() => glob(p)
            .map(|_| ())
            .map_err(|e| format!("Not a valid glob pattern: {e}")),
        _ => Ok(()),
    }
}

pub fn register(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("core", "ignorerule", "ignore rule")
            .field(Field::char("name", 100))
            .field(
                Field::char("path_pattern", 300)
                    .blank()
                    .validator(valid_glob)
                    .help("A glob on the file path, e.g. tests/** or **/*.example. A single * stays within a directory; ** crosses directories. Empty: any path."),
            )
            .field(
                Field::char("secret_type", 100)
                    .optional()
                    .help("Only findings of this Kubera detector, e.g. aws-access-key. Empty: any."),
            )
            .field(
                Field::foreign_key("repo", REPO, OnDelete::Cascade)
                    .optional()
                    .help("Only findings in this repository. Empty: every repository."),
            )
            .field(Field::text("reason").optional().help("Why these findings are noise."))
            .field(Field::bool("is_active").default(Bson::Boolean(true)))
            .field(
                Field::int("matched")
                    .default(Bson::Int64(0))
                    .read_only()
                    .help("Findings this rule has closed."),
            )
            .timestamps()
            .ordering(&["name"])
            .display(|d| d.get_str("name").unwrap_or("").to_string())
            .admin(AdminOptions {
                list_display: vec![
                    "name",
                    "path_pattern",
                    "secret_type",
                    "repo",
                    "is_active",
                    "matched",
                    "updated_at",
                ],
                search_fields: vec!["name", "path_pattern", "secret_type", "reason"],
                list_filter: vec!["is_active", "secret_type", "repo"],
                list_per_page: 100,
                actions: vec![
                    AdminAction::new(
                        "apply_to_open",
                        "Close the open secrets these rules match",
                        apply_action,
                    ),
                ],
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("ignore-rules"),
                filter_fields: vec!["is_active", "secret_type", "repo"],
                ..Default::default()
            }),
    );
}

/// A compiled rule.
pub struct Rule {
    pub id: ObjectId,
    pub name: String,
    path: Option<GlobMatcher>,
    secret_type: Option<String>,
    repo: Option<ObjectId>,
}

impl Rule {
    fn from_doc(d: &Document) -> Option<Rule> {
        let path = match d.get_str("path_pattern").unwrap_or("") {
            "" => None,
            p => match glob(p) {
                Ok(g) => Some(g),
                Err(e) => {
                    tracing::warn!(rule = ?d.get("name"), error = %e, "ignore rule with an invalid pattern skipped");
                    return None;
                }
            },
        };
        Some(Rule {
            id: d.get_object_id("_id").ok()?,
            name: d.get_str("name").unwrap_or("").to_string(),
            path,
            secret_type: d
                .get_str("secret_type")
                .ok()
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            repo: d.get_object_id("repo_id").ok(),
        })
    }

    /// Does the finding match every part the rule sets? A rule that sets
    /// nothing matches nothing.
    pub fn matches(&self, repo: Option<ObjectId>, path: &str, secret_type: &str) -> bool {
        if self.path.is_none() && self.secret_type.is_none() && self.repo.is_none() {
            return false;
        }
        self.path
            .as_ref()
            .is_none_or(|g| g.is_match(path.trim_start_matches("./")))
            && self.secret_type.as_deref().is_none_or(|t| t == secret_type)
            && self.repo.is_none_or(|r| Some(r) == repo)
    }
}

/// The active rules, compiled once per scan or import.
pub struct Rules(Vec<Rule>);

impl Rules {
    pub async fn load(app: &App) -> Rules {
        Self::load_where(app, doc! {"is_active": true}).await
    }

    async fn load_where(app: &App, filter: Document) -> Rules {
        let docs = match app.objects(IGNORE_RULE) {
            Ok(o) => o
                .find(filter, FindOptions::default())
                .await
                .unwrap_or_default(),
            Err(_) => vec![],
        };
        Rules(docs.iter().filter_map(Rule::from_doc).collect())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn matching(&self, repo: Option<ObjectId>, path: &str, secret_type: &str) -> Option<&Rule> {
        self.0.iter().find(|r| r.matches(repo, path, secret_type))
    }

    /// The rule matching a stored finding.
    pub fn matching_doc(&self, d: &Document) -> Option<&Rule> {
        self.matching(
            d.get_object_id("repo_id").ok(),
            d.get_str("file_path").unwrap_or(""),
            d.get_str("secret_type").unwrap_or(""),
        )
    }
}

/// Close findings as false positives because of `rule`.
pub async fn close(app: &App, rule: &Rule, ids: &[ObjectId]) -> Result<u64> {
    if ids.is_empty() {
        return Ok(0);
    }
    let n = app
        .objects(SECRET_SCAN_RESULT)?
        .update_where(
            doc! {"_id": {"$in": ids}},
            doc! {
                "is_false_positive": true,
                "triaged_by": format!("ignore rule: {}", rule.name),
                "triaged_at": DateTime::now(),
            },
        )
        .await?;
    super::sla::apply_quietly(app, SECRET_SCAN_RESULT, doc! {"_id": {"$in": ids}}).await;
    let rules = app.objects(IGNORE_RULE)?;
    rules
        .collection()
        .update_one(doc! {"_id": rule.id}, doc! {"$inc": {"matched": n as i64}})
        .await?;
    rules.bump_cache().await;
    Ok(n)
}

/// Close the open secrets that `rule_ids` (all active rules: None) match.
/// Returns how many were closed.
pub async fn apply_to_open(app: &App, rule_ids: Option<&[ObjectId]>) -> Result<u64> {
    let rules = match rule_ids {
        Some(ids) => Rules::load_where(app, doc! {"_id": {"$in": ids}}).await,
        None => Rules::load(app).await,
    };
    if rules.is_empty() {
        return Ok(0);
    }
    let open = app
        .objects(SECRET_SCAN_RESULT)?
        .find(super::triage::open_secrets(), FindOptions::default())
        .await?;
    let mut by_rule: Vec<(&Rule, Vec<ObjectId>)> = Vec::new();
    let mut repos = Vec::new();
    for d in &open {
        let Some(rule) = rules.matching_doc(d) else {
            continue;
        };
        let Ok(id) = d.get_object_id("_id") else {
            continue;
        };
        if let Ok(r) = d.get_object_id("repo_id") {
            repos.push(r);
        }
        match by_rule.iter_mut().find(|(r, _)| r.id == rule.id) {
            Some((_, ids)) => ids.push(id),
            None => by_rule.push((rule, vec![id])),
        }
    }
    let mut closed = 0;
    for (rule, ids) in by_rule {
        closed += close(app, rule, &ids).await?;
    }
    if !repos.is_empty() {
        repos.sort();
        repos.dedup();
        super::repo_stats::refresh_quietly(app, repos).await;
    }
    Ok(closed)
}

async fn apply_action(r: ActionRequest) -> Result<String> {
    let n = apply_to_open(&r.app, Some(&r.ids)).await?;
    Ok(format!(
        "{n} open secret{} closed as false positive{}.",
        if n == 1 { " was" } else { "s were" },
        if n == 1 { "" } else { "s" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(path: &str, secret_type: Option<&str>, repo: Option<ObjectId>) -> Rule {
        let mut d = doc! {"_id": ObjectId::new(), "name": "r", "path_pattern": path};
        if let Some(t) = secret_type {
            d.insert("secret_type", t);
        }
        if let Some(r) = repo {
            d.insert("repo_id", r);
        }
        Rule::from_doc(&d).unwrap()
    }

    #[test]
    fn globs_respect_directories() {
        let r = rule("tests/**", None, None);
        assert!(r.matches(None, "tests/fixtures/keys.env", "x"));
        assert!(r.matches(None, "./tests/a.env", "x"));
        assert!(!r.matches(None, "src/tests.rs", "x"));
        let r = rule("*.example", None, None);
        assert!(r.matches(None, ".env.example", "x"));
        assert!(
            !r.matches(None, "config/.env.example", "x"),
            "* stays in one directory"
        );
        let r = rule("**/*.example", None, None);
        assert!(r.matches(None, "config/.env.example", "x"));
    }

    #[test]
    fn every_part_set_must_match() {
        let repo = ObjectId::new();
        let r = rule("docs/**", Some("aws-access-key"), Some(repo));
        assert!(r.matches(Some(repo), "docs/a.md", "aws-access-key"));
        assert!(!r.matches(Some(repo), "docs/a.md", "github-pat"));
        assert!(!r.matches(Some(ObjectId::new()), "docs/a.md", "aws-access-key"));
        assert!(!r.matches(None, "docs/a.md", "aws-access-key"));
        let any_path = rule("", Some("slack-webhook"), None);
        assert!(any_path.matches(None, "anything", "slack-webhook"));
        assert!(
            !rule("", None, None).matches(None, "x", "y"),
            "an empty rule matches nothing"
        );
    }

    #[test]
    fn invalid_patterns_are_rejected() {
        assert!(valid_glob(&Bson::String("tests/[".into())).is_err());
        assert!(valid_glob(&Bson::String("tests/**".into())).is_ok());
        assert!(valid_glob(&Bson::String(String::new())).is_ok());
    }
}
