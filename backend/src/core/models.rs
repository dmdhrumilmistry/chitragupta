//! Core models. Collections and columns match the Django app's
//! (`core_repo`, `owner_id`, ...), so its database is used as is; the
//! fields added for Kubera results are optional.

use mongodb::bson::{self, Bson, Document, oid::ObjectId};
use serde::{Deserialize, Serialize};

use crate::framework::AppBuilder;
use crate::framework::orm::Model;
use crate::framework::orm::meta::{
    AdminOptions, ApiOptions, Field, FieldKind, ModelMeta, OnDelete,
};

pub const REPO_OWNER: &str = "core.repoowner";
pub const REPO: &str = "core.repo";
pub const ASSET: &str = "core.asset";
pub const SECRET_SCAN_RESULT: &str = "core.secretscanresult";
pub const VULNERABILITY: &str = "core.vulnerability";

pub const PLATFORMS: &[(&str, &str)] = &[
    ("github", "GitHub"),
    // ("gitlab", "GitLab"),
    // ("bitbucket", "Bitbucket"),
];

pub const SECRET_SOURCES: &[(&str, &str)] =
    &[("kubera", "Kubera"), ("github", "GitHub secret scanning")];

pub const VERIFICATION_STATUSES: &[(&str, &str)] = &[
    ("verified", "Live"),
    ("invalid", "Invalid"),
    ("unknown", "Unknown"),
    ("unsupported", "Not verifiable"),
];

pub const SEVERITIES: &[(&str, &str)] = &[
    ("low", "Low"),
    ("medium", "Medium"),
    ("high", "High"),
    ("critical", "Critical"),
    ("info", "Informational"),
    ("unknown", "Unknown"),
];

pub const VULN_STATES: &[(&str, &str)] = &[
    ("open", "Open"),
    ("fixed", "Fixed"),
    ("dismissed", "Dismissed"),
    ("auto_dismissed", "Auto Dismissed"),
    ("false_positive", "False Positive"),
    ("rotated", "Rotated"),
    ("in_progress", "In Progress"),
    ("accepted_risk", "Accepted Risk"),
];

fn s<'a>(d: &'a Document, k: &str) -> &'a str {
    d.get_str(k).unwrap_or("")
}

pub fn register(b: &mut AppBuilder) {
    b.register(
        ModelMeta::new("core", "repoowner", "repo owner")
            .field(Field::char("name", 100).unique())
            .field(
                Field::char("platform", 100)
                    .choices(PLATFORMS)
                    .default(Bson::String("github".into())),
            )
            .field(Field::bool("is_organization"))
            .timestamps()
            .ordering(&["-created_at"])
            .display(|d| format!("{} ({})", s(d, "name"), s(d, "platform")))
            .admin(AdminOptions {
                list_display: vec![
                    "name",
                    "platform",
                    "is_organization",
                    "created_at",
                    "updated_at",
                ],
                search_fields: vec!["name", "platform"],
                list_filter: vec!["platform", "is_organization", "updated_at"],
                list_per_page: 100,
                links: Some(super::repo_actions::owner_links),
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("repo-owners"),
                filter_fields: vec!["platform", "name", "is_organization"],
                cache: true,
                ..Default::default()
            }),
    );
    b.register(
        ModelMeta::new("core", "repo", "repo")
            .field(Field::url("https_url").unique())
            .field(Field::char("ssh_url", 255).unique())
            .field(Field::foreign_key("owner", REPO_OWNER, OnDelete::Cascade))
            .field(Field::char("name", 100))
            .field(Field::bool("is_fork"))
            .field(Field::bool("is_private"))
            .field(Field::int("size_in_kb").default(Bson::Int64(0)))
            .timestamps()
            .field(
                Field::char("platform", 100)
                    .choices(PLATFORMS)
                    .default(Bson::String("github".into())),
            )
            .field(Field::char("latest_commit_sha", 40).blank())
            .field(Field::char("previous_commit_sha", 40).optional())
            .field(Field::char("default_branch", 255).optional())
            .field(
                Field::json("scanned_refs")
                    .optional()
                    .read_only()
                    .help("Branch and tag tips at the last successful secret scan; later scans only read newer commits."),
            )
            .field(Field::datetime("last_scanned_at").optional().read_only())
            .field(
                Field::int("open_secrets")
                    .default(Bson::Int64(0))
                    .read_only()
                    .help("Secrets neither rotated nor false positives."),
            )
            .field(
                Field::int("live_secrets")
                    .default(Bson::Int64(0))
                    .read_only()
                    .verbose("live secrets")
                    .help("Open secrets the platform confirmed live."),
            )
            .field(Field::int("open_vulnerabilities").default(Bson::Int64(0)).read_only())
            .field(
                Field::int("severe_vulnerabilities")
                    .default(Bson::Int64(0))
                    .read_only()
                    .verbose("critical/high")
                    .help("Open critical and high vulnerabilities."),
            )
            .ordering(&["-created_at"])
            .display(|d| {
                let owner = d
                    .get_document("owner")
                    .ok()
                    .and_then(|o| o.get_str("name").ok())
                    .map(|o| format!("{o}/"))
                    .unwrap_or_default();
                let sha = s(d, "latest_commit_sha");
                let sha = if sha.is_empty() {
                    String::new()
                } else {
                    format!("@{}", &sha[..sha.len().min(12)])
                };
                format!("{}({owner}{}{sha})", s(d, "platform"), s(d, "name"))
            })
            .admin(AdminOptions {
                list_display: vec![
                    "name",
                    "owner__name",
                    "live_secrets",
                    "open_secrets",
                    "severe_vulnerabilities",
                    "open_vulnerabilities",
                    "last_scanned_at",
                    "is_private",
                    "is_fork",
                    "created_at",
                ],
                search_fields: vec!["name", "owner__name", "https_url", "latest_commit_sha"],
                list_filter: vec!["owner", "platform", "is_fork", "is_private", "last_scanned_at", "created_at"],
                list_per_page: 100,
                actions: super::repo_actions::actions(),
                links: Some(super::repo_actions::repo_links),
                notes: true,
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("repos"),
                filter_fields: vec![
                    "owner__name",
                    "platform",
                    "is_private",
                    "is_fork",
                    "name",
                    "live_secrets",
                    "open_secrets",
                ],
                expand: vec!["owner"],
                exclude: vec!["scanned_refs"],
                cache: true,
            }),
    );
    b.register(
        ModelMeta::new("core", "asset", "asset")
            .field(Field::char("name", 150))
            .field(Field::char("domain", 255))
            .field(Field::ip("ip").optional())
            .field(
                Field::char("ip_version", 10)
                    .optional()
                    .choices(&[("ipv4", "IPv4"), ("ipv6", "IPv6")]),
            )
            .field(
                Field::char("status", 30)
                    .choices(&[
                        ("active", "Active"),
                        ("inactive", "Inactive"),
                        ("deprecated", "Deprecated"),
                    ])
                    .default(Bson::String("active".into())),
            )
            .field(Field::foreign_key("repo", REPO, OnDelete::Cascade).optional())
            .timestamps()
            .ordering(&["-created_at"])
            .display(|d| format!("Asset({})", s(d, "name")))
            .admin(AdminOptions {
                list_display: vec![
                    "name",
                    "domain",
                    "ip",
                    "ip_version",
                    "status",
                    "repo",
                    "created_at",
                    "updated_at",
                ],
                search_fields: vec!["name", "domain", "ip", "repo__name", "repo__owner__name"],
                list_filter: vec!["status", "ip_version", "repo__owner__name", "created_at"],
                list_per_page: 100,
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("assets"),
                filter_fields: vec!["name", "status", "repo__name", "repo__owner__name"],
                expand: vec!["repo"],
                cache: true,
                ..Default::default()
            }),
    );
    b.register(
        ModelMeta::new("core", "secretscanresult", "secret scan result")
            .field(Field::char("file_path", 500))
            .field(Field::int("file_line").optional())
            .field(Field::text("committer_email").optional())
            .field(Field::datetime("commit_datetime").optional())
            .field(Field::bool("is_verified").verbose("live"))
            .field(Field::foreign_key("repo", REPO, OnDelete::Cascade).optional())
            .field(Field::char("secret_type", 100).help("Kubera detector id."))
            .field(Field::text("secret_value").sensitive())
            .field(Field::text("secret_value_rawv2").optional().sensitive())
            .field(Field::json("additional_info").optional())
            .timestamps()
            .field(Field::bool("is_rotated"))
            .field(Field::datetime("rotated_at").optional())
            .field(Field::bool("is_false_positive"))
            // Kubera
            .field(
                Field::char("fingerprint", 64)
                    .optional()
                    .read_only()
                    .help("Stable id of (detector, secret): the same secret has the same fingerprint everywhere."),
            )
            .field(Field::char("commit_sha", 64).optional().read_only())
            .field(
                Field::char("verification_status", 20)
                    .optional()
                    .choices(VERIFICATION_STATUSES),
            )
            .field(Field::char("severity", 20).optional().choices(SEVERITIES))
            .field(
                Field::new("link", FieldKind::Url { max_length: 500 })
                    .optional()
                    .read_only()
                    .help("The line at the commit on GitHub."),
            )
            .field(Field::json("secret_parts").optional().read_only().sensitive())
            .field(
                Field::char("source", 30)
                    .optional()
                    .read_only()
                    .choices(SECRET_SOURCES)
                    .help("What found the secret."),
            )
            .field(
                Field::datetime("last_verified_at")
                    .optional()
                    .read_only()
                    .help("When the platform was last asked whether the secret is live."),
            )
            .field(Field::char("triaged_by", 150).optional().read_only())
            .field(Field::datetime("triaged_at").optional().read_only())
            .field(
                Field::datetime("closed_at")
                    .optional()
                    .read_only()
                    .help("When it stopped being open; kept up to date with the due date."),
            )
            .field(
                Field::foreign_key("assignee", crate::framework::auth::USER, OnDelete::SetNull)
                    .optional()
                    .help("Who is fixing it."),
            )
            .field(
                Field::datetime("due_at")
                    .optional()
                    .read_only()
                    .deadline()
                    .verbose("due")
                    .help("When the fix is due, from SLA_DAYS and the severity. Empty once closed."),
            )
            .field(
                Field::new("issue_url", FieldKind::Url { max_length: 500 })
                    .optional()
                    .read_only()
                    .verbose("GitHub issue")
                    .help("The issue opened for this finding (\"Open GitHub issues for selected\")."),
            )
            .field(Field::bool("issue_closed").hidden())
            .ordering(&["-created_at"])
            .index(&["repo", "fingerprint"])
            .index(&["assignee"])
            .index(&["due_at"])
            .display(|d| format!("SecretScanResult({}, {})", s(d, "file_path"), s(d, "secret_type")))
            .admin(AdminOptions {
                list_display: vec![
                    "file_path",
                    "secret_type",
                    "repo",
                    "is_verified",
                    "severity",
                    "due_at",
                    "assignee",
                    "is_false_positive",
                    "is_rotated",
                    "created_at",
                    "link",
                ],
                search_fields: vec!["file_path", "committer_email", "secret_type", "fingerprint", "repo__name", "repo__owner__name"],
                list_filter: vec![
                    "is_verified",
                    "verification_status",
                    "severity",
                    "secret_type",
                    "repo",
                    "commit_datetime",
                    "created_at",
                    "is_false_positive",
                    "is_rotated",
                    "source",
                    "due_at",
                    "assignee",
                ],
                list_per_page: 100,
                actions: super::triage::secret_actions(),
                links: Some(secret_links),
                open_query: "is_rotated=false&is_false_positive=false",
                notes: true,
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("secret-scan-results"),
                filter_fields: vec![
                    "repo__name",
                    "repo__owner__name",
                    "secret_type",
                    "is_verified",
                    "verification_status",
                    "severity",
                    "is_false_positive",
                    "is_rotated",
                    "fingerprint",
                    "source",
                    "assignee__username",
                ],
                expand: vec!["repo"],
                cache: true,
                ..Default::default()
            }),
    );
    b.register(
        ModelMeta::new("core", "vulnerability", "vulnerability")
            .plural("vulnerabilities")
            .field(Field::foreign_key("asset", ASSET, OnDelete::Cascade))
            .field(Field::char("source", 100).help("e.g. dependabot, codeql"))
            .field(Field::char("external_id", 100).help("Unique identifier from the source."))
            .field(Field::char("title", 500).blank())
            .field(Field::text("description").optional())
            .field(
                Field::char("severity", 20)
                    .choices(SEVERITIES)
                    .default(Bson::String("unknown".into())),
            )
            .field(
                Field::char("state", 20)
                    .choices(VULN_STATES)
                    .default(Bson::String("open".into())),
            )
            .field(Field::char("file_path", 500).optional())
            .field(Field::int("line_number").optional())
            .field(Field::char("package_name", 200).optional())
            .field(Field::char("affected_version", 100).optional())
            .field(Field::char("fixed_version", 100).optional())
            .field(Field::char("ghsa_id", 100).optional())
            .field(Field::json("cve_ids").optional())
            .field(Field::json("cwe_ids").optional())
            .field(Field::float("cvss_score").optional())
            .field(Field::char("cvss_vector", 200).optional())
            .field(Field::json("references").optional())
            .timestamps()
            .field(
                Field::datetime("last_seen_at")
                    .default_fn(crate::framework::orm::value::now)
                    .read_only(),
            )
            .field(Field::json("raw_data").optional())
            .field(Field::char("triaged_by", 150).optional().read_only())
            .field(Field::datetime("triaged_at").optional().read_only())
            .field(
                Field::datetime("closed_at")
                    .optional()
                    .read_only()
                    .help("When it stopped being open; kept up to date with the due date."),
            )
            .field(
                Field::foreign_key("assignee", crate::framework::auth::USER, OnDelete::SetNull)
                    .optional()
                    .help("Who is fixing it."),
            )
            .field(
                Field::datetime("due_at")
                    .optional()
                    .read_only()
                    .deadline()
                    .verbose("due")
                    .help(
                        "When the fix is due, from SLA_DAYS and the severity. Empty once closed.",
                    ),
            )
            .field(
                Field::datetime("accepted_until")
                    .optional()
                    .expiry()
                    .verbose("risk accepted until")
                    .help(
                        "An accepted risk is reopened after this date. Empty: accepted for good.",
                    ),
            )
            .field(
                Field::new("issue_url", FieldKind::Url { max_length: 500 })
                    .optional()
                    .read_only()
                    .verbose("GitHub issue")
                    .help(
                        "The issue opened for this finding (\"Open GitHub issues for selected\").",
                    ),
            )
            .field(Field::bool("issue_closed").hidden())
            .unique_together(&["asset", "source", "external_id"])
            .index(&["assignee"])
            .index(&["due_at"])
            .ordering(&["-created_at"])
            .display(|d| {
                format!(
                    "{}:{} - {}",
                    s(d, "source"),
                    s(d, "external_id"),
                    s(d, "title")
                )
            })
            .admin(AdminOptions {
                list_display: vec![
                    "created_at",
                    "updated_at",
                    "file_path",
                    "asset",
                    "source",
                    "external_id",
                    "title",
                    "severity",
                    "state",
                    "due_at",
                    "assignee",
                    "line_number",
                    "package_name",
                    "affected_version",
                    "fixed_version",
                    "cvss_score",
                    "cvss_vector",
                    "last_seen_at",
                ],
                search_fields: vec![
                    "title",
                    "file_path",
                    "package_name",
                    "ghsa_id",
                    "asset__name",
                    "asset__domain",
                    "asset__ip",
                    "asset__repo__name",
                    "asset__repo__owner__name",
                ],
                list_filter: vec![
                    "severity",
                    "state",
                    "source",
                    "asset__repo",
                    "asset__repo__owner__name",
                    "due_at",
                    "accepted_until",
                    "assignee",
                    "last_seen_at",
                    "created_at",
                ],
                list_per_page: 100,
                actions: super::triage::vulnerability_actions(),
                links: Some(vulnerability_links),
                open_query: "state__in=open,in_progress",
                notes: true,
                ..Default::default()
            })
            .api(ApiOptions {
                route: Some("vulnerabilities"),
                filter_fields: vec![
                    "asset__name",
                    "asset__repo__name",
                    "asset__repo__owner__name",
                    "source",
                    "severity",
                    "state",
                    "package_name",
                    "ghsa_id",
                    "assignee__username",
                ],
                expand: vec!["asset"],
                cache: true,
                ..Default::default()
            }),
    );
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepoOwner {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    #[serde(default = "github")]
    pub platform: String,
    #[serde(default)]
    pub is_organization: bool,
}

fn github() -> String {
    "github".into()
}

impl Model for RepoOwner {
    const LABEL: &'static str = REPO_OWNER;
    fn id(&self) -> ObjectId {
        self.id
    }
}

/// A branch or tag tip recorded after a scan.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RefTip {
    #[serde(rename = "ref")]
    pub name: String,
    pub sha: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repo {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub https_url: String,
    #[serde(default)]
    pub ssh_url: String,
    pub owner_id: ObjectId,
    pub name: String,
    #[serde(default)]
    pub is_fork: bool,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default)]
    pub size_in_kb: i64,
    #[serde(default = "github")]
    pub platform: String,
    #[serde(default)]
    pub latest_commit_sha: String,
    #[serde(default)]
    pub previous_commit_sha: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub scanned_refs: Option<Vec<RefTip>>,
    #[serde(default)]
    pub last_scanned_at: Option<bson::DateTime>,
}

impl Model for Repo {
    const LABEL: &'static str = REPO;
    fn id(&self) -> ObjectId {
        self.id
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    #[serde(rename = "_id")]
    pub id: ObjectId,
    pub name: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub repo_id: Option<ObjectId>,
}

impl Model for Asset {
    const LABEL: &'static str = ASSET;
    fn id(&self) -> ObjectId {
        self.id
    }
}

/// The secret's line on GitHub, at the commit it was found in.
fn secret_links(d: &Document) -> Vec<(String, String)> {
    let mut links: Vec<(String, String)> = d
        .get_str("link")
        .ok()
        .filter(|l| l.starts_with("https://"))
        .map(|l| vec![("View on GitHub".to_string(), l.to_string())])
        .unwrap_or_default();
    links.extend(issue_link(d));
    links
}

/// The finding's GitHub issue, if one was opened.
fn issue_link(d: &Document) -> Option<(String, String)> {
    d.get_str("issue_url")
        .ok()
        .filter(|l| l.starts_with("https://"))
        .map(|l| ("GitHub issue".to_string(), l.to_string()))
}

fn vulnerability_links(d: &Document) -> Vec<(String, String)> {
    issue_link(d).into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use mongodb::bson::doc;

    #[test]
    fn repo_display_uses_nested_owner() {
        let mut b = AppBuilder::new(crate::settings::Settings::for_tests("x"));
        register(&mut b);
        let m = b.registry.get(REPO).unwrap();
        let d = doc! {"platform": "github", "name": "api", "latest_commit_sha": "0123456789abcdef0123",
        "owner": {"name": "acme"}};
        assert_eq!(m.str_of(&d), "github(acme/api@0123456789ab)");
        assert_eq!(
            m.str_of(&doc! {"platform": "github", "name": "api"}),
            "github(api)"
        );
        b.registry.validate().unwrap();
    }

    #[test]
    fn django_collections_and_columns() {
        let mut b = AppBuilder::new(crate::settings::Settings::for_tests("x"));
        register(&mut b);
        let r = &b.registry;
        assert_eq!(r.get(REPO).unwrap().collection, "core_repo");
        assert_eq!(
            r.get(SECRET_SCAN_RESULT).unwrap().collection,
            "core_secretscanresult"
        );
        assert_eq!(
            r.get(REPO).unwrap().field_named("owner").unwrap().column,
            "owner_id"
        );
        assert_eq!(r.get("auth.user").unwrap().collection, "auth_user");
    }
}
