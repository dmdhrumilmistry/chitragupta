//! Chitragupta's MCP server: the generic model tools plus the overview,
//! detectors and background tasks.

use axum::http::Method;
use serde_json::{Value, json};

use super::views::PREFIX;
use crate::framework::admin::RUN_TASK_PERM;
use crate::framework::mcp::{Call, Server, Tool, arg_opt_str, arg_str, model_tools, segment};

const INSTRUCTIONS: &str = "Chitragupta tracks security findings across an organisation's repositories: \
leaked secrets (secret-scan-results, found by Kubera and GitHub secret scanning) and vulnerabilities \
(Dependabot and code scanning), with owners, due dates, notes and an audit log.\n\
Start with get_overview for the big picture, list_models for what exists and what you may do, \
and search or list_objects to find things. Triage with run_action (e.g. mark_false_positive, \
reverify, revoke for secrets; mark_in_progress, accept_risk_30, accept_risk_90, mark_accepted_risk for vulnerabilities), assign with \
update_object, and record why with add_note. Every change is made as your user and audited.\n\
Secret values are always masked here; never ask for them and never put one in a note.";

/// Routes of the models with API endpoints, for the `model` argument.
fn routes() -> Vec<&'static str> {
    let mut b = crate::framework::AppBuilder::new(crate::Settings::for_tests("schema"));
    super::install(&mut b);
    let mut v: Vec<&'static str> = b.registry.all().filter_map(|m| m.api.route).collect();
    v.sort();
    v
}

pub fn server() -> Server {
    let p = PREFIX;
    Server::new("chitragupta", INSTRUCTIONS, super::views::api_router())
        .tools(model_tools(&routes(), PREFIX))
        .tool(Tool::http(
            "get_overview",
            "Security overview",
            "The security overview's numbers: repositories scanned, open, live and overdue secrets, open vulnerabilities by severity, deadlines, the riskiest repositories, weekly opened vs. closed and time to fix per assignee. `days` (1-365, default 30) sets the period; `repo` (an id) narrows it to one repository.",
            json!({"type": "object", "properties": {
                "days": {"type": "integer", "minimum": 1, "maximum": 365},
                "repo": {"type": "string", "pattern": "^[0-9a-f]{24}$"},
            }, "additionalProperties": false}),
            move |a| {
                let mut c = Call::get(format!("{p}/stats/"));
                if let Some(d) = a.get("days").and_then(Value::as_u64) {
                    c = c.query("days", d);
                }
                if let Some(r) = arg_opt_str(a, "repo") {
                    c = c.query("repo", segment(a, "repo").map(|_| r)?);
                }
                Ok(c)
            },
        ))
        .tool(Tool::http(
            "list_detectors",
            "List secret detectors",
            "The secret detectors in use (id, platform, severity), whether each can check that a secret is live, and whether the revoke action can revoke its secrets with the platform.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            move |_| Ok(Call::get(format!("{p}/detectors/"))),
        ))
        .tool(Tool::local(
            "list_task_types",
            "List background tasks",
            "The background tasks that can be queued (scans, GitHub syncs, re-verification, digests, reminders) and their arguments. Needs staff status and the permission to run tasks.",
            json!({"type": "object", "properties": {}, "additionalProperties": false}),
            |app, identity, _| {
                if !identity.is_staff() || !identity.has_perm(RUN_TASK_PERM) {
                    return Err("You do not have permission to run tasks.".into());
                }
                Ok(json!({"tasks": app.tasks.all().map(|t| json!({
                    "name": t.name,
                    "description": t.description,
                    "params": t.params.iter().map(|p| json!({
                        "name": p.name, "required": p.default.is_none(), "default": p.default, "help": p.help,
                    })).collect::<Vec<_>>(),
                })).collect::<Vec<_>>()}))
            },
        ))
        .tool(
            Tool::http(
                "run_task",
                "Queue a background task",
                "Queue a background task by name with keyword arguments (see list_task_types); returns its id. Use get_task_run to follow it.",
                json!({"type": "object", "properties": {
                    "task": {"type": "string"},
                    "kwargs": {"type": "object"},
                }, "required": ["task"], "additionalProperties": false}),
                move |a| {
                    Ok(Call::send(
                        Method::POST,
                        format!("{p}/trigger-task/"),
                        json!({"task_name": arg_str(a, "task")?, "kwargs": a.get("kwargs").cloned().unwrap_or(json!({}))}),
                    ))
                },
            )
            .writes(),
        )
        .tool(Tool::http(
            "list_task_runs",
            "List task runs",
            "Recent background task runs, newest first, with their state and result.",
            json!({"type": "object", "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100},
            }, "additionalProperties": false}),
            move |a| {
                let mut c = Call::get(format!("{p}/tasks/"));
                if let Some(l) = a.get("limit").and_then(Value::as_u64) {
                    c = c.query("limit", l);
                }
                Ok(c)
            },
        ))
        .tool(Tool::http(
            "get_task_run",
            "Get a task run",
            "One background task run by id: its state, timing and result.",
            json!({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"], "additionalProperties": false}),
            move |a| Ok(Call::get(format!("{p}/tasks/{}/", segment(a, "id")?))),
        ))
}
