# Chitragupta

Chitragupta is a vulnerability management and analysis tool for the code an
organization owns. It syncs owners and repositories from GitHub, scans every
repository's history for leaked secrets with
[Kubera](https://github.com/dmdhrumilmistry/kubera), imports what GitHub
already knows (Dependabot, code scanning and secret scanning alerts), and
keeps the findings triaged: live secrets are re-checked, rotated ones are
closed, and new ones are announced in Slack or to a webhook. Everything is
browsable in an admin site, a security overview and a REST API.

The backend is a single Rust binary: a web server, a background task worker
and a task scheduler, on MongoDB and Redis.

## Features

- **GitHub sync**: organizations, their members, and every user's and
  organization's repositories (GitHub App or personal access token).
- **Secret scanning with Kubera**: 89 built-in detectors over all branches and
  tags. Scans are incremental: a repository's ref tips are recorded after each
  scan, so the next scan reads only new commits. Optional verification asks
  each platform whether a found secret is live.
- **GitHub alerts**: Dependabot alerts (severity, CVSS, CVE and CWE ids,
  fixed versions) and code scanning alerts (CodeQL and other tools) become
  vulnerabilities; secret scanning alerts become secret scan results with
  `source = github`. States set during triage (`false_positive`,
  `accepted_risk`, ...) survive later imports. Code and secret scanning need
  GitHub Advanced Security (or a public repository); repositories without
  it are skipped.
- **Triage**: bulk actions in the admin (mark false positive, rotated,
  accepted risk, in progress, reopen, re-verify) record who triaged what.
  Every night the open secrets are verified again: a secret that was live and
  is now rejected is closed as rotated, one that has become live is announced.
- **Revocation**: "Revoke selected with the platform" asks each platform to
  revoke the chosen secrets, for detectors whose Kubera template knows how
  without minting a replacement (GitHub tokens, Slack tokens and others;
  `GET /api/core/detectors/` lists which). Each secret is checked first:
  live ones are revoked, ones the platform already rejects are closed, and
  each closed secret gets a note saying so. Failures are logged without the
  secret.
- **GitHub webhook** at `/webhooks/github`: with `GITHUB_WEBHOOK_SECRET`
  set, GitHub tells Chitragupta about changes as they happen. A push queues
  a scan of the repository (only the new commits), a secret scanning, code
  scanning or Dependabot alert queues that repository's import, and a new
  repository has its owner's repositories fetched. Deliveries must be
  signed (`X-Hub-Signature-256`), are handled once each, and the answer
  lists the tasks queued, so GitHub's delivery log shows what each did.
- **GitHub issues**: "Open GitHub issues for selected" files an issue for
  each chosen finding in its repository (labels from `ISSUE_LABELS`), with
  where it is, its severity and due date and a link back; the finding's
  page links to the issue. When the finding is closed (rotated, fixed,
  dismissed, ...) the issue is closed with a comment saying why
  (`close_resolved_issues`). Issues are opened in private repositories
  only, since in a public one an issue would advertise the leak, and they
  never contain a secret.
- **Notes**: every secret, vulnerability and repository has a notes thread
  on its page (and at `<endpoint>/<id>/notes/` in the API), so the reason
  for a triage decision stays with the finding. Notes need the permission
  to change the object, cannot be edited, and can be deleted by their author
  or a superuser; the audit log records each without copying its text.
- **Risk acceptance that expires**: "Accept the risk of selected for 30
  days" (or 90, or for good) records until when (`accepted_until`, editable
  on the vulnerability's page and filterable by "expires in 7 or 30
  days"). Every night accepted risks past their date are reopened, given a
  new due date and logged in the audit log (`reopen_expired_risks`).
- **Ignore rules**: a rule names a path glob (`tests/**`, `**/*.example`;
  a single `*` stays within a directory), a Kubera detector and/or a
  repository. New findings that match an active rule are closed as false
  positives by the rule (`triaged_by = "ignore rule: <name>"`) and are not
  announced, both from scans and from GitHub secret scanning imports. The
  admin action "Close the open secrets these rules match" applies rules to
  findings already open; each rule counts the findings it has closed.
- **Alerts**: new findings at or above `ALERT_MIN_SEVERITY` go to a Slack
  incoming webhook and/or a JSON webhook signed with HMAC-SHA256
  (`X-Chitragupta-Signature: sha256=<hex>`). Secret values are never sent,
  only a redacted form. Every Monday a digest goes to the same channels:
  open, live, new, rotated and overdue findings, the mean time to rotate,
  stale repositories and the repositories with the most open secrets
  (`send_digest`; the webhook event is `chitragupta.digest`). With
  `SITE_URL` set it links to the security overview.
- **Deadlines and owners**: every open finding is due a number of days after
  it was found, by severity (`SLA_DAYS`, default critical 7, high 30, medium
  90, low 180; a live secret counts as critical). Due dates are kept up to
  date on every change and every night, and are cleared when a finding is
  closed. Findings can be assigned to a user ("Assign selected to me",
  "Unassign", or the form); lists filter by assignee and by due date
  (overdue, due in 7 or 30 days, later), and overdue dates are marked. The
  admin home shows each user the open findings assigned to them and how
  many are overdue; the overview counts overdue, soon due and unassigned
  findings.
- **Email to people**: with `EMAIL_URL` set, a person gets an email when a
  finding is assigned to them by someone else (`NOTIFY_ASSIGNEES`), and
  every weekday morning each assignee gets one reminder of their overdue
  findings and those due within `REMINDER_DAYS` (`remind_deadlines`).
  Emails name the finding, its repository, severity and due date and link
  to it; they never contain a secret.
- **Saved views**: "Save view" on any list keeps its filters, search and
  order under a name. Pinned views show on the admin home page with how
  many items each holds now; `/admin/saved_views/` lists, pins and deletes
  them, and the API serves them at `/api/core/views/`.
- **Repository risk**: every repository carries its counts of live and open
  secrets and of open and critical/high vulnerabilities, so the repository
  list sorts by risk or by last scan. The counts are refreshed after every
  scan, import and triage action, and every night. From the list, queue a
  scan, import GitHub alerts or recount the chosen repositories; a
  repository's page links to its open secrets, open vulnerabilities and
  GitHub.
- **Security overview** at `/admin/dashboard/`: scan coverage and stale
  repositories, open and live secrets, new and rotated secrets, open
  vulnerabilities by severity, the riskiest repositories and detectors, the
  latest scans, and trends over 7, 30 or 90 days (`?days=`); the same
  numbers as JSON at `/api/core/stats/?days=`. Remediation numbers: the
  mean days from finding to rotation, how long open secrets have been open
  (under a week, 1 to 4 weeks, 1 to 3 months, over 3 months) and the live
  secrets open longest. Every number links to the list it counts, and a
  finding links to its line on GitHub. Trends: findings opened and closed
  each week (with a table view), and per assignee the findings closed in
  the period, the mean days to fix them, and what is open and overdue now.
  Findings record when they were closed (`closed_at`), kept up to date
  with the due dates. `?repo=<id>` narrows the overview
  (and the JSON) to one repository; each repository's page links to its
  own, as do the repository names in the overview.
- **Users and permissions**: each user has a permissions page
  (`/admin/auth/user/<id>/permissions/`) with a grid of view, add, change and
  delete permissions per model, "everything in app" (`core.*`), the right to
  queue tasks, and the built-in roles Viewer, Triager and Operator. Users can
  be activated and deactivated in bulk. Staff can grant only permissions they
  hold themselves; only superusers can make or edit superusers; nobody can
  remove their own active, staff or superuser status.
- **Audit log**: every add, change and delete through the admin or the API,
  every admin action, password and permission change is recorded with who,
  when and which fields changed (field names only, never values). Each
  object has a History page; the admin home shows the recent actions the
  user may see; superusers read the full log under Log entries.
- **Search** at `/admin/search/` (and the search box on every page, `/` to
  focus it): one query across every model the user may view, grouped by
  model with links to the full results. Results can be triaged in place:
  tick them and pick an action for each model, then return to the search.
- **Exports**: every API list downloads as CSV or JSON at
  `<list>/export/?format=csv|json`, with the list's filters, search,
  ordering and redaction; every admin change list has an "Export CSV" link.
- **Admin site** at `/admin/`: lists with search, filters with counts
  (date filters: today, past 7, 30 or 90 days, this month or year, older
  than 90 days, no date), sortable columns and pagination,
  add/change/delete forms with validation, bulk delete with a cascade preview,
  users and API tokens, and a task page to queue tasks and read their results.
  The interface is warm and quiet: serif headings, a clay accent, light and
  dark themes (follows the system, or pick one with the toggle), and layouts
  for phones, tablets and desktops (the sidebar becomes a drawer, filters
  fold above the list, and list rows become labelled cards on phones). Admin
  pages are served with a strict Content Security Policy (no inline
  scripts), `X-Frame-Options: DENY`, `nosniff` and a same-origin referrer
  policy. After `LOGIN_MAX_FAILURES` failed logins (admin form or API
  Basic auth) a username is locked for `LOGIN_LOCKOUT_SECONDS`, whether or
  not it exists, so the lock does not reveal which accounts do.
- **Two-factor sign-in**: each user can turn it on from the account menu
  (Two-factor sign-in): scan a QR code with an authenticator app, confirm a
  code, and keep the ten single-use recovery codes. Logging in then asks for
  a code after the password; each code works once, wrong codes count towards
  the login lock, and an account with two-factor on cannot use its password
  for the API (it uses tokens). Turning it off needs the password and a
  code. A superuser can turn it off for someone who lost their phone (bulk
  action on Users, or `reset-two-factor USER`). With `REQUIRE_2FA=true`
  staff must set it up before anything else and the API takes tokens only.
- **API tokens** expire: after `API_TOKEN_TTL_DAYS` (90) by default, or on
  the date chosen when making one; the list shows and filters by expiry
  (expired, in 7 or 30 days, later).
- **REST API** at `/api/core/`: list, create, retrieve, update and delete for
  every model, with filters, search, ordering, pagination, cached lists and
  an OpenAPI schema at `/api/core/schema.json`. The admin's bulk actions run
  through the API too (`<endpoint>/actions/<name>/` with `{"ids": [...]}`),
  audited the same way.
- **Metrics** at `/metrics` for Prometheus, with
  `Authorization: Bearer <METRICS_TOKEN>`: open findings by kind and
  severity, overdue and unassigned findings, live secrets, repositories
  and stale ones (not scanned for a week), and queued tasks. Counts only,
  no names.
- **Keyboard shortcuts** in the admin (`?` lists them): `j`/`k` move
  through a list, `x` selects a row, `o` opens it, `a` picks an action,
  `n`/`p` change page, `g` then `h`, `o`, `s` or `t` go home, to the
  overview, search or tasks.
- **MCP server** at `/mcp` (and `chitragupta mcp` on stdio), so assistants
  and agents can do what people do in the admin; see [MCP](#mcp).

## How it is built

`backend/src/framework` is a small Django-like framework on axum and MongoDB:

| Django | Here |
| --- | --- |
| Models, fields, `objects` managers | `framework::orm`: `ModelMeta` field declarations, `Objects` / typed `Manager<T>` with `get_or_create`, `update_or_create`, cascading deletes, `field__related__lookups` |
| Migrations | `chitragupta migrate`: collections and indexes (unique, foreign key, `unique_together`) |
| `django.contrib.admin` | `framework::admin`: the admin site, driven by each model's `AdminOptions` |
| `django.contrib.auth` | `framework::auth`: users, model permissions, sessions, CSRF, Django-compatible password hashes (PBKDF2 read and upgraded, Argon2 written) |
| Django REST framework | `framework::api`: model endpoints, `DjangoModelPermissions`, DRF-style errors and pagination |
| Signals | `framework::signals`: `post_save` and `post_delete` receivers |
| Cache framework | `framework::cache`: Redis or in-process, with version keys bumped on writes |
| Celery, beat, Flower | `framework::tasks`: Redis task queue with at-least-once delivery, worker, cron scheduler, task results in the admin and API |
| `manage.py` | the `chitragupta` command |

The core app (`backend/src/core`) declares the models, tasks, signals and API
routes. Its collections and columns are those of the earlier Django version
(`core_repo`, `owner_id`, `auth_user`, ...), so an existing database is used as
is: run `chitragupta migrate` and log in with the existing users.

## Running with Docker Compose

```bash
cd backend
cp .env.sample .env.dev      # set the GitHub App credentials and passwords
docker compose -f docker-compose.local.yml up -d --build
docker compose -f docker-compose.local.yml exec -it backend chitragupta createsuperuser
```

This starts MongoDB, Redis, `backend` (the web server on port 8000), `worker`
and `beat`. Open `http://localhost:8000/admin/`.
`docker-compose.yml` runs the published image instead of building it.

## Running from source

Needs Rust 1.88 or later, `git`, MongoDB and Redis.

```bash
cd backend
export MONGODB_URI=mongodb://127.0.0.1:27017 REDIS_URL=redis://127.0.0.1:6379/1 BROKER_URL=redis://127.0.0.1:6379/2
cargo run -- createsuperuser
cargo run -- all             # web server, worker and scheduler in one process
```

In production run `serve`, `worker` and `beat` as separate processes; any
number of workers can share one Redis queue.

## Commands

| Command | |
| --- | --- |
| `serve [--no-migrate]` | Web server (migrates first) |
| `worker [--name N]` | Run queued tasks |
| `beat` | Queue scheduled tasks |
| `all` | All three in one process |
| `migrate` | Create collections and indexes |
| `createsuperuser [--username U --email E --noinput]` | With `--noinput` the password comes from `DJANGO_SUPERUSER_PASSWORD` |
| `changepassword USER` | |
| `create-token USER [--name N] [--days D]` | API token, shown once; expires after `D` days (default `API_TOKEN_TTL_DAYS`, `0`: never) |
| `reset-two-factor USER` | Turn off a user's two-factor sign-in and log them out |
| `run-task TASK [--kwargs JSON] [--args JSON] [--queue]` | Run a task now, or queue it |
| `tasks` | Tasks and the schedule |
| `check` | Configuration, MongoDB, Kubera detectors, GitHub |
| `openapi` | Print the OpenAPI schema |
| `mcp --username U` | Serve MCP on stdin/stdout with `U`'s permissions (for a local client) |

## Tasks

| Task | Arguments | Scheduled (UTC) |
| --- | --- | --- |
| `fetch_owner_repos_task` | `instance_pk` | when an owner is created |
| `scan_repo` | `repo_pk`, `concurrency=10`, `only_verified=false` | |
| `trigger_secret_scan_for_all_repos` (also `trigger_trufflehog_scan_for_all_repos`) | `concurrency=10`, `only_verified=false` | 00:30 daily |
| `sync_github_org_users` | | 00:00 daily |
| `sync_user_repos` | | 00:00 daily |
| `sync_org_repos` | | 00:00 daily |
| `fetch_dependabot_alerts` | `asset_pk` | |
| `sync_dependabot_alerts` | `organization_only=true` | 02:00 daily |
| `fetch_code_scanning_alerts` | `asset_pk` | |
| `sync_code_scanning_alerts` | `organization_only=true` | 02:15 daily |
| `fetch_secret_scanning_alerts` | `repo_pk` | |
| `sync_secret_scanning_alerts` | `organization_only=true` | 02:30 daily |
| `verify_secrets` | `ids`, `concurrency=10` | |
| `reverify_open_secrets` | `limit=5000`, `concurrency=10` | 03:00 daily |
| `refresh_repo_stats` | | 04:00 daily |
| `reopen_expired_risks` | | 04:15 daily |
| `update_due_dates` | | 04:30 daily |
| `close_resolved_issues` | | 04:45 daily |
| `send_digest` | `days=7` | 08:00 Mondays |
| `remind_deadlines` | `days` (default `REMINDER_DAYS`) | 07:00 Monday to Friday |

Change or disable a schedule entry with `SCHEDULE_<ENTRY>=<cron>|off`, for
example `SCHEDULE_SYNC_DEPENDABOT_ALERTS=off`. Days of the week count as in
standard cron: `0` and `7` are Sunday, `1` is Monday (names such as `MON-FRI`
work too).

## REST API

Authenticate with HTTP Basic, an API token (`Authorization: Token <key>`) or
the admin session (with the `X-CSRFToken` header for writes). Accounts with
two-factor sign-in (and everyone, with `REQUIRE_2FA`) use tokens, not Basic. Reads need a
logged-in user unless `API_ANON_READ=true`; writes need the model permission
(`core.add_repo`, ...). Secret values are masked for everyone but superusers.

```bash
TOKEN=$(chitragupta create-token admin)
curl -H "Authorization: Token $TOKEN" 'http://localhost:8000/api/core/secret-scan-results/?is_verified=true&repo__owner__name=acme'
curl -H "Authorization: Token $TOKEN" -H 'Content-Type: application/json' \
     -d '{"task_name": "scan_repo", "kwargs": {"repo_pk": "<id>"}}' \
     http://localhost:8000/api/core/trigger-task/
```

```bash
# Live, untriaged secrets as CSV (masked unless you are a superuser).
curl -H "Authorization: Token $TOKEN" -o live.csv \
     'http://localhost:8000/api/core/secret-scan-results/export/?format=csv&is_verified=true&is_rotated=false&is_false_positive=false'
# The overview's numbers (needs view permission on secrets and vulnerabilities).
curl -H "Authorization: Token $TOKEN" http://localhost:8000/api/core/stats/
```

```bash
# Triage in bulk, as the admin's action menu does (audited).
curl -H "Authorization: Token $TOKEN" -H 'Content-Type: application/json' \
     -d '{"ids": ["<id>", "<id>"]}' \
     http://localhost:8000/api/core/secret-scan-results/actions/revoke/
```

Endpoints: `repo-owners/`, `repos/`, `assets/`, `secret-scan-results/`,
`vulnerabilities/`, `ignore-rules/` (each with `export/`), `stats/`, `trigger-task/`,
`<repos|secret-scan-results|vulnerabilities>/<id>/notes/` (GET, or POST
`{"text": "..."}`), `<endpoint>/actions/` (GET) and
`<endpoint>/actions/<name>/` (POST `{"ids": [...]}`), `search/?q=`,
`views/` and `views/<id>/` (saved views; GET a view for the items it
shows), `detectors/`, `tasks/`, `tasks/<id>/`, `schema.json`.

## MCP

Chitragupta is also a [Model Context Protocol](https://modelcontextprotocol.io)
server, so an assistant or agent can find, triage and report on findings.
Each tool is a request to the REST API made as the user, so permissions,
validation and the audit log are exactly the API's. Through MCP secret
values are always masked, superusers included.

Over HTTP (`POST /mcp`, Streamable HTTP with JSON responses), with an API
token; cookies and passwords are not accepted, and browser origins must be
in `CSRF_TRUSTED_ORIGINS`:

```bash
TOKEN=$(chitragupta create-token triage-bot --name mcp)
claude mcp add --transport http chitragupta https://chitragupta.example.com/mcp \
  --header "Authorization: Bearer $TOKEN"
```

Or on stdio, for a client that starts the process (it needs the same
database settings as the server):

```json
{"mcpServers": {"chitragupta": {
  "command": "chitragupta", "args": ["mcp", "--username", "alice"],
  "env": {"MONGODB_URI": "mongodb://localhost:27017", "DB_NAME": "chitragupta"}
}}}
```

| Tool | |
| --- | --- |
| `get_overview` | The security overview's numbers (`days`, `repo`) |
| `list_models` | Models, fields, filters, actions and your permissions |
| `search` | Search every model you may see |
| `list_objects`, `get_object` | Lists with filters, search, ordering and pages; one object |
| `create_object`, `update_object`, `delete_object` | Writes (assign with `update_object`) |
| `list_actions`, `run_action` | Bulk actions: triage, assign, re-verify, revoke, delete |
| `list_notes`, `add_note` | Notes on findings |
| `list_saved_views`, `get_saved_view`, `save_view`, `delete_saved_view` | Saved views and what they show |
| `list_detectors` | Secret detectors, and which can verify and revoke |
| `list_task_types`, `run_task`, `list_task_runs`, `get_task_run` | Background tasks |

## Configuration

Environment variables (or a `.env` file); `backend/.env.sample` lists them
all. The main ones:

| Variable | Default | |
| --- | --- | --- |
| `MONGODB_URI` or `DB_HOST`, `DB_PORT`, `DB_USERNAME`, `DB_PASSWORD` | `localhost:27017` | |
| `DB_NAME` | `chitragupta` | |
| `REDIS_URL` | in-process cache | Cache |
| `BROKER_URL` (or `CELERY_BROKER_URL`) | in-process queue | Task queue; without it tasks run only inside `all` |
| `ALLOWED_HOSTS`, `CSRF_TRUSTED_ORIGINS` | `localhost` (`*` with `DEBUG`), `http://localhost:8000` | |
| `DEBUG` | `false` | |
| `GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY` (or `_PATH`), `GITHUB_APP_INSTALLATION_ID` | | GitHub App |
| `GITHUB_TOKEN` | | Instead of a GitHub App |
| `SCAN_VERIFY` | `true` | Check whether found secrets are live |
| `KUBERA_TEMPLATES`, `KUBERA_DETECTORS`, `KUBERA_EXCLUDE_DETECTORS`, `SCAN_EXCLUDE_PATHS` | | Detector selection |
| `ALERT_SLACK_WEBHOOK_URL`, `ALERT_WEBHOOK_URL`, `ALERT_WEBHOOK_SECRET` | | Where new findings are announced |
| `ALERT_MIN_SEVERITY` | `high` | `info`, `low`, `medium`, `high` or `critical` |
| `ALERT_SECRETS` | `live` | Which new secrets to announce: `live`, `all` or `off` |
| `SITE_URL` | | Public address, for links in the digest |
| `SLA_DAYS` | `critical=7,high=30,medium=90,low=180` | Days to fix an open finding, by severity; `off` for no deadlines |
| `LOGIN_MAX_FAILURES`, `LOGIN_LOCKOUT_SECONDS` | `5`, `900` | Failed logins (admin or API Basic) before a username is locked, and for how long; `0` turns it off |
| `REQUIRE_2FA` | `false` | Staff must set up two-factor sign-in; the API takes tokens only |
| `API_TOKEN_TTL_DAYS` | `90` | Days a new API token works unless another date is chosen; `0`: no expiry |
| `EMAIL_URL` | | SMTP server for email to people: `smtps://user:pass@host:465`, `smtp://user:pass@host:587?tls=required` or `smtp://host:25`; unset, no email |
| `EMAIL_FROM` | `Chitragupta <chitragupta@localhost>` | Sender |
| `NOTIFY_ASSIGNEES` | `true` | Email people when a finding is assigned to them |
| `REMINDER_DAYS` | `3` | Deadline reminders cover findings due within this many days |
| `GITHUB_WEBHOOK_SECRET` | | Secret of the GitHub webhook; unset, `/webhooks/github` is off |
| `ISSUE_LABELS` | `security` | Labels of GitHub issues opened for findings (comma-separated) |
| `METRICS_TOKEN` | | Bearer token for `/metrics`; unset, the endpoint is off |
| `WORKER_CONCURRENCY`, `TASK_TIME_LIMIT` | `4`, `1800` | |

The GitHub App needs read access to *Metadata*, *Contents*, *Members*
(organization), *Dependabot alerts*, *Code scanning alerts* and *Secret
scanning alerts*, and *Issues* (read and write) to open and close issues for
findings. A personal access token needs the matching scopes (`repo`,
`read:org`, `security_events`).

To receive the webhook, add one to the GitHub App (or to each organization)
with the payload URL `https://<your host>/webhooks/github`, content type
`application/json`, the secret in `GITHUB_WEBHOOK_SECRET`, and the events
*Pushes*, *Repositories*, *Secret scanning alerts*, *Code scanning alerts*
and *Dependabot alerts*. A Prometheus scrape job:

```yaml
- job_name: chitragupta
  metrics_path: /metrics
  authorization: {credentials: <METRICS_TOKEN>}
  static_configs: [{targets: ["chitragupta.example.com"]}]
  scheme: https
```

## Development

```bash
cd backend
make test    # needs MongoDB on 127.0.0.1:27017 and Redis on 6379
make lint
```

## Roles

| Role | Permissions |
| --- | --- |
| Viewer | view owners, repositories, assets, secrets and vulnerabilities |
| Triager | Viewer, and change secrets and vulnerabilities (triage, re-verify) |
| Operator | everything in the core app (`core.*`) and queueing tasks (`framework.run_task`) |

Applying a role replaces the user's permissions and gives staff status.
Pick "Custom" on the permissions page to set them one by one.

## Roadmap

- More security tools: SAST and DAST.
- GitLab and Bitbucket sources.
