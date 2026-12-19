//! `chitragupta`: the web server, task worker and scheduler, and the
//! management commands (`manage.py` of the Django version).

use std::io::{IsTerminal, Write};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use mongodb::bson::doc;
use serde_json::{Map, Value};
use tokio::sync::watch;

use chitragupta::framework::auth::{self, User};
use chitragupta::framework::orm::{Model, migrate};
use chitragupta::framework::tasks::{beat, worker};
use chitragupta::framework::{App, server};
use chitragupta::{Settings, core};

#[derive(Parser)]
#[command(
    name = "chitragupta",
    version,
    about = "Vulnerability management: GitHub sync, secret scanning with Kubera, Dependabot alerts"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the web server (admin and REST API); migrates first.
    Serve {
        /// Do not create collections and indexes on start.
        #[arg(long)]
        no_migrate: bool,
    },
    /// Run background tasks from the queue (the Celery worker).
    Worker {
        /// Worker name (default: WORKER_NAME, else the host name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Queue scheduled tasks (Celery beat). SCHEDULE_<ENTRY>=<cron>|off
    /// changes the schedule.
    Beat,
    /// Web server, worker and scheduler in one process.
    All {
        #[arg(long)]
        no_migrate: bool,
    },
    /// Create collections and indexes.
    Migrate,
    /// Create a superuser.
    Createsuperuser {
        #[arg(long)]
        username: Option<String>,
        #[arg(long, default_value = "")]
        email: String,
        /// Do not prompt: the password comes from
        /// DJANGO_SUPERUSER_PASSWORD (or none is set), the username from
        /// --username or DJANGO_SUPERUSER_USERNAME.
        #[arg(long)]
        noinput: bool,
    },
    /// Change a user's password.
    Changepassword { username: String },
    /// Create an API token for a user (sent as `Authorization: Token <key>`).
    CreateToken {
        username: String,
        #[arg(long, default_value = "cli")]
        name: String,
        /// Days until it expires (default API_TOKEN_TTL_DAYS; 0: never).
        #[arg(long)]
        days: Option<u64>,
    },
    /// Turn off two-factor sign-in for a user who lost their authenticator
    /// and recovery codes (and log them out).
    ResetTwoFactor { username: String },
    /// Run a task now, in this process (or queue it with --queue).
    RunTask {
        task: String,
        /// Keyword arguments as a JSON object.
        #[arg(long, default_value = "{}")]
        kwargs: String,
        /// Positional arguments as a JSON array.
        #[arg(long, default_value = "[]")]
        args: String,
        #[arg(long)]
        queue: bool,
    },
    /// List the tasks and the schedule.
    Tasks,
    /// Check the configuration and the connections.
    Check,
    /// Print the OpenAPI schema of the REST API.
    Openapi,
    /// Serve MCP on stdin/stdout as a user, for a local client that starts
    /// this process (the HTTP server also serves MCP at /mcp, with tokens).
    Mcp {
        /// The user whose permissions the tools have.
        #[arg(long, env = "CHITRAGUPTA_MCP_USER")]
        username: String,
    },
}

fn init_tracing(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,tower_http=info,mongodb=warn".into());
    let b = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if json {
        b.json().init();
    } else {
        b.init();
    }
}

/// A receiver that changes when the process is asked to stop.
fn shutdown_channel() -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let term = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut s) => {
                    s.recv().await;
                }
                Err(_) => std::future::pending().await,
            }
        };
        #[cfg(not(unix))]
        let term = std::future::pending::<()>();
        tokio::select! {
            _ = ctrl_c => {}
            _ = term => {}
        }
        tracing::info!("shutting down");
        let _ = tx.send(true);
    });
    rx
}

async fn stopped(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|v| *v).await;
}

async fn run_migrate(app: &App) -> Result<()> {
    let r = migrate::migrate(app).await?;
    for c in &r.created {
        tracing::info!(collection = %c, "created");
    }
    tracing::info!(
        created = r.created.len(),
        existing = r.existing,
        "migrations applied"
    );
    Ok(())
}

fn prompt(label: &str) -> Result<String> {
    print!("{label}");
    std::io::stdout().flush()?;
    let mut s = String::new();
    std::io::stdin().read_line(&mut s)?;
    Ok(s.trim().to_string())
}

fn read_new_password(app: &App, username: &str, email: &str) -> Result<String> {
    loop {
        let p1 = rpassword::prompt_password("Password: ")?;
        let p2 = rpassword::prompt_password("Password (again): ")?;
        if p1 != p2 {
            eprintln!("Error: Your passwords didn't match.");
            continue;
        }
        if p1.is_empty() {
            eprintln!("Error: Blank passwords aren't allowed.");
            continue;
        }
        let problems = auth::hashers::validate_password(&p1, username, email);
        if problems.is_empty() {
            return Ok(p1);
        }
        for p in &problems {
            eprintln!("{p}");
        }
        if !app.settings.debug {
            continue;
        }
        if prompt("Bypass password validation and create user anyway? [y/N]: ")?
            .eq_ignore_ascii_case("y")
        {
            return Ok(p1);
        }
    }
}

async fn find_user(app: &App, username: &str) -> Result<User> {
    User::objects(app)
        .find_one(doc! {"username": username})
        .await?
        .with_context(|| format!("user '{username}' does not exist"))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let settings = Settings::from_env()?;
    init_tracing(settings.log_json);
    for w in settings.check() {
        tracing::warn!("{w}");
    }
    let app = chitragupta::build_app(settings).await?;

    match cli.command {
        Command::Serve { no_migrate } => {
            if !no_migrate {
                run_migrate(&app).await?;
            }
            server::serve(app, core::views::router(), stopped(shutdown_channel())).await?;
        }
        Command::Worker { name } => {
            let name = name.unwrap_or_else(worker::worker_name);
            worker::run(app, name, stopped(shutdown_channel())).await?;
        }
        Command::Beat => beat::run(app, stopped(shutdown_channel())).await?,
        Command::All { no_migrate } => {
            if !no_migrate {
                run_migrate(&app).await?;
            }
            let rx = shutdown_channel();
            let (web, work, sched) = tokio::join!(
                server::serve(app.clone(), core::views::router(), stopped(rx.clone())),
                worker::run(app.clone(), worker::worker_name(), stopped(rx.clone())),
                beat::run(app.clone(), stopped(rx)),
            );
            web?;
            work?;
            sched?;
        }
        Command::Migrate => run_migrate(&app).await?,
        Command::Createsuperuser {
            username,
            email,
            noinput,
        } => {
            let env_user = std::env::var("DJANGO_SUPERUSER_USERNAME").ok();
            let env_email = std::env::var("DJANGO_SUPERUSER_EMAIL").ok();
            let email = if email.is_empty() {
                env_email.unwrap_or_default()
            } else {
                email
            };
            let interactive = !noinput && std::io::stdin().is_terminal();
            let username = match username.or(env_user) {
                Some(u) => u,
                None if interactive => prompt("Username: ")?,
                None => {
                    bail!("--username (or DJANGO_SUPERUSER_USERNAME) is required with --noinput")
                }
            };
            let email = if email.is_empty() && interactive {
                prompt("Email address: ")?
            } else {
                email
            };
            let password = if interactive {
                Some(read_new_password(&app, &username, &email)?)
            } else {
                std::env::var("DJANGO_SUPERUSER_PASSWORD")
                    .ok()
                    .filter(|p| !p.is_empty())
            };
            let u = auth::create_user(&app, &username, &email, password.as_deref(), true).await?;
            println!("Superuser {} created successfully.", u.username);
        }
        Command::Changepassword { username } => {
            let u = find_user(&app, &username).await?;
            let p = read_new_password(&app, &u.username, &u.email)?;
            auth::set_password(&app, u.id, &p).await?;
            auth::session::delete_for_user(&app, u.id, None).await;
            println!("Password changed successfully for user '{}'", u.username);
        }
        Command::CreateToken {
            username,
            name,
            days,
        } => {
            let u = find_user(&app, &username).await?;
            let expiry = match days {
                None => auth::Expiry::Default,
                Some(0) => auth::Expiry::Never,
                Some(d) => auth::Expiry::At(mongodb::bson::DateTime::from_millis(
                    mongodb::bson::DateTime::now().timestamp_millis() + d as i64 * 86_400_000,
                )),
            };
            let key = auth::create_token_until(&app, u.id, &name, expiry).await?;
            eprintln!("Token for {} (shown once; store it now):", u.username);
            println!("{key}");
        }
        Command::Mcp { username } => {
            let u = find_user(&app, &username).await?;
            anyhow::ensure!(u.is_active, "that user is inactive");
            let identity = auth::Identity::User {
                user: u,
                method: auth::Method::Mcp,
                session_key: None,
            };
            let server = std::sync::Arc::new(core::mcp::server());
            chitragupta::framework::mcp::serve_stdio(app, server, identity).await?;
        }
        Command::ResetTwoFactor { username } => {
            let u = find_user(&app, &username).await?;
            auth::two_factor::disable(&app, u.id).await?;
            auth::session::delete_for_user(&app, u.id, None).await;
            println!(
                "Two-factor sign-in is off and the user was logged out; they can set it up again after logging in."
            );
        }
        Command::RunTask {
            task,
            kwargs,
            args,
            queue,
        } => {
            let kwargs: Map<String, Value> =
                serde_json::from_str(&kwargs).context("--kwargs must be a JSON object")?;
            let args: Vec<Value> =
                serde_json::from_str(&args).context("--args must be a JSON array")?;
            let bound = app
                .tasks
                .bind(&task, &args, &kwargs)
                .map_err(anyhow::Error::msg)?;
            if queue {
                let id = app
                    .queue
                    .enqueue(&app.tasks.canonical(&task), bound)
                    .await?;
                println!("{id}");
            } else {
                let out = worker::run_now(&app, &task, bound).await?;
                println!("{}", serde_json::to_string_pretty(&out)?);
            }
        }
        Command::Tasks => {
            println!("Tasks:");
            for t in app.tasks.all() {
                let params: Vec<String> = t
                    .params
                    .iter()
                    .map(|p| match &p.default {
                        Some(d) => format!("{}={d}", p.name),
                        None => p.name.to_string(),
                    })
                    .collect();
                println!(
                    "  {}({})\n      {}",
                    t.name,
                    params.join(", "),
                    t.description
                );
            }
            println!("\nSchedule (UTC):");
            let entries = beat::entries(&app)?;
            if entries.is_empty() {
                println!("  (empty)");
            }
            for e in &entries {
                let next = e
                    .schedule
                    .upcoming(chrono::Utc)
                    .next()
                    .map(|t| t.to_rfc3339())
                    .unwrap_or_default();
                println!("  {:<40} {:<40} next {next}", e.name, e.task);
            }
        }
        Command::Check => {
            let mut ok = true;
            match app.ping().await {
                Ok(()) => println!("MongoDB: ok"),
                Err(e) => {
                    ok = false;
                    println!("MongoDB: {e:#}");
                }
            }
            println!(
                "Queue: {}",
                if app.queue.is_memory() {
                    "in-process (BROKER_URL is not set: tasks run only inside `all`)"
                } else {
                    "Redis"
                }
            );
            match core::services::scanner(&app).await {
                Ok(s) => println!("Kubera: {} detectors", s.detectors()),
                Err(e) => {
                    ok = false;
                    println!("Kubera: {e:#}");
                }
            }
            match core::services::github(&app).await {
                Ok(_) => println!("GitHub: configured"),
                Err(e) => println!("GitHub: {e:#}"),
            }
            if let Err(e) = beat::entries(&app) {
                ok = false;
                println!("Schedule: {e:#}");
            }
            let warnings = app.settings.check();
            for w in &warnings {
                println!("Warning: {w}");
            }
            if !ok {
                std::process::exit(1);
            }
            println!(
                "System check identified no issues ({} warnings).",
                warnings.len()
            );
        }
        Command::Openapi => {
            println!(
                "{}",
                serde_json::to_string_pretty(&core::views::openapi(&app))?
            );
        }
    }
    Ok(())
}
