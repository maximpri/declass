// SPDX-License-Identifier: GPL-3.0-or-later
//! Declass command-line interface. This is the composition root: the only place
//! providers are constructed, and it hands the agent a gated frontier.
//!
//! The `declass` binary is [`main_with`] with [`Embedding::standalone`].
//! A program that embeds Declass (ARCHITECTURE.md §13,
//! "Embedding Declass") calls it with its own [`Embedding`] — a policy layer,
//! audit subscribers and end hooks, its product name and version, extra
//! `declass doctor` checks — and gets every command of `declass`, composed the same
//! way, with those added. The public items of this crate are only those
//! re-exported here; everything else is `declass`'s own.

use anyhow::{Context, Result, bail, ensure};
use clap::{CommandFactory, FromArgMatches, Subcommand, ValueEnum};
use declass_agent::disclosure::Disclosure;
use declass_agent::{RunConfig, Terminal};
use declass_boundary::audit::{
    AuditEvent, AuditHandle, AuditLog, RunAnchors, describe_line, run_anchors, verify_report,
};
use declass_boundary::engine::Engine;
use declass_boundary::local::LocalReader;
use declass_boundary::policy::Policy;
use declass_boundary::view::PassThrough;
use declass_boundary::{GatedFrontier, OutboundGate};
use declass_config::{Config, Target};
use declass_provider::{ChatProvider, Dialect, ProviderConfig, Role};
use futures_util::FutureExt;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

mod acp;
mod approve;
mod attachments;
mod chat;
mod credentials;
mod doctor;
mod egress;
mod embedding;
pub mod enterprise;
mod explore;
mod exposure;
mod extensions;
mod goals;
mod history;
mod images;
mod integrity;
mod login;
mod lsp;
mod managed;
mod mcp;
mod operations;
mod overrides;
mod plugins;
mod privacy;
mod recovery;
mod scan;
#[cfg(test)]
mod scoped_instruction_tests;
mod security_review;
mod setup;
mod setup_screen;
mod subagents;
mod term;
mod triggers;
mod web;

pub use doctor::{Check, Status};
pub use embedding::{DoctorCheck, DoctorContext, Embedding, Product};

#[derive(clap::Parser)]
#[command(
    name = "declass",
    version,
    about = "Frontier-level coding with sensitive information kept on your machine",
    long_about = "Frontier-level coding with sensitive information kept on your machine.\n\n\
`declass` alone opens the workspace: a session in full screen, where each message you type is a \
turn declass works on (with the same boundary, sandbox, budgets and audit as a run), beside the \
files it changed and what it withheld; settings, models and the audit are inside. Without a \
terminal the session is line by line. The commands below are for scripts and one-off checks."
)]
struct Cli {
    /// Repository to work in (default: current directory).
    #[arg(long, global = true)]
    workspace: Option<PathBuf>,
    #[command(flatten)]
    session: SessionArgs,
    #[command(subcommand)]
    command: Option<Cmd>,
}

/// `declass` without a command: the workspace (a session).
#[derive(clap::Args)]
struct SessionArgs {
    /// The first message (otherwise typed in the workspace).
    message: Option<String>,
    /// Keep working on this goal until verified completion, a question, or a limit.
    #[arg(long, conflicts_with_all = ["message", "resume"])]
    goal: Option<String>,
    /// Maximum turns for a new goal [default: 20]; session request and time limits also apply.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1000))]
    goal_turns: Option<u64>,
    /// Maximum turns for a plan execution [default: 20]; session limits also apply.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=1000))]
    plan_turns: Option<u64>,
    /// The mode [default: hybrid; top-clearance where clearance.required is top].
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// Override the frontier endpoint for this session.
    #[arg(long)]
    frontier_url: Option<String>,
    /// Override the frontier model for this session.
    #[arg(long)]
    frontier_model: Option<String>,
    /// Acknowledge that `--mode passthrough` turns the privacy boundary off.
    #[arg(long)]
    no_privacy: bool,
    /// Run this acceptance command at finish; repeatable. Added to the
    /// project's checks for this session and kept across resume.
    #[arg(long = "check", value_name = "COMMAND")]
    check: Vec<String>,
    /// Continue a session: the one named, or the most recent open one.
    #[arg(long, num_args = 0..=1, value_name = "SESSION_ID")]
    resume: Option<Option<String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    /// Frontier only; the security engine is off (reference lane).
    Passthrough,
    /// Frontier decides; sensitive content is processed only by the local model.
    Hybrid,
    /// Top clearance: the local model does all the work and nothing leaves
    /// this machine but its requests to the local model (no frontier, no web,
    /// no network for commands, no networked MCP servers). `local-only` is
    /// the same mode.
    #[value(name = "top-clearance", alias = "local-only")]
    #[serde(rename = "top-clearance", alias = "local-only")]
    TopClearance,
}

impl Mode {
    /// The mode as the CLI, the audit log and the status bar name it.
    fn as_str(self) -> &'static str {
        match self {
            Mode::Passthrough => "passthrough",
            Mode::Hybrid => "hybrid",
            Mode::TopClearance => "top-clearance",
        }
    }
}

#[derive(Subcommand)]
enum Cmd {
    /// Verify signed machine policy offline.
    Policy {
        #[command(subcommand)]
        action: managed::Action,
    },
    /// Discover and inspect portable SKILL.md workflows.
    Skills {
        #[command(subcommand)]
        action: Option<extensions::SkillsAction>,
    },
    /// Inspect, install and manage extension packages.
    Plugins {
        #[command(subcommand)]
        action: Option<plugins::Action>,
    },
    /// Pin skills, plugins and MCP servers in a lock file and verify them (also in CI).
    Extensions {
        #[command(subcommand)]
        action: Option<integrity::cmd::Action>,
    },
    /// Files another tool runs later (editor tasks, .envrc, agent settings, hooks)
    /// that this workspace's runs changed.
    Triggers {
        /// Machine-readable output.
        #[arg(long)]
        json: bool,
    },
    /// Browse saved sessions and runs, or read one conversation. No model calls.
    History(history::Args),
    /// Inspect interrupted file writes or resolve a conflict by operation number.
    Recover(recovery::Args),
    /// Discover local servers and frontier credentials, choose models, and save one audited setup.
    Setup {
        /// Cloud provider to use when several API keys are present.
        #[arg(long)]
        provider: Option<String>,
        /// Exact frontier model id (otherwise choose from the live listing).
        #[arg(long)]
        model: Option<String>,
        /// Exact local model id (otherwise choose from loopback discovery).
        #[arg(long)]
        local_model: Option<String>,
        /// Local OpenAI-compatible API URL, for a custom port or trusted host.
        #[arg(long)]
        local_url: Option<String>,
        /// Apply the discovered settings without an interactive confirmation.
        #[arg(long)]
        yes: bool,
    },
    /// Sign in with a subscription to pay for the frontier with it (ChatGPT
    /// Plus or Pro). Opens the browser; the credentials stay owner-only on this
    /// computer.
    Login {
        #[arg(value_enum, default_value = "chatgpt")]
        subscription: login::Subscription,
        /// Print the sign-in address instead of opening the browser.
        #[arg(long)]
        no_browser: bool,
        /// Show the sign-in instead of signing in.
        #[arg(long)]
        status: bool,
    },
    /// Sign out of a subscription: revoke the sign-in and delete its tokens.
    Logout {
        #[arg(value_enum, default_value = "chatgpt")]
        subscription: login::Subscription,
        /// Also forget Declass's registration with the account (to sign in
        /// with a different account).
        #[arg(long)]
        forget: bool,
    },
    /// Scan the repository for security candidates; reports stay in .declass/runs.
    Scan(scan::Args),
    /// Preview file rules, model destinations and privacy exceptions offline.
    Privacy(privacy::Args),
    /// Show what a coding agent could send to the cloud from this repository,
    /// and what Declass keeps local instead. Offline; no models needed.
    ///
    /// Counts and positions, never values. Exit 0: the report is complete and
    /// nothing is at or above --fail-on; 1: a finding is (or an error, with no
    /// report written); 2: the report is incomplete.
    Exposure(exposure::Args),
    /// Experimental: serve an editor (Zed, JetBrains IDEs, Neovim, Emacs) over
    /// the Agent Client Protocol on standard input and output.
    ///
    /// The editor starts `declass acp`; run it by hand only to test. Each thread
    /// is a session in its directory, with the same privacy boundary, sandbox,
    /// approvals, limits and audit as `declass`; it can be continued in a
    /// terminal with `declass --resume <id>`. Standard output carries only
    /// protocol messages; logs go to standard error. Run `declass setup` in a
    /// terminal first.
    Acp {
        /// The mode: hybrid or top-clearance; passthrough is not offered to an
        /// editor [default: hybrid; top-clearance where clearance.required is top].
        #[arg(long, value_enum)]
        mode: Option<Mode>,
    },
    /// Run one task to its end without a conversation (for scripts); `declass` alone opens a session.
    Run {
        /// The task, as text.
        objective: Option<String>,
        /// Read the task from a file.
        #[arg(long)]
        objective_file: Option<PathBuf>,
        /// The mode [default: hybrid; top-clearance where clearance.required is top].
        #[arg(long, value_enum)]
        mode: Option<Mode>,
        /// Override the frontier endpoint for this run.
        #[arg(long)]
        frontier_url: Option<String>,
        /// Override the frontier model for this run.
        #[arg(long)]
        frontier_model: Option<String>,
        /// Acknowledge that `--mode passthrough` turns the privacy boundary off
        /// (required for that mode).
        #[arg(long)]
        no_privacy: bool,
        /// Run this acceptance command at finish; repeatable. Added to the
        /// project's checks for this run and kept across resume.
        #[arg(long = "check", value_name = "COMMAND")]
        check: Vec<String>,
        /// Attach an image (PNG, JPEG, GIF, WebP) to the task; repeatable. In
        /// hybrid mode the local model describes it and the frontier gets the
        /// description (needs local.vision).
        #[arg(long = "image", value_name = "PATH")]
        image: Vec<PathBuf>,
        /// Attach an image the frontier may see itself (it is not scanned:
        /// only for images holding nothing sensitive; never from a sensitive
        /// path; needs frontier.vision); recorded as your decision. Repeatable.
        #[arg(long = "image-public", value_name = "PATH")]
        image_public: Vec<PathBuf>,
        /// No progress on standard error (tool steps, the frontier's text as
        /// it streams, a status line on a terminal). Standard output (the
        /// summary) is the same either way.
        #[arg(long)]
        quiet: bool,
    },
    /// Continue an interrupted run.
    Resume {
        /// The run's ID (`declass history` lists them).
        run_id: String,
        /// No progress on standard error (as for `declass run`).
        #[arg(long)]
        quiet: bool,
    },
    /// Inspect what was sent to the frontier.
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Read or change settings.
    Config {
        #[command(subcommand)]
        action: ConfigCmd,
    },
    /// Delete raw run data (handles, transcripts, vault) older than the retention period, or one run.
    Purge {
        /// Delete this run's raw data, whatever its age.
        run_id: Option<String>,
        /// Delete the raw data of every run, whatever its age.
        #[arg(long, conflicts_with = "run_id")]
        all: bool,
        /// List selected runs without deleting data.
        #[arg(long)]
        dry_run: bool,
    },
    /// Measure the configured local model in its reading roles (accuracy, schema, leaks, prefill).
    LocalEval {
        /// Fixture sizes in log lines (800 lines is about 16K tokens).
        #[arg(long, value_delimiter = ',', default_value = "40,300,800")]
        sizes: Vec<usize>,
        /// Seed of the generated fixtures.
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Write the full report (per-fixture outcomes) here as JSON.
        #[arg(long)]
        out: Option<PathBuf>,
        /// What to measure: `answers` (reading roles), the checking roles
        /// `judge`, `intent`, `injection`, `classify`, `review`, or `all`.
        #[arg(long, value_delimiter = ',', default_value = "answers")]
        suite: Vec<String>,
    },
    /// Check configuration, endpoints, sandbox, git, disk and audit logs; print
    /// pass/warn/fail with a fix for each. Exit code: 0 pass, 1 warn, 2 fail.
    Doctor {
        /// Also contact the configured servers: their model listings and
        /// context windows, two identical short built-in prompts to each model
        /// for the cache check and two generated images for the vision check
        /// (nothing from the workspace; a paid model bills them). Without it
        /// doctor uses no network.
        #[arg(long)]
        online: bool,
        /// Print the checks as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Export verified, metadata-only audit events as JSON.
    Export { run_id: String },
    /// Security events as JSON lines for a SIEM (Sigma rules: detections/sigma);
    /// every run when none is named. Names of files and commands are hashed.
    Events {
        run_id: Option<String>,
        /// Show file paths, commands and destinations as written.
        #[arg(long)]
        include_paths: bool,
    },
    /// Check for missing, altered or unanchored audit logs; exit 1 needs attention.
    Check { run_id: Option<String> },
    /// Report raw-data expiry and audit logs due for retention review.
    Retention,
    /// List a run's outbound requests and security events.
    Show {
        run_id: String,
        /// Print the log's JSON lines as stored.
        #[arg(long)]
        raw: bool,
    },
    /// Verify the audit log's hash chain and its anchor in the owner state directory.
    Verify { run_id: String },
    /// What the boundary withheld from the frontier in a run, by class (counts
    /// and kinds only, never values).
    Disclosure {
        run_id: String,
        #[arg(long)]
        json: bool,
        /// Print the local model's account of what the frontier could have
        /// learned (written for the owner at the end of the run; never sent).
        #[arg(long, conflicts_with = "json")]
        narrative: bool,
    },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Show every setting with its value and origin.
    List,
    /// Show one setting's value.
    Get { key: String },
    /// Set a value (TOML literal, e.g. 5.0, true, "text", ["a", "b"]).
    Set {
        key: String,
        value: String,
        /// Write to the project's .declass/config.toml instead of the owner config.
        #[arg(long)]
        project: bool,
        /// Apply a change that loosens privacy (it is recorded in the owner's
        /// config audit log). Without it such a change is shown and refused.
        #[arg(long)]
        confirm: bool,
    },
    /// Point the local role at a known backend, the frontier at a known
    /// provider (endpoint, model, key variable and dialect), or web
    /// search at a private SearXNG in Docker (searxng: prints the commands,
    /// runs nothing). Without a name, lists the presets.
    Preset {
        name: Option<String>,
        /// Also set local.model (for a frontier preset: frontier.model instead
        /// of the preset's default).
        #[arg(long)]
        model: Option<String>,
        /// A port other than the backend's default.
        #[arg(long)]
        port: Option<u16>,
        /// Apply a change that loosens privacy (changing an endpoint does).
        #[arg(long)]
        confirm: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct RunManifest {
    /// Original recipients and credential sources. Never contains token values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    providers: Option<credentials::Bindings>,
    run_id: String,
    mode: Mode,
    objective: String,
    /// Frozen at creation, so a resumed run uses exactly its original
    /// acceptance contract. Older manifests fall back to project settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checks: Option<Vec<String>>,
    frontier_url: String,
    frontier_model: String,
    /// The frontier's wire dialect when the run started (runs from before
    /// dialects existed have none and use Chat Completions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frontier_dialect: Option<String>,
    /// A local endpoint found by bootstrap for this run (no local model configured).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    local: Option<LocalOverride>,
    /// A session (`declass` without a command) rather than a one-shot run.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    session: bool,
    /// Images attached to the task (`--image`, `--image-public`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    images: Vec<images::AttachedImage>,
    /// Operator-selected text snapshots. Kept in the private manifest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    files: Vec<attachments::Attachment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LocalOverride {
    base_url: String,
    model: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key_env: Option<String>,
}

fn workspace(cli: &Cli) -> Result<PathBuf> {
    let ws = cli.workspace.clone().unwrap_or(std::env::current_dir()?);
    ws.canonicalize()
        .with_context(|| format!("workspace {}", ws.display()))
}

/// The owner's and the project's configuration, under the embedding
/// program's policy layer when it has one (a policy that fails to load or
/// verify is an error: nothing runs without it).
fn load_config(ws: &Path, emb: &Embedding) -> Result<Config> {
    load_with_notes(ws, emb, true)
}

fn network_policy(cfg: &Config) -> Result<declass_network::Policy> {
    let mut policy = declass_network::Policy::new(declass_config::owner_state_dir());
    if let Some(p) = cfg.policy() {
        let meta = p.meta();
        policy.bind(&meta.sha256, meta.valid_from.zip(meta.expires_at));
    }
    for channel in declass_network::Channel::ALL {
        policy
            .set(channel, cfg.list(channel.key())?)
            .map_err(anyhow::Error::msg)?;
    }
    Ok(policy)
}

fn load_with_notes(ws: &Path, emb: &Embedding, notes: bool) -> Result<Config> {
    if let Err(e) = declass_boundary::audit::settings::recover(
        &declass_config::owner_config_path(),
        &config_audit_path(),
    ) {
        eprintln!("warning: pending config audit could not be recovered: {e}");
    }
    let cfg = Config::load_with(
        &declass_config::owner_config_path(),
        Some(&ws.join(".declass/config.toml")),
        emb.policy_source(),
    )?;
    let policy = network_policy(&cfg)?;
    if cfg.policy().is_some() {
        declass_network::install(policy)
    } else {
        // Network lists are owner-only. Never consult a repository for live grants.
        let owner = std::path::absolute(&cfg.owner_path)?;
        let source = emb.policy.clone();
        declass_network::install_owner(policy, owner.clone(), move || {
            let fresh =
                Config::load_with(&owner, None, source.as_deref()).map_err(|e| e.to_string())?;
            network_policy(&fresh).map_err(|e| e.to_string())
        })
    }
    .map_err(anyhow::Error::msg)?;
    if notes {
        for note in &cfg.notes {
            eprintln!("warning: {note}");
        }
    }
    Ok(cfg)
}

/// One line of `declass config list`: the value, where it comes from, how the
/// policy layer bounds it (when there is one) and the help text.
fn list_line(cfg: &Config, key: &str, help: &str) -> Result<String> {
    let origin = cfg
        .origin(key)
        .map_or("?".to_owned(), |o| format!("{o:?}").to_lowercase());
    let bound = cfg
        .policy_rule(key)
        .map(|r| format!("; {r}"))
        .unwrap_or_default();
    Ok(format!(
        "{key} = {}  ({origin}{bound}; {help})",
        cfg.value(key)?
    ))
}

fn new_run_id() -> String {
    let now = time::OffsetDateTime::now_utc();
    let short = uuid::Uuid::new_v4().simple().to_string();
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}-{}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        &short[..6]
    )
}

/// What stops a provider's in-place retries: the run's wall-clock deadline and
/// its interrupt flag. Without a run (`declass local-eval`) retries are bounded.
#[derive(Clone)]
struct RunLimits {
    deadline: tokio::time::Instant,
    interrupted: Arc<AtomicBool>,
}

impl RunLimits {
    /// Session providers are reused across turns. Bound startup separately,
    /// including synchronous local checks made while priming the boundary.
    async fn setup<F: std::future::Future>(
        &self,
        deadline: tokio::time::Instant,
        work: F,
    ) -> Option<F::Output> {
        use declass_boundary::model::Clock;
        let deadline = deadline.min(self.deadline);
        let output = Clock::scope(
            deadline,
            self.interrupted.clone(),
            Clock::bounded(Box::pin(work)),
        )
        .await;
        output.filter(|_| {
            !self.interrupted.load(Ordering::SeqCst) && tokio::time::Instant::now() < deadline
        })
    }

    fn setup_stop(&self, which: &str) -> Terminal {
        if self.interrupted.load(Ordering::SeqCst) {
            Terminal::Failed {
                reason: declass_agent::run::INTERRUPTED.into(),
            }
        } else {
            Terminal::BudgetStopped {
                which: which.into(),
            }
        }
    }
}

fn previous_stats(run_dir: &Path) -> declass_agent::RunStats {
    std::fs::read(run_dir.join("summary.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|mut summary| serde_json::from_value(summary.get_mut("stats")?.take()).ok())
        .unwrap_or_default()
}

fn limit_retries(pc: &mut ProviderConfig, limits: Option<&RunLimits>) {
    match limits {
        Some(l) => {
            pc.deadline = Some(l.deadline);
            pc.cancel = Some(l.interrupted.clone());
        }
        None => pc.max_attempts = Some(6),
    }
}

/// The configured frontier dialect.
fn frontier_dialect(cfg: &Config) -> Result<Dialect> {
    let name = cfg.str("frontier.dialect")?;
    Dialect::parse(&name).with_context(|| format!("unknown frontier.dialect {name}"))
}

fn frontier_provider(
    cfg: &Config,
    url: &str,
    model: &str,
    dialect: Dialect,
    limits: &RunLimits,
) -> Result<ChatProvider> {
    ensure!(!url.is_empty() && !model.is_empty(), NO_FRONTIER);
    let mut pc = ProviderConfig::new(url, model, Role::Frontier);
    pc.dialect = dialect;
    limit_retries(&mut pc, Some(limits));
    frontier_credential(cfg, &mut pc)?;
    Ok(ChatProvider::with_reqwest(pc)?)
}

/// There is no default frontier: nothing is sent until the owner chooses one.
pub(crate) const NO_FRONTIER: &str = "no cloud model is set up: run `declass setup` to choose one \
(or `declass config preset <name> --confirm`); Declass has no default and sends nothing until you choose";

/// There is no default local model either.
pub(crate) const NO_LOCAL: &str = "no local model is set up: run `declass setup` to choose one \
(or `declass config preset <name> --confirm`)";

/// Whether the frontier is paid for with a ChatGPT plan sign-in
/// (`frontier.auth = "chatgpt"`).
pub(crate) fn chatgpt_plan(cfg: &Config) -> Result<bool> {
    Ok(cfg.str("frontier.auth")? == "chatgpt")
}

/// The ChatGPT plan sign-in's credential files.
pub(crate) fn chatgpt_store() -> declass_provider::chatgpt::Store {
    declass_provider::chatgpt::Store::new(declass_config::owner_credentials_dir().join("chatgpt"))
}

/// Signed in with a ChatGPT plan that allows plan usage.
pub(crate) fn plan_signed_in() -> bool {
    chatgpt_store()
        .account()
        .ok()
        .flatten()
        .is_some_and(|a| a.signed_in() && a.plan_enabled())
}

/// Attaches the frontier credential to `pc`: the ChatGPT plan sign-in, or the
/// API key in the variable `frontier.api_key_env` names. The sign-in's token
/// goes only to OpenAI's public API, never to another endpoint.
pub(crate) fn frontier_credential(cfg: &Config, pc: &mut ProviderConfig) -> Result<()> {
    if chatgpt_plan(cfg)? {
        use declass_provider::chatgpt;
        ensure!(
            pc.base_url == chatgpt::API_BASE && pc.dialect == Dialect::Responses,
            "frontier.auth = \"chatgpt\" sends the ChatGPT sign-in only to {} with frontier.dialect responses (this frontier is {} with {}); run `declass config preset chatgpt --confirm`",
            chatgpt::API_BASE,
            pc.base_url,
            pc.dialect.as_str()
        );
        pc.api_key_env = None;
        pc.token = Some(Arc::new(chatgpt::PlanSession::new(
            chatgpt_store(),
            chatgpt::Issuer::openai(),
        )));
        pc.chatgpt_plan = true;
    } else {
        credentials::attach(cfg, "frontier", pc)?;
    }
    Ok(())
}

pub(crate) fn local_credential(
    cfg: &Config,
    pc: &mut ProviderConfig,
    over: Option<&LocalOverride>,
) -> Result<()> {
    if let Some(local) = over {
        // Bootstrap found its own loopback endpoint. No credential from
        // the configured local provider is applicable, even as a fallback.
        pc.api_key_env = credentials::discovered_env(local)?;
        return Ok(());
    }
    credentials::attach(cfg, "local", pc)
}

/// The local model provider and the audit event recording why its endpoint is
/// trusted. A remote host over plain HTTP is refused unless the owner opted in.
fn local_provider(
    cfg: &Config,
    over: Option<&LocalOverride>,
    limits: Option<&RunLimits>,
) -> Result<(ChatProvider, AuditEvent)> {
    let url = match over {
        Some(o) => o.base_url.clone(),
        None => cfg.str("local.base_url")?,
    };
    let model = match over {
        Some(o) => o.model.clone(),
        None => cfg.str("local.model")?,
    };
    ensure!(!url.is_empty(), NO_LOCAL);
    let allowlist = cfg.list("local.allowlist")?;
    let allow_plaintext = cfg.bool("local.allow_plaintext")?;
    let trust = declass_provider::endpoint::check_local_endpoint(&url, &allowlist, allow_plaintext)
        .map_err(|e| anyhow::anyhow!(e.message))?;
    ensure!(!model.is_empty(), NO_LOCAL);
    let mut pc = ProviderConfig::new(
        &url,
        &model,
        Role::Local {
            allowlist,
            allow_plaintext,
        },
    );
    limit_retries(&mut pc, limits);
    local_credential(cfg, &mut pc, over)?;
    if declass_provider::endpoint::is_plaintext_remote(&url) {
        eprintln!(
            "warning: the local model endpoint {url} is a remote host over plain HTTP (allowed by local.allow_plaintext); sensitive content crosses the network unencrypted"
        );
    }
    let host = declass_provider::endpoint::host_port(&url)
        .map(|(h, p)| format!("{h}:{p}"))
        .unwrap_or_default();
    let event = AuditEvent::EndpointTrust {
        role: "local".into(),
        host,
        trust: trust.as_str().into(),
    };
    Ok((ChatProvider::with_reqwest(pc)?, event))
}

/// Whether a run in `mode` uses a local model (`local.enabled`). With it off,
/// hybrid runs without one (handles only; `ask_local` and `edit_protected`
/// refused), and anything that would need one to protect data or to run at
/// all is refused rather than silently skipped.
pub(crate) fn local_enabled(cfg: &Config, mode: Mode) -> Result<bool> {
    if cfg.bool("local.enabled")? {
        return Ok(true);
    }
    match mode {
        Mode::TopClearance => {
            bail!("top clearance needs a local model, and local.enabled is false")
        }
        Mode::Hybrid => ensure!(
            !cfg.bool("sensitivity.local_pii_pass")?,
            "sensitivity.local_pii_pass needs a local model, and local.enabled is false: turn one of them off"
        ),
        Mode::Passthrough => {}
    }
    Ok(false)
}

/// The anchors of a run's audit log (owner state directory).
pub(crate) fn run_anchor(ws: &Path, run_id: &str) -> RunAnchors {
    run_anchors(&declass_config::owner_state_dir(), ws, run_id)
}

pub(crate) fn checked_run_id(run_id: &str) -> Result<&str> {
    declass_agent::purge::check_run_id(run_id).map_err(anyhow::Error::msg)
}

const PASSTHROUGH_BANNER: &str = "\
=====================================================================
 PRIVACY BOUNDARY OFF (passthrough mode)
 File contents, command output, secrets and personal data are sent to
 the frontier provider unfiltered. Use it only on repositories with
 nothing sensitive, as a reference lane.
=====================================================================";

const TOP_CLEARANCE_BANNER: &str = "\
=====================================================================
 TOP CLEARANCE: only the configured local model works. That endpoint
 receives model requests. No frontier, no web tools, no
 network for commands, no MCP servers with network. Leaving top
 clearance needs a new session.
=====================================================================";

fn audit_log_path(ws: &Path, run_id: &str) -> PathBuf {
    ws.join(".declass/audit").join(format!("{run_id}.jsonl"))
}

/// Opens a run's anchored audit log for this invocation and attaches the
/// embedding program's audit subscribers before anything is recorded in it.
/// Called once per invocation (for the frontier's gate, or to record the end
/// of a run that failed before that).
fn open_audit(ws: &Path, run_id: &str, hooks: &declass_agent::Hooks) -> Result<AuditLog> {
    if let Some(log) = hooks.mandatory_log() {
        return Ok(log);
    }
    let mut log = AuditLog::open_anchored(&audit_log_path(ws, run_id), &run_anchor(ws, run_id))?;
    hooks.attach(&mut log);
    Ok(log)
}

fn gated(
    ws: &Path,
    run_id: &str,
    provider: ChatProvider,
    engine: Option<&Arc<Engine>>,
    hooks: &declass_agent::Hooks,
) -> Result<GatedFrontier> {
    let audit = open_audit(ws, run_id, hooks)?;
    let mut gate = OutboundGate::new(audit);
    if let Some(e) = engine {
        let (filter, check) = e.outbound();
        gate = gate.with_filter(filter).with_check(check);
    }
    Ok(gate.wrap(provider))
}

fn policy(cfg: &Config) -> Result<Policy> {
    Ok(Policy {
        sensitive_globs: cfg.list("sensitivity.globs")?,
        protected_paths: cfg.list("sensitivity.protected_paths")?,
        command_output_sensitive: cfg.bool("sensitivity.command_output_sensitive")?,
        raw_ok_commands: cfg.list("sensitivity.raw_ok_commands")?,
        secret_sinks: cfg.list("sensitivity.secret_sinks")?,
        detect_secrets: cfg.bool("sensitivity.detect_secrets")?,
        detect_pii: cfg.bool("sensitivity.detect_pii")?,
        detect_entropy: cfg.bool("sensitivity.detect_entropy")?,
        custom_patterns: cfg.list("sensitivity.custom_patterns")?,
        bulky_tokens: cfg.int("sensitivity.bulky_tokens")? as usize,
        bulky_file_tokens: cfg.int("sensitivity.bulky_file_tokens")? as usize,
        condense_output: cfg.bool("context.condense_output")?,
        local_brief: cfg.bool("sensitivity.local_brief")?,
        local_pii_pass: cfg.bool("sensitivity.local_pii_pass")?,
        interface_only: cfg.list("ip.interface_only")?,
        sealed: cfg.list("ip.sealed")?,
        local_vision: cfg.bool("local.vision")?,
        images_to_frontier: declass_boundary::images::ToFrontier::parse(
            &cfg.str("images.to_frontier")?,
        )
        .unwrap_or_default(),
        structure: declass_boundary::policy::StructureSettings {
            views: cfg.bool("sensitivity.structure_views")?,
            synthetic_rows: cfg.int("sensitivity.synthetic_rows")? as usize,
            masked_numbers: cfg.int("sensitivity.masked_numbers")? as u32,
            output_probes: Some(cfg.int("sensitivity.output_probes")? as u32),
        },
        local_checks: declass_boundary::policy::LocalChecks {
            judge: cfg.bool("sensitivity.local_judge")?,
            question_intent: cfg.bool("sensitivity.question_intent")?,
            injection_screen: cfg.bool("sensitivity.injection_screen")?,
            egress_meaning: cfg.bool("sensitivity.egress_meaning")?,
            classify_content: cfg.bool("sensitivity.classify_content")?,
            narrative: cfg.bool("sensitivity.local_narrative")?,
            operator_pii: cfg.bool("sensitivity.operator_pii")?,
            review_protected: cfg.bool("review.local_diff")?,
        },
    })
}

fn attach_progress(
    oversight: &mut declass_agent::Oversight,
    watch: Option<&Arc<term::watch::Watch>>,
    live: bool,
) {
    // Only take the approver if a live status line needs pausing.
    if live
        && let Some(w) = watch
        && let Some(a) = oversight.approver.take()
    {
        oversight.approver = Some(term::watch::holding(a, w.clone()));
    }
}

async fn execute(
    ws: PathBuf,
    manifest: RunManifest,
    resume: bool,
    quiet: bool,
    emb: &Embedding,
) -> Result<i32> {
    let _lock = declass_fs::lock::WorkspaceLock::acquire(&ws)?;
    let cfg = load_config(&ws, emb)?;
    overrides::check(&cfg, &manifest)?;
    // Before anything starts: with approval on and no terminal, the run is refused.
    let mut oversight = approve::oversight(&cfg)?;
    // Progress on standard error: live on a terminal, else compact lines.
    let live = std::io::stderr().is_terminal() && term::capable();
    let worker = if manifest.mode == Mode::TopClearance {
        "local model"
    } else {
        "frontier"
    };
    let watch = (!quiet).then(|| term::watch::Watch::start(live, worker));
    attach_progress(&mut oversight, watch.as_ref(), live);
    let run_dir = ws.join(".declass/runs").join(&manifest.run_id);
    declass_fs::private::ensure_private_dir(&run_dir)?;
    declass_fs::private::ensure_private_dir(&ws.join(".declass/tmp"))?;
    if !resume {
        declass_fs::private::write_private(
            &run_dir.join("run.json"),
            &serde_json::to_vec_pretty(&manifest)?,
        )?;
    }
    // From here on the run exists, and it ends in a terminal state with a
    // summary whatever happens: an error or a panic ends it as `Failed`.
    let wall_minutes = cfg.int("limits.wall_clock_minutes")? as u64;
    let limits = RunLimits {
        deadline: tokio::time::Instant::now() + Duration::from_secs(wall_minutes * 60),
        interrupted: Arc::new(AtomicBool::new(false)),
    };
    let flag = limits.interrupted.clone();
    let notices = watch.clone();
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            match notices.filter(|_| live) {
                Some(w) => w.note("interrupt received; stopping the current step"),
                None => eprintln!("\ninterrupt received; stopping the current step"),
            }
            flag.store(true, Ordering::SeqCst);
        }
    });
    // The run's steps from its transcript, as they are written.
    let transcript = run_dir.join("transcript.jsonl");
    let from = if resume {
        std::fs::metadata(&transcript).map_or(0, |m| m.len())
    } else {
        0
    };
    let done = Arc::new(AtomicBool::new(false));
    let follower = watch.as_ref().map(|w| {
        let w = w.clone();
        tokio::spawn(chat::follow(
            transcript,
            from,
            done.clone(),
            Box::new(move |e| w.entry(e)),
        ))
    });
    let mut audit = None;
    let work = start(
        &ws,
        &manifest,
        &cfg,
        oversight,
        &run_dir,
        resume,
        &limits,
        &mut audit,
        watch.as_ref(),
        emb.hooks(),
    );
    let work = match &watch {
        Some(w) => {
            futures_util::future::Either::Left(declass_boundary::live::observe(w.tap(), work))
        }
        None => futures_util::future::Either::Right(work),
    };
    let started = std::panic::AssertUnwindSafe(work).catch_unwind().await;
    done.store(true, Ordering::SeqCst);
    if let Some(f) = follower {
        let _ = f.await;
    }
    if let Some(w) = &watch {
        w.stop();
    }
    let (terminal, stats) = match started {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(e)) => (
            Terminal::Failed {
                reason: format!("{e:#}"),
            },
            declass_agent::RunStats::default(),
        ),
        Err(panic) => (
            Terminal::internal_error(panic.as_ref()),
            declass_agent::RunStats::default(),
        ),
    };
    // A run that failed before its audit log was open still records its end.
    let audit = match audit {
        Some(a) => Some(a),
        None => open_audit(&ws, &manifest.run_id, emb.hooks())
            .map(AuditHandle::new)
            .map_err(|e| eprintln!("warning: audit log not opened: {e:#}"))
            .ok(),
    };
    // The standalone binary adds no hooks (see ARCHITECTURE.md,
    // "Embedding Declass").
    let summary = declass_agent::conclude_with(
        &run_dir,
        &manifest.run_id,
        audit.as_ref(),
        &audit_log_path(&ws, &manifest.run_id),
        &terminal,
        &stats,
        &declass_agent::Ending {
            kind: declass_agent::RunKind::Run,
            mode: manifest.mode.as_str(),
            resumed: resume,
            policy: cfg.policy().map(declass_config::Policy::meta),
            hooks: emb.hooks(),
        },
    )?;
    for line in triggers::report(&audit_log_path(&ws, &manifest.run_id)) {
        eprintln!("{}", term::safe(&line));
    }
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(terminal.exit_code())
}

/// Sets the run up and drives it to a terminal state. `audit` receives the
/// run's audit log as soon as it is open.
#[allow(clippy::too_many_arguments)]
async fn start(
    ws: &Path,
    manifest: &RunManifest,
    cfg: &Config,
    oversight: declass_agent::Oversight,
    run_dir: &Path,
    resume: bool,
    limits: &RunLimits,
    audit: &mut Option<AuditHandle>,
    watch: Option<&Arc<term::watch::Watch>>,
    hooks: &declass_agent::Hooks,
) -> Result<(Terminal, declass_agent::RunStats)> {
    let Some(prepared) = limits
        .setup(
            limits.deadline,
            prepare(
                ws, manifest, cfg, oversight, run_dir, limits, audit, hooks, false, false,
            ),
        )
        .await
    else {
        return Ok((limits.setup_stop("wall_clock"), previous_stats(run_dir)));
    };
    let p = prepared?;
    if let Some(w) = watch {
        if let Some(e) = &p.engine {
            let e = e.clone();
            w.restore(Arc::new(move |t: &str| {
                declass_boundary::view::Presenter::detokenize(e.as_ref(), t)
            }));
        }
        // Set up: the status line starts.
        w.release();
    }
    let passthrough = PassThrough { max_bytes: 60_000 };
    let presenter: &dyn declass_boundary::view::Presenter = match &p.engine {
        Some(e) => e.as_ref(),
        None => &passthrough,
    };
    let (terminal, mut stats) = declass_agent::run(
        &p.run_cfg,
        &p.frontier,
        presenter,
        &p.git,
        resume,
        &limits.interrupted,
    )
    .await;
    mcp::stop(&p.run_cfg).await;
    // Local model work of this invocation (a resumed run reports only its own).
    stats.ledger.local = p.engine.as_ref().and_then(|e| e.take_local_stats());
    Ok((terminal, stats))
}

/// Sensitive and protected files the security engine could not read at run
/// start: named, so a file it cannot index is never skipped unseen.
pub(crate) fn note_unindexed(engine: &Engine) -> Option<String> {
    let unread = engine.unindexed();
    if unread.is_empty() {
        return None;
    }
    let shown: Vec<String> = unread
        .iter()
        .take(10)
        .map(|(path, why)| format!("{path} ({why})"))
        .collect();
    let more = unread.len().saturating_sub(shown.len());
    Some(format!(
        "warning: {} sensitive or protected file(s) could not be indexed: {}{}\n  values from them are not replaced elsewhere until one is read; commands are denied them by name",
        unread.len(),
        term::safe(&shown.join("; ")),
        if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        }
    ))
}

/// Public files the local model found to hold real data (held as sensitive
/// from now on): named, with the setting that would make it explicit.
pub(crate) fn note_classified(engine: &Engine) -> Option<String> {
    let found = engine.classified_sensitive();
    if found.is_empty() {
        return None;
    }
    Some(format!(
        "local model: {} public file(s) hold real data and are now held as sensitive: {}\n  to make that explicit, add them to sensitivity.globs in .declass/config.toml",
        found.len(),
        term::safe(&found.join(", "))
    ))
}

/// What a run or a session works with.
struct Prepared {
    git: declass_git::Git,
    /// The security engine (hybrid mode).
    engine: Option<Arc<Engine>>,
    frontier: GatedFrontier,
    run_cfg: RunConfig,
    /// What the run's start told the operator on standard error (files the
    /// engine could not index or found to hold real data, extensions that
    /// differ from their pins), for a front end whose operator does not see
    /// standard error (an editor).
    notices: Vec<String>,
}

/// Opens the engine, the providers and the audit log, records the start
/// events and builds the run configuration. Planning does not start tool
/// servers or configure execution-only capabilities. `audit`
/// receives the audit log as soon as it is open, with the embedding
/// program's audit subscribers (`hooks`) attached.
#[allow(clippy::too_many_arguments)]
async fn prepare(
    ws: &Path,
    manifest: &RunManifest,
    cfg: &Config,
    oversight: declass_agent::Oversight,
    run_dir: &Path,
    limits: &RunLimits,
    audit: &mut Option<AuditHandle>,
    hooks: &declass_agent::Hooks,
    planning: bool,
    workspace_header: bool,
) -> Result<Prepared> {
    // Checked again here, where every run and session is set up.
    overrides::check(cfg, manifest)?;
    let git = declass_git::Git::locate()?;
    if !planning {
        let _ = git.exclude_state_dir(ws);
    }
    let sandbox = declass_sandbox::detect()?;
    // Every command and server started from here on is held to these.
    declass_sandbox::governor::set_limits(declass_sandbox::governor::MemoryLimits {
        process_mb: cfg.int("limits.process_memory_mb")? as u64,
        total_mb: cfg.int("limits.command_memory_mb")? as u64,
    });

    if manifest.mode == Mode::Passthrough {
        eprintln!("{PASSTHROUGH_BANNER}");
    }
    let top_clearance = manifest.mode == Mode::TopClearance;
    if top_clearance {
        if workspace_header {
            eprintln!(
                "Local endpoint only · Web, command and MCP networking disabled. Changing clearance requires a new session."
            );
        } else {
            eprintln!("{TOP_CLEARANCE_BANNER}");
        }
    }
    let mut trust = None;
    let engine = match manifest.mode {
        Mode::Hybrid if !local_enabled(cfg, Mode::Hybrid)? => {
            eprintln!(
                "no local model (local.enabled = false): sensitive content reaches the frontier only as handles; ask_local and edit_protected are refused"
            );
            Some(Engine::open_for_workspace(ws, run_dir, policy(cfg)?, None)?)
        }
        Mode::Hybrid => {
            let (local, event) = local_provider(cfg, manifest.local.as_ref(), Some(limits))?;
            trust = Some(event);
            Some(Engine::open_for_workspace(
                ws,
                run_dir,
                policy(cfg)?,
                Some(LocalReader::new(local)),
            )?)
        }
        _ => None,
    };
    let driver = match manifest.mode {
        Mode::Passthrough | Mode::Hybrid => frontier_provider(
            cfg,
            &manifest.frontier_url,
            &manifest.frontier_model,
            match &manifest.frontier_dialect {
                Some(name) => Dialect::parse(name)
                    .with_context(|| format!("unknown frontier dialect {name}"))?,
                None => Dialect::Chat,
            },
            limits,
        )?,
        Mode::TopClearance => {
            local_enabled(cfg, Mode::TopClearance)?;
            let (local, event) = local_provider(cfg, manifest.local.as_ref(), Some(limits))?;
            trust = Some(event);
            local
        }
    };
    let mut notices = Vec::new();
    if let Some(e) = &engine {
        let files = git.list_files(ws).unwrap_or_default();
        let primed = e.prime(ws, &files, &manifest.objective);
        if declass_boundary::model::Clock::current().is_some_and(|c| c.stopped()) {
            bail!("security engine setup interrupted");
        }
        eprintln!("security engine: indexed {primed} sensitive file(s)");
        for notice in [note_unindexed(e), note_classified(e)]
            .into_iter()
            .flatten()
        {
            eprintln!("{notice}");
            notices.push(notice);
        }
    }
    let frontier = gated(ws, &manifest.run_id, driver, engine.as_ref(), hooks)?;
    // A full disk is waited out from the first event (see `declass_agent::host`).
    frontier
        .audit()
        .set_wait(Some(Arc::new(declass_agent::host::HostPolicy::until(
            declass_boundary::model::Clock::current()
                .map_or(limits.deadline, |c| c.deadline)
                .into_std(),
            Some(limits.interrupted.clone()),
        ))));
    *audit = Some(frontier.audit().clone());
    frontier.audit().record(AuditEvent::RunStart {
        mode: manifest.mode.as_str().to_owned(),
        boundary: manifest.mode != Mode::Passthrough,
    });
    managed::record(cfg, frontier.audit())?;
    if let Some(event) = trust {
        frontier.audit().record(event);
    }
    if !top_clearance && chatgpt_plan(cfg)? {
        eprintln!(
            "frontier: your ChatGPT plan (usage: {})",
            declass_provider::chatgpt::USAGE_URL
        );
    }
    let wall_minutes = cfg.int("limits.wall_clock_minutes")? as u64;
    let frontier_key_env = cfg.str("frontier.api_key_env")?;
    let lsp = if planning {
        None
    } else {
        lsp::servers(cfg, ws, run_dir, sandbox)?
    };
    let mut review = if planning {
        declass_agent::review::Settings::default()
    } else {
        security_review::settings(cfg, ws, lsp.clone())?
    };
    // A local diff baseline contains private source. Avoid collecting it
    // when the active mode has no local reviewer.
    review.local_diff &= manifest.mode == Mode::Hybrid && cfg.bool("local.enabled")?;
    if review.enabled {
        review.second = security_review::second(
            cfg,
            manifest.mode,
            &manifest.frontier_url,
            &manifest.frontier_model,
            manifest
                .frontier_dialect
                .as_deref()
                .and_then(Dialect::parse)
                .unwrap_or(Dialect::Chat),
            engine.as_ref(),
            frontier.audit(),
            limits,
        )?;
    }
    // Skills, plugins and MCP servers against their pins (`extensions.integrity`).
    let gate = integrity::Gate::new(ws, cfg, Some(frontier.audit().clone()))?.map(Arc::new);
    let extensions = extensions::discover_with(ws, cfg, gate.as_deref())?;
    let plugin_servers = if planning {
        Vec::new()
    } else {
        plugins::servers(&extensions.plugins, cfg)?
    };
    // Every field from the configuration, not `..RunConfig::new`: a new field
    // is a compile error here until the CLI sets it.
    let run_cfg = RunConfig {
        skills: extensions.skills,
        workspace: ws.to_path_buf(),
        run_dir: run_dir.to_path_buf(),
        objective: manifest.objective.clone(),
        mode: manifest.mode.as_str().to_owned(),
        checks: manifest
            .checks
            .clone()
            .map_or_else(|| cfg.list("checks.commands"), Ok)?,
        review,
        sandbox,
        // Top clearance: commands get no network at all, whatever
        // sandbox.network says (no egress proxy, no package registries).
        network: if top_clearance {
            declass_agent::egress::Network::Off
        } else {
            egress::network(cfg)?
        },
        command_timeout: Duration::from_secs(cfg.int("limits.command_timeout_seconds")? as u64),
        wall_clock: Duration::from_secs(wall_minutes * 60),
        frontier_requests: cfg.int("limits.frontier_requests")? as u64,
        max_finish_attempts: cfg.int("limits.max_finish_attempts")? as u32,
        context_window: cfg.int("context.window_tokens")? as u64,
        mask_at: cfg.float("context.mask_at")?,
        compaction: cfg
            .bool("context.compaction")?
            .then(|| -> Result<declass_agent::Compaction> {
                Ok(declass_agent::Compaction {
                    at: cfg.int("context.compact_at")? as u64,
                    to: cfg.float("context.compact_to")?,
                })
            })
            .transpose()?,
        max_output_tokens: 32_768,
        reasoning_effort: Some(cfg.str("frontier.reasoning_effort")?).filter(|e| e != "default"),
        resend_reasoning: cfg.bool("frontier.resend_reasoning")?,
        oversight,
        // Top clearance offers no web tools: a query or a URL would leave
        // this machine.
        web: if top_clearance || planning {
            None
        } else {
            web::access(
                cfg,
                Some(web::Frontier {
                    base_url: &manifest.frontier_url,
                    key_env: &frontier_key_env,
                }),
                ws,
            )?
        },
        git_author: approve::git_author(cfg)?,
        mcp: if planning {
            None
        } else {
            mcp::start(
                cfg,
                ws,
                run_dir,
                sandbox,
                engine
                    .as_deref()
                    .map(|e| e as &dyn declass_boundary::view::Presenter),
                frontier.audit(),
                top_clearance,
                plugin_servers,
                gate.clone()
                    .map(|g| g as Arc<dyn declass_agent::mcp::Admission>),
            )
            .await?
        },
        lsp,
        subagents: if planning {
            None
        } else {
            subagents::setup(cfg, manifest, &frontier, engine.as_ref(), limits)?
        },
        explore: if planning {
            None
        } else {
            explore::setup(cfg, manifest, frontier.audit(), limits)?
        },
        images: images::config(cfg, manifest.mode, &manifest.images)?,
        owner_instructions: Some(declass_config::owner_instructions_path()),
    };
    if let Some(gate) = &gate {
        for line in gate.finish()? {
            let line = declass_tui::term::safe(&line);
            eprintln!("{line}");
            notices.push(line);
        }
    }
    Ok(Prepared {
        git,
        engine,
        frontier,
        run_cfg,
        notices,
    })
}

/// The disclosure report of a run, from its audit log and its cost ledger
/// (given, or read from the run's summary). `None` without an audit log.
fn read_disclosure(
    ws: &Path,
    run_id: &str,
    ledger: Option<&declass_agent::ledger::Ledger>,
) -> Option<Disclosure> {
    let log = ws.join(".declass/audit").join(format!("{run_id}.jsonl"));
    let lines = declass_boundary::audit::read(&log).ok()?;
    let stored = || -> Option<declass_agent::ledger::Ledger> {
        let path = ws.join(".declass/runs").join(run_id).join("summary.json");
        let summary: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
        serde_json::from_value(summary.get("stats")?.get("ledger")?.clone()).ok()
    };
    let stored = if ledger.is_none() { stored() } else { None };
    Some(Disclosure::build(&lines, ledger.or(stored.as_ref())))
}

/// The owner's log of settings changes.
pub(crate) fn config_audit_path() -> PathBuf {
    declass_config::config_audit_log(&declass_config::owner_state_dir())
}

/// `declass audit verify`: the chain, then the anchor. Returns the exit code.
fn verify_run(path: &Path, anchors: &RunAnchors) -> Result<i32> {
    let (code, lines) = verify_report(path, anchors)
        .with_context(|| format!("no audit log at {}", path.display()))?;
    for l in lines {
        println!("{l}");
    }
    Ok(code)
}

fn purge(
    ws: &Path,
    run_id: Option<&str>,
    all: bool,
    retention_days: i64,
    dry_run: bool,
) -> Result<()> {
    use declass_agent::purge::{Scope, purge_run, try_candidates};
    let _lock = if dry_run {
        None
    } else {
        Some(declass_fs::lock::WorkspaceLock::acquire(ws)?)
    };
    let selected = if let Some(id) = run_id {
        vec![checked_run_id(id)?.to_owned()]
    } else {
        try_candidates(
            ws,
            if all {
                Scope::All
            } else {
                Scope::OlderThan {
                    days: retention_days,
                }
            },
        )?
    };
    for id in selected {
        if dry_run {
            println!("would purge {}", declass_tui::term::safe(&id));
        } else {
            purge_run(ws, &id).with_context(|| format!("run {id}"))?;
            println!("purged {}", declass_tui::term::safe(&id));
        }
    }
    Ok(())
}

/// The settings' cache-reuse probe against the configured local model: the
/// same endpoint trust rules as a run, two identical short requests, no
/// retries beyond two attempts. Prints nothing (the workspace owns the
/// terminal).
async fn settings_cache_probe(
    ws: &Path,
    emb: &Embedding,
) -> Result<declass_tui::CacheReport, String> {
    let cfg = load_config(ws, emb).map_err(|e| format!("{e:#}"))?;
    if cfg.origin("local.base_url") == Some(declass_config::Origin::Default) {
        return Err(
            "no local endpoint is configured: l detects servers on loopback and u uses one".into(),
        );
    }
    let text = |k: &str| cfg.str(k).map_err(|e| e.to_string());
    let (url, model) = (text("local.base_url")?, text("local.model")?);
    let allowlist = cfg.list("local.allowlist").map_err(|e| e.to_string())?;
    let allow_plaintext = cfg
        .bool("local.allow_plaintext")
        .map_err(|e| e.to_string())?;
    let mut pc = ProviderConfig::new(
        &url,
        &model,
        Role::Local {
            allowlist,
            allow_plaintext,
        },
    );
    pc.max_attempts = Some(2);
    pc.first_byte_timeout = Duration::from_secs(120);
    local_credential(&cfg, &mut pc, None).map_err(|e| format!("{e:#}"))?;
    let provider = ChatProvider::with_reqwest(pc).map_err(|e| e.message)?;
    let r = declass_provider::probe::cache_reuse(&provider)
        .await
        .map_err(|e| e.message)?;
    Ok(declass_tui::CacheReport {
        base_url: url,
        model,
        prompt_tokens: r.prompt_tokens,
        first_cached: r.first_cached,
        second_cached: r.second_cached,
        first_seconds: r.first_seconds,
        second_seconds: r.second_seconds,
        unreported: r.unreported,
    })
}

/// What the workspace's settings screens need from the CLI: the doctor, local
/// server detection and the cache probe (run on the workspace's thread, on
/// this runtime), and where the configuration lives under the embedding
/// program's policy layer (settings edits are bounded by it too).
pub(crate) fn workspace_settings(ws: &Path, emb: &Embedding) -> declass_tui::workspace::Settings {
    let handle = tokio::runtime::Handle::current();
    let (at, on, with) = (ws.to_path_buf(), handle.clone(), emb.clone());
    let doctor: declass_tui::Doctor = Box::new(move |online| {
        on.block_on(doctor::run(&at, online, &with))
            .into_iter()
            .map(|c| declass_tui::DoctorLine {
                status: format!("{:?}", c.status).to_lowercase(),
                name: c.name.into(),
                detail: c.detail,
                fix: c.fix,
            })
            .collect()
    });
    let on = handle.clone();
    let paths = declass_tui::Paths {
        policy: emb.policy.clone(),
        ..declass_tui::Paths::for_workspace(ws.to_path_buf())
    };
    let config = paths.clone();
    let detect = std::sync::Arc::new(move || {
        let Ok(cfg) = config.load_config() else {
            return Vec::new();
        };
        let allowed =
            setup_screen::inventory::ports(&cfg.list("network.local.allow").unwrap_or_default());
        on.block_on(setup_screen::inventory::discover(&allowed))
            .0
            .servers
            .into_iter()
            .map(|s| declass_tui::LocalServer {
                backend: s.backend.unwrap_or("OpenAI-compatible server").into(),
                base_url: s.base_url,
                models: s.models,
                needs_key: s.needs_key,
            })
            .collect()
    });
    let (on, at, with) = (handle, ws.to_path_buf(), emb.clone());
    let cache_probe = std::sync::Arc::new(move || on.block_on(settings_cache_probe(&at, &with)));
    declass_tui::workspace::Settings {
        paths,
        services: declass_tui::Services {
            doctor,
            detect,
            cache_probe,
        },
    }
}

/// Runs `declass`'s command line (from the process's arguments) with what
/// `embedding` adds, and returns the exit code the process should end with:
/// the `declass` binary is `main_with(Embedding::standalone())`.
///
/// It builds its own asynchronous runtime, so it must not be called from
/// inside one. Every command behaves as in `declass` itself: the same exit codes
/// (an error is printed on standard error as `Error: …` and ends with 1),
/// `--help`, `--version` and argument errors end the process as `declass` does,
/// and background work still running when a command ends is not waited for.
/// It also serves as the egress bridge helper inside a bubblewrap sandbox
/// (`declass __sandbox-bridge …`, started from the running executable), so an
/// embedding program's `main` should not print, prompt or change any state
/// before calling it.
pub fn main_with(embedding: Embedding) -> ExitCode {
    declass_network::require_policy();
    let args: Vec<OsString> = std::env::args_os().collect();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!(
                "Error: {:?}",
                anyhow::Error::from(e).context("starting the runtime")
            );
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(dispatch(args, &embedding));
    // As `std::process::exit` would: nothing left in the background is waited for.
    runtime.shutdown_background();
    match outcome {
        Ok(code) => u8::try_from(code).map_or(ExitCode::FAILURE, ExitCode::from),
        Err(e) => {
            eprintln!("Error: {e:?}");
            ExitCode::FAILURE
        }
    }
}

/// The command line: `--version` shows the embedding program's product.
fn command(product: &Product) -> clap::Command {
    let cmd = Cli::command().version(product.version);
    if product.is_declass() {
        cmd
    } else {
        cmd.display_name(product.name)
    }
}

/// Parses `args` and runs the command. Returns the process's exit code.
async fn dispatch(args: Vec<OsString>, emb: &Embedding) -> Result<i32> {
    // Inside a bubblewrap sandbox, as the egress bridge (before anything else).
    if let Some(code) = egress::bridge_helper(&args) {
        return Ok(code);
    }
    // Declass's own sign-ins: never readable by a command or server.
    declass_sandbox::deny_to_every_process(declass_config::owner_secret_paths);
    let mut cmd = command(emb.product());
    let matches = cmd.clone().get_matches_from(args);
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.format(&mut cmd).exit());
    let ws = workspace(&cli)?;
    // No command: the workspace (a session).
    let Some(command) = cli.command else {
        let SessionArgs {
            message,
            goal,
            goal_turns,
            plan_turns,
            mode,
            frontier_url,
            frontier_model,
            no_privacy,
            check,
            resume,
        } = cli.session;
        let args = chat::ChatArgs {
            message,
            goal,
            goal_turns,
            plan_turns,
            mode,
            frontier_url,
            frontier_model,
            no_privacy,
            check,
            resume,
        };
        return chat::chat(ws, args, emb).await;
    };
    let session = &cli.session;
    ensure!(
        session.message.is_none()
            && session.goal.is_none()
            && session.goal_turns.is_none()
            && session.plan_turns.is_none()
            && session.mode.is_none()
            && session.frontier_url.is_none()
            && session.frontier_model.is_none()
            && !session.no_privacy
            && session.check.is_empty()
            && session.resume.is_none(),
        "a message, --goal, --goal-turns, --plan-turns, --mode, --frontier-url, --frontier-model, --no-privacy, --check and --resume before a \
command are for a session (`declass` alone); give a command its own options after its name"
    );
    match command {
        Cmd::Policy { action } => managed::run(action),
        Cmd::Skills { action } => {
            extensions::show(
                &ws,
                &load_config(&ws, emb)?,
                action.unwrap_or(extensions::SkillsAction::List),
            )?;
            Ok(0)
        }
        Cmd::Plugins { action } => {
            plugins::run(action.unwrap_or(plugins::Action::List))?;
            Ok(0)
        }
        Cmd::Triggers { json } => triggers::list(&ws, json),
        Cmd::Extensions { action } => {
            integrity::cmd::run(
                &ws,
                &load_config(&ws, emb)?,
                action.unwrap_or(integrity::cmd::Action::Status { json: false }),
            )
            .await
        }
        Cmd::Recover(args) => recovery::run(&ws, args, emb),
        Cmd::History(args) => {
            history::show(&ws, args)?;
            Ok(0)
        }
        Cmd::Setup {
            provider,
            model,
            local_model,
            local_url,
            yes,
        } => {
            let mut cfg = load_config(&ws, emb)?;
            let bare = provider.is_none()
                && model.is_none()
                && local_model.is_none()
                && local_url.is_none()
                && !yes;
            if bare && std::io::stdin().is_terminal() && std::io::stderr().is_terminal() {
                return Ok(match setup_screen::run(cfg, false, false).await? {
                    declass_tui::setup::Outcome::Saved { .. } => {
                        eprintln!("setup saved; `declass doctor --online` checks the models");
                        0
                    }
                    declass_tui::setup::Outcome::Cancelled => {
                        eprintln!("setup cancelled. No model settings were saved");
                        2
                    }
                });
            }
            setup::auto(
                &mut cfg,
                setup::AutoOptions {
                    provider,
                    model,
                    local_model,
                    local_url,
                    yes,
                },
            )
            .await
        }
        Cmd::Login {
            subscription,
            no_browser,
            status,
        } => {
            let cfg = load_config(&ws, emb)?;
            login::login(&cfg, subscription, no_browser, status).await
        }
        Cmd::Logout {
            subscription,
            forget,
        } => {
            let cfg = load_config(&ws, emb)?;
            login::logout(&cfg, subscription, forget).await
        }
        Cmd::Scan(args) => scan::run(&ws, args, emb).await,
        Cmd::Acp { mode } => acp::serve(acp::AcpArgs { mode }, emb).await,
        Cmd::Run {
            objective,
            objective_file,
            mode,
            frontier_url,
            frontier_model,
            no_privacy,
            check,
            image,
            image_public,
            quiet,
        } => {
            match (mode, no_privacy) {
                (Some(Mode::Passthrough), false) => bail!(
                    "--mode passthrough turns the privacy boundary off: everything the model reads, \
including secrets and personal data, is sent to the frontier provider unfiltered. \
Add --no-privacy to confirm, or use --mode hybrid."
                ),
                (Some(Mode::Hybrid | Mode::TopClearance) | None, true) => {
                    bail!("--no-privacy only applies to --mode passthrough")
                }
                _ => {}
            }
            let objective = match (objective, objective_file) {
                (Some(o), None) => o,
                (None, Some(f)) => std::fs::read_to_string(&f)
                    .with_context(|| format!("reading {}", f.display()))?,
                _ => bail!("give the task as text or with --objective-file (not both)"),
            };
            let cfg = load_config(&ws, emb)?;
            let mut checks = cfg.list("checks.commands")?;
            checks.extend(check);
            // Refused before bootstrap probes anything.
            let mode = overrides::resolve_mode(
                &cfg,
                mode,
                frontier_url.is_some() || frontier_model.is_some(),
            )?;
            approve::require_terminal(&cfg)?;
            let attached = images::from_args(&image, &image_public)?;
            images::precheck(&ws, &cfg, mode, &attached)?;
            let with_local = mode != Mode::Passthrough && local_enabled(&cfg, mode)?;
            // A frontier that cannot be used is said before a local server is
            // probed or the run is recorded.
            if mode != Mode::TopClearance {
                setup::require_frontier(&cfg, frontier_url.as_deref(), frontier_model.as_deref())?;
            }
            // With the local model off nothing is probed for one.
            let local = if with_local {
                match setup::bootstrap(&cfg).await {
                    Ok(found) => found.map(|b| LocalOverride {
                        base_url: b.base_url,
                        model: b.model,
                        api_key_env: b.api_key_env,
                    }),
                    Err(code) => return Ok(code),
                }
            } else {
                None
            };
            let manifest = RunManifest {
                providers: None,
                run_id: new_run_id(),
                mode,
                objective,
                checks: Some(checks),
                frontier_url: frontier_url.unwrap_or(cfg.str("frontier.base_url")?),
                frontier_model: frontier_model.unwrap_or(cfg.str("frontier.model")?),
                frontier_dialect: Some(frontier_dialect(&cfg)?.as_str().to_owned()),
                local,
                session: false,
                images: attached,
                files: Vec::new(),
            }
            .bind(&cfg)?;
            overrides::check(&cfg, &manifest)?;
            eprintln!("run {} ({})", manifest.run_id, manifest.mode.as_str());
            execute(ws, manifest, false, quiet, emb).await
        }
        Cmd::Resume { run_id, quiet } => {
            let run_dir = ws.join(".declass/runs").join(checked_run_id(&run_id)?);
            let manifest: RunManifest = serde_json::from_slice(
                &std::fs::read(run_dir.join("run.json"))
                    .with_context(|| format!("no run {run_id}"))?,
            )?;
            ensure!(
                manifest.run_id == run_id,
                "run {run_id}: run.json names another run"
            );
            ensure!(
                !manifest.session,
                "{run_id} is a session; continue it with `declass --resume {run_id}`"
            );
            if let Err(why) = declass_agent::resumable(&run_dir) {
                bail!("run {run_id} cannot be resumed: {why}");
            }
            // What it recorded when it started must still be allowed.
            overrides::check(&load_config(&ws, emb)?, &manifest)?;
            execute(ws, manifest, true, quiet, emb).await
        }
        Cmd::Audit { action } => {
            match action {
                AuditCmd::Export { run_id } => return operations::export(&ws, &run_id),
                AuditCmd::Events {
                    run_id,
                    include_paths,
                } => return operations::events(&ws, run_id.as_deref(), include_paths),
                AuditCmd::Check { run_id } => return operations::check(&ws, run_id.as_deref()),
                AuditCmd::Retention => return operations::retention(&ws, &load_config(&ws, emb)?),
                AuditCmd::Show { run_id, raw } => {
                    let path = ws
                        .join(".declass/audit")
                        .join(format!("{}.jsonl", checked_run_id(&run_id)?));
                    let text = std::fs::read_to_string(&path)
                        .with_context(|| format!("no audit log for {run_id}"))?;
                    if raw {
                        print!("{text}");
                    } else {
                        for line in text.lines().filter(|l| !l.is_empty()) {
                            println!("{}", describe_line(line));
                        }
                    }
                }
                AuditCmd::Disclosure {
                    run_id,
                    json,
                    narrative: true,
                } => {
                    let _ = json;
                    let path = ws
                        .join(".declass/runs")
                        .join(checked_run_id(&run_id)?)
                        .join("disclosure-narrative.md");
                    match std::fs::read_to_string(&path) {
                        Ok(text) => print!("{}", term::safe(&text)),
                        Err(_) => println!(
                            "no disclosure narrative for {run_id}: it is written at the end of a hybrid run with a local model (sensitivity.local_narrative), when the frontier received local summaries or answers"
                        ),
                    }
                }
                AuditCmd::Disclosure { run_id, json, .. } => {
                    let report = read_disclosure(&ws, checked_run_id(&run_id)?, None)
                        .with_context(|| format!("no audit log for {run_id}"))?;
                    if json {
                        println!("{}", serde_json::to_string_pretty(&report)?);
                    } else {
                        print!("{}", report.render(&run_id));
                    }
                }
                AuditCmd::Verify { run_id } => {
                    let path = ws
                        .join(".declass/audit")
                        .join(format!("{}.jsonl", checked_run_id(&run_id)?));
                    return verify_run(&path, &run_anchor(&ws, &run_id));
                }
            }
            Ok(0)
        }
        Cmd::Config { action } => {
            let mut cfg = load_config(&ws, emb)?;
            match action {
                ConfigCmd::List => {
                    if let Some(p) = cfg.policy() {
                        println!("# policy layer: {} (sha256 {})", p.meta(), p.meta().sha256);
                    }
                    for s in declass_config::REGISTRY {
                        if declass_config::is_template(s.key) {
                            // One line per configured instance (`*` names it).
                            let names = cfg.instances(s.key);
                            if names.is_empty() {
                                println!("{}  (none configured; {})", s.key, s.help);
                            }
                            for n in names {
                                println!("{}", list_line(&cfg, &s.key.replace('*', &n), s.help)?);
                            }
                            continue;
                        }
                        println!("{}", list_line(&cfg, s.key, s.help)?);
                    }
                }
                ConfigCmd::Get { key } => println!("{}", cfg.value(&key)?),
                ConfigCmd::Set {
                    key,
                    value,
                    project,
                    confirm,
                } => {
                    let v = declass_config::parse_value(&value)
                        .map_err(|_| anyhow::anyhow!(not_a_value(&key, &value, project)))?;
                    let (v, note) = declass_config::migrate(&key, v);
                    if let Some(note) = note {
                        eprintln!("note: {note}");
                    }
                    if !project {
                        return setup::apply_owner(&mut cfg, &[(key.as_str(), v)], confirm);
                    }
                    // A project may only tighten, so nothing here needs confirming.
                    let change = cfg.apply(Target::Project, &key, v, confirm)?;
                    declass_boundary::audit::record_config_change(
                        &config_audit_path(),
                        &change,
                        Target::Project,
                        confirm,
                    )?;
                    println!("{key} = {}", cfg.value(&key)?);
                }
                ConfigCmd::Preset {
                    name,
                    model,
                    port,
                    confirm,
                } => {
                    return setup::preset(
                        &mut cfg,
                        name.as_deref(),
                        model.as_deref(),
                        port,
                        confirm,
                    );
                }
            }
            Ok(0)
        }
        Cmd::Privacy(args) => privacy::run(&ws, args, &load_config(&ws, emb)?),
        Cmd::Exposure(args) => exposure::run(&ws, args, &load_config(&ws, emb)?),
        Cmd::Purge {
            run_id,
            all,
            dry_run,
        } => {
            let cfg = load_config(&ws, emb)?;
            purge(
                &ws,
                run_id.as_deref(),
                all,
                cfg.int("data.retention_days")?,
                dry_run,
            )?;
            Ok(0)
        }
        Cmd::LocalEval {
            sizes,
            seed,
            out,
            suite,
        } => {
            use declass_boundary::checks_eval::{self, Suite};
            let all = suite.iter().any(|s| s == "all");
            let answers = all || suite.iter().any(|s| s == "answers");
            let mut checks: Vec<Suite> = Vec::new();
            for name in &suite {
                match name.as_str() {
                    "all" | "answers" => {}
                    other => checks.push(Suite::parse(other).with_context(|| {
                        format!("unknown suite {other}: answers, judge, intent, injection, classify, review or all")
                    })?),
                }
            }
            if all {
                checks = Suite::ALL.to_vec();
            }
            let cfg = load_config(&ws, emb)?;
            let reader = LocalReader::new(local_provider(&cfg, None, None)?.0);
            let mut check_reports = Vec::new();
            for s in checks {
                let report = checks_eval::run(&reader, s, |o| {
                    eprintln!(
                        "{:<10} {:<28} {} {:>6.1}s  expected {} got {}",
                        s.as_str(),
                        o.name,
                        if o.correct() { "correct" } else { "WRONG  " },
                        o.seconds,
                        o.expected,
                        o.got.map_or("error".to_owned(), |g| g.to_string())
                    );
                })
                .await;
                println!(
                    "{:<10} accuracy {:.2}  false positives {}  false negatives {}  errors {}  {:.0}s",
                    s.as_str(),
                    report.accuracy,
                    report.false_positives,
                    report.false_negatives,
                    report.errors,
                    report.seconds
                );
                check_reports.push(report);
            }
            if !answers {
                if let Some(p) = out {
                    std::fs::write(
                        p,
                        serde_json::to_vec_pretty(&serde_json::json!({"checks": check_reports}))?,
                    )?;
                }
                return Ok(0);
            }
            let fixtures = declass_boundary::local_eval::fixtures(seed, &sizes);
            let report = declass_boundary::local_eval::run(&reader, &fixtures, |o| {
                eprintln!(
                    "{:<22} {} {} {:>6.1}s  answer: {} call(s) {} in / {} cached / {} out  digest: {:.0}s {} call(s) {} cached / {} out{}",
                    o.name,
                    if o.correct { "correct" } else { "WRONG  " },
                    if o.digest_mentions {
                        "digest-ok"
                    } else {
                        "digest-miss"
                    },
                    o.answer_seconds,
                    o.answer_calls.calls,
                    o.answer_calls.input_tokens,
                    o.answer_calls.cached_tokens,
                    o.answer_calls.output_tokens,
                    o.digest_calls.seconds,
                    o.digest_calls.calls,
                    o.digest_calls.cached_tokens,
                    o.digest_calls.output_tokens,
                    if o.leaked.is_empty() {
                        String::new()
                    } else {
                        format!("  LEAKED {}", o.leaked.len())
                    }
                );
            })
            .await;
            println!(
                "accuracy {:.2}  evidence {:.2}  digest recall {:.2}  schema {:.2}  leaks {}  prefill {:.0} tok/s  digest cache reuse {:.0}%  => {}",
                report.accuracy,
                report.evidence_recall,
                report.digest_recall,
                report.schema_valid,
                report.leaks,
                report.prefill_tok_s,
                100.0 * report.digest_cache_reuse,
                if report.pass { "PASS" } else { "FAIL" }
            );
            if let Some(p) = out {
                let value = if check_reports.is_empty() {
                    serde_json::to_value(&report)?
                } else {
                    serde_json::json!({"answers": report, "checks": check_reports})
                };
                std::fs::write(p, serde_json::to_vec_pretty(&value)?)?;
            }
            Ok(0)
        }
        Cmd::Doctor { online, json } => {
            let checks = doctor::run(&ws, online, emb).await;
            if json {
                println!("{}", doctor::render_json(&checks, online, emb.product()));
            } else {
                print!("{}", doctor::render_text(&checks, online));
            }
            Ok(doctor::exit_code(&checks))
        }
    }
}

/// Why `declass config set` refused `value`, with the command that sets it as
/// text when it reads like text typed without its TOML quotes (`gpt-6` for
/// `"gpt-6"`), the usual slip.
fn not_a_value(key: &str, value: &str, project: bool) -> String {
    let mut why =
        format!("{value} is not a TOML value (for example 5.0, true, \"text\" or [\"a\", \"b\"])");
    let plain = !value.trim().is_empty()
        && !value
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '\'' | '\\' | '[' | ']' | '{' | '}'));
    if plain {
        why.push_str(&format!(
            "; text needs its quotes: declass config set {}{key} '\"{value}\"'",
            if project { "--project " } else { "" }
        ));
    }
    why
}

#[cfg(test)]
mod acceptance_cli_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn quiet_preserves_the_terminal_approver() {
        struct Terminal;
        impl declass_agent::Approver for Terminal {
            fn approve(&self, _: &declass_agent::oversight::Action) -> bool {
                true
            }
        }
        for live in [false, true] {
            let approver: Arc<dyn declass_agent::Approver> = Arc::new(Terminal);
            let mut oversight = declass_agent::Oversight {
                approver: Some(approver.clone()),
                ..Default::default()
            };
            attach_progress(&mut oversight, None, live);
            assert!(
                oversight
                    .approver
                    .as_ref()
                    .is_some_and(|a| Arc::ptr_eq(a, &approver))
            );
        }
    }

    #[test]
    fn goals_have_bounded_turns_and_history_needs_no_provider_options() {
        let cli = Cli::try_parse_from([
            "declass",
            "--goal",
            "Fix the parser",
            "--goal-turns",
            "5",
            "--check",
            "cargo test",
        ])
        .unwrap();
        assert_eq!(cli.session.goal.as_deref(), Some("Fix the parser"));
        assert_eq!(cli.session.goal_turns, Some(5));
        assert_eq!(cli.session.check, ["cargo test"]);
        for limit in ["0", "1001", "-1"] {
            assert!(
                Cli::try_parse_from(["declass", "--goal", "task", "--goal-turns", limit]).is_err()
            );
        }
        assert!(Cli::try_parse_from(["declass", "--resume", "r1", "--goal", "task"]).is_err());
        assert!(matches!(
            Cli::try_parse_from(["declass", "history", "--search", "parser", "--json"])
                .unwrap()
                .command,
            Some(Cmd::History(_))
        ));
    }

    #[test]
    fn a_config_value_typed_without_its_quotes_says_how_to_quote_it() {
        let why = not_a_value("frontier.model", "gpt-6", false);
        assert!(
            why.contains("text needs its quotes: declass config set frontier.model '\"gpt-6\"'"),
            "{why}"
        );
        let why = not_a_value("git.author", "Ada Lovelace <ada@example.com>", true);
        assert!(
            why.contains("--project git.author '\"Ada Lovelace <ada@example.com>\"'"),
            "{why}"
        );
        // Not text: no guess.
        assert!(!not_a_value("sensitivity.globs", "[a, b]", false).contains("needs its quotes"));
        assert!(!not_a_value("frontier.model", "it's", false).contains("needs its quotes"));
    }

    #[test]
    fn one_shot_and_session_accept_repeated_checks() {
        let run = Cli::try_parse_from([
            "declass",
            "run",
            "--check",
            "node --check app.js",
            "--check",
            "npm test",
            "Build it",
        ])
        .unwrap();
        match run.command {
            Some(Cmd::Run { check, .. }) => {
                assert_eq!(check, ["node --check app.js", "npm test"])
            }
            _ => panic!("expected run"),
        }

        let session = Cli::try_parse_from([
            "declass",
            "--check",
            "node --check app.js",
            "--check",
            "npm test",
            "Build it",
        ])
        .unwrap();
        assert_eq!(session.session.check, ["node --check app.js", "npm test"]);
    }

    #[test]
    fn manifest_retains_empty_check_snapshot_and_reads_legacy_runs() {
        let mut record = serde_json::json!({
            "run_id": "example", "mode": "hybrid", "objective": "Build it",
            "frontier_url": "https://example.test/v1", "frontier_model": "example"
        });
        let old: RunManifest = serde_json::from_value(record.clone()).unwrap();
        assert!(old.checks.is_none());

        record["checks"] = serde_json::json!([]);
        let new: RunManifest = serde_json::from_value(record).unwrap();
        assert_eq!(new.checks, Some(Vec::new()));
        let roundtrip: RunManifest =
            serde_json::from_value(serde_json::to_value(&new).unwrap()).unwrap();
        assert_eq!(roundtrip.checks, Some(Vec::new()));
    }

    #[test]
    fn plain_values_get_a_quoting_hint_and_run_ids_are_checked() {
        let why = not_a_value("model", "gpt-x", false);
        assert!(why.contains("gpt-x is not a TOML value"), "{why}");
        assert!(
            why.contains("declass config set model '\"gpt-x\"'"),
            "{why}"
        );
        let project = not_a_value("model", "gpt-x", true);
        assert!(project.contains("--project model"), "{project}");
        // Bracketed, quoted or blank values get no quoting hint.
        assert!(!not_a_value("k", "[a]", false).contains("needs its quotes"));
        assert!(!not_a_value("k", "\"a\"", false).contains("needs its quotes"));
        assert!(!not_a_value("k", "  ", false).contains("needs its quotes"));

        assert_eq!(checked_run_id("run-2026").unwrap(), "run-2026");
        assert!(checked_run_id("").is_err());
        assert!(checked_run_id("..").is_err());
        assert!(checked_run_id("a/b").is_err());
        assert!(checked_run_id("a\\b").is_err());
        assert!(checked_run_id("a\u{1}b").is_err());

        assert_eq!(
            audit_log_path(std::path::Path::new("/ws"), "run-1"),
            std::path::PathBuf::from("/ws/.declass/audit/run-1.jsonl")
        );
    }
}
