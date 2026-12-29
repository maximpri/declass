// SPDX-License-Identifier: GPL-3.0-or-later
//! Separate command surface. No fallthrough to ordinary dispatch, login,
//! extension loading, or existing raw workspace histories.
use crate::{Config, Mode, RunLimits, RunManifest, managed::Directory};
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use declass_boundary::audit::{AuditHandle, AuditLog, RequiredAudit};
use declass_boundary::view::PassThrough;
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::{ffi::OsStrExt, net::UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

mod storage;
const SYSTEM: &str = "/etc/declass";

// Only the unit-test harness can construct a non-system installation.
struct Installation {
    path: PathBuf,
    #[cfg(test)]
    fixture: bool,
}
impl Installation {
    fn socket(&self) -> PathBuf {
        #[cfg(test)]
        if self.fixture {
            return self.path.join("broker.sock");
        }
        "/var/run/declass/broker.sock".into()
    }
    fn open(&self) -> Result<Directory> {
        #[cfg(test)]
        if self.fixture {
            return Directory::open(&self.path, false)?.context("missing fixture");
        }
        Directory::open(&self.path, true)?.context("enterprise enrollment required")
    }
}

#[derive(Parser)]
#[command(
    name = "declass-enterprise",
    version,
    about = "Managed, local-only Declass. Requires machine enrollment and a customer broker."
)]
struct Options {
    #[arg(long, global = true, default_value = ".")]
    workspace: PathBuf,
    /// Return versioned JSON with the original receipt (default).
    #[arg(long, global = true)]
    json: bool,
    /// Show a short operator summary in place of the machine response.
    #[arg(long, global = true, conflicts_with = "json")]
    human: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify the installed machine, release and trust digests without reading a workspace.
    #[command(subcommand)]
    Policy(Check),
    /// Check the broker identity decision for this workspace.
    #[command(subcommand)]
    Identity(Identity),
    /// Check control status or request a signed evidence summary.
    #[command(subcommand)]
    Compliance(Compliance),
    /// Check delivery health or verify the audit record.
    #[command(subcommand)]
    Audit(Audit),
    /// Review retention, manage holds or remove expired archives.
    #[command(subcommand)]
    Retention(Retention),
    /// Check broker access, network policy, sandbox availability and Git.
    Doctor,
    /// Strict repository gate. Requires a clean checkout.
    Scan,
    /// Read the objective from a workspace file. Approval requires a terminal.
    Run {
        #[arg(long)]
        objective_file: PathBuf,
    },
}
#[derive(Subcommand)]
enum Check {
    Check,
}
#[derive(Subcommand)]
enum Identity {
    Status,
}
#[derive(Subcommand)]
enum Compliance {
    Status,
    Evidence,
}
#[derive(Subcommand)]
enum Audit {
    Health,
    Verify,
}
#[derive(Subcommand)]
enum Retention {
    Status,
    Apply,
    /// Preserve an existing archive until a records administrator releases it.
    Hold {
        session: String,
    },
    Release {
        session: String,
    },
    /// Schedule an individual archive for erasure unless held.
    Expire {
        session: String,
    },
}

impl Command {
    fn title(&self) -> &'static str {
        match self {
            Self::Policy(_) => "Machine policy",
            Self::Doctor => "Endpoint checks",
            Self::Identity(_) => "Workspace identity",
            Self::Compliance(Compliance::Status) => "Control status",
            Self::Compliance(Compliance::Evidence) => "Evidence collection",
            Self::Audit(Audit::Health) => "Audit delivery",
            Self::Audit(Audit::Verify) => "Audit verification",
            Self::Retention(Retention::Status) => "Archive retention",
            Self::Retention(Retention::Apply) => "Expired archive removal",
            Self::Retention(Retention::Hold { .. }) => "Archive hold",
            Self::Retention(Retention::Release { .. }) => "Hold release",
            Self::Retention(Retention::Expire { .. }) => "Archive expiry",
            Self::Scan => "Repository scan",
            Self::Run { .. } => "Workspace run",
        }
    }

    fn verb(&self) -> &'static str {
        match self {
            Self::Policy(_) => "policy",
            Self::Doctor => "doctor",
            Self::Identity(_) => "identity",
            Self::Compliance(Compliance::Status) => "status",
            Self::Compliance(Compliance::Evidence) => "evidence",
            Self::Audit(Audit::Health) => "health",
            Self::Audit(Audit::Verify) => "verify",
            Self::Retention(Retention::Status) => "retention",
            Self::Retention(Retention::Apply) => "apply",
            Self::Retention(Retention::Hold { .. }) => "hold",
            Self::Retention(Retention::Release { .. }) => "release",
            Self::Retention(Retention::Expire { .. }) => "expire",
            Self::Scan => "scan",
            Self::Run { .. } => "run",
        }
    }
}

#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Pins {
    schema: u32,
    binary_sha256: String,
    policy_sha256: String,
    trust_sha256: String,
    owner_sha256: String,
    model_ca_sha256: String,
    broker_public_key: String,
}

fn digest(bytes: &[u8]) -> String {
    declass_fs::sha256_hex(bytes)
}

fn enrollment(root: &Directory) -> Result<Pins> {
    let (trust, policy) = root.restricted_identity()?;
    let pins: Pins = toml::from_str(&root.read("enterprise.toml", 8192)?)?;
    ensure!(
        pins.schema == 1 && pins.trust_sha256 == trust && pins.policy_sha256 == policy,
        "enrollment drift"
    );
    ensure!(
        hex::decode(&pins.broker_public_key)?.len() == 32,
        "invalid broker key"
    );
    ensure!(
        digest(root.read("owner.toml", 16384)?.as_bytes()) == pins.owner_sha256,
        "owner mismatch"
    );
    ensure!(
        digest(root.read("inference-ca.pem", 16384)?.as_bytes()) == pins.model_ca_sha256,
        "inference trust mismatch"
    );
    Ok(pins)
}

fn verified_release(root: &Directory) -> Result<Pins> {
    let pins = enrollment(root)?;
    let mut image = fs::File::open(std::env::current_exe()?)?;
    #[cfg(not(test))]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = image.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "unprotected installation"
        );
    }
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buffer = vec![0; 128 * 1024];
    loop {
        let n = image.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    ensure!(
        hex::encode(hash.finish().as_ref()) == pins.binary_sha256,
        "unapproved software"
    );
    Ok(pins)
}

#[derive(Serialize)]
struct Message<'a> {
    schema: u32,
    operation: &'a str,
    session: &'a str,
    workspace_sha256: &'a str,
    binary_sha256: &'a str,
    policy_sha256: &'a str,
    trust_sha256: &'a str,
    owner_sha256: &'a str,
    model_ca_sha256: &'a str,
    nonce: String,
    event: &'a str,
    value: u64,
    summary: Option<&'a ScanSummary>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    body: String,
    signature: String,
}

#[derive(Deserialize, PartialEq, Eq, Clone)]
#[serde(deny_unknown_fields)]
struct Principal {
    organization: String,
    device: String,
    actor: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema: u32,
    request_sha256: String,
    principal: Principal,
    expires: i64,
    head: String,
    #[serde(default)]
    key: Option<String>,
    data: Value,
}

fn verify(bytes: &[u8], request: &[u8], key: &[u8], now: i64) -> Result<(Reply, Envelope)> {
    let signed: Envelope = serde_json::from_slice(bytes)?;
    UnparsedPublicKey::new(&ED25519, key)
        .verify(signed.body.as_bytes(), &hex::decode(&signed.signature)?)
        .map_err(|_| anyhow::anyhow!("invalid receipt"))?;
    let r: Reply = serde_json::from_str(&signed.body)?;
    ensure!(
        r.schema == 1
            && r.request_sha256 == digest(request)
            && hex::decode(&r.head)?.len() == 32
            && r.expires > now
            && r.expires <= now + 900,
        "invalid receipt binding"
    );
    Ok((r, signed))
}

struct Broker {
    installation: Installation,
    pins: Pins,
    operation: &'static str,
    workspace: String,
    session: String,
    principal: Mutex<Option<Principal>>,
    failed: AtomicBool,
}

impl Broker {
    fn request(
        &self,
        event: &'static str,
        value: u64,
        summary: Option<&ScanSummary>,
    ) -> Result<(Reply, Envelope)> {
        let mut principal = self
            .principal
            .lock()
            .map_err(|_| anyhow::anyhow!("identity lock"))?;
        ensure!(
            !self.failed.load(Ordering::Acquire),
            "mandatory receipt failure"
        );
        // Latch any failure, including a partial write, ambiguous timeout or policy change.
        self.failed.store(true, Ordering::Release);
        ensure!(
            self.pins == enrollment(&self.installation.open()?)?,
            "enrollment changed"
        );
        let req = serde_json::to_vec(&Message {
            schema: 1,
            operation: self.operation,
            session: &self.session,
            workspace_sha256: &self.workspace,
            binary_sha256: &self.pins.binary_sha256,
            policy_sha256: &self.pins.policy_sha256,
            trust_sha256: &self.pins.trust_sha256,
            owner_sha256: &self.pins.owner_sha256,
            model_ca_sha256: &self.pins.model_ca_sha256,
            nonce: uuid::Uuid::new_v4().simple().to_string(),
            event,
            value,
            summary,
        })?;
        let mut socket = UnixStream::connect(self.installation.socket())?;
        let timeout = Some(Duration::from_secs(5));
        socket.set_read_timeout(timeout)?;
        socket.set_write_timeout(timeout)?;
        socket.write_all(&req)?;
        socket.write_all(b"\n")?;
        let mut response = Vec::new();
        BufReader::new(socket)
            .take(65536)
            .read_until(b'\n', &mut response)?;
        ensure!(response.last() == Some(&b'\n'), "truncated receipt");
        let (r, signed) = verify(
            &response,
            &req,
            &hex::decode(&self.pins.broker_public_key)?,
            time::OffsetDateTime::now_utc().unix_timestamp(),
        )?;
        ensure!(
            principal.get_or_insert_with(|| r.principal.clone()) == &r.principal,
            "identity changed"
        );
        ensure!(
            r.key.is_none() || (event == "open" && self.operation == "run"),
            "unexpected key"
        );
        self.failed.store(false, Ordering::Release);
        Ok((r, signed))
    }
}
impl RequiredAudit for Broker {
    fn accept(&self, kind: &'static str, value: u64) -> Result<(), String> {
        self.request(kind, value, None)
            .map(|_| ())
            .map_err(|_| "mandatory receipt unavailable".into())
    }
}

#[derive(Serialize)]
struct ScanSummary {
    commit: String,
    rules_revision: u32,
    files: usize,
    excluded_directories: usize,
    confirmed_high: usize,
    incomplete: bool,
    blocked: bool,
}

fn clean_head(ws: &Path) -> Result<String> {
    let git = declass_git::Git::locate()?;
    let run = |args: &[&str]| git.run(ws, args, &[], None);
    ensure!(
        run(&["rev-parse", "--show-prefix"])? == b"\n",
        "repository root required"
    );
    let head = String::from_utf8(run(&["rev-parse", "--verify", "HEAD"])?)?
        .trim()
        .to_string();
    ensure!(
        matches!(head.len(), 40 | 64) && head.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid revision"
    );
    ensure!(
        run(&[
            "status",
            "--porcelain=v1",
            "--untracked-files=all",
            "--ignore-submodules=none",
            "-z",
            "--",
            ".",
            ":(exclude).declass"
        ])?
        .is_empty(),
        "dirty revision"
    );
    for item in run(&["ls-files", "-v", "-z"])?
        .split(|b| *b == 0)
        .filter(|s| !s.is_empty())
    {
        ensure!(
            item.starts_with(b"H ")
                && !declass_fs::is_reserved(Path::new(std::str::from_utf8(&item[2..])?)),
            "unsupported index or internal state"
        );
    }
    Ok(head)
}

// Bind the exact bytes scanned to the trusted checkout, including repositories
// with filters or index optimizations. No filenames leave this process.
fn matches_tree(ws: &Path, head: &str, review: &declass_agent::review::Reviewed) -> Result<bool> {
    let tree = declass_git::Git::locate()?.run(
        ws,
        &["--no-replace-objects", "ls-tree", "-r", "-z", head],
        &[],
        None,
    )?;
    let mut seen = std::collections::BTreeSet::new();
    for row in tree.split(|b| *b == 0).filter(|s| !s.is_empty()) {
        let (metadata, path) = std::str::from_utf8(row)?
            .split_once('\t')
            .context("invalid tree")?;
        let id = metadata
            .strip_prefix("100644 blob ")
            .or_else(|| metadata.strip_prefix("100755 blob "))
            .context("regular files required")?;
        let path = Path::new(path);
        if !seen.insert(path) || !review.reviewed_files.contains_key(path) {
            return Ok(false);
        }
        let bytes = declass_fs::read_file(ws, path, 256 * 1024)?;
        let algorithm = if head.len() == 40 {
            &ring::digest::SHA1_FOR_LEGACY_USE_ONLY
        } else {
            &ring::digest::SHA256
        };
        let mut hash = ring::digest::Context::new(algorithm);
        hash.update(format!("blob {}\0", bytes.len()).as_bytes());
        hash.update(&bytes);
        if hex::encode(hash.finish().as_ref()) != id
            || digest(&bytes) != review.reviewed_files[path]
        {
            return Ok(false);
        }
    }
    Ok(seen.len() == review.files && review.files == review.reviewed_files.len())
}

async fn scan(ws: &Path, cfg: &Config, sink: Arc<dyn RequiredAudit>) -> Result<ScanSummary> {
    let head = clean_head(ws)?;
    let audit = AuditHandle::new(AuditLog::minimized(sink));
    crate::managed::record(cfg, &audit)?;
    let mut settings = crate::security_review::settings(cfg, ws, None)?;
    settings.rules_only = true;
    settings.local_open = false;
    let checked = declass_agent::review::repository(
        ws,
        &ws.join(".declass"),
        settings,
        &PassThrough { max_bytes: 60000 },
        &audit,
        || false,
    )
    .await
    .map_err(anyhow::Error::msg)?;
    let incomplete = checked.incomplete
        || checked.files == 0
        || checked.excluded_directories > 0
        || !matches_tree(ws, &head, &checked)?;
    ensure!(clean_head(ws)? == head, "revision changed");
    let blocked = checked.blocked || incomplete || checked.confirmed_high > 0;
    audit
        .checkpoint("scan_done", u64::from(blocked))
        .map_err(anyhow::Error::msg)?;
    Ok(ScanSummary {
        commit: head,
        rules_revision: checked.revision,
        files: checked.files,
        excluded_directories: checked.excluded_directories,
        confirmed_high: checked.confirmed_high,
        incomplete,
        blocked,
    })
}

fn configuration(path: &Path, root: &Directory, pins: &Pins) -> Result<Config> {
    let cfg = Config::load_with(&path.join("owner.toml"), None, Some(root))?;
    ensure!(
        cfg.policy()
            .is_some_and(|p| p.meta().sha256 == pins.policy_sha256)
            && cfg.str("clearance.required")? == "top"
            && cfg.str("oversight.approve")? == "all"
            && cfg.str("local.base_url")?.starts_with("https://")
            && cfg.bool("review.block_incomplete")?
            && cfg.bool("review.block_high")?
            && !cfg.bool("review.external")?
            && cfg.list("checks.commands")?.is_empty()
            && !cfg.bool("local.allow_plaintext")?,
        "unsafe managed settings"
    );
    let host =
        declass_network::authority(&cfg.str("local.base_url")?).context("invalid listener")?;
    ensure!(
        cfg.list("network.local.allow")? == [host] && enrollment(root)? == *pins,
        "machine grant mismatch"
    );
    Ok(cfg)
}

fn network(root: &Directory, cfg: &Config, broker: Arc<Broker>) -> Result<()> {
    let ca = root.read("inference-ca.pem", 16384)?;
    ensure!(
        digest(ca.as_bytes()) == broker.pins.model_ca_sha256,
        "inference trust changed"
    );
    declass_provider::restrict_model_ca(ca.as_bytes()).map_err(anyhow::Error::msg)?;
    let meta = cfg.policy().context("missing policy")?.meta();
    let mut policy = declass_network::Policy::new(PathBuf::new());
    policy.bind(&meta.sha256, meta.valid_from.zip(meta.expires_at));
    policy
        .set(
            declass_network::Channel::Local,
            cfg.list("network.local.allow")?,
        )
        .map_err(anyhow::Error::msg)?;
    declass_network::require_receipts(Box::new(move |channel, allowed| {
        broker.accept(
            if channel == declass_network::Channel::Local {
                "inference_connection"
            } else {
                "other_connection"
            },
            u64::from(allowed),
        )
    }))
    .map_err(anyhow::Error::msg)?;
    declass_network::install(policy).map_err(anyhow::Error::msg)
}

async fn run(ws: &Path, file: &Path, cfg: &Config, broker: Arc<Broker>, key: &str) -> Result<i32> {
    use futures_util::FutureExt;
    let oversight = crate::approve::oversight(cfg)?;
    ensure!(
        !file.is_absolute() && !declass_fs::is_reserved(file),
        "use a relative workspace file"
    );
    let objective = String::from_utf8(declass_fs::read_file(ws, file, 1024 * 1024)?)?;
    // No saved or environment credential discovery, even for an approved host.
    let manifest = RunManifest {
        providers: None,
        run_id: broker.session.clone(),
        mode: Mode::TopClearance,
        objective,
        checks: Some(vec![]),
        frontier_url: String::new(),
        frontier_model: String::new(),
        frontier_dialect: None,
        local: Some(crate::LocalOverride {
            base_url: cfg.str("local.base_url")?,
            model: cfg.str("local.model")?,
            api_key_env: None,
        }),
        session: false,
        images: vec![],
        files: vec![],
    }
    .bind(cfg)?;
    crate::overrides::check(cfg, &manifest)?;
    let _lock = declass_fs::lock::WorkspaceLock::acquire(ws)?;
    let active = storage::begin(ws, &broker.session)?;
    let limits = RunLimits {
        deadline: tokio::time::Instant::now()
            + Duration::from_secs(cfg.int("limits.wall_clock_minutes")? as u64 * 60),
        interrupted: Arc::new(AtomicBool::new(false)),
    };
    let interrupt = limits.interrupted.clone();
    let watcher = broker.clone();
    let guard = tokio::spawn(async move {
        loop {
            tokio::select! {
                _=tokio::signal::ctrl_c()=>break,
                _=tokio::time::sleep(Duration::from_secs(30))=>{
                    let client=watcher.clone();
                    if !matches!(tokio::task::spawn_blocking(move||client.accept("heartbeat",0)).await, Ok(Ok(()))) {
                        break;
                    }
                }
            }
        }
        interrupt.store(true, Ordering::Release);
    });
    let hooks = declass_agent::Hooks::default().with_mandatory_audit(broker.clone());
    let mut audit = None;
    let result = std::panic::AssertUnwindSafe(crate::start(
        ws, &manifest, cfg, oversight, &active, false, &limits, &mut audit, None, &hooks,
    ))
    .catch_unwind()
    .await;
    guard.abort();
    storage::seal(&active, &broker.session, key)?;
    let code = match result {
        Ok(Ok((terminal, _))) => terminal.exit_code(),
        _ => 1,
    };
    broker
        .accept("run_end", u64::from(code == 0))
        .map_err(anyhow::Error::msg)?;
    Ok(code)
}

/// Fixed operator copy. Do not echo a broker message, objective, file name,
/// identity, or an unverified error. Only verified replies get a reference.
fn summary(title: &str, verdict: &str, next: &str, receipt: Option<&Envelope>) -> String {
    let mut text = format!("DECLASS Enterprise  /  {title}\n{verdict}\n{next}");
    if let Some(r) = receipt {
        let reference = digest(r.signature.as_bytes());
        text.push_str(&format!("\nReceipt reference  {}", &reference[..16]));
    }
    text
}

fn show(envelope: &Envelope, human: bool, title: &str, code: u64, verb: &str) -> Result<()> {
    if human {
        let (verdict, next) = match (verb, code) {
            ("scan", 0) => (
                "Repository gate passed.",
                "Use the JSON receipt for independent verification.",
            ),
            ("scan", 2) => (
                "Repository gate blocked.",
                "Review the repository with your security team before retrying.",
            ),
            ("scan", _) => (
                "Scan incomplete.",
                "Check the checkout and run declass-enterprise doctor --human.",
            ),
            ("run", 0) => ("Run completed.", "Review local changes before committing."),
            ("run", _) => (
                "Run stopped.",
                "Check local changes and contact endpoint support before retrying.",
            ),
            ("doctor", 0) => (
                "Endpoint checks passed.",
                "Run declass-enterprise scan --human in a clean checkout.",
            ),
            (_, 0) => (
                "Request completed.",
                "Use JSON output for verified details.",
            ),
            _ => (
                "Follow-up required.",
                "Ask your administrator to review audit delivery and evidence coverage.",
            ),
        };
        println!("{}", summary(title, verdict, next, Some(envelope)));
        return Ok(());
    }

    println!(
        "{}",
        serde_json::to_string(
            &json!({"schema_version":1, "kind":"declass_enterprise_receipt","receipt":envelope})
        )?
    );
    Ok(())
}

async fn dispatch(opts: Options, installation: Installation) -> Result<u8> {
    let root = installation.open()?;
    let pins = verified_release(&root)?;
    let cfg = configuration(&installation.path, &root, &pins)?;
    let title = opts.command.title();
    if matches!(opts.command, Command::Policy(_)) {
        if opts.human {
            println!(
                "{}",
                summary(
                    title,
                    "Machine policy, trust and release verified.",
                    "Run declass-enterprise doctor --human to check workspace access.",
                    None
                )
            );
            return Ok(0);
        }
        println!(
            "{}",
            json!({"schema_version":1,"scope":"machine","verified":true,
            "policy_sha256":pins.policy_sha256,"trust_sha256":pins.trust_sha256,"binary_sha256":pins.binary_sha256})
        );
        return Ok(0);
    }
    // Resolve the name only. No repository data is opened before authorization.
    let ws = opts.workspace.canonicalize()?;
    let session = match &opts.command {
        Command::Retention(
            Retention::Hold { session }
            | Retention::Release { session }
            | Retention::Expire { session },
        ) => {
            ensure!(
                session.len() == 32 && session.bytes().all(|b| b.is_ascii_hexdigit()),
                "invalid archive"
            );
            session.clone()
        }
        _ => uuid::Uuid::new_v4().simple().to_string(),
    };
    let broker = Arc::new(Broker {
        installation,
        pins,
        workspace: digest(ws.as_os_str().as_bytes()),
        operation: opts.command.verb(),
        session,
        principal: Mutex::new(None),
        failed: AtomicBool::new(false),
    });
    let (opened, receipt) = broker.request("open", 0, None)?;
    let display = |r: &Envelope, code| show(r, opts.human, title, code, broker.operation);
    match opts.command {
        Command::Run { objective_file } => {
            network(&root, &cfg, broker.clone())?;
            let key = opened.key.context("missing archive key")?;
            let result = run(&ws, &objective_file, &cfg, broker.clone(), &key).await;
            let code = result.unwrap_or(1);
            display(&broker.request("close", code as u64, None)?.1, code as u64)?;
            Ok(code as u8)
        }
        Command::Scan => {
            let result = scan(&ws, &cfg, broker.clone()).await;
            let code = match &result {
                Ok(r) if !r.blocked => 0,
                Ok(_) => 2,
                Err(_) => 1,
            };
            display(
                &broker.request("close", code, result.as_ref().ok())?.1,
                code,
            )?;
            Ok(code as u8)
        }
        Command::Doctor => {
            network(&root, &cfg, broker.clone())?;
            declass_sandbox::detect()?;
            declass_git::Git::locate()?;
            display(&broker.request("close", 0, None)?.1, 0)?;
            Ok(0)
        }
        Command::Retention(Retention::Apply) => {
            let _lock = declass_fs::lock::WorkspaceLock::acquire(&ws)?;
            let expired: Vec<String> = serde_json::from_value(opened.data["expired"].clone())?;
            let count = storage::remove_expired(&ws, &expired)?;
            display(&broker.request("close", count, None)?.1, 0)?;
            Ok(0)
        }
        _ => {
            let insufficient = matches!(opts.command, Command::Compliance(Compliance::Evidence))
                && (opened.data["collected"] == 0 || opened.data["open_sessions"] != 0);
            let code = if opened.data["delivery_current"] == false || insufficient {
                2
            } else {
                0
            };
            display(&receipt, code)?;
            Ok(code as u8)
        }
    }
}

pub fn main() -> ExitCode {
    declass_network::require_policy();
    declass_sandbox::deny_to_every_process(declass_config::owner_secret_paths);
    let opts = Options::parse();
    let human = opts.human;
    let title = opts.command.title();
    let result = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(anyhow::Error::from)
        .and_then(|rt| {
            rt.block_on(dispatch(
                opts,
                Installation {
                    path: SYSTEM.into(),
                    #[cfg(test)]
                    fixture: false,
                },
            ))
        });
    match result {
        Ok(code) => ExitCode::from(code),
        Err(_) if human => {
            println!(
                "{}",
                summary(
                    title,
                    "Unable to verify completion.",
                    "Contact endpoint support to check enrollment, authorization and audit delivery. Check local state before retrying.",
                    None
                )
            );
            ExitCode::from(2)
        }
        Err(_) => {
            println!(
                "{}",
                json!({"schema_version":1,"kind":"declass_enterprise_denied","verified":false,
                "error":"enrollment, authorization, evidence or runtime check failed"})
            );
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests;
