// SPDX-License-Identifier: GPL-3.0-or-later
//! `declass doctor`: one line per check (pass, warn, fail or skip) with a fix for
//! anything short of pass. Offline by default: it reads configuration, the
//! environment and local files only. `--online` also asks the configured
//! servers for their model listings and context windows, and checks prompt-cache
//! reuse by sending each model the same short built-in prompt twice (nothing from
//! the workspace), and whether a model reads images by showing it two generated
//! one-colour images (the frontier only when frontier.vision is on); it never
//! prints a credential.

use crate::embedding::{CORE_VERSION, DoctorContext, Embedding, Product};
use crate::{config_audit_path, run_anchor};
use declass_boundary::audit::{AnchorCheck, Verification, check_anchor, verify};
use declass_config::{Config, Origin, REGISTRY};
use declass_provider::backends;
use declass_provider::endpoint::{Trust, check_local_endpoint, host_port, is_loopback_host};
use declass_provider::{ChatProvider, Dialect, ProviderConfig, Request, Role};
use serde::Serialize;
use std::borrow::Cow;
use std::path::Path;
use std::time::Duration;

/// Smallest local context window that fits a reading chunk (about 33K tokens),
/// the prompt and the answer.
pub const MIN_LOCAL_CONTEXT: u64 = 40_960;
/// Free space below which runs may fail (warn) or will fail (fail).
const DISK_WARN: u64 = 5 << 30;
const DISK_FAIL: u64 = 1 << 30;
/// How many of the most recent run audit logs are verified.
const RECENT_RUNS: usize = 5;
const ONLINE_TIMEOUT: Duration = Duration::from_secs(5);

/// How a check came out, from least to most severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Skip,
    Pass,
    Warn,
    Fail,
}

/// One line of `declass doctor`: what was checked, how it came out, what it
/// found and, for anything short of pass, how to fix it.
#[derive(Debug, Clone, Serialize)]
#[non_exhaustive]
pub struct Check {
    pub name: Cow<'static, str>,
    pub status: Status,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check::new(name, status, detail)
}

impl Check {
    pub fn new(
        name: impl Into<Cow<'static, str>>,
        status: Status,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            status,
            detail: detail.into(),
            fix: None,
        }
    }

    /// How to fix what the check found (one or more lines).
    pub fn fix(mut self, fix: impl Into<String>) -> Self {
        self.fix = Some(fix.into());
        self
    }
}

pub fn worst(checks: &[Check]) -> Status {
    checks
        .iter()
        .map(|c| c.status)
        .max()
        .unwrap_or(Status::Pass)
        .max(Status::Pass)
}

/// 0 when nothing is worse than pass, 1 for a warning, 2 for a failure.
pub fn exit_code(checks: &[Check]) -> i32 {
    match worst(checks) {
        Status::Skip | Status::Pass => 0,
        Status::Warn => 1,
        Status::Fail => 2,
    }
}

pub fn render_text(checks: &[Check], online: bool) -> String {
    let mut out = format!(
        "declass doctor ({})\n\n",
        if online {
            "online: contacted the configured servers (listings, two identical built-in prompts per model for the cache check, two generated images for the vision check)"
        } else {
            "offline: no network; --online also checks the servers"
        }
    );
    for c in checks {
        let tag = match c.status {
            Status::Pass => "PASS",
            Status::Warn => "WARN",
            Status::Fail => "FAIL",
            Status::Skip => "SKIP",
        };
        out.push_str(&format!("{tag}  {:<16} {}\n", c.name, c.detail));
        if let Some(f) = &c.fix {
            for (i, line) in f.lines().enumerate() {
                let lead = if i == 0 { "fix:" } else { "    " };
                out.push_str(&format!("      {lead} {line}\n"));
            }
        }
    }
    out.push_str(&format!(
        "\nresult: {}\n",
        format!("{:?}", worst(checks)).to_lowercase()
    ));
    out
}

pub fn render_json(checks: &[Check], online: bool, product: &Product) -> String {
    let mut report = serde_json::json!({
        "version": product.version,
        "online": online,
        "result": worst(checks),
        "checks": checks,
    });
    // An embedding product also names itself and the Declass it is built on.
    if !product.is_declass() {
        report["product"] = product.name.into();
        report["core_version"] = CORE_VERSION.into();
    }
    serde_json::to_string_pretty(&report).unwrap_or_default()
}

/// The `version` line: the product, the platform and the kind of build.
fn version(product: &Product) -> Check {
    let core = if product.is_declass() {
        String::new()
    } else {
        format!("; Declass Core {CORE_VERSION}")
    };
    check(
        "version",
        Status::Pass,
        format!(
            "{} {} ({}-{}, {} build{core}); release channel not published yet, so no update check",
            product.name,
            product.version,
            std::env::consts::OS,
            std::env::consts::ARCH,
            if RELEASE_BUILD {
                "release"
            } else {
                "development"
            }
        ),
    )
}

/// Runs every check against the workspace `ws`, then the embedding
/// program's own (`emb`).
pub async fn run(ws: &Path, online: bool, emb: &Embedding) -> Vec<Check> {
    let mut out = vec![version(emb.product())];
    let owner = declass_config::owner_config_path();
    let project = ws.join(".declass/config.toml");
    let cfg = match crate::load_config(ws, emb) {
        Ok(c) => {
            out.push(config_loaded(&c, &owner, &project));
            out.extend(policy_layer(&c, &owner, &project));
            Some(c)
        }
        Err(e) => {
            out.push(check("config", Status::Fail, e.to_string()).fix(format!(
                "edit {} or {}; `declass config list` shows every valid key (a project may only tighten)",
                owner.display(),
                project.display()
            )));
            None
        }
    };
    out.push(config_audit());
    match &cfg {
        Some(c) => {
            out.push(posture(c));
            out.push(approval(c));
            out.push(network_policy(c));
            out.push(command_network(c));
            out.push(detection_rules(declass_boundary::rules::imported()));
            out.push(language_servers(c));
            out.push(web_search(c, ws, online).await);
            out.extend(frontier(c, online).await);
            out.extend(local(c, online).await);
            out.extend(mcp_servers(c, ws, online).await);
            out.push(extensions(c, ws));
        }
        None => out.push(check(
            "endpoints",
            Status::Skip,
            "configuration did not load",
        )),
    }
    out.push(release_signers(&release_signers_path(), RELEASE_BUILD));
    out.push(sandbox());
    out.extend(git(ws));
    out.push(instructions(ws));
    out.push(disk(ws));
    out.push(audit(ws));
    if let Some(c) = &cfg {
        out.push(retention(ws, c));
    }
    let ctx = DoctorContext {
        workspace: ws,
        config: cfg.as_ref(),
        online,
    };
    for extra in emb.doctor_checks() {
        out.extend(extra.run(&ctx));
    }
    out
}

/// Configured MCP servers: stdio servers are started in the sandbox (with a
/// run's hidden paths). HTTP servers require a grant and `--online`.
/// Servers requesting unrestricted stdio networking never start.
async fn mcp_servers(c: &Config, ws: &Path, online: bool) -> Vec<Check> {
    if !matches!(c.bool("mcp.enabled"), Ok(true)) {
        return vec![check("mcp", Status::Skip, "disabled by mcp.enabled")];
    }
    let configured = crate::mcp::configured(c);
    if configured.is_empty() {
        return vec![check(
            "mcp",
            Status::Skip,
            "no MCP servers configured ([mcp.servers.<name>] in the owner config)",
        )];
    }
    let mut out = Vec::new();
    let mut start = Vec::new();
    for (name, s) in configured {
        if let Ok((server, true)) = &s
            && server.network
            && matches!(server.launch, declass_mcp::Launch::Command { .. })
        {
            out.push(check("mcp", Status::Warn,
                format!("server `{name}` (stdio): network = true is blocked by network.default; server not started"))
                .fix(format!("declass config set mcp.servers.{name}.network false")));
            continue;
        }
        // Credential stores every other process is denied.
        if let Ok((server, true)) = &s
            && !server.read_home_secrets.is_empty()
        {
            let reach = if server.network {
                "and has network, so it can send them anywhere"
            } else {
                "without network"
            };
            out.push(
                check(
                    "mcp",
                    Status::Warn,
                    format!(
                        "server `{name}` may read credential stores denied to every other process \
({}) {reach} (a risk the owner accepted)",
                        server.read_home_secrets.join(", ")
                    ),
                )
                .fix(format!(
                    "declass config set mcp.servers.{name}.read_home_secrets '[]' if it does not \
need them"
                )),
            );
        }
        match s {
            Err(e) => out.push(check("mcp", Status::Fail, format!("{e:#}")).fix(format!(
                "fix [mcp.servers.{name}] in the owner config (`declass config list`)"
            ))),
            Ok((_, false)) => out.push(check(
                "mcp",
                Status::Skip,
                format!("server `{name}`: disabled"),
            )),
            Ok((server, true)) if !online && crate::mcp::reaches_network(&server) => {
                out.push(check(
                    "mcp",
                    Status::Skip,
                    format!(
                        "server `{name}` ({}): not contacted offline; --online checks servers with network access",
                        server.transport_name()
                    ),
                ))
            }
            Ok((server, true)) => start.push(server),
        }
    }
    if start.is_empty() {
        return out;
    }
    let reports = match crate::mcp::inspect(c, ws, &start, None).await {
        Ok(r) => r,
        Err(e) => {
            out.push(check(
                "mcp",
                Status::Fail,
                format!("servers cannot start: {e}"),
            ));
            return out;
        }
    };
    for r in reports {
        out.push(match r.result {
            Ok(n) => check(
                "mcp",
                Status::Pass,
                format!("server `{}` ({}): started, {n} tool(s)", r.name, r.transport),
            ),
            Err(e) => check(
                "mcp",
                Status::Warn,
                format!("server `{}` ({}): did not start: {e}", r.name, r.transport),
            )
            .fix(format!(
                "check mcp.servers.{0}.command/args or url (`declass config list`); a stdio server runs \
in the command sandbox without network, and gets only the \
environment variables named in mcp.servers.{0}.env",
                r.name
            )),
        });
    }
    out
}

fn config_loaded(c: &Config, owner: &Path, project: &Path) -> Check {
    // A template setting counts once per configured instance.
    let count = |o| -> usize {
        REGISTRY
            .iter()
            .map(|s| {
                if declass_config::is_template(s.key) {
                    c.instances(s.key)
                        .iter()
                        .filter(|n| c.origin(&s.key.replace('*', n)) == Some(o))
                        .count()
                } else {
                    usize::from(c.origin(s.key) == Some(o))
                }
            })
            .sum()
    };
    let file = |p: &Path, n: usize| {
        if p.exists() {
            format!("{} ({n} set)", p.display())
        } else {
            format!("{} (none)", p.display())
        }
    };
    let detail = format!(
        "owner {}; project {}",
        file(owner, count(Origin::Owner)),
        file(project, count(Origin::Project))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(m) = std::fs::metadata(owner)
            && m.permissions().mode() & 0o077 != 0
        {
            return check(
                "config",
                Status::Warn,
                format!("{detail}; the owner config is readable by other users"),
            )
            .fix(format!("chmod 600 {}", owner.display()));
        }
    }
    check("config", Status::Pass, detail)
}

/// The policy layer of a program that embeds Declass, when the configuration
/// has one: which policy, how it was checked, and the owner or project values
/// it overrides (a warning: they do not apply).
fn policy_layer(c: &Config, owner: &Path, project: &Path) -> Option<Check> {
    let p = c.policy()?;
    let detail = format!(
        "{}: {} setting(s), {} required (sha256 {})",
        p.meta(),
        p.values().len(),
        p.required().len(),
        &p.meta().sha256[..p.meta().sha256.len().min(12)]
    );
    let overridden = c.policy_overrides();
    if overridden.is_empty() {
        return Some(check("policy", Status::Pass, detail));
    }
    Some(
        check(
            "policy",
            Status::Warn,
            format!(
                "{detail}; it overrides {} value(s) set in your or the project's config: {}",
                overridden.len(),
                overridden.join(", ")
            ),
        )
        .fix(format!(
            "remove them from {} or {} (`declass config list` shows each bound; changes past it are refused)",
            owner.display(),
            project.display()
        )),
    )
}

fn config_audit() -> Check {
    let path = config_audit_path();
    if !path.exists() {
        return check("config audit", Status::Pass, "no settings changes recorded");
    }
    match verify(&path) {
        Ok(Verification::Intact { records }) => check(
            "config audit",
            Status::Pass,
            format!("{records} change(s), chain intact ({})", path.display()),
        ),
        Ok(Verification::Broken { at_seq, reason }) => check(
            "config audit",
            Status::Fail,
            format!("chain broken at record {at_seq}: {reason}"),
        )
        .fix(format!(
            "{} was altered; review the owner config by hand (`declass config list`) before trusting it",
            path.display()
        )),
        Err(e) => check("config audit", Status::Fail, e.to_string())
            .fix(format!("check the permissions of {}", path.display())),
    }
}

/// Settings the owner or project moved against their privacy direction.
fn posture(c: &Config) -> Check {
    let loosened: Vec<String> = REGISTRY
        .iter()
        .filter(|s| s.direction != declass_config::Direction::Any)
        .filter(|s| c.origin(s.key) != Some(Origin::Default))
        .filter_map(|s| {
            let default = toml::from_str::<toml::Table>(&format!("v = {}", s.default))
                .ok()?
                .remove("v")?;
            let now = c.value(s.key).ok()?;
            declass_config::loosening(s, &default, now).map(|_| format!("{} = {now}", s.key))
        })
        .collect();
    if loosened.is_empty() {
        return check(
            "privacy policy",
            Status::Pass,
            "no setting is looser than its default",
        );
    }
    check(
        "privacy policy",
        Status::Warn,
        format!(
            "looser than the defaults (each change is in the config audit log): {}",
            loosened.join(", ")
        ),
    )
    .fix("review with `declass config list`; restore a default with `declass config set <key> <default>`")
}

/// Whether the operator approves risky actions (`oversight.approve`).
fn approval(c: &Config) -> Check {
    match c.str("oversight.approve").unwrap_or_default().as_str() {
        "off" => check(
            "approval",
            Status::Pass,
            "off: actions run without asking (set oversight.approve to risky or all to be asked at the terminal)",
        ),
        "risky" => check(
            "approval",
            Status::Pass,
            "risky: sensitive_data commands, edit_protected and writes outside source/test files wait for y/N; runs need a terminal",
        ),
        other => check(
            "approval",
            Status::Pass,
            format!("{other}: every command and write waits for y/N; runs need a terminal"),
        ),
    }
}

/// Show blocked model destinations even when offline checks cannot contact them.
fn network_policy(c: &Config) -> Check {
    use declass_network::Channel;
    let mut missing = Vec::new();
    for (channel, key) in [
        (Channel::Frontier, "frontier.base_url"),
        (Channel::Local, "local.base_url"),
    ] {
        if (channel == Channel::Frontier && c.str("clearance.required").is_ok_and(|s| s == "top"))
            || (channel == Channel::Local && !c.bool("local.enabled").unwrap_or_default())
        {
            continue;
        }
        let grants = c.list(channel.key()).unwrap_or_default();
        let mut urls = vec![c.str(key).unwrap_or_default()];
        if channel == Channel::Frontier && c.str("frontier.auth").is_ok_and(|s| s == "chatgpt") {
            urls.push(declass_provider::chatgpt::ISSUER.into());
        }
        for url in urls {
            if let Some(target) = declass_network::authority(&url)
                && !grants.iter().any(|s| s.eq_ignore_ascii_case(&target))
            {
                missing.push(format!("{target} in {}", channel.key()));
            }
        }
    }
    let detail = "deny by default, exact grants only, mandatory network-audit.jsonl";
    if missing.is_empty() {
        check("outbound policy", Status::Pass, detail)
    } else {
        check("outbound policy", Status::Warn, format!("{detail}. Missing grants for {}",missing.join(", ")))
            .fix("review `declass privacy` and grant only trusted host:port pairs with `declass config set network.<channel>.allow` and --confirm")
    }
}

/// Commands' network (`sandbox.network`, `sandbox.registries`).
fn command_network(c: &Config) -> Check {
    let mut result = match crate::egress::registries(c) {
        Ok(names) if names.is_empty() || c.str("clearance.required").is_ok_and(|s| s == "top") => {
            check(
                "command network",
                Status::Pass,
                "off: sandboxed commands have no network (package installs fail)",
            )
        }
        Ok(names) => check(
            "command network",
            Status::Pass,
            format!("only via the audited proxy to {}", names.join(", ")),
        ),
        Err(e) => check("command network", Status::Fail, e.to_string()),
    };
    if let Some(note) = c.notes.iter().find(|n| n.contains("sandbox.network")) {
        result.detail.push_str(&format!("; {note}"));
    }
    result
}

/// The imported detection rules: their version, how many are in use, and any
/// that did not compile or run without part of their definition (named here,
/// never dropped silently).
fn detection_rules(set: &declass_boundary::rules::RuleSet) -> Check {
    let version = declass_boundary::rules::notice_field("version").unwrap_or("of unknown version");
    let detail = format!(
        "gitleaks rule set {version}: {} rules in use with declass's own detectors",
        set.rules().len()
    );
    if set.failed().is_empty() && set.partial().is_empty() {
        return check("detection rules", Status::Pass, detail);
    }
    let list = |fs: &[declass_boundary::rules::Failure]| {
        fs.iter()
            .map(|f| format!("{} ({})", f.rule, f.reason))
            .collect::<Vec<_>>()
            .join("; ")
    };
    check(
        "detection rules",
        Status::Warn,
        format!(
            "{detail}; not compiled: {}; partly supported: {}",
            list(set.failed()),
            list(set.partial())
        ),
    )
    .fix("these rules find nothing (or more than they should); report it, or pin the previous set with tools/update-rules.sh")
}

/// Where the owner keeps the public keys trusted to sign releases.
pub fn release_signers_path() -> std::path::PathBuf {
    declass_config::owner_config_path().with_file_name("allowed_signers")
}

/// Whether this binary was built by `tools/release.sh`, which sets
/// `DECLASS_RELEASE_BUILD` at compile time. Any other build is a development
/// build.
pub const RELEASE_BUILD: bool = option_env!("DECLASS_RELEASE_BUILD").is_some();

/// Whether release verification material is present. A release build warns
/// without it; a development build only notes it (skip), since no release has
/// been published for it to verify.
fn release_signers(path: &Path, release_build: bool) -> Check {
    let (missing, dev_note) = if release_build {
        (Status::Warn, "")
    } else {
        (
            Status::Skip,
            " (development build: no release has been published, so none is needed yet)",
        )
    };
    let fix = format!(
        "save the published release signer line (`<identity> namespaces=\"declass-release\" <public key>`) to {}, then check a download with tools/verify-release.sh <release dir>",
        path.display()
    );
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let signers = text
                .lines()
                .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                .count();
            if signers == 0 {
                check(
                    "release keys",
                    missing,
                    format!("{} lists no signer{dev_note}", path.display()),
                )
                .fix(fix)
            } else {
                check(
                    "release keys",
                    Status::Pass,
                    format!(
                        "{signers} release signer(s) in {} (tools/verify-release.sh uses them)",
                        path.display()
                    ),
                )
            }
        }
        Err(_) => check(
            "release keys",
            missing,
            format!(
                "no release signing keys at {}: a downloaded release cannot be verified{dev_note}",
                path.display()
            ),
        )
        .fix(fix),
    }
}

/// Describe only the path. Listing and model calls have already checked
/// file permissions and contents via the same credential resolver.
fn saved_key_check(c: &Config, name: &'static str, role: &str) -> Check {
    match crate::credentials::saved_key_path(c, role) {
        Ok(path) => check(
            name,
            Status::Pass,
            format!("saved in {} (value not shown)", path.display()),
        ),
        Err(e) => check(name, Status::Fail, e.to_string()).fix("declass setup"),
    }
}

async fn frontier(c: &Config, online: bool) -> Vec<Check> {
    let url = c.str("frontier.base_url").unwrap_or_default();
    let model = c.str("frontier.model").unwrap_or_default();
    let dialect_name = c.str("frontier.dialect").unwrap_or_default();
    let dialect = Dialect::parse(&dialect_name).unwrap_or_default();
    let mut out = Vec::new();
    if url.is_empty() || model.is_empty() {
        return vec![
            check(
                "frontier",
                Status::Fail,
                "no cloud model is set up (Declass has no default)",
            )
            .fix("declass setup"),
        ];
    }
    let endpoint = match host_port(&url) {
        None => check(
            "frontier",
            Status::Fail,
            format!("cannot parse frontier.base_url {url}"),
        )
        .fix("declass config set frontier.base_url '\"https://...\"' --confirm"),
        Some((host, _)) if url.starts_with("http://") && !is_loopback_host(&host) => check(
            "frontier",
            Status::Fail,
            format!("{url} is plain HTTP: the API key and every request cross the network unencrypted"),
        )
        .fix("use the provider's https:// endpoint: declass config set frontier.base_url '\"https://...\"' --confirm"),
        Some(_) => check(
            "frontier",
            Status::Pass,
            format!("{url}, model {model}, dialect {}", dialect.as_str()),
        ),
    };
    out.push(endpoint);
    let plan = crate::chatgpt_plan(c).unwrap_or(false);
    let key_env = if plan {
        String::new()
    } else {
        c.str("frontier.api_key_env").unwrap_or_default()
    };
    let key = match if plan {
        Ok(None)
    } else {
        crate::credentials::listing_key(c, "frontier")
    } {
        Ok(key) => key,
        Err(e) => {
            out.push(check("frontier key", Status::Fail, e.to_string()).fix("declass setup"));
            return out;
        }
    };
    out.push(if plan {
        plan_sign_in(&url, dialect)
    } else if c.bool("frontier.api_key_saved").unwrap_or(false) {
        saved_key_check(c, "frontier key", "frontier")
    } else if key_env.is_empty() {
        check(
            "frontier key",
            Status::Warn,
            "frontier.api_key_env is empty: requests carry no credential",
        )
        .fix("declass config set frontier.api_key_env '\"<VARIABLE>\"'")
    } else if key.is_some() {
        check(
            "frontier key",
            Status::Pass,
            format!("{key_env} is set (value not shown)"),
        )
    } else {
        check(
            "frontier key",
            Status::Fail,
            format!("{key_env} is not set in this environment"),
        )
        .fix(format!(
            "export {key_env}=<your key> (Declass stores only the variable's name)"
        ))
    });
    if !online {
        out.push(check(
            "frontier model",
            Status::Skip,
            "not contacted offline (use --online)",
        ));
        out.push(check(
            "frontier cache",
            Status::Skip,
            "not checked offline (use --online)",
        ));
        out.push(vision_offline("frontier vision", c, "frontier.vision"));
        return out;
    }
    if plan {
        let (listing, reachable) = plan_models(&model).await;
        out.push(listing);
        out.push(if reachable {
            frontier_cache(c, &url, &model, dialect).await
        } else {
            check(
                "frontier cache",
                Status::Skip,
                "not checked: the ChatGPT plan could not be reached (see frontier model)",
            )
        });
        out.push(frontier_vision(c, &url, &model, dialect, reachable).await);
        return out;
    }
    let listed =
        backends::list_frontier_models(&url, dialect, key.as_deref(), ONLINE_TIMEOUT).await;
    // Only a model call can tell more when the endpoint answered but has no
    // listing; an unreachable endpoint or a refused key would fail it too.
    let reachable = match &listed {
        Ok(_) => true,
        Err(e) => e == "HTTP 404" || e == "HTTP 405",
    };
    out.push(match listed {
        Ok(listing) => {
            let ids = backends::model_ids(&listing);
            if ids.iter().any(|m| m == &model) {
                check(
                    "frontier model",
                    Status::Pass,
                    format!("reachable; {model} is listed"),
                )
            } else {
                check(
                    "frontier model",
                    Status::Warn,
                    format!(
                        "reachable, but {model} is not among the {} listed model(s)",
                        ids.len()
                    ),
                )
                .fix("check frontier.model against the provider's model names")
            }
        }
        Err(e) if e == "HTTP 404" || e == "HTTP 405" => check(
            "frontier model",
            Status::Warn,
            "reachable, but the endpoint offers no model listing; the model could not be confirmed",
        ),
        Err(e) if e == "HTTP 401" || e == "HTTP 403" => check(
            "frontier model",
            Status::Fail,
            format!("the provider rejected the key ({e})"),
        )
        .fix(format!("check the key in {key_env}")),
        Err(e) => check(
            "frontier model",
            Status::Fail,
            format!("cannot reach {url}: {e}"),
        )
        .fix("check the network and frontier.base_url"),
    });
    out.push(if key.is_none() && !key_env.is_empty() {
        check(
            "frontier cache",
            Status::Skip,
            format!("{key_env} is not set, so no request was sent"),
        )
    } else if !reachable {
        check(
            "frontier cache",
            Status::Skip,
            "not checked: the model listing failed (see frontier model)",
        )
    } else {
        frontier_cache(c, &url, &model, dialect).await
    });
    out.push(
        frontier_vision(
            c,
            &url,
            &model,
            dialect,
            reachable && !(key.is_none() && !key_env.is_empty()),
        )
        .await,
    );
    out
}

/// A frontier provider for online checks, with the configured credential.
fn online_frontier(
    c: &Config,
    url: &str,
    model: &str,
    dialect: Dialect,
) -> Result<ChatProvider, String> {
    let mut pc = ProviderConfig::new(url, model, Role::Frontier);
    pc.dialect = dialect;
    crate::frontier_credential(c, &mut pc).map_err(|e| format!("{e:#}"))?;
    ChatProvider::with_reqwest(online_limits(pc, Duration::from_secs(120))).map_err(|e| e.message)
}

async fn frontier_cache(c: &Config, url: &str, model: &str, dialect: Dialect) -> Check {
    match online_frontier(c, url, model, dialect) {
        Ok(p) => {
            let probe = declass_provider::probe::frontier_cache_probe_request();
            cache_check("frontier cache", &p, &probe).await
        }
        Err(e) => check("frontier cache", Status::Warn, e),
    }
}

async fn frontier_vision(
    c: &Config,
    url: &str,
    model: &str,
    dialect: Dialect,
    reachable: bool,
) -> Check {
    if !c.bool("frontier.vision").unwrap_or(false) {
        return check(
            "frontier vision",
            Status::Skip,
            "frontier.vision is false, so no image is sent to the frontier; not tested (a test \
costs two small requests: set it true to test it)",
        );
    }
    if !reachable {
        return check(
            "frontier vision",
            Status::Skip,
            "not tested: the frontier cannot be reached (see above)",
        );
    }
    match online_frontier(c, url, model, dialect) {
        Ok(p) => {
            vision_check(
                "frontier vision",
                "frontier.vision",
                true,
                &p,
                &Default::default(),
            )
            .await
        }
        Err(e) => check("frontier vision", Status::Warn, e),
    }
}

/// The ChatGPT plan sign-in, read offline (tokens are never shown).
fn plan_sign_in(url: &str, dialect: Dialect) -> Check {
    use declass_provider::chatgpt;
    if url != chatgpt::API_BASE || dialect != Dialect::Responses {
        return check(
            "frontier sign-in",
            Status::Fail,
            format!(
                "frontier.auth is \"chatgpt\", but the ChatGPT sign-in is sent only to {} with dialect responses",
                chatgpt::API_BASE
            ),
        )
        .fix("declass config preset chatgpt --confirm");
    }
    match crate::chatgpt_store().account() {
        Err(e) => check("frontier sign-in", Status::Fail, e.message)
            .fix("declass logout chatgpt --forget, then declass login chatgpt"),
        Ok(Some(a)) if a.signed_in() && a.plan_enabled() => check(
            "frontier sign-in",
            Status::Pass,
            format!(
                "ChatGPT plan as {} (tokens not shown; usage: {})",
                a.email.as_deref().unwrap_or(&a.subject),
                chatgpt::USAGE_URL
            ),
        ),
        Ok(Some(a)) if a.signed_in() => check(
            "frontier sign-in",
            Status::Fail,
            format!(
                "signed in as {}, but ChatGPT plan use isn't allowed for Declass",
                a.email.as_deref().unwrap_or(&a.subject)
            ),
        )
        .fix("declass login chatgpt (and allow plan use), or declass config preset openai --confirm for an API key"),
        Ok(_) => check(
            "frontier sign-in",
            Status::Fail,
            "frontier.auth is \"chatgpt\", but no ChatGPT plan is signed in",
        )
        .fix("declass login chatgpt"),
    }
}

/// Online: the signed-in account's model list (renewing the token if due).
async fn plan_models(model: &str) -> (Check, bool) {
    use declass_provider::chatgpt;
    use declass_provider::client::TokenSource as _;
    let session = chatgpt::PlanSession::new(crate::chatgpt_store(), chatgpt::Issuer::openai());
    let token = match session.token().await {
        Ok(t) => t,
        Err(e) => {
            let fixable = e.kind == declass_provider::ErrorKind::Auth;
            let c = check(
                "frontier model",
                Status::Fail,
                format!("ChatGPT plan: {}", e.message),
            );
            return (
                if fixable {
                    c.fix("declass login chatgpt")
                } else {
                    c.fix("check the network")
                },
                false,
            );
        }
    };
    match chatgpt::list_models(&token, chatgpt::API_BASE).await {
        Ok(models) if models.iter().any(|m| m.slug == model) => (
            check(
                "frontier model",
                Status::Pass,
                format!("ChatGPT plan reachable; {model} is offered"),
            ),
            true,
        ),
        Ok(models) => (
            check(
                "frontier model",
                Status::Warn,
                format!(
                    "ChatGPT plan reachable, but {model} is not among its {} model(s): {}",
                    models.len(),
                    models
                        .iter()
                        .map(|m| m.slug.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            )
            .fix("declass setup --provider chatgpt"),
            true,
        ),
        Err(e) => (
            check(
                "frontier model",
                Status::Fail,
                format!("ChatGPT plan: {}", e.message),
            )
            .fix("declass login chatgpt --status"),
            false,
        ),
    }
}

/// Offline: what the vision setting says (the model is tested with --online).
fn vision_offline(name: &'static str, c: &Config, key: &str) -> Check {
    let on = c.bool(key).unwrap_or(false);
    check(
        name,
        Status::Skip,
        format!(
            "{key} is {on}; not tested offline (--online shows the model two generated images)"
        ),
    )
}

/// Shows the model two generated one-colour images (nothing from the
/// workspace) and compares what it reads with the setting `key`.
async fn vision_check(
    name: &'static str,
    key: &str,
    claimed: bool,
    provider: &ChatProvider,
    extra: &serde_json::Map<String, serde_json::Value>,
) -> Check {
    let probe = match declass_provider::probe::vision_probe(provider, extra).await {
        Ok(p) => p,
        Err(e) => {
            return check(
                name,
                Status::Warn,
                format!("the image test request failed: {e}"),
            )
            .fix(format!(
                "a server that does not take image parts refuses the request: keep {key} false"
            ));
        }
    };
    let answers = probe
        .answers
        .iter()
        .map(|(want, got)| format!("{want} image: \"{got}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let detail = format!(
        "{answers}; {} input tokens for the first",
        probe.prompt_tokens
    );
    match (probe.reads_images, claimed) {
        (true, true) => check(name, Status::Pass, format!("reads images ({detail})")),
        (true, false) => check(
            name,
            Status::Warn,
            format!("the model reads images, but {key} is false ({detail})"),
        )
        .fix(format!("declass config set {key} true --confirm")),
        (false, true) => check(
            name,
            Status::Fail,
            format!(
                "{key} is true, but the model did not read the test images ({detail}): it would \
answer about images it never saw"
            ),
        )
        .fix(format!(
            "declass config set {key} false, or serve a vision-language model"
        )),
        (false, false) => check(
            name,
            Status::Pass,
            format!("does not read images, and {key} is false ({detail})"),
        ),
    }
}

/// Bounded retries for the doctor's two requests.
fn online_limits(mut pc: ProviderConfig, first_byte: Duration) -> ProviderConfig {
    pc.max_attempts = Some(2);
    pc.first_byte_timeout = first_byte;
    pc.idle_timeout = Duration::from_secs(60);
    pc
}

/// Sends the same built-in prompt twice (`probe`; nothing from the workspace)
/// and reports what the repeat read from the cache.
async fn cache_check(name: &'static str, provider: &ChatProvider, probe: &Request) -> Check {
    let r = match declass_provider::probe::cache_reuse_with(provider, probe).await {
        Ok(r) => r,
        Err(e) => {
            return check(
                name,
                Status::Warn,
                format!("the cache check request failed: {e}"),
            )
            .fix("check the model id and the key; `declass doctor --online` lists the models");
        }
    };
    let timing = format!(
        "cold {:.1} s, warm {:.1} s",
        r.first_seconds, r.second_seconds
    );
    if r.second_cached > 0 {
        check(
            name,
            Status::Pass,
            format!(
                "the repeated request read {} of {} input tokens from the cache ({timing})",
                r.second_cached, r.prompt_tokens
            ),
        )
    } else {
        let why = if r.unreported {
            "the server reported no usage"
        } else {
            "the repeated request reported no cached input tokens"
        };
        check(
            name,
            Status::Warn,
            format!(
                "{why} ({} input; {timing}): every turn may process the whole conversation again",
                r.prompt_tokens
            ),
        )
        .fix("use an endpoint and model with prompt caching (a local server may reuse the prefix without reporting it: compare the timings)")
    }
}

async fn local(c: &Config, online: bool) -> Vec<Check> {
    if !c.bool("local.enabled").unwrap_or(true) {
        // Nothing to contact; a setting that needs a local model is a conflict.
        return vec![if c.bool("sensitivity.local_pii_pass").unwrap_or(false) {
            check(
                "local model",
                Status::Fail,
                "off (local.enabled = false), but sensitivity.local_pii_pass needs one: hybrid runs are refused",
            )
            .fix("turn one of them off: declass config set sensitivity.local_pii_pass false")
        } else {
            check(
                "local model",
                Status::Pass,
                "off (local.enabled = false): hybrid runs show sensitive content as handles only; ask_local, edit_protected and top clearance are refused",
            )
        }];
    }
    let url = c.str("local.base_url").unwrap_or_default();
    let model = c.str("local.model").unwrap_or_default();
    let allowlist = c.list("local.allowlist").unwrap_or_default();
    let allow_plaintext = c.bool("local.allow_plaintext").unwrap_or(false);
    let unconfigured = c.origin("local.base_url") == Some(Origin::Default);
    let mut out = Vec::new();
    let trusted = match check_local_endpoint(&url, &allowlist, allow_plaintext) {
        _ if unconfigured => {
            out.push(
                check(
                    "local endpoint",
                    Status::Warn,
                    format!(
                        "not set up; `declass run` looks for a server on 127.0.0.1 port(s) {} and uses it for that run when it lists exactly one model",
                        crate::setup::bootstrap_ports()
                            .iter()
                            .map(u16::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                )
                .fix("declass setup   (or declass config preset <name> --model <id> --confirm)"),
            );
            true
        }
        Ok(Trust::Loopback) => {
            out.push(check(
                "local endpoint",
                Status::Pass,
                format!("{url} is loopback; model {model}"),
            ));
            true
        }
        Ok(Trust::AllowlistedTls) => {
            out.push(check(
                "local endpoint",
                Status::Pass,
                format!("{url} is allowlisted and uses TLS; model {model}"),
            ));
            true
        }
        Ok(Trust::AllowlistedPlaintext) => {
            out.push(
                check(
                    "local endpoint",
                    Status::Warn,
                    format!(
                        "{url} is a remote host over plain HTTP, allowed by local.allow_plaintext: sensitive content crosses the network unencrypted"
                    ),
                )
                .fix("serve it over TLS, or tunnel it to loopback (ssh -N -L), then declass config set local.allow_plaintext false"),
            );
            true
        }
        Err(e) => {
            let fix = if e.message.contains("allowlisted") {
                let hp = host_port(&url)
                    .map(|(h, p)| format!("{h}:{p}"))
                    .unwrap_or_default();
                format!(
                    "use a loopback endpoint (or an SSH tunnel to one), or allowlist the host: declass config set local.allowlist '[\"{hp}\"]' --confirm"
                )
            } else {
                "see the message above".to_owned()
            };
            out.push(check("local endpoint", Status::Fail, e.message).fix(fix));
            false
        }
    };
    let key_env = c.str("local.api_key_env").unwrap_or_default();
    let key = match crate::credentials::listing_key(c, "local") {
        Ok(key) => key,
        Err(e) => {
            out.push(check("local key", Status::Fail, e.to_string()).fix("declass setup"));
            return out;
        }
    };
    if c.bool("local.api_key_saved").unwrap_or(false) {
        out.push(saved_key_check(c, "local key", "local"));
    } else if !key_env.is_empty() && key.is_none() {
        out.push(
            check(
                "local key",
                Status::Fail,
                format!("local.api_key_env names {key_env}, which is not set"),
            )
            .fix(format!("export {key_env}=<server key>")),
        );
    }
    if !online {
        out.push(check(
            "local server",
            Status::Skip,
            "not contacted offline (use --online)",
        ));
        out.push(check(
            "local cache",
            Status::Skip,
            "not checked offline (use --online)",
        ));
        out.push(vision_offline("local vision", c, "local.vision"));
        return out;
    }
    if unconfigured {
        // The ports a run would look at (`DECLASS_LOCAL_PORTS` changes them).
        let discovery = crate::setup::discover_servers().await;
        let found = &discovery.servers;
        let names: Vec<String> = found
            .iter()
            .map(|s| {
                format!(
                    "{} at {} ({})",
                    s.backend.unwrap_or("OpenAI-compatible server"),
                    s.base_url,
                    if s.needs_key {
                        "needs an API key".to_owned()
                    } else {
                        s.models.join(", ")
                    }
                )
            })
            .collect();
        let idle = crate::setup::idle_hints(&discovery.idle);
        out.push(if found.is_empty() && !idle.is_empty() {
            check("local server", Status::Fail, idle.join(" "))
                .fix("start its server, then `declass setup`")
        } else if found.is_empty() {
            check(
                "local server",
                Status::Fail,
                "no local server answered on the loopback preset ports or the ports local runtimes listen on",
            )
            .fix("start one (Ollama, LM Studio, llama.cpp, vLLM, oMLX, mlx_lm.server), then `declass setup`")
        } else {
            check(
                "local server",
                Status::Warn,
                format!("found {}", names.join("; ")),
            )
            .fix("declass config preset <name> --model <id> --confirm")
        });
        return out;
    }
    if !trusted {
        out.push(check(
            "local server",
            Status::Skip,
            "the endpoint is refused, so it was not contacted",
        ));
        return out;
    }
    let endpoint = match declass_provider::endpoint::ApprovedEndpoint::new(
        &url,
        &Role::Local {
            allowlist: allowlist.clone(),
            allow_plaintext,
        },
    ) {
        Ok(endpoint) => endpoint,
        Err(error) => {
            out.push(check("local server", Status::Fail, error.message));
            return out;
        }
    };
    let listing = match backends::list_models(&endpoint, key.as_deref(), ONLINE_TIMEOUT).await {
        Ok(l) => l,
        Err(e) => {
            out.push(
                check(
                    "local server",
                    Status::Fail,
                    format!("cannot list models at {url}: {e}"),
                )
                .fix("start the server, or point Declass at it: declass config preset <name> --confirm"),
            );
            return out;
        }
    };
    let backend = backends::identify(&endpoint, &listing, key.as_deref(), ONLINE_TIMEOUT)
        .await
        .unwrap_or("OpenAI-compatible server");
    let ids = backends::model_ids(&listing);
    if !ids.iter().any(|m| m == &model) {
        out.push(
            check(
                "local server",
                Status::Fail,
                format!(
                    "{backend} at {url} does not list {model}; it lists: {}",
                    ids.join(", ")
                ),
            )
            .fix(format!(
                "declass config set local.model '\"{}\"'",
                ids.first().map_or("<id>", String::as_str)
            )),
        );
        return out;
    }
    out.push(check(
        "local server",
        Status::Pass,
        format!("{backend} at {url} lists {model}"),
    ));
    out.push(
        match declass_provider::probe::probe_context_window(&endpoint, &model, key.as_deref()).await {
            Some(n) if n >= MIN_LOCAL_CONTEXT => check(
                "local context",
                Status::Pass,
                format!("{n} tokens (needs {MIN_LOCAL_CONTEXT})"),
            ),
            Some(n) => check(
                "local context",
                Status::Warn,
                format!("{n} tokens: a reading chunk, its prompt and the answer need {MIN_LOCAL_CONTEXT}"),
            )
            .fix("serve the model with a larger context window (see the backend's context setting)"),
            None => check(
                "local context",
                Status::Warn,
                "the server does not report a context window",
            )
            .fix(format!("make sure it serves at least {MIN_LOCAL_CONTEXT} tokens")),
        },
    );
    let mut pc = ProviderConfig::new(
        &url,
        &model,
        Role::Local {
            allowlist,
            allow_plaintext,
        },
    );
    if let Err(e) = crate::local_credential(c, &mut pc, None) {
        out.push(check("local cache", Status::Fail, format!("{e:#}")));
        return out;
    }
    match ChatProvider::with_reqwest(online_limits(pc, Duration::from_secs(300))) {
        Ok(p) => {
            let probe = declass_provider::probe::cache_probe_request();
            out.push(cache_check("local cache", &p, &probe).await);
            // As the local roles call it: no visible thinking.
            let mut extra = serde_json::Map::new();
            extra.insert(
                "chat_template_kwargs".into(),
                serde_json::json!({"enable_thinking": false}),
            );
            let claimed = c.bool("local.vision").unwrap_or(false);
            out.push(vision_check("local vision", "local.vision", claimed, &p, &extra).await);
        }
        Err(e) => out.push(check("local cache", Status::Skip, e.message)),
    }
    out
}

/// Which language servers `code_nav` and `rename` would use (found on
/// `PATH` or configured); none is started.
fn language_servers(c: &Config) -> Check {
    const NAME: &str = "language servers";
    let s = match crate::lsp::settings(c) {
        Ok(s) => s,
        Err(e) => {
            return check(NAME, Status::Fail, format!("{e:#}")).fix(
                "correct lsp.servers in the owner config: [lsp.servers.<language>] with command, and args, \
                 extensions and env as needed",
            );
        }
    };
    if !s.enabled {
        return check(
            NAME,
            Status::Skip,
            "lsp.enabled is off: code_nav and rename are not offered",
        );
    }
    let path = std::env::var_os("PATH");
    let found = declass_lsp::servers::detect(&s, path.as_deref());
    let mut have = Vec::new();
    let mut missing = Vec::new();
    for spec in declass_lsp::servers::table(&s) {
        match found.iter().find(|d| d.spec.language == spec.language) {
            Some(d) => have.push(format!("{} ({})", spec.language, d.program.display())),
            None => {
                let names: Vec<&str> = spec.candidates.iter().map(|(c, _)| c.as_str()).collect();
                missing.push(format!("{} ({})", spec.language, names.join(" or ")));
            }
        }
    }
    if have.is_empty() {
        return check(
            NAME,
            Status::Skip,
            format!("none installed, so code_nav and rename are not offered; looked for {}", missing.join(", ")),
        )
        .fix("install a server for the project's language (for example rust-analyzer), or configure [lsp.servers.<language>]");
    }
    let mut detail = format!(
        "{}; started on first use, sandboxed without network",
        have.join(", ")
    );
    if !missing.is_empty() {
        detail.push_str(&format!("; not found: {}", missing.join(", ")));
    }
    check(NAME, Status::Pass, detail)
}

/// The search backend runs get (`web.search.backend`), who receives the
/// queries, and with `--online` whether the owner's SearXNG answers JSON (the
/// only backend queried: the others are third parties, some paid per search;
/// the native backend's sources are asked only by runs).
async fn web_search(c: &Config, ws: &Path, online: bool) -> Check {
    const NAME: &str = "web search";
    if c.list("network.web.allow").is_ok_and(|g| g.is_empty()) {
        return check(
            NAME,
            Status::Skip,
            "network.web.allow is empty: no web tools",
        );
    }
    match c.bool("web.enabled") {
        Ok(true) => {}
        Ok(false) => return check(NAME, Status::Skip, "web.enabled is off: no web tools"),
        Err(e) => return check(NAME, Status::Fail, e.to_string()),
    }
    let (base_url, key_env) = match (c.str("frontier.base_url"), c.str("frontier.api_key_env")) {
        (Ok(b), Ok(k)) => (b, k),
        (Err(e), _) | (_, Err(e)) => return check(NAME, Status::Fail, e.to_string()),
    };
    let frontier = crate::web::Frontier {
        base_url: &base_url,
        key_env: &key_env,
    };
    let choice = match crate::web::choose(c, Some(frontier), &|name| std::env::var(name).ok(), ws) {
        Ok(ch) => ch,
        Err(e) => {
            return check(NAME, Status::Fail, format!("{e:#}"))
                .fix("correct web.search.searxng_url (an http or https URL) or web.search.sources (`declass config list` names the sources)");
        }
    };
    if let Some(problem) = &choice.problem {
        return check(NAME, Status::Warn, choice.detail.clone()).fix(if problem.contains("$") {
            "export the key variable named above, or: declass config set web.search.backend '\"auto\"' --confirm"
        } else if problem.contains("web.search.sources") {
            "declass config set web.search.sources '[\"auto\"]' --confirm"
        } else {
            "declass config preset searxng --confirm, or: declass config set web.search.backend '\"auto\"' --confirm"
        });
    }
    let Some(backend) = choice.backend else {
        return check(NAME, Status::Skip, choice.detail);
    };
    if !matches!(backend, declass_web::Backend::Searxng { .. }) {
        return check(NAME, Status::Pass, choice.detail);
    }
    if !online {
        return check(
            NAME,
            Status::Pass,
            format!("{}; not contacted (--online asks it)", choice.detail),
        );
    }
    let web = declass_web::Web::new(declass_web::WebConfig {
        max_bytes: 5_000_000,
        timeout: ONLINE_TIMEOUT,
        allowlist: declass_web::guard::Allowlist::default(),
        search: Some(backend),
    });
    // A fixed query, no run: nothing to check it against.
    let guard =
        declass_boundary::view::Presenter::outbound_guard(&declass_boundary::view::PassThrough {
            max_bytes: 0,
        });
    match web.search(&guard, "declass", 3).await {
        Ok(r) => check(
            NAME,
            Status::Pass,
            format!("{}; answered a test query ({} results)", choice.detail, r.len()),
        ),
        Err(e) => check(NAME, Status::Warn, format!("{}; test query: {e}", choice.detail)).fix(
            "start it (`declass config preset searxng` prints the command) and enable the JSON format (search.formats: [html, json] in its settings.yml)",
        ),
    }
}

/// Skills and plugins against their pins (what `declass extensions verify`
/// checks), and what a run does about a difference.
fn extensions(c: &Config, ws: &Path) -> Check {
    use declass_integrity::Level;
    let mode = c.str("extensions.integrity").unwrap_or_default();
    let (checked, findings, _) = match crate::integrity::check_all(ws, Some(c), false) {
        Ok(found) => found,
        Err(e) => {
            return check(
                "extensions",
                Status::Warn,
                format!("skills and plugins could not be listed: {e:#}"),
            );
        }
    };
    let count = |level| findings.iter().filter(|f| f.level == level).count();
    let (errors, warnings) = (count(Level::Error), count(Level::Warning));
    let first = findings
        .iter()
        .find(|f| f.level >= Level::Warning)
        .map(|f| format!("; first: {} {}: {}", f.kind, f.id, f.message))
        .unwrap_or_default();
    if errors > 0 {
        let status = if mode == "enforce" {
            Status::Fail
        } else {
            Status::Warn
        };
        check(
            "extensions",
            status,
            format!(
                "{errors} skill(s), plugin(s) or lock file(s) differ from their pins or cannot be checked (extensions.integrity = {mode}){first}"
            ),
        )
        .fix(
            "declass extensions verify shows each one; after reviewing a change, pin it with declass extensions lock --update <id> (or --project for the repository's skills)",
        )
    } else if warnings > 0 {
        check(
            "extensions",
            Status::Warn,
            format!("{warnings} not pinned, or pinned but no longer installed{first}"),
        )
        .fix("declass extensions lock (your own), declass extensions lock --project (the repository's)")
    } else {
        check(
            "extensions",
            Status::Pass,
            format!(
                "{checked} skill(s) and plugin(s) checked against their pins (extensions.integrity = {mode})"
            ),
        )
    }
}

fn sandbox() -> Check {
    match declass_sandbox::detect() {
        Ok(kind) => check(
            "sandbox",
            Status::Pass,
            match kind {
                declass_sandbox::SandboxKind::Seatbelt => {
                    format!("Seatbelt ({})", declass_sandbox::SANDBOX_EXEC)
                }
                declass_sandbox::SandboxKind::Bubblewrap => {
                    format!("bubblewrap ({})", declass_sandbox::BWRAP)
                }
            },
        ),
        Err(e) => check("sandbox", Status::Fail, e.to_string()).fix(format!(
            "on Linux install bubblewrap so that {} exists and allow unprivileged user \
             namespaces (in a container: a seccomp profile that permits them); on macOS {} is \
             part of the system",
            declass_sandbox::BWRAP,
            declass_sandbox::SANDBOX_EXEC
        )),
    }
}

fn git(ws: &Path) -> Vec<Check> {
    match declass_git::Git::locate() {
        Ok(g) => {
            let mut out = vec![check("git", Status::Pass, g.binary().display().to_string())];
            // Declass works without a repository; what changes is said here.
            if !g.is_repository(ws) {
                out.push(check(
                    "workspace",
                    Status::Pass,
                    format!(
                        "{} is not a git repository: files are listed by a walk that honours \
                         .gitignore and .ignore, `diff` and /diff show the files declass wrote, and the \
                         git tools are not offered (git init adds them)",
                        ws.display()
                    ),
                ));
            }
            out
        }
        Err(e) => vec![
            check("git", Status::Fail, e.to_string())
                .fix("install git at /usr/bin/git, /opt/homebrew/bin/git or /usr/local/bin/git"),
        ],
    }
}

/// Instruction discovery diagnostics use the same names and override rule as the runtime.
fn instructions(ws: &Path) -> Check {
    use declass_agent::instructions::{self, FILES, MAX_BYTES, OVERRIDE, ROOT_FILES};
    let owner = declass_config::owner_instructions_path();
    let mut given = Vec::new();
    let mut problems = Vec::new();
    let mut sources = Vec::new();
    for (whose, directory, names) in [
        ("repository", ws, ROOT_FILES),
        ("owner", owner.parent().unwrap_or(ws), FILES),
    ] {
        let read = |name: &str| {
            if whose == "owner" {
                instructions::owner(&directory.join(name))
            } else {
                instructions::project_file(directory, Path::new(name))
            }
        };
        let mut overridden = read(OVERRIDE);
        for &name in names {
            let (name, result) = if name == "AGENTS.md" && overridden.is_some() {
                (OVERRIDE, overridden.take())
            } else {
                (name, read(name))
            };
            sources.push((whose, directory.join(name), result));
        }
    }
    for (whose, path, read) in sources {
        match read {
            None => {}
            Some(Ok(f)) if f.text.trim().is_empty() => {}
            Some(Ok(f)) => {
                given.push(format!("{whose} {} ({} bytes)", path.display(), f.bytes));
                if f.truncated {
                    problems.push(format!(
                        "{} is cut to its first {} KiB",
                        path.display(),
                        MAX_BYTES / 1024
                    ));
                }
            }
            Some(Err(e)) => problems.push(format!("{} cannot be loaded: {e}", path.display())),
        }
    }
    if given.is_empty() && problems.is_empty() {
        return check(
            "instructions",
            Status::Skip,
            "No instruction files found. Add AGENTS.md or DECLASS.md at the repository root. CLAUDE.md, GEMINI.md and .github/copilot-instructions.md are also recognized.",
        );
    }
    let mut detail = if given.is_empty() {
        "No instruction files loaded".to_owned()
    } else {
        format!(
            "Discovered for startup (privacy filters and context limits apply): {}. Nested directory rules are loaded before file access.",
            given.join("; ")
        )
    };
    if problems.is_empty() {
        return check("instructions", Status::Pass, detail);
    }
    detail.push_str(&format!("; {}", problems.join("; ")));
    check("instructions", Status::Warn, detail).fix(format!(
        "Use regular text files; keep each under {} KiB to avoid truncation",
        MAX_BYTES / 1024
    ))
}

fn disk(ws: &Path) -> Check {
    let free = match rustix::fs::statvfs(ws) {
        Ok(s) => s.f_bavail.saturating_mul(s.f_frsize),
        Err(e) => return check("disk", Status::Warn, format!("cannot read free space: {e}")),
    };
    let gib = free as f64 / (1u64 << 30) as f64;
    let detail = format!("{gib:.1} GiB free for run data under {}", ws.display());
    if free < DISK_FAIL {
        check("disk", Status::Fail, detail).fix("free space, or `declass purge` old runs")
    } else if free < DISK_WARN {
        check("disk", Status::Warn, detail).fix("free space, or `declass purge` old runs")
    } else {
        check("disk", Status::Pass, detail)
    }
}

/// Verifies the chain and anchor of the most recent run audit logs.
fn audit(ws: &Path) -> Check {
    let mut logs: Vec<(std::time::SystemTime, String)> =
        std::fs::read_dir(ws.join(".declass/audit"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let id = name.strip_suffix(".jsonl")?.to_owned();
                Some((e.metadata().and_then(|m| m.modified()).ok()?, id))
            })
            .collect();
    if logs.is_empty() {
        return check("audit", Status::Pass, "no runs in this workspace yet");
    }
    logs.sort_by_key(|l| std::cmp::Reverse(l.0));
    let (mut bad, mut unanchored, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    for (_, id) in logs.iter().take(RECENT_RUNS) {
        let path = ws.join(".declass/audit").join(format!("{id}.jsonl"));
        match verify(&path) {
            Ok(Verification::Intact { .. }) => {}
            Ok(Verification::Broken { at_seq, reason }) => {
                bad.push(format!("{id} (chain broken at {at_seq}: {reason})"));
                continue;
            }
            Err(e) => {
                bad.push(format!("{id} ({e})"));
                continue;
            }
        }
        match check_anchor(&path, &run_anchor(ws, id)) {
            Ok(AnchorCheck::Matches) => {}
            Ok(AnchorCheck::Extends { unanchored }) => {
                notes.push(format!("{id}: {unanchored} unanchored record(s)"))
            }
            Ok(AnchorCheck::Mismatch(reason)) => bad.push(format!("{id} ({reason})")),
            Ok(AnchorCheck::Missing) => unanchored.push(id.clone()),
            Err(e) => bad.push(format!("{id} ({e})")),
        }
    }
    let n = logs.len().min(RECENT_RUNS);
    if !bad.is_empty() {
        return check(
            "audit",
            Status::Fail,
            format!("altered since the run: {}", bad.join(", ")),
        )
        .fix("inspect with `declass audit verify <run>`; treat those runs' records as untrusted");
    }
    if !unanchored.is_empty() {
        return check(
            "audit",
            Status::Warn,
            format!(
                "no anchor for {} (a rewrite of those logs would go unnoticed)",
                unanchored.join(", ")
            ),
        )
        .fix("anchors live under the owner state directory; runs from before anchoring, or with another DECLASS_CONFIG_HOME, have none");
    }
    let mut detail = format!("{n} most recent run(s): chains intact, anchors match");
    if !notes.is_empty() {
        detail.push_str(&format!(" ({})", notes.join("; ")));
    }
    check("audit", Status::Pass, detail)
}

fn retention(ws: &Path, c: &Config) -> Check {
    let days = c.int("data.retention_days").unwrap_or(14).max(0) as u64;
    let old = match declass_agent::purge::try_candidates(
        ws,
        declass_agent::purge::Scope::OlderThan { days: days as i64 },
    ) {
        Ok(runs) => runs.len(),
        Err(_) => {
            return check(
                "run data",
                Status::Warn,
                "raw run retention could not be inspected",
            )
            .fix(
                "check access to .declass/runs; `declass audit retention` reports retention status",
            );
        }
    };
    if old == 0 {
        check(
            "run data",
            Status::Pass,
            format!("no raw run data older than {days} day(s)"),
        )
    } else {
        check(
            "run data",
            Status::Warn,
            format!("{old} run(s) keep raw data past data.retention_days ({days})"),
        )
        .fix("preview with `declass purge --dry-run`, then `declass purge`")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_diagnostics_recognize_standard_files_and_overrides() {
        let directory = tempfile::tempdir().unwrap();
        let ws = directory.path().canonicalize().unwrap();
        assert!(
            declass_agent::instructions::project_file(
                &ws,
                Path::new(".github/copilot-instructions.md")
            )
            .is_none()
        );
        std::fs::write(ws.join("AGENTS.md"), "generic conventions").unwrap();
        std::fs::write(ws.join("GEMINI.md"), "test conventions").unwrap();
        let plain = instructions(&ws);
        assert!(
            plain.detail.contains("AGENTS.md") && plain.detail.contains("GEMINI.md"),
            "{plain:?}"
        );
        std::fs::write(ws.join("AGENTS.override.md"), "override conventions").unwrap();
        let replaced = instructions(&ws);
        assert!(
            replaced.detail.contains("AGENTS.override.md"),
            "{replaced:?}"
        );
        assert!(
            !replaced
                .detail
                .contains(&format!("{} (", ws.join("AGENTS.md").display())),
            "{replaced:?}"
        );
    }

    #[test]
    fn a_policy_layer_explains_itself() {
        struct Text;
        impl declass_config::PolicySource for Text {
            fn load(
                &self,
            ) -> Result<Option<(String, declass_config::PolicyMeta)>, declass_config::PolicyError>
            {
                Ok(Some((
                    "[policy]\nname = \"acme\"\nrequired = [\"local.enabled\"]\n\
                     [local]\nenabled = true\n[limits]\nfrontier_requests = 120\n"
                        .into(),
                    declass_config::PolicyMeta::new("test", "not verified"),
                )))
            }
        }
        let d = tempfile::tempdir().unwrap();
        let (owner, project) = (d.path().join("owner.toml"), d.path().join("project.toml"));
        let none = Config::load(&owner, Some(&project)).unwrap();
        assert!(
            policy_layer(&none, &owner, &project).is_none(),
            "no line without one"
        );
        let c = Config::load_with(&owner, Some(&project), Some(&Text)).unwrap();
        let ok = policy_layer(&c, &owner, &project).unwrap();
        assert_eq!(ok.status, Status::Pass, "{ok:?}");
        assert!(ok.detail.starts_with("acme from test"), "{}", ok.detail);
        assert!(
            ok.detail.contains("2 setting(s), 1 required"),
            "{}",
            ok.detail
        );
        std::fs::write(&owner, "[limits]\nfrontier_requests = 540\n").unwrap();
        let c = Config::load_with(&owner, Some(&project), Some(&Text)).unwrap();
        let warn = policy_layer(&c, &owner, &project).unwrap();
        assert_eq!(warn.status, Status::Warn, "{warn:?}");
        assert!(
            warn.detail.contains("limits.frontier_requests"),
            "{}",
            warn.detail
        );
        // `declass config list` says how each key is bound.
        let line = crate::list_line(&c, "limits.frontier_requests", "help").unwrap();
        assert_eq!(
            line,
            "limits.frontier_requests = 120  (policy; the policy bounds it at 120; other layers may only lower it; help)"
        );
        let line = crate::list_line(&c, "local.enabled", "help").unwrap();
        assert!(
            line.contains("(policy; required by the policy at true;"),
            "{line}"
        );
        assert!(
            crate::list_line(&c, "local.model", "help")
                .unwrap()
                .ends_with("(default; help)")
        );
    }

    #[test]
    fn detection_rules_report_their_version_and_failures() {
        let ok = detection_rules(declass_boundary::rules::imported());
        assert_eq!(ok.status, Status::Pass, "{ok:?}");
        assert!(ok.detail.contains("rules in use"), "{}", ok.detail);
        let broken = declass_boundary::rules::RuleSet::compile(
            "[[rules]]\nid = \"bad\"\nregex = '''(a)\\1'''\nkeywords = [\"a\"]\n",
        );
        let warn = detection_rules(&broken);
        assert_eq!(warn.status, Status::Warn, "{warn:?}");
        assert!(
            warn.detail.contains("not compiled: bad ("),
            "{}",
            warn.detail
        );
    }

    #[test]
    fn release_keys_warn_only_in_a_release_build() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("allowed_signers");

        // A development build: no release exists, so missing keys are a note.
        let dev = release_signers(&path, false);
        assert_eq!(dev.status, Status::Skip, "{dev:?}");
        assert!(dev.detail.contains("development build"), "{}", dev.detail);
        assert_eq!(exit_code(&[dev]), 0);

        // A release build: a downloaded release cannot be verified without them.
        let release = release_signers(&path, true);
        assert_eq!(release.status, Status::Warn, "{release:?}");
        assert!(!release.detail.contains("development build"));
        assert!(release.fix.unwrap().contains("verify-release.sh"));

        std::fs::write(&path, "# no signer yet\n").unwrap();
        assert_eq!(release_signers(&path, false).status, Status::Skip);
        assert_eq!(release_signers(&path, true).status, Status::Warn);

        std::fs::write(
            &path,
            "release@declass namespaces=\"declass-release\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample\n",
        )
        .unwrap();
        for build in [false, true] {
            let keys = release_signers(&path, build);
            assert_eq!(keys.status, Status::Pass, "{keys:?}");
            assert!(keys.detail.starts_with("1 release signer"));
        }
    }

    #[test]
    fn worst_and_exit_code_track_the_most_severe_check() {
        assert_eq!(worst(&[]), Status::Pass);
        let skip = check("skip", Status::Skip, "n/a");
        let pass = check("pass", Status::Pass, "ok");
        let warn = check("warn", Status::Warn, "hmm");
        let fail = check("fail", Status::Fail, "bad");
        assert_eq!(worst(&[skip.clone(), pass.clone()]), Status::Pass);
        assert_eq!(exit_code(&[skip.clone(), pass.clone()]), 0);
        assert_eq!(worst(&[pass.clone(), warn.clone()]), Status::Warn);
        assert_eq!(exit_code(&[pass.clone(), warn.clone()]), 1);
        assert_eq!(worst(&[warn, fail.clone()]), Status::Fail);
        assert_eq!(exit_code(&[fail]), 2);
    }

    #[test]
    fn render_text_tags_every_status_and_lists_the_fix_lines() {
        let checks = vec![
            check("a", Status::Pass, "ok"),
            Check::new("b", Status::Warn, "hmm").fix("first\nsecond"),
            check("c", Status::Fail, "bad"),
            check("d", Status::Skip, "n/a"),
        ];
        let offline = render_text(&checks, false);
        assert!(offline.contains("offline: no network"), "{offline}");
        for tag in ["PASS", "WARN", "FAIL", "SKIP"] {
            assert!(offline.contains(tag), "{tag} missing from {offline}");
        }
        assert!(offline.contains("fix: first"), "{offline}");
        assert!(offline.contains("second"), "{offline}");
        assert!(offline.contains("result: fail"), "{offline}");
        let online = render_text(&checks, true);
        assert!(
            online.contains("online: contacted the configured servers"),
            "{online}"
        );
        assert!(!online.contains("offline: no network"), "{online}");
    }

    #[test]
    fn config_checks_report_permissions_and_defaults() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let owner = d.path().join("owner.toml");
        let project = d.path().join("project.toml");
        // Neither file exists yet.
        let c = Config::load(&owner, Some(&project)).unwrap();
        let none = config_loaded(&c, &owner, &project);
        assert_eq!(none.status, Status::Pass, "{none:?}");
        assert!(none.detail.contains("(none)"), "{}", none.detail);
        // A group- or world-readable owner config is a warning.
        std::fs::write(&owner, "").unwrap();
        std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o644)).unwrap();
        let loose = config_loaded(&c, &owner, &project);
        assert_eq!(loose.status, Status::Warn, "{loose:?}");
        assert!(
            loose.detail.contains("readable by other users"),
            "{}",
            loose.detail
        );
        assert!(loose.fix.unwrap().contains("chmod 600"));
        // Private again: a pass, now counting the file.
        std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tight = config_loaded(&c, &owner, &project);
        assert_eq!(tight.status, Status::Pass, "{tight:?}");
        assert!(tight.detail.contains("(0 set)"), "{}", tight.detail);
        // Defaults loosen nothing, and an unset vision key reports as off.
        let posture = posture(&c);
        assert_eq!(posture.status, Status::Pass, "{posture:?}");
        assert!(
            posture.detail.contains("no setting is looser"),
            "{}",
            posture.detail
        );
        let v = vision_offline("vision", &c, "frontier.vision");
        assert_eq!(v.status, Status::Skip, "{v:?}");
        assert!(
            v.detail.contains("frontier.vision is false"),
            "{}",
            v.detail
        );
    }

    #[test]
    fn approval_and_network_follow_the_configured_values() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let owner = d.path().join("owner.toml");
        let project = d.path().join("project.toml");
        let c = Config::load(&owner, Some(&project)).unwrap();
        // Whatever the defaults are, they answer with a pass.
        assert_eq!(approval(&c).status, Status::Pass);
        assert_eq!(command_network(&c).status, Status::Pass);

        std::fs::write(
            &owner,
            "[oversight]\napprove = \"off\"\n\n[sandbox]\nnetwork = \"all\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&owner, std::fs::Permissions::from_mode(0o600)).unwrap();
        let c = Config::load(&owner, Some(&project)).unwrap();
        let a = approval(&c);
        assert!(
            a.detail.starts_with("off: actions run without asking"),
            "{}",
            a.detail
        );
        let n = command_network(&c);
        assert!(
            n.detail
                .starts_with("off: sandboxed commands have no network"),
            "{}",
            n.detail
        );

        std::fs::write(
            &owner,
            "[oversight]\napprove = \"risky\"\n\n[sandbox]\nnetwork = \"off\"\n",
        )
        .unwrap();
        let c = Config::load(&owner, Some(&project)).unwrap();
        assert!(approval(&c).detail.starts_with("risky: sensitive_data"));
        assert!(
            command_network(&c)
                .detail
                .starts_with("off: sandboxed commands have no network")
        );
    }

    #[test]
    fn disk_audit_and_retention_read_the_workspace() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().join("ws");
        std::fs::create_dir(&ws).unwrap();
        // Free space is reported for any readable workspace.
        let free = disk(&ws);
        assert!(
            free.detail.contains("GiB free for run data"),
            "{}",
            free.detail
        );
        // A workspace that cannot be stat'd warns.
        let gone = disk(Path::new("/declass-no-such-directory"));
        assert_eq!(gone.status, Status::Warn, "{gone:?}");
        assert!(gone.detail.contains("cannot read free space"));

        // No runs yet.
        let a = audit(&ws);
        assert_eq!(a.status, Status::Pass, "{a:?}");
        assert!(
            a.detail.contains("no runs in this workspace yet"),
            "{}",
            a.detail
        );
        // An unreadable log fails the chain.
        std::fs::create_dir_all(ws.join(".declass/audit")).unwrap();
        std::fs::write(ws.join(".declass/audit/run-1.jsonl"), "not a record\n").unwrap();
        let bad = audit(&ws);
        assert_eq!(bad.status, Status::Fail, "{bad:?}");
        assert!(
            bad.detail.contains("altered since the run"),
            "{}",
            bad.detail
        );
        assert!(bad.fix.is_some());

        // Retention sees an empty run store, and a missing one cannot be inspected.
        std::fs::create_dir_all(ws.join(".declass/runs")).unwrap();
        let c = Config::load(&d.path().join("owner.toml"), None).unwrap();
        let r = retention(&ws, &c);
        assert_eq!(r.status, Status::Pass, "{r:?}");
        assert!(
            r.detail.contains("no raw run data older than 14 day(s)"),
            "{}",
            r.detail
        );
        // A workspace with no run store at all is equally quiet.
        let w = retention(Path::new("/declass-no-such-directory"), &c);
        assert_eq!(w.status, Status::Pass, "{w:?}");
    }

    #[test]
    fn sandbox_git_and_instructions_probe_the_environment() {
        let s = sandbox();
        match s.status {
            Status::Pass => assert!(
                s.detail.contains("Seatbelt") || s.detail.contains("bubblewrap"),
                "{}",
                s.detail
            ),
            Status::Fail => assert!(s.fix.is_some()),
            other => panic!("sandbox check came back {other:?}"),
        }
        let d = tempfile::tempdir().unwrap();
        let checks = git(d.path());
        assert!(!checks.is_empty());
        assert_eq!(checks[0].name.as_ref(), "git");
        // A plain folder is not a repository, and that is said.
        if checks.len() > 1 {
            assert_eq!(checks[1].name.as_ref(), "workspace");
            assert!(checks[1].detail.contains("is not a git repository"));
        }
        // Instructions in the workspace are discovered.
        std::fs::write(d.path().join("AGENTS.md"), "# Rules\nKeep it tidy.\n").unwrap();
        let i = instructions(d.path());
        assert_eq!(i.status, Status::Pass, "{i:?}");
        assert!(i.detail.contains("AGENTS.md"), "{}", i.detail);
        assert!(i.detail.contains("Discovered for startup"), "{}", i.detail);
    }

    #[test]
    fn version_render_json_and_plan_sign_in_describe_the_product() {
        let declass = version(&Product::default());
        assert_eq!(declass.status, Status::Pass);
        assert!(declass.detail.starts_with("declass "), "{}", declass.detail);
        assert!(
            !declass.detail.contains("Declass Core"),
            "{}",
            declass.detail
        );
        let acme = version(&Product::new("acme", "1.2.3"));
        assert!(acme.detail.starts_with("acme 1.2.3"), "{}", acme.detail);
        assert!(acme.detail.contains("Declass Core"), "{}", acme.detail);

        let checks = vec![check("a", Status::Pass, "ok")];
        let json = render_json(&checks, false, &Product::default());
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["online"], false);
        assert_eq!(v["result"], "pass");
        assert!(v.get("product").is_none());
        let json = render_json(&checks, true, &Product::new("acme", "1.2.3"));
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["product"], "acme");
        assert!(v["core_version"].is_string());

        // The ChatGPT sign-in refuses any other endpoint or dialect.
        let bad = plan_sign_in("https://example.invalid", Dialect::Responses);
        assert_eq!(bad.status, Status::Fail, "{bad:?}");
        assert!(bad.detail.contains("sent only to"), "{}", bad.detail);
        assert!(bad.fix.unwrap().contains("preset chatgpt"));
    }
}
