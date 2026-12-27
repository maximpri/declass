// SPDX-License-Identifier: GPL-3.0-or-later
//! Foreground/background repository scans with private, commit-labelled records.
use crate::{Embedding, Mode, RunLimits, checked_run_id, new_run_id};
use anyhow::{Result, ensure};
use declass_boundary::{
    audit::{AuditEvent, AuditHandle},
    engine::Engine,
    view::Presenter,
};
use serde_json::json;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Start a detached scan; inspect it with --status SCAN_ID.
    #[arg(long, conflicts_with = "status")]
    background: bool,
    /// Inspect an earlier scan's status and report location.
    #[arg(long)]
    status: Option<String>,
    /// Use rules and configured offline scanners without model opinions.
    #[arg(long)]
    rules_only: bool,
    /// Print the private report as JSON.
    #[arg(long)]
    json: bool,
    /// Exit 2 when rule-confirmed high-severity findings exist.
    #[arg(long)]
    fail_on_high: bool,
    /// Exit 2 for incomplete inventory, unsupported changes or incomplete analysis.
    #[arg(long)]
    fail_on_incomplete: bool,
    /// Print a JSON gate result without file names, source, findings or model prose.
    #[arg(long, conflicts_with_all = ["json", "background", "status", "worker"])]
    summary: bool,
    #[arg(long, hide = true, conflicts_with_all = ["background", "status"])]
    worker: Option<String>,
}

fn write(path: &Path, value: &serde_json::Value) -> Result<()> {
    declass_fs::private::write_private(path, &serde_json::to_vec_pretty(value)?)?;
    Ok(())
}

pub(crate) async fn run(ws: &Path, args: Args, emb: &Embedding) -> Result<i32> {
    if let Some(id) = &args.status {
        ensure!(id.starts_with("scan-"), "expected a scan id");
        let dir = ws.join(".declass/runs").join(checked_run_id(id)?);
        let bytes = declass_fs::read_file(&dir, Path::new("scan-status.json"), 1024 * 1024)?;
        let status: serde_json::Value = serde_json::from_slice(&bytes)?;
        println!("{}", serde_json::to_string_pretty(&status)?);
        return Ok(match status["state"].as_str() {
            Some("completed") if status["blocked"] == true => 2,
            Some("queued" | "running" | "completed") => 0,
            _ => 1,
        });
    }
    let id = args
        .worker
        .clone()
        .unwrap_or_else(|| format!("scan-{}", new_run_id()));
    ensure!(id.starts_with("scan-"), "expected a scan id");
    let dir = ws.join(".declass/runs").join(checked_run_id(&id)?);
    declass_fs::private::ensure_private_dir(&dir)?;
    let status_path = dir.join("scan-status.json");
    if args.background {
        write(&status_path, &json!({"id":id,"state":"queued"}))?;
        let log = dir.join("scan.log");
        declass_fs::private::write_private(&log, b"")?;
        let file = std::fs::OpenOptions::new().append(true).open(&log)?;
        let mut command = Command::new(std::env::current_exe()?);
        command
            .arg("--workspace")
            .arg(ws)
            .args(["scan", "--worker", &id]);
        if args.rules_only {
            command.arg("--rules-only");
        }
        if args.fail_on_high {
            command.arg("--fail-on-high");
        }
        if args.fail_on_incomplete {
            command.arg("--fail-on-incomplete");
        }
        command
            .stdin(Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(file);
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        match command.spawn() {
            Ok(child) => {
                if args.json {
                    println!("{}", json!({"id":id,"pid":child.id(),"state":"started"}));
                } else {
                    println!("started {id}; inspect with: declass scan --status {id}");
                }
                return Ok(0);
            }
            Err(e) => {
                write(
                    &status_path,
                    &json!({"id":id,"state":"failed","reason":"could not start scan worker"}),
                )?;
                return Err(e.into());
            }
        }
    }
    write(
        &status_path,
        &json!({"id":id,"state":"running","pid":std::process::id()}),
    )?;
    let result = scan(ws, &dir, &id, &args, emb).await;
    match result {
        Ok((reviewed, metadata)) => {
            write(&status_path, &metadata)?;
            if args.summary {
                println!("{}", metadata["gate"]);
            } else if args.json {
                let report = declass_fs::read_file(
                    &dir,
                    Path::new("security-review.json"),
                    2 * 1024 * 1024,
                )?;
                println!("{}", String::from_utf8(report)?);
            } else {
                println!(
                    "{}\nReport: {}",
                    reviewed.text,
                    dir.join("security-review.json").display()
                );
            }
            Ok(if reviewed.blocked { 2 } else { 0 })
        }
        Err(e) => {
            // Raw endpoint/tool errors may contain private text. Keep the scan
            // state and CLI error fixed, while preserving the diagnostic locally.
            declass_fs::private::write_private(
                &dir.join("diagnostic.txt"),
                e.to_string().as_bytes(),
            )?;
            write(
                &status_path,
                &json!({"id":id,"state":"failed","reason":"scan unavailable, interrupted, or workspace changed; inspect configuration and retry"}),
            )?;
            anyhow::bail!(
                "security scan did not complete; status: {}",
                status_path.display()
            )
        }
    }
}

async fn scan(
    ws: &Path,
    dir: &Path,
    id: &str,
    args: &Args,
    emb: &Embedding,
) -> Result<(declass_agent::review::Reviewed, serde_json::Value)> {
    let start = Instant::now();
    let cfg = crate::load_with_notes(ws, emb, !args.summary)?;
    let interrupted = Arc::new(AtomicBool::new(false));
    let signal = interrupted.clone();
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            signal.store(true, Ordering::SeqCst);
        }
    });
    let limits = RunLimits {
        deadline: tokio::time::Instant::now()
            + Duration::from_secs(cfg.int("limits.wall_clock_minutes")? as u64 * 60),
        interrupted: interrupted.clone(),
    };
    let audit = AuditHandle::new(crate::open_audit(ws, id, emb.hooks())?);
    audit.record(AuditEvent::RunStart {
        mode: "security-scan".into(),
        boundary: true,
    });
    crate::managed::record(&cfg, &audit)?;
    let local = if !args.rules_only && cfg.bool("local.enabled")? {
        let (provider, trust) = crate::local_provider(&cfg, None, Some(&limits))?;
        audit.record(trust);
        Some(declass_boundary::local::LocalReader::new(provider))
    } else {
        None
    };
    let engine = Engine::open_for_workspace(ws, dir, crate::policy(&cfg)?, local)?;
    let git = declass_git::Git::locate()?;
    let commit = || {
        git.run(ws, &["rev-parse", "--verify", "HEAD"], &[], None)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .map(|s| s.trim().to_owned())
    };
    let head = commit();
    let dirty = git
        .run(ws, &["diff", "--quiet", "HEAD", "--"], &[], None)
        .is_err()
        || git
            .run(
                ws,
                &["ls-files", "--others", "--exclude-standard", "-z"],
                &[],
                None,
            )
            .map_or(true, |s| {
                s.split(|b| *b == 0).filter(|b| !b.is_empty()).any(|p| {
                    std::str::from_utf8(p).map_or(true, |p| !declass_fs::is_reserved(Path::new(p)))
                })
            });
    engine.prime(
        ws,
        &git.list_files(ws).unwrap_or_default(),
        "Review repository security",
    );
    let lsp = if args.rules_only {
        None
    } else {
        crate::lsp::servers(&cfg, ws, dir, declass_sandbox::detect()?)?
    };
    let mut settings = crate::security_review::settings(&cfg, ws, lsp.clone())?;
    settings.enabled = true;
    settings.rules_only = args.rules_only;
    settings.block_high |= args.fail_on_high;
    settings.block_incomplete |= args.fail_on_incomplete;
    let block_high = settings.block_high;
    let block_incomplete = settings.block_incomplete;
    let mode = if cfg.str("clearance.required")? == "top" {
        Mode::TopClearance
    } else {
        Mode::Hybrid
    };
    if !args.rules_only {
        settings.second = crate::security_review::second(
            &cfg,
            mode,
            &cfg.str("frontier.base_url")?,
            &cfg.str("frontier.model")?,
            crate::frontier_dialect(&cfg)?,
            Some(&engine),
            &audit,
            &limits,
        )?;
    }
    let _second = settings.second.clone();
    let stopped =
        || interrupted.load(Ordering::SeqCst) || tokio::time::Instant::now() >= limits.deadline;
    let result =
        declass_agent::review::repository(ws, dir, settings, engine.as_ref(), &audit, stopped)
            .await;
    if let Some(lsp) = lsp {
        lsp.shutdown().await;
    }
    watcher.abort();
    let frontier_usage = engine.take_review_usage();
    let local_usage = engine.take_local_stats();
    // Keep metering even when a race or cancellation prevents a completed report.
    write(
        &dir.join("scan-usage.json"),
        &json!({"local":local_usage,"frontier":frontier_usage}),
    )?;
    let result = result.and_then(|reviewed| {
        if commit() == head {
            Ok(reviewed)
        } else {
            Err("repository revision changed during review".into())
        }
    });
    // Models cannot turn an incomplete/error review into a success.
    match &result {
        Ok(reviewed) => audit.record(AuditEvent::RunEnd {
            terminal: if reviewed.blocked {
                "blocked"
            } else {
                "completed"
            }
            .into(),
        }),
        Err(_) => {
            audit.record(AuditEvent::SecurityReviewAborted {
                reason: "repository scan did not complete or its captured revision changed".into(),
            });
            audit.record(AuditEvent::RunEnd {
                terminal: "failed".into(),
            });
        }
    }
    let reviewed = result.map_err(anyhow::Error::msg)?;
    let gate = json!({
        "schema_version":1, "kind":"declass_scan_gate", "scan_id":id,"rules_only":args.rules_only,
        "block_high":block_high, "block_incomplete":block_incomplete,
        "confirmed_high":reviewed.confirmed_high, "incomplete":reviewed.incomplete,
        "coverage_gaps":reviewed.coverage_gaps,"excluded_directories":reviewed.excluded_directories,
        "blocked":reviewed.blocked, "policy_sha256":cfg.policy().map(|p| &p.meta().sha256)
    });
    let metadata = json!({"id":id,"state":"completed","commit":head,"dirty":dirty,
        "blocked":reviewed.blocked,"gate":gate,
        "report":dir.join("security-review.json"),"seconds":start.elapsed().as_secs_f64(),
        "local":local_usage,"frontier":frontier_usage,"rules_only":args.rules_only});
    Ok((reviewed, metadata))
}
