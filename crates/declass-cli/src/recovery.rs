// SPDX-License-Identifier: GPL-3.0-or-later
//! Operator-only resolution of interrupted edits. All callers hold the workspace lock.
use super::{AuditEvent, AuditHandle, Embedding, checked_run_id, open_audit};
use anyhow::{Context, Result, ensure};
use clap::Parser;
use declass_agent::Session;
use declass_agent::journal::{self, Decision};
use std::path::Path;

#[derive(clap::Args)]
pub(crate) struct Args {
    /// A session or one-shot run in this workspace.
    run_id: String,
    #[command(flatten)]
    choice: Choice,
}

#[derive(Parser)]
#[command(name = "/recover", no_binary_name = true)]
struct Choice {
    /// Leave the current file in place for this operation.
    #[arg(long, value_name = "OPERATION", conflicts_with = "restore")]
    keep_current: Option<u64>,
    /// Restore the saved contents, removing the file if the agent created it.
    #[arg(long, value_name = "OPERATION")]
    restore: Option<u64>,
}

impl Choice {
    fn decision(&self) -> Option<(u64, Decision)> {
        self.keep_current
            .map(|n| (n, Decision::KeepCurrent))
            .or_else(|| self.restore.map(|n| (n, Decision::Restore)))
    }
}

fn show(run: &Path, ws: &Path) -> Result<String> {
    let pending = journal::conflicts(run, ws)?;
    if pending.is_empty() {
        return Ok("No unresolved file conflicts.".into());
    }
    let mut lines = vec!["File conflicts (operation, path, reason):".to_owned()];
    for conflict in pending {
        lines.push(format!(
            "{}  {:?}  {}",
            conflict.operation, conflict.path, conflict.reason
        ));
    }
    lines.push("Choose --keep-current N or --restore N for each operation. Restoring a newly created file removes it. Changes wait for the last choice.".into());
    Ok(declass_tui::term::safe(&lines.join("\n")))
}

fn decide(
    run: &Path,
    ws: &Path,
    audit: &AuditHandle,
    operation: u64,
    decision: Decision,
) -> Result<String> {
    let restore = matches!(decision, Decision::Restore);
    journal::resolve(run, ws, operation, decision)?;
    audit
        .try_record(AuditEvent::RecoveryDecision { operation, restore })
        .context("decision applied to journal, but audit recording failed")?;
    Ok(format!(
        "Decision recorded for operation {operation}.\n{}",
        show(run, ws)?
    ))
}

pub(crate) fn run(ws: &Path, args: Args, emb: &Embedding) -> Result<i32> {
    let id = checked_run_id(&args.run_id)?;
    let _lock = declass_fs::lock::WorkspaceLock::acquire(ws)?;
    let run = ws.join(".declass/runs").join(id);
    for path in [ws.join(".declass/runs"), run.clone()] {
        ensure!(
            path.symlink_metadata()
                .context("run directory unavailable")?
                .is_dir(),
            "expected a run directory"
        );
    }
    match args.choice.decision() {
        Some((operation, decision)) => {
            ensure!(
                !Session::persisted_planning(&run).map_err(anyhow::Error::msg)?,
                "planning is read-only. Leave plan mode before resolving writes"
            );
            let audit = AuditHandle::new(open_audit(ws, id, emb.hooks())?);
            println!("{}", decide(&run, ws, &audit, operation, decision)?);
        }
        None => println!("{}", show(&run, ws)?),
    }
    Ok(0)
}

pub(crate) fn interactive(
    raw: &str,
    run: &Path,
    ws: &Path,
    planning: bool,
    audit: &AuditHandle,
) -> Result<String> {
    let choice = Choice::try_parse_from(raw.split_whitespace())?;
    match choice.decision() {
        None => show(run, ws),
        Some((operation, decision)) => {
            ensure!(
                !planning,
                "planning is read-only. Use /plan off before resolving writes"
            );
            let msg = decide(run, ws, audit, operation, decision)?;
            Ok(format!(
                "{msg}\nAfter resolving all conflicts, repeat the interrupted action. For an undo, repeat /undo."
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use declass_boundary::audit::{AuditLog, Line, read};

    #[test]
    fn only_an_explicit_decision_can_change_a_conflicted_file() {
        let t = tempfile::tempdir().unwrap();
        let ws = t.path().canonicalize().unwrap();
        let dir = ws.join(".declass/runs/test");
        std::fs::create_dir_all(dir.join("writes")).unwrap();
        let file = ws.join("notes");
        std::fs::write(&file, "operator").unwrap();
        std::fs::write(dir.join("writes/1.before"), "original").unwrap();
        std::fs::write(
            dir.join("writes.jsonl"),
            "{\"state\":\"pending\",\"n\":1,\"path\":\"notes\",\"existed\":true}\n",
        )
        .unwrap();
        let log = dir.join("test-log");
        let audit = AuditHandle::new(AuditLog::open(&log).unwrap());
        assert!(
            interactive("", &dir, &ws, false, &audit)
                .unwrap()
                .contains("notes")
        );
        assert!(interactive("--restore 1", &dir, &ws, true, &audit).is_err());
        assert!(interactive("--restore 1 --keep-current 1", &dir, &ws, false, &audit).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "operator");
        interactive("--keep-current 1", &dir, &ws, false, &audit).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "operator");
        assert!(
            matches!(&read(&log).unwrap()[..],[Line::Event(e)] if matches!(e.event, AuditEvent::RecoveryDecision {operation:1,restore:false}))
        );
    }
}
