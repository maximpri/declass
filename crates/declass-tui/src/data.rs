// SPDX-License-Identifier: GPL-3.0-or-later
//! Data screen purge: the runs `declass purge` would delete, a confirmation that
//! lists them, and the deletion itself (the same selection and deletion as
//! the CLI). The workspace lock is held while deleting, so a run in progress
//! is never purged and none starts meanwhile. Audit logs are kept.

use declass_agent::purge::{self, Scope};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Line;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PurgePlan {
    pub scope: Scope,
    pub runs: Vec<String>,
}

impl PurgePlan {
    pub fn new(ws: &Path, scope: Scope) -> Self {
        Self {
            scope,
            runs: purge::candidates(ws, scope),
        }
    }

    fn describe(&self) -> String {
        match self.scope {
            Scope::All => "every run".into(),
            Scope::OlderThan { days } => {
                format!("runs older than data.retention_days ({days} days)")
            }
        }
    }
}

/// Deletes the planned runs under the workspace lock. Returns the status line.
pub fn execute(ws: &Path, plan: &PurgePlan) -> String {
    let _lock = match declass_fs::lock::WorkspaceLock::acquire(ws) {
        Ok(l) => l,
        Err(declass_fs::FsError::Locked) => {
            return "not purged: a run is in progress in this workspace; purge after it ends"
                .into();
        }
        Err(e) => return format!("not purged: {e}"),
    };
    let mut purged = 0;
    let mut failed = Vec::new();
    for id in &plan.runs {
        match purge::purge_run(ws, id) {
            Ok(()) => purged += 1,
            // Already gone (purged elsewhere) is not a failure.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => failed.push(format!("{id}: {e}")),
        }
    }
    if failed.is_empty() {
        format!("purged the raw data of {purged} run(s); audit logs kept")
    } else {
        format!("purged {purged} run(s); failed: {}", failed.join("; "))
    }
}

pub(crate) fn confirmation(plan: &PurgePlan) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::styled(
            format!(
                "Delete the raw data of {} run(s): {}.",
                plan.runs.len(),
                plan.describe()
            ),
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Line::from("Handles, transcripts, vault and write journal go; audit logs stay."),
        Line::from(""),
    ];
    for id in &plan.runs {
        lines.push(Line::from(format!("  {}", crate::term::safe(id))));
    }
    lines
}
