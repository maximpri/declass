// SPDX-License-Identifier: GPL-3.0-or-later
//! Write journal: every file write is recorded as pending (with the previous
//! content saved) before publication and as applied after. Interrupted
//! writes, undo and subagent rollback use one preflight. Changed files and
//! unverified older writes require an explicit operator decision.

use declass_fs::host::{HostWait, persist};
use declass_fs::ops::{Image, PreparedWrite, image, restore_checked};
use declass_fs::{FsError, Precondition, WriteReceipt};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const MAX_FILE: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Version {
    sha256: String,
    mode: u32,
}

impl Version {
    fn of(image: &Image) -> Self {
        Self {
            sha256: declass_fs::sha256_hex(&image.bytes),
            mode: image.mode,
        }
    }
    fn valid(&self) -> bool {
        self.sha256.len() == 64
            && self.sha256.bytes().all(|b| b.is_ascii_hexdigit())
            && self.mode <= 0o7777
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Operation {
    n: u64,
    path: PathBuf,
    existed: bool,
    #[serde(default)]
    before: Option<Version>,
    #[serde(default)]
    after: Option<Version>,
}

/// One path in an undo batch. Restore the first before-image and require
/// the last result to still be present. Earlier formats lack this proof.
#[derive(Debug, Clone, Copy)]
struct Span {
    n: u64,
    last: u64,
    last_pending: bool,
}

/// A durable intent lets a failed rollback resume after restart. The turn
/// number distinguishes consecutive turns with the same file watermark.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Rollback {
    Turn { exchange: u64, from: u64 },
    Child { from: u64, to: u64 },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum Record {
    Pending(Operation),
    Applied {
        n: u64,
    },
    Aborted {
        n: u64,
    },
    Rollback {
        target: Rollback,
    },
    Choice {
        n: u64,
        decision: Decision,
        observed: Observation,
    },
    Reverted {
        n: u64,
        restored: bool,
    },
}

fn append(log: &Path, record: &Record) -> Result<(), FsError> {
    let line =
        serde_json::to_string(record).map_err(|e| FsError::io("serialize journal", log, e))?;
    declass_fs::private::append_line(log, &line)
}

#[derive(Default)]
struct Journal {
    next: u64,
    active: BTreeMap<u64, Operation>,
    pending: BTreeSet<u64>,
    target: Option<Rollback>,
    rollback: BTreeMap<u64, Span>,
    restored: Vec<PathBuf>,
    choices: BTreeMap<u64, (Decision, Observation)>,
}

impl Journal {
    fn inspect(log: &Path) -> Result<Self, FsError> {
        let lines = declass_fs::private::read_lines(log)?;
        Self::parse(log, lines.iter().map(String::as_str))
    }

    fn read(log: &Path) -> Result<Self, FsError> {
        let lines = declass_fs::private::read_lines_repairing(log)?;
        Self::parse(log, lines.iter().map(String::as_str))
    }

    fn parse<'a>(log: &Path, lines: impl Iterator<Item = &'a str>) -> Result<Self, FsError> {
        let mut j = Self::default();
        let mut count = 0;
        let mut highest = 0;
        for line in lines {
            count += 1;
            let invalid = || {
                FsError::io(
                    "read write journal",
                    log,
                    format!("invalid operation at line {count}"),
                )
            };
            let record = serde_json::from_str(line).map_err(|e| {
                FsError::io("read write journal", log, format!("line {count}: {e}"))
            })?;
            match record {
                Record::Pending(op) => {
                    if op.n <= highest
                        || op.n == u64::MAX
                        || op.path.as_os_str().is_empty()
                        || declass_fs::is_reserved(&op.path)
                        || op
                            .path
                            .components()
                            .any(|part| !matches!(part, std::path::Component::Normal(_)))
                        || op.before.as_ref().is_some_and(|v| !v.valid())
                        || op.after.as_ref().is_some_and(|v| !v.valid())
                        || (op.after.is_some() && op.existed != op.before.is_some())
                        || (op.after.is_none() && op.before.is_some())
                    {
                        return Err(invalid());
                    }
                    highest = op.n;
                    j.pending.insert(op.n);
                    j.active.insert(op.n, op);
                }
                Record::Applied { n } => {
                    if !j.pending.remove(&n) {
                        return Err(invalid());
                    }
                }
                Record::Aborted { n } => {
                    if !j.pending.remove(&n) {
                        return Err(invalid());
                    }
                    j.active.remove(&n);
                }
                Record::Rollback { target } => {
                    if !j.rollback.is_empty() {
                        return Err(invalid());
                    }
                    j.begin_rollback(target);
                }
                Record::Choice {
                    n,
                    decision,
                    observed,
                } => {
                    if !(j.pending.contains(&n) || j.rollback.contains_key(&n))
                        || observed
                            .current
                            .iter()
                            .chain(&observed.backup)
                            .any(|v| !v.valid())
                        || (observed.unreadable && decision == Decision::Restore)
                    {
                        return Err(invalid());
                    }
                    j.choices.insert(n, (decision, observed));
                }
                Record::Reverted { n, restored } => {
                    if let Some(span) = j.rollback.remove(&n) {
                        let path = j.active.get(&n).ok_or_else(invalid)?.path.clone();
                        j.active
                            .retain(|&i, op| i < n || i > span.last || op.path != path);
                        if restored {
                            j.restored.push(path);
                        }
                    } else if j.pending.remove(&n) {
                        j.active.remove(&n);
                    } else {
                        return Err(invalid());
                    }
                    j.choices.remove(&n);
                }
            }
        }
        // Old journals used the number of log lines for the next turn mark.
        j.next = count.max(highest) + 1;
        Ok(j)
    }

    fn begin_rollback(&mut self, target: Rollback) {
        self.target = Some(target);
        self.restored.clear();
        let (from, to) = match target {
            Rollback::Turn { from, .. } => (from, None),
            Rollback::Child { from, to } => (from, Some(to)),
        };
        let mut files: BTreeMap<&Path, Span> = BTreeMap::new();
        for (&n, op) in self.active.range(from..) {
            if to.is_some_and(|t| n >= t) {
                // Later writes by the parent take precedence.
                files.remove(op.path.as_path());
                continue;
            }
            let span = files.entry(&op.path).or_insert(Span {
                n,
                last: n,
                last_pending: false,
            });
            span.last = n;
            span.last_pending = self.pending.contains(&n);
        }
        // A final pending operation and an earlier applied write to the same
        // file share one restore, so preflight never authorizes two versions.
        self.pending
            .retain(|n| !files.contains_key(self.active[n].path.as_path()) || *n < from);
        self.rollback = files.into_values().map(|s| (s.n, s)).collect();
    }

    fn verified_chain(&self, span: Span) -> bool {
        let first = &self.active[&span.n];
        let mut after = &first.after;
        if after.is_none() {
            return false;
        }
        for (_, op) in self.active.range(span.n..=span.last).skip(1) {
            if op.path != first.path {
                continue;
            }
            if &op.before != after || op.after.is_none() {
                return false;
            }
            after = &op.after;
        }
        true
    }
}

pub struct WriteJournal {
    dir: PathBuf,
    next: u64,
    paths: Vec<PathBuf>,
    wait: Option<Arc<dyn HostWait>>,
    /// The only paths writes may go to (a sub-agent's); `None`: any.
    scope: Option<WriteScope>,
}

/// The workspace paths a journal may write: globs over `/`-separated
/// relative paths (see [`declass_boundary::policy::glob_match`]). Every tool
/// write goes through the journal, so a scope confines all of them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteScope {
    globs: Vec<String>,
}

impl WriteScope {
    /// Writes only to paths matching one of `globs`; no globs, no writes.
    pub fn only(globs: Vec<String>) -> Self {
        Self { globs }
    }

    pub fn allows(&self, rel: &Path) -> bool {
        let path = rel.to_string_lossy();
        self.globs
            .iter()
            .any(|g| declass_boundary::policy::glob_match(g, &path))
    }

    pub fn globs(&self) -> &[String] {
        &self.globs
    }
}

impl WriteJournal {
    pub fn open(run_dir: &Path) -> Result<Self, FsError> {
        Self::open_waiting(run_dir, None)
    }

    /// Opens the journal; each step of a write is retried in place while the
    /// disk is full and `wait` agrees (see `crate::host`).
    pub fn open_waiting(run_dir: &Path, wait: Option<Arc<dyn HostWait>>) -> Result<Self, FsError> {
        let dir = run_dir.join("writes");
        persist(wait.as_deref(), || {
            declass_fs::private::ensure_private_dir(&dir)
        })?;
        let next = persist(wait.as_deref(), || {
            Journal::read(&run_dir.join("writes.jsonl"))
        })?
        .next;
        Ok(Self {
            dir,
            next,
            paths: Vec::new(),
            wait,
            scope: None,
        })
    }

    /// Refuses every later write outside `scope` (before anything is saved or
    /// recorded).
    pub fn confine(&mut self, scope: WriteScope) {
        self.scope = Some(scope);
    }

    /// Takes up numbering after writes another journal on the same run made
    /// meanwhile (a sub-agent's), so record numbers stay unique.
    pub fn refresh(&mut self) -> Result<(), FsError> {
        let next = persist(self.wait.as_deref(), || Journal::read(&self.log()))?.next;
        self.next = self.next.max(next);
        Ok(())
    }

    fn log(&self) -> PathBuf {
        self.dir.with_file_name("writes.jsonl")
    }

    /// Writes `bytes` to `rel` under `workspace` with journal protection.
    ///
    /// Each step (saving the previous content, the pending record, the write,
    /// the applied record) is retried on its own while the disk is full, so a
    /// retry never leaves a second pending record for the same write.
    pub fn write(
        &mut self,
        workspace: &Path,
        rel: &Path,
        bytes: &[u8],
        pre: &Precondition,
    ) -> Result<WriteReceipt, FsError> {
        if let Some(scope) = &self.scope
            && !scope.allows(rel)
        {
            let allowed = if scope.globs.is_empty() {
                "none".to_owned()
            } else {
                scope.globs.join(", ")
            };
            return Err(FsError::Io {
                op: "write",
                path: rel.to_path_buf(),
                message: format!("outside the paths this sub-agent may write ({allowed})"),
                errno: None,
            });
        }
        if declass_fs::is_reserved(rel) {
            return Err(FsError::Reserved(rel.display().to_string()));
        }
        let wait = self.wait.clone();
        let wait = wait.as_deref();
        if bytes.len() as u64 > MAX_FILE {
            return Err(FsError::io(
                "journal write",
                rel,
                "file exceeds journal limit",
            ));
        }
        let mut staged = persist(wait, || {
            PreparedWrite::stage(workspace, rel, bytes, pre, 0o644, MAX_FILE)
        })?;
        let n = self.next;
        if n == u64::MAX {
            return Err(FsError::io(
                "journal write",
                rel,
                "operation number exhausted",
            ));
        }
        if let Some(b) = staged.before() {
            let saved = PathBuf::from(format!("{n}.before"));
            persist(wait, || {
                let pinned = declass_fs::pinned::PinnedParent::open(&self.dir, &saved, false)?;
                declass_fs::private::write_private_pinned(&pinned, &b.bytes)
            })?;
        }
        let pending = Record::Pending(Operation {
            n,
            path: rel.to_path_buf(),
            existed: staged.before().is_some(),
            before: staged.before().map(Version::of),
            after: Some(Version {
                sha256: declass_fs::sha256_hex(bytes),
                mode: staged.mode(),
            }),
        });
        let log = self.log();
        persist(wait, || append(&log, &pending))?;
        self.next += 1;
        if let Err(error) = persist(wait, || staged.publish()) {
            if !staged.published() {
                persist(wait, || append(&log, &Record::Aborted { n }))?;
            }
            return Err(error);
        }
        persist(wait, || append(&log, &Record::Applied { n }))?;
        if !self.paths.contains(&rel.to_path_buf()) {
            self.paths.push(rel.to_path_buf());
        }
        Ok(staged.receipt(bytes))
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        self.paths.clone()
    }

    /// The number the next write will be recorded under (a session marks
    /// where each operator turn begins with it, for undo).
    pub fn next_record(&self) -> u64 {
        self.next
    }

    /// Whether recovery would restore project files. Planning may inspect
    /// this state, but must not perform the rollback itself.
    pub(crate) fn has_pending(run_dir: &Path) -> Result<bool, FsError> {
        let j = Journal::inspect(&run_dir.join("writes.jsonl"))?;
        Ok(!j.pending.is_empty() || !j.rollback.is_empty())
    }

    /// Preflight the entire pending set. The caller holds the workspace lock.
    pub fn recover(run_dir: &Path, workspace: &Path) -> Result<Vec<PathBuf>, FsError> {
        let log = run_dir.join("writes.jsonl");
        let j = Journal::read(&log)?;
        let tasks = inspect(run_dir, workspace, &j)?;
        if let Some(task) = tasks.iter().find(|t| t.conflict.is_some()) {
            let run = run_dir.file_name().unwrap_or_default().to_string_lossy();
            return Err(FsError::io(
                "recover",
                &task.op.path,
                format!(
                    "conflict on operation {}. Run declass recover {run} to choose --keep-current or --restore",
                    task.op.n
                ),
            ));
        }
        let mut restored = Vec::new();
        for task in tasks {
            let op = task.op;
            if task.restore {
                let now = image(workspace, &op.path, MAX_FILE)?;
                if now.as_ref().map(Version::of) != task.observed.current {
                    return Err(FsError::io(
                        "recover",
                        &op.path,
                        "changed after preflight; retry recovery",
                    ));
                }
                let before = op.before_image(run_dir, now.as_ref())?;
                if before.as_ref().map(Version::of) != task.observed.backup {
                    return Err(FsError::io(
                        "recover",
                        &op.path,
                        "before-image changed after preflight",
                    ));
                }
                restore_checked(workspace, &op.path, now.as_ref(), before.as_ref())?;
                restored.push(op.path.clone());
            }
            append(
                &log,
                &Record::Reverted {
                    n: op.n,
                    restored: task.restore,
                },
            )?;
        }
        Ok(restored)
    }

    /// Return the complete receipt even when a conflict was resolved by a
    /// separate command, before this turn's transcript could be finalized.
    pub(crate) fn rollback(
        run_dir: &Path,
        workspace: &Path,
        target: Rollback,
    ) -> Result<Vec<PathBuf>, FsError> {
        let log = run_dir.join("writes.jsonl");
        let j = Journal::read(&log)?;
        let mut paths = if j.target == Some(target) {
            j.restored
        } else {
            if !j.rollback.is_empty() {
                return Err(FsError::io(
                    "undo",
                    log,
                    "finish the previous recovery first",
                ));
            }
            append(&log, &Record::Rollback { target })?;
            Vec::new()
        };
        paths.extend(Self::recover(run_dir, workspace)?);
        Ok(paths)
    }
}

/// One operation requiring an operator decision. No content or digests.
#[derive(Debug, Clone)]
pub struct Conflict {
    pub operation: u64,
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    KeepCurrent,
    Restore,
}

impl Operation {
    /// Legacy backups lack mode information. An explicit restore preserves
    /// the current mode or recreates an absent file with owner access only.
    fn before_image(&self, run_dir: &Path, now: Option<&Image>) -> Result<Option<Image>, FsError> {
        if !self.existed {
            return Ok(None);
        }
        let name = PathBuf::from(format!("writes/{}.before", self.n));
        let bytes = declass_fs::read_file(run_dir, &name, MAX_FILE)?;
        if self
            .before
            .as_ref()
            .is_some_and(|v| v.sha256 != declass_fs::sha256_hex(&bytes))
        {
            return Err(FsError::io("recover", name, "before-image digest mismatch"));
        }
        let mode = self
            .before
            .as_ref()
            .map_or_else(|| now.map_or(0o600, |i| i.mode), |v| v.mode)
            & 0o777;
        Ok(Some(Image { bytes, mode }))
    }
}

/// Preserve absence separately from failures to inspect a changed path.
/// A restore decision also binds to the selected backup, even on old logs.
#[derive(Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct Observation {
    unreadable: bool,
    current: Option<Version>,
    backup: Option<Version>,
}

struct Task<'a> {
    op: &'a Operation,
    observed: Observation,
    restore: bool,
    can_restore: bool,
    conflict: Option<String>,
}

/// A decision authorizes only the version inspected when it was made. A
/// concurrent change between decisions invalidates that earlier decision.
fn inspect<'a>(run_dir: &Path, workspace: &Path, j: &'a Journal) -> Result<Vec<Task<'a>>, FsError> {
    let mut tasks = Vec::new();
    for span in j
        .pending
        .iter()
        .map(|&n| Span {
            n,
            last: n,
            last_pending: true,
        })
        .chain(j.rollback.values().copied())
    {
        let op = &j.active[&span.n];
        let last = &j.active[&span.last];
        let mut task = Task {
            op,
            observed: Observation::default(),
            restore: false,
            can_restore: true,
            conflict: None,
        };
        let superseded = j
            .active
            .range((span.last + 1)..)
            .any(|(&i, later)| later.path == op.path && !j.pending.contains(&i));
        if superseded {
            tasks.push(task);
            continue;
        }
        let choice = j.choices.get(&span.n);
        let now = match image(workspace, &op.path, MAX_FILE) {
            Ok(now) => now,
            Err(e) if e.is_host_resource() => return Err(e),
            Err(_) => {
                task.can_restore = false;
                task.observed.unreadable = true;
                if !matches!(choice,Some((Decision::KeepCurrent,o)) if o.unreadable) {
                    task.conflict = Some(
                        "cannot safely read the current path. Only --keep-current is available"
                            .into(),
                    );
                }
                tasks.push(task);
                continue;
            }
        };
        task.observed.current = now.as_ref().map(Version::of);
        let choice = choice.filter(|(_, o)| !o.unreadable && o.current == task.observed.current);
        if !matches!(choice, Some((Decision::KeepCurrent, _))) {
            match op.before_image(run_dir, now.as_ref()) {
                Ok(before) if now == before => {}
                Err(e) if e.is_host_resource() => return Err(e),
                Err(_) => {
                    task.can_restore = false;
                    task.conflict = Some("before-image missing, unreadable or corrupt. Only --keep-current is available".into());
                }
                Ok(before) => {
                    task.observed.backup = before.as_ref().map(Version::of);
                    let authorized = matches!(choice,Some((Decision::Restore,o)) if o.backup == task.observed.backup);
                    let verified = j.verified_chain(span)
                        && (task.observed.current == last.after
                            || (span.last_pending && task.observed.current == last.before));
                    if authorized || verified {
                        task.restore = true;
                    } else {
                        task.conflict = Some(if op.after.is_none() || last.after.is_none() {
                            "legacy write has no verified result"
                        } else {
                            "content, existence or permissions changed during or after these writes"
                        }.into());
                    }
                }
            }
        }
        tasks.push(task);
    }
    Ok(tasks)
}

/// Unresolved files of pending writes, requested undo or child rollback.
/// As with recovery, the caller holds the workspace lock during inspection.
pub fn conflicts(run_dir: &Path, workspace: &Path) -> Result<Vec<Conflict>, FsError> {
    let journal = Journal::inspect(&run_dir.join("writes.jsonl"))?;
    Ok(inspect(run_dir, workspace, &journal)?
        .into_iter()
        .filter_map(|t| {
            t.conflict.map(|reason| Conflict {
                operation: t.op.n,
                path: t.op.path.clone(),
                reason,
            })
        })
        .collect())
}

/// Persist an explicit decision, then finish recovery if the entire set is
/// resolved. The caller holds the workspace lock and records the audit event.
pub fn resolve(
    run_dir: &Path,
    workspace: &Path,
    operation: u64,
    decision: Decision,
) -> Result<(), FsError> {
    let log = run_dir.join("writes.jsonl");
    let journal = Journal::read(&log)?;
    let task = inspect(run_dir, workspace, &journal)?
        .into_iter()
        .find(|t| t.conflict.is_some() && t.op.n == operation)
        .ok_or_else(|| {
            FsError::io(
                "resolve",
                log.clone(),
                "operation has no outstanding conflict",
            )
        })?;
    if decision == Decision::Restore && !task.can_restore {
        return Err(FsError::io(
            "resolve",
            &task.op.path,
            "cannot verify the restore. Only --keep-current is available",
        ));
    }
    append(
        &log,
        &Record::Choice {
            n: operation,
            decision,
            observed: task.observed,
        },
    )?;
    if conflicts(run_dir, workspace)?.is_empty() {
        WriteJournal::recover(run_dir, workspace)?;
    }
    Ok(())
}

/// A file the run wrote, as its journal records it (read-only view for the
/// run viewer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// Workspace-relative path.
    pub path: PathBuf,
    /// The content before the run's first write to it (`None`: the run
    /// created it). This file holds that content when `existed`.
    pub before: Option<PathBuf>,
    /// Journal number of the latest write to it (orders files by recency).
    pub last: u64,
}

/// The files `run_dir`'s journal records, in order of first write. Reads
/// only; a missing journal is an empty list.
pub fn written(run_dir: &Path) -> Vec<Written> {
    written_since(run_dir, 0)
}

/// The files written by records numbered `from` or later, each with its
/// content before the first of those writes (what undoing them restores).
pub fn written_since(run_dir: &Path, from: u64) -> Vec<Written> {
    written_between(run_dir, from, None)
}

/// [`written_since`], limited to records numbered below `to` when given.
pub fn written_between(run_dir: &Path, from: u64, to: Option<u64>) -> Vec<Written> {
    let log = run_dir.join("writes.jsonl");
    let Ok(j) = Journal::inspect(&log) else {
        return vec![];
    };
    let mut out: Vec<Written> = Vec::new();
    for Operation {
        n, path, existed, ..
    } in j.active.into_values()
    {
        if j.pending.contains(&n) {
            continue;
        }
        if n < from || to.is_some_and(|t| n >= t) {
            continue;
        }
        match out.iter_mut().find(|w| w.path == path) {
            Some(w) => w.last = n,
            None => out.push(Written {
                before: existed.then(|| run_dir.join(format!("writes/{n}.before"))),
                path,
                last: n,
            }),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interrupted_write_is_rolled_back() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d.path().join("run");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "original").unwrap();
        let mut j = WriteJournal::open(&run).unwrap();
        j.write(&ws, Path::new("a.txt"), b"first edit", &Precondition::Any)
            .unwrap();
        // Simulate a crash between "pending" and "applied": the file changed but no applied record.
        j.write(&ws, Path::new("a.txt"), b"half-written", &Precondition::Any)
            .unwrap();
        let log = std::fs::read_to_string(j.log()).unwrap();
        std::fs::write(
            j.log(),
            format!("{}\n", log.lines().take(3).collect::<Vec<_>>().join("\n")),
        )
        .unwrap();
        let restored = WriteJournal::recover(&run, &ws).unwrap();
        assert_eq!(restored, vec![PathBuf::from("a.txt")]);
        assert_eq!(
            std::fs::read_to_string(ws.join("a.txt")).unwrap(),
            "first edit"
        );
        assert!(
            WriteJournal::recover(&run, &ws).unwrap().is_empty(),
            "recovery is idempotent"
        );
    }

    #[test]
    fn a_confined_journal_writes_only_its_paths_and_numbers_stay_unique() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d.path().join("run");
        std::fs::create_dir_all(ws.join("src")).unwrap();
        std::fs::write(ws.join("a.txt"), "original").unwrap();
        let mut parent = WriteJournal::open(&run).unwrap();
        parent
            .write(&ws, Path::new("a.txt"), b"parent", &Precondition::Any)
            .unwrap();

        // A sub-agent's journal on the same run, confined to src/.
        let mut child = WriteJournal::open(&run).unwrap();
        let mark = child.next_record();
        child.confine(WriteScope::only(vec!["src/**".into()]));
        let refused = child
            .write(&ws, Path::new("a.txt"), b"child", &Precondition::Any)
            .unwrap_err();
        assert!(refused.to_string().contains("src/**"), "{refused}");
        assert_eq!(std::fs::read_to_string(ws.join("a.txt")).unwrap(), "parent");
        child
            .write(&ws, Path::new("src/x.rs"), b"fn x() {}", &Precondition::Any)
            .unwrap();
        let end = child.next_record();
        let mut none = WriteJournal::open(&run).unwrap();
        none.confine(WriteScope::default());
        assert!(
            none.write(&ws, Path::new("src/y.rs"), b"y", &Precondition::Any)
                .is_err()
        );

        // The parent takes up numbering after the child's records.
        parent.refresh().unwrap();
        parent
            .write(&ws, Path::new("a.txt"), b"again", &Precondition::Any)
            .unwrap();
        let text = std::fs::read_to_string(run.join("writes.jsonl")).unwrap();
        let mut pending: Vec<u64> = text
            .lines()
            .filter_map(|l| match serde_json::from_str::<Record>(l).ok()? {
                Record::Pending(op) => Some(op.n),
                _ => None,
            })
            .collect();
        let count = pending.len();
        pending.sort_unstable();
        pending.dedup();
        assert_eq!((count, pending.len()), (3, 3), "{text}");
        // The child's range holds its own write only.
        let theirs = written_between(&run, mark, Some(end));
        assert_eq!(theirs.len(), 1);
        assert_eq!(theirs[0].path, PathBuf::from("src/x.rs"));
    }

    #[test]
    fn written_lists_each_file_once_with_its_first_content() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d.path().join("run");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::write(ws.join("a.txt"), "original").unwrap();
        assert!(written(&run).is_empty());
        let mut j = WriteJournal::open(&run).unwrap();
        j.write(&ws, Path::new("a.txt"), b"one", &Precondition::Any)
            .unwrap();
        j.write(&ws, Path::new("new.txt"), b"x", &Precondition::Any)
            .unwrap();
        j.write(&ws, Path::new("a.txt"), b"two", &Precondition::Any)
            .unwrap();
        let w = written(&run);
        assert_eq!(w.len(), 2);
        assert_eq!(w[0].path, PathBuf::from("a.txt"));
        assert_eq!(
            std::fs::read_to_string(w[0].before.as_ref().unwrap()).unwrap(),
            "original"
        );
        assert_eq!(
            (w[1].path.as_path(), w[1].before.as_ref()),
            (Path::new("new.txt"), None)
        );
        assert!(w[0].last > w[1].last, "a.txt was written last");
    }

    #[test]
    fn stale_attempt_then_retry_preserves_committed_work() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let path = Path::new("a");
        std::fs::write(ws.join(path), b"initial").unwrap();
        let mut j = WriteJournal::open(&run).unwrap();
        assert!(
            j.write(&ws, path, b"stale", &Precondition::Sha256("stale".into()))
                .is_err()
        );
        j.write(&ws, path, b"new", &Precondition::Any).unwrap();
        assert!(WriteJournal::recover(&run, &ws).unwrap().is_empty());
        assert_eq!(std::fs::read(ws.join(path)).unwrap(), b"new");
    }

    #[test]
    fn manual_edit_survives_automatic_recovery() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        j.write(&ws, Path::new("a"), b"created", &Precondition::Absent)
            .unwrap();
        let log = j.log();
        let pending = std::fs::read_to_string(&log).unwrap();
        std::fs::write(&log, format!("{}\n", pending.lines().next().unwrap())).unwrap();
        std::fs::write(ws.join("a"), b"manual").unwrap();
        assert!(WriteJournal::recover(&run, &ws).is_err());
        assert_eq!(std::fs::read(ws.join("a")).unwrap(), b"manual");
    }

    #[test]
    fn undo_preflights_all_paths_and_invalidates_stale_choices() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        let mode = |path: &str, bits| {
            std::fs::set_permissions(ws.join(path), std::fs::Permissions::from_mode(bits)).unwrap()
        };
        std::fs::write(ws.join("script"), b"original").unwrap();
        mode("script", 0o755);
        for (file, bytes) in [
            ("safe", "created"),
            ("script", "edit"),
            ("manual", "created"),
            ("script", "final"),
        ] {
            j.write(&ws, Path::new(file), bytes.as_bytes(), &Precondition::Any)
                .unwrap();
        }
        mode("script", 0o600);
        std::fs::write(ws.join("manual"), b"operator").unwrap();
        let undo = Rollback::Turn {
            exchange: 2,
            from: 1,
        };
        let ids = || {
            conflicts(&run, &ws)
                .unwrap()
                .iter()
                .map(|c| c.operation)
                .collect::<Vec<_>>()
        };
        assert!(WriteJournal::rollback(&run, &ws, undo).is_err());
        assert_eq!(ids(), [2, 3]);
        resolve(&run, &ws, 2, Decision::Restore).unwrap();
        assert_eq!(ids(), [3]);
        assert!(ws.join("safe").exists());
        mode("script", 0o700);
        resolve(&run, &ws, 3, Decision::KeepCurrent).unwrap();
        assert_eq!(ids(), [2]);
        assert_eq!(std::fs::read(ws.join("script")).unwrap(), b"final");
        assert!(ws.join("safe").exists());
        resolve(&run, &ws, 2, Decision::Restore).unwrap();
        assert!(!ws.join("safe").exists());
        assert_eq!(std::fs::read(ws.join("manual")).unwrap(), b"operator");
        assert_eq!(std::fs::read(ws.join("script")).unwrap(), b"original");
        assert_eq!(
            std::fs::metadata(ws.join("script"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o755
        );
        assert!(written(&run).is_empty());
        assert!(WriteJournal::recover(&run, &ws).unwrap().is_empty());
        assert_eq!(
            WriteJournal::rollback(&run, &ws, undo).unwrap(),
            [PathBuf::from("safe"), PathBuf::from("script")]
        );
        assert!(
            WriteJournal::rollback(
                &run,
                &ws,
                Rollback::Turn {
                    exchange: 1,
                    from: 1
                }
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn damaged_backup_never_replaces_work_and_allows_keep_current() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        for n in [1, 2] {
            let name = format!("file{n}");
            std::fs::write(ws.join(&name), b"old").unwrap();
            j.write(&ws, Path::new(&name), b"new", &Precondition::Any)
                .unwrap();
        }
        std::fs::remove_file(run.join("writes/1.before")).unwrap();
        std::fs::write(run.join("writes/2.before"), b"damaged").unwrap();
        assert!(
            WriteJournal::rollback(
                &run,
                &ws,
                Rollback::Turn {
                    exchange: 1,
                    from: 1
                }
            )
            .is_err()
        );
        let listed = conflicts(&run, &ws).unwrap();
        assert_eq!(listed.len(), 2);
        for item in listed {
            assert!(item.reason.contains("--keep-current"));
            assert!(resolve(&run, &ws, item.operation, Decision::Restore).is_err());
            resolve(&run, &ws, item.operation, Decision::KeepCurrent).unwrap();
            assert_eq!(std::fs::read(ws.join(item.path)).unwrap(), b"new");
        }
        assert!(!WriteJournal::has_pending(&run).unwrap());
    }

    #[test]
    fn child_rollback_leaves_later_parent_edits_and_conflicts_on_manual_changes() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run1");
        let mut j = WriteJournal::open(&run).unwrap();
        for (name, content) in [("a", "child"), ("b", "child"), ("a", "parent")] {
            j.write(&ws, Path::new(name), content.as_bytes(), &Precondition::Any)
                .unwrap();
        }
        std::fs::write(ws.join("b"), b"operator").unwrap();
        let target = Rollback::Child { from: 1, to: 3 };
        let e = WriteJournal::rollback(&run, &ws, target).unwrap_err();
        assert!(e.to_string().contains("declass recover run1"), "{e}");
        assert_eq!(conflicts(&run, &ws).unwrap()[0].operation, 2);
        resolve(&run, &ws, 2, Decision::KeepCurrent).unwrap();
        assert!(
            WriteJournal::rollback(&run, &ws, target)
                .unwrap()
                .is_empty()
        );
        assert_eq!(std::fs::read(ws.join("a")).unwrap(), b"parent");
        assert_eq!(std::fs::read(ws.join("b")).unwrap(), b"operator");
    }

    #[test]
    fn mixed_applied_and_pending_writes_to_one_path_roll_back_together() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        for edit in ["one", "two"] {
            j.write(&ws, Path::new("new"), edit.as_bytes(), &Precondition::Any)
                .unwrap();
        }
        let log = std::fs::read_to_string(j.log()).unwrap();
        std::fs::write(
            j.log(),
            format!("{}\n", log.lines().take(3).collect::<Vec<_>>().join("\n")),
        )
        .unwrap();
        assert_eq!(
            WriteJournal::rollback(
                &run,
                &ws,
                Rollback::Turn {
                    exchange: 1,
                    from: 1
                }
            )
            .unwrap(),
            [PathBuf::from("new")]
        );
        assert!(!ws.join("new").exists());
        assert!(!WriteJournal::has_pending(&run).unwrap());
        assert!(written(&run).is_empty());
    }

    #[test]
    fn an_external_write_between_replacements_needs_review() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        j.write(&ws, Path::new("a"), b"one", &Precondition::Any)
            .unwrap();
        std::fs::write(ws.join("a"), b"manual").unwrap();
        j.write(&ws, Path::new("a"), b"two", &Precondition::Any)
            .unwrap();
        assert!(
            WriteJournal::rollback(
                &run,
                &ws,
                Rollback::Turn {
                    exchange: 1,
                    from: 1
                }
            )
            .is_err()
        );
        assert_eq!(std::fs::read(ws.join("a")).unwrap(), b"two");
        assert_eq!(conflicts(&run, &ws).unwrap().len(), 1);
    }

    #[test]
    fn legacy_inspection_is_read_only_and_malformed_history_fails_closed() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let j = WriteJournal::open(&run).unwrap();
        std::fs::write(ws.join("a"), b"manual").unwrap();
        let pending = r#"{"state":"pending","n":1,"path":"a","existed":false}"#;
        let log = format!("{pending}\npartial");
        std::fs::write(j.log(), &log).unwrap();
        assert_eq!(conflicts(&run, &ws).unwrap().len(), 1);
        assert_eq!(std::fs::read_to_string(j.log()).unwrap(), log);
        std::fs::write(j.log(), format!("{log}\n")).unwrap();
        assert!(WriteJournal::recover(&run, &ws).is_err());
        assert!(resolve(&run, &ws, 1, Decision::Restore).is_err());
        assert_eq!(std::fs::read(ws.join("a")).unwrap(), b"manual");
    }

    #[test]
    fn a_replaced_symlink_can_be_kept_but_never_followed() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap();
        let run = ws.join("run");
        let mut j = WriteJournal::open(&run).unwrap();
        j.write(&ws, Path::new("link"), b"one", &Precondition::Any)
            .unwrap();
        std::fs::write(ws.join("other"), b"operator").unwrap();
        std::fs::remove_file(ws.join("link")).unwrap();
        std::os::unix::fs::symlink(ws.join("other"), ws.join("link")).unwrap();
        let target = Rollback::Turn {
            exchange: 1,
            from: 1,
        };
        assert!(WriteJournal::rollback(&run, &ws, target).is_err());
        assert!(resolve(&run, &ws, 1, Decision::Restore).is_err());
        resolve(&run, &ws, 1, Decision::KeepCurrent).unwrap();
        assert!(ws.join("link").is_symlink());
        assert_eq!(std::fs::read(ws.join("other")).unwrap(), b"operator");
    }
}
