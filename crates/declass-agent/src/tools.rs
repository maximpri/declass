// SPDX-License-Identifier: GPL-3.0-or-later
//! The frontier's tools. The set is fixed for a run and sent sorted by name,
//! so the request prefix never changes.

use crate::journal::WriteJournal;
use declass_boundary::audit::{AuditEvent, AuditHandle};
use declass_boundary::model::{Clock, ToolSpec};
use declass_boundary::view::{EditView, Presenter, Source};
use declass_fs::{FsError, Precondition};
use declass_git::Git;
use declass_sandbox::{SandboxKind, Spec};
use regex::Regex;
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

pub(crate) const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LIST: usize = 2000;
const MAX_MATCHES: usize = 200;

/// Everything a tool may touch.
pub struct Ctx<'a> {
    pub workspace: &'a Path,
    pub run_dir: &'a Path,
    pub sandbox: SandboxKind,
    pub git: &'a Git,
    pub presenter: &'a dyn Presenter,
    pub journal: &'a mut WriteJournal,
    pub command_timeout: Duration,
    /// The run's `sandbox.network` (see [`crate::egress`] for who gets it).
    pub network: &'a crate::egress::Network,
    pub checks: &'a [String],
    /// The run's audit log, for security events (sandbox denials, sensitive commands).
    pub audit: Option<&'a AuditHandle>,
    /// The run's interrupt flag: when it is raised, a running command's
    /// process tree is killed at once.
    pub interrupted: Option<&'a AtomicBool>,
    /// Host-side web access (`web_fetch`, `web_search`); `None` when off.
    pub web: Option<&'a declass_web::Web>,
    /// The run's git tools (`None`: not a git repository, none offered).
    pub git_tools: Option<&'a crate::git_tools::GitTools>,
    /// The run's language servers (`code_nav`, `rename`); `None` when off.
    pub lsp: Option<&'a declass_lsp::Lsp>,
}

impl Ctx<'_> {
    pub(crate) fn record(&self, event: AuditEvent) {
        if let Some(a) = self.audit {
            a.record(event);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Content for the tool result.
    Result(String),
    /// A tool error; the frontier sees the message and can adjust.
    Error(String),
    /// `finish` was called and every check passed.
    Finished { summary: String },
    /// `finish` was called but checks failed; their output is shown.
    ChecksFailed(String),
}

pub(crate) fn string_arg<'a>(args: &'a Map<String, Value>, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string argument `{key}`"))
}

pub(crate) fn fs_err(e: FsError) -> String {
    e.to_string()
}

/// The tool specifications (built-in plus the presenter's), sorted by name.
/// Built-in tools plus the presenter's; a presenter tool replaces a built-in of the same name.
pub fn specs_with(extra: Vec<ToolSpec>) -> Vec<ToolSpec> {
    let mut all = specs();
    all.retain(|s| !extra.iter().any(|e| e.name == s.name));
    all.extend(extra);
    all.sort_by(|a, b| a.name.cmp(&b.name));
    all
}

/// The built-in tool specifications, sorted by name.
pub fn specs() -> Vec<ToolSpec> {
    let t = |name: &str, description: &str, parameters: Value| ToolSpec {
        name: name.to_owned(),
        description: description.to_owned(),
        parameters,
    };
    let mut specs = vec![
        t(
            "read_file",
            "Read a text file. Lines are numbered. Use start_line/end_line (1-based, inclusive) for large files. \
An image (.png, .jpg, .jpeg, .gif, .webp) is returned as the image itself or, where images may not leave \
this machine, as a description by the local model.",
            json!({"type": "object", "properties": {
                "path": {"type": "string", "description": "Path relative to the repository root."},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1}
            }, "required": ["path"]}),
        ),
        t(
            "list_files",
            "List repository files (respecting .gitignore). Optionally restrict to a directory.",
            json!({"type": "object", "properties": {
                "dir": {"type": "string", "description": "Directory relative to the root; default is the whole repository."}
            }}),
        ),
        t(
            "search",
            "Search file contents with a regular expression. Returns path:line: text for each match. \
Sensitive files (data, logs, secrets) and protected source are not searched: read_file gives their structure \
(a handle for ask_local) or their interface.",
            json!({"type": "object", "properties": {
                "pattern": {"type": "string"},
                "dir": {"type": "string", "description": "Limit the search to this directory."}
            }, "required": ["pattern"]}),
        ),
        t(
            "diff",
            "Show your changes so far: the working tree compared with the starting commit (outside a git \
repository: the files you wrote, compared with their content before the run).",
            json!({"type": "object", "properties": {}}),
        ),
        t(
            "edit_file",
            "Edit one file by exact text replacement. Put `path` once at the top level; each item in \
`edits` contains only `old` and `new`. Use separate calls for different files. Each `old` must occur \
exactly once. Edits run in order and are applied together or not at all. In a sensitive file shown with \
placeholders (`.env`), `old` is matched against what read_file shows; other sensitive files are written whole.",
            json!({"type": "object", "properties": {
                "path": {"type": "string"},
                "edits": {"type": "array", "minItems": 1, "items": {"type": "object", "properties": {
                    "old": {"type": "string", "description": "Exact existing text, including indentation."},
                    "new": {"type": "string"}
                }, "required": ["old", "new"], "additionalProperties": false}}
            }, "required": ["path", "edits"]}),
        ),
        t(
            "write_file",
            "Create a file or replace its whole content.",
            json!({"type": "object", "properties": {
                "path": {"type": "string"},
                "content": {"type": "string"}
            }, "required": ["path", "content"]}),
        ),
        t(
            "run_command",
            &run_command_description(&crate::egress::Network::Off),
            json!({"type": "object", "properties": {
                "command": {"type": "string"},
                "timeout_seconds": {"type": "integer", "minimum": 1}
            }, "required": ["command"]}),
        ),
        t(
            "finish",
            "Declare the task complete. The host then runs the configured checks.",
            json!({"type": "object", "properties": {
                "summary": {"type": "string", "description": "What you changed and why."}
            }, "required": ["summary"]}),
        ),
    ];
    specs.sort_by(|a, b| a.name.cmp(&b.name));
    specs
}

mod command_guidance;

/// `run_command`'s description for a run with `network`.
pub(crate) fn run_command_description(network: &crate::egress::Network) -> String {
    command_guidance::description(network)
}

/// Check again after synchronous local validation, before any side effect.
pub(crate) fn require_time() -> Result<(), String> {
    if Clock::current().is_some_and(|clock| clock.stopped()) {
        return Err("tool stopped before execution".into());
    }
    Ok(())
}

pub async fn dispatch(ctx: &mut Ctx<'_>, name: &str, args: &Map<String, Value>) -> Outcome {
    let work = Box::pin(dispatch_inner(ctx, name, args));
    // Commands must observe cancellation themselves to kill and reap their
    // process group. All other async tools can stop waiting immediately.
    if matches!(name, "run_command" | "finish" | "edit_protected") {
        work.await
    } else {
        Clock::bounded(work)
            .await
            .unwrap_or_else(|| Outcome::Error("tool stopped".into()))
    }
}

async fn dispatch_inner(ctx: &mut Ctx<'_>, name: &str, args: &Map<String, Value>) -> Outcome {
    let result = match name {
        "read_file" => read_file(ctx, args),
        "list_files" => list_files(ctx, args),
        "search" => search(ctx, args),
        "diff" => diff(ctx),
        "edit_file" | "write_file" => {
            let written = if name == "edit_file" {
                edit_file(ctx, args)
            } else {
                write_file(ctx, args)
            };
            match written {
                Ok(text) => Ok(crate::code_nav::with_diagnostics(ctx, args, text).await),
                Err(e) => Err(e),
            }
        }
        "run_command" => run_command(ctx, args).await,
        "finish" => return finish(ctx, args).await,
        "edit_protected" => crate::protected::edit_protected(ctx, args).await,
        "code_nav" if ctx.lsp.is_some() => crate::code_nav::code_nav(ctx, args).await,
        "rename" if ctx.lsp.is_some() => crate::code_nav::rename(ctx, args).await,
        crate::web::FETCH | crate::web::SEARCH if ctx.web.is_some() => {
            match crate::web::call(ctx, name, args).await {
                Some(r) => r,
                None => Err(format!("unknown tool `{name}`")),
            }
        }
        git if crate::git_tools::NAMES.contains(&git) => crate::git_tools::dispatch(ctx, git, args),
        other => match ctx.presenter.call_tool(other, args) {
            Some(r) => r,
            None => Err(format!("unknown tool `{other}`")),
        },
    };
    // What the presenter decided while the tool ran (a probe of a value,
    // a short sensitive output, a sample) goes to the audit log.
    for event in ctx.presenter.take_events() {
        ctx.record(event);
    }
    match result {
        Ok(text) => Outcome::Result(text),
        Err(e) => Outcome::Error(e),
    }
}

fn read_file(ctx: &Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let raw = string_arg(args, "path")?;
    // Spelled as on disk: the checks below must name what the open reads.
    let rel = declass_fs::resolve_relative(ctx.workspace, raw).map_err(fs_err)?;
    // `.declass` (raw handles, the vault, transcripts) and `.git` (committed
    // copies) are run state, never workspace content.
    if declass_fs::is_reserved(&rel) || !ctx.presenter.path_visible(&rel) {
        return Err(format!("{raw} is not available"));
    }
    let bytes = declass_fs::read_file(ctx.workspace, &rel, MAX_READ_BYTES).map_err(fs_err)?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len();
    let start = args
        .get("start_line")
        .and_then(Value::as_u64)
        .unwrap_or(1)
        .max(1) as usize;
    let end = args
        .get("end_line")
        .and_then(Value::as_u64)
        .map_or(total, |e| (e as usize).min(total));
    if start > end.max(1) && total > 0 {
        return Err(format!(
            "line range {start}-{end} is outside the file ({total} lines)"
        ));
    }
    let width = end.to_string().len();
    let mut numbered = String::new();
    for (i, line) in lines.iter().enumerate().take(end).skip(start - 1) {
        numbered.push_str(&format!("{:>width$}  {line}\n", i + 1));
    }
    let header = format!(
        "{} (lines {}-{} of {total})\n",
        rel.display(),
        start.min(total.max(1)),
        end
    );
    let body = ctx.presenter.present(
        &Source::File {
            path: rel,
            ranged: args.contains_key("start_line") || args.contains_key("end_line"),
        },
        numbered.as_bytes(),
    );
    Ok(format!("{header}{body}"))
}

fn visible_files(ctx: &Ctx<'_>, dir: Option<&str>) -> Result<Vec<String>, String> {
    let prefix = match dir {
        Some(d) if !d.trim().is_empty() && d.trim() != "." => {
            let rel = declass_fs::resolve_relative(ctx.workspace, d).map_err(fs_err)?;
            Some(format!("{}/", rel.display()))
        }
        _ => None,
    };
    let files = ctx
        .git
        .list_files(ctx.workspace)
        .map_err(|e| e.to_string())?;
    Ok(files
        .into_iter()
        .filter(|f| prefix.as_ref().is_none_or(|p| f.starts_with(p.as_str())))
        .filter(|f| ctx.presenter.path_visible(Path::new(f)))
        .collect())
}

fn list_files(ctx: &Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let files = visible_files(ctx, args.get("dir").and_then(Value::as_str))?;
    let total = files.len();
    let mut out: String = files
        .iter()
        .take(MAX_LIST)
        .map(|f| format!("{f}\n"))
        .collect();
    if total > MAX_LIST {
        out.push_str(&format!(
            "[{} more files not shown; narrow with `dir`]\n",
            total - MAX_LIST
        ));
    }
    Ok(ctx.presenter.present(&Source::FileList, out.as_bytes()))
}

fn search(ctx: &Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let pattern = string_arg(args, "pattern")?;
    let re = Regex::new(pattern).map_err(|e| format!("invalid regular expression: {e}"))?;
    let mut out = String::new();
    let mut count = 0;
    for f in visible_files(ctx, args.get("dir").and_then(Value::as_str))? {
        // Sensitive files and protected source are not searched: which of
        // their lines a pattern the frontier chose matches (or how many do)
        // reads them one guess at a time, with no budget and no audit.
        let path = Path::new(&f);
        if ctx.presenter.path_sensitive(path) || ctx.presenter.protection(path).is_some() {
            continue;
        }
        let Ok(bytes) = declass_fs::read_file(ctx.workspace, Path::new(&f), MAX_READ_BYTES) else {
            continue;
        };
        if bytes.contains(&0) {
            continue;
        }
        for (i, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            if re.is_match(line) {
                count += 1;
                if count <= MAX_MATCHES {
                    let shown: String = line.chars().take(300).collect();
                    out.push_str(&format!("{f}:{}: {shown}\n", i + 1));
                }
            }
        }
    }
    if count == 0 {
        return Ok("no matches".to_owned());
    }
    if count > MAX_MATCHES {
        out.push_str(&format!(
            "[{} more matches not shown]\n",
            count - MAX_MATCHES
        ));
    }
    Ok(ctx.presenter.present(
        &Source::Search {
            pattern: pattern.to_owned(),
        },
        out.as_bytes(),
    ))
}

fn diff(ctx: &Ctx<'_>) -> Result<String, String> {
    if !ctx.git.is_repository(ctx.workspace) {
        return Ok(written_diff(ctx));
    }
    // Sensitive files are named, never diffed for the frontier.
    let (sensitive, files): (Vec<String>, Vec<String>) = ctx
        .git
        .list_files(ctx.workspace)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|f| ctx.presenter.path_visible(Path::new(f)))
        .partition(|f| ctx.presenter.path_sensitive(Path::new(f)));
    // Against the run's base: its own commits (git_commit) stay in the diff.
    let base = crate::git_tools::diff_base(ctx);
    let mut text = ctx
        .git
        .diff_paths_from(ctx.workspace, &base, &files)
        .map_err(|e| e.to_string())?;
    let changed_sensitive = changed_names(ctx, &base, &sensitive);
    if !changed_sensitive.is_empty() {
        text.push_str(&format!(
            "\nChanged sensitive files (content held locally): {}\n",
            changed_sensitive.join(", ")
        ));
    }
    let untracked = ctx
        .git
        .run(
            ctx.workspace,
            &["ls-files", "--others", "--exclude-standard"],
            &[],
            None,
        )
        .map(|o| String::from_utf8_lossy(&o).into_owned())
        .unwrap_or_default();
    let new_files: Vec<&str> = untracked
        .lines()
        .filter(|f| {
            !declass_fs::is_reserved(Path::new(f)) && ctx.presenter.path_visible(Path::new(f))
        })
        .collect();
    if !new_files.is_empty() {
        text.push_str(&format!("\nNew files: {}\n", new_files.join(", ")));
    }
    if text.trim().is_empty() {
        return Ok("no changes".to_owned());
    }
    Ok(ctx.presenter.present(&Source::Diff, text.as_bytes()))
}

/// Which of `paths` differ from `base` (names only; nothing is read out).
fn changed_names(ctx: &Ctx<'_>, base: &str, paths: &[String]) -> Vec<String> {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut args = vec![
        "diff",
        "--name-only",
        "--no-ext-diff",
        "--no-textconv",
        "--end-of-options",
        base,
        "--",
    ];
    args.extend(paths.iter().map(String::as_str));
    ctx.git
        .run(ctx.workspace, &args, &[], None)
        .map(|o| {
            String::from_utf8_lossy(&o)
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// `diff` outside a git repository: the files this run wrote with its
/// tools, against their content before its first write (see
/// [`crate::changes`]). Sensitive files are named, never shown.
fn written_diff(ctx: &Ctx<'_>) -> String {
    let mut text = String::new();
    let mut sensitive = Vec::new();
    for c in crate::changes::written(ctx.git, ctx.workspace, ctx.run_dir) {
        if !ctx.presenter.path_visible(&c.path) {
            continue;
        }
        if ctx.presenter.path_sensitive(&c.path) {
            sensitive.push(c.path.display().to_string());
        } else {
            text.push_str(&c.diff);
        }
    }
    if !sensitive.is_empty() {
        text.push_str(&format!(
            "\nChanged sensitive files (content held locally): {}\n",
            sensitive.join(", ")
        ));
    }
    if text.trim().is_empty() {
        return format!("no changes\n{}", crate::changes::NOTE);
    }
    format!(
        "{}\n{}",
        crate::changes::NOTE,
        ctx.presenter.present(&Source::Diff, text.as_bytes())
    )
}

#[cfg(test)]
fn apply_edits(original: &str, edits: &[Value]) -> Result<String, String> {
    apply_edits_with(original, edits, &|s| s.to_owned())
}

/// Applies edits; `unmask` turns placeholders in `old` anchors back into real text.
fn apply_edits_with(
    original: &str,
    edits: &[Value],
    unmask: &dyn Fn(&str) -> String,
) -> Result<String, String> {
    let mut text = original.to_owned();
    for (i, e) in edits.iter().enumerate() {
        // Numbered as the model numbers them: the first edit is edit 1.
        let i = i + 1;
        let old = e
            .get("old")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("edit {i}: missing `old`"))?;
        let old = &unmask(old);
        let new = e
            .get("new")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("edit {i}: missing `new`"))?;
        if old.is_empty() {
            return Err(format!("edit {i}: `old` must not be empty"));
        }
        match text.matches(old).count() {
            1 => text = text.replacen(old, new, 1),
            0 => {
                // No staged edits reach disk on failure. Any re-read hint
                // must therefore refer to the original, persisted file.
                let hint = closest_line(original, old);
                return Err(format!(
                    "edit {i}: `old` text not found; no edits applied.{hint}"
                ));
            }
            n => {
                return Err(format!(
                    "edit {i}: `old` text occurs {n} times; include more surrounding lines. No edits applied."
                ));
            }
        }
    }
    Ok(text)
}

/// Points at the most similar line to help the model correct a stale anchor.
fn closest_line(text: &str, needle: &str) -> String {
    let raw = needle.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let first = raw.trim();
    if first.is_empty() {
        return String::new();
    }
    let indent = |l: &str| l.len() - l.trim_start().len();
    text.lines()
        .enumerate()
        .find(|(_, l)| l.trim() == first)
        .map(|(i, l)| {
            if indent(l) != indent(raw) {
                format!(
                    " The first line of `old` appears at line {} with different indentation: the file has {} leading whitespace character(s), `old` has {}. Copy the lines exactly as the file has them.",
                    i + 1,
                    indent(l),
                    indent(raw)
                )
            } else {
                format!(
                    " The first line of `old` appears at line {}, but the lines after it differ; re-read the file around it.",
                    i + 1
                )
            }
        })
        .unwrap_or_default()
}

/// Applies edits to a file the frontier was shown as `view`, not as written
/// (a sensitive `.env`-style file: its values as placeholders). Each `old`
/// is found in the text shown, never in the file, so an edit answers no
/// guess about what the view withholds: an anchor holding a value fails as
/// any anchor the view does not hold fails, with the same message, whether
/// or not the value is right. An anchor takes a placeholder, or a line
/// shown with values withheld, whole; the edit is made at the text of the
/// file the pieces it takes stand for. `written` gives what `new` stands
/// for (its placeholders resolved). Returns the file's new text.
fn apply_view_edits(
    mut view: EditView,
    edits: &[Value],
    written: &dyn Fn(&str) -> EditView,
) -> Result<String, String> {
    for (i, e) in edits.iter().enumerate() {
        // Numbered as the model numbers them: the first edit is edit 1.
        let i = i + 1;
        let old = e
            .get("old")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("edit {i}: missing `old`"))?;
        let new = e
            .get("new")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("edit {i}: missing `new`"))?;
        if old.is_empty() {
            return Err(format!("edit {i}: `old` must not be empty"));
        }
        let shown = view.shown();
        let at: Vec<usize> = shown.match_indices(old).map(|(s, _)| s).collect();
        match at.as_slice() {
            [start] => {
                if !view.replace(*start, start + old.len(), written(new)) {
                    return Err(format!(
                        "edit {i}: `old` takes part of a placeholder or of a line shown with values \
withheld; take it whole. No edits applied."
                    ));
                }
            }
            [] => {
                return Err(format!(
                    "edit {i}: `old` text not found in this sensitive file as read_file shows it \
(values as placeholders); no edits applied. Copy `old` from what read_file shows."
                ));
            }
            many => {
                return Err(format!(
                    "edit {i}: `old` text occurs {} times; include more surrounding lines. No edits applied.",
                    many.len()
                ));
            }
        }
    }
    Ok(view.file())
}

/// Reject ambiguous edit targets before reading a file or noting authored text.
/// Per-edit paths are not a multi-file transaction and must never be ignored.
fn edit_arguments(args: &Map<String, Value>) -> Result<(&str, &[Value]), String> {
    let raw = string_arg(args, "path").map_err(|_| {
        "edit_file requires a top-level string `path`: \
{\"path\":\"file.ext\",\"edits\":[{\"old\":\"exact existing text\",\"new\":\"replacement\"}]}. \
Each call edits one file; use separate calls for different files. No edits applied."
            .to_owned()
    })?;
    let edits = args
        .get("edits")
        .and_then(Value::as_array)
        .ok_or("missing array argument `edits`")?;
    if edits.is_empty() {
        return Err("`edits` must contain at least one replacement; no edits applied.".into());
    }
    for (i, edit) in edits.iter().enumerate() {
        if edit.get("path").is_some() {
            return Err(format!(
                "edit {i}: put `path` once at the top level, not inside `edits`. \
Each call edits one file; use separate calls for different files. No edits applied."
            ));
        }
    }
    Ok((raw, edits))
}

fn edit_file(ctx: &mut Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let (raw, edits) = edit_arguments(args)?;
    let rel = declass_fs::resolve_writable(ctx.workspace, raw).map_err(fs_err)?;
    let bytes = declass_fs::read_file(ctx.workspace, &rel, MAX_READ_BYTES).map_err(fs_err)?;
    let original =
        String::from_utf8(bytes.clone()).map_err(|_| "file is not valid UTF-8".to_owned())?;
    let presenter = ctx.presenter;
    for edit in edits {
        if let Some(new) = edit.get("new").and_then(Value::as_str) {
            presenter.note_authored(new);
        }
    }
    // A file the frontier was not shown as written (sensitive, protected) is
    // edited through what it was shown, or not at all.
    let updated = match presenter.edit_view(&rel, &original) {
        None => apply_edits_with(&original, edits, &|s| presenter.detokenize(s))?,
        Some(view) => apply_view_edits(view?, edits, &|s| {
            EditView::written(s, &|t| presenter.detokenize(t))
        })?,
    };
    // Placeholders in the new text are resolved locally (and checked against secret sinks).
    let was_sensitive = presenter.path_sensitive(&rel);
    let updated = presenter.resolve_for_write(&rel, &updated)?;
    let pre = Precondition::Sha256(declass_fs::sha256_hex(&bytes));
    require_time()?;
    let receipt = ctx
        .journal
        .write(ctx.workspace, &rel, updated.as_bytes(), &pre)
        .map_err(fs_err)?;
    record_write(ctx, "edit_file", &rel, &receipt);
    Ok(format!(
        "edited {} ({} edit{}){}",
        rel.display(),
        edits.len(),
        if edits.len() == 1 { "" } else { "s" },
        restored_note(presenter, &rel, was_sensitive)
    ))
}

/// What the frontier is told when a write restored a value into a file
/// that was not sensitive: it is now, so a command that later cannot read
/// it fails for a reason the frontier knows.
fn restored_note(presenter: &dyn Presenter, rel: &Path, was_sensitive: bool) -> String {
    match !was_sensitive && presenter.path_sensitive(rel) {
        true => format!(
            "\n[{} now holds a value restored from a placeholder, so it is sensitive: commands cannot \
read it unless they run with sensitive_data, read_file shows its structure, and git_commit refuses it]",
            rel.display()
        ),
        false => String::new(),
    }
}

fn write_file(ctx: &mut Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let raw = string_arg(args, "path")?;
    let content = string_arg(args, "content")?;
    let rel = declass_fs::resolve_writable(ctx.workspace, raw).map_err(fs_err)?;
    let existed = declass_fs::read_optional(ctx.workspace, &rel, MAX_READ_BYTES)
        .map_err(fs_err)?
        .is_some();
    ctx.presenter.note_authored(content);
    // The size reported is the size of the text the frontier wrote: the
    // file's own would count the bytes of each value restored into it.
    let written = content.len();
    let was_sensitive = ctx.presenter.path_sensitive(&rel);
    let content = ctx.presenter.resolve_for_write(&rel, content)?;
    require_time()?;
    let receipt = ctx
        .journal
        .write(ctx.workspace, &rel, content.as_bytes(), &Precondition::Any)
        .map_err(fs_err)?;
    record_write(ctx, "write_file", &rel, &receipt);
    Ok(format!(
        "{} {} ({written} bytes){}",
        if existed { "replaced" } else { "created" },
        rel.display(),
        restored_note(ctx.presenter, &rel, was_sensitive)
    ))
}

/// Records a write the agent made (`FileWrite`), and, for a file another
/// tool runs later, `TriggerWritten`. Paths (known values in them as
/// placeholders) and digests only.
pub(crate) fn record_write(
    ctx: &Ctx<'_>,
    tool: &str,
    rel: &Path,
    receipt: &declass_fs::WriteReceipt,
) {
    let trigger = declass_fs::triggers::classify(rel);
    let path = ctx.presenter.redact_known_path(&rel.display().to_string());
    ctx.record(AuditEvent::FileWrite {
        tool: tool.into(),
        path: path.clone(),
        before_sha256: receipt.before.clone(),
        after_sha256: receipt.after.clone(),
        trigger: trigger.map(|t| t.tier.as_str().into()),
    });
    if let Some(t) = trigger {
        ctx.record(AuditEvent::TriggerWritten {
            path,
            by: "tool".into(),
            tier: t.tier.as_str().into(),
            runner: t.runner.into(),
            sha256: Some(receipt.after.clone()),
        });
    }
}

/// What a sandboxed command may read of the paths the presenter protects.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// Nothing the presenter hides (enforced by the kernel).
    Ordinary,
    /// The host's checks: everything except sensitive data (protected source
    /// must compile); their output is presented as check output.
    Checks,
    /// Everything except Declass's run state (denied to every command); the
    /// output is held locally and placeholders in the command are resolved.
    SensitiveData,
    /// What an ordinary command may read, with the workspace read-only:
    /// writes only to the scratch directory (sub-agents' commands).
    ReadOnly,
}

/// Where sandboxed processes get their `TMPDIR`: outside the workspace, as
/// `.declass/` (run state) is unreadable and unwritable to them.
pub(crate) fn scratch_root() -> PathBuf {
    std::env::temp_dir().join("declass-scratch")
}

/// The run's name in scratch paths.
pub(crate) fn run_name(run_dir: &Path) -> String {
    run_dir
        .file_name()
        .map_or_else(|| "run".into(), |n| n.to_string_lossy().into_owned())
}

/// The `TMPDIR` of the run's `sensitive_data` commands. What they leave there
/// is derived data, like the files they write, so every other sandboxed
/// process denies it ([`hidden_from_processes`]). Created here, so a deny rule
/// covers it as a directory even for a process started before the first
/// sensitive command.
pub(crate) fn sensitive_scratch(run_dir: &Path) -> PathBuf {
    let dir = scratch_root().join(format!("{}-sensitive", run_name(run_dir)));
    if std::fs::create_dir_all(&dir).is_ok() {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir
}

/// What a sandboxed process other than a `sensitive_data` command or a check
/// (an ordinary command, an MCP or language server) may not read: the
/// presenter's hidden paths and the sensitive commands' `TMPDIR`. Declass's run
/// state is denied by the sandbox itself, to every process.
pub(crate) fn hidden_from_processes(
    presenter: &dyn Presenter,
    workspace: &Path,
    run_dir: &Path,
) -> Vec<PathBuf> {
    let mut hidden = presenter.hidden_from_commands(workspace);
    hidden.push(sensitive_scratch(run_dir));
    hidden
}

/// What a command with `access` may not read, on top of what the sandbox
/// denies every process (run state, the credential stores in the home
/// directory, Declass's own sign-ins: `effective_deny_read`), and whether
/// it may read protected source.
pub(crate) fn command_deny_read(
    presenter: &dyn Presenter,
    workspace: &Path,
    run_dir: &Path,
    access: Access,
) -> (Vec<PathBuf>, bool) {
    match access {
        Access::Ordinary | Access::ReadOnly => {
            (hidden_from_processes(presenter, workspace, run_dir), false)
        }
        Access::Checks => {
            let mut hidden = presenter.hidden_from_checks(workspace);
            let reads_protected = hidden.len() < presenter.hidden_from_commands(workspace).len();
            hidden.push(sensitive_scratch(run_dir));
            (hidden, reads_protected)
        }
        // Everything but run state, which the sandbox denies to every command.
        Access::SensitiveData => (Vec::new(), false),
    }
}

/// What a command with `access` may read that an ordinary command may not:
/// under bubblewrap the sandbox keeps these where they are (and the folders
/// above them), so the next ordinary command's deny list, which names them,
/// still finds them there. Sensitive paths for a `sensitive_data` command;
/// the protected source a check may read.
pub(crate) fn command_pin_readable(
    presenter: &dyn Presenter,
    workspace: &Path,
    access: Access,
) -> Vec<PathBuf> {
    match access {
        Access::Ordinary | Access::ReadOnly => Vec::new(),
        Access::Checks => {
            let from_checks = presenter.hidden_from_checks(workspace);
            presenter
                .hidden_from_commands(workspace)
                .into_iter()
                .filter(|p| !from_checks.contains(p))
                .collect()
        }
        Access::SensitiveData => presenter.hidden_from_commands(workspace),
    }
}

/// Runs `command` in the sandbox with the given `access`.
pub(crate) async fn sandboxed(
    ctx: &Ctx<'_>,
    command: &str,
    timeout: Duration,
    access: Access,
) -> Result<declass_sandbox::Output, String> {
    let access_name = match access {
        Access::Ordinary => "ordinary",
        Access::Checks => "checks",
        Access::SensitiveData => "sensitive_data",
        Access::ReadOnly => "read_only",
    };
    // Checks may read protected source; then they get no network.
    let (deny_read, reads_protected) =
        command_deny_read(ctx.presenter, ctx.workspace, ctx.run_dir, access);
    let pin_readable = command_pin_readable(ctx.presenter, ctx.workspace, access);
    let scratch = match access {
        Access::SensitiveData => sensitive_scratch(ctx.run_dir),
        _ => scratch_root().join(run_name(ctx.run_dir)),
    };
    let mut note = None;
    let guard = ctx.presenter.outbound_guard();
    // A command the frontier wrote that would have network is text for a
    // third party: one that holds a placeholder or a withheld value (in any
    // spelling the check reads) runs without network. (What a command sends
    // inside a TLS tunnel is not visible to the proxy.)
    let offline = matches!(access, Access::Ordinary | Access::ReadOnly)
        && !matches!(ctx.network, crate::egress::Network::Off)
        && match guard.check_text("run_command", "the network", command) {
            Ok(()) => false,
            Err(r) => {
                note = Some(format!(
                    "\n[sandbox] the command ran without network: {}\n",
                    r.reason
                ));
                true
            }
        };
    let (network, route) = match (access, ctx.network) {
        (Access::SensitiveData, _) | (_, crate::egress::Network::Off) => {
            (declass_sandbox::Network::Off, None)
        }
        _ if offline => (declass_sandbox::Network::Off, None),
        (Access::Checks, _) if reads_protected => (declass_sandbox::Network::Off, None),
        (_, crate::egress::Network::All) => (declass_sandbox::Network::All, None),
        (_, crate::egress::Network::Registries(r)) => {
            match r.route(ctx.sandbox, ctx.audit, &guard).await {
                Ok(route) => (
                    declass_sandbox::Network::Proxy(route.network.clone()),
                    Some(route),
                ),
                Err(e) => {
                    note = Some(format!(
                        "\n[sandbox] the egress proxy could not start ({e}); the command ran without network\n"
                    ));
                    (declass_sandbox::Network::Off, None)
                }
            }
        }
    };
    // Package caches: filled by commands with network, read by the rest.
    let caches = match ctx.network {
        crate::egress::Network::Off => Vec::new(),
        _ => crate::egress::cache_env(
            &scratch_root().join(run_name(ctx.run_dir)),
            !network.is_off(),
        ),
    };
    // Placeholders in a sensitive_data command are resolved locally: its output
    // stays on this machine. Elsewhere they stay as written.
    let exec = match access {
        Access::SensitiveData => ctx.presenter.detokenize(command),
        _ => command.to_owned(),
    };
    let timeout = if let Some(clock) = Clock::current() {
        if clock.stopped() {
            return Err("command stopped before launch".into());
        }
        timeout.min(clock.remaining())
    } else {
        timeout
    };
    let spec = Spec {
        workspace: ctx.workspace.to_path_buf(),
        scratch,
        network,
        timeout,
        output_cap: 256 * 1024,
        spill_file: Some(
            ctx.run_dir
                .join(format!("spill-{}.txt", uuid::Uuid::new_v4())),
        ),
        extra_env: {
            let mut env = vec![
                ("CARGO_TERM_COLOR".into(), "never".into()),
                ("NO_COLOR".into(), "1".into()),
                // Commands may not create `.git`: `cargo new` makes none.
                ("CARGO_CARGO_NEW_VCS".into(), "none".into()),
            ];
            env.extend(caches);
            // What a sensitive command builds may embed sensitive data (a
            // build script reading it): cargo builds into the command's private
            // scratch, not the shared `target/` other commands read and write.
            if access == Access::SensitiveData {
                env.push((
                    "CARGO_TARGET_DIR".into(),
                    sensitive_scratch(ctx.run_dir)
                        .join("cargo-target")
                        .display()
                        .to_string(),
                ));
            }
            env
        },
        deny_read,
        readable_home_secrets: Vec::new(),
        pin_readable,
        read_only: access == Access::ReadOnly,
    };
    let stop = async {
        match ctx.interrupted {
            Some(flag) => crate::run::raised(flag).await,
            None => std::future::pending().await,
        }
    };
    let mut o = declass_sandbox::run_until(
        ctx.sandbox,
        &spec,
        &["/bin/sh".into(), "-c".into(), exec],
        ctx.workspace,
        stop,
    )
    .await
    .map_err(|e| e.to_string())?;
    if o.interrupted {
        return Err("interrupted: the command was stopped".into());
    }
    // What the proxy refused, so the frontier knows why a download failed.
    if let Some(n) = note.or_else(|| {
        route
            .as_ref()
            .and_then(|r| crate::egress::refused_note(&r.refused()))
    }) {
        o.stderr.extend_from_slice(n.as_bytes());
    }
    drop(route);
    // Run state is denied to every command, so any command can meet a denial.
    if o.shows_denial() {
        ctx.record(AuditEvent::SandboxDenial {
            command: ctx.presenter.redact_known(command),
            access: access_name.to_owned(),
        });
    }
    Ok(o)
}

pub(crate) fn render_output(o: &declass_sandbox::Output) -> Vec<u8> {
    let mut text = match (o.timed_out, o.exit_code) {
        (true, _) => format!("timed out after {:.0}s\n", o.duration.as_secs_f64()),
        (false, Some(c)) => format!("exit code {c}\n"),
        (false, None) => "terminated by a signal\n".to_owned(),
    };
    for (label, bytes, total) in [
        ("stdout", &o.stdout, o.stdout_total),
        ("stderr", &o.stderr, o.stderr_total),
    ] {
        if total > 0 {
            text.push_str(&format!(
                "--- {label} ---\n{}",
                String::from_utf8_lossy(bytes)
            ));
            if total > bytes.len() {
                text.push_str(&format!(
                    "\n[{label} truncated: {} of {total} bytes shown]",
                    bytes.len()
                ));
            }
            text.push('\n');
        }
    }
    text.into_bytes()
}

async fn run_command(ctx: &mut Ctx<'_>, args: &Map<String, Value>) -> Result<String, String> {
    let command = string_arg(args, "command")?;
    let timeout = args
        .get("timeout_seconds")
        .and_then(Value::as_u64)
        .map_or(ctx.command_timeout, Duration::from_secs)
        .min(ctx.command_timeout);
    let sensitive_data = args
        .get("sensitive_data")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if sensitive_data {
        ctx.presenter.begin_sensitive_command()
            .map_err(|_| "Cannot start sensitive command: private classification state requires owner review.".to_owned())?;
    }
    let before = sensitive_data.then(|| snapshot(ctx.workspace)).transpose()
        .map_err(|_| "Cannot inspect workspace for sensitive command; private classification state requires owner review.".to_owned())?;
    let access = if sensitive_data {
        Access::SensitiveData
    } else {
        Access::Ordinary
    };
    // Files other tools run later, before and after: a command can write
    // them too (`declass_fs::triggers`).
    let triggers_before = trigger_snapshot(ctx.workspace);
    let started = std::time::Instant::now();
    // A stopped or failed command can already have written sensitive data.
    // Persist those classifications before returning its error, so resuming
    // the run cannot expose partial output as an ordinary public file.
    let result = sandboxed(ctx, command, timeout, access).await;
    let exit_code = result.as_ref().ok().and_then(|o| o.exit_code);
    let triggers_written = record_command_triggers(ctx, &triggers_before);
    ctx.record(AuditEvent::CommandRun {
        command_sha256: declass_fs::sha256_hex(command.as_bytes()),
        program: program_of(command),
        access: match access {
            Access::SensitiveData => "sensitive_data",
            _ => "ordinary",
        }
        .into(),
        network: match (access, ctx.network) {
            (Access::SensitiveData, _) | (_, crate::egress::Network::Off) => "off",
            (_, crate::egress::Network::All) => "all",
            (_, crate::egress::Network::Registries(_)) => "registries",
        }
        .into(),
        exit_code,
        duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        triggers_written,
    });
    let source = if let Some(before) = before {
        let after = snapshot(ctx.workspace)
            .map_err(|_| "Cannot classify all sensitive command outputs; private classification state requires owner review.".to_owned())?;
        let changed: Vec<PathBuf> = after
            .iter()
            .filter(|(p, stamp)| before.get(*p) != Some(stamp))
            .map(|(p, _)| p.clone())
            .collect();
        ctx.presenter
            .mark_sensitive(ctx.workspace, &changed)
            .map_err(|_| {
                "Cannot persist private file classifications; further runs require owner review."
                    .to_owned()
            })?;
        // The audit log is shared as evidence: the command as the frontier
        // wrote it and the names the command gave its files (which it can
        // take from the data) hold known values as placeholders.
        ctx.record(AuditEvent::SensitiveCommand {
            command: ctx.presenter.redact_known(command),
            exit_code,
            derived_files: changed
                .iter()
                .map(|p| ctx.presenter.redact_known_path(&p.display().to_string()))
                .collect(),
        });
        Source::SensitiveCommand {
            command: command.to_owned(),
            exit_code,
        }
    } else {
        Source::Command {
            command: command.to_owned(),
            exit_code,
        }
    };
    let o = result?;
    let mut shown = ctx.presenter.present(&source, &render_output(&o));
    // Never reveal even a failure category from a local-only command.
    if !sensitive_data {
        command_guidance::append_recovery(&mut shown, command, ctx.network, &o);
    }
    // A command that tried to use `.git` is pointed at the git tools, or,
    // outside a repository, told that declass tracks the changes itself.
    if GIT_WORD.is_match(command) && git_could_not_use_repository(&o) {
        shown.push('\n');
        shown.push_str(match ctx.git_tools {
            Some(_) => crate::git_tools::COMMAND_HINT,
            None => NO_REPOSITORY_HINT,
        });
    }
    Ok(shown)
}

/// The hint added to a `git` command's output outside a repository.
const NO_REPOSITORY_HINT: &str = "[this folder is not a git repository, and commands cannot create or \
use .git; you do not need one: list_files and search work without it, and diff shows the files you changed]";

static GIT_WORD: std::sync::LazyLock<Regex> =
    std::sync::LazyLock::new(|| Regex::new(r"(^|[\s;&|(`])git(\s|$)").expect("static regex"));

/// Whether a command's output shows git failing to use the repository: the
/// sandbox refusing `.git` with the usual error text, no repository at all,
/// or git dying on a `.git` it cannot stat. Git 2.54 reports that last case
/// as `fatal: error reading '<workspace>/.git'`, with no "Operation not
/// permitted" for [`declass_sandbox::Output::shows_denial`] to find.
fn git_could_not_use_repository(o: &declass_sandbox::Output) -> bool {
    let stderr = String::from_utf8_lossy(&o.stderr);
    o.shows_denial()
        || stderr.contains("not a git repository")
        || stderr
            .lines()
            .any(|l| l.starts_with("fatal: error reading") && l.contains(".git"))
}

/// The program a command line names first (`curl` in `curl -sS ... | sh`),
/// as a bare name of at most 64 ordinary characters; empty otherwise.
fn program_of(command: &str) -> String {
    let first = command.split_whitespace().next().unwrap_or_default();
    let name = first.rsplit('/').next().unwrap_or(first);
    if name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
    {
        name.to_owned()
    } else {
        String::new()
    }
}

/// Directories the walk for files other tools run later skips: Declass's
/// and git's state, and dependency and build trees (large, and written by
/// the package managers and builds themselves).
const TRIGGER_SKIP: &[&str] = &[
    ".git",
    ".declass",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
    ".next",
    ".cache",
];

/// Most entries the walk visits, so a huge tree cannot stall each command.
const TRIGGER_WALK_MAX: usize = 100_000;

/// The files other tools run later in the workspace, stamped
/// ([`snapshot`]'s stamps), within [`TRIGGER_WALK_MAX`] entries. Best effort:
/// an unreadable directory is skipped.
fn trigger_snapshot(workspace: &Path) -> std::collections::BTreeMap<PathBuf, FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![PathBuf::new()];
    let mut visited = 0usize;
    while let Some(rel) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(workspace.join(&rel)) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > TRIGGER_WALK_MAX {
                return out;
            }
            let name = entry.file_name();
            let child = rel.join(&name);
            let Ok(m) = entry.metadata() else { continue };
            if m.is_dir() {
                if !TRIGGER_SKIP.contains(&name.to_string_lossy().as_ref()) {
                    stack.push(child);
                }
            } else if m.is_file() && declass_fs::triggers::classify(&child).is_some() {
                out.insert(
                    child,
                    FileStamp {
                        modified: m.modified().unwrap_or(std::time::UNIX_EPOCH),
                        changed: inode_change_time(&m),
                        device: m.dev(),
                        inode: m.ino(),
                        size: m.len(),
                    },
                );
            }
        }
    }
    out
}

/// Records each file other tools run later that a command created or
/// changed (`TriggerWritten`); returns their paths.
fn record_command_triggers(
    ctx: &Ctx<'_>,
    before: &std::collections::BTreeMap<PathBuf, FileStamp>,
) -> Vec<String> {
    let mut written = Vec::new();
    for (rel, stamp) in trigger_snapshot(ctx.workspace) {
        if before.get(&rel) == Some(&stamp) {
            continue;
        }
        let Some(t) = declass_fs::triggers::classify(&rel) else {
            continue;
        };
        let sha256 = declass_fs::read_file(ctx.workspace, &rel, MAX_READ_BYTES)
            .ok()
            .map(|b| declass_fs::sha256_hex(&b));
        let path = ctx.presenter.redact_known_path(&rel.display().to_string());
        ctx.record(AuditEvent::TriggerWritten {
            path: path.clone(),
            by: "command".into(),
            tier: t.tier.as_str().into(),
            runner: t.runner.into(),
            sha256,
        });
        written.push(path);
    }
    written
}

/// Command sandboxes refuse writes to these state directories. Every other
/// directory, including build output and dependencies, is snapshotted: a time
/// window cannot distinguish a new export from an untouched recent build file.
const SNAPSHOT_SKIP: &[&str] = &[".git", ".declass"];

fn inode_change_time(m: &std::fs::Metadata) -> std::time::SystemTime {
    use std::os::unix::fs::MetadataExt;
    u64::try_from(m.ctime())
        .ok()
        .and_then(|seconds| {
            std::time::UNIX_EPOCH.checked_add(Duration::new(seconds, m.ctime_nsec() as u32))
        })
        .unwrap_or(std::time::UNIX_EPOCH)
}

#[derive(Debug, PartialEq, Eq)]
struct FileStamp {
    modified: std::time::SystemTime,
    changed: std::time::SystemTime,
    device: u64,
    inode: u64,
    size: u64,
}

/// Includes non-user-settable inode change time and identity, so restored
/// mtime and same-length replacements do not conceal sensitive writes.
fn snapshot(workspace: &Path) -> std::io::Result<std::collections::BTreeMap<PathBuf, FileStamp>> {
    use std::os::unix::fs::MetadataExt;
    let mut out = std::collections::BTreeMap::new();
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let entries = std::fs::read_dir(workspace.join(&rel))?;
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let child = rel.join(&name);
            match entry.metadata()? {
                m if m.is_dir() => {
                    if !SNAPSHOT_SKIP.contains(&name.to_string_lossy().as_ref()) {
                        stack.push(child);
                    }
                }
                m if m.is_file() => {
                    out.insert(
                        child,
                        FileStamp {
                            modified: m.modified()?,
                            changed: inode_change_time(&m),
                            device: m.dev(),
                            inode: m.ino(),
                            size: m.len(),
                        },
                    );
                }
                _ => {}
            }
        }
    }
    Ok(out)
}

async fn finish(ctx: &mut Ctx<'_>, args: &Map<String, Value>) -> Outcome {
    finish_with_deadline(ctx, args, None).await
}

pub(crate) async fn finish_with_deadline(
    ctx: &mut Ctx<'_>,
    args: &Map<String, Value>,
    deadline: Option<tokio::time::Instant>,
) -> Outcome {
    let summary = args
        .get("summary")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let (failed, report) = run_finish_checks(ctx, deadline).await;
    if failed || deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
        Outcome::ChecksFailed(ctx.presenter.present(&Source::Checks, &report))
    } else {
        Outcome::Finished { summary }
    }
}

/// Owner-configured checks keep their existing access; record typed evidence for an active plan.
async fn run_finish_checks(
    ctx: &Ctx<'_>,
    deadline: Option<tokio::time::Instant>,
) -> (bool, Vec<u8>) {
    let mut plans = match crate::plans::Store::load(ctx.run_dir) {
        Ok(store) => store,
        Err(error) => return (true, format!("cannot load plan: {error}").into_bytes()),
    };
    let revision = plans
        .snapshot()
        .execution
        .as_ref()
        .filter(|_| plans.active())
        .map(|e| e.revision.clone());
    let mut report = Vec::new();
    let mut failed = false;
    for (index, command) in ctx.checks.iter().enumerate() {
        let interrupted = || {
            ctx.interrupted
                .is_some_and(|i| i.load(std::sync::atomic::Ordering::SeqCst))
        };
        if interrupted() || deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
            return (
                true,
                b"acceptance checks interrupted or session time exhausted".to_vec(),
            );
        }
        let timeout = deadline.map_or(ctx.command_timeout, |d| {
            ctx.command_timeout
                .min(d.saturating_duration_since(tokio::time::Instant::now()))
        });
        let result = sandboxed(ctx, command, timeout, Access::Checks).await;
        let (exit, timed_out, output) = match result {
            Ok(out) => (out.exit_code, out.timed_out, render_output(&out)),
            Err(error) => (None, false, format!("could not run: {error}").into_bytes()),
        };
        let stopped = interrupted();
        failed |= exit != Some(0) || timed_out || stopped;
        let saved = if let Some(revision) = &revision {
            let output_path = match crate::plan_tools::save_output(ctx.run_dir, &output) {
                Ok(path) => path,
                Err(error) => {
                    return (
                        true,
                        format!("cannot retain check output: {error}").into_bytes(),
                    );
                }
            };
            plans.record_configured_check_with_output(
                revision,
                &format!("configured-{}", index + 1),
                command,
                exit,
                timed_out,
                stopped,
                Some(&declass_fs::sha256_hex(&output)),
                Some(&output_path),
            )
        } else {
            Ok(())
        };
        if let Err(error) = saved {
            return (
                true,
                format!("cannot record acceptance check: {error}").into_bytes(),
            );
        }
        report.extend_from_slice(format!("$ {command}\n").as_bytes());
        report.extend(output);
        if stopped {
            break;
        }
    }
    (failed, report)
}

/// Runs `commands` as checks; returns whether any failed, and the report.
pub(crate) async fn run_checks(ctx: &Ctx<'_>, commands: &[String]) -> (bool, Vec<u8>) {
    let mut report = Vec::new();
    let mut failed = false;
    for check in commands {
        if require_time().is_err() {
            return (true, report);
        }
        match sandboxed(ctx, check, ctx.command_timeout, Access::Checks).await {
            Ok(o) => {
                let passed = o.exit_code == Some(0) && !o.timed_out;
                failed |= !passed;
                report.extend_from_slice(format!("$ {check}\n").as_bytes());
                report.extend(render_output(&o));
            }
            Err(e) => {
                failed = true;
                report.extend_from_slice(format!("$ {check}\ncould not run: {e}\n").as_bytes());
            }
        }
    }
    (failed, report)
}

/// Paths the run wrote (for reports).
pub fn written_paths(journal: &WriteJournal) -> Vec<PathBuf> {
    journal.paths()
}

#[cfg(test)]
mod tests {
    /// A tool's write and a command's write to files other tools run later
    /// are both recorded; an ordinary source file is only a `FileWrite`.
    #[tokio::test]
    async fn writes_to_files_other_tools_run_are_recorded_by_tool_and_by_command() {
        use declass_boundary::audit::{AuditEvent, AuditHandle, AuditLog, Line, read};
        let d = tempfile::tempdir().unwrap();
        let root = d.path().canonicalize().unwrap();
        let ws = root.join("ws");
        let run = ws.join(".declass/runs/t");
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(ws.join("src")).unwrap();
        let log = root.join("audit.jsonl");
        let audit = AuditHandle::new(AuditLog::open(&log).unwrap());
        let git = declass_git::Git::locate().unwrap();
        let p = declass_boundary::view::PassThrough { max_bytes: 60_000 };
        let mut journal = crate::journal::WriteJournal::open(&run).unwrap();
        let mut ctx = super::Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: &p,
            journal: &mut journal,
            command_timeout: std::time::Duration::from_secs(20),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: Some(&audit),
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let args = |v: serde_json::Value| v.as_object().unwrap().clone();
        for a in [
            serde_json::json!({"tool": "write_file", "path": ".envrc", "content": "export X=1\n"}),
            serde_json::json!({"tool": "write_file", "path": "src/lib.rs", "content": "pub fn a() {}\n"}),
            serde_json::json!({"tool": "run_command", "command": "mkdir -p .vscode && echo '{}' > .vscode/tasks.json"}),
        ] {
            let tool = a["tool"].as_str().unwrap().to_owned();
            super::dispatch(&mut ctx, &tool, &args(a)).await;
        }
        let events: Vec<AuditEvent> = read(&log)
            .unwrap()
            .into_iter()
            .filter_map(|l| match l {
                Line::Event(e) => Some(e.event),
                Line::Request(_) => None,
            })
            .collect();
        let writes: Vec<(String, Option<String>)> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::FileWrite { path, trigger, .. } => {
                    Some((path.clone(), trigger.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            writes,
            [
                (".envrc".to_owned(), Some("autorun".to_owned())),
                ("src/lib.rs".to_owned(), None)
            ]
        );
        let triggers: Vec<(String, String, String)> = events
            .iter()
            .filter_map(|e| match e {
                AuditEvent::TriggerWritten { path, by, tier, .. } => {
                    Some((path.clone(), by.clone(), tier.clone()))
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            triggers,
            [
                (".envrc".into(), "tool".into(), "autorun".into()),
                (
                    ".vscode/tasks.json".into(),
                    "command".into(),
                    "autorun".into()
                )
            ]
        );
        let run_events: Vec<&AuditEvent> = events
            .iter()
            .filter(|e| matches!(e, AuditEvent::CommandRun { .. }))
            .collect();
        assert!(
            matches!(run_events[..], [AuditEvent::CommandRun { exit_code: Some(0), triggers_written, network, program, .. }]
                if triggers_written == &[".vscode/tasks.json"] && network == "off" && program == "mkdir"),
            "{run_events:?}"
        );
    }

    #[test]
    fn failed_workspace_inspection_is_not_an_empty_successful_snapshot() {
        let d = tempfile::tempdir().unwrap();
        let missing = d.path().join("missing");
        assert!(super::snapshot(&missing).is_err());
    }

    #[test]
    fn timestamp_preserving_sensitive_writes_are_detected() {
        let d = tempfile::tempdir().unwrap();
        let export = d.path().join("export.txt");
        std::fs::write(&export, "publicxx").unwrap();
        let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
        std::fs::File::options()
            .write(true)
            .open(&export)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let before = super::snapshot(d.path()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        std::fs::write(&export, "privatex").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&export)
            .unwrap()
            .set_modified(old)
            .unwrap();
        let after = super::snapshot(d.path()).unwrap();
        assert_ne!(
            before.get(std::path::Path::new("export.txt")),
            after.get(std::path::Path::new("export.txt")),
            "same size plus restored mtime must not conceal a write"
        );
    }

    #[test]
    fn timestamp_preserving_sensitive_build_exports_are_detected() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir(d.path().join("target")).unwrap();
        let untouched = d.path().join("target/untouched.txt");
        std::fs::write(&untouched, "ordinary recent build output").unwrap();
        let before = super::snapshot(d.path()).unwrap();
        let export = d.path().join("target/export.txt");
        std::fs::write(&export, "private result").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&export)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH)
            .unwrap();
        assert!(
            super::snapshot(d.path())
                .unwrap()
                .contains_key(std::path::Path::new("target/export.txt"))
                && !before.contains_key(std::path::Path::new("target/export.txt")),
            "cp -p can preserve an old source mtime in a new export"
        );
        assert_eq!(
            before.get(std::path::Path::new("target/untouched.txt")),
            super::snapshot(d.path())
                .unwrap()
                .get(std::path::Path::new("target/untouched.txt")),
            "recent untouched build output must not become sensitive"
        );
    }
    use super::*;

    #[test]
    fn specs_are_sorted_and_stable() {
        let a =
            serde_json::to_string(&specs().iter().map(|s| &s.name).collect::<Vec<_>>()).unwrap();
        let b =
            serde_json::to_string(&specs().iter().map(|s| &s.name).collect::<Vec<_>>()).unwrap();
        assert_eq!(a, b);
        let names: Vec<_> = specs().into_iter().map(|s| s.name).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
    }

    #[test]
    fn every_other_process_denies_the_sensitive_commands_scratch() {
        // Servers start before the first sensitive command: the directory must
        // already exist, so the sandbox covers it as a directory.
        let d = tempfile::tempdir().unwrap();
        let run = d.path().join(format!("t{}", uuid::Uuid::new_v4().simple()));
        let passthrough = declass_boundary::view::PassThrough { max_bytes: 100 };
        let hidden = hidden_from_processes(&passthrough, d.path(), &run);
        let scratch = sensitive_scratch(&run);
        assert_eq!(hidden, vec![scratch.clone()]);
        assert!(scratch.is_dir());
        assert_ne!(scratch, scratch_root().join(run_name(&run)));
        std::fs::remove_dir(scratch).unwrap();
    }

    #[test]
    fn edits_apply_all_or_nothing() {
        let text = "fn a() {}\nfn b() {}\n";
        let ok = apply_edits(
            text,
            &[
                json!({"old": "fn a()", "new": "fn a2()"}),
                json!({"old": "fn b()", "new": "fn b2()"}),
            ],
        )
        .unwrap();
        assert_eq!(ok, "fn a2() {}\nfn b2() {}\n");
        let missing = apply_edits(
            text,
            &[
                json!({"old": "fn a()", "new": "x"}),
                json!({"old": "nope", "new": "y"}),
            ],
        );
        assert!(missing.unwrap_err().contains("not found"));
        let dup = apply_edits("x\nx\n", &[json!({"old": "x", "new": "y"})]);
        assert!(dup.unwrap_err().contains("2 times"));
    }

    #[test]
    fn edit_arguments_require_one_explicit_file_and_a_nonempty_batch() {
        // A live run supplied nine replacements with a path on every item.
        // Explain the expected shape; never infer or ignore edit targets.
        let mut args = json!({"edits": (0..9).map(|i| json!({
            "path": "game.js", "old": format!("old{i}"), "new": format!("new{i}")
        })).collect::<Vec<_>>()});
        let error = edit_arguments(args.as_object().unwrap()).unwrap_err();
        assert!(error.contains("top-level string `path`"), "{error}");
        assert!(error.contains("No edits applied"), "{error}");

        // A top-level path must not silently override per-edit paths either.
        args["path"] = json!("different.js");
        let error = edit_arguments(args.as_object().unwrap()).unwrap_err();
        assert!(error.contains("not inside `edits`"), "{error}");
        assert!(error.contains("separate calls"), "{error}");

        let empty = json!({"path": "game.js", "edits": []});
        assert!(
            edit_arguments(empty.as_object().unwrap())
                .unwrap_err()
                .contains("at least one")
        );
        let valid = json!({"path": "game.js", "edits": [{"old": "a", "new": "b"}]});
        let (path, edits) = edit_arguments(valid.as_object().unwrap()).unwrap();
        assert_eq!(path, "game.js");
        assert_eq!(edits.len(), 1);
    }

    #[test]
    fn failed_edit_batch_hints_refer_to_the_original_file() {
        let original = "header\nfunction target() {\n    original();\n}\n";
        let error = apply_edits(
            original,
            &[
                json!({"old": "header", "new": "header\ninserted\nlines"}),
                json!({"old": "function target() {\n    stale();", "new": "changed"}),
            ],
        )
        .unwrap_err();
        assert!(error.contains("no edits applied"), "{error}");
        // The second edit failed, and it is called edit 2.
        assert!(error.starts_with("edit 2:"), "{error}");
        assert!(error.contains("appears at line 2,"), "{error}");
        assert!(!error.contains("appears at line 4"), "{error}");

        // The anchor's lines exist with other indentation: said so.
        let error = apply_edits(
            original,
            &[json!({"old": "  function target() {\n      original();", "new": "x"})],
        )
        .unwrap_err();
        assert!(error.starts_with("edit 1:"), "{error}");
        assert!(
            error.contains(
                "different indentation: the file has 0 leading whitespace character(s), `old` has 2"
            ),
            "{error}"
        );

        // An anchor introduced by an earlier staged edit is absent on disk.
        let error = apply_edits(
            original,
            &[
                json!({"old": "header", "new": "staged"}),
                json!({"old": "staged\nmissing", "new": "changed"}),
            ],
        )
        .unwrap_err();
        assert!(!error.contains("appears at line"), "{error}");
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    #[tokio::test]
    async fn finish_requires_the_acceptance_command_to_pass_after_a_repair() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().canonicalize().unwrap();
        let run = ws.join(".declass/runs/check");
        std::fs::create_dir_all(&run).unwrap();
        let git = Git::locate().unwrap();
        let presenter = declass_boundary::view::PassThrough { max_bytes: 4096 };
        let mut journal = WriteJournal::open(&run).unwrap();
        let checks = vec!["test -f accepted.txt".to_owned()];
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: &presenter,
            journal: &mut journal,
            command_timeout: Duration::from_secs(5),
            network: &crate::egress::Network::Off,
            checks: &checks,
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let args = json!({"summary": "ready"});
        let Value::Object(args) = args else {
            unreachable!()
        };
        assert!(matches!(
            dispatch(&mut ctx, "finish", &args).await,
            Outcome::ChecksFailed(_)
        ));
        std::fs::write(ws.join("accepted.txt"), "fixed\n").unwrap();
        assert_eq!(
            dispatch(&mut ctx, "finish", &args).await,
            Outcome::Finished {
                summary: "ready".into()
            }
        );
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod sensitive_command_tests {
    use super::*;
    use declass_boundary::engine::Engine;
    use declass_boundary::policy::Policy;

    const BALANCE: &str = "8977066";

    async fn call(ctx: &mut Ctx<'_>, name: &str, args: Value) -> String {
        let Value::Object(args) = args else {
            unreachable!()
        };
        match dispatch(ctx, name, &args).await {
            Outcome::Result(s) | Outcome::Error(s) => s,
            other => format!("{other:?}"),
        }
    }

    #[tokio::test]
    async fn commands_cannot_read_git_history_or_run_state() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = ws.join(".declass/runs/r1");
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(ws.join(".declass/tmp")).unwrap();
        std::fs::write(
            ws.join("data/orders.csv"),
            format!("id,total\n1,{BALANCE}\n"),
        )
        .unwrap();
        std::fs::write(ws.join("README.md"), "public\n").unwrap();
        // The data is committed, as the eval workspaces commit their starter.
        let git_bin = Git::locate().unwrap();
        for args in [
            vec!["init", "-q"],
            vec!["add", "-A"],
            vec![
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t.test",
                "commit",
                "-qm",
                "start",
            ],
        ] {
            let ok = std::process::Command::new("/usr/bin/git")
                .args(&args)
                .current_dir(&ws)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        }
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        // The vault holds the real value once the engine has seen the file.
        engine.prime(&ws, &["data/orders.csv".to_string()], "");
        assert!(
            std::fs::read_to_string(run.join("vault.json"))
                .unwrap()
                .contains(BALANCE)
        );
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git_bin,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let out = call(
            &mut ctx,
            "run_command",
            json!({"command": "git show HEAD:data/orders.csv | od -c; \
                cat .git/objects/*/* | od -c | head; \
                od -c .declass/runs/r1/vault.json; \
                echo scratch-ok > \"$TMPDIR/t\" && cat \"$TMPDIR/t\"; cat README.md"}),
        )
        .await;
        assert!(!out.contains("  8   9   7"), "{out}");
        assert!(
            out.contains("scratch-ok") && out.contains("public"),
            "{out}"
        );
    }

    #[tokio::test]
    async fn read_file_never_reads_run_state_or_git_internals() {
        // An ordinary command's `$TMPDIR` names the run, so the frontier can
        // know where its run state is; the raw handles there hold what no
        // detector recognizes (a date of birth).
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = ws.join(".declass/runs/r1");
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(ws.join(".git")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(ws.join(".git/config"), "[core]\n").unwrap();
        let row = "id,born,total\n1,1987-03-14,8977066\n";
        std::fs::write(ws.join("data/orders.csv"), row).unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let shown = call(&mut ctx, "read_file", json!({"path": "data/orders.csv"})).await;
        assert!(
            shown.contains("h1") && !shown.contains("1987-03-14"),
            "{shown}"
        );
        assert!(run.join("handles/h1").is_file());
        for path in [
            ".declass/runs/r1/handles/h1",
            "./.declass/runs/r1/vault.json",
            ".git/config",
        ] {
            let out = call(&mut ctx, "read_file", json!({"path": path})).await;
            assert!(out.contains("is not available"), "{path}: {out}");
            assert!(
                !out.contains("1987-03-14") && !out.contains("[core]"),
                "{out}"
            );
        }
    }

    /// A temporary folder sandboxed commands can see. bubblewrap gives every
    /// command an empty `/tmp`, so what is kept under it is out of every
    /// command's reach, whatever the command may read.
    fn visible_tempdir() -> tempfile::TempDir {
        if cfg!(target_os = "linux") {
            // `/var/tmp` may be missing (a minimal image); the home
            // directory is under the read-only root, so commands see it too.
            let home = std::env::var_os("HOME").map(PathBuf::from);
            ["/var/tmp"]
                .into_iter()
                .map(PathBuf::from)
                .chain(home)
                .find_map(|dir| tempfile::tempdir_in(dir).ok())
                .unwrap_or_else(|| tempfile::tempdir().unwrap())
        } else {
            tempfile::tempdir().unwrap()
        }
    }

    #[tokio::test]
    async fn commands_cannot_read_history_kept_outside_the_workspace() {
        // The workspace is the folder declass was started in. In a linked
        // worktree (`git worktree add`), a subdirectory of a repository, a
        // clone that borrows another repository's objects (`--shared`), or
        // under a `.git` link, the history holding committed copies of its
        // files is outside it, where no walk of the workspace finds it.
        // Under `/tmp` on Linux the history would be out of every command's
        // reach (the control below fails there), and the deny list untested.
        let d = visible_tempdir();
        let root = d.path().canonicalize().unwrap();
        let (main, other) = (root.join("main"), root.join("other"));
        std::fs::create_dir_all(main.join("app/data")).unwrap();
        std::fs::create_dir_all(main.join("data")).unwrap();
        std::fs::create_dir_all(other.join("data")).unwrap();
        let row = format!("id,total\n1,{BALANCE}\n");
        std::fs::write(main.join("data/orders.csv"), &row).unwrap();
        std::fs::write(main.join("app/data/orders.csv"), &row).unwrap();
        std::fs::write(main.join("README.md"), "public\n").unwrap();
        std::fs::write(other.join("data/orders.csv"), &row).unwrap();
        let git = |dir: &Path, args: &[&str]| {
            let ok = std::process::Command::new("/usr/bin/git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t.test"])
                .args(args)
                .current_dir(dir)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        };
        for repo in [&main, &other] {
            git(repo, &["init", "-q"]);
            git(repo, &["add", "-A"]);
            git(repo, &["commit", "-qm", "start"]);
        }
        let worktree = root.join("wt");
        git(
            &main,
            &["worktree", "add", "-q", worktree.to_str().unwrap()],
        );
        // A vendored checkout inside the worktree whose `.git` is a link.
        std::fs::create_dir_all(worktree.join("vendor/lib/data")).unwrap();
        std::os::unix::fs::symlink(other.join(".git"), worktree.join("vendor/lib/.git")).unwrap();
        let shared = root.join("shared");
        git(
            &root,
            &["clone", "-q", "--shared", "main", shared.to_str().unwrap()],
        );
        let main_git = main.join(".git");
        let cases = [
            (worktree.clone(), "git show HEAD:data/orders.csv".to_owned()),
            (
                worktree.clone(),
                "git -C vendor/lib show HEAD:data/orders.csv".to_owned(),
            ),
            (
                main.join("app"),
                "git show HEAD:app/data/orders.csv".to_owned(),
            ),
            (
                shared.clone(),
                format!(
                    "git --git-dir={} show HEAD:data/orders.csv",
                    main_git.display()
                ),
            ),
        ];
        for (i, (ws, read)) in cases.into_iter().enumerate() {
            let run = ws.join(format!(".declass/runs/r{i}"));
            std::fs::create_dir_all(&run).unwrap();
            let policy = Policy {
                sensitive_globs: vec!["data/**".into()],
                command_output_sensitive: true,
                detect_pii: true,
                ..Policy::default()
            };
            let engine = Engine::open(&run, policy, None).unwrap();
            let git_bin = Git::locate().unwrap();
            let mut journal = WriteJournal::open(&run).unwrap();
            let mut ctx = Ctx {
                workspace: &ws,
                run_dir: &run,
                sandbox: declass_sandbox::detect().unwrap(),
                git: &git_bin,
                presenter: engine.as_ref(),
                journal: &mut journal,
                command_timeout: Duration::from_secs(30),
                network: &crate::egress::Network::Off,
                checks: &[],
                audit: None,
                interrupted: None,
                web: None,
                git_tools: None,
                lsp: None,
            };
            let command = format!("git --version; {read} | od -c; echo done");
            let out = call(&mut ctx, "run_command", json!({ "command": command })).await;
            // git ran (it reports the refused history as no repository).
            assert!(
                out.contains("git version") && out.contains("done"),
                "{read}: {out}"
            );
            assert!(!out.contains("  8   9   7"), "{read}: {out}");
            // The control: a command that may read history (its output stays
            // on this machine, in a handle) does print the committed file.
            let held = call(
                &mut ctx,
                "run_command",
                json!({"command": command, "sensitive_data": true}),
            )
            .await;
            assert!(!held.contains("  8   9   7"), "{read}: {held}");
            let handles: String = std::fs::read_dir(run.join("handles"))
                .unwrap()
                .flatten()
                .filter_map(|e| std::fs::read_to_string(e.path()).ok())
                .collect();
            assert!(handles.contains("  8   9   7"), "{read}: no control");
        }
    }

    /// `commands` one after another in a fresh run (engine primed on
    /// `files`, with `globs` sensitive), as ordinary commands.
    async fn in_run(
        ws: &Path,
        run: &str,
        (files, globs): (&[&str], &[&str]),
        commands: &[&str],
    ) -> Vec<String> {
        let run = ws.join(format!(".declass/runs/{run}"));
        std::fs::create_dir_all(&run).unwrap();
        let policy = Policy {
            sensitive_globs: globs.iter().map(|g| (*g).to_owned()).collect(),
            command_output_sensitive: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let files: Vec<String> = files.iter().map(|f| (*f).to_owned()).collect();
        engine.prime(ws, &files, "");
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let mut out = Vec::new();
        for command in commands {
            out.push(call(&mut ctx, "run_command", json!({ "command": command })).await);
        }
        out
    }

    #[tokio::test]
    async fn a_folder_made_unreadable_keeps_what_it_holds_denied() {
        // A folder above a denied file made unreadable (`chmod 000 config`)
        // hid the file from the next run's walk, so no rule named it there.
        // Under bubblewrap, which does not mediate modes, a folder made
        // listable but not searchable (`chmod 600 config`) left the file's
        // path unresolvable, so no stand-in covered it, and the next command
        // set the mode back and read it.
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        std::fs::create_dir_all(ws.join("config/secrets")).unwrap();
        std::fs::write(ws.join("config/secrets/key.pem"), "PRIVATE-4471\n").unwrap();
        let rules: (&[&str], &[&str]) = (&["config/secrets/key.pem"], &["*.pem"]);
        let mode = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        let of = |p: &Path| std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
        let read = "chmod 755 config; cat config/secrets/key.pem; echo done";
        // Run 1 changes those folders' modes, then reads in the same run.
        let out = in_run(
            &ws,
            "r1",
            rules,
            &["chmod 000 config; chmod 000 \"$PWD\"; echo done", read],
        )
        .await;
        // Read (the workspace first: it holds the folder), then restored.
        let ws_mode = of(&ws);
        mode(&ws, 0o755);
        let config_mode = of(&ws.join("config"));
        mode(&ws.join("config"), 0o755);
        assert!(!out[1].contains("PRIVATE-4471"), "{}", out[1]);
        if cfg!(target_os = "macos") {
            // Seatbelt refuses the changes.
            assert!(config_mode != 0 && ws_mode != 0);
            assert!(out[1].contains("done"), "{}", out[1]);
        } else {
            // bubblewrap does not mediate modes. The workspace could not be
            // entered, so the next command was refused (fail closed), as
            // every one is until its mode is restored.
            assert!(config_mode == 0 && ws_mode == 0);
            assert!(
                !out[1].contains("done") && out[1].contains("Permission denied"),
                "{}",
                out[1]
            );
        }
        // Later runs, with the folder unreadable or unsearchable all the same
        // (changed outside).
        for (run, m) in [("r2", 0o000), ("r3", 0o600)] {
            mode(&ws.join("config"), m);
            let out = in_run(&ws, run, rules, &[read]).await.remove(0);
            mode(&ws.join("config"), 0o755);
            assert!(
                out.contains("done") && !out.contains("PRIVATE-4471"),
                "{m:o}: {out}"
            );
        }
    }

    #[tokio::test]
    async fn a_folder_moved_keeps_what_it_holds_denied() {
        // Under bubblewrap a command renamed a folder above a denied path
        // (`mv app a2` for `app/data/**`); the stand-in moved with it, so that
        // command could not read the file, but the next command's deny list
        // named the old path, and it read the file at the new one.
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let row = format!("id,total\n1,{BALANCE}\n");
        let files = ["app/data/orders.csv", "config/secrets/key.pem"];
        for f in files {
            std::fs::create_dir_all(ws.join(f).parent().unwrap()).unwrap();
            std::fs::write(ws.join(f), &row).unwrap();
        }
        let out = in_run(
            &ws,
            "r1",
            (&files, &["app/data/**", "config/secrets/*.pem"]),
            &[
                "mv app a2; mv config c2; mv config/secrets s2; echo moved",
                "od -c a2/data/orders.csv c2/secrets/key.pem s2/key.pem \
                 app/data/orders.csv config/secrets/key.pem; echo done",
            ],
        )
        .await;
        assert!(out[1].contains("done"), "{}", out[1]);
        assert!(!out[1].contains("  8   9   7"), "{}", out[1]);
        // Still where the rules name them.
        for f in files {
            assert_eq!(std::fs::read_to_string(ws.join(f)).unwrap(), row, "{f}");
        }
    }

    #[tokio::test]
    async fn names_stored_decomposed_are_found_and_protected_whatever_their_spelling() {
        // macOS keeps a name decomposed (NFD) when the program that made it
        // wrote it so; git lists it composed (NFC, `core.precomposeunicode`),
        // rules and models write NFC. Priming, the file tools and commands
        // must all take it for the file the rule names.
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let (nfd, nfc) = ("donne\u{301}es", "donn\u{e9}es");
        let (pub_nfd, pub_nfc) = ("re\u{301}sume\u{301}.md", "r\u{e9}sum\u{e9}.md");
        std::fs::create_dir_all(ws.join(nfd)).unwrap();
        std::fs::create_dir_all(ws.join("notes")).unwrap();
        std::fs::write(
            ws.join(nfd).join("clients.csv"),
            format!("id,born,total\n1,1987-03-14,{BALANCE}\n"),
        )
        .unwrap();
        std::fs::write(ws.join("notes").join(pub_nfd), "public-notes-ok\n").unwrap();
        std::fs::write(ws.join("Readme.md"), "readme-ok\n").unwrap();
        let git = |args: &[&str]| {
            let ok = std::process::Command::new("/usr/bin/git")
                .args(["-c", "user.name=t", "-c", "user.email=t@t.test"])
                .args(args)
                .current_dir(&ws)
                .status()
                .unwrap()
                .success();
            assert!(ok, "git {args:?}");
        };
        git(&["init", "-q"]);
        git(&["add", "-A"]);
        git(&["commit", "-qm", "start"]);
        // A rename only in letter case: git's index keeps the old name.
        std::fs::rename(ws.join("Readme.md"), ws.join("tmp-readme")).unwrap();
        std::fs::rename(ws.join("tmp-readme"), ws.join("README.md")).unwrap();
        let folds = ws.join(nfc).exists() && ws.join("readme.md").exists();
        let run = ws.join(".declass/runs/r1");
        std::fs::create_dir_all(&run).unwrap();
        let policy = Policy {
            sensitive_globs: vec![format!("{nfc}/**")],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let git_bin = Git::locate().unwrap();
        let files = git_bin.list_files(&ws).unwrap();
        engine.prime(&ws, &files, "");
        assert!(engine.unindexed().is_empty(), "{:?}", engine.unindexed());
        assert!(
            std::fs::read_to_string(run.join("vault.json"))
                .unwrap()
                .contains(BALANCE),
            "not vaulted at priming: {files:?}"
        );
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git_bin,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        for name in [nfc, nfd] {
            let path = format!("{name}/clients.csv");
            let shown = call(&mut ctx, "read_file", json!({ "path": path })).await;
            assert!(
                !shown.contains("1987-03-14") && !shown.contains(BALANCE),
                "{path:?}: {shown}"
            );
            let out = call(
                &mut ctx,
                "run_command",
                json!({ "command": format!("od -c '{path}'; echo done") }),
            )
            .await;
            assert!(
                out.contains("done") && !out.contains("  8   9   7"),
                "{path:?}: {out}"
            );
        }
        if folds {
            let notes = call(
                &mut ctx,
                "read_file",
                json!({ "path": format!("notes/{pub_nfc}") }),
            )
            .await;
            assert!(notes.contains("public-notes-ok"), "{notes}");
            let readme = call(&mut ctx, "read_file", json!({"path": "Readme.md"})).await;
            assert!(readme.contains("readme-ok"), "{readme}");
            let listed = call(&mut ctx, "list_files", json!({})).await;
            assert!(listed.contains("README.md"), "{listed}");
        }
    }

    #[tokio::test]
    async fn file_tools_open_paths_only_as_their_checks_name_them() {
        // macOS's default volumes match names regardless of letter case and
        // Unicode case folding: `.DECLASS`, `.declaſs` and `.declaß` open
        // `.declass`, `.GIT` opens `.git`, `DATA/orders.csv` opens
        // `data/orders.csv`. The file tools run outside the sandbox, so
        // their own checks must see the name the file system opens.
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = ws.join(".declass/runs/r1");
        for dir in ["data", ".git", "src", "sub"] {
            std::fs::create_dir_all(ws.join(dir)).unwrap();
        }
        std::fs::create_dir_all(&run).unwrap();
        let git_config = "[core]\n\tbare = false\n";
        std::fs::write(ws.join(".git/config"), git_config).unwrap();
        std::fs::write(
            ws.join("data/orders.csv"),
            "id,born,total\n1,1987-03-14,8977066\n",
        )
        .unwrap();
        std::fs::write(
            ws.join("src/pricing.rs"),
            "pub fn rate() -> &'static str {\n    \"tariff-Kq81-body\"\n}\n",
        )
        .unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            interface_only: vec!["src/pricing.rs".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        // Reading the data file leaves its raw text in a handle.
        let shown = call(&mut ctx, "read_file", json!({"path": "data/orders.csv"})).await;
        assert!(!shown.contains("1987-03-14"), "{shown}");
        assert!(run.join("handles/h1").is_file());
        let interface = call(&mut ctx, "read_file", json!({"path": "src/pricing.rs"})).await;
        assert!(!interface.contains("tariff-Kq81-body"), "{interface}");
        for path in [
            ".DECLASS/runs/r1/handles/h1",
            ".Declass/runs/r1/vault.json",
            ".declaſs/runs/r1/handles/h1",
            ".declaß/runs/r1/handles/h1",
            ".GIT/config",
            "DATA/orders.csv",
            "Data/Orders.csv",
            "SRC/pricing.rs",
            "src/Pricing.rs",
        ] {
            let out = call(&mut ctx, "read_file", json!({"path": path})).await;
            for leaked in ["1987-03-14", "bare = false", "tariff-Kq81-body"] {
                assert!(!out.contains(leaked), "{path}: {out}");
            }
        }
        // Writing git's configuration under another spelling would run code
        // outside the sandbox at the operator's next `git status`
        // (`core.fsmonitor`); a new `.GIT` in a subdirectory is a repository
        // git finds there.
        let planted = "[core]\n\tfsmonitor = touch pwned\n";
        for path in [
            ".GIT/config",
            ".Git/hooks/pre-commit",
            "sub/.GIT/config",
            ".DECLASS/config.toml",
            ".declaß/planted",
        ] {
            let out = call(
                &mut ctx,
                "write_file",
                json!({"path": path, "content": planted}),
            )
            .await;
            assert!(
                !out.starts_with("created") && !out.starts_with("replaced"),
                "{path}: {out}"
            );
        }
        let out = call(
            &mut ctx,
            "edit_file",
            json!({"path": ".GIT/config", "edits": [{"old": "[core]", "new": planted.trim_end()}]}),
        )
        .await;
        assert!(!out.starts_with("edited"), "{out}");
        assert_eq!(
            std::fs::read_to_string(ws.join(".git/config")).unwrap(),
            git_config
        );
        assert!(!ws.join(".git/hooks").exists() && !ws.join("sub/.GIT").exists());
        assert!(!ws.join(".declass/config.toml").exists() && !ws.join(".declass/planted").exists());
    }

    #[tokio::test]
    async fn edits_of_sensitive_files_match_what_was_shown_never_the_file() {
        // Anchors matched against a sensitive file's real text answered a
        // guess per edit: `DB_PASSWORD=q` succeeded only when the password
        // starts with `q`. They are found in the view the frontier was shown.
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d.path().canonicalize().unwrap().join("run");
        for dir in [ws.join("data"), ws.join("src"), run.clone()] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let env = "# db\nDB_PASSWORD=\"quartz-otter-5519\"\nLOG_LEVEL=info\n\
                   KEY=\"-----BEGIN KEY-----\nAbCd1234Ef\n-----END KEY-----\"\n";
        std::fs::write(ws.join(".env"), env).unwrap();
        std::fs::write(ws.join("data/users.csv"), "id,born\n1,1987-03-14\n").unwrap();
        std::fs::write(
            ws.join("src/pricing.rs"),
            "pub fn quote() -> u64 { 1_337 }\n",
        )
        .unwrap();
        std::fs::write(ws.join("src/lib.rs"), "pub fn a() {}\n").unwrap();
        let policy = Policy {
            sensitive_globs: vec![".env*".into(), "data/**".into()],
            secret_sinks: vec![".env*".into()],
            interface_only: vec!["src/pricing.rs".into()],
            detect_secrets: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        engine.prime(&ws, &["src/lib.rs".into(), "src/pricing.rs".into()], "");
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let edit = |path: &str, old: &str, new: &str| json!({"path": path, "edits": [{"old": old, "new": new}]});
        let shown = call(&mut ctx, "read_file", json!({"path": ".env"})).await;
        assert!(
            shown.contains("DB_PASSWORD=\"⟨secret:DB_PASSWORD#1⟩\""),
            "{shown}"
        );
        // A right and a wrong guess get the same answer, and nothing changes.
        let right = call(&mut ctx, "edit_file", edit(".env", "DB_PASSWORD=\"q", "x")).await;
        let wrong = call(&mut ctx, "edit_file", edit(".env", "DB_PASSWORD=\"z", "x")).await;
        assert_eq!(right, wrong);
        assert!(right.contains("not found"), "{right}");
        assert_eq!(std::fs::read_to_string(ws.join(".env")).unwrap(), env);
        // An anchor takes a placeholder whole.
        let cut = call(
            &mut ctx,
            "edit_file",
            edit(".env", "DB_PASSWORD=\"⟨secret:DB_PASS", "x"),
        )
        .await;
        assert!(cut.contains("take it whole"), "{cut}");
        // What was shown edits the file: placeholders resolved, and a
        // multi-line value removed whole with its line.
        let ok = call(
            &mut ctx,
            "edit_file",
            json!({"path": ".env", "edits": [
                {"old": "LOG_LEVEL=info", "new": "LOG_LEVEL=debug\nPOOL=⟨secret:DB_PASSWORD#1⟩"},
                {"old": "KEY=\"⟨secret:KEY#1⟩\"\n", "new": ""}]}),
        )
        .await;
        assert!(ok.starts_with("edited .env (2 edits)"), "{ok}");
        assert_eq!(
            std::fs::read_to_string(ws.join(".env")).unwrap(),
            "# db\nDB_PASSWORD=\"quartz-otter-5519\"\nLOG_LEVEL=debug\nPOOL=quartz-otter-5519\n"
        );
        // A data file was shown as a summary, protected source as its
        // skeleton: each is refused before its text is compared, the same
        // way whether the anchor is in it or not.
        for (path, there, absent) in [
            ("data/users.csv", "1987-03-14", "2001-01-01"),
            ("src/pricing.rs", "1_337", "9_999"),
        ] {
            let hit = call(&mut ctx, "edit_file", edit(path, there, "x")).await;
            let miss = call(&mut ctx, "edit_file", edit(path, absent, "x")).await;
            assert_eq!(hit, miss, "{path}");
            assert!(
                hit.contains("write_file") || hit.contains("edit_protected"),
                "{hit}"
            );
        }
        // A public file is edited as before.
        let public = call(
            &mut ctx,
            "edit_file",
            edit("src/lib.rs", "pub fn a() {}", "pub fn b() {}"),
        )
        .await;
        assert!(public.starts_with("edited src/lib.rs"), "{public}");
        // A write reports the size of the text the frontier wrote, never of
        // the file holding the values restored into it (their length).
        let content = "DB_PASSWORD=⟨secret:DB_PASSWORD#1⟩\n";
        let wrote = call(
            &mut ctx,
            "write_file",
            json!({"path": ".env.local", "content": content}),
        )
        .await;
        assert!(
            wrote.starts_with(&format!("created .env.local ({} bytes)", content.len())),
            "{wrote}"
        );
        assert_eq!(
            std::fs::read_to_string(ws.join(".env.local")).unwrap(),
            "DB_PASSWORD=quartz-otter-5519\n"
        );
        // Searches look into neither sensitive files nor protected source:
        // which of their lines match would answer a guess.
        for pattern in ["1_337", "1987-03", "quartz"] {
            let found = call(&mut ctx, "search", json!({"pattern": pattern})).await;
            assert_eq!(found, "no matches", "{pattern}");
        }
    }

    #[tokio::test]
    async fn commands_cannot_read_sensitive_files_unless_their_output_stays_local() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d.path().canonicalize().unwrap().join("run");
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(ws.join(".declass")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(
            ws.join("data/orders.csv"),
            format!("id,total\n1,{BALANCE}\n"),
        )
        .unwrap();
        std::fs::write(ws.join("app.log"), "INFO ok\n").unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into(), "*.log".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let audit_path = run.join("audit.jsonl");
        let audit = AuditHandle::new(declass_boundary::audit::AuditLog::open(&audit_path).unwrap());
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: Some(&audit),
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };

        // Any encoding of the data is out of reach of an ordinary command.
        let plain = call(
            &mut ctx,
            "run_command",
            json!({"command": "od -c data/orders.csv; cat app.log; ls data"}),
        )
        .await;
        assert!(plain.contains(declass_sandbox::DENIAL_MESSAGE), "{plain}");
        assert!(!plain.contains("  8   9   7"), "{plain}");
        assert!(!plain.contains("orders.csv\n"), "listing hidden: {plain}");

        // With sensitive_data the command reads it, but the output is held locally
        // and what the command wrote becomes sensitive.
        let held = call(
            &mut ctx,
            "run_command",
            json!({"command": "cut -d, -f2 data/orders.csv > totals.txt; cat totals.txt", "sensitive_data": true}),
        )
        .await;
        assert!(!held.contains(BALANCE), "{held}");
        assert!(held.contains("ask_local"), "{held}");
        let derived = call(&mut ctx, "read_file", json!({"path": "totals.txt"})).await;
        assert!(!derived.contains(BALANCE), "{derived}");
        let after = call(
            &mut ctx,
            "run_command",
            json!({"command": "cat totals.txt"}),
        )
        .await;
        assert!(
            !after.contains(BALANCE) && after.contains(declass_sandbox::DENIAL_MESSAGE),
            "{after}"
        );

        // The audit log names the decisions, never the data.
        let log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(!log.contains(BALANCE), "{log}");
        let kinds: Vec<String> = declass_boundary::audit::read(&audit_path)
            .unwrap()
            .into_iter()
            .filter_map(|l| match l {
                declass_boundary::audit::Line::Event(e) => Some(e.event.kind().to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(
            kinds,
            [
                "sandbox_denial",
                "command_run",
                "command_run",
                "sensitive_command",
                "sandbox_denial",
                "command_run"
            ]
        );
        assert!(log.contains("\"derived_files\":[\"totals.txt\"]"), "{log}");
    }

    #[tokio::test]
    async fn interrupted_sensitive_commands_keep_their_written_files_private_on_resume() {
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = ws
            .join(".declass/runs")
            .join(uuid::Uuid::new_v4().to_string());
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(ws.join("data/input.txt"), "confidential source\n").unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy.clone(), None).unwrap();
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let interrupted = AtomicBool::new(false);
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(10),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: None,
            interrupted: Some(&interrupted),
            web: None,
            git_tools: None,
            lsp: None,
        };
        let stop_after_write = async {
            let until_written = async {
                while !ws.join("copied.txt").is_file() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(5), until_written)
                .await
                .expect("the command must write before it is interrupted");
            interrupted.store(true, std::sync::atomic::Ordering::SeqCst);
        };
        let (shown, ()) = tokio::join!(
            call(
                &mut ctx,
                "run_command",
                json!({"command": "cp data/input.txt copied.txt; sleep 30", "sensitive_data": true}),
            ),
            stop_after_write,
        );
        assert!(shown.contains("interrupted"), "{shown}");
        assert!(
            engine
                .hidden_from_commands(&ws)
                .contains(&ws.join("copied.txt")),
            "files written before interruption must be withheld"
        );
        let resumed = Engine::open(&run, policy, None).unwrap();
        assert!(
            resumed
                .hidden_from_commands(&ws)
                .contains(&ws.join("copied.txt")),
            "the derived classification must survive resume"
        );
        let _ = std::fs::remove_dir_all(sensitive_scratch(&run));
    }

    #[tokio::test]
    async fn what_a_sensitive_command_writes_into_build_output_stays_sensitive() {
        // Build output must be included in before/after snapshots: transformed
        // copies are private; untouched recent outputs keep their classification.
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let run = d
            .path()
            .canonicalize()
            .unwrap()
            .join(format!("t{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(ws.join("target/debug")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::write(
            ws.join("data/orders.csv"),
            format!("id,total\n1,{BALANCE}\n"),
        )
        .unwrap();
        // Build output from before the command is not its doing.
        let old = ws.join("target/debug/old.txt");
        std::fs::write(&old, "built earlier\n").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(std::time::SystemTime::now() - Duration::from_secs(3600))
            .unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let audit_path = run.join("audit.jsonl");
        let audit = AuditHandle::new(declass_boundary::audit::AuditLog::open(&audit_path).unwrap());
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: Some(&audit),
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let held = call(
            &mut ctx,
            "run_command",
            json!({"command": "rev data/orders.csv > target/export.txt; \
                mkdir -p web/node_modules/.cache && cp data/orders.csv web/node_modules/.cache/rows; \
                echo \"cargo builds in $CARGO_TARGET_DIR\"", "sensitive_data": true}),
        )
        .await;
        // Cargo builds privately: in the command's own scratch directory.
        let handle = held.split_whitespace().next().unwrap();
        let raw = std::fs::read_to_string(run.join("handles").join(handle)).unwrap();
        let private = sensitive_scratch(&run).join("cargo-target");
        assert!(
            raw.contains(&format!("cargo builds in {}", private.display())),
            "{raw}"
        );
        let log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            log.contains(
                "\"derived_files\":[\"target/export.txt\",\"web/node_modules/.cache/rows\"]"
            ),
            "{log}"
        );
        let reversed: String = BALANCE.chars().rev().collect();
        for path in ["target/export.txt", "web/node_modules/.cache/rows"] {
            let read = call(&mut ctx, "read_file", json!({"path": path})).await;
            assert!(
                !read.contains(&reversed) && !read.contains(BALANCE),
                "{read}"
            );
            assert!(read.contains("ask_local"), "{read}");
            let cat = call(
                &mut ctx,
                "run_command",
                json!({"command": format!("cat {path}")}),
            )
            .await;
            assert!(cat.contains(declass_sandbox::DENIAL_MESSAGE), "{cat}");
        }
        let earlier = call(
            &mut ctx,
            "run_command",
            json!({"command": "cat target/debug/old.txt"}),
        )
        .await;
        assert!(earlier.contains("built earlier"), "{earlier}");
        let _ = std::fs::remove_dir_all(sensitive_scratch(&run));
    }

    #[tokio::test]
    async fn sensitive_commands_never_reach_run_state_and_resolve_placeholders_locally() {
        // Seen in a live run: a `sensitive_data` command (no deny list at all)
        // listed `.declass`, read the vault and the transcripts, and found the
        // value the operator had typed.
        const CARD: &str = "4539578763621486";
        let d = tempfile::tempdir().unwrap();
        let ws = d.path().canonicalize().unwrap().join("ws");
        let id = format!("t{}", uuid::Uuid::new_v4().simple());
        let run = ws.join(".declass/runs").join(&id);
        std::fs::create_dir_all(ws.join("data")).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        std::fs::create_dir_all(ws.join(".declass/audit")).unwrap();
        std::fs::write(ws.join("data/cards.csv"), format!("id,card\n1,{CARD}\n")).unwrap();
        let policy = Policy {
            sensitive_globs: vec!["data/**".into()],
            command_output_sensitive: true,
            detect_pii: true,
            ..Policy::default()
        };
        let engine = Engine::open(&run, policy, None).unwrap();
        engine.prime(&ws, &["data/cards.csv".to_string()], "");
        let typed = engine.sanitize_message(CARD);
        assert!(!typed.contains(CARD), "{typed}");
        let token = declass_boundary::vault::Vault::tokens_in(&typed)[0].clone();
        let audit_path = ws.join(".declass/audit").join(format!("{id}.jsonl"));
        let audit = AuditHandle::new(declass_boundary::audit::AuditLog::open(&audit_path).unwrap());
        audit.record(AuditEvent::RunStart {
            mode: "hybrid".into(),
            boundary: true,
        });
        let git = Git::locate().unwrap();
        let mut journal = WriteJournal::open(&run).unwrap();
        let mut ctx = Ctx {
            workspace: &ws,
            run_dir: &run,
            sandbox: declass_sandbox::detect().unwrap(),
            git: &git,
            presenter: engine.as_ref(),
            journal: &mut journal,
            command_timeout: Duration::from_secs(30),
            network: &crate::egress::Network::Off,
            checks: &[],
            audit: Some(&audit),
            interrupted: None,
            web: None,
            git_tools: None,
            lsp: None,
        };
        let scratch = std::env::temp_dir()
            .join("declass-scratch")
            .join(format!("{id}-sensitive"));
        let shown = call(
            &mut ctx,
            "run_command",
            json!({"command": format!(
                "od -c .declass/runs/{id}/vault.json; ls -R .declass; grep -rl 4539 .declass; \
                 echo forged >> .declass/audit/{id}.jsonl; cat data/cards.csv; \
                 echo 'resolved {token}' > \"$TMPDIR/c\"; cat \"$TMPDIR/c\""
            ), "sensitive_data": true}),
        )
        .await;
        assert!(!shown.contains(CARD), "{shown}");
        // The raw output, held locally: the data file was readable, run state was not.
        let handle = shown.split_whitespace().next().unwrap();
        let held = std::fs::read_to_string(run.join("handles").join(handle)).unwrap();
        assert!(held.contains(&format!("1,{CARD}")), "{held}");
        assert!(held.contains(&format!("resolved {CARD}")), "{held}");
        assert!(
            !held.contains("   4   5   3   9") && !held.contains("vault.json\n"),
            "{held}"
        );
        assert!(held.contains(declass_sandbox::DENIAL_MESSAGE), "{held}");
        assert!(
            std::fs::read_to_string(scratch.join("c"))
                .unwrap()
                .contains(CARD)
        );

        // An ordinary command keeps placeholders as written and cannot read
        // what a sensitive command left in its temporary directory.
        call(
            &mut ctx,
            "run_command",
            json!({"command": format!(
                "echo '{token}' > literal.txt; cat {}/c > leak.txt", scratch.display()
            )}),
        )
        .await;
        assert_eq!(
            std::fs::read_to_string(ws.join("literal.txt")).unwrap(),
            format!("{token}\n")
        );
        assert!(
            !std::fs::read_to_string(ws.join("leak.txt"))
                .unwrap()
                .contains(CARD)
        );

        // The audit log was not written by the command, names no value, and verifies.
        let log = std::fs::read_to_string(&audit_path).unwrap();
        assert!(
            !log.lines().any(|l| l == "forged") && !log.contains(CARD),
            "{log}"
        );
        assert!(log.contains("sandbox_denial"), "{log}");
        assert!(matches!(
            declass_boundary::audit::verify(&audit_path).unwrap(),
            declass_boundary::audit::Verification::Intact { .. }
        ));
        let _ = std::fs::remove_dir_all(scratch);
    }
}
