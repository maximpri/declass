// SPDX-License-Identifier: GPL-3.0-or-later
//! The workspace's side panel: Tab / Shift-Tab cycle its tabs; Ctrl-T also closes it.
//!
//! - Changes: the files this session changed and the selected file's diff,
//!   from the session's write journal and git (see `crate::changes`). A file
//!   that is sensitive by policy, or derived from sensitive data by a command,
//!   is named, never shown, as everywhere else in declass.
//! - Privacy: selectable actions, questions, outcomes and outbound evidence.
//! - Session: turns, requests, tokens and working time against the
//!   session's limits.

use super::Status;
use super::cells::palette::{self, ACCENT, BAD, GOOD, HELD, MUTED, WARN};
use crate::changes::{self, ChangedFile};
use declass_agent::transcript::Entry;
use declass_boundary::audit::{self, AuditEvent, Line as Record};
use declass_boundary::policy::Policy;
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Gauge, Paragraph, Tabs, Wrap};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    Changes,
    Privacy,
    Session,
}

impl Tab {
    const ALL: [Tab; 3] = [Tab::Changes, Tab::Privacy, Tab::Session];

    fn title(self) -> &'static str {
        match self {
            Tab::Changes => "Changes",
            Tab::Privacy => "Privacy",
            Tab::Session => "Session",
        }
    }
}

/// The session the panel follows.
struct Attached {
    ws: PathBuf,
    run_dir: PathBuf,
    audit: PathBuf,
    policy: Policy,
}

/// How often the changed files are looked at while declass works.
const EVERY: Duration = Duration::from_secs(1);

#[derive(Default)]
pub(super) struct Panel {
    /// The view shown (`None`: the panel is closed).
    pub tab: Option<Tab>,
    /// Whether the operator opened or closed the panel (else it opens itself
    /// on a wide enough screen).
    chosen: bool,
    pub(super) full_width: bool,
    attached: Option<Attached>,
    files: Vec<ChangedFile>,
    file: usize,
    diff_scroll: usize,
    /// Select the file written last, until the operator picks one.
    picked: bool,
    derived_audit: Vec<String>,
    audit_len: u64,
    refreshed: Option<Instant>,
    privacy: super::privacy::Privacy,
    session_scroll: usize,
    /// Frontier requests recorded in the transcript (sub-agents' included).
    recorded_requests: declass_agent::transcript::RequestCounter,
}

impl Panel {
    /// Opens on a screen at least this wide, unless the operator chose.
    pub(super) const AUTO_WIDTH: u16 = 110;

    /// Follows the session in `run_dir` from now on.
    pub(super) fn attach(
        &mut self,
        ws: PathBuf,
        run_dir: PathBuf,
        audit: PathBuf,
        policy: Policy,
        history: &[Entry],
    ) {
        self.privacy.start();
        self.audit_len = 0;
        self.session_scroll = 0;
        self.recorded_requests = Default::default();
        for entry in history {
            self.entry(entry);
        }
        self.attached = Some(Attached {
            ws,
            run_dir,
            audit,
            policy,
        });
        self.refresh(true);
    }

    /// Ctrl-T: the next view, then closed.
    pub(super) fn cycle(&mut self) {
        self.chosen = true;
        self.tab = match self.tab {
            None => Some(Tab::Changes),
            Some(Tab::Changes) => Some(Tab::Privacy),
            Some(Tab::Privacy) => Some(Tab::Session),
            Some(Tab::Session) => None,
        };
    }

    /// Cycle only the three tabs; open a closed panel at the relevant end.
    pub(super) fn switch_tab(&mut self, backwards: bool) {
        self.chosen = true;
        self.tab = Some(match (self.tab, backwards) {
            (None, false) | (Some(Tab::Session), false) | (Some(Tab::Privacy), true) => {
                Tab::Changes
            }
            (Some(Tab::Changes), false) | (Some(Tab::Session), true) => Tab::Privacy,
            (None, true) | (Some(Tab::Privacy), false) | (Some(Tab::Changes), true) => Tab::Session,
        });
    }

    pub(super) fn preview(&mut self, report: String) {
        self.privacy.preview = report;
    }

    pub(super) fn toggle_privacy(&mut self) {
        self.chosen = true;
        self.tab = (self.tab != Some(Tab::Privacy)).then_some(Tab::Privacy);
    }

    pub(super) fn close(&mut self) {
        self.chosen = true;
        self.tab = None;
        self.full_width = false;
    }

    pub(super) fn requests(&self) -> u64 {
        self.recorded_requests.total()
    }

    /// The panel's width on a screen `width` wide (0: not shown).
    pub(super) fn width(&mut self, width: u16) -> u16 {
        if !self.chosen {
            self.tab = (width >= Self::AUTO_WIDTH).then_some(self.tab.unwrap_or(Tab::Changes));
        }
        self.full_width = width < 88 && self.tab.is_some();
        match self.tab {
            None => 0,
            Some(_) if self.full_width => width,
            Some(_) => (width.saturating_mul(2) / 5)
                .clamp(36, 90)
                .min(width.saturating_sub(30)),
        }
    }

    /// Ctrl-Up/Down: another file or privacy event.
    pub(super) fn select(&mut self, by: isize) {
        if self.tab == Some(Tab::Privacy) {
            self.privacy.select(by);
            return;
        }
        if self.files.is_empty() {
            return;
        }
        self.picked = true;
        let last = self.files.len() - 1;
        self.file = self.file.saturating_add_signed(by).min(last);
        self.diff_scroll = 0;
    }

    /// Ctrl-PgUp/PgDn: the active panel's details scroll.
    pub(super) fn scroll_diff(&mut self, by: isize) {
        if self.tab == Some(Tab::Privacy) {
            self.privacy.scroll(by);
            return;
        }
        if self.tab == Some(Tab::Session) {
            self.session_scroll = self.session_scroll.saturating_add_signed(by);
            return;
        }
        let rows = self.files.get(self.file).map_or(0, |f| f.rows.len());
        self.diff_scroll = self
            .diff_scroll
            .saturating_add_signed(by)
            .min(rows.saturating_sub(1));
    }

    /// Ctrl-O opens the selected privacy action's exact audit detail.
    /// Returns false when another panel tab is active.
    pub(super) fn toggle_privacy_details(&mut self) -> bool {
        if self.tab != Some(Tab::Privacy) {
            return false;
        }
        self.privacy.toggle_details();
        true
    }

    /// What a transcript entry adds to the Privacy view.
    pub(super) fn entry(&mut self, e: &Entry) {
        self.privacy.entry(e);
        self.recorded_requests.observe(e);
    }

    /// Brings the changed files up to date: now when `force`, else at most
    /// every second.
    pub(super) fn refresh(&mut self, force: bool) {
        let Some(a) = &self.attached else {
            return;
        };
        if !force && self.refreshed.is_some_and(|t| t.elapsed() < EVERY) {
            return;
        }
        self.refreshed = Some(Instant::now());
        let len = std::fs::metadata(&a.audit).map_or(0, |m| m.len());
        if len != self.audit_len {
            self.audit_len = len;
            let records = audit::read(&a.audit).unwrap_or_default();
            self.privacy.audit(&records);
            self.derived_audit = records
                .iter()
                .filter_map(|r| match r {
                    Record::Event(e) => match &e.event {
                        AuditEvent::SensitiveCommand { derived_files, .. } => {
                            Some(derived_files.clone())
                        }
                        _ => None,
                    },
                    _ => None,
                })
                .flatten()
                .collect();
        }
        let derived: BTreeSet<String> = changes::derived_files(&a.run_dir, &self.derived_audit);
        changes::update(&mut self.files, &a.ws, &a.run_dir, &a.policy, &derived);
        if !self.picked
            && let Some(latest) = self
                .files
                .iter()
                .enumerate()
                .filter(|(_, f)| f.last > 0)
                .max_by_key(|(_, f)| f.last)
                .map(|(i, _)| i)
        {
            if latest != self.file {
                self.diff_scroll = 0;
            }
            self.file = latest;
        }
    }

    pub(super) fn draw(&mut self, f: &mut Frame<'_>, area: Rect, status: &Status) {
        let Some(tab) = self.tab else {
            return;
        };
        let [head, _, body] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(3),
        ])
        .areas(area);
        let selected = Tab::ALL.iter().position(|t| *t == tab).unwrap_or_default();
        let tabs = Tabs::new(Tab::ALL.map(|t| t.title()))
            .select(selected)
            .divider("│")
            .highlight_style(palette::accent().add_modifier(Modifier::REVERSED));
        f.render_widget(tabs, head);
        if head.width >= 46 {
            let extra = if self.full_width {
                "Esc close"
            } else {
                "Tab switch"
            };
            f.render_widget(Line::styled(extra, palette::muted()).right_aligned(), head);
        }
        match tab {
            Tab::Changes => self.draw_changes(f, body),
            Tab::Privacy => {
                self.privacy.local_only = status.mode == "top clearance";
                self.privacy
                    .draw(f, body, self.attached.as_ref().map(|a| a.run_dir.as_path()))
            }
            Tab::Session => {
                let mut live = status.clone();
                live.requests = live.requests.max(self.recorded_requests.total());
                draw_session(f, body, &live, &mut self.session_scroll);
            }
        }
    }

    fn draw_changes(&self, f: &mut Frame<'_>, area: Rect) {
        let width = area.width as usize;
        let mut lines: Vec<Line<'static>> = Vec::new();
        if self.files.is_empty() {
            lines.push(Line::styled("No files changed yet.", palette::muted()));
            lines.push(Line::default());
            lines.push(Line::styled(
                "Edits appear here as you work. Protected files show their names only.",
                palette::muted(),
            ));
            lines.push(Line::default());
            lines.push(Line::styled("F7   Inspect privacy", palette::accent()));
            lines.push(Line::styled("Tab  Switch panels", palette::muted()));
            f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), area);
            return;
        }
        let (added, removed) = self
            .files
            .iter()
            .fold((0, 0), |(a, r), f| (a + f.added, r + f.removed));
        lines.push(Line::from(vec![
            Span::styled(
                format!("{} file(s)", self.files.len()),
                Style::new().add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  +{added}"), Style::new().fg(GOOD)),
            Span::styled(format!(" −{removed}"), Style::new().fg(BAD)),
            Span::styled("   Ctrl-↑↓ pick", palette::muted()),
        ]));
        let shown_files = (area.height as usize / 3).clamp(3, 12);
        let start = self.file.saturating_sub(shown_files - 1);
        for (i, file) in self.files.iter().enumerate().skip(start).take(shown_files) {
            let (mark, colour) = match (file.held, file.status) {
                (Some(_), _) => ("◦", HELD),
                (None, changes::Status::Created) => ("+", GOOD),
                (None, changes::Status::Deleted) => ("−", BAD),
                (None, changes::Status::Unchanged) => ("=", MUTED),
                (None, changes::Status::ByCommand) => ("⚙", WARN),
                (None, changes::Status::Edited) => ("●", ACCENT),
            };
            let mut spans = vec![
                Span::styled(if i == self.file { "› " } else { "  " }, palette::accent()),
                Span::styled(format!("{mark} "), Style::new().fg(colour)),
            ];
            let name_style = if i == self.file {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            spans.push(Span::styled(crate::term::safe(&file.path), name_style));
            if declass_fs::triggers::classify(std::path::Path::new(&file.path)).is_some() {
                spans.push(Span::styled("  runs later", Style::new().fg(WARN)));
            }
            if file.held.is_some() {
                spans.push(Span::styled("  held locally", Style::new().fg(HELD)));
            } else {
                if file.added > 0 {
                    spans.push(Span::styled(
                        format!("  +{}", file.added),
                        Style::new().fg(GOOD),
                    ));
                }
                if file.removed > 0 {
                    spans.push(Span::styled(
                        format!(" −{}", file.removed),
                        Style::new().fg(BAD),
                    ));
                }
            }
            lines.push(Line::from(spans));
        }
        lines.push(Line::styled("─".repeat(width), palette::muted()));
        if let Some(file) = self.files.get(self.file) {
            if let Some(held) = file.held {
                let why = match held {
                    changes::Held::Sensitive => "it matches the sensitivity rules",
                    changes::Held::Derived => "a command that could read sensitive data wrote it",
                };
                lines.push(Line::styled(
                    "held locally",
                    Style::new().fg(HELD).add_modifier(Modifier::BOLD),
                ));
                lines.push(Line::styled(
                    format!("{why}; its content is not shown."),
                    palette::muted(),
                ));
            } else {
                if let Some(t) = declass_fs::triggers::classify(std::path::Path::new(&file.path)) {
                    lines.push(Line::styled(
                        format!("runs later: {}; review it before that tool runs.", t.runner),
                        Style::new().fg(WARN),
                    ));
                }
                let numbers = file
                    .rows
                    .iter()
                    .filter_map(|r| r.old.max(r.new))
                    .max()
                    .unwrap_or(1)
                    .to_string()
                    .len();
                // Paragraph clips each unwrapped row to one screen line. Only
                // format the rows that can actually fit below the file list.
                let visible_rows = (area.height as usize).saturating_sub(lines.len());
                for r in file.rows.iter().skip(self.diff_scroll).take(visible_rows) {
                    let n = r
                        .new
                        .or(r.old)
                        .map_or(" ".repeat(numbers), |n| format!("{n:>numbers$}"));
                    let text = crate::term::safe(&r.text);
                    let line = match r.kind {
                        changes::RowKind::Hunk => {
                            Line::styled(format!("{:┄<numbers$} {text}", ""), palette::muted())
                        }
                        changes::RowKind::Note => Line::styled(
                            format!("{n} {text}"),
                            palette::muted().add_modifier(Modifier::ITALIC),
                        ),
                        changes::RowKind::Added => {
                            band(&n, '+', &text, GOOD, Color::Rgb(16, 44, 24), width)
                        }
                        changes::RowKind::Removed => {
                            band(&n, '-', &text, BAD, Color::Rgb(52, 16, 16), width)
                        }
                        changes::RowKind::Context => Line::from(vec![
                            Span::styled(format!("{n} "), palette::muted()),
                            Span::raw(format!("  {text}")),
                        ]),
                    };
                    lines.push(line);
                }
            }
        }
        f.render_widget(Paragraph::new(lines), area);
    }
}

/// A diff row as a full-width band.
fn band(n: &str, sign: char, text: &str, fg: Color, bg: Color, width: usize) -> Line<'static> {
    let body = format!("{sign} {text}");
    let used = n.chars().count() + 1 + body.chars().count();
    Line::from(vec![
        Span::styled(format!("{n} "), palette::muted()),
        Span::styled(
            format!("{body}{}", " ".repeat(width.saturating_sub(used))),
            Style::new().fg(fg).bg(bg),
        ),
    ])
}

fn draw_session(f: &mut Frame<'_>, area: Rect, s: &Status, scroll: &mut usize) {
    if s.session.is_empty() {
        f.render_widget(
            Paragraph::new(Line::styled(
                "The session starts with your first message.",
                palette::muted(),
            ))
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let row = |k: &str, v: String| {
        Line::from(vec![
            Span::styled(format!("{k:<15}"), palette::muted()),
            Span::raw(v),
        ])
    };
    let thousands = |n: u64| {
        let s = n.to_string();
        let mut out = String::new();
        for (i, c) in s.chars().enumerate() {
            if i > 0 && (s.len() - i).is_multiple_of(3) {
                out.push(',');
            }
            out.push(c);
        }
        out
    };
    let [budget, time, facts] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(3),
        Constraint::Min(3),
    ])
    .areas(area);
    let gauge = |f: &mut Frame<'_>, area: Rect, label: String, ratio: f64| {
        let colour = if ratio >= 0.9 {
            BAD
        } else if ratio >= 0.7 {
            WARN
        } else {
            GOOD
        };
        let [text, bar] =
            Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
        f.render_widget(Paragraph::new(label), text);
        f.render_widget(
            Gauge::default()
                .ratio(ratio.clamp(0.0, 1.0))
                .label("")
                .gauge_style(Style::new().fg(colour).bg(Color::Black)),
            bar,
        );
    };
    let request_ratio = if s.budget_requests > 0 {
        s.requests as f64 / s.budget_requests as f64
    } else {
        0.0
    };
    gauge(
        f,
        budget,
        format!(
            "{} requests  {} of {}",
            if s.mode == "top clearance" {
                "local model"
            } else {
                "frontier"
            },
            s.requests,
            s.budget_requests
        ),
        request_ratio,
    );
    let time_ratio = if s.budget_minutes > 0 {
        s.worked_secs as f64 / (s.budget_minutes as f64 * 60.0)
    } else {
        0.0
    };
    gauge(
        f,
        time,
        format!(
            "working time  {}m{:02}s of {}m",
            s.worked_secs / 60,
            s.worked_secs % 60,
            s.budget_minutes
        ),
        time_ratio,
    );
    let mut lines = Vec::new();
    if let Some(goal) = &s.goal {
        let safe = crate::term::safe(goal).replace('\n', " ");
        let mut chars = safe.chars();
        let mut summary: String = chars.by_ref().take(240).collect();
        if chars.next().is_some() {
            summary.push('…');
        }
        lines.push(row("goal", summary));
        lines.push(Line::default());
    }
    lines.extend(vec![
        row("session", s.session.clone()),
        row("mode", s.mode.clone()),
        row(
            "frontier",
            if s.mode == "top clearance" {
                "off".into()
            } else {
                crate::term::safe(&s.frontier)
            },
        ),
        row(
            "local model",
            s.local
                .as_deref()
                .map(crate::term::safe)
                .unwrap_or_else(|| "none".into()),
        ),
        Line::default(),
        row("turns", s.turns.to_string()),
        row("requests", s.requests.to_string()),
        row("tool calls", s.tool_calls.to_string()),
        row(
            "tokens in",
            format!(
                "{} ({} cached)",
                thousands(s.tokens_in),
                thousands(s.tokens_cached)
            ),
        ),
        row("tokens out", thousands(s.tokens_out)),
        row(
            "each turn",
            format!("at most {} requests", s.turn_budget_requests),
        ),
    ]);
    let rows = lines
        .iter()
        .flat_map(|l| super::ansi::wrap(l, facts.width.max(1) as usize))
        .collect::<Vec<_>>();
    *scroll = (*scroll).min(rows.len().saturating_sub(facts.height as usize));
    let page = rows
        .into_iter()
        .skip(*scroll)
        .take(facts.height as usize)
        .collect::<Vec<_>>();
    f.render_widget(Paragraph::new(page), facts);
}

#[cfg(test)]
mod tests {
    use super::*;
    use declass_agent::journal::WriteJournal;
    use declass_agent::transcript::Transcript;
    use declass_boundary::model::{Item, ToolCall};
    use ratatui::{Terminal, backend::TestBackend};
    use serde_json::json;

    #[test]
    fn long_changes_view_keeps_scrolled_rows_and_last_line_reachable() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("workspace");
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&ws).unwrap();
        let mut journal = WriteJournal::open(&run_dir).unwrap();
        let content = (1..=2_000)
            .map(|n| format!("unique row {n:04}\n"))
            .collect::<String>();
        journal
            .write(
                &ws,
                std::path::Path::new("long.txt"),
                content.as_bytes(),
                &declass_fs::Precondition::Any,
            )
            .unwrap();
        let mut panel = Panel::default();
        panel.attach(
            ws,
            run_dir,
            dir.path().join("audit.jsonl"),
            Policy::default(),
            &[],
        );
        panel.tab = Some(Tab::Changes);
        let mut terminal = Terminal::new(TestBackend::new(64, 20)).unwrap();
        let mut show = |panel: &mut Panel| {
            terminal
                .draw(|frame| panel.draw(frame, frame.area(), &Status::default()))
                .unwrap();
            terminal
                .backend()
                .buffer()
                .content
                .chunks(64)
                .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let first = show(&mut panel);
        assert!(
            first.contains("long.txt") && first.contains("unique row 0001"),
            "{first}"
        );
        assert!(!first.contains("unique row 0020"));
        panel.scroll_diff(1_000);
        let middle = show(&mut panel);
        assert!(middle.contains("unique row 1000"), "{middle}");
        panel.scroll_diff(isize::MAX);
        let last = show(&mut panel);
        assert!(
            last.contains("long.txt") && last.contains("unique row 2000"),
            "{last}"
        );
    }

    #[test]
    fn resume_loads_privacy_events_and_session_shows_live_requests() {
        let dir = tempfile::tempdir().unwrap();
        let t = Transcript::open(dir.path()).unwrap();
        t.append(&Entry::Item {
            item: Item::Assistant {
                text: String::new(),
                reasoning: None,
                replay: None,
                tool_calls: vec![ToolCall {
                    id: "read1".into(),
                    name: "read_file".into(),
                    arguments: json!({"path":"spec.md"}).as_object().unwrap().clone(),
                    raw_arguments: String::new(),
                }],
            },
        })
        .unwrap();
        t.append(&Entry::Item {
            item: Item::ToolResult {
                call_id: "read1".into(),
                content: "specification".into(),
            },
        })
        .unwrap();
        let history = Transcript::read(dir.path()).unwrap();
        let live_usage = Entry::Usage {
            turn: 1,
            usage: Default::default(),
            interventions: vec![],
        };
        // The session has already written this entry while its earlier Attach
        // message is still queued. The snapshot must not read it a second time.
        t.append(&live_usage).unwrap();
        let mut panel = Panel::default();
        panel.attach(
            dir.path().to_owned(),
            dir.path().to_owned(),
            dir.path().join("audit.jsonl"),
            Policy::default(),
            &history,
        );
        let mut terminal = Terminal::new(TestBackend::new(64, 38)).unwrap();
        let mut show = |panel: &mut Panel| {
            terminal
                .draw(|f| {
                    panel.draw(
                        f,
                        f.area(),
                        &Status {
                            session: "test".into(),
                            budget_requests: 1500,
                            turn_budget_requests: 300,
                            ..Default::default()
                        },
                    )
                })
                .unwrap();
            terminal
                .backend()
                .buffer()
                .content
                .chunks(64)
                .map(|row| row.iter().map(|c| c.symbol()).collect::<String>())
                .collect::<Vec<_>>()
                .join("\n")
        };
        panel.tab = Some(Tab::Privacy);
        assert!(show(&mut panel).contains("spec.md"));
        panel.entry(&live_usage);
        panel.tab = Some(Tab::Session);
        let view = show(&mut panel);
        // The live entry counts once, though the transcript holds it too.
        assert!(view.contains("frontier requests  1 of 1500"), "{view}");
        assert!(!view.contains('$'), "{view}");
        panel.scroll_diff(isize::MAX);
        assert!(show(&mut panel).contains("at most 300 requests"));
    }
}
