// SPDX-License-Identifier: GPL-3.0-or-later
//! Screens generated from the settings registry: which screen shows a key, the
//! settings table with each value's origin, the detail pane, the doctor pane
//! (Models) and the path tester (Sensitivity).

use crate::app::{App, Tab};
use crate::ui::origin_name;
use declass_boundary::policy::RuleKind;
use declass_config::{Direction, Kind, REGISTRY, Scope, Setting};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Cell, Paragraph, Row, Table, TableState, Wrap};
use std::path::Path;

/// The screen that shows `key`, by its section. Every registered key has one
/// (a test enforces it), so a new setting appears without TUI changes.
pub fn screen_of(key: &str) -> Option<Tab> {
    match key.split('.').next()? {
        "frontier" | "local" | "clearance" => Some(Tab::Models),
        "sensitivity" | "images" => Some(Tab::Sensitivity),
        "ip" => Some(Tab::Ip),
        "limits" | "session" | "context" | "checks" | "sandbox" | "network" | "oversight"
        | "web" | "git" | "mcp" | "lsp" | "subagents" | "explore" | "review" | "extensions" => {
            Some(Tab::Limits)
        }
        "data" => Some(Tab::Data),
        _ => None,
    }
}

/// The registry settings on `tab`, in registry order.
pub fn keys(tab: Tab) -> Vec<&'static Setting> {
    REGISTRY
        .iter()
        .filter(|s| screen_of(s.key) == Some(tab))
        .collect()
}

pub(crate) fn kind_text(kind: Kind) -> String {
    match kind {
        Kind::Bool => "true or false".into(),
        Kind::Int { min, max } => format!("whole number {min}..={max}"),
        Kind::Float { min, max } => format!("number {min}..={max}"),
        Kind::Str => "text".into(),
        Kind::List => "list of strings, as a TOML array".into(),
        Kind::Patterns => "list of regular expressions, as a TOML array".into(),
        Kind::Choice(opts) => format!("one of {}", opts.join(", ")),
    }
}

fn scope_text(s: &Setting) -> String {
    match (s.scope, s.direction) {
        (Scope::Owner, _) => "owner config only; a project file may never set it".into(),
        (Scope::Project, Direction::Any) => "owner or project config".into(),
        (Scope::Project, d) => format!(
            "owner or project config; a project may only {}",
            match d {
                Direction::AddOnly => "add entries",
                Direction::OnlyTrue => "turn it on",
                Direction::OnlyFalse => "turn it off",
                Direction::OnlyLaterChoice => "choose a stricter option",
                _ => "lower it",
            }
        ),
    }
}

pub(crate) fn draw(f: &mut Frame, app: &mut App, area: Rect) {
    let tab = app.tab;
    let settings = app.visible_settings();
    let count = settings.len();
    let wide = area.width >= 118 && matches!(tab, Tab::Models | Tab::Sensitivity);
    let [left, sidebar] = if wide {
        Layout::horizontal([Constraint::Percentage(57), Constraint::Fill(1)]).areas(area)
    } else {
        [area, Rect::default()]
    };
    let table_rows = count.min(usize::from(left.height)) as u16;
    let bottom_height = (left.height / 2)
        .clamp(5, 11)
        .max(
            left.height
                .saturating_sub(table_rows.saturating_add(3).max(5)),
        )
        .min(18);
    let [table_area, bottom] =
        Layout::vertical([Constraint::Min(5), Constraint::Length(bottom_height)]).areas(left);
    let show_rules = table_area.width >= 90;
    let key_width = keys(tab)
        .iter()
        .map(|s| s.key.len())
        .max()
        .unwrap_or(20)
        .min(usize::from(table_area.width.saturating_sub(30))) as u16;
    let rules_width = if show_rules { 19 } else { 0 };
    let room = table_area
        .width
        .saturating_sub(key_width + 8 + 5 + rules_width);
    let rows = settings.into_iter().map(|s| {
        let value = app
            .cfg
            .value(s.key)
            .map(ToString::to_string)
            .unwrap_or_default();
        let origin = app.cfg.origin(s.key);
        let mut flags = String::new();
        if s.scope == Scope::Owner {
            flags.push_str("owner-only ");
        }
        if s.confirm {
            flags.push_str("confirm");
        }
        Row::new(vec![
            Cell::from(crate::ui::fit(s.key, key_width as usize)),
            Cell::from(crate::ui::fit(&value, room as usize)),
            Cell::from(origin_name(origin)).style(match origin_name(origin) {
                "default" => Style::new(),
                _ => Style::new().fg(Color::Cyan),
            }),
            Cell::from(flags).style(Style::new().fg(Color::Yellow)),
        ])
    });
    let table = Table::new(
        rows,
        [
            Constraint::Length(key_width),
            Constraint::Fill(1),
            Constraint::Length(8),
            Constraint::Length(rules_width),
        ],
    )
    .header(
        Row::new(["setting", "value", "from", "rules"])
            .style(Style::new().add_modifier(Modifier::BOLD)),
    )
    .row_highlight_style(
        Style::new()
            .fg(Color::LightCyan)
            .add_modifier(Modifier::REVERSED | Modifier::BOLD),
    )
    .block(
        crate::ui::frame()
            .title(if app.filter.is_empty() {
                format!(" {} settings ", tab.title())
            } else {
                format!(
                    " / {} · Esc clear ",
                    crate::ui::fit(&app.filter, table_area.width.saturating_sub(32) as usize)
                )
            })
            .title(
                Line::from(format!(
                    " {} / {count} ",
                    (app.rows[tab.index()] + 1).min(count)
                ))
                .right_aligned(),
            ),
    );
    let mut state = TableState::default().with_selected(Some(app.rows[tab.index()]));
    f.render_stateful_widget(table, table_area, &mut state);
    if count == 0 {
        let empty = table_area.inner(ratatui::layout::Margin::new(2, 1));
        f.render_widget(
            Line::styled(
                "No matching settings · Esc clears the filter",
                Style::new().fg(Color::Yellow),
            ),
            Rect {
                y: empty.y + 1,
                height: 1,
                ..empty
            },
        );
    }
    let [detail, side] = if matches!(tab, Tab::Limits | Tab::Data) && bottom.width < 90 {
        [bottom, Rect::default()]
    } else if wide {
        [bottom, sidebar]
    } else {
        Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)]).areas(bottom)
    };
    draw_detail(f, app, detail);
    if side.is_empty() {
        return;
    }
    match tab {
        Tab::Models => crate::models::draw(f, app, side),
        Tab::Sensitivity if app.sample_panel => draw_sample(f, app, side),
        Tab::Sensitivity => draw_tester(f, app, side),
        _ => f.render_widget(
            Paragraph::new(help_for(tab))
                .wrap(Wrap { trim: false })
                .block(crate::ui::frame().title(" Shortcuts ")),
            side,
        ),
    }
}

fn help_for(tab: Tab) -> &'static str {
    match tab {
        Tab::Limits => {
            "Find a setting with /\n\nnetwork.     Outbound destinations\noversight.   Action approvals\nsandbox.     Command access\nlimits.      Time and request budgets\n\nOwner grants apply at the next network check. Managed changes require restart."
        }
        _ => {
            "x   Review runs past retention\nX   Review every run\n\nDeletion removes raw data and keeps audit logs. A project can only shorten retention."
        }
    }
}

fn draw_detail(f: &mut Frame, app: &mut App, area: Rect) {
    let Some(s) = app.selected_setting() else {
        return;
    };
    if app.detail_key != Some(s.key) {
        app.detail_key = Some(s.key);
        app.detail_scroll = 0;
    }
    let origin = app.cfg.origin(s.key);
    let file = match origin_name(origin) {
        "owner" => format!(", file {}", app.paths.owner.display()),
        "project" => format!(", file {}", app.paths.project.display()),
        _ => String::new(),
    };
    let mut lines = vec![
        Line::from(Span::styled(
            s.key,
            Style::new().add_modifier(Modifier::BOLD),
        )),
        Line::from(s.help),
        Line::from(format!("type: {}", kind_text(s.kind))),
        Line::from(format!("default: {}", s.default)),
        Line::from(format!("from: {}{file}", origin_name(origin))),
        Line::from(format!("scope: {}", scope_text(s))),
    ];
    if let Some(rule) = app.cfg.policy_rule(s.key) {
        lines.push(Line::styled(
            format!("policy: {rule}"),
            Style::new().fg(Color::Yellow),
        ));
    }
    if s.confirm {
        lines.push(Line::styled(
            "loosening it needs confirmation, shows a policy diff and is audited",
            Style::new().fg(Color::Yellow),
        ));
    }
    let width = area.width.saturating_sub(2) as usize;
    let height = area.height.saturating_sub(2) as usize;
    let rows: Vec<_> = lines
        .into_iter()
        .flat_map(|line| crate::workspace::ansi::wrap_widths(&line, width, width))
        .collect();
    app.detail_max = rows.len().saturating_sub(height);
    app.detail_scroll = app.detail_scroll.min(app.detail_max);
    let mut block = crate::ui::frame().title(" Setting ");
    if app.detail_max > 0 {
        block = block.title_bottom(format!(
            " ←→ scroll {}/{} ",
            app.detail_scroll + 1,
            app.detail_max + 1
        ));
    }
    f.render_widget(
        Paragraph::new(rows[app.detail_scroll..].to_vec()).block(block),
        area,
    );
}

/// What the effective policy decides for `path`, with the patterns that matched.
pub(crate) fn tester_lines(app: &App, path: &str) -> Vec<String> {
    let policy = app.policy();
    let p = Path::new(path);
    // The rules that matched, as runtime matches them (names in Unicode
    // normalization form C); secret sinks match as written.
    let rules = policy.rules_for(p);
    let listed = |hits: Vec<&str>| -> String {
        if hits.is_empty() {
            String::new()
        } else {
            let hits: Vec<String> = hits.iter().map(|g| format!("\"{g}\"")).collect();
            format!(" ({})", hits.join(", "))
        }
    };
    let matching = |kinds: &[RuleKind]| {
        listed(
            rules
                .iter()
                .filter(|r| kinds.contains(&r.kind))
                .map(|r| r.glob)
                .collect(),
        )
    };
    let sinks = || {
        listed(
            policy
                .secret_sinks
                .iter()
                .filter(|g| declass_boundary::policy::glob_match(g, path))
                .map(String::as_str)
                .collect(),
        )
    };
    let yes = |b: bool| if b { "yes" } else { "no" };
    vec![
        format!("path: {path}"),
        format!(
            "sensitive: {}{}",
            yes(policy.is_sensitive_path(p)),
            matching(&[RuleKind::Sensitive, RuleKind::Protected])
        ),
        format!("secret sink: {}{}", yes(policy.is_secret_sink(p)), sinks()),
        format!(
            "secret-bearing name: {}",
            yes(declass_boundary::policy::is_secret_bearing(p))
        ),
        format!(
            "IP level: {}{}",
            crate::ip::level_name(policy.ip_level(p)),
            matching(&[RuleKind::Sealed, RuleKind::InterfaceOnly])
        ),
    ]
}

fn draw_tester(f: &mut Frame, app: &App, area: Rect) {
    let editing = matches!(app.mode, crate::app::Mode::Tester);
    let lines: Vec<Line> = if app.tester.is_empty() && !editing {
        vec![Line::from(
            "t tests a path against the sensitivity globs, secret sinks and IP levels",
        )]
    } else {
        tester_lines(app, &app.tester)
            .into_iter()
            .map(Line::from)
            .collect()
    };
    let title = if editing {
        " path tester (typing; Enter or Esc ends) "
    } else {
        " path tester "
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(crate::ui::frame().title(title)),
        area,
    );
}

/// What the detectors would replace in `text`: the text with placeholders,
/// then each replaced value and the detector that found it. The built-in
/// detectors follow the effective toggles; custom patterns are the effective
/// `sensitivity.custom_patterns`.
pub(crate) fn sample_lines(app: &App, text: &str) -> Vec<String> {
    use declass_boundary::detect::{CustomPatterns, Detectors, Kind, scan_with};
    let patterns = app
        .cfg
        .list("sensitivity.custom_patterns")
        .unwrap_or_default();
    let custom = match CustomPatterns::compile(&patterns) {
        Ok(c) => c,
        Err(e) => return vec![format!("custom patterns do not compile: {e}")],
    };
    let d = Detectors {
        secrets: app.cfg.bool("sensitivity.detect_secrets").unwrap_or(true),
        pii: app.cfg.bool("sensitivity.detect_pii").unwrap_or(true),
        entropy: app.cfg.bool("sensitivity.detect_entropy").unwrap_or(true),
    };
    let findings = scan_with(text, d, &custom);
    let mut counters = std::collections::BTreeMap::<Kind, usize>::new();
    let mut shown = String::new();
    let mut found = Vec::new();
    let mut at = 0;
    for f in &findings {
        let n = counters.entry(f.kind).or_default();
        *n += 1;
        let placeholder = format!("⟨{}:{n}⟩", f.kind.tag());
        shown.push_str(&text[at..f.start]);
        shown.push_str(&placeholder);
        at = f.end;
        let value = &text[f.start..f.end];
        let by = patterns
            .iter()
            .find(|p| {
                regex::Regex::new(p)
                    .ok()
                    .and_then(|re| re.find(value))
                    .is_some_and(|m| m.start() == 0 && m.end() == value.len())
            })
            .map_or_else(
                || {
                    let rule = f
                        .label
                        .as_deref()
                        .and_then(|l| declass_boundary::rules::imported().by_label(l));
                    match rule {
                        Some(r) => format!("imported rule {}", r.id()),
                        None => format!("{:?} detector", f.kind).to_lowercase(),
                    }
                },
                |p| format!("custom pattern \"{p}\""),
            );
        found.push(format!("  {value} -> {placeholder} ({by})"));
    }
    shown.push_str(&text[at..]);
    let mut out = vec![format!("sent as: {shown}")];
    if found.is_empty() {
        out.push("nothing here would be replaced".into());
    } else {
        out.push(format!("{} value(s) replaced:", found.len()));
        out.extend(found);
    }
    out.push(
        "in sensitive content (matching files, command output) names, long numbers and \
identifiers are replaced as well"
            .into(),
    );
    out
}

fn draw_sample(f: &mut Frame, app: &App, area: Rect) {
    let editing = matches!(app.mode, crate::app::Mode::Sample);
    let lines: Vec<Line> = if app.sample.is_empty() && !editing {
        vec![Line::from(
            "s tests sample text against the detectors and custom patterns",
        )]
    } else {
        sample_lines(app, &app.sample)
            .into_iter()
            .map(Line::from)
            .collect()
    };
    let title = if editing {
        " text tester (typing; Enter or Esc ends) "
    } else {
        " text tester "
    };
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(crate::ui::frame().title(title)),
        area,
    );
}
