// SPDX-License-Identifier: GPL-3.0-or-later
//! The settings overlay's layout (inside the workspace): the screen bar, the
//! current screen, the key line with the edit prompt or the last status, and
//! the confirmation dialog.

use crate::app::{App, Mode, Tab};
use declass_config::{Origin, Proposal, Target};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Clear, Paragraph, Tabs, Wrap};
use toml::Value;
use unicode_width::UnicodeWidthStr;

/// Truncate a single terminal field by display columns, keeping grapheme clusters intact.
pub(crate) fn fit(text: &str, width: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    if width == 0 {
        return String::new();
    }
    let text = crate::term::safe(text).replace('\n', " ");
    if text.width() <= width {
        return text;
    }
    let mut out = String::new();
    let mut used = 0;
    for cluster in text.graphemes(true) {
        used += cluster.width();
        if used >= width {
            break;
        }
        out.push_str(cluster);
    }
    out.push('…');
    out
}

/// The frame of every settings screen's panel: rounded, muted (a panel that
/// shows focus or a warning sets its own border colour after it).
pub(crate) fn frame() -> Block<'static> {
    Block::bordered()
        .border_type(ratatui::widgets::BorderType::Rounded)
        .border_style(Style::new().fg(Color::DarkGray))
        .title_style(Style::new().fg(Color::LightCyan))
}

pub(crate) fn origin_name(origin: Option<Origin>) -> &'static str {
    match origin {
        Some(Origin::Default) | None => "default",
        Some(Origin::Owner) => "owner",
        Some(Origin::Project) => "project",
        Some(Origin::Policy) => "policy",
    }
}

pub(crate) fn status_style(status: &str) -> Style {
    match status.to_ascii_lowercase().as_str() {
        "pass" => Style::new().fg(Color::Green),
        "warn" => Style::new().fg(Color::Yellow),
        "fail" => Style::new().fg(Color::Red),
        _ => Style::new().fg(Color::DarkGray),
    }
}

/// Draws the screens into `area` (the workspace's overlay).
pub(crate) fn draw_in(f: &mut Frame, app: &mut App, area: Rect) {
    // A terminal shrunk below the minimum while running shows why, not a
    // clipped screen.
    if let Err(message) = crate::check_size(area.width, area.height) {
        f.render_widget(
            Paragraph::new(format!("{message}; enlarge the window to continue"))
                .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let [bar, body, keys] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(8),
        Constraint::Length(3),
    ])
    .areas(area);
    let target = match app.target {
        Target::Owner => format!(
            " edits go to: owner config ({}) ",
            app.paths.owner.display()
        ),
        Target::Project => format!(
            " edits go to: project config (tighten only) {} ",
            app.paths.project.display()
        ),
    };
    let compact = area.width < 80;
    let labels = Tab::ALL.iter().enumerate().map(|(i, t)| {
        let name = match (compact, t) {
            (true, Tab::Sensitivity) => "Sensitive",
            (true, Tab::Ip) => "IP",
            _ => t.title(),
        };
        format!("{} {name}", i + 1)
    });
    let tabs = Tabs::new(labels)
        .padding(
            if compact { "" } else { " " },
            if compact { "" } else { " " },
        )
        .select(app.tab.index())
        .highlight_style(
            Style::new()
                .fg(Color::LightCyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        )
        .block(
            frame()
                .title(Span::styled(
                    " ◆ DECLASS  /  Settings ",
                    Style::new()
                        .fg(Color::LightCyan)
                        .add_modifier(Modifier::BOLD),
                ))
                .title(Line::raw(" Esc back ").right_aligned())
                .title_bottom(fit(&target, area.width.saturating_sub(2) as usize)),
        );
    f.render_widget(tabs, bar);
    match app.tab {
        Tab::Ip => crate::ip::draw(f, app, body),
        Tab::Audit => crate::audit::draw(f, &mut app.audit, body),
        Tab::Runs => crate::runs::draw(f, &app.runs, body),
        _ => crate::settings::draw(f, app, body),
    }
    draw_keys(f, app, keys);
    match &app.mode {
        Mode::Confirm(p) => {
            app.confirm_max = draw_confirm(
                f,
                app,
                confirmation(app, p),
                area,
                "confirm loosening",
                "apply",
            );
            app.confirm_scroll = app.confirm_scroll.min(app.confirm_max);
        }
        Mode::ConfirmPurge(plan) => {
            app.confirm_max = draw_confirm(
                f,
                app,
                crate::data::confirmation(plan),
                area,
                "confirm purge",
                "delete",
            );
            app.confirm_scroll = app.confirm_scroll.min(app.confirm_max);
        }
        _ => {}
    }
}

fn key_help(app: &App) -> &'static str {
    match (&app.mode, app.tab) {
        (Mode::Filter, _) => "↑↓ select · Enter keep results · Esc clear",
        (Mode::Edit { .. }, _) => "Enter apply · Esc cancel",
        (Mode::Confirm(_), _) => "y apply this loosening change · n or Esc cancel",
        (Mode::Tester, _) => "type a workspace path · Enter or Esc done",
        (Mode::Sample, _) => "type sample text · Enter or Esc done",
        (Mode::ConfirmPurge(_), _) => "y delete · n or Esc cancel",
        (_, Tab::Models) => {
            "/ filter · Enter edit · d doctor · J/K scroll · o send probes · l detect · [ ] pick · u use · c cache · p target"
        }
        (_, Tab::Sensitivity) => {
            "/ filter · Enter edit · a add entry · t test a path · s test text · p owner/project · Tab screens · Esc back"
        }
        (_, Tab::Data) => {
            "/ filter · Enter edit · x purge old runs · X purge all runs · p owner/project · Tab screens · Esc back"
        }
        (_, Tab::Ip) => {
            "Enter open/close · i interface-only · s sealed · u unmark · p owner/project · Esc back"
        }
        (_, Tab::Audit) => "↑↓ select · Enter records · Esc runs · v verify · r reload · Esc back",
        (_, Tab::Runs) => "[ ] run · ↑↓ scroll/file · ←→ panel · J/K diff · f follow · Esc back",
        _ => "/ filter · Enter edit · a add entry · p owner/project · Tab screens · Esc back",
    }
}

fn draw_keys(f: &mut Frame, app: &App, area: Rect) {
    if let Mode::Edit {
        key,
        buffer,
        append,
    } = &app.mode
    {
        let (what, hint) = match declass_config::setting(key).map(|s| s.kind) {
            _ if *append => ("add to", "one entry".to_owned()),
            Some(declass_config::Kind::List | declass_config::Kind::Patterns) => {
                ("set", "TOML array".to_owned())
            }
            Some(declass_config::Kind::Str) | None => ("set", String::new()),
            Some(k) => ("set", crate::settings::kind_text(k)),
        };
        return draw_prompt(f, area, what, key, buffer, &hint);
    }
    let width = area.width as usize;
    let status = if matches!(app.mode, Mode::Filter) {
        format!(" / {}▏", app.filter)
    } else if app.status.is_empty() && app.tab.is_settings() {
        " ↑↓ select · ←→ scroll setting · most changes apply next session".to_owned()
    } else {
        format!(" {}", app.status)
    };
    let message = if matches!(app.mode, Mode::Filter) {
        tail(&status, width)
    } else {
        fit(&status, width)
    };
    let rows = vec![
        Line::styled(message, Style::new().fg(Color::LightCyan)),
        Line::raw(format!(" {}", key_help(app))),
    ];
    f.render_widget(Paragraph::new(rows).wrap(Wrap { trim: false }), area);
}

fn tail(text: &str, width: usize) -> String {
    use unicode_segmentation::UnicodeSegmentation;
    if text.width() <= width {
        return text.to_owned();
    }
    let mut used = 1;
    let mut at = text.len();
    for (pos, g) in text.grapheme_indices(true).rev() {
        used += g.width();
        if used > width {
            break;
        }
        at = pos;
    }
    format!("…{}", &text[at..])
}

fn draw_prompt(f: &mut Frame, area: Rect, what: &str, key: &str, buffer: &str, hint: &str) {
    let hint = if hint.is_empty() {
        String::new()
    } else {
        format!("  ({hint})")
    };
    let prefix = format!("{what} {key}: ");
    let room = (area.width as usize).saturating_sub(prefix.width() + 1);
    f.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(prefix, Style::new().add_modifier(Modifier::BOLD)),
                Span::raw(tail(&crate::term::safe(buffer), room)),
                Span::styled("_", Style::new().fg(Color::LightCyan)),
            ]),
            Line::styled(format!("Enter apply · Esc cancel{hint}"), Style::new()),
        ]),
        area,
    );
}

/// The policy diff of a change: removed and added list entries, or old and new.
pub(crate) fn diff(old: &Value, new: &Value) -> Vec<(char, String)> {
    match (old.as_array(), new.as_array()) {
        (Some(o), Some(n)) => o
            .iter()
            .filter(|e| !n.contains(e))
            .map(|e| ('-', e.to_string()))
            .chain(
                n.iter()
                    .filter(|e| !o.contains(e))
                    .map(|e| ('+', e.to_string())),
            )
            .collect(),
        _ => vec![('-', old.to_string()), ('+', new.to_string())],
    }
}

fn confirmation(app: &App, p: &Proposal) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::styled(
            "This change loosens privacy.",
            Style::new().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Line::from(""),
        Line::styled(p.key.clone(), Style::new().add_modifier(Modifier::BOLD)),
    ];
    for (sign, text) in diff(&p.old, &p.new) {
        let color = if sign == '-' {
            Color::Red
        } else {
            Color::Green
        };
        lines.push(Line::styled(
            format!("  {sign} {text}"),
            Style::new().fg(color),
        ));
    }
    lines.extend([
        Line::from(""),
        Line::from(format!(
            "weakens: {}",
            p.weakens.as_deref().unwrap_or_default()
        )),
        Line::from(format!("writes: {}", app.paths.owner.display())),
        Line::from(format!(
            "recorded in: {}",
            app.paths.config_audit().display()
        )),
    ]);
    lines
}

fn draw_confirm(
    f: &mut Frame,
    app: &App,
    lines: Vec<Line<'static>>,
    within: Rect,
    title: &str,
    action: &str,
) -> usize {
    let area = within.centered(
        Constraint::Length(within.width.saturating_sub(4).min(100)),
        Constraint::Length(within.height.saturating_sub(2).min(32)),
    );
    f.render_widget(Clear, area);
    let w = area.width.saturating_sub(4) as usize;
    let rows: Vec<_> = lines
        .into_iter()
        .flat_map(|l| crate::workspace::ansi::wrap_widths(&l, w, w))
        .collect();
    let height = area.height.saturating_sub(2) as usize;
    let max = rows.len().saturating_sub(height);
    let pos = app.confirm_scroll.min(max);
    let hint = if max > 0 {
        format!(
            " ↑↓ scroll {}/{}   y {action}    n cancel ",
            pos + 1,
            max + 1
        )
    } else {
        format!(" y {action}    n cancel ")
    };
    let block = frame()
        .padding(ratatui::widgets::Padding::horizontal(1))
        .title(format!(" {title} "))
        .title_style(Style::new().fg(Color::LightRed))
        .title_bottom(hint)
        .border_style(Style::new().fg(Color::LightRed));
    f.render_widget(Paragraph::new(rows[pos..].to_vec()).block(block), area);
    max
}
