// SPDX-License-Identifier: GPL-3.0-or-later
//! The shared setup frame and the privacy chooser.
use super::*;
use ratatui::widgets::{Borders, Cell, List, ListItem, ListState, Row, Table};
use unicode_width::UnicodeWidthStr;

const ACCENT: Style = Style::new()
    .fg(Color::LightCyan)
    .add_modifier(Modifier::BOLD);
const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const ATTENTION: Style = Style::new().fg(Color::Yellow);

/// Keep the diagnostic on one row, including when a model ID contains wide glyphs.
fn fit(text: &str, width: usize) -> String {
    let mut text = safe(text).replace('\n', " ");
    if text.width() > width {
        while text.width() >= width && !text.is_empty() {
            text.pop();
        }
        text.push('…');
    }
    text
}

impl Wizard {
    pub(super) fn frame(&self, f: &mut Frame) -> Rect {
        let terminal = f.area();
        let w = terminal
            .width
            .min(if self.step == Step::Welcome { 82 } else { 96 });
        let pad_x = if w >= 60 { 2 } else { 1 };
        let pad_y = u16::from(terminal.height >= 20);
        let width = usize::from(w.saturating_sub(2 + 2 * pad_x)).max(1);
        let height = if self.step == Step::Welcome {
            23
        } else {
            // Size to actual folded content, with room for the stepper, help
            // and any status message. Never cap a review below the terminal.
            let review = matches!(self.step, Step::Review | Step::Saving);
            let limit = if review {
                terminal.height
            } else {
                terminal.height.min(32)
            };
            let rows: usize = self
                .text(width, usize::from(limit))
                .iter()
                .map(|l| fold(l, width, 0).len())
                .sum();
            let extra = self.message.as_ref().map_or(0, |(_, s)| {
                fold(&Line::raw(s.clone()), width, 0).len().min(4) + 1
            });
            (rows + extra + 6 + 2 * usize::from(pad_y)).clamp(14, usize::from(limit.max(14))) as u16
        };
        let [column] = Layout::horizontal([Constraint::Length(w)])
            .flex(Flex::Center)
            .areas(terminal);
        let [outer] = Layout::vertical([Constraint::Length(height.min(terminal.height))])
            .flex(Flex::Center)
            .areas(column);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(Color::Cyan))
            .title(Line::from(vec![
                Span::styled(" ◆ DECLASS", ACCENT),
                Span::raw(" / Setup "),
            ]));
        let content = block.inner(outer).inner(Margin::new(pad_x, pad_y));
        f.render_widget(block, outer);
        content
    }

    pub(super) fn steps(&self, f: &mut Frame, area: Rect) {
        let current = match self.step {
            Step::Welcome | Step::Enterprise => 0,
            Step::Review | Step::Saving | Step::Saved => 2,
            _ => 1,
        };
        let titles = if area.width >= 34 {
            ["01 Privacy", "02 Models", "03 Review"]
        } else {
            ["Privacy", "Models", "Review"]
        };
        let tabs = Tabs::new(titles)
            .select(current)
            .padding("", "")
            .divider(if area.width >= 42 {
                "   ›   "
            } else {
                " › "
            })
            .highlight_style(ACCENT.add_modifier(Modifier::UNDERLINED));
        f.render_widget(tabs, area);
    }

    pub(super) fn landing(&self, f: &mut Frame, area: Rect) {
        let spacious = area.height >= 19 && area.width >= 60;
        let brief = area.height < 15 || area.width < 52;
        let gap = u16::from(area.height >= 15);
        let rows = if brief {
            3
        } else if spacious {
            9
        } else {
            6
        };
        let [steps, _, heading, _, modes, detail, status, footer] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(gap),
            Constraint::Length(1),
            Constraint::Length(gap),
            Constraint::Length(rows),
            Constraint::Length(u16::from(brief)),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(area);
        self.steps(f, steps);
        let heading_text = if area.width >= 58 {
            "Secure coding starts here. Choose how your code is handled."
        } else {
            "Choose a privacy mode"
        };
        f.render_widget(Line::styled(heading_text, BOLD), heading);

        let local_required = self.found.as_ref().is_some_and(|s| s.local_required);
        let choices = [
            (
                "Protected hybrid",
                if local_required {
                    "Disabled by local-only policy"
                } else if spacious {
                    "Cloud writes code. A local model reads protected files."
                } else {
                    "Cloud coding, local file review"
                },
            ),
            (
                "Local only",
                if spacious {
                    "One local model handles the task. No cloud model."
                } else {
                    "Use a local model for all work"
                },
            ),
            (
                "Managed enterprise",
                if spacious {
                    "Check enrollment for the separate Enterprise build."
                } else {
                    "Separate build · enrollment help"
                },
            ),
        ];
        let items = choices.iter().enumerate().map(|(i, &(name, note))| {
            let label = if i == self.cursor {
                ACCENT.add_modifier(Modifier::REVERSED)
            } else {
                BOLD
            };
            let mut lines = vec![Line::styled(format!(" {name} "), label)];
            if !brief {
                let style = if i == 0 && local_required {
                    ATTENTION
                } else {
                    Style::new()
                };
                lines.push(Line::styled(format!(" {note}"), style));
            }
            if spacious {
                lines.push(Line::default());
            }
            ListItem::new(lines)
        });
        let list = List::new(items)
            .highlight_symbol("› ")
            .repeat_highlight_symbol(false)
            .highlight_style(Style::new().fg(Color::LightCyan));
        let mut state = ListState::default().with_selected(Some(self.cursor));
        f.render_stateful_widget(list, modes, &mut state);
        if brief {
            f.render_widget(
                Line::from(fit(choices[self.cursor].1, detail.width.into())),
                detail,
            );
        }
        self.discovery(f, status);
        let help = match area.width {
            0..=36 => "↑↓  Enter  r scan  q quit",
            37..=50 => "↑↓ move  Enter choose  r scan  q quit",
            _ => "↑↓ Move    Enter Choose    r Rescan    q Quit",
        };
        f.render_widget(Line::styled(help, ACCENT), footer);
    }

    fn discovery(&self, f: &mut Frame, mut area: Rect) {
        if area.height >= 5 {
            let header = Block::new()
                .borders(Borders::TOP)
                .border_style(Style::new().fg(Color::Cyan))
                .title(Line::styled(" System check ", BOLD));
            let inner = header.inner(area);
            f.render_widget(header, area);
            area = inner;
        }
        let Some(found) = &self.found else {
            f.render_widget(
                Line::styled(
                    format!("{} Detecting local models…", self.spinner()),
                    ACCENT,
                ),
                area,
            );
            return;
        };
        let width = usize::from(area.width).saturating_sub(10);
        let row = |name: &str, value: &str, style| {
            Row::new([
                Cell::from(name.to_owned()).style(BOLD),
                Cell::from(fit(value, width)).style(style),
            ])
        };
        let count: usize = found.servers.iter().map(|s| s.models.len()).sum();
        let local = if let Some(c) = self.configured() {
            let permitted = found
                .network
                .as_ref()
                .is_some_and(|n| n.permits(&c.host_port));
            let label = if permitted {
                "Saved"
            } else {
                "Needs permission"
            };
            row(
                "Local",
                &format!("{label} · {} · {}", c.host_port, c.model),
                if permitted { BOLD } else { ATTENTION },
            )
        } else if let Some(s) = found.servers.iter().find(|s| !s.models.is_empty()) {
            let more = if count > 1 {
                format!(" +{}", count - 1)
            } else {
                String::new()
            };
            row(
                "Local",
                &format!("{} · {}{more}", s.backend, s.models[0]),
                Style::new().fg(Color::Green),
            )
        } else if let Some(s) = found.servers.iter().find(|s| s.needs_key) {
            row(
                "Local",
                &format!("{} · API key needed", s.backend),
                ATTENTION,
            )
        } else if let Some(p) = found.pending.first() {
            row(
                "Local",
                &if width >= 42 {
                    format!("{} · permission needed on port {}", p.label, p.port)
                } else {
                    format!("Port {} needs access", p.port)
                },
                ATTENTION,
            )
        } else if !found.servers.is_empty() {
            row(
                "Local",
                "Server found · no compatible models listed",
                ATTENTION,
            )
        } else if let Some(model) = found.installed.first() {
            row("On disk", &format!("{model} · check server"), ATTENTION)
        } else if let Some(hint) = found.idle.first() {
            row("Local", hint, ATTENTION)
        } else if found
            .network
            .as_ref()
            .is_some_and(|n| n.local_ports.is_empty())
        {
            row("Local", "No ports authorized", ATTENTION)
        } else {
            row(
                "Local",
                "No model API answered · start a server and rescan",
                ATTENTION,
            )
        };
        let keys: Vec<_> = found
            .providers
            .iter()
            .filter(|p| p.key_found)
            .map(|p| p.label.as_str())
            .collect();
        let cloud = if found.local_required {
            "Disabled by local-only policy".to_owned()
        } else if !keys.is_empty() {
            format!("keys for {}", keys.join(", "))
        } else if found.providers.iter().any(|p| p.signed_in) {
            "ChatGPT signed in".into()
        } else {
            "No credentials detected".into()
        };
        let mut lines = vec![local, row("Cloud", &cloud, Style::new())];
        if let Some(net) = &found.network {
            let policy = if net.managed {
                "Managed"
            } else {
                "Default deny"
            };
            let local_count = net.destinations.len().max(net.local_ports.len());
            let kind = if local_count == net.local_ports.len() {
                "loopback"
            } else {
                "local"
            };
            lines.push(row(
                "Network",
                &if width < 43 {
                    format!("{} local · {} cloud grants", local_count, net.cloud_grants)
                } else {
                    format!(
                        "{policy} · {} {kind} / {} cloud grants",
                        local_count, net.cloud_grants
                    )
                },
                Style::new(),
            ));
        }
        for warning in &found.warnings {
            if lines.len() >= area.height as usize {
                lines.pop();
            }
            lines.push(row("Warning", warning, ATTENTION));
        }
        f.render_widget(
            Table::new(lines, [Constraint::Length(9), Constraint::Fill(1)]),
            area,
        );
    }
}
