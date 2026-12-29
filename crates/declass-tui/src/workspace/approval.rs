// SPDX-License-Identifier: GPL-3.0-or-later
//! A decision belongs to one tool call. Only its prepared transcript view
//! may appear here. No workspace reads, model calls or second audit trail.
use super::cells::{
    Body, Kind,
    palette::{self, ACCENT, BAD, GOOD, WARN},
};
use super::{State, ansi, view};
use ratatui::Frame;
use ratatui::crossterm::event::{Event, KeyCode, KeyEventKind, KeyModifiers, MouseEventKind};
use ratatui::layout::{Constraint, Layout, Margin, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Clear, List, ListState, Paragraph, Scrollbar, ScrollbarOrientation,
    ScrollbarState,
};
use std::fs::File;

#[derive(Default)]
pub(super) struct Review {
    rows: Vec<Line<'static>>,
    width: u16,
    offset: usize,
    last: usize,
    page: usize,
    visible: bool,
    answered: bool,
}

impl Review {
    pub(super) fn invalidate(&mut self) {
        self.visible = false;
    }

    fn scroll(&mut self, by: isize) {
        self.offset = self.offset.saturating_add_signed(by).min(self.last);
    }
}

impl State {
    pub(super) fn approval_event(&mut self, ev: Event, tty: &mut File) {
        self.input_epoch = self.input_epoch.wrapping_add(1);
        if let Event::Resize(..) = ev {
            self.review.invalidate();
            self.approve = false;
            return;
        }
        if self.review.answered {
            return;
        }
        if let Event::Mouse(mouse) = ev {
            match mouse.kind {
                MouseEventKind::ScrollUp => self.review.scroll(-3),
                MouseEventKind::ScrollDown => self.review.scroll(3),
                _ => {}
            }
            return;
        }
        let Event::Key(k) = ev else { return };
        if k.kind == KeyEventKind::Release {
            return;
        }
        let ctrl = k.modifiers.contains(KeyModifiers::CONTROL);
        let ready = self.answering && self.review.visible && self.question.is_some();
        let step = self.review.page.saturating_sub(1).max(1) as isize;
        match k.code {
            KeyCode::PageUp => self.review.scroll(-step),
            KeyCode::PageDown => self.review.scroll(step),
            KeyCode::Home => self.review.offset = 0,
            KeyCode::End => self.review.offset = self.review.last,
            KeyCode::Char('j') => self.review.scroll(1),
            KeyCode::Char('k') => self.review.scroll(-1),
            KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right | KeyCode::Tab
                if ready && k.kind == KeyEventKind::Press =>
            {
                self.approve = !self.approve
            }
            KeyCode::Char('y' | 'Y' | '2') if ready && !ctrl => self.approve = true,
            KeyCode::Char('n' | 'N' | '1') if !ctrl => self.approve = false,
            KeyCode::Enter | KeyCode::Esc if k.kind == KeyEventKind::Press => {
                let allow = ready && self.approve && k.code == KeyCode::Enter;
                self.approve = false;
                self.review.answered = true;
                (self.hooks.line)(if allow { "y" } else { "n" }.into());
            }
            KeyCode::Char('c' | 'C') if ctrl => {
                let outcome = self.editor.key(k);
                self.outcome(outcome, tty);
            }
            _ => {}
        }
    }
}

/// Preserve every space in a reviewed command or replacement, including at
/// soft wraps. Never split a multi-codepoint grapheme across terminal rows.
fn literal(text: &str, style: Style, width: usize) -> Vec<Line<'static>> {
    use unicode_segmentation::UnicodeSegmentation;
    use unicode_width::UnicodeWidthStr;
    let mut rows = Vec::new();
    let (mut start, mut used) = (0, 0);
    for (i, cluster) in text.grapheme_indices(true) {
        let n = cluster.width();
        if used + n > width && i > start {
            rows.push(Line::styled(text[start..i].to_owned(), style));
            start = i;
            used = 0;
        }
        used += n;
    }
    rows.push(Line::styled(text[start..].to_owned(), style));
    rows
}

fn content(s: &State, width: usize) -> Vec<Line<'static>> {
    let mut rows = Vec::new();
    let Some(question) = &s.question else {
        return rows;
    };
    for (index, line) in question.lines().enumerate() {
        if index == 0
            && let Some(rule) = line
                .strip_prefix("declass: approval needed (")
                .and_then(|s| s.strip_suffix(')'))
        {
            rows.extend(literal(
                &format!("Policy  {rule}"),
                Style::new().fg(WARN),
                width,
            ));
        } else {
            rows.extend(literal(line, Style::new(), width));
        }
    }
    let Some(cell) = s.cells.preview().filter(|c| c.kind == Kind::Edit) else {
        if question.lines().nth(1).is_some_and(|line| {
            line.trim_start().starts_with("write_file:")
                || line.trim_start().starts_with("edit_file:")
        }) {
            rows.extend(ansi::wrap(
                &Line::styled(
                    "Preview unavailable · cannot identify this edit",
                    Style::new().fg(WARN),
                ),
                width,
            ));
        }
        return rows;
    };
    rows.push(Line::default());
    let Body::Diff(diff) = &cell.body else {
        rows.push(Line::styled(
            "Protected content · preview withheld",
            Style::new().fg(WARN),
        ));
        return rows;
    };
    let label = if cell.title == "write" {
        "Full file write · replaces existing contents"
    } else {
        "Proposed replacements"
    };
    rows.extend(ansi::wrap(&Line::styled(label, palette::accent()), width));
    if diff.is_empty() {
        rows.push(Line::styled("Empty content", Style::new().fg(WARN)));
    }
    for (sign, value) in diff {
        let style = Style::new().fg(match sign {
            '+' => GOOD,
            '-' => BAD,
            _ => ACCENT,
        });
        for (index, mut line) in literal(value, style, width.saturating_sub(2))
            .into_iter()
            .enumerate()
        {
            let prefix = if index == 0 {
                format!("{sign} ")
            } else {
                "│ ".into()
            };
            line.spans.insert(0, Span::styled(prefix, style));
            rows.push(line);
        }
    }
    rows
}

pub(super) fn draw(f: &mut Frame, s: &mut State, area: Rect) {
    let width = area.width.saturating_sub(2).min(96);
    if s.review.width != width {
        s.review.width = width;
        s.review.rows = content(s, usize::from(width.saturating_sub(5)));
        s.review.offset = 0;
    }
    let height = (s.review.rows.len() + 6).min(usize::from(area.height.saturating_sub(1))) as u16;
    let popup = view::centered(width, height.max(8), area);
    // Remove competing text across this band, even on wide workspaces.
    f.render_widget(
        Clear,
        Rect {
            x: area.x,
            width: area.width,
            height: if popup.bottom() > s.composer.y.saturating_sub(1) {
                area.bottom().saturating_sub(popup.y + 1)
            } else {
                popup.height
            },
            ..popup
        },
    );
    let block = Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(WARN))
        .title(Span::styled(
            " Awaiting approval ",
            Style::new().fg(WARN).add_modifier(Modifier::BOLD),
        ));
    let inner = block.inner(popup).inner(Margin::new(1, 0));
    f.render_widget(block, popup);
    let [body, scroll, options, footer] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Length(1),
    ])
    .areas(inner);
    let review = &mut s.review;
    let rows = &review.rows;
    review.page = body.height.into();
    review.last = rows.len().saturating_sub(review.page);
    review.offset = review.offset.min(review.last);
    review.visible = !rows.is_empty() && !review.answered;
    let end = (review.offset + review.page).min(rows.len());
    if review.last > 0 {
        f.render_widget(
            Line::styled(
                format!(
                    "{}–{} / {}  ·  PgUp PgDn",
                    review.offset + 1,
                    end,
                    rows.len()
                ),
                palette::accent(),
            ),
            scroll,
        );
        let mut state = ScrollbarState::new(review.last + 1)
            .position(review.offset)
            .viewport_content_length(review.page);
        f.render_stateful_widget(
            Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .begin_symbol(None)
                .end_symbol(None),
            body,
            &mut state,
        );
    }
    f.render_widget(
        Paragraph::new(rows[review.offset..end].to_vec()),
        Rect {
            width: body.width.saturating_sub(1),
            ..body
        },
    );
    let mut state = ListState::default().with_selected(Some(usize::from(s.approve)));
    let list = List::new(["1  No, deny", "2  Yes, allow once"])
        .highlight_symbol("› ")
        .highlight_style(
            Style::new()
                .fg(if s.approve { WARN } else { ACCENT })
                .add_modifier(Modifier::BOLD | Modifier::REVERSED),
        );
    f.render_stateful_widget(list, options, &mut state);
    let help = if footer.width >= 49 {
        "↑↓ or y/n choose   Enter confirm   Esc deny"
    } else {
        "↑↓ select  Enter confirm  Esc deny"
    };
    f.render_widget(Line::styled(help, palette::muted()), footer);
}
