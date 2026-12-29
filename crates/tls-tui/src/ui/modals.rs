use crate::app::App;
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};

pub fn render_overlays(f: &mut Frame, area: Rect, app: &App) {
    if app.export_modal.open {
        let popup = centered_rect(64, 48, area);
        f.render_widget(Clear, popup);
        let mut lines = vec![
            Line::from(Span::styled(
                "Export Fleet Reports (non-clobbering, secrets redacted)",
                app.theme.accent(),
            )),
            Line::from(""),
            Line::from("  [j] JSON   (runs cross-host DROWN post-pass)"),
            Line::from("  [n] NDJSON (one JSON object per line)"),
            Line::from("  [c] CSV    (formula-neutralized findings)"),
            Line::from("  [h] HTML   (self-contained dark report)"),
            Line::from("  [a] Toggle --json-array"),
            Line::from(format!(
                "      json-array: {}",
                if app.export_modal.json_array { "ON" } else { "OFF" }
            )),
            Line::from("  [Esc] Close"),
        ];
        if let Some(ref msg) = app.export_modal.status_msg {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(msg.as_str(), app.theme.ok_style())));
        }
        f.render_widget(
            Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Export (e) ")
                        .borders(Borders::ALL)
                        .border_style(app.theme.border_style(true)),
                )
                .wrap(Wrap { trim: true }),
            popup,
        );
    }

    if app.help_open {
        let popup = centered_rect(76, 74, area);
        f.render_widget(Clear, popup);
        let lines = vec![
            Line::from(Span::styled("Keybindings", app.theme.accent())),
            Line::from("  1-6         Jump to tab [1] Fleet .. [6] Vulns & Policy"),
            Line::from("  Tab / S-Tab Next / previous tab"),
            Line::from("  j/k or ↑/↓  Move selection / scroll"),
            Line::from("  ← / →       Switch focus (Target Rail <-> Main Pane)"),
            Line::from("  [ / ]       Previous / next target (useful at 80x24)"),
            Line::from("  t           Toggle left target rail"),
            Line::from("  h           Toggle --hints remediation drawer"),
            Line::from("  /           Incremental search filter (Esc clears)"),
            Line::from("  f           Cycle --severity display filter (keeps --fail-on gate)"),
            Line::from("  s           Cycle cipher mode (-s / -f / --show-each)"),
            Line::from("  a           Toggle client sim view (current 26 / all 166)"),
            Line::from("  m           Toggle cipher naming (IANA / OpenSSL)"),
            Line::from("  c           Toggle colorblind-safe palette"),
            Line::from("  p           Pause / resume live event drain"),
            Line::from("  z           Cycle zoomed pane in 80x24 degraded mode"),
            Line::from("  e           Open export popup (JSON/NDJSON/CSV/HTML)"),
            Line::from("  ?           Toggle this help overlay"),
            Line::from("  q / Ctrl-C  Quit cleanly"),
            Line::from(""),
            Line::from(Span::styled("Severity & Status Legend", app.theme.accent())),
            Line::from(vec![
                Span::styled(format!("{} ", app.theme.ok_style().fg.map(|_| "[OK] ✓").unwrap_or("[OK]")), app.theme.ok_style()),
                Span::raw("Clean/offered   "),
                Span::styled("[INC] ? ", app.theme.warn_style()),
                Span::raw("Inconclusive (never clean!)   "),
                Span::styled("[HEUR] ", app.theme.severity_style(tls_scanner::Severity::Medium)),
                Span::raw("Winshock heuristic"),
            ]),
            Line::from(vec![
                Span::styled("[HIGH] ▲ ", app.theme.severity_style(tls_scanner::Severity::High)),
                Span::raw("High risk   "),
                Span::styled("[CRIT] ✖ ", app.theme.crit_style()),
                Span::raw("Critical (F-capped / DROWN / Opossum / Revoked)"),
            ]),
        ];
        f.render_widget(
            Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Help & Legend (?) ")
                        .borders(Borders::ALL)
                        .border_style(app.theme.border_style(true)),
                )
                .wrap(Wrap { trim: true }),
            popup,
        );
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
}
