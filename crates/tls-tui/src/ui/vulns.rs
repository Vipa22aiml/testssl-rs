use crate::app::{App, Focus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Table, TableState, Wrap,
};
use tls_scanner::Severity;
use tls_scanner::checks::vulns::VulnerabilityStatus;
use tls_scanner::report::remediation_hint;

fn vuln_sev(v: &VulnerabilityStatus) -> Severity {
    if !v.vulnerable {
        return if v.inconclusive {
            Severity::Warn
        } else {
            Severity::Ok
        };
    }
    match v.id.as_str() {
        "poodle_sslv3" | "drown_sslv2" | "drown_cross_host" | "opossum" | "ccs_injection"
        | "ticketbleed" | "robot" | "null_anon" | "logjam_freak" => Severity::Critical,
        "crime_tls" | "rc4" | "heartbleed_ext" | "starttls_injection" => Severity::High,
        _ => Severity::Medium,
    }
}

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    let compact = area.width < 100 || area.height < 28;
    let Some(t) = app.current_target() else {
        f.render_widget(
            Paragraph::new("No target selected").block(
                Block::default()
                    .title(" Vulns & Policy ")
                    .borders(Borders::ALL),
            ),
            area,
        );
        return;
    };
    let Some(vulns) = t.report.as_ref().and_then(|r| r.vulnerabilities.as_ref()) else {
        f.render_widget(
            Paragraph::new("Vulnerability checks not yet available")
                .style(app.theme.muted())
                .block(
                    Block::default()
                        .title(" Vulns & Policy ")
                        .borders(Borders::ALL)
                        .border_style(app.theme.border_style(app.focus == Focus::Main)),
                ),
            area,
        );
        return;
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    render_policy_header(f, rows[0], app, t, vulns);

    let query = app.search_query.to_ascii_lowercase();
    let filtered_len = vulns
        .iter()
        .filter(|v| {
            let sev = vuln_sev(v);
            app.severity_filter.is_none_or(|min| sev >= min)
        })
        .filter(|v| {
            query.is_empty()
                || v.id.to_ascii_lowercase().contains(&query)
                || v.name.to_ascii_lowercase().contains(&query)
                || v.detail.to_ascii_lowercase().contains(&query)
        })
        .count();
    let clamped_idx = if filtered_len > 0 {
        app.vuln_idx.min(filtered_len - 1)
    } else {
        0
    };
    let filtered: Vec<VulnerabilityStatus> = vulns
        .iter()
        .filter(|v| {
            let sev = vuln_sev(v);
            app.severity_filter.is_none_or(|min| sev >= min)
        })
        .filter(|v| {
            query.is_empty()
                || v.id.to_ascii_lowercase().contains(&query)
                || v.name.to_ascii_lowercase().contains(&query)
                || v.detail.to_ascii_lowercase().contains(&query)
        })
        .cloned()
        .collect();
    let selected_vuln = filtered.get(clamped_idx).cloned();
    let theme = app.theme;
    let focus_main = app.focus == Focus::Main;
    let show_hints = app.show_hints;

    if show_hints && !compact {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(64), Constraint::Percentage(36)])
            .split(rows[1]);
        render_vulns_table(f, cols[0], theme, focus_main, clamped_idx, &filtered, compact);
        render_hints_panel(f, cols[1], theme, selected_vuln.as_ref());
    } else {
        render_vulns_table(f, rows[1], theme, focus_main, clamped_idx, &filtered, compact);
        if show_hints && compact {
            let modal = centered_rect(88, 60, rows[1]);
            f.render_widget(Clear, modal);
            render_hints_panel(f, modal, theme, selected_vuln.as_ref());
        }
    }
    app.vuln_idx = clamped_idx;
}

fn render_policy_header(
    f: &mut Frame,
    area: Rect,
    app: &App,
    t: &crate::app::TargetState,
    vulns: &[VulnerabilityStatus],
) {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut inc = 0usize;
    let mut ok = 0usize;
    for v in vulns {
        if v.vulnerable {
            match vuln_sev(v) {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                _ => med += 1,
            }
        } else if v.inconclusive {
            inc += 1;
        } else {
            ok += 1;
        }
    }

    let gate_txt = match app.fail_on {
        Some(thr) => {
            let hit = t
                .report
                .as_ref()
                .is_some_and(|r| r.findings.iter().any(|fi| fi.severity >= thr))
                || t.drown_cross_host.is_some();
            if hit {
                format!("GATE: FAIL({})", thr.label())
            } else {
                format!("GATE: PASS({})", thr.label())
            }
        }
        None => "GATE: OFF".into(),
    };
    let gate_style = if gate_txt.starts_with("GATE: FAIL") {
        app.theme.crit_style()
    } else if gate_txt.starts_with("GATE: PASS") {
        app.theme.ok_style()
    } else {
        app.theme.muted()
    };

    let sev_pill = app
        .severity_filter
        .map(|s| format!("  filter>={}", s.label()))
        .unwrap_or_default();
    let ids_pill = if app.ids_friendly {
        "  [--ids-friendly]"
    } else {
        ""
    };

    let line = Line::from(vec![
        Span::styled(format!("CRIT:{crit} "), app.theme.severity_style(Severity::Critical)),
        Span::styled(format!("HIGH:{high} "), app.theme.severity_style(Severity::High)),
        Span::styled(format!("MED:{med} "), app.theme.severity_style(Severity::Medium)),
        Span::styled(format!("INC:{inc} "), app.theme.warn_style()),
        Span::styled(format!("OK:{ok} "), app.theme.ok_style()),
        Span::raw(" |  "),
        Span::styled(gate_txt, gate_style),
        Span::styled(sev_pill, app.theme.accent()),
        Span::styled(ids_pill, app.theme.warn_style()),
    ]);
    f.render_widget(
        Paragraph::new(line)
            .block(
                Block::default()
                    .title(" Vulnerabilities & Policy Gate ")
                    .borders(Borders::ALL)
                    .border_style(app.theme.border_style(false)),
            )
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_vulns_table(
    f: &mut Frame,
    area: Rect,
    theme: crate::theme::Theme,
    focus_main: bool,
    vuln_idx: usize,
    vulns: &[VulnerabilityStatus],
    compact: bool,
) {
    let header_cells = if compact {
        vec!["Status", "Check", "Detail"]
    } else {
        vec!["Status", "Sev", "Check", "Detail"]
    };
    let header = Row::new(
        header_cells
            .into_iter()
            .map(|h| Cell::from(h).style(theme.accent())),
    );

    let rows: Vec<Row> = vulns
        .iter()
        .map(|v| {
            let sev = vuln_sev(v);
            let (status_txt, status_style) = if v.vulnerable {
                if v.id == "winshock" {
                    (theme.heuristic_badge(), theme.severity_style(Severity::Medium))
                } else {
                    ("VULN", theme.severity_style(sev))
                }
            } else if v.inconclusive {
                (theme.inconclusive_badge(), theme.warn_style())
            } else {
                ("[OK] ✓", theme.ok_style())
            };
            if compact {
                Row::new(vec![
                    Cell::from(status_txt).style(status_style),
                    Cell::from(v.name.as_str()),
                    Cell::from(v.detail.as_str()),
                ])
            } else {
                Row::new(vec![
                    Cell::from(status_txt).style(status_style),
                    Cell::from(sev.label()).style(theme.severity_style(sev)),
                    Cell::from(v.name.as_str()),
                    Cell::from(v.detail.as_str()),
                ])
            }
        })
        .collect();

    let widths = if compact {
        vec![
            Constraint::Length(8),
            Constraint::Length(22),
            Constraint::Min(20),
        ]
    } else {
        vec![
            Constraint::Length(9),
            Constraint::Length(9),
            Constraint::Length(34),
            Constraint::Min(24),
        ]
    };

    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .title(format!(" Checks ({})  [h: hints] ", vulns.len()))
                .borders(Borders::ALL)
                .border_style(theme.border_style(focus_main)),
        )
        .row_highlight_style(theme.selected_style());

    let mut state = TableState::default();
    if !vulns.is_empty() {
        state.select(Some(vuln_idx));
    }
    f.render_stateful_widget(table, area, &mut state);

    if vulns.len() > area.height.saturating_sub(3) as usize {
        let mut sb = ScrollbarState::new(vulns.len()).position(vuln_idx);
        f.render_stateful_widget(
            Scrollbar::default().orientation(ScrollbarOrientation::VerticalRight),
            area,
            &mut sb,
        );
    }
}

fn render_hints_panel(
    f: &mut Frame,
    area: Rect,
    theme: crate::theme::Theme,
    vuln: Option<&VulnerabilityStatus>,
) {
    let block = Block::default()
        .title(" Remediation Hints (h to close) ")
        .borders(Borders::ALL)
        .border_style(theme.border_style(true));
    let Some(v) = vuln else {
        f.render_widget(Paragraph::new("No check selected").block(block), area);
        return;
    };
    let hint = remediation_hint(&v.id)
        .unwrap_or("Review finding detail and server TLS configuration; re-check after remediation.");
    let legacy_note = match v.id.as_str() {
        "robot" => "Deeper follow-up: exhaustive Bleichenbacher ROBOT testing requires legacy testssl.sh with RSA-encrypted probes + CCS/Finished.",
        "client_renego" | "ticketbleed" => "Deeper follow-up: post-handshake verification requires a full encrypted handshake (legacy testssl.sh / OpenSSL).",
        "winshock" => "Zero-packet heuristic only: verify Windows MS14-066 patch level locally (never auto-grades F).",
        _ => "Safety note: inconclusive/partial results must not be reported as clean.",
    };
    let lines = vec![
        Line::from(Span::styled(v.name.as_str(), theme.accent())),
        Line::from(format!("ID: {}", v.id)),
        Line::from(""),
        Line::from(Span::styled("Detail:", theme.muted())),
        Line::from(v.detail.as_str()),
        Line::from(""),
        Line::from(Span::styled("Hint:", theme.ok_style())),
        Line::from(hint),
        Line::from(""),
        Line::from(Span::styled(legacy_note, theme.warn_style())),
    ];
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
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
