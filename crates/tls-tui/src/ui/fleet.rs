use crate::app::{App, Focus, TargetStatus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState,
    Sparkline, Table, TableState, Wrap,
};
use tls_scanner::Severity;

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    let narrow = area.width < 96 || area.height < 28;
    if narrow {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(8), Constraint::Length(6)])
            .split(area);
        render_targets_table(f, chunks[0], app, true);
        render_event_stream(f, chunks[1], app);
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(56),
            Constraint::Length(7),
            Constraint::Min(6),
        ])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(68), Constraint::Percentage(32)])
        .split(rows[0]);

    render_targets_table(f, top_cols[0], app, false);
    render_throughput_panel(f, top_cols[1], app);
    render_selected_summary(f, rows[1], app);
    render_event_stream(f, rows[2], app);
}

fn render_targets_table(f: &mut Frame, area: Rect, app: &mut App, compact: bool) {
    let query = app.search_query.to_ascii_lowercase();
    let visible: Vec<(usize, &crate::app::TargetState)> = app
        .targets
        .iter()
        .enumerate()
        .filter(|(_, t)| {
            if query.is_empty() {
                return true;
            }
            t.display_addr().to_ascii_lowercase().contains(&query)
                || t.scanned_ip.to_ascii_lowercase().contains(&query)
                || t.grade_label().to_ascii_lowercase().contains(&query)
                || t.status.label().contains(&query)
        })
        .collect();

    let header_cells = if compact {
        vec!["Target", "Grd", "Prog", "Flags"]
    } else {
        vec!["Target", "Status", "Proto", "Grade", "Progress", "RTT", "Flags"]
    };
    let header = Row::new(
        header_cells
            .into_iter()
            .map(|h| Cell::from(h).style(app.theme.accent())),
    )
    .height(1);

    let mut selected_vis = 0usize;
    let body_rows: Vec<Row> = visible
        .iter()
        .enumerate()
        .map(|(v_idx, (orig_idx, t))| {
            if *orig_idx == app.fleet_idx {
                selected_vis = v_idx;
            }
            let top_proto = t
                .report
                .as_ref()
                .and_then(|r| r.protocols.as_ref())
                .and_then(|pr| {
                    pr.protocols
                        .iter()
                        .filter(|p| p.offered)
                        .map(|p| p.version.label())
                        .last()
                })
                .unwrap_or("-");
            let grade = t.grade_label();
            let partial_mark = if t
                .report
                .as_ref()
                .and_then(|r| r.rating.as_ref())
                .is_some_and(|g| g.partial)
            {
                "*"
            } else {
                ""
            };
            let grade_txt = format!("{grade}{partial_mark}");
            let rtt_txt = t
                .last_rtt_ms
                .map(|ms| format!("{ms:.0}ms"))
                .unwrap_or_else(|| "-".into());
            let mut flags = Vec::new();
            if t.drown_cross_host.is_some()
                || t.report
                    .as_ref()
                    .and_then(|r| r.vulnerabilities.as_ref())
                    .is_some_and(|vs| vs.iter().any(|v| v.id == "drown_cross_host" && v.vulnerable))
            {
                flags.push("DROWN!");
            }
            if t.report
                .as_ref()
                .and_then(|r| r.certs.as_ref())
                .is_some_and(|c| {
                    let t_cnt = c.store_trust.iter().filter(|s| s.trusted).count();
                    t_cnt > 0 && t_cnt < c.store_trust.len()
                })
            {
                flags.push("CA!");
            }
            let flag_txt = if flags.is_empty() {
                "-".to_string()
            } else {
                flags.join(" ")
            };
            let flag_style = if flags.contains(&"DROWN!") {
                app.theme.crit_style()
            } else if !flags.is_empty() {
                app.theme.warn_style()
            } else {
                app.theme.muted()
            };
            let prog_txt = match &t.status {
                TargetStatus::Done => "100%".into(),
                TargetStatus::Error(_) => "ERR".into(),
                _ => format!("{}%", t.progress_pct),
            };
            let status_style = match &t.status {
                TargetStatus::Done => app.theme.ok_style(),
                TargetStatus::Scanning => app.theme.accent(),
                TargetStatus::Error(_) => app.theme.crit_style(),
                TargetStatus::Pending => app.theme.muted(),
            };

            if compact {
                Row::new(vec![
                    Cell::from(t.display_addr()),
                    Cell::from(grade_txt).style(app.theme.grade_style(grade)),
                    Cell::from(prog_txt).style(status_style),
                    Cell::from(flag_txt).style(flag_style),
                ])
            } else {
                Row::new(vec![
                    Cell::from(t.display_addr()),
                    Cell::from(t.status.label().to_string()).style(status_style),
                    Cell::from(top_proto),
                    Cell::from(grade_txt).style(app.theme.grade_style(grade)),
                    Cell::from(prog_txt).style(status_style),
                    Cell::from(rtt_txt),
                    Cell::from(flag_txt).style(flag_style),
                ])
            }
        })
        .collect();

    let widths = if compact {
        vec![
            Constraint::Min(18),
            Constraint::Length(5),
            Constraint::Length(6),
            Constraint::Length(8),
        ]
    } else {
        vec![
            Constraint::Min(22),
            Constraint::Length(9),
            Constraint::Length(8),
            Constraint::Length(6),
            Constraint::Length(9),
            Constraint::Length(7),
            Constraint::Length(12),
        ]
    };

    let title = format!(" Fleet Targets ({}/{}) ", visible.len(), app.targets.len());
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(app.focus == Focus::Main));

    let table = Table::new(body_rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(app.theme.selected_style());

    let mut state = TableState::default();
    if !visible.is_empty() {
        state.select(Some(selected_vis.min(visible.len() - 1)));
    }
    f.render_stateful_widget(table, area, &mut state);

    if visible.len() > area.height.saturating_sub(3) as usize {
        let mut sb = ScrollbarState::new(visible.len()).position(selected_vis);
        f.render_stateful_widget(
            Scrollbar::default().orientation(ScrollbarOrientation::VerticalRight),
            area,
            &mut sb,
        );
    }
}

fn render_throughput_panel(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .title(" Throughput & Fleet Health ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let done = app
        .targets
        .iter()
        .filter(|t| matches!(t.status, TargetStatus::Done | TargetStatus::Error(_)))
        .count();
    let total = app.targets.len().max(1);
    let pct = ((done * 100) / total).min(100) as u16;
    let sem_pct = if app.concurrency == 0 {
        0
    } else {
        ((app.permits_used * 100) / app.concurrency).min(100) as u16
    };

    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Length(2),
            Constraint::Length(3),
            Constraint::Min(2),
        ])
        .split(inner);

    let prog = Gauge::default()
        .label(format!("Targets {done}/{} ({pct}%)", app.targets.len()))
        .percent(pct)
        .gauge_style(app.theme.ok_style());
    f.render_widget(prog, sections[0]);

    let sem = Gauge::default()
        .label(format!("Permits {}/{}", app.permits_used, app.concurrency))
        .percent(sem_pct)
        .gauge_style(app.theme.accent());
    f.render_widget(sem, sections[1]);

    let pps_data: Vec<u64> = app.probes_per_sec.iter().copied().collect();
    let spark = Sparkline::default()
        .block(Block::default().title("Probes/s"))
        .data(&pps_data)
        .style(app.theme.accent());
    f.render_widget(spark, sections[2]);

    let drown_cnt = app
        .targets
        .iter()
        .filter(|t| t.drown_cross_host.is_some())
        .count();
    let mut store_ok = 0usize;
    let mut store_disagree = 0usize;
    for t in &app.targets {
        if let Some(c) = t.report.as_ref().and_then(|r| r.certs.as_ref())
            && !c.store_trust.is_empty()
        {
            let tr = c.store_trust.iter().filter(|s| s.trusted).count();
            if tr == c.store_trust.len() {
                store_ok += 1;
            } else if tr > 0 {
                store_disagree += 1;
            }
        }
    }
    let meta = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("DROWN alerts: ", app.theme.muted()),
            Span::styled(
                drown_cnt.to_string(),
                if drown_cnt > 0 {
                    app.theme.crit_style()
                } else {
                    app.theme.ok_style()
                },
            ),
            Span::raw("  "),
            Span::styled("Dropped: ", app.theme.muted()),
            Span::styled(
                app.dropped_events.to_string(),
                if app.dropped_events > 0 {
                    app.theme.warn_style()
                } else {
                    app.theme.ok_style()
                },
            ),
        ]),
        Line::from(vec![
            Span::styled("CA all-ok: ", app.theme.muted()),
            Span::raw(store_ok.to_string()),
            Span::raw("  "),
            Span::styled("CA diff: ", app.theme.muted()),
            Span::styled(
                store_disagree.to_string(),
                if store_disagree > 0 {
                    app.theme.warn_style()
                } else {
                    app.theme.muted()
                },
            ),
        ]),
    ])
    .wrap(Wrap { trim: true });
    f.render_widget(meta, sections[3]);
}

fn render_selected_summary(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .title(" Selected Target Summary ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let Some(t) = app.targets.get(app.fleet_idx).or_else(|| app.current_target()) else {
        f.render_widget(Paragraph::new("No targets loaded").block(block), area);
        return;
    };

    let mut lines = Vec::new();
    let grade = t.grade_label();
    lines.push(Line::from(vec![
        Span::styled(t.display_addr(), app.theme.accent()),
        Span::raw("  ip="),
        Span::raw(if t.scanned_ip.is_empty() {
            "-"
        } else {
            t.scanned_ip.as_str()
        }),
        Span::raw("  grade="),
        Span::styled(grade, app.theme.grade_style(grade)),
        Span::raw(format!(
            "  probes ok/err/to={}/{}/{}",
            t.probes_ok, t.probes_err, t.probes_timeout
        )),
    ]));

    if let Some(ref alert) = t.drown_cross_host {
        lines.push(Line::from(vec![
            Span::styled(
                "DROWN CROSS-HOST: ",
                app.theme.crit_style().add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "shares RSA SPKI {} with SSLv2 host(s): {}",
                &alert.spki_sha256[..alert.spki_sha256.len().min(16)],
                alert.sslv2_hosts.join(", ")
            )),
        ]));
    } else if let TargetStatus::Error(ref e) = t.status {
        lines.push(Line::from(Span::styled(
            format!("Error: {e}"),
            app.theme.crit_style(),
        )));
    } else if let Some(ref rep) = t.report {
        let mut crit = 0usize;
        let mut high = 0usize;
        let mut warn = 0usize;
        for fnd in &rep.findings {
            match fnd.severity {
                Severity::Critical => crit += 1,
                Severity::High => high += 1,
                Severity::Warn => warn += 1,
                _ => {}
            }
        }
        lines.push(Line::from(vec![
            Span::raw(format!("Duration: {}ms  |  ", rep.scan_duration_ms)),
            Span::styled(format!("CRIT:{crit} "), app.theme.severity_style(Severity::Critical)),
            Span::styled(format!("HIGH:{high} "), app.theme.severity_style(Severity::High)),
            Span::styled(format!("WARN:{warn}"), app.theme.severity_style(Severity::Warn)),
            Span::raw("  |  Press 2..6 or Enter to inspect"),
        ]));
        if let Some(ref g) = rep.rating
            && let Some(first_reason) = g.cap_reasons.first().or_else(|| g.inconclusive_reasons.first())
        {
            lines.push(Line::from(Span::styled(
                format!("Note: {first_reason}"),
                app.theme.muted(),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            format!("Active: {}", t.active_label),
            app.theme.muted(),
        )));
    }

    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_event_stream(f: &mut Frame, area: Rect, app: &App) {
    let block = Block::default()
        .title(if app.paused {
            " Live Event Stream [PAUSED] "
        } else {
            " Live Event Stream "
        })
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let max_lines = area.height.saturating_sub(2) as usize;
    let lines: Vec<Line> = app
        .event_log
        .iter()
        .rev()
        .take(max_lines.max(1))
        .rev()
        .map(|ev| {
            Line::from(vec![
                Span::styled(format!("{} ", ev.ts), app.theme.muted()),
                Span::styled(
                    format!("{:<8} ", app.theme.severity_badge(ev.severity)),
                    app.theme.severity_style(ev.severity),
                ),
                Span::styled(format!("{} ", ev.target), app.theme.accent()),
                Span::raw(&ev.msg),
            ])
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}
