use crate::app::{App, Focus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Gauge, Paragraph, Row, Sparkline, Table, Wrap,
};
use tls_scanner::Severity;

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    let compact = area.width < 100 || area.height < 28;
    let Some(t) = app.current_target() else {
        f.render_widget(
            Paragraph::new("No target selected").block(
                Block::default()
                    .title(" Overview ")
                    .borders(Borders::ALL)
                    .border_style(app.theme.border_style(true)),
            ),
            area,
        );
        return;
    };

    if compact {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(7), Constraint::Min(6)])
            .split(area);
        render_grade_card(f, chunks[0], app, t);
        render_top_findings(f, chunks[1], app, t, true);
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Min(8),
        ])
        .split(area);

    let top_cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(28),
            Constraint::Percentage(36),
            Constraint::Percentage(36),
        ])
        .split(rows[0]);

    render_grade_card(f, top_cards[0], app, t);
    render_protocols_card(f, top_cards[1], app, t);
    render_http_dns_card(f, top_cards[2], app, t);

    let mid_cards = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(46), Constraint::Percentage(54)])
        .split(rows[1]);
    render_ciphers_pfs_card(f, mid_cards[0], app, t);
    render_vuln_badge_grid(f, mid_cards[1], app, t);

    let bottom = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(3)])
        .split(rows[2]);
    render_top_findings(f, bottom[0], app, t, false);
    let rtt_data: Vec<u64> = t.rtt_history.iter().copied().collect();
    let spark = Sparkline::default()
        .block(
            Block::default()
                .title(format!(
                    " Probe RTT (ms, last {} samples) ",
                    rtt_data.len()
                ))
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(false)),
        )
        .data(&rtt_data)
        .style(app.theme.accent());
    f.render_widget(spark, bottom[1]);
}

fn render_grade_card(f: &mut Frame, area: Rect, app: &App, t: &crate::app::TargetState) {
    let block = Block::default()
        .title(" Grade & Scores ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(g) = t.report.as_ref().and_then(|r| r.rating.as_ref()) else {
        f.render_widget(
            Paragraph::new(format!("Status: {}\n{}", t.status.label(), t.active_label))
                .style(app.theme.muted()),
            inner,
        );
        return;
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);

    let partial = if g.partial { " [partial]" } else { "" };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                format!(" {} ", g.grade),
                app.theme.grade_style(&g.grade),
            ),
            Span::raw(format!(" {}/100{partial}", g.overall_score)),
        ])),
        layout[0],
    );

    let bars = [
        ("Proto", g.protocol_score, layout[1]),
        ("Kex  ", g.key_exchange_score, layout[2]),
        ("Ciph ", g.cipher_strength_score, layout[3]),
        ("Cert ", g.cert_trust_score, layout[4]),
    ];
    for (label, val, rect) in bars {
        let style = if val >= 85 {
            app.theme.ok_style()
        } else if val >= 60 {
            app.theme.severity_style(Severity::Medium)
        } else {
            app.theme.crit_style()
        };
        f.render_widget(
            Gauge::default()
                .label(format!("{label} {val}"))
                .percent(val.min(100) as u16)
                .gauge_style(style),
            rect,
        );
    }

    let note = g
        .cap_reasons
        .first()
        .or_else(|| g.inconclusive_reasons.first())
        .map(String::as_str)
        .unwrap_or("No caps");
    f.render_widget(
        Paragraph::new(note)
            .style(app.theme.muted())
            .wrap(Wrap { trim: true }),
        layout[5],
    );
}

fn render_protocols_card(f: &mut Frame, area: Rect, app: &App, t: &crate::app::TargetState) {
    let block = Block::default()
        .title(" Protocols & Server Defaults ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let mut lines = Vec::new();
    if let Some(pr) = t.report.as_ref().and_then(|r| r.protocols.as_ref()) {
        let mut proto_spans = Vec::new();
        for p in &pr.protocols {
            let (tag, style) = if p.offered {
                let st = if matches!(
                    p.version,
                    tls_wire::TlsVersion::SslV2 | tls_wire::TlsVersion::SslV3
                ) {
                    app.theme.crit_style()
                } else if matches!(
                    p.version,
                    tls_wire::TlsVersion::Tls10 | tls_wire::TlsVersion::Tls11
                ) {
                    app.theme.severity_style(Severity::Medium)
                } else {
                    app.theme.ok_style()
                };
                (format!("{}✓ ", p.version.label()), st)
            } else if p.timed_out || p.probe_error.is_some() {
                (format!("{}? ", p.version.label()), app.theme.warn_style())
            } else {
                (format!("{}· ", p.version.label()), app.theme.muted())
            };
            proto_spans.push(Span::styled(tag, style));
        }
        lines.push(Line::from(proto_spans));
        lines.push(Line::from(format!(
            "ALPN: {}  SCSV: {}",
            if pr.alpn_negotiated.is_empty() {
                "-".into()
            } else {
                pr.alpn_negotiated.join(",")
            },
            match pr.fallback_scsv_supported {
                Some(true) => "yes",
                Some(false) => "no",
                None => "?",
            }
        )));
    } else {
        lines.push(Line::from(Span::styled(
            "Protocols pending",
            app.theme.muted(),
        )));
    }
    if let Some(sd) = t.report.as_ref().and_then(|r| r.server_defaults.as_ref()) {
        lines.push(Line::from(format!(
            "EMS={} ETM={} NPN={} GREASE={}",
            yes_no(sd.extended_master_secret),
            yes_no(sd.encrypt_then_mac),
            yes_no(sd.npn_supported),
            opt_bool(sd.grease_tolerated)
        )));
        lines.push(Line::from(format!(
            "Resumption: ID={} Ticket={}",
            opt_bool(sd.session_id_resumption_supported),
            opt_bool(sd.session_ticket_resumption_supported)
        )));
        if let Some(ref cc) = sd.cert_compression_probe {
            lines.push(Line::from(Span::styled(
                format!("0x001b: {cc}"),
                app.theme.muted(),
            )));
        }
        if let Some(sent) = sd.downgrade_sentinel {
            lines.push(Line::from(format!("Sentinel: {sent:?}")));
        }
    }
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_http_dns_card(f: &mut Frame, area: Rect, app: &App, t: &crate::app::TargetState) {
    let block = Block::default()
        .title(" HTTP Headers & DNS ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let mut lines = Vec::new();
    if let Some(h) = t.report.as_ref().and_then(|r| r.http_headers.as_ref()) {
        lines.push(Line::from(format!(
            "HTTP: {}  Server: {}",
            h.status_code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".into()),
            h.server_banner.as_deref().unwrap_or("-")
        )));
        let hsts_style = if h.hsts.present && h.hsts.max_age.unwrap_or(0) >= 15_552_000 {
            app.theme.ok_style()
        } else {
            app.theme.severity_style(Severity::Medium)
        };
        lines.push(Line::from(vec![
            Span::raw("HSTS: "),
            Span::styled(
                h.hsts.raw.as_deref().unwrap_or("missing"),
                hsts_style,
            ),
        ]));
        if let Some(skew) = h.clock_skew_secs {
            let st = if skew.abs() > 120 {
                app.theme.warn_style()
            } else {
                app.theme.ok_style()
            };
            lines.push(Line::from(vec![
                Span::raw("Date skew: "),
                Span::styled(format!("{skew}s"), st),
                Span::raw(if h.http3_advertised { "  Alt-Svc: h3✓" } else { "  h3:-" }),
            ]));
        } else if h.http3_advertised {
            lines.push(Line::from("Alt-Svc: h3 advertised (passive)"));
        }
        if h.hpkp.is_some() || h.hpkp_report_only.is_some() {
            lines.push(Line::from("HPKP header present (deprecated)"));
        }
    } else if let Some(err) = t.report.as_ref().and_then(|r| r.http_error.as_deref()) {
        lines.push(Line::from(Span::styled(
            format!("HTTP err: {err}"),
            app.theme.warn_style(),
        )));
    } else {
        lines.push(Line::from(Span::styled("HTTP: -", app.theme.muted())));
    }

    if let Some(d) = t.report.as_ref().and_then(|r| r.dns.as_ref()) {
        if d.caa_checked {
            lines.push(Line::from(format!("CAA: {} rec(s)", d.caa_records.len())));
        }
        if d.mx_checked {
            lines.push(Line::from(format!(
                "MX: {} rec(s){}",
                d.mx_records.len(),
                if d.mx_records.is_empty() {
                    ""
                } else {
                    " (--mx-scan)"
                }
            )));
        }
        if d.https_rr_checked {
            lines.push(Line::from(format!(
                "HTTPS RR: {}",
                d.https_rr_records
                    .first()
                    .map(String::as_str)
                    .unwrap_or("none")
            )));
        }
        if d.rdns_checked {
            lines.push(Line::from(format!(
                "PTR: {}",
                d.rdns_ptr.as_deref().unwrap_or("none")
            )));
        }
    }
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_ciphers_pfs_card(f: &mut Frame, area: Rect, app: &App, t: &crate::app::TargetState) {
    let block = Block::default()
        .title(" Ciphers & PFS ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let mut lines = Vec::new();
    if let Some(c) = t.report.as_ref().and_then(|r| r.ciphers.as_ref()) {
        let inc = if c.incomplete { " [incomplete]" } else { "" };
        lines.push(Line::from(format!(
            "Accepted: {}{inc}  Order: {}",
            c.accepted.len(),
            match c.server_cipher_order {
                Some(true) => "server",
                Some(false) => "client",
                None => "?",
            }
        )));
        if let Some(ref pref) = c.preferred_cipher {
            lines.push(Line::from(format!("Preferred: {pref}")));
        }
    } else {
        lines.push(Line::from(Span::styled("Ciphers: -", app.theme.muted())));
    }
    if let Some(p) = t.report.as_ref().and_then(|r| r.pfs.as_ref()) {
        let dhe = match (p.dhe_min_bits, p.dhe_common_prime.as_deref()) {
            (Some(b), Some(name)) => format!("min DHE={b}b [{name}]"),
            (Some(b), None) => format!("min DHE={b}b"),
            (None, _) => "no DHE".into(),
        };
        lines.push(Line::from(vec![
            Span::raw("PFS: "),
            Span::styled(
                if p.pfs_offered { "yes" } else { "no" },
                if p.pfs_offered {
                    app.theme.ok_style()
                } else {
                    app.theme.warn_style()
                },
            ),
            Span::raw(format!("  groups={}  {dhe}", p.supported_groups.len())),
        ]));
    }
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_vuln_badge_grid(f: &mut Frame, area: Rect, app: &App, t: &crate::app::TargetState) {
    let block = Block::default()
        .title(" Vulnerability Snapshot ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let Some(vs) = t.report.as_ref().and_then(|r| r.vulnerabilities.as_ref()) else {
        f.render_widget(
            Paragraph::new("No vulnerability data yet")
                .style(app.theme.muted())
                .block(block),
            area,
        );
        return;
    };
    let mut lines = Vec::new();
    for pair in vs.chunks(2) {
        let mut spans = Vec::new();
        for (idx, v) in pair.iter().enumerate() {
            if idx == 1 {
                spans.push(Span::raw("  |  "));
            }
            let (tag, style) = if v.vulnerable {
                if v.id == "winshock" {
                    (app.theme.heuristic_badge(), app.theme.severity_style(Severity::Medium))
                } else {
                    ("VULN", app.theme.crit_style())
                }
            } else if v.inconclusive {
                (app.theme.inconclusive_badge(), app.theme.warn_style())
            } else {
                ("OK", app.theme.ok_style())
            };
            spans.push(Span::raw(format!("{:<16} ", truncate(&v.id, 16))));
            spans.push(Span::styled(format!("{tag:<8}"), style));
        }
        lines.push(Line::from(spans));
    }
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}

fn render_top_findings(
    f: &mut Frame,
    area: Rect,
    app: &App,
    t: &crate::app::TargetState,
    compact: bool,
) {
    let Some(rep) = t.report.as_ref() else {
        f.render_widget(
            Paragraph::new("Waiting for completed report…")
                .style(app.theme.muted())
                .block(
                    Block::default()
                        .title(" Top Findings ")
                        .borders(Borders::ALL)
                        .border_style(app.theme.border_style(app.focus == Focus::Main)),
                ),
            area,
        );
        return;
    };
    let query = app.search_query.to_ascii_lowercase();
    let mut findings: Vec<&tls_scanner::Finding> = rep
        .findings
        .iter()
        .filter(|fi| app.severity_filter.is_none_or(|min| fi.severity >= min))
        .filter(|fi| {
            query.is_empty()
                || fi.id.to_ascii_lowercase().contains(&query)
                || fi.section.to_ascii_lowercase().contains(&query)
                || fi.finding.to_ascii_lowercase().contains(&query)
        })
        .collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity));

    let rows: Vec<Row> = findings
        .into_iter()
        .take(area.height.saturating_sub(3) as usize)
        .map(|fi| {
            if compact {
                Row::new(vec![
                    Cell::from(app.theme.severity_badge(fi.severity))
                        .style(app.theme.severity_style(fi.severity)),
                    Cell::from(fi.finding.as_str()),
                ])
            } else {
                Row::new(vec![
                    Cell::from(app.theme.severity_badge(fi.severity))
                        .style(app.theme.severity_style(fi.severity)),
                    Cell::from(fi.section.as_str()).style(app.theme.muted()),
                    Cell::from(fi.id.as_str()),
                    Cell::from(fi.finding.as_str()),
                ])
            }
        })
        .collect();

    let (header, widths): (Row, Vec<Constraint>) = if compact {
        (
            Row::new(["Sev", "Finding"].into_iter().map(|h| Cell::from(h).style(app.theme.accent()))),
            vec![Constraint::Length(10), Constraint::Min(20)],
        )
    } else {
        (
            Row::new(["Severity", "Section", "ID", "Finding"].into_iter().map(|h| Cell::from(h).style(app.theme.accent()))),
            vec![
                Constraint::Length(11),
                Constraint::Length(14),
                Constraint::Length(22),
                Constraint::Min(28),
            ],
        )
    };

    let filter_tag = app
        .severity_filter
        .map(|s| format!(" [>={}]", s.label()))
        .unwrap_or_default();
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .title(format!(" Top Findings{filter_tag} "))
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(app.focus == Focus::Main)),
        );
    f.render_widget(table, area);
}

fn yes_no(v: bool) -> &'static str {
    if v { "yes" } else { "no" }
}

fn opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "?",
    }
}

fn truncate(s: &str, max: usize) -> &str {
    if s.len() <= max {
        s
    } else {
        let mut end = max;
        while end > 0 && !s.is_char_boundary(end) {
            end -= 1;
        }
        &s[..end]
    }
}
