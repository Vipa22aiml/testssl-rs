use crate::app::{App, Focus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap,
};
use tls_scanner::Severity;

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    let Some(t) = app.current_target() else {
        f.render_widget(
            Paragraph::new("No target selected").block(
                Block::default()
                    .title(" Certs & CAs ")
                    .borders(Borders::ALL),
            ),
            area,
        );
        return;
    };
    let Some(certs) = t
        .report
        .as_ref()
        .and_then(|r| r.certs.as_ref())
        .cloned()
    else {
        let msg = t
            .report
            .as_ref()
            .and_then(|r| r.certs_error.as_deref())
            .unwrap_or("Certificate report not yet available");
        f.render_widget(
            Paragraph::new(msg)
                .style(app.theme.warn_style())
                .block(
                    Block::default()
                        .title(" Certs & CAs ")
                        .borders(Borders::ALL)
                        .border_style(app.theme.border_style(app.focus == Focus::Main)),
                ),
            area,
        );
        return;
    };
    let has_drown_cross_host = t.drown_cross_host.is_some();

    let compact = area.width < 100 || area.height < 28;
    if compact {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Length(7),
                Constraint::Min(6),
                Constraint::Length(3),
            ])
            .split(area);
        render_store_chips(f, chunks[0], app, &certs);
        render_chain_list(f, chunks[1], app, &certs);
        render_cert_detail(f, chunks[2], app, has_drown_cross_host, &certs);
        render_revocation_bar(f, chunks[3], app, &certs);
        return;
    }

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Min(10),
            Constraint::Length(4),
        ])
        .split(area);

    render_store_chips(f, rows[0], app, &certs);

    let mid = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(rows[1]);
    render_chain_list(f, mid[0], app, &certs);
    render_cert_detail(f, mid[1], app, has_drown_cross_host, &certs);

    render_revocation_bar(f, rows[2], app, &certs);
}

fn render_store_chips(
    f: &mut Frame,
    area: Rect,
    app: &App,
    certs: &tls_scanner::checks::certs::CertsReport,
) {
    let trusted_cnt = certs.store_trust.iter().filter(|s| s.trusted).count();
    let disagree = trusted_cnt > 0 && trusted_cnt < certs.store_trust.len();
    let title = if disagree {
        " CA Trust Stores [DISAGREEMENT] "
    } else {
        " CA Trust Stores "
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(if disagree {
            app.theme.warn_style()
        } else {
            app.theme.border_style(false)
        });

    if certs.store_trust.is_empty() {
        f.render_widget(
            Paragraph::new("No bundled CA store results (check --no-default-features)")
                .style(app.theme.muted())
                .block(block),
            area,
        );
        return;
    }

    let mut spans = Vec::new();
    for (idx, st) in certs.store_trust.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::raw("  "));
        }
        let (mark, style) = if st.trusted {
            ("✓ OK", app.theme.ok_style())
        } else if disagree {
            ("✗ FAIL", app.theme.warn_style())
        } else {
            ("✗ FAIL", app.theme.crit_style())
        };
        spans.push(Span::styled(format!("[{}: {mark}]", st.store), style));
    }
    let second = Line::from(vec![
        Span::raw(format!(
            "Chain len={}  trust_verified={}  hostname_matched={}",
            certs.chain_length, certs.trust_verified, certs.hostname_matched
        )),
        Span::styled(
            certs
                .trust_error
                .as_deref()
                .map(|e| format!("  ({e})"))
                .unwrap_or_default(),
            app.theme.warn_style(),
        ),
    ]);
    f.render_widget(
        Paragraph::new(vec![Line::from(spans), second])
            .block(block)
            .wrap(Wrap { trim: true }),
        area,
    );
}

fn render_chain_list(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    certs: &tls_scanner::checks::certs::CertsReport,
) {
    let block = Block::default()
        .title(format!(" Certificate Chain ({}) ", certs.certs.len()))
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(app.focus == Focus::Main));

    let items: Vec<ListItem> = certs
        .certs
        .iter()
        .enumerate()
        .map(|(idx, c)| {
            let prefix = match idx {
                0 => "● leaf ",
                _ => "└─ ",
            };
            let style = if c.expired || c.not_yet_valid {
                app.theme.crit_style()
            } else if c.days_remaining < 30 || c.weak_key || c.weak_signature {
                app.theme.warn_style()
            } else {
                app.theme.ok_style()
            };
            let cn = c.subject_cn.as_deref().unwrap_or(&c.subject);
            ListItem::new(Line::from(vec![
                Span::styled(prefix, app.theme.muted()),
                Span::styled(format!("{cn} "), style),
                Span::styled(
                    format!("({} {}b, {}d)", c.key_algorithm, c.key_bits, c.days_remaining),
                    app.theme.muted(),
                ),
            ]))
        })
        .collect();

    let mut state = ListState::default();
    if !items.is_empty() {
        let idx = app.cert_idx.min(items.len() - 1);
        app.cert_idx = idx;
        state.select(Some(idx));
    }
    let list = List::new(items)
        .block(block)
        .highlight_style(app.theme.selected_style());
    f.render_stateful_widget(list, area, &mut state);
}

fn render_cert_detail(
    f: &mut Frame,
    area: Rect,
    app: &App,
    has_drown_cross_host: bool,
    certs: &tls_scanner::checks::certs::CertsReport,
) {
    let block = Block::default()
        .title(" Selected Certificate Detail ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(c) = certs
        .certs
        .get(app.cert_idx)
        .or_else(|| certs.certs.first())
    else {
        f.render_widget(Paragraph::new("No certificates parsed"), inner);
        return;
    };

    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(4)])
        .split(inner);

    let pct = if c.expired || c.not_yet_valid || c.days_remaining <= 0 {
        0u16
    } else {
        ((c.days_remaining.min(398) * 100) / 398) as u16
    };
    let exp_style = if c.expired || c.not_yet_valid {
        app.theme.crit_style()
    } else if c.days_remaining < 30 {
        app.theme.warn_style()
    } else {
        app.theme.ok_style()
    };
    f.render_widget(
        Gauge::default()
            .label(format!("Validity: {} days remaining ({})", c.days_remaining, c.not_after))
            .percent(pct)
            .gauge_style(exp_style),
        layout[0],
    );

    let mut lines = vec![
        Line::from(format!("Role    : {}", c.position)),
        Line::from(format!("Subject : {}", c.subject)),
        Line::from(format!("Issuer  : {}", c.issuer)),
        Line::from(format!(
            "Key/Sig : {} {} bits (weak={}) | {} (weak={})",
            c.key_algorithm, c.key_bits, c.weak_key, c.signature_algorithm, c.weak_signature
        )),
        Line::from(format!("Valid   : {} -> {}", c.not_before, c.not_after)),
        Line::from(format!("SHA-256 : {}", c.sha256_fingerprint)),
    ];
    if let Some(ref spki) = c.spki_sha256 {
        let drown_note = if has_drown_cross_host {
            "  [SHARED WITH SSLv2 HOST!]"
        } else {
            ""
        };
        lines.push(Line::from(vec![
            Span::raw("RSA SPKI: "),
            Span::styled(
                format!("{spki}{drown_note}"),
                if has_drown_cross_host {
                    app.theme.crit_style()
                } else {
                    app.theme.accent()
                },
            ),
        ]));
    }
    if !c.sans.is_empty() {
        lines.push(Line::from(format!("SANs    : {}", c.sans.join(", "))));
    }
    lines.push(Line::from(format!(
        "Flags   : CA={}  Must-Staple={}  Embedded-SCTs={}",
        c.is_ca, c.ocsp_must_staple, c.embedded_sct_count
    )));
    if !c.ocsp_urls.is_empty() {
        lines.push(Line::from(format!("AIA OCSP: {}", c.ocsp_urls.join(", "))));
    }
    if !c.crl_urls.is_empty() {
        lines.push(Line::from(format!("CRL URLs: {}", c.crl_urls.join(", "))));
    }
    if !c.ca_issuers_urls.is_empty() {
        lines.push(Line::from(format!("CA Iss. : {}", c.ca_issuers_urls.join(", "))));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), layout[1]);
}

fn render_revocation_bar(
    f: &mut Frame,
    area: Rect,
    app: &App,
    certs: &tls_scanner::checks::certs::CertsReport,
) {
    let block = Block::default()
        .title(" Revocation Status ")
        .borders(Borders::ALL)
        .border_style(app.theme.border_style(false));
    let staple_txt = if let Some(n) = certs.ocsp_stapling_response_bytes.filter(|&n| n > 0) {
        format!(
            "active ({}, {n}B)",
            certs.ocsp_status.as_deref().unwrap_or("unparsed")
        )
    } else if certs.ocsp_stapling_offered {
        "echoed empty".into()
    } else {
        "not offered".into()
    };
    let staple_style = if certs
        .ocsp_status
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"))
    {
        app.theme.crit_style()
    } else if certs.ocsp_stapling_response_bytes.is_some_and(|n| n > 0) {
        app.theme.ok_style()
    } else {
        app.theme.muted()
    };

    let live_revoked = certs
        .live_ocsp_status
        .as_deref()
        .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"))
        || certs
            .live_crl_status
            .as_deref()
            .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"));
    let live_style = if live_revoked {
        app.theme.crit_style()
    } else if !certs.revocation_errors.is_empty() {
        app.theme.warn_style()
    } else if certs.live_ocsp_status.is_some() || certs.live_crl_status.is_some() {
        app.theme.ok_style()
    } else {
        app.theme.muted()
    };
    let live_txt = if certs.live_ocsp_status.is_none()
        && certs.live_crl_status.is_none()
        && certs.revocation_errors.is_empty()
    {
        "off (--phone-out not enabled)".into()
    } else {
        format!(
            "OCSP={}  CRL={}{}",
            certs.live_ocsp_status.as_deref().unwrap_or("-"),
            certs.live_crl_status.as_deref().unwrap_or("-"),
            if certs.revocation_errors.is_empty() {
                String::new()
            } else {
                format!("  err={}", certs.revocation_errors.join("; "))
            }
        )
    };

    let lines = vec![
        Line::from(vec![
            Span::raw("Stapled OCSP: "),
            Span::styled(staple_txt, staple_style),
            Span::raw("   |   Live (--phone-out): "),
            Span::styled(live_txt, live_style),
        ]),
        Line::from(Span::styled(
            if live_revoked {
                "CRITICAL: Confirmed revoked certificate (capped at F)"
            } else {
                "Note: Live revocation checks stay off by default for privacy/OPSEC."
            },
            if live_revoked {
                app.theme.severity_style(Severity::Critical)
            } else {
                app.theme.muted()
            },
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).block(block).wrap(Wrap { trim: true }),
        area,
    );
}
