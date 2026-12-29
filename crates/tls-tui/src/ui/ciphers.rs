use crate::app::{App, CipherViewMode, Focus};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Paragraph, Row, Scrollbar, ScrollbarOrientation, ScrollbarState, Table,
    TableState,
};
use std::collections::HashMap;
use tls_scanner::checks::ciphers::AcceptedCipher;
use tls_scanner::checks::client_sim::{CLASSICAL_CLIENTS, ClientSimulationResult};
use tls_scanner::report::CipherMapping;
use tls_wire::{CIPHER_SUITES, SSLV2_CIPHERS, TlsVersion};

enum CipherRowRef<'a> {
    Tls {
        suite: &'static tls_wire::CipherSuiteInfo,
        accepted: Option<(TlsVersion, &'a AcceptedCipher)>,
        rejected: Option<&'a tls_scanner::checks::ciphers::RejectedCipher>,
        preferred: bool,
    },
    SslV2 {
        suite: &'static tls_wire::SslV2CipherInfo,
        accepted: bool,
    },
}

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let compact = area.width < 100 || area.height < 30;
    let theme = app.theme;
    let focused = app.focus == Focus::Main;

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(8)])
        .split(area);

    let report = app.current_target().and_then(|t| t.report.as_ref());
    let ciphers_rep = report.and_then(|r| r.ciphers.as_ref());
    let clients_rep = report.and_then(|r| r.client_simulations.as_deref());

    let accepted_cnt = ciphers_rep.map(|c| c.accepted.len()).unwrap_or(0);
    let rej_cnt = ciphers_rep.map(|c| c.rejected.len()).unwrap_or(0);
    let order_str = match ciphers_rep.and_then(|c| c.server_cipher_order) {
        Some(true) => "server-ordered",
        Some(false) => "client-ordered",
        None => "order: n/a",
    };
    let inc_note = if ciphers_rep.is_some_and(|c| c.incomplete) {
        format!(
            " [INCOMPLETE: {} err]",
            ciphers_rep.map(|c| c.probe_errors).unwrap_or(0)
        )
    } else {
        String::new()
    };
    let map_label = match app.mapping {
        CipherMapping::Iana => "IANA",
        CipherMapping::Openssl => "OpenSSL",
    };
    let cli_ok = clients_rep
        .map(|cs| cs.iter().filter(|c| c.handshake_ok).count())
        .unwrap_or(0);
    let cli_tot = clients_rep.map(|cs| cs.len()).unwrap_or(0);

    let summary_lines = vec![Line::from(vec![
        Span::styled("Mode[s]: ", theme.muted()),
        Span::styled(app.cipher_mode.label(), theme.accent()),
        Span::styled("  Map[m]: ", theme.muted()),
        Span::styled(map_label, Style::default().fg(Color::Yellow)),
        Span::styled("  Accepted: ", theme.muted()),
        Span::styled(format!("{accepted_cnt}"), theme.ok_style()),
        Span::styled(format!("  Rej: {rej_cnt}  {order_str}"), theme.muted()),
        Span::styled(inc_note, theme.warn_style()),
        Span::styled("  │ Clients[a]: ", theme.muted()),
        Span::styled(
            if app.all_clients { "all(166)" } else { "cur(26)" },
            theme.accent(),
        ),
        Span::styled(format!(" OK {cli_ok}/{cli_tot}"), theme.ok_style()),
    ])];
    f.render_widget(
        Paragraph::new(summary_lines).block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Ciphers (374: 361 TLS + 13 SSLv2) & Classical Clients (166) ")
                .border_style(theme.muted()),
        ),
        outer[0],
    );

    if compact {
        if app.zoom_pane % 2 == 0 {
            render_cipher_matrix(f, outer[1], app, true, focused);
        } else {
            render_client_grid(f, outer[1], app, true, focused);
        }
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(58), Constraint::Percentage(42)])
        .split(outer[1]);

    render_cipher_matrix(f, cols[0], app, false, focused);
    render_client_grid(f, cols[1], app, false, focused);
}

fn render_cipher_matrix(
    f: &mut Frame,
    area: Rect,
    app: &mut App,
    compact: bool,
    focused: bool,
) {
    let theme = app.theme;
    let cipher_mode = app.cipher_mode;
    let mapping = app.mapping;
    let mut cipher_scroll = app.cipher_scroll;
    let q = app.search_query.to_ascii_lowercase();
    let report = app.targets.get(app.selected_target).and_then(|t| t.report.as_ref());
    let ciphers_rep = report.and_then(|r| r.ciphers.as_ref());
    let preferred_name = ciphers_rep.and_then(|c| c.preferred_cipher.as_deref());
    let sslv2_offered_label: Option<&str> = report
        .and_then(|r| r.protocols.as_ref())
        .and_then(|p| {
            p.protocols
                .iter()
                .find(|pr| pr.version == TlsVersion::SslV2 && pr.offered)
        })
        .and_then(|pr| pr.negotiated_cipher.as_deref());

    let mut accepted_by_id: HashMap<u16, (TlsVersion, &AcceptedCipher)> = HashMap::new();
    if let Some(rep) = ciphers_rep {
        for ac in &rep.accepted {
            if let Some(id) = ac
                .id_hex
                .strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
            {
                accepted_by_id
                    .entry(id)
                    .and_modify(|cur| {
                        if ac.protocol > cur.0 {
                            *cur = (ac.protocol, ac);
                        }
                    })
                    .or_insert((ac.protocol, ac));
            }
        }
    }

    let mut rejected_by_id: HashMap<u16, &tls_scanner::checks::ciphers::RejectedCipher> =
        HashMap::new();
    if let Some(rep) = ciphers_rep {
        for rc in &rep.rejected {
            if let Some(id) = rc
                .id_hex
                .strip_prefix("0x")
                .and_then(|h| u16::from_str_radix(h, 16).ok())
            {
                rejected_by_id.entry(id).or_insert(rc);
            }
        }
    }

    let mut rows_ref: Vec<CipherRowRef<'_>> = Vec::with_capacity(CIPHER_SUITES.len() + SSLV2_CIPHERS.len());

    // Reference static &'static CipherSuiteInfo entries only (zero per-frame String clones).
    for suite in CIPHER_SUITES {
        let acc = accepted_by_id.get(&suite.id).copied();
        let rej = rejected_by_id.get(&suite.id).copied();
        match cipher_mode {
            CipherViewMode::Std => {
                if acc.is_none() && !suite.is_default_probeable() {
                    continue;
                }
            }
            CipherViewMode::Full => {}
            CipherViewMode::ShowEach => {
                if acc.is_none() && rej.is_none() {
                    continue;
                }
            }
        }
        if !q.is_empty() {
            let id_s = format!("0x{:04x}", suite.id);
            if !id_s.contains(&q)
                && !suite.iana_name.to_ascii_lowercase().contains(&q)
                && !suite.openssl_name.to_ascii_lowercase().contains(&q)
                && !suite.category.label().to_ascii_lowercase().contains(&q)
            {
                continue;
            }
        }
        let preferred = preferred_name.is_some_and(|p| p == suite.iana_name || p == suite.openssl_name);
        rows_ref.push(CipherRowRef::Tls {
            suite,
            accepted: acc,
            rejected: rej,
            preferred,
        });
    }

    if cipher_mode != CipherViewMode::ShowEach {
        for suite in SSLV2_CIPHERS {
            let acc = sslv2_offered_label
                .is_some_and(|lbl| lbl.contains(suite.name) || lbl.contains(&format!("0x{:06x}", suite.spec)));
            if !q.is_empty() {
                let id_s = format!("0x{:06x}", suite.spec);
                if !id_s.contains(&q) && !suite.name.to_ascii_lowercase().contains(&q) {
                    continue;
                }
            }
            rows_ref.push(CipherRowRef::SslV2 {
                suite,
                accepted: acc,
            });
        }
    }

    // Float accepted (and preferred) suites to the top for instant visibility.
    rows_ref.sort_by_key(|r| match r {
        CipherRowRef::Tls {
            preferred: true, ..
        } => 0u8,
        CipherRowRef::Tls {
            accepted: Some(_), ..
        } => 1,
        CipherRowRef::SslV2 { accepted: true, .. } => 1,
        CipherRowRef::Tls {
            rejected: Some(_), ..
        } => 2,
        _ => 3,
    });

    if !rows_ref.is_empty() && cipher_scroll >= rows_ref.len() {
        cipher_scroll = rows_ref.len() - 1;
    } else if rows_ref.is_empty() {
        cipher_scroll = 0;
    }

    let hide_extra = compact && area.width < 96;
    let use_openssl = mapping == CipherMapping::Openssl || (compact && area.width < 90);

    let header_cells = if hide_extra {
        vec!["Ver", "ID", "Cipher", "Result"]
    } else {
        vec!["Ver", "ID", "Name", "Cat", "Kx", "Bits", "Flags", "Result"]
    };
    let header = Row::new(header_cells.into_iter().map(Cell::from))
        .style(theme.accent())
        .height(1);

    let visible_rows: Vec<Row> = rows_ref
        .iter()
        .map(|item| match item {
            CipherRowRef::Tls {
                suite,
                accepted,
                rejected,
                preferred,
            } => {
                let name = if use_openssl {
                    suite.openssl_name
                } else {
                    suite.iana_name
                };
                let ver_label = accepted
                    .map(|(v, _)| v.label())
                    .unwrap_or_else(|| suite.min_version.label());
                let (result_txt, result_style) = if *preferred {
                    ("★ preferred".to_string(), theme.ok_style().add_modifier(Modifier::BOLD))
                } else if accepted.is_some() {
                    ("✔ accepted".to_string(), theme.ok_style())
                } else if let Some(rc) = rejected {
                    (format!("✖ {}", rc.reason), theme.muted())
                } else if ciphers_rep.is_some_and(|c| c.incomplete) {
                    ("? unverified".to_string(), theme.warn_style())
                } else {
                    ("· not probed".to_string(), theme.muted())
                };
                if hide_extra {
                    Row::new(vec![
                        Cell::from(ver_label),
                        Cell::from(format!("0x{:04x}", suite.id)),
                        Cell::from(name),
                        Cell::from(result_txt).style(result_style),
                    ])
                } else {
                    let flags = build_flags(suite);
                    Row::new(vec![
                        Cell::from(ver_label),
                        Cell::from(format!("0x{:04x}", suite.id)),
                        Cell::from(name),
                        Cell::from(suite.category.label()),
                        Cell::from(suite.key_exchange.label()),
                        Cell::from(format!("{}", suite.cipher_bits)),
                        Cell::from(flags).style(if suite.is_rc4 || suite.is_3des {
                            theme.warn_style()
                        } else {
                            Style::default()
                        }),
                        Cell::from(result_txt).style(result_style),
                    ])
                }
            }
            CipherRowRef::SslV2 { suite, accepted } => {
                let (result_txt, result_style) = if *accepted {
                    ("✔ accepted", theme.crit_style())
                } else {
                    ("· not offered", theme.muted())
                };
                if hide_extra {
                    Row::new(vec![
                        Cell::from("SSLv2"),
                        Cell::from(format!("0x{:06x}", suite.spec)),
                        Cell::from(suite.name),
                        Cell::from(result_txt).style(result_style),
                    ])
                } else {
                    Row::new(vec![
                        Cell::from("SSLv2"),
                        Cell::from(format!("0x{:06x}", suite.spec)),
                        Cell::from(suite.name),
                        Cell::from(if suite.is_export { "EXPORT" } else { "LOW" }),
                        Cell::from("RSA"),
                        Cell::from(format!("{}", suite.cipher_bits)),
                        Cell::from(if suite.is_export { "EXP" } else { "SSL2" }),
                        Cell::from(result_txt).style(result_style),
                    ])
                }
            }
        })
        .collect();

    let widths: Vec<Constraint> = if hide_extra {
        vec![
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Min(18),
            Constraint::Length(14),
        ]
    } else {
        vec![
            Constraint::Length(7),
            Constraint::Length(8),
            Constraint::Min(22),
            Constraint::Length(7),
            Constraint::Length(7),
            Constraint::Length(4),
            Constraint::Length(10),
            Constraint::Length(14),
        ]
    };

    let title = if compact {
        format!(" Ciphers ({}) [z=clients] ", rows_ref.len())
    } else {
        format!(" Cipher Matrix ({} shown) ", rows_ref.len())
    };
    let table = Table::new(visible_rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(theme.border_style(focused)),
        )
        .row_highlight_style(theme.selected_style());

    let mut state = TableState::default();
    if !rows_ref.is_empty() {
        state.select(Some(cipher_scroll));
    }
    f.render_stateful_widget(table, area, &mut state);

    let mut sb_state = ScrollbarState::new(rows_ref.len()).position(cipher_scroll);
    f.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight),
        area,
        &mut sb_state,
    );
    app.cipher_scroll = cipher_scroll;
}

fn render_client_grid(f: &mut Frame, area: Rect, app: &mut App, compact: bool, focused: bool) {
    let theme = app.theme;
    let all_clients = app.all_clients;
    let mut client_scroll = app.client_scroll;
    let q = app.search_query.to_ascii_lowercase();
    let clients_rep: &[ClientSimulationResult] = app
        .targets
        .get(app.selected_target)
        .and_then(|t| t.report.as_ref())
        .and_then(|r| r.client_simulations.as_deref())
        .unwrap_or(&[]);

    let by_name: HashMap<&str, &ClientSimulationResult> = clients_rep
        .iter()
        .map(|r| (r.client.as_str(), r))
        .collect();

    let selected_profiles: Vec<_> = CLASSICAL_CLIENTS
        .iter()
        .filter(|p| all_clients || p.current)
        .filter(|p| {
            q.is_empty()
                || p.name.to_ascii_lowercase().contains(&q)
                || by_name.get(p.name).is_some_and(|r| {
                    r.cipher
                        .as_deref()
                        .is_some_and(|c| c.to_ascii_lowercase().contains(&q))
                        || r.error
                            .as_deref()
                            .is_some_and(|e| e.to_ascii_lowercase().contains(&q))
                })
        })
        .collect();

    if !selected_profiles.is_empty() && client_scroll >= selected_profiles.len() {
        client_scroll = selected_profiles.len() - 1;
    } else if selected_profiles.is_empty() {
        client_scroll = 0;
    }

    let ok_cnt = selected_profiles
        .iter()
        .filter(|p| by_name.get(p.name).is_some_and(|r| r.handshake_ok))
        .count();
    let fail_cnt = selected_profiles
        .iter()
        .filter(|p| by_name.get(p.name).is_some_and(|r| !r.handshake_ok))
        .count();

    let narrow = compact && area.width < 96;
    let header_cells = if narrow {
        vec!["Client", "Result", "Proto", "Cipher"]
    } else {
        vec!["Client", "Result", "Proto", "Group", "ALPN"]
    };
    let header = Row::new(header_cells.into_iter().map(Cell::from))
        .style(theme.accent())
        .height(1);

    let rows: Vec<Row> = selected_profiles
        .iter()
        .map(|p| {
            let sni_tag = if p.send_sni { "" } else { " [no-SNI]" };
            let name = format!("{}{sni_tag}", p.name);
            let res = by_name.get(p.name).copied();
            let (status, style, proto, col4, col5) = match res {
                Some(r) if r.handshake_ok => (
                    "✔ OK".to_string(),
                    theme.ok_style(),
                    r.protocol.map(|v| v.label()).unwrap_or("—").to_string(),
                    r.key_exchange.as_deref().unwrap_or("—").to_string(),
                    r.alpn.as_deref().unwrap_or("—").to_string(),
                ),
                Some(r) => {
                    let err = r.error.as_deref().unwrap_or("fail");
                    let st = if err.contains("time") {
                        theme.warn_style()
                    } else {
                        theme.crit_style()
                    };
                    (
                        format!("✖ {err}"),
                        st,
                        "—".to_string(),
                        "—".to_string(),
                        "—".to_string(),
                    )
                }
                None => (
                    "· not run".to_string(),
                    theme.muted(),
                    "—".to_string(),
                    "—".to_string(),
                    "—".to_string(),
                ),
            };
            if narrow {
                let cipher_s = res
                    .and_then(|r| r.cipher.as_deref())
                    .unwrap_or("—")
                    .to_string();
                Row::new(vec![
                    Cell::from(name),
                    Cell::from(status).style(style),
                    Cell::from(proto),
                    Cell::from(cipher_s),
                ])
            } else {
                Row::new(vec![
                    Cell::from(name),
                    Cell::from(status).style(style),
                    Cell::from(proto),
                    Cell::from(col4),
                    Cell::from(col5),
                ])
            }
        })
        .collect();

    let widths: Vec<Constraint> = if narrow {
        vec![
            Constraint::Min(18),
            Constraint::Length(14),
            Constraint::Length(7),
            Constraint::Min(12),
        ]
    } else {
        vec![
            Constraint::Min(18),
            Constraint::Length(15),
            Constraint::Length(7),
            Constraint::Length(10),
            Constraint::Length(8),
        ]
    };

    let title = if compact {
        format!(
            " Clients ({}/{}, fail {}) [z=ciphers, 2 SSLv2 omitted] ",
            ok_cnt,
            selected_profiles.len(),
            fail_cnt
        )
    } else {
        format!(
            " Client Sims ({} OK / {} fail / {} shown · 2 SSLv2 skipped) ",
            ok_cnt,
            fail_cnt,
            selected_profiles.len()
        )
    };
    let table = Table::new(rows, widths)
        .header(header)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(title)
                .border_style(theme.border_style(focused)),
        )
        .row_highlight_style(theme.selected_style());

    let mut state = TableState::default();
    if !selected_profiles.is_empty() {
        state.select(Some(client_scroll));
    }
    f.render_stateful_widget(table, area, &mut state);

    let mut sb_state = ScrollbarState::new(selected_profiles.len()).position(client_scroll);
    f.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight),
        area,
        &mut sb_state,
    );
    app.client_scroll = client_scroll;
}

fn build_flags(suite: &tls_wire::CipherSuiteInfo) -> String {
    let mut parts = Vec::with_capacity(3);
    if suite.is_aead {
        parts.push("AEAD");
    } else if suite.is_cbc {
        parts.push("CBC");
    } else if suite.is_rc4 {
        parts.push("RC4");
    }
    if suite.is_3des {
        parts.push("3DES");
    }
    if suite.key_exchange.is_forward_secret() {
        parts.push("FS");
    } else if matches!(
        suite.key_exchange,
        tls_wire::KeyExchange::Rsa | tls_wire::KeyExchange::Dh | tls_wire::KeyExchange::Ecdh
    ) {
        parts.push("STAT");
    }
    if suite.category == tls_wire::CipherCategory::Export {
        parts.push("EXP");
    }
    parts.join(",")
}
