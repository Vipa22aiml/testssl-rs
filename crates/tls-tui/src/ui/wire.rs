use crate::app::{App, Focus, WireFrameEntry};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, List, ListItem, ListState, Paragraph, Row, Scrollbar,
    ScrollbarOrientation, ScrollbarState, Sparkline, Table, TableState, Wrap,
};
use tls_scanner::events::WireDirection;
use tls_wire::tlv::{
    EXT_ALPN, EXT_COMPRESS_CERTIFICATE, EXT_COOKIE, EXT_EARLY_DATA, EXT_EC_POINT_FORMATS,
    EXT_ENCRYPT_THEN_MAC, EXT_EXTENDED_MASTER_SECRET, EXT_HEARTBEAT, EXT_KEY_SHARE, EXT_NPN,
    EXT_PRE_SHARED_KEY, EXT_PSK_KEY_EXCHANGE_MODES, EXT_RENEGOTIATION_INFO, EXT_SERVER_NAME,
    EXT_SESSION_TICKET, EXT_SIGNATURE_ALGORITHMS, EXT_SIGNED_CERT_TIMESTAMP, EXT_STATUS_REQUEST,
    EXT_SUPPORTED_GROUPS, EXT_SUPPORTED_VERSIONS, TlvIter,
};
use tls_wire::{
    AlertDescription, AlertLevel, DowngradeSentinel, TlsVersion, lookup_cipher, lookup_group,
    parse_server_flight, validate_record_header,
};

#[derive(Debug, Clone)]
struct TlvDisplayRow {
    label: String,
    value: String,
    offset: usize,
    len: usize,
    highlight: Color,
}

#[derive(Debug, Clone, Copy)]
struct FieldRange {
    start: usize,
    end: usize,
    color: Color,
}

pub fn render(f: &mut Frame, area: Rect, app: &mut App) {
    if area.width == 0 || area.height == 0 {
        return;
    }

    let compact = area.width < 100 || area.height < 30;
    let theme = app.theme;
    let focused = app.focus == Focus::Main;

    let mut wire_frame_idx = app.wire_frame_idx;
    let mut wire_tlv_idx = app.wire_tlv_idx;
    let wire_hex_scroll = app.wire_hex_scroll;
    let selected_target_idx = app.selected_target;
    let search_lower = app.search_query.to_ascii_lowercase();

    let Some(target) = app.targets.get(selected_target_idx) else {
        let empty = Paragraph::new("No target selected.")
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" Wire & TLS Inspector ")
                    .border_style(theme.border_style(focused)),
            )
            .style(theme.muted());
        f.render_widget(empty, area);
        return;
    };

    let frames: Vec<&WireFrameEntry> = if search_lower.is_empty() {
        target.wire_frames.iter().collect()
    } else {
        target
            .wire_frames
            .iter()
            .filter(|fr| {
                fr.summary.to_ascii_lowercase().contains(&search_lower)
                    || content_type_name(fr.content_type)
                        .to_ascii_lowercase()
                        .contains(&search_lower)
                    || format!("0x{:02x}", fr.content_type).contains(&search_lower)
                    || format!("0x{:04x}", fr.record_version).contains(&search_lower)
            })
            .collect()
    };

    let frame_count = frames.len();
    if frame_count > 0 && wire_frame_idx >= frame_count {
        wire_frame_idx = frame_count - 1;
    } else if frame_count == 0 {
        wire_frame_idx = 0;
    }

    let selected_frame = frames.get(wire_frame_idx).copied();
    let dhe_badge = target
        .report
        .as_ref()
        .and_then(|r| r.pfs.as_ref())
        .and_then(|p| p.dhe_min_bits.map(|b| (b, p.dhe_common_prime.as_deref())));
    let rtt_points: Vec<u64> = target.rtt_history.iter().copied().collect();
    let dropped_note = if selected_target_idx >= crate::app::MAX_TARGETS_WITH_WIRE_BUFFER {
        Some("wire capture capped to first 16 targets")
    } else {
        None
    };

    if compact {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(6),
                Constraint::Length(1),
            ])
            .split(area);

        render_handshake_strip(f, chunks[0], &frames, dhe_badge, None, theme, true);

        match app.zoom_pane % 3 {
            0 => render_records_and_header(
                f,
                chunks[1],
                &frames,
                wire_frame_idx,
                dropped_note,
                theme,
                focused,
                true,
            ),
            1 => {
                let (rows, _) = selected_frame
                    .map(decode_tlv_and_ranges)
                    .unwrap_or_default();
                if !rows.is_empty() && wire_tlv_idx >= rows.len() {
                    wire_tlv_idx = rows.len() - 1;
                } else if rows.is_empty() {
                    wire_tlv_idx = 0;
                }
                render_tlv_tree(f, chunks[1], &rows, wire_tlv_idx, theme, focused);
            }
            _ => {
                let (rows, ranges) = selected_frame
                    .map(decode_tlv_and_ranges)
                    .unwrap_or_default();
                let active_range = rows
                    .get(wire_tlv_idx)
                    .map(|r| (r.offset, r.offset.saturating_add(r.len)));
                render_hex_dump(
                    f,
                    chunks[1],
                    selected_frame,
                    &ranges,
                    active_range,
                    wire_hex_scroll,
                    theme,
                    focused,
                    true,
                );
            }
        }

        let pane_name = match app.zoom_pane % 3 {
            0 => "Records+Header",
            1 => "TLV Tree",
            _ => "Hex Dump",
        };
        let hint = Line::from(vec![
            Span::styled(" 80x24 pane: ", theme.muted()),
            Span::styled(pane_name, theme.accent()),
            Span::styled("  (press z to cycle Records / TLV / Hex)", theme.muted()),
        ]);
        f.render_widget(Paragraph::new(hint), chunks[2]);
        app.wire_frame_idx = wire_frame_idx;
        app.wire_tlv_idx = wire_tlv_idx;
        return;
    }

    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(12)])
        .split(area);

    render_handshake_strip(
        f,
        outer[0],
        &frames,
        dhe_badge,
        Some(&rtt_points),
        theme,
        false,
    );

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
        .split(outer[1]);

    render_records_and_header(
        f,
        cols[0],
        &frames,
        wire_frame_idx,
        dropped_note,
        theme,
        focused,
        false,
    );

    let (tlv_rows, field_ranges) = selected_frame
        .map(decode_tlv_and_ranges)
        .unwrap_or_default();
    if !tlv_rows.is_empty() && wire_tlv_idx >= tlv_rows.len() {
        wire_tlv_idx = tlv_rows.len() - 1;
    } else if tlv_rows.is_empty() {
        wire_tlv_idx = 0;
    }
    let active_range = tlv_rows
        .get(wire_tlv_idx)
        .map(|r| (r.offset, r.offset.saturating_add(r.len)));

    let right_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(cols[1]);

    render_tlv_tree(f, right_rows[0], &tlv_rows, wire_tlv_idx, theme, focused);
    render_hex_dump(
        f,
        right_rows[1],
        selected_frame,
        &field_ranges,
        active_range,
        wire_hex_scroll,
        theme,
        focused,
        false,
    );
    app.wire_frame_idx = wire_frame_idx;
    app.wire_tlv_idx = wire_tlv_idx;
}

fn render_handshake_strip(
    f: &mut Frame,
    area: Rect,
    frames: &[&WireFrameEntry],
    dhe_badge: Option<(usize, Option<&str>)>,
    rtt_points: Option<&[u64]>,
    theme: crate::theme::Theme,
    compact: bool,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(" Handshake Sequence & DHE ")
        .border_style(theme.muted());
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    let (text_area, spark_area) = if !compact && inner.width >= 72 && rtt_points.is_some() {
        let split = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(44), Constraint::Length(24)])
            .split(inner);
        (split[0], Some(split[1]))
    } else {
        (inner, None)
    };

    let mut ladder: Vec<Span<'static>> = Vec::new();
    ladder.push(Span::styled("C ", Style::default().add_modifier(Modifier::BOLD)));
    if frames.is_empty() {
        ladder.push(Span::styled(
            "── (awaiting TLS/SSLv2 wire frames) ──► S",
            theme.muted(),
        ));
    } else {
        let max_hops = if compact { 4 } else { 7 };
        for (i, fr) in frames.iter().take(max_hops).enumerate() {
            if i > 0 {
                ladder.push(Span::styled(" ", theme.muted()));
            }
            let lower = fr.summary.to_ascii_lowercase();
            let arrow = match fr.dir {
                WireDirection::Tx => "─►",
                WireDirection::Rx => "◄─",
            };
            let style = if fr.content_type == 0x15 || lower.contains("alert") {
                theme.crit_style()
            } else if lower.contains("hrr") || lower.contains("retry") {
                theme.warn_style()
            } else if lower.contains("timeout") || lower.contains("eof") {
                theme.muted()
            } else if fr.dir == WireDirection::Tx {
                theme.dir_tx_style()
            } else {
                theme.dir_rx_style()
            };
            let tag = short_frame_tag(fr);
            ladder.push(Span::styled(format!("[{tag}]{arrow}"), style));
        }
        if frames.len() > max_hops {
            ladder.push(Span::styled(
                format!(" (+{} more)", frames.len() - max_hops),
                theme.muted(),
            ));
        }
    }

    let mut lines = vec![Line::from(ladder)];
    if text_area.height >= 2 {
        let mut badge_spans = vec![Span::styled("DHE: ", theme.muted())];
        match dhe_badge {
            Some((bits, prime_name)) => {
                let weak = bits < 2048;
                let style = if weak {
                    theme.crit_style()
                } else {
                    theme.ok_style()
                };
                let label = match prime_name {
                    Some(name) if weak => format!("[{bits}b · {name} · WEAK]"),
                    Some(name) => format!("[{bits}b · {name}]"),
                    None if weak => format!("[{bits}b · WEAK]"),
                    None => format!("[{bits}b]"),
                };
                badge_spans.push(Span::styled(label, style));
            }
            None => badge_spans.push(Span::styled("— (no DHE modulus observed)", theme.muted())),
        }
        badge_spans.push(Span::styled(
            format!("   Frames: {}", frames.len()),
            theme.muted(),
        ));
        lines.push(Line::from(badge_spans));
    }

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), text_area);

    if let (Some(sa), Some(pts)) = (spark_area, rtt_points) {
        let peak = pts.iter().copied().max().unwrap_or(0);
        let spark_rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Length(1)])
            .split(sa);
        let label = Line::from(vec![
            Span::styled("RTT ms ", theme.muted()),
            Span::styled(format!("pk:{peak}"), theme.accent()),
        ]);
        f.render_widget(Paragraph::new(label), spark_rows[0]);
        let spark = Sparkline::default()
            .data(pts)
            .style(Style::default().fg(Color::Cyan));
        f.render_widget(spark, spark_rows[1]);
    }
}

#[allow(clippy::too_many_arguments)]
fn render_records_and_header(
    f: &mut Frame,
    area: Rect,
    frames: &[&WireFrameEntry],
    selected_idx: usize,
    dropped_note: Option<&str>,
    theme: crate::theme::Theme,
    focused: bool,
    compact: bool,
) {
    let split = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(4)])
        .split(area);

    let title = match dropped_note {
        Some(n) => format!(" TLS Records ({}) · {} ", frames.len(), n),
        None => format!(" TLS Records ({}/200 ring) ", frames.len()),
    };
    let header_cells = if compact {
        vec!["#", "Dir", "Type", "Len", "Summary"]
    } else {
        vec!["#", "Dir", "Type(hex)", "RecVer", "Len", "Summary"]
    };
    let header = Row::new(header_cells.into_iter().map(Cell::from))
        .style(theme.accent())
        .height(1);

    let rows: Vec<Row> = frames
        .iter()
        .map(|fr| {
            let dir_str = match fr.dir {
                WireDirection::Tx => "TX►",
                WireDirection::Rx => "RX◄",
            };
            let dir_style = match fr.dir {
                WireDirection::Tx => theme.dir_tx_style(),
                WireDirection::Rx => theme.dir_rx_style(),
            };
            let is_sslv2 = fr.record_version == 0x0002;
            let type_short = if is_sslv2 {
                "SSLv2"
            } else {
                content_type_short(fr.content_type)
            };
            let type_style = if is_sslv2 {
                Style::default().fg(Color::Magenta)
            } else {
                content_type_style(fr.content_type, theme)
            };
            let ver_str = version_label(fr.record_version);
            if compact {
                Row::new(vec![
                    Cell::from(format!("{}", fr.seq)),
                    Cell::from(dir_str).style(dir_style),
                    Cell::from(type_short).style(type_style),
                    Cell::from(format!("{}", fr.record_len)),
                    Cell::from(fr.summary.as_str()),
                ])
            } else {
                Row::new(vec![
                    Cell::from(format!("{}", fr.seq)),
                    Cell::from(dir_str).style(dir_style),
                    Cell::from(format!("0x{:02x} {}", fr.content_type, type_short))
                        .style(type_style),
                    Cell::from(ver_str),
                    Cell::from(format!("{}B", fr.record_len)),
                    Cell::from(fr.summary.as_str()),
                ])
            }
        })
        .collect();

    let widths: Vec<Constraint> = if compact {
        vec![
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Length(5),
            Constraint::Min(12),
        ]
    } else {
        vec![
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Length(12),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Min(14),
        ]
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
    if !frames.is_empty() {
        state.select(Some(selected_idx));
    }
    f.render_stateful_widget(table, split[0], &mut state);

    let mut sb_state = ScrollbarState::new(frames.len()).position(selected_idx);
    f.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight),
        split[0],
        &mut sb_state,
    );

    // Pinned 5-byte TLS Record Header Decoder
    let hdr_block = Block::default()
        .borders(Borders::ALL)
        .title(" 5-Byte Record Header Decoder ")
        .border_style(theme.muted());

    let hdr_lines = if let Some(fr) = frames.get(selected_idx).copied() {
        let is_sslv2 = fr.record_version == 0x0002;
        if is_sslv2 {
            let hdr_kind = if fr.preview.first().is_some_and(|b| (b & 0x80) != 0) {
                "SSLv2 2-byte header"
            } else {
                let pad = fr.preview.get(2).copied().unwrap_or(0);
                if pad > 0 {
                    "SSLv2 3-byte header (padded)"
                } else {
                    "SSLv2 3-byte header"
                }
            };
            vec![
                Line::from(vec![
                    Span::styled("Format: ", theme.muted()),
                    Span::styled(hdr_kind, Style::default().fg(Color::Magenta)),
                    Span::styled(format!("  len={}B", fr.record_len), theme.accent()),
                ]),
                Line::from(vec![
                    Span::styled("Msg: ", theme.muted()),
                    Span::raw(fr.summary.as_str()),
                ]),
            ]
        } else {
            let valid = fr.preview.len() < 5 || validate_record_header(&fr.preview);
            let overflow = if fr.record_len > 18432 {
                " [OVERFLOW >18432!]"
            } else if fr.record_len > 16384 {
                " [ciphertext >16384]"
            } else {
                ""
            };
            let valid_tag = if valid {
                Span::styled(" VALID", theme.ok_style())
            } else {
                Span::styled(" INVALID", theme.crit_style())
            };
            let raw_hdr = if fr.preview.len() >= 5 {
                format!(
                    "{:02x} {:02x} {:02x} {:02x} {:02x}",
                    fr.preview[0], fr.preview[1], fr.preview[2], fr.preview[3], fr.preview[4]
                )
            } else {
                format!(
                    "{:02x} {:02x} {:02x} {:02x} {:02x} (meta)",
                    fr.content_type,
                    (fr.record_version >> 8) as u8,
                    (fr.record_version & 0xff) as u8,
                    ((fr.record_len >> 8) & 0xff) as u8,
                    (fr.record_len & 0xff) as u8
                )
            };
            vec![
                Line::from(vec![
                    Span::styled("Raw: ", theme.muted()),
                    Span::styled(raw_hdr, Style::default().add_modifier(Modifier::BOLD)),
                    valid_tag,
                ]),
                Line::from(vec![
                    Span::styled("Type=", theme.muted()),
                    Span::styled(
                        format!(
                            "0x{:02x}({})",
                            fr.content_type,
                            if fr.record_version == 0x0002 {
                                "SSLv2"
                            } else {
                                content_type_name(fr.content_type)
                            }
                        ),
                        if fr.record_version == 0x0002 {
                            Style::default().fg(Color::Magenta)
                        } else {
                            content_type_style(fr.content_type, theme)
                        },
                    ),
                    Span::styled(" Ver=", theme.muted()),
                    Span::styled(
                        format!(
                            "0x{:04x}({})",
                            fr.record_version,
                            version_label(fr.record_version)
                        ),
                        Style::default().fg(Color::Yellow),
                    ),
                    Span::styled(" Len=", theme.muted()),
                    Span::styled(
                        format!("{}{overflow}", fr.record_len),
                        if fr.record_len > 18432 {
                            theme.crit_style()
                        } else {
                            theme.accent()
                        },
                    ),
                ]),
            ]
        }
    } else {
        vec![Line::from(Span::styled(
            "No TLS record selected.",
            theme.muted(),
        ))]
    };

    f.render_widget(Paragraph::new(hdr_lines).block(hdr_block), split[1]);
}

fn render_tlv_tree(
    f: &mut Frame,
    area: Rect,
    rows: &[TlvDisplayRow],
    selected_idx: usize,
    theme: crate::theme::Theme,
    focused: bool,
) {
    let items: Vec<ListItem> = if rows.is_empty() {
        vec![ListItem::new(Line::from(Span::styled(
            "No decoded TLV extensions / handshake fields for this record.",
            theme.muted(),
        )))]
    } else {
        rows.iter()
            .map(|r| {
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!("{} ", r.label),
                        Style::default().fg(r.highlight).add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(r.value.as_str()),
                ]))
            })
            .collect()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(format!(" Decoded TLV & Handshake ({}) ", rows.len()))
                .border_style(theme.border_style(focused)),
        )
        .highlight_style(theme.selected_style());

    let mut state = ListState::default();
    if !rows.is_empty() {
        state.select(Some(selected_idx));
    }
    f.render_stateful_widget(list, area, &mut state);

    let mut sb_state = ScrollbarState::new(rows.len()).position(selected_idx);
    f.render_stateful_widget(
        Scrollbar::new(ScrollbarOrientation::VerticalRight),
        area,
        &mut sb_state,
    );
}

#[allow(clippy::too_many_arguments)]
fn render_hex_dump(
    f: &mut Frame,
    area: Rect,
    frame: Option<&WireFrameEntry>,
    ranges: &[FieldRange],
    active_range: Option<(usize, usize)>,
    scroll_rows: usize,
    theme: crate::theme::Theme,
    focused: bool,
    compact: bool,
) {
    let bytes = frame.map(|fr| fr.preview.as_slice()).unwrap_or(&[]);
    let trunc_tag = if frame.is_some_and(|fr| fr.truncated) {
        " · truncated to 512B"
    } else {
        ""
    };
    let block = Block::default()
        .borders(Borders::ALL)
        .title(format!(" Hex / ASCII ({}B preview{trunc_tag}) ", bytes.len()))
        .border_style(theme.border_style(focused));
    let inner = block.inner(area);
    f.render_widget(block, area);
    if inner.width == 0 || inner.height == 0 {
        return;
    }

    if bytes.is_empty() {
        f.render_widget(
            Paragraph::new(Span::styled("No preview bytes captured.", theme.muted())),
            inner,
        );
        return;
    }

    let legend_height = u16::from(inner.height >= 4);
    let (dump_area, legend_area) = if legend_height == 1 {
        let s = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Min(1), Constraint::Length(1)])
            .split(inner);
        (s[0], Some(s[1]))
    } else {
        (inner, None)
    };

    let bytes_per_row = if compact && dump_area.width < 68 {
        8
    } else {
        16
    };
    let show_ascii = dump_area.width >= if bytes_per_row == 8 { 44 } else { 72 };
    let total_rows = bytes.len().div_ceil(bytes_per_row);
    let start_row = scroll_rows.min(total_rows.saturating_sub(1));
    let max_vis = dump_area.height as usize;

    let mut lines = Vec::with_capacity(max_vis);
    for row_idx in start_row..(start_row + max_vis).min(total_rows) {
        let off = row_idx * bytes_per_row;
        let end = (off + bytes_per_row).min(bytes.len());
        let mut spans = vec![Span::styled(format!("{off:04x}: "), theme.muted())];

        for i in 0..bytes_per_row {
            let pos = off + i;
            if pos < end {
                let color = byte_color(pos, ranges);
                let mut st = Style::default().fg(color);
                if active_range.is_some_and(|(a, b)| pos >= a && pos < b) {
                    st = st.bg(Color::DarkGray).add_modifier(Modifier::BOLD);
                }
                spans.push(Span::styled(format!("{:02x} ", bytes[pos]), st));
            } else {
                spans.push(Span::raw("   "));
            }
            if bytes_per_row == 16 && i == 7 {
                spans.push(Span::raw(" "));
            }
        }

        if show_ascii {
            spans.push(Span::styled(" |", theme.muted()));
            let ascii: String = bytes[off..end]
                .iter()
                .map(|&b| {
                    if (0x20..=0x7e).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            spans.push(Span::raw(ascii));
            spans.push(Span::styled("|", theme.muted()));
        }

        lines.push(Line::from(spans));
    }

    f.render_widget(Paragraph::new(lines), dump_area);

    if let Some(la) = legend_area {
        let legend = Line::from(vec![
            Span::styled("■", Style::default().fg(Color::Cyan)),
            Span::styled("Hdr ", theme.muted()),
            Span::styled("■", Style::default().fg(Color::Yellow)),
            Span::styled("Ver ", theme.muted()),
            Span::styled("■", Style::default().fg(Color::Green)),
            Span::styled("Cipher ", theme.muted()),
            Span::styled("■", Style::default().fg(Color::Magenta)),
            Span::styled("Ext/TLV", theme.muted()),
        ]);
        f.render_widget(Paragraph::new(legend), la);
    }
}

fn byte_color(pos: usize, ranges: &[FieldRange]) -> Color {
    for r in ranges.iter().rev() {
        if pos >= r.start && pos < r.end {
            return r.color;
        }
    }
    Color::Reset
}

fn decode_tlv_and_ranges(fr: &WireFrameEntry) -> (Vec<TlvDisplayRow>, Vec<FieldRange>) {
    let b = &fr.preview;
    let mut rows = Vec::new();
    let mut ranges = Vec::new();

    if fr.record_version == 0x0002 {
        rows.push(TlvDisplayRow {
            label: "SSLv2".to_string(),
            value: fr.summary.clone(),
            offset: 0,
            len: b.len().min(3),
            highlight: Color::Magenta,
        });
        return (rows, ranges);
    }

    if b.len() >= 5 && validate_record_header(b) {
        ranges.push(FieldRange {
            start: 0,
            end: 5,
            color: Color::Cyan,
        });
        ranges.push(FieldRange {
            start: 1,
            end: 3,
            color: Color::Yellow,
        });
    }

    // Parse Alert payloads cleanly.
    if fr.content_type == 0x15 && b.len() >= 7 {
        let lvl = AlertLevel::from(b[5]);
        let desc = AlertDescription::from_u8(b[6]);
        rows.push(TlvDisplayRow {
            label: "Alert".to_string(),
            value: format!("{lvl:?} · {} ({})", desc.label(), desc.code()),
            offset: 5,
            len: 2,
            highlight: Color::Red,
        });
        return (rows, ranges);
    }

    // Parse ClientHello (0x01) or ServerHello (0x02) handshake + TLV extensions.
    if fr.content_type == 0x16 && b.len() >= 43 && matches!(b[5], 0x01 | 0x02) {
        let hs_type = b[5];
        let legacy_ver = u16::from_be_bytes([b[9], b[10]]);
        ranges.push(FieldRange {
            start: 9,
            end: 11,
            color: Color::Yellow,
        });
        rows.push(TlvDisplayRow {
            label: if hs_type == 0x01 {
                "ClientHello"
            } else {
                "ServerHello"
            }
            .to_string(),
            value: format!("legacy_version=0x{legacy_ver:04x} ({})", version_label(legacy_ver)),
            offset: 5,
            len: 6,
            highlight: Color::Cyan,
        });

        let sid_len = b[43] as usize;
        let mut pos = 44usize.saturating_add(sid_len);
        if hs_type == 0x01 {
            // ClientHello: cipher_suites_len(2) + suites + comp_len(1) + comps + ext_len(2) + exts
            if pos + 2 <= b.len() {
                let cs_len = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
                let cs_end = (pos + 2 + cs_len).min(b.len());
                ranges.push(FieldRange {
                    start: pos,
                    end: cs_end,
                    color: Color::Green,
                });
                rows.push(TlvDisplayRow {
                    label: "cipher_suites".to_string(),
                    value: format!("{} offered ({}B)", cs_len / 2, cs_len),
                    offset: pos,
                    len: cs_end - pos,
                    highlight: Color::Green,
                });
                pos += 2 + cs_len;
            }
            if pos < b.len() {
                let comp_len = b[pos] as usize;
                pos += 1 + comp_len;
            }
        } else {
            // ServerHello: cipher_suite(2) + comp(1) + optional ext_len(2) + exts
            if pos + 3 <= b.len() {
                let suite = u16::from_be_bytes([b[pos], b[pos + 1]]);
                let sname = lookup_cipher(suite)
                    .map(|c| c.iana_name)
                    .unwrap_or("unknown");
                ranges.push(FieldRange {
                    start: pos,
                    end: pos + 2,
                    color: Color::Green,
                });
                rows.push(TlvDisplayRow {
                    label: "cipher_suite".to_string(),
                    value: format!("0x{suite:04x} ({sname})"),
                    offset: pos,
                    len: 2,
                    highlight: Color::Green,
                });
                pos += 3;
            }
            if let Ok(flight) = parse_server_flight(b)
                && let Some(sh) = flight.server_hello
            {
                if sh.is_hello_retry_request {
                    rows.push(TlvDisplayRow {
                        label: "HRR".to_string(),
                        value: "RFC 8446 HelloRetryRequest random matched".to_string(),
                        offset: 11,
                        len: 32,
                        highlight: Color::Yellow,
                    });
                }
                match sh.downgrade_sentinel {
                    DowngradeSentinel::Tls12Protected => rows.push(TlvDisplayRow {
                        label: "downgrade_sentinel".to_string(),
                        value: "TLS 1.2 protection canary present (RFC 8446 §4.1.3)".to_string(),
                        offset: 35,
                        len: 8,
                        highlight: Color::Green,
                    }),
                    DowngradeSentinel::Tls11OrLowerProtected => rows.push(TlvDisplayRow {
                        label: "downgrade_sentinel".to_string(),
                        value: "TLS <=1.1 protection canary present (RFC 8446 §4.1.3)".to_string(),
                        offset: 35,
                        len: 8,
                        highlight: Color::Green,
                    }),
                    DowngradeSentinel::None => {}
                }
                if sh.grease_echoed {
                    rows.push(TlvDisplayRow {
                        label: "[GREASE]".to_string(),
                        value: "Server echoed GREASE codepoint".to_string(),
                        offset: 5,
                        len: b.len().saturating_sub(5),
                        highlight: Color::Magenta,
                    });
                }
            }
        }

        if pos + 2 <= b.len() {
            let ext_total = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
            let ext_start = pos + 2;
            let ext_end = ext_start.saturating_add(ext_total).min(b.len());
            if ext_end > ext_start {
                ranges.push(FieldRange {
                    start: pos,
                    end: ext_end,
                    color: Color::Magenta,
                });
                let mut cur = ext_start;
                for ext_res in TlvIter::new(&b[ext_start..ext_end]) {
                    match ext_res {
                        Ok(ext) => {
                            let total_tlv_len = 4 + ext.payload.len();
                            let val = decode_ext_value(ext.ext_type, ext.payload, hs_type == 0x02);
                            let color = if (ext.ext_type & 0x0f0f) == 0x0a0a {
                                Color::Yellow
                            } else {
                                Color::Magenta
                            };
                            rows.push(TlvDisplayRow {
                                label: format!(
                                    "├─ 0x{:04x} {} ({}B)",
                                    ext.ext_type,
                                    ext_name(ext.ext_type),
                                    ext.payload.len()
                                ),
                                value: val,
                                offset: cur,
                                len: total_tlv_len,
                                highlight: color,
                            });
                            cur += total_tlv_len;
                        }
                        Err(_) => {
                            rows.push(TlvDisplayRow {
                                label: "└─ (preview truncated)".to_string(),
                                value: "remaining extension bytes beyond 512B preview".to_string(),
                                offset: cur,
                                len: b.len().saturating_sub(cur),
                                highlight: Color::DarkGray,
                            });
                            break;
                        }
                    }
                }
            }
        }
    } else if fr.content_type == 0x16 {
        rows.push(TlvDisplayRow {
            label: "Handshake".to_string(),
            value: fr.summary.clone(),
            offset: 5,
            len: b.len().saturating_sub(5),
            highlight: Color::Cyan,
        });
    } else if fr.content_type == 0x14 {
        rows.push(TlvDisplayRow {
            label: "CCS".to_string(),
            value: "ChangeCipherSpec (1B)".to_string(),
            offset: 5,
            len: b.len().saturating_sub(5),
            highlight: Color::Gray,
        });
    } else if fr.content_type == 0x17 {
        rows.push(TlvDisplayRow {
            label: "AppData".to_string(),
            value: "Encrypted record payload (TLS 1.3 or post-CCS)".to_string(),
            offset: 5,
            len: b.len().saturating_sub(5),
            highlight: Color::Blue,
        });
    }

    (rows, ranges)
}

fn ext_name(ext: u16) -> &'static str {
    if (ext & 0x0f0f) == 0x0a0a {
        return "[GREASE]";
    }
    match ext {
        EXT_SERVER_NAME => "server_name",
        EXT_STATUS_REQUEST => "status_request",
        EXT_SUPPORTED_GROUPS => "supported_groups",
        EXT_EC_POINT_FORMATS => "ec_point_formats",
        EXT_SIGNATURE_ALGORITHMS => "signature_algorithms",
        EXT_HEARTBEAT => "heartbeat",
        EXT_ALPN => "alpn",
        EXT_SIGNED_CERT_TIMESTAMP => "signed_cert_timestamp",
        EXT_ENCRYPT_THEN_MAC => "encrypt_then_mac",
        EXT_EXTENDED_MASTER_SECRET => "extended_master_secret",
        EXT_COMPRESS_CERTIFICATE => "compress_certificate",
        EXT_SESSION_TICKET => "session_ticket",
        EXT_PRE_SHARED_KEY => "pre_shared_key",
        EXT_EARLY_DATA => "early_data",
        EXT_SUPPORTED_VERSIONS => "supported_versions",
        EXT_COOKIE => "cookie",
        EXT_PSK_KEY_EXCHANGE_MODES => "psk_key_exchange_modes",
        EXT_KEY_SHARE => "key_share",
        EXT_NPN => "npn",
        EXT_RENEGOTIATION_INFO => "renegotiation_info",
        _ => "ext",
    }
}

fn decode_ext_value(ext_type: u16, payload: &[u8], is_server: bool) -> String {
    if (ext_type & 0x0f0f) == 0x0a0a {
        return "RFC 8701 GREASE placeholder".to_string();
    }
    match ext_type {
        EXT_SERVER_NAME if payload.len() >= 5 => {
            let nlen = u16::from_be_bytes([payload[3], payload[4]]) as usize;
            if 5 + nlen <= payload.len() {
                return String::from_utf8_lossy(&payload[5..5 + nlen]).into_owned();
            }
            format!("{}B", payload.len())
        }
        EXT_ALPN if payload.len() >= 3 => {
            let list_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            let mut pos = 2;
            let end = (2 + list_len).min(payload.len());
            let mut protos = Vec::new();
            while pos < end {
                let l = payload[pos] as usize;
                pos += 1;
                if pos + l > end {
                    break;
                }
                protos.push(String::from_utf8_lossy(&payload[pos..pos + l]).into_owned());
                pos += l;
            }
            protos.join(", ")
        }
        EXT_SUPPORTED_VERSIONS => {
            if is_server && payload.len() == 2 {
                let v = u16::from_be_bytes([payload[0], payload[1]]);
                return format!("0x{v:04x} ({})", version_label(v));
            }
            if !is_server && payload.len() >= 3 {
                let n = payload[0] as usize;
                let vers: Vec<String> = payload[1..payload.len().min(1 + n)]
                    .chunks_exact(2)
                    .map(|c| {
                        let v = u16::from_be_bytes([c[0], c[1]]);
                        if (v & 0x0f0f) == 0x0a0a {
                            "[GREASE]".to_string()
                        } else {
                            version_label(v).to_string()
                        }
                    })
                    .collect();
                return vers.join(", ");
            }
            format!("{}B", payload.len())
        }
        EXT_SUPPORTED_GROUPS if payload.len() >= 4 => {
            let n = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            let names: Vec<String> = payload[2..payload.len().min(2 + n)]
                .chunks_exact(2)
                .map(|c| {
                    let g = u16::from_be_bytes([c[0], c[1]]);
                    if (g & 0x0f0f) == 0x0a0a {
                        "[GREASE]".to_string()
                    } else {
                        lookup_group(g)
                            .map(|info| info.name.to_string())
                            .unwrap_or_else(|| format!("0x{g:04x}"))
                    }
                })
                .collect();
            names.join(", ")
        }
        EXT_SIGNATURE_ALGORITHMS if payload.len() >= 4 => {
            let n = u16::from_be_bytes([payload[0], payload[1]]) as usize;
            let count = n / 2;
            format!("{count} schemes")
        }
        EXT_KEY_SHARE => {
            if is_server && payload.len() == 2 {
                let g = u16::from_be_bytes([payload[0], payload[1]]);
                let gname = lookup_group(g).map(|x| x.name).unwrap_or("unknown");
                return format!("HRR group=0x{g:04x} ({gname})");
            }
            if is_server && payload.len() >= 4 {
                let g = u16::from_be_bytes([payload[0], payload[1]]);
                let klen = u16::from_be_bytes([payload[2], payload[3]]);
                let gname = lookup_group(g).map(|x| x.name).unwrap_or("unknown");
                return format!("group={gname} (0x{g:04x}), key={klen}B");
            }
            if !is_server && payload.len() >= 2 {
                let list_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let mut pos = 2;
                let end = (2 + list_len).min(payload.len());
                let mut out = Vec::new();
                while pos + 4 <= end {
                    let g = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
                    let kl = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
                    let gname = if (g & 0x0f0f) == 0x0a0a {
                        "[GREASE]"
                    } else {
                        lookup_group(g).map(|x| x.name).unwrap_or("unknown")
                    };
                    out.push(format!("{gname}({kl}B)"));
                    pos += 4 + kl;
                }
                return if out.is_empty() {
                    "empty (HRR probe)".to_string()
                } else {
                    out.join(", ")
                };
            }
            format!("{}B", payload.len())
        }
        EXT_COMPRESS_CERTIFICATE => {
            let algs: Vec<&str> = if payload.len() >= 3 && payload[0] as usize >= 2 {
                payload[1..payload.len().min(1 + payload[0] as usize)]
                    .chunks_exact(2)
                    .map(|c| cert_comp_name(u16::from_be_bytes([c[0], c[1]])))
                    .collect()
            } else if payload.len() == 2 {
                vec![cert_comp_name(u16::from_be_bytes([payload[0], payload[1]]))]
            } else {
                Vec::new()
            };
            format!("{} (TLS 1.3 CompressedCertificate is encrypted)", algs.join(", "))
        }
        EXT_NPN => "Next Protocol Negotiation".to_string(),
        EXT_ENCRYPT_THEN_MAC => "RFC 7366 enabled".to_string(),
        EXT_EXTENDED_MASTER_SECRET => "RFC 7627 enabled".to_string(),
        EXT_STATUS_REQUEST => "OCSP stapling request/ack".to_string(),
        EXT_SIGNED_CERT_TIMESTAMP => "CT SCT request/list".to_string(),
        EXT_RENEGOTIATION_INFO => "RFC 5746 secure reneg".to_string(),
        _ if payload.is_empty() => "(empty)".to_string(),
        _ => format!("{}B", payload.len()),
    }
}

fn cert_comp_name(alg: u16) -> &'static str {
    match alg {
        0x0001 => "zlib",
        0x0002 => "brotli",
        0x0003 => "zstd",
        _ => "unknown",
    }
}

fn short_frame_tag(fr: &WireFrameEntry) -> String {
    let lower = fr.summary.to_ascii_lowercase();
    if lower.contains("clienthello") {
        "CH".to_string()
    } else if lower.contains("hrr") || lower.contains("retry") {
        "HRR".to_string()
    } else if lower.contains("serverhello") {
        "SH".to_string()
    } else if fr.content_type == 0x15 {
        "Alert".to_string()
    } else if fr.content_type == 0x14 {
        "CCS".to_string()
    } else if fr.content_type == 0x17 {
        "App".to_string()
    } else if fr.content_type == 0x18 {
        "HB".to_string()
    } else if fr.record_version == 0x0002 {
        "SSLv2".to_string()
    } else {
        content_type_short(fr.content_type).to_string()
    }
}

fn content_type_name(ct: u8) -> &'static str {
    match ct {
        0x14 => "ChangeCipherSpec",
        0x15 => "Alert",
        0x16 => "Handshake",
        0x17 => "ApplicationData",
        0x18 => "Heartbeat",
        _ => "Invalid",
    }
}

fn content_type_short(ct: u8) -> &'static str {
    match ct {
        0x14 => "CCS",
        0x15 => "Alert",
        0x16 => "HS",
        0x17 => "App",
        0x18 => "HB",
        _ => "BAD",
    }
}

fn content_type_style(ct: u8, theme: crate::theme::Theme) -> Style {
    match ct {
        0x14 => Style::default().fg(Color::Gray),
        0x15 => theme.crit_style(),
        0x16 => Style::default().fg(Color::Cyan),
        0x17 => Style::default().fg(Color::Blue),
        0x18 => Style::default().fg(Color::Magenta),
        _ => theme.crit_style().add_modifier(Modifier::BOLD),
    }
}

fn version_label(ver: u16) -> &'static str {
    TlsVersion::from_wire(ver)
        .map(TlsVersion::label)
        .unwrap_or("unknown")
}
