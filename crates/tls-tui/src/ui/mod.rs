pub mod certs;
pub mod ciphers;
pub mod fleet;
pub mod modals;
pub mod overview;
pub mod vulns;
pub mod wire;

use crate::app::{App, Focus, Tab, TargetStatus};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, ListState, Paragraph, Tabs};

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < 60 || area.height < 15 {
        let msg = format!(
            "Terminal too small ({}x{}).\nMinimum recommended: 80x24 (full split: 120x36).\nResize window or press 'q' to quit.",
            area.width, area.height
        );
        let p = Paragraph::new(msg)
            .alignment(Alignment::Center)
            .style(app.theme.warn_style())
            .block(
                Block::default()
                    .title(" testssl-tui ")
                    .borders(Borders::ALL)
                    .border_style(app.theme.border_style(true)),
            );
        f.render_widget(p, area);
        return;
    }

    let compact = area.width < 100 || area.height < 30;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(if compact { 1 } else { 3 }),
            Constraint::Min(10),
            Constraint::Length(if compact { 1 } else { 3 }),
            Constraint::Length(1),
        ])
        .split(area);

    render_header(f, chunks[0], app, compact);

    let show_rail = !compact && app.targets.len() > 1 && app.rail_visible;
    let main_area = if show_rail {
        let body = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(26), Constraint::Min(40)])
            .split(chunks[1]);
        render_rail(f, body[0], app);
        body[1]
    } else {
        chunks[1]
    };

    match app.tab {
        Tab::Fleet => fleet::render(f, main_area, app),
        Tab::Overview => overview::render(f, main_area, app),
        Tab::Wire => wire::render(f, main_area, app),
        Tab::Ciphers => ciphers::render(f, main_area, app),
        Tab::Certs => certs::render(f, main_area, app),
        Tab::Vulns => vulns::render(f, main_area, app),
    }

    render_ticker(f, chunks[2], app, compact);
    render_keybar(f, chunks[3], app, compact);

    modals::render_overlays(f, area, app);
}

fn render_header(f: &mut Frame, area: Rect, app: &App, compact: bool) {
    let titles: Vec<Line> = Tab::ALL
        .iter()
        .map(|t| {
            let label = if compact { t.short_title() } else { t.title() };
            Line::from(label)
        })
        .collect();

    let (target_label, grade_label) = match app.current_target() {
        Some(t) => (t.display_addr(), t.grade_label().to_string()),
        None => ("(no targets)".into(), "-".into()),
    };
    let gate_txt = match (app.fail_on, app.policy_failed) {
        (Some(sev), true) => format!("FAIL({})", sev.label()),
        (Some(sev), false) => format!("PASS({})", sev.label()),
        (None, _) => "gate:off".into(),
    };

    if compact {
        let tabs = Tabs::new(titles)
            .select(app.tab.index())
            .highlight_style(app.theme.tab_active_style())
            .divider("|");
        f.render_widget(tabs, area);
        return;
    }

    let hdr_chunks = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(40), Constraint::Length(32)])
        .split(area);

    let tabs = Tabs::new(titles)
        .select(app.tab.index())
        .block(
            Block::default()
                .title(format!(" testssl-tui | {target_label} "))
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(true)),
        )
        .highlight_style(app.theme.tab_active_style())
        .divider("│");
    f.render_widget(tabs, hdr_chunks[0]);

    let gate_style = if app.policy_failed {
        app.theme.crit_style()
    } else if app.fail_on.is_some() {
        app.theme.ok_style()
    } else {
        app.theme.muted()
    };
    let pills = Line::from(vec![
        Span::raw("Grade: "),
        Span::styled(format!(" {grade_label} "), app.theme.grade_style(&grade_label)),
        Span::raw(" │ "),
        Span::styled(gate_txt, gate_style),
    ]);
    let status = Paragraph::new(pills)
        .alignment(Alignment::Center)
        .block(
            Block::default()
                .title(" Status ")
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(false)),
        );
    f.render_widget(status, hdr_chunks[1]);
}

fn render_rail(f: &mut Frame, area: Rect, app: &App) {
    let items: Vec<ListItem> = app
        .targets
        .iter()
        .map(|t| {
            let grade = t.grade_label();
            let sym = match &t.status {
                TargetStatus::Done => "●",
                TargetStatus::Scanning => "◐",
                TargetStatus::Error(_) => "✖",
                TargetStatus::Pending => "○",
            };
            let drown = if t.drown_cross_host.is_some() {
                " !"
            } else {
                ""
            };
            let line = Line::from(vec![
                Span::styled(
                    format!("{sym} "),
                    match &t.status {
                        TargetStatus::Done => app.theme.ok_style(),
                        TargetStatus::Scanning => app.theme.accent(),
                        TargetStatus::Error(_) => app.theme.crit_style(),
                        TargetStatus::Pending => app.theme.muted(),
                    },
                ),
                Span::styled(format!("{:<2}", grade), app.theme.grade_style(grade)),
                Span::raw(" "),
                Span::raw(truncate_str(&t.display_addr(), 15)),
                Span::styled(drown, app.theme.crit_style()),
            ]);
            ListItem::new(line)
        })
        .collect();

    let mut state = ListState::default();
    if !app.targets.is_empty() {
        state.select(Some(app.selected_target));
    }
    let list = List::new(items)
        .block(
            Block::default()
                .title(format!(" Targets ({}) ", app.targets.len()))
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(app.focus == Focus::Rail)),
        )
        .highlight_style(app.theme.selected_style());
    f.render_stateful_widget(list, area, &mut state);
}

fn render_ticker(f: &mut Frame, area: Rect, app: &App, compact: bool) {
    let done = app
        .targets
        .iter()
        .filter(|t| matches!(t.status, TargetStatus::Done | TargetStatus::Error(_)))
        .count();
    let total = app.targets.len();
    let last_event = app
        .event_log
        .back()
        .map(|e| format!("[{}] {}: {}", e.ts, e.target, e.msg))
        .unwrap_or_else(|| {
            app.status_banner
                .clone()
                .unwrap_or_else(|| "Initializing probes...".into())
        });

    let mut badges = Vec::new();
    if app.paused {
        badges.push(Span::styled(" [PAUSED] ", Style::default().fg(Color::Black).bg(Color::Yellow).add_modifier(Modifier::BOLD)));
    }
    if app.search_active {
        badges.push(Span::styled(
            format!(" /{}█ ", app.search_query),
            app.theme.accent(),
        ));
    } else if !app.search_query.is_empty() {
        badges.push(Span::styled(
            format!(" filter:{} ", app.search_query),
            app.theme.accent(),
        ));
    }
    if let Some(sev) = app.severity_filter {
        badges.push(Span::styled(
            format!(" >={} ", sev.label()),
            app.theme.severity_style(sev),
        ));
    }
    if app.dropped_events > 0 {
        badges.push(Span::styled(
            format!(" drop:{} ", app.dropped_events),
            app.theme.warn_style(),
        ));
    }

    let mut spans = vec![
        Span::styled(
            format!(" {done}/{total} done │ Sem:{}/{} │ ", app.permits_used, app.concurrency),
            app.theme.accent(),
        ),
        Span::raw(truncate_str(&last_event, area.width.saturating_sub(34) as usize)),
    ];
    spans.extend(badges);

    let line = Line::from(spans);
    if compact {
        f.render_widget(Paragraph::new(line), area);
    } else {
        let p = Paragraph::new(line).block(
            Block::default()
                .title(if app.fleet_done { " Complete " } else { " Live Ticker " })
                .borders(Borders::ALL)
                .border_style(app.theme.border_style(false)),
        );
        f.render_widget(p, area);
    }
}

fn render_keybar(f: &mut Frame, area: Rect, app: &App, compact: bool) {
    let text = if compact {
        "1-6:Tab []:Tgt j/k:Move z:Zoom h:Hint f:Sev c:CB e:Exp ?:Help q:Quit"
    } else if app.tab == Tab::Wire {
        "1-6/Tab:Switch │ j/k:Row │ z:Pane │ t:Rail │ c:Colorblind │ p:Pause │ e:Export │ ?:Help │ q:Quit"
    } else if app.tab == Tab::Ciphers {
        "1-6/Tab:Switch │ s:Std/Full/Each │ a:26/166 │ m:IANA/OSSL │ w:Wide │ /:Search │ e:Export │ q:Quit"
    } else {
        "1-6/Tab:Switch │ j/k:Move │ ←/→:Focus │ t:Rail │ h:Hints │ f:Sev │ m:Map │ c:CB │ p:Pause │ e:Export │ ?:Help │ q:Quit"
    };
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(text, app.theme.muted()))),
        area,
    );
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = s.chars().take(keep).collect();
    out.push('…');
    out
}
