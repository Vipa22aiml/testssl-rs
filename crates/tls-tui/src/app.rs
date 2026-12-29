use crate::theme::Theme;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tls_scanner::events::{ProbeOutcomeKind, ScanEvent, WireDirection, WireFrameEvent};
use tls_scanner::report::{CipherMapping, render_html_document};
use tls_scanner::{CrossHostDrownAlert, ScanReport, Severity, apply_cross_host_drown_post_pass};

pub const MAX_WIRE_FRAMES_PER_TARGET: usize = 200;
pub const MAX_TARGETS_WITH_WIRE_BUFFER: usize = 16;
pub const MAX_RTT_HISTORY: usize = 40;
pub const MAX_EVENT_LOG: usize = 500;
pub const MAX_PPS_HISTORY: usize = 60;
const TOTAL_SECTIONS: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Fleet,
    Overview,
    Wire,
    Ciphers,
    Certs,
    Vulns,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Fleet,
        Tab::Overview,
        Tab::Wire,
        Tab::Ciphers,
        Tab::Certs,
        Tab::Vulns,
    ];

    pub fn index(self) -> usize {
        match self {
            Tab::Fleet => 0,
            Tab::Overview => 1,
            Tab::Wire => 2,
            Tab::Ciphers => 3,
            Tab::Certs => 4,
            Tab::Vulns => 5,
        }
    }

    pub fn from_index(idx: usize) -> Tab {
        Tab::ALL.get(idx).copied().unwrap_or(Tab::Overview)
    }

    pub fn next(self) -> Tab {
        Tab::from_index((self.index() + 1) % Tab::ALL.len())
    }

    pub fn prev(self) -> Tab {
        Tab::from_index((self.index() + Tab::ALL.len() - 1) % Tab::ALL.len())
    }

    pub const fn title(self) -> &'static str {
        match self {
            Tab::Fleet => "1 Fleet",
            Tab::Overview => "2 Overview",
            Tab::Wire => "3 Wire & TLS",
            Tab::Ciphers => "4 Ciphers & Clients",
            Tab::Certs => "5 Certs & CAs",
            Tab::Vulns => "6 Vulns & Policy",
        }
    }

    pub const fn short_title(self) -> &'static str {
        match self {
            Tab::Fleet => "1:Flt",
            Tab::Overview => "2:Ovw",
            Tab::Wire => "3:Wir",
            Tab::Ciphers => "4:Cip",
            Tab::Certs => "5:Crt",
            Tab::Vulns => "6:Vln",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Focus {
    Rail,
    Main,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CipherViewMode {
    Std,
    Full,
    ShowEach,
}

impl CipherViewMode {
    pub fn next(self) -> Self {
        match self {
            Self::Std => Self::Full,
            Self::Full => Self::ShowEach,
            Self::ShowEach => Self::Std,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Std => "-s (std)",
            Self::Full => "-f (full)",
            Self::ShowEach => "--show-each",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    Json,
    Ndjson,
    Csv,
    Html,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppAction {
    None,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetStatus {
    Pending,
    Scanning,
    Done,
    Error(String),
}

impl TargetStatus {
    pub fn label(&self) -> &str {
        match self {
            Self::Pending => "pending",
            Self::Scanning => "scanning",
            Self::Done => "done",
            Self::Error(_) => "error",
        }
    }
}

#[derive(Debug, Clone)]
pub struct WireFrameEntry {
    pub seq: usize,
    #[allow(dead_code)]
    pub scanned_ip: String,
    pub dir: WireDirection,
    pub content_type: u8,
    pub record_version: u16,
    pub record_len: usize,
    pub summary: String,
    pub preview: Vec<u8>,
    pub truncated: bool,
}

impl WireFrameEntry {
    pub fn from_event(seq: usize, ev: WireFrameEvent) -> Self {
        Self {
            seq,
            scanned_ip: ev.scanned_ip,
            dir: ev.dir,
            content_type: ev.content_type,
            record_version: ev.record_version,
            record_len: ev.record_len,
            summary: ev.summary,
            preview: ev.preview,
            truncated: ev.truncated,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TargetState {
    pub host: String,
    pub port: u16,
    pub scanned_ip: String,
    pub ips: Vec<String>,
    pub status: TargetStatus,
    pub progress_pct: u8,
    pub sections_done: usize,
    pub rtt_history: VecDeque<u64>,
    pub wire_frames: VecDeque<WireFrameEntry>,
    pub wire_seq: usize,
    pub probes_ok: u64,
    pub probes_err: u64,
    pub probes_timeout: u64,
    pub last_rtt_ms: Option<f64>,
    pub report: Option<ScanReport>,
    pub drown_cross_host: Option<CrossHostDrownAlert>,
    pub active_label: String,
}

impl TargetState {
    pub fn new(host: String, port: u16) -> Self {
        Self {
            host,
            port,
            scanned_ip: String::new(),
            ips: Vec::new(),
            status: TargetStatus::Pending,
            progress_pct: 0,
            sections_done: 0,
            rtt_history: VecDeque::with_capacity(MAX_RTT_HISTORY),
            wire_frames: VecDeque::new(),
            wire_seq: 0,
            probes_ok: 0,
            probes_err: 0,
            probes_timeout: 0,
            last_rtt_ms: None,
            report: None,
            drown_cross_host: None,
            active_label: String::new(),
        }
    }

    pub fn display_addr(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    pub fn grade_label(&self) -> &str {
        self.report
            .as_ref()
            .and_then(|r| r.rating.as_ref())
            .map(|g| g.grade.as_str())
            .unwrap_or("-")
    }
}

#[derive(Debug, Clone)]
pub struct EventLogEntry {
    pub ts: String,
    pub severity: Severity,
    pub target: String,
    pub msg: String,
}

#[derive(Debug, Clone, Default)]
pub struct ExportModalState {
    pub open: bool,
    pub status_msg: Option<String>,
    pub json_array: bool,
}

pub struct App {
    pub targets: Vec<TargetState>,
    pub selected_target: usize,
    pub tab: Tab,
    pub focus: Focus,
    pub rail_visible: bool,
    pub show_hints: bool,
    pub help_open: bool,
    pub paused: bool,
    pub zoom_pane: u8,
    pub search_active: bool,
    pub search_query: String,
    pub severity_filter: Option<Severity>,
    pub fail_on: Option<Severity>,
    pub cipher_mode: CipherViewMode,
    pub all_clients: bool,
    pub ids_friendly: bool,
    pub mapping: CipherMapping,
    pub theme: Theme,
    pub wide: bool,
    pub concurrency: usize,
    pub permits_used: usize,
    pub probes_per_sec: VecDeque<u64>,
    pub event_log: VecDeque<EventLogEntry>,
    pub dropped_events: u64,
    pub fleet_done: bool,
    pub fleet_elapsed_ms: u64,
    pub export_modal: ExportModalState,
    pub status_banner: Option<String>,
    pub policy_failed: bool,
    pub fleet_idx: usize,
    pub wire_frame_idx: usize,
    pub wire_tlv_idx: usize,
    pub wire_hex_scroll: usize,
    pub cipher_scroll: usize,
    pub client_scroll: usize,
    pub cert_idx: usize,
    pub vuln_idx: usize,
    pub started_at: Instant,
    pps_window_start: Instant,
    pps_window_count: u64,
}

impl App {
    pub fn new(
        targets: Vec<(String, u16)>,
        concurrency: usize,
        colorblind: bool,
        mapping: CipherMapping,
        wide: bool,
        show_hints: bool,
        all_clients: bool,
        cipher_mode: CipherViewMode,
        fail_on: Option<Severity>,
        severity_filter: Option<Severity>,
        ids_friendly: bool,
        json_array: bool,
    ) -> Self {
        let initial_tab = if targets.len() > 1 {
            Tab::Fleet
        } else {
            Tab::Overview
        };
        let target_states: Vec<TargetState> = targets
            .into_iter()
            .map(|(h, p)| TargetState::new(h, p))
            .collect();
        let now = Instant::now();
        Self {
            targets: target_states,
            selected_target: 0,
            tab: initial_tab,
            focus: Focus::Main,
            rail_visible: true,
            show_hints,
            help_open: false,
            paused: false,
            zoom_pane: 0,
            search_active: false,
            search_query: String::new(),
            severity_filter,
            fail_on,
            cipher_mode,
            all_clients,
            ids_friendly,
            mapping,
            theme: Theme::new(colorblind),
            wide,
            concurrency: concurrency.max(1),
            permits_used: 0,
            probes_per_sec: VecDeque::from([0u64]),
            event_log: VecDeque::with_capacity(MAX_EVENT_LOG),
            dropped_events: 0,
            fleet_done: false,
            fleet_elapsed_ms: 0,
            export_modal: ExportModalState {
                open: false,
                status_msg: None,
                json_array,
            },
            status_banner: None,
            policy_failed: false,
            fleet_idx: 0,
            wire_frame_idx: 0,
            wire_tlv_idx: 0,
            wire_hex_scroll: 0,
            cipher_scroll: 0,
            client_scroll: 0,
            cert_idx: 0,
            vuln_idx: 0,
            started_at: now,
            pps_window_start: now,
            pps_window_count: 0,
        }
    }

    pub fn current_target(&self) -> Option<&TargetState> {
        self.targets.get(self.selected_target)
    }

    pub fn tick_metrics(&mut self) {
        if self.pps_window_start.elapsed().as_secs_f64() >= 1.0 {
            if self.probes_per_sec.len() >= MAX_PPS_HISTORY {
                self.probes_per_sec.pop_front();
            }
            self.probes_per_sec.push_back(self.pps_window_count);
            self.pps_window_count = 0;
            self.pps_window_start = Instant::now();
        }
    }

    fn find_or_insert_target(&mut self, host: &str, port: u16) -> usize {
        if let Some(idx) = self
            .targets
            .iter()
            .position(|t| t.host == host && t.port == port)
        {
            return idx;
        }
        let idx = self.targets.len();
        self.targets.push(TargetState::new(host.to_string(), port));
        idx
    }

    fn push_log(&mut self, severity: Severity, target: String, msg: String) {
        let elapsed = self.started_at.elapsed().as_secs();
        let ts = format!("{:02}:{:02}", elapsed / 60, elapsed % 60);
        if self.event_log.len() >= MAX_EVENT_LOG {
            self.event_log.pop_front();
        }
        self.event_log.push_back(EventLogEntry {
            ts,
            severity,
            target,
            msg,
        });
    }

    pub fn handle_scan_event(&mut self, ev: ScanEvent) {
        match ev {
            ScanEvent::TargetStarted { target, port, .. } => {
                let idx = self.find_or_insert_target(&target, port);
                self.targets[idx].status = TargetStatus::Scanning;
                self.push_log(Severity::Info, format!("{target}:{port}"), "scan started".into());
            }
            ScanEvent::TargetResolved { target, port, ips } => {
                let idx = self.find_or_insert_target(&target, port);
                if let Some(first) = ips.first() {
                    self.targets[idx].scanned_ip = first.clone();
                }
                let count = ips.len();
                self.targets[idx].ips = ips;
                self.push_log(
                    Severity::Info,
                    format!("{target}:{port}"),
                    format!("resolved {count} IP(s)"),
                );
            }
            ScanEvent::ProbeStarted { target, port, label } => {
                let idx = self.find_or_insert_target(&target, port);
                self.targets[idx].active_label = label;
                self.permits_used = (self.permits_used + 1).min(self.concurrency.saturating_mul(4));
            }
            ScanEvent::ProbeFinished {
                target,
                port,
                label,
                rtt_ms,
                outcome,
                ..
            } => {
                let idx = self.find_or_insert_target(&target, port);
                self.permits_used = self.permits_used.saturating_sub(1);
                self.pps_window_count += 1;
                let t = &mut self.targets[idx];
                t.last_rtt_ms = Some(rtt_ms);
                if t.rtt_history.len() >= MAX_RTT_HISTORY {
                    t.rtt_history.pop_front();
                }
                t.rtt_history.push_back(rtt_ms.max(0.0).round() as u64);
                match outcome {
                    ProbeOutcomeKind::Accepted { .. } => t.probes_ok += 1,
                    ProbeOutcomeKind::Rejected { .. } => t.probes_ok += 1,
                    ProbeOutcomeKind::Timeout => {
                        t.probes_timeout += 1;
                        self.push_log(
                            Severity::Warn,
                            format!("{target}:{port}"),
                            format!("{label} timed out ({rtt_ms:.0}ms)"),
                        );
                    }
                    ProbeOutcomeKind::InvalidRecord => {
                        t.probes_err += 1;
                    }
                    ProbeOutcomeKind::Error(err) => {
                        t.probes_err += 1;
                        self.push_log(
                            Severity::Warn,
                            format!("{target}:{port}"),
                            format!("{label}: {err}"),
                        );
                    }
                }
            }
            ScanEvent::WireFrame(wf) => {
                let idx = self.find_or_insert_target(&wf.target, wf.port);
                if idx < MAX_TARGETS_WITH_WIRE_BUFFER {
                    let t = &mut self.targets[idx];
                    t.wire_seq += 1;
                    let seq = t.wire_seq;
                    if t.wire_frames.len() >= MAX_WIRE_FRAMES_PER_TARGET {
                        t.wire_frames.pop_front();
                    }
                    t.wire_frames.push_back(WireFrameEntry::from_event(seq, wf));
                }
            }
            ScanEvent::SectionComplete {
                target,
                port,
                section,
                elapsed_ms,
                ok,
            } => {
                let idx = self.find_or_insert_target(&target, port);
                let t = &mut self.targets[idx];
                t.sections_done = (t.sections_done + 1).min(TOTAL_SECTIONS);
                t.progress_pct = ((t.sections_done * 100) / TOTAL_SECTIONS).min(99) as u8;
                self.push_log(
                    if ok { Severity::Ok } else { Severity::Warn },
                    format!("{target}:{port}"),
                    format!("section {section} finished ({elapsed_ms}ms)"),
                );
            }
            ScanEvent::TargetFinished { target, port, report } => {
                let idx = self.find_or_insert_target(&target, port);
                if let Some(thresh) = self.fail_on
                    && report.findings.iter().any(|f| f.severity >= thresh)
                {
                    self.policy_failed = true;
                }
                let grade = report
                    .rating
                    .as_ref()
                    .map(|g| g.grade.clone())
                    .unwrap_or_else(|| "N/A".into());
                let t = &mut self.targets[idx];
                t.scanned_ip = report.scanned_ip.clone();
                t.status = TargetStatus::Done;
                t.progress_pct = 100;
                t.active_label.clear();
                t.report = Some(*report);
                self.push_log(
                    Severity::Ok,
                    format!("{target}:{port}"),
                    format!("completed (grade {grade})"),
                );
            }
            ScanEvent::CrossHostDrown(alert) => {
                let msg = format!(
                    "cross-host DROWN: shares RSA key with {}",
                    alert.sslv2_hosts.join(", ")
                );
                for t in &mut self.targets {
                    if t.display_addr() == alert.target
                        || format!("{}:{}", t.host, t.port) == alert.target
                    {
                        t.drown_cross_host = Some(alert.clone());
                    }
                }
                if self.fail_on.is_some() {
                    self.policy_failed = true;
                }
                self.push_log(Severity::Critical, alert.target, msg);
            }
            ScanEvent::FleetSummary {
                targets_ok,
                targets_err,
                elapsed_ms,
                dropped_events,
                ..
            } => {
                self.fleet_done = true;
                self.fleet_elapsed_ms = elapsed_ms;
                self.dropped_events = self.dropped_events.max(dropped_events);
                self.permits_used = 0;
                self.status_banner = Some(format!(
                    "Scan finished: {targets_ok} ok, {targets_err} err in {elapsed_ms} ms"
                ));
                if targets_err > 0 {
                    for t in &mut self.targets {
                        if matches!(t.status, TargetStatus::Pending | TargetStatus::Scanning) {
                            t.status = TargetStatus::Error("scan failed".into());
                            t.progress_pct = 100;
                        }
                    }
                }
            }
        }
    }

    pub fn select_target(&mut self, idx: usize) {
        if self.targets.is_empty() {
            return;
        }
        let next = idx.min(self.targets.len() - 1);
        if next != self.selected_target {
            self.selected_target = next;
            self.fleet_idx = next;
            self.wire_frame_idx = 0;
            self.wire_tlv_idx = 0;
            self.wire_hex_scroll = 0;
            self.cipher_scroll = 0;
            self.client_scroll = 0;
            self.cert_idx = 0;
            self.vuln_idx = 0;
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> AppAction {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return AppAction::Quit;
        }

        if self.search_active {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => self.search_active = false,
                KeyCode::Backspace => {
                    self.search_query.pop();
                }
                KeyCode::Char(c) if !c.is_control() => self.search_query.push(c),
                _ => {}
            }
            return AppAction::None;
        }

        if self.export_modal.open {
            match key.code {
                KeyCode::Esc | KeyCode::Char('q') => self.export_modal.open = false,
                KeyCode::Char('a') => {
                    self.export_modal.json_array = !self.export_modal.json_array;
                    self.export_modal.status_msg = Some(format!(
                        "--json-array: {}",
                        if self.export_modal.json_array { "on" } else { "off" }
                    ));
                }
                KeyCode::Char('j') => self.run_export_msg(ExportFormat::Json),
                KeyCode::Char('n') => self.run_export_msg(ExportFormat::Ndjson),
                KeyCode::Char('c') => self.run_export_msg(ExportFormat::Csv),
                KeyCode::Char('h') => self.run_export_msg(ExportFormat::Html),
                _ => {}
            }
            return AppAction::None;
        }

        if self.help_open {
            if matches!(key.code, KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q')) {
                self.help_open = false;
            }
            return AppAction::None;
        }

        match key.code {
            KeyCode::Char('q') => return AppAction::Quit,
            KeyCode::Char('?') => self.help_open = true,
            KeyCode::Char('e') => {
                self.export_modal.open = true;
                self.export_modal.status_msg = None;
            }
            KeyCode::Char('p') => self.paused = !self.paused,
            KeyCode::Char('c') => self.theme.colorblind = !self.theme.colorblind,
            KeyCode::Char('h') => self.show_hints = !self.show_hints,
            KeyCode::Char('t') => self.rail_visible = !self.rail_visible,
            KeyCode::Char('m') => {
                self.mapping = match self.mapping {
                    CipherMapping::Iana => CipherMapping::Openssl,
                    CipherMapping::Openssl => CipherMapping::Iana,
                };
            }
            KeyCode::Char('s') => self.cipher_mode = self.cipher_mode.next(),
            KeyCode::Char('a') => self.all_clients = !self.all_clients,
            KeyCode::Char('w') => self.wide = !self.wide,
            KeyCode::Char('z') => self.zoom_pane = (self.zoom_pane + 1) % 3,
            KeyCode::Char('/') => {
                self.search_active = true;
            }
            KeyCode::Char('f') => {
                // Cycles display filter only; NEVER mutates self.fail_on.
                self.severity_filter = match self.severity_filter {
                    None => Some(Severity::Warn),
                    Some(Severity::Warn) => Some(Severity::Low),
                    Some(Severity::Low) => Some(Severity::Medium),
                    Some(Severity::Medium) => Some(Severity::High),
                    Some(Severity::High) => Some(Severity::Critical),
                    Some(Severity::Critical) => None,
                    Some(_) => None,
                };
            }
            KeyCode::Char('1') => self.tab = Tab::Fleet,
            KeyCode::Char('2') => self.tab = Tab::Overview,
            KeyCode::Char('3') => self.tab = Tab::Wire,
            KeyCode::Char('4') => self.tab = Tab::Ciphers,
            KeyCode::Char('5') => self.tab = Tab::Certs,
            KeyCode::Char('6') => self.tab = Tab::Vulns,
            KeyCode::Tab => self.tab = self.tab.next(),
            KeyCode::BackTab => self.tab = self.tab.prev(),
            KeyCode::Char('[') => self.select_target(self.selected_target.saturating_sub(1)),
            KeyCode::Char(']') => self.select_target(self.selected_target + 1),
            KeyCode::Left => self.focus = Focus::Rail,
            KeyCode::Right => self.focus = Focus::Main,
            KeyCode::Up | KeyCode::Char('k') => self.move_cursor(-1),
            KeyCode::Down | KeyCode::Char('j') => self.move_cursor(1),
            KeyCode::Esc => {
                if !self.search_query.is_empty() {
                    self.search_query.clear();
                }
            }
            _ => {}
        }
        AppAction::None
    }

    fn move_cursor(&mut self, delta: isize) {
        if self.focus == Focus::Rail || self.tab == Tab::Fleet {
            let next = if delta < 0 {
                self.selected_target.saturating_sub(1)
            } else {
                (self.selected_target + 1).min(self.targets.len().saturating_sub(1))
            };
            self.select_target(next);
            return;
        }
        let step = |cur: usize, d: isize| -> usize {
            if d < 0 {
                cur.saturating_sub(1)
            } else {
                cur.saturating_add(1)
            }
        };
        match self.tab {
            Tab::Wire => {
                if self.zoom_pane == 1 {
                    self.wire_tlv_idx = step(self.wire_tlv_idx, delta);
                } else if self.zoom_pane == 2 {
                    self.wire_hex_scroll = step(self.wire_hex_scroll, delta);
                } else {
                    let max_idx = self
                        .current_target()
                        .map(|t| t.wire_frames.len().saturating_sub(1))
                        .unwrap_or(0);
                    self.wire_frame_idx = step(self.wire_frame_idx, delta).min(max_idx);
                    self.wire_tlv_idx = 0;
                    self.wire_hex_scroll = 0;
                }
            }
            Tab::Ciphers => {
                if self.zoom_pane == 1 {
                    self.client_scroll = step(self.client_scroll, delta);
                } else {
                    self.cipher_scroll = step(self.cipher_scroll, delta);
                }
            }
            Tab::Certs => self.cert_idx = step(self.cert_idx, delta),
            Tab::Vulns => self.vuln_idx = step(self.vuln_idx, delta),
            Tab::Overview | Tab::Fleet => {}
        }
    }

    fn run_export_msg(&mut self, fmt: ExportFormat) {
        match self.export_current(fmt) {
            Ok(path) => {
                self.export_modal.status_msg = Some(format!("Wrote {}", path.display()));
            }
            Err(e) => {
                self.export_modal.status_msg = Some(format!("Export failed: {e}"));
            }
        }
    }

    pub fn export_current(&mut self, fmt: ExportFormat) -> Result<PathBuf, String> {
        let mut reports: Vec<ScanReport> = self
            .targets
            .iter()
            .filter_map(|t| t.report.clone())
            .collect();
        if reports.is_empty() {
            return Err("no completed target reports yet".into());
        }
        // Apply cross-host DROWN post-pass before severity filtering.
        apply_cross_host_drown_post_pass(&mut reports);
        if let Some(min_sev) = self.severity_filter {
            for r in &mut reports {
                r.findings = r.filtered_findings(min_sev);
            }
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let ext = match fmt {
            ExportFormat::Json => "json",
            ExportFormat::Ndjson => "ndjson",
            ExportFormat::Csv => "csv",
            ExportFormat::Html => "html",
        };
        let path = unique_export_path(&format!("testssl-tui-{ts}"), ext);

        match fmt {
            ExportFormat::Json => {
                let json = if !self.export_modal.json_array && reports.len() == 1 {
                    serde_json::to_string_pretty(&reports[0])
                } else {
                    serde_json::to_string_pretty(&reports)
                }
                .map_err(|e| e.to_string())?;
                fs::write(&path, json).map_err(|e| e.to_string())?;
            }
            ExportFormat::Ndjson => {
                let f = File::create(&path).map_err(|e| e.to_string())?;
                let mut w = BufWriter::new(f);
                for r in &reports {
                    let line = r.to_ndjson_line().map_err(|e| e.to_string())?;
                    w.write_all(line.as_bytes())
                        .and_then(|()| w.write_all(b"\n"))
                        .map_err(|e| e.to_string())?;
                }
                w.flush().map_err(|e| e.to_string())?;
            }
            ExportFormat::Csv => {
                let f = File::create(&path).map_err(|e| e.to_string())?;
                let mut w = BufWriter::new(f);
                w.write_all(b"target,port,scanned_ip,id,section,severity,finding\n")
                    .map_err(|e| e.to_string())?;
                for r in &reports {
                    let chunk = r.to_csv();
                    if let Some((_, body)) = chunk.split_once('\n') {
                        w.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
                    }
                }
                w.flush().map_err(|e| e.to_string())?;
            }
            ExportFormat::Html => {
                let html = render_html_document(&reports);
                fs::write(&path, html).map_err(|e| e.to_string())?;
            }
        }
        Ok(path)
    }
}

fn unique_export_path(stem: &str, ext: &str) -> PathBuf {
    let first = PathBuf::from(format!("{stem}.{ext}"));
    if !first.exists() {
        return first;
    }
    for n in 1..10_000 {
        let candidate = PathBuf::from(format!("{stem}-{n}.{ext}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;
    use tls_scanner::events::{WireDirection, WireFrameEvent};

    fn sample_app(targets: Vec<(&str, u16)>, fail_on: Option<Severity>) -> App {
        App::new(
            targets
                .into_iter()
                .map(|(h, p)| (h.to_string(), p))
                .collect(),
            4,
            false,
            CipherMapping::Iana,
            false,
            false,
            false,
            CipherViewMode::Std,
            fail_on,
            None,
            false,
            false,
        )
    }

    #[test]
    fn f_key_never_mutates_fail_on() {
        let mut app = sample_app(vec![("example.com", 443)], Some(Severity::High));
        assert_eq!(app.severity_filter, None);
        for _ in 0..8 {
            let act = app.handle_key(KeyEvent::new(KeyCode::Char('f'), KeyModifiers::NONE));
            assert_eq!(act, AppAction::None);
            assert_eq!(app.fail_on, Some(Severity::High));
        }
        assert_eq!(app.severity_filter, Some(Severity::Low));
    }

    #[test]
    fn tab_switching_and_quit_keys() {
        let mut app = sample_app(vec![("a.test", 443), ("b.test", 443)], None);
        assert_eq!(app.tab, Tab::Fleet);
        app.handle_key(KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Wire);
        app.handle_key(KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        assert_eq!(app.tab, Tab::Ciphers);
        app.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::NONE));
        assert!(app.theme.colorblind);
        app.handle_key(KeyEvent::new(KeyCode::Char('h'), KeyModifiers::NONE));
        assert!(app.show_hints);
        app.handle_key(KeyEvent::new(KeyCode::Char('m'), KeyModifiers::NONE));
        assert_eq!(app.mapping, CipherMapping::Openssl);
        app.handle_key(KeyEvent::new(KeyCode::Char('s'), KeyModifiers::NONE));
        assert_eq!(app.cipher_mode, CipherViewMode::Full);
        app.handle_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
        assert!(app.all_clients);
        assert_eq!(
            app.handle_key(KeyEvent::new(KeyCode::Char('q'), KeyModifiers::NONE)),
            AppAction::Quit
        );
    }

    #[test]
    fn wire_ring_buffer_and_target_cap() {
        let names: Vec<String> = (0..18).map(|i| format!("h{i}.test")).collect();
        let mut app = sample_app(names.iter().map(|s| (s.as_str(), 443)).collect(), None);
        for i in 0..220 {
            app.handle_scan_event(ScanEvent::WireFrame(WireFrameEvent {
                target: "h0.test".into(),
                port: 443,
                scanned_ip: "127.0.0.1".into(),
                dir: WireDirection::Tx,
                content_type: 22,
                record_version: 0x0303,
                record_len: i,
                summary: format!("frame {i}"),
                preview: vec![0x16, 0x03, 0x03, 0x00, 0x01],
                truncated: false,
            }));
        }
        assert_eq!(app.targets[0].wire_frames.len(), MAX_WIRE_FRAMES_PER_TARGET);
        assert_eq!(app.targets[0].wire_frames.back().unwrap().record_len, 219);
        assert_eq!(app.targets[0].wire_frames.front().unwrap().record_len, 20);

        app.handle_scan_event(ScanEvent::WireFrame(WireFrameEvent {
            target: "h16.test".into(),
            port: 443,
            scanned_ip: "127.0.0.1".into(),
            dir: WireDirection::Rx,
            content_type: 22,
            record_version: 0x0303,
            record_len: 10,
            summary: "capped".into(),
            preview: vec![],
            truncated: false,
        }));
        assert!(app.targets[16].wire_frames.is_empty());
    }
}
