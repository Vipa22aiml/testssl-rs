mod app;
mod theme;
mod ui;

use app::{App, AppAction, CipherViewMode};
use clap::Parser;
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::{CrosstermBackend, TestBackend};
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tls_scanner::checks::certs::load_custom_roots;
use tls_scanner::events::ScanEvent;
use tls_scanner::report::CipherMapping;
use tls_scanner::{
    IpSelection, MtlsIdentity, NodnsMode, ProbeConfig, ProxyConfig, ScanOptions, ScanTarget,
    Severity, StartTlsProtocol, run_fleet_scan_streaming_with_events,
};
use tokio::sync::mpsc;

#[derive(Debug, Parser)]
#[command(
    name = "testssl-tui",
    version,
    about = "Interactive Ratatui TUI for testssl-rs (separate crate; headless testssl-rs stays zero-TUI)"
)]
struct Cli {
    /// Target host[:port] or URL (defaults to port 443)
    target: Option<String>,

    /// File containing one host[:port] target per line
    #[arg(long)]
    file: Option<PathBuf>,

    #[arg(short = 'p', long = "protocols")]
    protocols: bool,

    #[arg(long = "sslv2")]
    sslv2: bool,

    #[arg(long = "no-sslv2")]
    no_sslv2: bool,

    #[arg(short = 'f', short_alias = 'E', long = "ciphers")]
    ciphers: bool,

    #[arg(short = 's', long = "std")]
    std_ciphers: bool,

    #[arg(long = "pfs")]
    pfs: bool,

    #[arg(short = 'S', long = "server-defaults")]
    server_defaults: bool,

    #[arg(long = "certs")]
    certs: bool,

    #[arg(short = 'H', long = "headers")]
    headers: bool,

    #[arg(short = 'U', long = "vulnerable")]
    vulnerable: bool,

    #[arg(short = 'c', long = "client-simulation")]
    client_simulation: bool,

    #[arg(long = "client-sim-all")]
    client_sim_all: bool,

    #[arg(long = "show-each")]
    show_each: bool,

    #[arg(long = "rating")]
    rating: bool,

    #[arg(long = "add-ca")]
    add_ca: Vec<PathBuf>,

    #[arg(long = "client-cert")]
    client_cert: Option<PathBuf>,

    #[arg(long = "client-key")]
    client_key: Option<PathBuf>,

    #[arg(long = "phone-out")]
    phone_out: bool,

    #[arg(long = "opossum")]
    opossum: bool,

    #[arg(long = "bugs")]
    bugs: bool,

    #[arg(long = "ids-friendly")]
    ids_friendly: bool,

    #[arg(short = 't', long = "starttls", default_value = "none")]
    starttls: String,

    #[arg(long = "xmpphost")]
    xmpphost: Option<String>,

    #[arg(long = "ip", default_value = "one")]
    ip: String,

    #[arg(long = "proxy")]
    proxy: Option<String>,

    #[arg(long = "servername")]
    servername: Option<String>,

    #[arg(long = "concurrency", default_value_t = 16)]
    concurrency: usize,

    #[arg(long = "target-concurrency", default_value_t = 4)]
    target_concurrency: usize,

    #[arg(long = "timeout-ms", default_value_t = 4000)]
    timeout_ms: u64,

    #[arg(long = "delay-ms", default_value_t = 0)]
    delay_ms: u64,

    #[arg(long = "fail-on")]
    fail_on: Option<String>,

    #[arg(long = "severity")]
    severity: Option<String>,

    #[arg(long = "colorblind")]
    colorblind: bool,

    #[arg(long = "mapping", default_value = "iana")]
    mapping: String,

    #[arg(long = "hints")]
    hints: bool,

    #[arg(long = "wide")]
    wide: bool,

    #[arg(long = "json-array")]
    json_array: bool,

    /// Exit automatically once the fleet scan completes (for scripting/smoke tests)
    #[arg(long = "exit-after-scan")]
    exit_after_scan: bool,

    /// Dump rendered TestBackend screen text to file instead of opening an interactive terminal
    #[arg(long = "dump-screen")]
    dump_screen: Option<PathBuf>,

    /// Tab(s) to dump with --dump-screen: 1-6 or all
    #[arg(long = "dump-tab", default_value = "all")]
    dump_tab: String,

    /// Virtual screen dimensions WxH for --dump-screen (default 140x42)
    #[arg(long = "dump-size", default_value = "140x42")]
    dump_size: String,
}

struct TerminalGuard;

impl TerminalGuard {
    fn enter() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        execute!(stdout, EnterAlternateScreen)?;
        Ok(Self)
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = stdout.flush();
    }
}

fn install_panic_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let mut stdout = io::stdout();
        let _ = execute!(stdout, LeaveAlternateScreen);
        let _ = stdout.flush();
        prev(info);
    }));
}

fn parse_dump_size(raw: &str) -> Result<(u16, u16), String> {
    let (w, h) = raw
        .to_ascii_lowercase()
        .split_once('x')
        .map(|(a, b)| (a.trim().to_string(), b.trim().to_string()))
        .ok_or_else(|| format!("invalid --dump-size '{raw}' (expected WxH, e.g. 140x42)"))?;
    let width = w
        .parse::<u16>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid width in --dump-size '{raw}'"))?;
    let height = h
        .parse::<u16>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("invalid height in --dump-size '{raw}'"))?;
    Ok((width, height))
}

fn parse_severity(raw: &str) -> Result<Severity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ok" => Ok(Severity::Ok),
        "info" => Ok(Severity::Info),
        "warn" => Ok(Severity::Warn),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(format!("invalid severity '{other}'")),
    }
}

fn buffer_to_text(buf: &ratatui::buffer::Buffer) -> String {
    let area = buf.area;
    let mut out = String::with_capacity((area.width as usize + 1) * area.height as usize);
    for y in area.top()..area.bottom() {
        let mut line = String::new();
        for x in area.left()..area.right() {
            if let Some(cell) = buf.cell((x, y)) {
                line.push_str(cell.symbol());
            }
        }
        out.push_str(line.trim_end());
        out.push('\n');
    }
    out
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let mut targets_raw = Vec::new();
    if let Some(t) = cli.target {
        targets_raw.push(t);
    }
    if let Some(path) = &cli.file {
        match fs::read_to_string(path) {
            Ok(contents) => {
                for line in contents.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with('#') {
                        targets_raw.push(trimmed.to_string());
                    }
                }
            }
            Err(e) => {
                eprintln!("error reading --file {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }
    if targets_raw.is_empty() {
        eprintln!("error: provide <TARGET> or --file <PATH>; run with --help");
        return ExitCode::FAILURE;
    }

    let starttls: StartTlsProtocol = match cli.starttls.parse() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let ip_sel: IpSelection = match cli.ip.parse() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mapping: CipherMapping = match cli.mapping.parse() {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let proxy = match &cli.proxy {
        Some(raw) => match ProxyConfig::parse_or_auto(raw) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("invalid --proxy '{raw}': {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let fail_on = match &cli.fail_on {
        Some(raw) => match parse_severity(raw) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let severity_filter = match &cli.severity {
        Some(raw) => match parse_severity(raw) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let dump_dims = match parse_dump_size(&cli.dump_size) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mtls_identity = match (&cli.client_cert, &cli.client_key) {
        (Some(cert), Some(key)) => match MtlsIdentity::from_pem_files(cert, key) {
            Ok(id) => Some(Arc::new(id)),
            Err(e) => {
                eprintln!("error loading --client-cert/--client-key: {e}");
                return ExitCode::FAILURE;
            }
        },
        (None, None) => None,
        _ => {
            eprintln!("error: --client-cert and --client-key must be provided together");
            return ExitCode::FAILURE;
        }
    };

    let mut add_ca_paths = Vec::new();
    for item in &cli.add_ca {
        let s = item.to_string_lossy();
        for part in s.split(',') {
            let trimmed = part.trim();
            if !trimmed.is_empty() {
                add_ca_paths.push(PathBuf::from(trimmed));
            }
        }
    }
    let extra_roots = if add_ca_paths.is_empty() {
        Arc::new(Vec::new())
    } else {
        match load_custom_roots(&add_ca_paths) {
            Ok(r) => Arc::new(r),
            Err(e) => {
                eprintln!("error loading --add-ca: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let mut targets = Vec::with_capacity(targets_raw.len());
    for raw in &targets_raw {
        match ScanTarget::parse(raw) {
            Ok(mut t) => {
                t = t.with_sni(cli.servername.clone()).with_starttls(starttls);
                t.xmpp_host = cli.xmpphost.clone();
                targets.push(t);
            }
            Err(e) => {
                eprintln!("invalid target '{raw}': {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let any_flag = cli.protocols
        || cli.sslv2
        || cli.ciphers
        || cli.std_ciphers
        || cli.pfs
        || cli.server_defaults
        || cli.certs
        || cli.headers
        || cli.vulnerable
        || cli.client_simulation
        || cli.client_sim_all
        || cli.opossum
        || cli.rating;

    let options = if any_flag {
        ScanOptions {
            protocols: cli.protocols,
            sslv2: !cli.no_sslv2 && (cli.sslv2 || cli.protocols),
            ciphers: cli.ciphers || cli.std_ciphers,
            std_ciphers_only: (cli.std_ciphers || (cli.ids_friendly && !cli.ciphers))
                && !cli.ciphers,
            pfs: cli.pfs,
            server_defaults: cli.server_defaults,
            certs: cli.certs || cli.server_defaults,
            http_headers: cli.headers,
            dns_caa: true,
            dns_mx: true,
            vulnerabilities: cli.vulnerable,
            client_simulations: cli.client_simulation || cli.client_sim_all,
            rating: cli.rating,
            opossum: cli.opossum && !cli.ids_friendly,
            phone_out: cli.phone_out,
            all_client_sims: cli.client_sim_all,
            show_each: cli.show_each,
            nodns: NodnsMode::Normal,
            ids_friendly: cli.ids_friendly,
            ..ScanOptions::none()
        }
    } else {
        let mut opts = ScanOptions::all();
        if cli.no_sslv2 {
            opts.sslv2 = false;
        }
        opts.phone_out = cli.phone_out;
        opts.opossum = cli.opossum && !cli.ids_friendly;
        opts.all_client_sims = cli.client_sim_all;
        opts.show_each = cli.show_each;
        if cli.ids_friendly {
            opts.ids_friendly = true;
            opts.std_ciphers_only = true;
        }
        opts
    };

    let (eff_conc, eff_delay) = if cli.ids_friendly {
        (cli.concurrency.max(1).min(2), cli.delay_ms.max(250))
    } else {
        (cli.concurrency.max(1), cli.delay_ms)
    };
    let probe_cfg = ProbeConfig {
        connect_timeout: Duration::from_millis(cli.timeout_ms),
        read_timeout: Duration::from_millis(cli.timeout_ms),
        concurrency: eff_conc,
        probe_delay: Duration::from_millis(eff_delay),
        proxy,
        bugs_mode: cli.bugs,
        debug_level: 0,
        mtls_identity,
        openssl_bin: None,
    };

    let cipher_mode = if options.show_each {
        CipherViewMode::ShowEach
    } else if options.std_ciphers_only {
        CipherViewMode::Std
    } else {
        CipherViewMode::Full
    };

    let app_targets: Vec<(String, u16)> = targets.iter().map(|t| (t.host.clone(), t.port)).collect();
    let mut app = App::new(
        app_targets,
        eff_conc,
        cli.colorblind,
        mapping,
        cli.wide,
        cli.hints,
        cli.client_sim_all,
        cipher_mode,
        fail_on,
        severity_filter,
        cli.ids_friendly,
        cli.json_array,
    );

    let (tx, mut rx) = mpsc::channel::<ScanEvent>(1024);
    let target_concurrency = cli.target_concurrency;
    let scan_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        rt.block_on(async move {
            let (_results, _alerts, _dropped) = run_fleet_scan_streaming_with_events(
                &targets,
                &options,
                &probe_cfg,
                &ip_sel,
                target_concurrency,
                extra_roots,
                Some(tx),
                |_rep| {},
            )
            .await;
        });
    });

    if let Some(dump_path) = cli.dump_screen {
        while let Some(ev) = rx.recv().await {
            app.handle_scan_event(ev);
        }
        let _ = scan_thread.join();
        app.tick_metrics();

        let tabs_to_dump: Vec<app::Tab> = if cli.dump_tab.eq_ignore_ascii_case("all") {
            app::Tab::ALL.to_vec()
        } else {
            let Ok(num) = cli.dump_tab.trim().parse::<usize>() else {
                eprintln!("error: invalid --dump-tab '{}' (expected 1-6 or all)", cli.dump_tab);
                return ExitCode::FAILURE;
            };
            if !(1..=6).contains(&num) {
                eprintln!("error: --dump-tab must be 1..=6 or all");
                return ExitCode::FAILURE;
            }
            vec![app::Tab::from_index(num - 1)]
        };

        let mut rendered = String::new();
        for tab in tabs_to_dump {
            app.tab = tab;
            let backend = TestBackend::new(dump_dims.0, dump_dims.1);
            let mut terminal = match Terminal::new(backend) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("error creating TestBackend: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = terminal.draw(|f| ui::draw(f, &mut app)) {
                eprintln!("error drawing tab {}: {e}", tab.title());
                return ExitCode::FAILURE;
            }
            rendered.push_str(&format!(
                "===== TAB {} ({}x{}) =====\n",
                tab.title(),
                dump_dims.0,
                dump_dims.1
            ));
            rendered.push_str(&buffer_to_text(terminal.backend().buffer()));
            rendered.push('\n');
        }
        if let Err(e) = fs::write(&dump_path, rendered) {
            eprintln!("error writing --dump-screen {}: {e}", dump_path.display());
            return ExitCode::FAILURE;
        }
        return if app.policy_failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }

    install_panic_hook();
    let _guard = match TerminalGuard::enter() {
        Ok(g) => g,
        Err(e) => {
            eprintln!("error entering alternate screen: {e}");
            return ExitCode::FAILURE;
        }
    };
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = match Terminal::new(backend) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error initializing terminal: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut dirty = true;
    loop {
        if !app.paused {
            let mut drained = 0usize;
            while drained < 256 {
                match rx.try_recv() {
                    Ok(ev) => {
                        app.handle_scan_event(ev);
                        dirty = true;
                        drained += 1;
                    }
                    Err(_) => break,
                }
            }
        }
        app.tick_metrics();

        if dirty {
            if terminal.draw(|f| ui::draw(f, &mut app)).is_err() {
                break;
            }
            dirty = false;
        }

        if cli.exit_after_scan && app.fleet_done {
            break;
        }

        if event::poll(Duration::from_millis(60)).unwrap_or(false)
            && let Ok(ev) = event::read()
        {
            match ev {
                Event::Key(key) => {
                    if app.handle_key(key) == AppAction::Quit {
                        break;
                    }
                    dirty = true;
                }
                Event::Resize(_, _) => {
                    dirty = true;
                }
                _ => {}
            }
        }
    }

    drop(terminal);
    drop(rx);
    if app.fleet_done {
        let _ = scan_thread.join();
    }
    if app.policy_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}
