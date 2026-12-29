use clap::Parser;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tls_scanner::checks::certs::load_custom_roots;
use tls_scanner::checks::dns::run_dns_checks;
use tls_scanner::report::{CipherMapping, RenderOptions, render_html_document};
use tls_scanner::{
    ColorMode, HttpRequestOptions, IpSelection, MtlsIdentity, NodnsMode, ProbeConfig, ProxyConfig,
    ScanOptions, ScanTarget, Severity, StartTlsProtocol, filter_valid_mx_hosts,
    run_fleet_scan_streaming_with_drown,
};
use tls_wire::CIPHER_SUITES;

#[derive(Debug, Parser)]
#[command(
    name = "testssl-rs",
    version,
    about = "Standalone classical Rust migration of testssl.sh (wire protocol, protocols/SSLv2, ciphers, PFS, server defaults, X.509 certs/OCSP, HTTP headers, DNS CAA/MX, vulnerabilities, client simulation, rating)"
)]
struct Cli {
    /// Target host[:port] or URL (defaults to port 443)
    target: Option<String>,

    /// File containing one host[:port] target per line
    #[arg(long)]
    file: Option<PathBuf>,

    /// Test SSL/TLS protocols (-p, includes SSLv2-TLS 1.3, ALPN, TLS_FALLBACK_SCSV)
    #[arg(short = 'p', long = "protocols")]
    protocols: bool,

    /// Include SSLv2 / DROWN probe (--sslv2)
    #[arg(long = "sslv2")]
    sslv2: bool,

    /// Disable SSLv2 / DROWN probe even when -p or default full scan is selected
    #[arg(long = "no-sslv2")]
    no_sslv2: bool,

    /// Test all supported cipher suites & server preference (-f / -E)
    #[arg(short = 'f', short_alias = 'E', long = "ciphers", alias = "cipher-per-proto")]
    ciphers: bool,

    /// Fast standard cipher category summary probe (-s)
    #[arg(short = 's', long = "std")]
    std_ciphers: bool,

    /// Test Forward Secrecy & classical groups (--pfs)
    #[arg(long = "pfs")]
    pfs: bool,

    /// Test server defaults, TLS extensions & session resumption (-S)
    #[arg(short = 'S', long = "server-defaults")]
    server_defaults: bool,

    /// Check server cipher preference (-P / --server-preference)
    #[arg(short = 'P', long = "server-preference")]
    server_preference: bool,

    /// Test a single cipher suite by hex ID (0xXXXX), IANA name, or OpenSSL name (-x)
    #[arg(short = 'x', long = "single-cipher")]
    single_cipher: Option<String>,

    /// Inspect X.509 certificate chain, trust & OCSP stapling (--certs)
    #[arg(long = "certs")]
    certs: bool,

    /// Fetch and audit HTTPS security headers (-H / --headers)
    #[arg(short = 'H', long = "headers")]
    headers: bool,

    /// Attempt HTTP header check even on STARTTLS targets (--assume-http)
    #[arg(long = "assume-http")]
    assume_http: bool,

    /// Query DNS CAA records (--caa)
    #[arg(long = "caa")]
    caa: bool,

    /// Query DNS MX records (--mx)
    #[arg(long = "mx")]
    mx: bool,

    /// Resolve DNS MX records and scan each MX host on port 25 STARTTLS (--mx-scan)
    #[arg(long = "mx-scan")]
    mx_scan: bool,

    /// Control DNS lookup behavior: normal, min (skip CAA/MX/HTTPS-RR/rDNS), or none (literal IP / --ip / --proxy only)
    #[arg(long = "nodns", default_value = "normal")]
    nodns: String,

    /// Add custom CA PEM/DER file(s) or directories to trust verification (repeatable or comma-separated)
    #[arg(long = "add-ca")]
    add_ca: Vec<PathBuf>,

    /// Client certificate PEM file for mutual TLS (--client-cert + --client-key)
    #[arg(long = "client-cert")]
    client_cert: Option<PathBuf>,

    /// Client private key PEM file for mutual TLS (--client-cert + --client-key)
    #[arg(long = "client-key")]
    client_key: Option<PathBuf>,

    /// Opt-in live AIA OCSP and CRL revocation checks (contacts third-party CA servers; off by default)
    #[arg(long = "phone-out")]
    phone_out: bool,

    /// Opt-in Opossum (CVE-2025-49812) HTTP Upgrade: TLS/1.0 probe on port 80
    #[arg(long = "opossum")]
    opossum: bool,

    /// Extra HTTPS path(s) to probe for BREACH compression (repeatable, max 3, leading '/', no CRLF)
    #[arg(long = "breach-path")]
    breach_path: Vec<String>,

    /// Use a common browser User-Agent on HTTP checks (--sneaky)
    #[arg(long = "sneaky")]
    sneaky: bool,

    /// Custom User-Agent header for HTTP checks
    #[arg(long = "user-agent")]
    user_agent: Option<String>,

    /// HTTP Basic Auth credentials (USER:PASS; never logged or serialized)
    #[arg(long = "basicauth")]
    basicauth: Option<String>,

    /// Custom HTTP request header ("Name: Value"; repeatable, max 8, rejects Host/Connection/Content-Length & CR/LF)
    #[arg(long = "reqheader")]
    reqheader: Vec<String>,

    /// Run wire vulnerability checks (-U)
    #[arg(short = 'U', long = "vulnerable")]
    vulnerable: bool,

    /// Run classical browser/library client simulations (-c)
    #[arg(short = 'c', long = "client-simulation")]
    client_simulation: bool,

    /// Run all 166 classical client simulation profiles (--client-sim-all)
    #[arg(long = "client-sim-all")]
    client_sim_all: bool,

    /// Include rejected cipher suites in cipher check output (--show-each)
    #[arg(long = "show-each")]
    show_each: bool,

    /// Gentle/IDS-friendly preset (concurrency <= 2, delay >= 250ms, skips aggressive vuln probes)
    #[arg(long = "ids-friendly")]
    ids_friendly: bool,

    /// Compact legacy-tolerant ClientHello mode (omits optional EMS/ETM/SCT/OCSP extensions)
    #[arg(long = "bugs")]
    bugs: bool,

    /// Opt-in legacy OpenSSL CLI fallback binary for HTTPS headers when rustls fails (off by default)
    #[arg(long = "openssl")]
    openssl: Option<PathBuf>,

    /// Compute overall SSL Labs-style grade (--rating)
    #[arg(long = "rating")]
    rating: bool,

    /// Negotiate STARTTLS preamble (smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server, ldap, lmtp, nntp, mysql, telnet, sieve)
    #[arg(short = 't', long = "starttls", default_value = "none")]
    starttls: String,

    /// Override XMPP stream 'to' domain for --starttls xmpp / xmpp-server
    #[arg(long = "xmpphost")]
    xmpphost: Option<String>,

    /// Select resolved IP(s) to scan: one, all, or an explicit IP address
    #[arg(long = "ip", default_value = "one")]
    ip: String,

    /// Tunnel target connections via an HTTP CONNECT proxy (host:port or 'auto' from env)
    #[arg(long = "proxy")]
    proxy: Option<String>,

    /// Override TLS SNI hostname
    #[arg(long = "servername")]
    servername: Option<String>,

    /// Concurrent probe permits per target
    #[arg(long, default_value_t = 16)]
    concurrency: usize,

    /// Concurrent targets scanned when using --file
    #[arg(long = "target-concurrency", default_value_t = 4)]
    target_concurrency: usize,

    /// Socket connect/read timeout in milliseconds
    #[arg(long = "timeout-ms", default_value_t = 4000)]
    timeout_ms: u64,

    /// Optional polite delay between probes in milliseconds
    #[arg(long = "delay-ms", default_value_t = 0)]
    delay_ms: u64,

    /// Write JSON report to file
    #[arg(long = "jsonfile")]
    jsonfile: Option<PathBuf>,

    /// Write pretty-printed JSON report to file (alias/parity with testssl.sh -oJ)
    #[arg(long = "jsonfile-pretty")]
    jsonfile_pretty: Option<PathBuf>,

    /// Always emit a JSON array in --jsonfile / --jsonfile-pretty even for a single target
    #[arg(long = "json-array")]
    json_array: bool,

    /// Stream newline-delimited JSON reports to file (constant memory for fleets)
    #[arg(long = "ndjsonfile")]
    ndjsonfile: Option<PathBuf>,

    /// Write CSV report to file (streamed incrementally)
    #[arg(long = "csvfile")]
    csvfile: Option<PathBuf>,

    /// Write self-contained HTML report to file
    #[arg(long = "htmlfile")]
    htmlfile: Option<PathBuf>,

    /// Write ANSI-stripped terminal report log to file (streamed incrementally)
    #[arg(long = "logfile")]
    logfile: Option<PathBuf>,

    /// Output prefix writing <PREFIX>.{log,json,csv,html} for any unspecified output file
    #[arg(short = 'o', long = "outprefix", alias = "oA")]
    outprefix: Option<String>,

    /// Filter exported/displayed findings by minimum severity (ok, info, warn, low, medium, high, critical; applied AFTER --fail-on)
    #[arg(long = "severity")]
    severity: Option<String>,

    /// Warning verbosity on stderr: batch (default) or off
    #[arg(long = "warnings", default_value = "batch")]
    warnings: String,

    /// Cipher suite naming convention: iana (default) or openssl
    #[arg(long = "mapping", default_value = "iana")]
    mapping: String,

    /// Print hex ID, key exchange, bit length, and flags for accepted ciphers
    #[arg(long = "wide")]
    wide: bool,

    /// Print remediation hints for findings and vulnerabilities
    #[arg(long = "hints")]
    hints: bool,

    /// Use colorblind-safe ANSI palette (blue/amber instead of green/red)
    #[arg(long = "colorblind")]
    colorblind: bool,

    /// Debug diagnostic verbosity on stderr (0-6; secrets redacted)
    #[arg(long = "debug", default_value_t = 0)]
    debug: u8,

    /// Exit non-zero if any finding meets or exceeds severity (warn, low, medium, high, critical)
    #[arg(long = "fail-on")]
    fail_on: Option<String>,

    /// Terminal ANSI color output (auto, always, never)
    #[arg(long = "color", default_value = "auto")]
    color: String,

    /// Suppress terminal report output
    #[arg(short = 'q', long)]
    quiet: bool,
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
        eprintln!("error: provide a <TARGET> or --file <PATH>; run with --help for usage");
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

    let color_mode: ColorMode = match cli.color.parse() {
        Ok(c) => c,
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

    let nodns = match parse_nodns(&cli.nodns) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let warnings_off = match cli.warnings.trim().to_ascii_lowercase().as_str() {
        "batch" | "" => false,
        "off" => true,
        other => {
            eprintln!("error: invalid --warnings value '{other}' (expected batch or off)");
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

    if cli.debug > 6 {
        eprintln!("error: --debug must be between 0 and 6 (got {})", cli.debug);
        return ExitCode::FAILURE;
    }

    let min_severity = match &cli.severity {
        Some(raw) => match parse_severity_any(raw) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let fail_on_threshold = match &cli.fail_on {
        Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
            "warn" => Some(Severity::Warn),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            other => {
                eprintln!(
                    "error: invalid --fail-on value '{other}' (expected warn, low, medium, high, or critical)"
                );
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let single_cipher = match &cli.single_cipher {
        Some(raw) => match resolve_single_cipher(raw) {
            Ok(id) => Some(id),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    if let Some(ref sni) = cli.servername
        && sni.trim().is_empty()
    {
        eprintln!("error: --servername must not be empty");
        return ExitCode::FAILURE;
    }

    if let Some(ref xhost) = cli.xmpphost
        && (xhost.trim().is_empty() || xhost.chars().any(|c| c.is_control() || c.is_whitespace()))
    {
        eprintln!("error: --xmpphost must be a non-empty hostname without whitespace/control chars");
        return ExitCode::FAILURE;
    }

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

    let http_opts = match build_http_request_options(
        cli.sneaky,
        cli.user_agent.as_deref(),
        cli.basicauth.as_deref(),
        &cli.reqheader,
    ) {
        Ok(opts) => opts,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let (out_json, out_csv, out_html, out_log) = match resolve_output_paths(
        cli.outprefix.as_deref(),
        cli.jsonfile.clone(),
        cli.jsonfile_pretty.clone(),
        cli.csvfile.clone(),
        cli.htmlfile.clone(),
        cli.logfile.clone(),
    ) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let breach_paths = match validate_breach_paths(&cli.breach_path) {
        Ok(paths) => paths,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };

    let add_ca_paths = expand_add_ca_paths(&cli.add_ca);
    let extra_roots = if add_ca_paths.is_empty() {
        Arc::new(Vec::new())
    } else {
        match load_custom_roots(&add_ca_paths) {
            Ok(roots) => Arc::new(roots),
            Err(e) => {
                eprintln!("error loading --add-ca: {e}");
                return ExitCode::FAILURE;
            }
        }
    };

    let any_check_flag = cli.protocols
        || cli.sslv2
        || cli.ciphers
        || cli.std_ciphers
        || single_cipher.is_some()
        || cli.pfs
        || cli.server_defaults
        || cli.server_preference
        || cli.certs
        || cli.headers
        || cli.assume_http
        || cli.caa
        || cli.mx
        || cli.mx_scan
        || cli.vulnerable
        || cli.client_simulation
        || cli.client_sim_all
        || cli.opossum
        || !breach_paths.is_empty();

    if cli.rating && !any_check_flag {
        eprintln!(
            "error: --rating requires at least one scan check flag (e.g. -p, -f, --pfs, --certs, -H, -U)"
        );
        return ExitCode::FAILURE;
    }

    let options = if any_check_flag || cli.rating {
        let std_only = if single_cipher.is_some() {
            false
        } else if cli.ids_friendly && !cli.ciphers {
            true
        } else {
            cli.std_ciphers && !cli.ciphers
        };
        ScanOptions {
            protocols: cli.protocols,
            sslv2: !cli.no_sslv2 && (cli.sslv2 || cli.protocols),
            ciphers: cli.ciphers || cli.std_ciphers || single_cipher.is_some(),
            std_ciphers_only: std_only,
            pfs: cli.pfs,
            server_defaults: cli.server_defaults,
            certs: cli.certs || cli.server_defaults,
            http_headers: cli.headers || cli.assume_http || !breach_paths.is_empty(),
            dns_caa: cli.caa && nodns == NodnsMode::Normal,
            dns_mx: (cli.mx || cli.mx_scan) && nodns == NodnsMode::Normal,
            vulnerabilities: cli.vulnerable,
            client_simulations: cli.client_simulation || cli.client_sim_all,
            rating: cli.rating,
            opossum: cli.opossum && !cli.ids_friendly,
            phone_out: cli.phone_out,
            breach_paths: breach_paths.clone(),
            assume_http: cli.assume_http,
            single_cipher,
            server_preference: cli.server_preference,
            all_client_sims: cli.client_sim_all,
            show_each: cli.show_each,
            nodns,
            ids_friendly: cli.ids_friendly,
            http_opts: http_opts.clone(),
            openssl_bin: cli.openssl.clone(),
        }
    } else {
        let mut opts = ScanOptions::all();
        if cli.no_sslv2 {
            opts.sslv2 = false;
        }
        if nodns != NodnsMode::Normal {
            opts.dns_caa = false;
            opts.dns_mx = false;
        }
        if cli.ids_friendly {
            opts.std_ciphers_only = true;
            opts.ids_friendly = true;
        }
        opts.phone_out = cli.phone_out;
        opts.opossum = cli.opossum && !cli.ids_friendly;
        opts.breach_paths = breach_paths.clone();
        opts.show_each = cli.show_each;
        opts.nodns = nodns;
        opts.http_opts = http_opts.clone();
        opts.openssl_bin = cli.openssl.clone();
        opts
    };

    let (eff_concurrency, eff_delay_ms) = if cli.ids_friendly {
        (cli.concurrency.max(1).min(2), cli.delay_ms.max(250))
    } else {
        (cli.concurrency.max(1), cli.delay_ms)
    };

    let probe_cfg = ProbeConfig {
        connect_timeout: Duration::from_millis(cli.timeout_ms),
        read_timeout: Duration::from_millis(cli.timeout_ms),
        concurrency: eff_concurrency,
        probe_delay: Duration::from_millis(eff_delay_ms),
        proxy: proxy.clone(),
        bugs_mode: cli.bugs,
        debug_level: cli.debug,
        mtls_identity,
        openssl_bin: cli.openssl.clone(),
    };

    let render_opts = RenderOptions {
        color: color_mode,
        colorblind: cli.colorblind,
        mapping,
        wide: cli.wide,
        hints: cli.hints,
        min_severity,
    };
    let log_render_opts = RenderOptions {
        color: ColorMode::Never,
        colorblind: false,
        mapping,
        wide: cli.wide,
        hints: cli.hints,
        min_severity,
    };

    let mut targets = Vec::with_capacity(targets_raw.len());
    let need_collect = out_json.is_some() || out_html.is_some();
    let mut all_reports = Vec::new();
    let mut had_error = false;
    let mut policy_failed = false;

    for raw in &targets_raw {
        match ScanTarget::parse(raw) {
            Ok(mut t) => {
                if nodns == NodnsMode::None
                    && t.host.parse::<IpAddr>().is_err()
                    && !matches!(ip_sel, IpSelection::Specific(_))
                    && proxy.is_none()
                {
                    eprintln!(
                        "error: --nodns none forbids resolving hostname '{}' without --ip <IP> or --proxy",
                        t.host
                    );
                    return ExitCode::FAILURE;
                }
                t = t.with_sni(cli.servername.clone()).with_starttls(starttls);
                t.xmpp_host = cli.xmpphost.clone();
                targets.push(t);
            }
            Err(e) => {
                eprintln!("invalid target '{raw}': {e}");
                had_error = true;
            }
        }
    }

    let mut ndjson_writer = match &cli.ndjsonfile {
        Some(path) => match File::create(path) {
            Ok(f) => Some(BufWriter::new(f)),
            Err(e) => {
                eprintln!("error creating NDJSON file {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let mut log_writer = match &out_log {
        Some(path) => match File::create(path) {
            Ok(f) => Some(BufWriter::new(f)),
            Err(e) => {
                eprintln!("error creating log file {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let mut csv_writer = match &out_csv {
        Some(path) => match File::create(path) {
            Ok(f) => {
                let mut w = BufWriter::new(f);
                if let Err(e) =
                    w.write_all(b"target,port,scanned_ip,id,section,severity,finding\n")
                {
                    eprintln!("error writing CSV header to {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
                Some(w)
            }
            Err(e) => {
                eprintln!("error creating CSV file {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let (scan_targets, scan_options) = if cli.mx_scan {
        let mut mx_targets = Vec::new();
        for t in &targets {
            let dns_rep = run_dns_checks(&t.host, false, true).await;
            let hosts = filter_valid_mx_hosts(&dns_rep.mx_records);
            if hosts.is_empty() {
                eprintln!(
                    "note: no scannable MX hosts found for {} (null MX or lookup failed)",
                    t.host
                );
            }
            for mx_host in hosts {
                mx_targets.push(
                    ScanTarget::parse(&format!("{mx_host}:25"))
                        .map(|mt| {
                            mt.with_sni(cli.servername.clone())
                                .with_starttls(StartTlsProtocol::Smtp)
                        })
                        .map_err(|e| format!("invalid MX host '{mx_host}': {e}")),
                );
            }
        }
        let mut valid_mx = Vec::new();
        for item in mx_targets {
            match item {
                Ok(mt) => valid_mx.push(mt),
                Err(e) => {
                    eprintln!("{e}");
                    had_error = true;
                }
            }
        }
        let mut mx_opts = options.clone();
        // If only --mx-scan was passed (no explicit check flags), run full default SMTP STARTTLS audit.
        if cli.mx_scan
            && !(cli.protocols
                || cli.sslv2
                || cli.ciphers
                || cli.std_ciphers
                || cli.pfs
                || cli.server_defaults
                || cli.certs
                || cli.headers
                || cli.caa
                || cli.vulnerable
                || cli.client_simulation
                || cli.rating
                || cli.opossum)
        {
            mx_opts = ScanOptions::all();
            if cli.no_sslv2 {
                mx_opts.sslv2 = false;
            }
            mx_opts.phone_out = cli.phone_out;
        }
        mx_opts.http_headers = false;
        mx_opts.dns_caa = false;
        mx_opts.dns_mx = false;
        (valid_mx, mx_opts)
    } else {
        (targets, options)
    };

    let mut mx_reports_seen = 0usize;
    let mut mx_all_inconclusive = 0usize;
    let (fleet_results, drown_alerts) = run_fleet_scan_streaming_with_drown(
        &scan_targets,
        &scan_options,
        &probe_cfg,
        &ip_sel,
        cli.target_concurrency,
        Arc::clone(&extra_roots),
        |rep| {
            if cli.mx_scan {
                mx_reports_seen += 1;
                let all_timed_out = rep.protocols.as_ref().is_some_and(|pr| {
                    !pr.protocols.is_empty()
                        && pr.protocols.iter().all(|p| !p.offered && p.timed_out)
                });
                if all_timed_out {
                    mx_all_inconclusive += 1;
                }
            }
            if !cli.quiet {
                print!("{}", rep.to_terminal_summary_with_options(&render_opts));
                if !cli.mx_scan
                    && rep
                        .dns
                        .as_ref()
                        .is_some_and(|d| d.mx_checked && !d.mx_records.is_empty())
                {
                    println!("  (use --mx-scan to test STARTTLS on port 25)");
                }
            }
            // Apply --fail-on BEFORE --severity display/export filtering so CI gates never miss filtered findings.
            if let Some(thresh) = fail_on_threshold
                && rep.findings.iter().any(|f| f.severity >= thresh)
            {
                policy_failed = true;
            }
            let filtered_storage;
            let export_rep = if let Some(min_sev) = min_severity {
                let mut cloned = rep.clone();
                cloned.findings = rep.filtered_findings(min_sev);
                filtered_storage = cloned;
                &filtered_storage
            } else {
                rep
            };
            if let Some(w) = log_writer.as_mut() {
                let text = export_rep.to_terminal_summary_with_options(&log_render_opts);
                if let Err(e) = w.write_all(text.as_bytes()).and_then(|()| w.flush()) {
                    eprintln!("error writing log report: {e}");
                    had_error = true;
                }
            }
            if let Some(w) = ndjson_writer.as_mut() {
                match export_rep.to_ndjson_line() {
                    Ok(line) => {
                        if let Err(e) = w.write_all(line.as_bytes()).and_then(|()| w.write_all(b"\n")).and_then(|()| w.flush()) {
                            eprintln!("error writing NDJSON report: {e}");
                            had_error = true;
                        }
                    }
                    Err(e) => {
                        eprintln!("error serializing NDJSON report: {e}");
                        had_error = true;
                    }
                }
            }
            if let Some(w) = csv_writer.as_mut() {
                let chunk = export_rep.to_csv();
                if let Some((_, body)) = chunk.split_once('\n')
                    && let Err(e) = w.write_all(body.as_bytes()).and_then(|()| w.flush())
                {
                    eprintln!("error writing CSV report: {e}");
                    had_error = true;
                }
            }
            if need_collect {
                all_reports.push(rep.clone());
            }
        },
    )
    .await;

    let mut mx_failed = 0usize;
    let mut mx_timeout_or_connect = 0usize;
    for (idx, res) in &fleet_results {
        if let Err(e) = res {
            let target = &scan_targets[*idx];
            eprintln!("scan failed for {}:{}: {e}", target.host, target.port);
            had_error = true;
            if cli.mx_scan {
                mx_failed += 1;
                let msg = e.to_string().to_ascii_lowercase();
                if msg.contains("timed out") || msg.contains("connect") || msg.contains("refused") {
                    mx_timeout_or_connect += 1;
                }
            }
        }
    }
    if cli.mx_scan && !warnings_off && !scan_targets.is_empty() {
        let total_blocked = mx_timeout_or_connect + mx_all_inconclusive;
        if total_blocked > 0 && mx_failed + mx_all_inconclusive == scan_targets.len().max(mx_reports_seen) {
            eprintln!("note: all MX port 25 scans timed out or failed to connect; port 25 may be blocked by ISP/firewall");
        }
    }

    if !drown_alerts.is_empty() {
        for alert in &drown_alerts {
            eprintln!(
                "CRITICAL cross-host DROWN: {} shares RSA key (spki_sha256={}) with SSLv2-enabled host(s): {}",
                alert.target,
                alert.spki_sha256,
                alert.sslv2_hosts.join(", ")
            );
        }
        if fail_on_threshold.is_some() {
            policy_failed = true;
        }
    }

    if let Some(mut w) = log_writer
        && let Err(e) = w.flush()
    {
        eprintln!("error flushing log output: {e}");
        had_error = true;
    }

    if let Some(mut w) = ndjson_writer
        && let Err(e) = w.flush()
    {
        eprintln!("error flushing NDJSON output: {e}");
        had_error = true;
    }

    if let Some(mut w) = csv_writer
        && let Err(e) = w.flush()
    {
        eprintln!("error flushing CSV output: {e}");
        had_error = true;
    }

    if !all_reports.is_empty() {
        tls_scanner::apply_cross_host_drown_post_pass(&mut all_reports);
        if let Some(thresh) = fail_on_threshold
            && all_reports
                .iter()
                .any(|r| r.findings.iter().any(|f| f.severity >= thresh))
        {
            policy_failed = true;
        }
        if let Some(min_sev) = min_severity {
            for r in &mut all_reports {
                r.findings = r.filtered_findings(min_sev);
            }
        }
    }

    if let Some(json_path) = &out_json {
        let payload = if !cli.json_array && all_reports.len() == 1 {
            serde_json::to_string_pretty(&all_reports[0])
        } else {
            serde_json::to_string_pretty(&all_reports)
        };
        match payload {
            Ok(s) => {
                if let Err(e) = fs::write(json_path, s) {
                    eprintln!("error writing JSON to {}: {e}", json_path.display());
                    had_error = true;
                }
            }
            Err(e) => {
                eprintln!("error serializing JSON: {e}");
                had_error = true;
            }
        }
    }

    if let Some(html_path) = &out_html
        && let Err(e) = fs::write(html_path, render_html_document(&all_reports))
    {
        eprintln!("error writing HTML to {}: {e}", html_path.display());
        had_error = true;
    }

    if had_error || policy_failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn expand_add_ca_paths(raw: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for item in raw {
        let s = item.to_string_lossy();
        if s.contains(',') {
            for part in s.split(',') {
                let trimmed = part.trim();
                if !trimmed.is_empty() {
                    out.push(PathBuf::from(trimmed));
                }
            }
        } else if !s.trim().is_empty() {
            out.push(item.clone());
        }
    }
    out
}

fn validate_breach_paths(raw: &[String]) -> Result<Vec<String>, String> {
    if raw.len() > 3 {
        return Err("--breach-path accepts at most 3 paths".into());
    }
    let mut out = Vec::with_capacity(raw.len());
    for p in raw {
        if p.is_empty() || !p.starts_with('/') {
            return Err(format!("invalid --breach-path '{p}': must start with '/'"));
        }
        if p.bytes().any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f) {
            return Err(format!(
                "invalid --breach-path '{p}': must not contain CR/LF or control characters"
            ));
        }
        out.push(p.clone());
    }
    Ok(out)
}

fn parse_nodns(raw: &str) -> Result<NodnsMode, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "normal" | "" => Ok(NodnsMode::Normal),
        "min" => Ok(NodnsMode::Min),
        "none" => Ok(NodnsMode::None),
        other => Err(format!(
            "invalid --nodns value '{other}' (expected normal, min, or none)"
        )),
    }
}

fn parse_severity_any(raw: &str) -> Result<Severity, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ok" => Ok(Severity::Ok),
        "info" => Ok(Severity::Info),
        "warn" => Ok(Severity::Warn),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => Err(format!(
            "invalid --severity value '{other}' (expected ok, info, warn, low, medium, high, or critical)"
        )),
    }
}

fn resolve_single_cipher(raw: &str) -> Result<u16, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--single-cipher must not be empty".into());
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let id = u16::from_str_radix(hex, 16)
            .map_err(|_| format!("invalid hex cipher ID '{trimmed}'"))?;
        if CIPHER_SUITES.iter().any(|c| c.id == id) {
            return Ok(id);
        }
        return Err(format!("unknown cipher suite ID '0x{id:04x}'"));
    }
    if let Some(suite) = CIPHER_SUITES
        .iter()
        .find(|c| c.iana_name.eq_ignore_ascii_case(trimmed) || c.openssl_name.eq_ignore_ascii_case(trimmed))
    {
        return Ok(suite.id);
    }
    Err(format!(
        "unknown cipher suite '{trimmed}' (pass 0xXXXX, IANA name, or OpenSSL name)"
    ))
}

fn base64_encode_bytes(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 0x3f) as usize] as char } else { '=' });
    }
    out
}

fn build_http_request_options(
    sneaky: bool,
    user_agent: Option<&str>,
    basicauth: Option<&str>,
    reqheaders: &[String],
) -> Result<HttpRequestOptions, String> {
    if reqheaders.len() > 8 {
        return Err("--reqheader accepts at most 8 headers".into());
    }
    let ua = match user_agent {
        Some(raw) => {
            if raw.len() > 256 || raw.chars().any(|c| c.is_control()) {
                return Err("invalid --user-agent: max 256 bytes, no CR/LF/control chars".into());
            }
            if raw.is_empty() {
                "testssl-rs/0.1".to_string()
            } else {
                raw.to_string()
            }
        }
        None if sneaky => {
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36".to_string()
        }
        None => "testssl-rs/0.1".to_string(),
    };

    let mut extra_headers = Vec::new();
    if let Some(auth) = basicauth {
        if !auth.contains(':') || auth.chars().any(|c| c.is_control()) {
            return Err("invalid --basicauth: expected USER:PASS with no CR/LF/control chars".into());
        }
        let encoded = base64_encode_bytes(auth.as_bytes());
        extra_headers.push(("Authorization".to_string(), format!("Basic {encoded}")));
    }
    for raw in reqheaders {
        if raw.len() > 1024 || raw.chars().any(|c| c.is_control()) {
            return Err("invalid --reqheader: max 1024 bytes, no CR/LF/control chars".into());
        }
        let Some((name, val)) = raw.split_once(':') else {
            return Err("invalid --reqheader: expected 'Name: Value' format".into());
        };
        let key = name.trim();
        let value = val.trim();
        if key.is_empty()
            || key
                .bytes()
                .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
        {
            return Err(format!("invalid --reqheader name '{key}'"));
        }
        let lower = key.to_ascii_lowercase();
        if matches!(lower.as_str(), "host" | "connection" | "content-length") {
            return Err(format!("--reqheader cannot override reserved header '{key}'"));
        }
        extra_headers.push((key.to_string(), value.to_string()));
    }

    Ok(HttpRequestOptions {
        user_agent: ua,
        extra_headers,
    })
}

fn resolve_output_paths(
    outprefix: Option<&str>,
    jsonfile: Option<PathBuf>,
    jsonfile_pretty: Option<PathBuf>,
    csvfile: Option<PathBuf>,
    htmlfile: Option<PathBuf>,
    logfile: Option<PathBuf>,
) -> Result<(Option<PathBuf>, Option<PathBuf>, Option<PathBuf>, Option<PathBuf>), String> {
    let explicit_json = jsonfile.or(jsonfile_pretty);
    if let Some(prefix) = outprefix {
        let trimmed = prefix.trim();
        if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control()) {
            return Err("invalid -oA/--outprefix: must be non-empty without control chars".into());
        }
        return Ok((
            explicit_json.or_else(|| Some(PathBuf::from(format!("{trimmed}.json")))),
            csvfile.or_else(|| Some(PathBuf::from(format!("{trimmed}.csv")))),
            htmlfile.or_else(|| Some(PathBuf::from(format!("{trimmed}.html")))),
            logfile.or_else(|| Some(PathBuf::from(format!("{trimmed}.log")))),
        ));
    }
    Ok((explicit_json, csvfile, htmlfile, logfile))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_testssl_style_cli_flags() {
        let cli = Cli::try_parse_from([
            "testssl-rs",
            "-p",
            "-U",
            "-S",
            "-H",
            "-t",
            "smtp",
            "--ip",
            "all",
            "--htmlfile",
            "out.html",
            "--jsonfile",
            "out.json",
            "mail.example.com:25",
        ])
        .expect("CLI parses");

        assert!(cli.protocols);
        assert!(cli.vulnerable);
        assert!(cli.server_defaults);
        assert!(cli.headers);
        assert!(!cli.ciphers);
        assert_eq!(cli.starttls, "smtp");
        assert_eq!(cli.ip, "all");
        assert_eq!(cli.target.as_deref(), Some("mail.example.com:25"));
    }

    #[test]
    fn parses_ndjson_no_sslv2_and_fail_on_flags() {
        let cli = Cli::try_parse_from([
            "testssl-rs",
            "-p",
            "--no-sslv2",
            "--ndjsonfile",
            "out.ndjson",
            "--fail-on",
            "high",
            "example.com",
        ])
        .expect("CLI parses");

        assert!(cli.protocols);
        assert!(cli.no_sslv2);
        assert_eq!(cli.ndjsonfile.as_deref(), Some(std::path::Path::new("out.ndjson")));
        assert_eq!(cli.fail_on.as_deref(), Some("high"));
    }

    #[test]
    fn fail_on_warn_catches_na_rating_while_high_does_not() {
        let mut rep = tls_scanner::ScanReport {
            target: "blackhole.test".into(),
            port: 443,
            scanned_ip: "127.0.0.1".into(),
            resolved_ips: vec!["127.0.0.1".into()],
            starttls: "none".into(),
            scan_duration_ms: 1000,
            protocols: None,
            ciphers: None,
            pfs: None,
            server_defaults: None,
            certs: None,
            certs_error: None,
            http_headers: None,
            http_error: None,
            dns: None,
            vulnerabilities: None,
            client_simulations: None,
            rating: Some(tls_scanner::GradeReport {
                grade: "N/A".into(),
                overall_score: 0,
                protocol_score: 0,
                key_exchange_score: 0,
                cipher_strength_score: 0,
                cert_trust_score: 0,
                cap_reasons: vec!["Target unreachable or all protocol probes inconclusive".into()],
                partial: false,
                inconclusive_reasons: Vec::new(),
            }),
            findings: Vec::new(),
        };
        rep.build_findings();
        assert!(rep.findings.iter().any(|f| f.severity >= Severity::Warn));
        assert!(!rep.findings.iter().any(|f| f.severity >= Severity::Low));
        assert!(!rep.findings.iter().any(|f| f.severity >= Severity::Medium));
        assert!(!rep.findings.iter().any(|f| f.severity >= Severity::High));
    }

    #[test]
    fn parses_new_stage2_cli_flags_and_validates_breach_paths() {
        let cli = Cli::try_parse_from([
            "testssl-rs",
            "--add-ca",
            "a.pem,b.pem",
            "--add-ca",
            "c.pem",
            "--phone-out",
            "--mx-scan",
            "--opossum",
            "--breach-path",
            "/login",
            "--breach-path",
            "/api",
            "example.com",
        ])
        .expect("CLI parses");

        assert_eq!(
            expand_add_ca_paths(&cli.add_ca),
            vec![
                PathBuf::from("a.pem"),
                PathBuf::from("b.pem"),
                PathBuf::from("c.pem"),
            ]
        );
        assert!(cli.phone_out);
        assert!(cli.mx_scan);
        assert!(cli.opossum);
        assert_eq!(
            validate_breach_paths(&cli.breach_path).unwrap(),
            vec!["/login".to_string(), "/api".to_string()]
        );
        assert!(validate_breach_paths(&["login".into()]).is_err());
        assert!(validate_breach_paths(&["/a\r\nb".into()]).is_err());
        assert!(validate_breach_paths(&["/1".into(), "/2".into(), "/3".into(), "/4".into()]).is_err());
    }

    #[test]
    fn validates_new_cli_ux_and_security_flags() {
        assert_eq!(resolve_single_cipher("0xc02f").unwrap(), 0xc02f);
        assert_eq!(
            resolve_single_cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").unwrap(),
            0xc02f
        );
        assert_eq!(resolve_single_cipher("ECDHE-RSA-AES128-GCM-SHA256").unwrap(), 0xc02f);
        assert!(resolve_single_cipher("NOT_A_CIPHER").is_err());

        // --basicauth / --reqheader reject CR/LF, reserved headers, >8 headers, and redact Debug
        assert!(build_http_request_options(false, None, Some("nocolon"), &[]).is_err());
        assert!(build_http_request_options(false, None, Some("u:p\r\nX: 1"), &[]).is_err());
        let ok_opts = build_http_request_options(
            true,
            None,
            Some("alice:s3cr3t"),
            &["X-Audit: yes".into()],
        )
        .unwrap();
        assert!(ok_opts.user_agent.contains("Mozilla/5.0"));
        assert!(!format!("{ok_opts:?}").contains("s3cr3t"));
        assert!(!format!("{ok_opts:?}").contains("YWxpY2U"));
        assert!(build_http_request_options(false, None, None, &["Host: evil.com".into()]).is_err());
        assert!(build_http_request_options(false, None, None, &["Connection: keep-alive".into()]).is_err());
        assert!(build_http_request_options(false, None, None, &["Content-Length: 5".into()]).is_err());
        assert!(build_http_request_options(false, None, None, &["X-A: b\r\nC: d".into()]).is_err());
        let nine: Vec<String> = (0..9).map(|i| format!("X-H{i}: v")).collect();
        assert!(build_http_request_options(false, None, None, &nine).is_err());

        // -oA prefix expansion & empty prefix rejection
        let (j, c, h, l) =
            resolve_output_paths(Some("out/run1"), None, None, None, None, None).unwrap();
        assert_eq!(j.unwrap(), PathBuf::from("out/run1.json"));
        assert_eq!(c.unwrap(), PathBuf::from("out/run1.csv"));
        assert_eq!(h.unwrap(), PathBuf::from("out/run1.html"));
        assert_eq!(l.unwrap(), PathBuf::from("out/run1.log"));
        assert!(resolve_output_paths(Some(""), None, None, None, None, None).is_err());

        // Parses remaining flags together
        let cli = Cli::try_parse_from([
            "testssl-rs",
            "--severity",
            "high",
            "--warnings",
            "off",
            "--nodns",
            "none",
            "--mapping",
            "openssl",
            "--colorblind",
            "--wide",
            "--hints",
            "--json-array",
            "--ids-friendly",
            "--bugs",
            "-P",
            "-x",
            "0xc02f",
            "--assume-http",
            "--client-sim-all",
            "--show-each",
            "--xmpphost",
            "xmpp.example.com",
            "--debug",
            "2",
            "127.0.0.1",
        ])
        .expect("CLI parses");
        assert_eq!(cli.nodns, "none");
        assert_eq!(cli.mapping, "openssl");
        assert!(cli.json_array && cli.ids_friendly && cli.bugs && cli.server_preference);
        assert!(cli.assume_http && cli.client_sim_all && cli.show_each && cli.colorblind && cli.wide && cli.hints);
        assert_eq!(cli.debug, 2);
        assert_eq!(cli.xmpphost.as_deref(), Some("xmpp.example.com"));
        assert_eq!(parse_nodns(&cli.nodns).unwrap(), NodnsMode::None);
        assert_eq!(parse_severity_any("high").unwrap(), Severity::High);
    }
}
