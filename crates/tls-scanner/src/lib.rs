pub mod checks;
pub mod engine;
pub mod events;
pub mod openssl_fallback;
pub mod rating;
pub mod report;
pub mod target;

pub use checks::certs::StoreTrustResult;
pub use checks::ciphers::RejectedCipher;
pub use checks::dns::filter_valid_mx_hosts;
pub use checks::http::HttpRequestOptions;
pub use checks::revocation::RevocationCache;
pub use engine::{
    BoxedTransport, MtlsIdentity, ProbeConfig, ProbeEngine, ProbeOutcome, ScanError, Sslv2Outcome,
    TcpConnector, TransportConnector, TwoStepOutcome,
};
pub use events::{
    MAX_WIRE_PREVIEW_BYTES, ProbeOutcomeKind, ScanEvent, WireDirection, WireFrameEvent,
    truncate_preview,
};
pub use openssl_fallback::LegacyOpensslResult;
pub use rating::GradeReport;
pub use report::{ColorMode, Finding, ScanReport, Severity};
pub use target::{IpSelection, ProxyConfig, ScanTarget, StartTlsProtocol, TargetParseError};

use checks::certs::run_certs_check_with_options;
use checks::ciphers::run_ciphers_check_with_options;
use checks::client_sim::run_client_simulations_mode;
use checks::dns::run_dns_checks_with_ip;
use checks::http::{parse_http_headers, run_http_headers_check_with_options};
use checks::pfs::run_pfs_check;
use checks::protocols::run_protocols_check_opts;
use checks::server_defaults::run_server_defaults_check;
use checks::vulns::{CiphersReportView, VulnerabilityStatus, run_vulns_check_with_options};
use futures::stream::{self, StreamExt};
use openssl_fallback::fetch_legacy_https_with_openssl;
use rating::compute_grade_with_errors;
use rustls_pki_types::TrustAnchor;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tls_wire::TlsVersion;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NodnsMode {
    #[default]
    Normal,
    Min,
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CrossHostDrownAlert {
    pub target: String,
    pub spki_sha256: String,
    pub sslv2_hosts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub protocols: bool,
    pub sslv2: bool,
    pub ciphers: bool,
    pub std_ciphers_only: bool,
    pub pfs: bool,
    pub server_defaults: bool,
    pub certs: bool,
    pub http_headers: bool,
    pub dns_caa: bool,
    pub dns_mx: bool,
    pub vulnerabilities: bool,
    pub client_simulations: bool,
    pub rating: bool,
    pub opossum: bool,
    pub phone_out: bool,
    pub breach_paths: Vec<String>,
    pub assume_http: bool,
    pub single_cipher: Option<u16>,
    pub server_preference: bool,
    pub all_client_sims: bool,
    pub show_each: bool,
    pub nodns: NodnsMode,
    pub ids_friendly: bool,
    pub http_opts: HttpRequestOptions,
    pub openssl_bin: Option<PathBuf>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self::all()
    }
}

impl ScanOptions {
    pub fn all() -> Self {
        Self {
            protocols: true,
            sslv2: true,
            ciphers: true,
            std_ciphers_only: false,
            pfs: true,
            server_defaults: true,
            certs: true,
            http_headers: true,
            dns_caa: true,
            dns_mx: false,
            vulnerabilities: true,
            client_simulations: true,
            rating: true,
            opossum: false,
            phone_out: false,
            breach_paths: Vec::new(),
            assume_http: false,
            single_cipher: None,
            server_preference: false,
            all_client_sims: false,
            show_each: false,
            nodns: NodnsMode::Normal,
            ids_friendly: false,
            http_opts: HttpRequestOptions::default(),
            openssl_bin: None,
        }
    }

    pub fn none() -> Self {
        Self {
            protocols: false,
            sslv2: false,
            ciphers: false,
            std_ciphers_only: false,
            pfs: false,
            server_defaults: false,
            certs: false,
            http_headers: false,
            dns_caa: false,
            dns_mx: false,
            vulnerabilities: false,
            client_simulations: false,
            rating: false,
            opossum: false,
            phone_out: false,
            breach_paths: Vec::new(),
            assume_http: false,
            single_cipher: None,
            server_preference: false,
            all_client_sims: false,
            show_each: false,
            nodns: NodnsMode::Normal,
            ids_friendly: false,
            http_opts: HttpRequestOptions::default(),
            openssl_bin: None,
        }
    }
}

pub async fn run_scan(
    target: &ScanTarget,
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
) -> Result<ScanReport, ScanError> {
    let engine = ProbeEngine::new(probe_cfg.clone());
    let addrs = engine.resolve(target).await?;
    run_scan_with_engine(&engine, &addrs, target, options).await
}

pub async fn run_scan_multi_ip(
    target: &ScanTarget,
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
    ip_sel: &IpSelection,
) -> Result<Vec<ScanReport>, ScanError> {
    let engine = ProbeEngine::new(probe_cfg.clone());
    run_scan_multi_ip_with_engine(&engine, target, options, ip_sel).await
}

fn all_protocols_errored(rep: &ScanReport) -> bool {
    rep.protocols.as_ref().is_some_and(|p| {
        !p.protocols.is_empty()
            && p.protocols
                .iter()
                .all(|r| r.timed_out || r.probe_error.is_some())
    })
}

async fn run_scan_multi_ip_with_engine(
    engine: &ProbeEngine,
    target: &ScanTarget,
    options: &ScanOptions,
    ip_sel: &IpSelection,
) -> Result<Vec<ScanReport>, ScanError> {
    let addrs = engine.resolve(target).await?;
    if engine.has_event_tx() {
        engine.emit_event(ScanEvent::TargetResolved {
            target: target.host.clone(),
            port: target.port,
            ips: addrs.iter().map(|a| a.ip().to_string()).collect(),
        });
    }
    match ip_sel {
        IpSelection::One => {
            let mut last_err: Option<ScanError> = None;
            let mut fallback_report: Option<ScanReport> = None;
            for &addr in &addrs {
                match run_scan_with_engine_on_addr(engine, &addrs, addr, target, options).await {
                    Ok(rep) => {
                        if !all_protocols_errored(&rep) || addrs.len() == 1 {
                            return Ok(vec![rep]);
                        }
                        if fallback_report.is_none() {
                            fallback_report = Some(rep);
                        }
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            if let Some(rep) = fallback_report {
                Ok(vec![rep])
            } else {
                Err(last_err.unwrap_or_else(|| {
                    ScanError::NoAddresses(format!("{}:{}", target.host, target.port))
                }))
            }
        }
        IpSelection::All | IpSelection::Specific(_) => {
            let selected: Vec<SocketAddr> = match ip_sel {
                IpSelection::All => addrs.clone(),
                IpSelection::Specific(ip) => {
                    let matching: Vec<SocketAddr> =
                        addrs.iter().copied().filter(|a| a.ip() == *ip).collect();
                    if matching.is_empty() {
                        vec![SocketAddr::new(*ip, target.port)]
                    } else {
                        matching
                    }
                }
                IpSelection::One => unreachable!(),
            };
            let mut reports = Vec::with_capacity(selected.len());
            let mut last_err: Option<ScanError> = None;
            for addr in selected {
                match run_scan_with_engine_on_addr(engine, &addrs, addr, target, options).await {
                    Ok(rep) => reports.push(rep),
                    Err(e) => last_err = Some(e),
                }
            }
            if reports.is_empty()
                && let Some(err) = last_err
            {
                return Err(err);
            }
            Ok(reports)
        }
    }
}

fn leaf_rsa_spki(rep: &ScanReport) -> Option<&str> {
    let leaf = rep.certs.as_ref()?.certs.first()?;
    if leaf.key_algorithm.to_ascii_uppercase().contains("RSA") {
        leaf.spki_sha256.as_deref()
    } else {
        None
    }
}

fn report_sslv2_offered(rep: &ScanReport) -> bool {
    rep.protocols.as_ref().is_some_and(|pr| {
        pr.protocols
            .iter()
            .any(|p| p.version == TlsVersion::SslV2 && p.offered)
    })
}

fn compute_cross_host_drown_alerts(entries: &[(String, String, bool)]) -> Vec<CrossHostDrownAlert> {
    let mut sslv2_by_spki: HashMap<&str, Vec<&str>> = HashMap::new();
    for (host_port, spki, sslv2_offered) in entries {
        if *sslv2_offered {
            let list = sslv2_by_spki.entry(spki.as_str()).or_default();
            if !list.contains(&host_port.as_str()) {
                list.push(host_port.as_str());
            }
        }
    }
    let mut alerts = Vec::new();
    for (host_port, spki, _) in entries {
        let Some(all_sslv2_hosts) = sslv2_by_spki.get(spki.as_str()) else {
            continue;
        };
        let peers: Vec<String> = all_sslv2_hosts
            .iter()
            .filter(|&&h| h != host_port.as_str())
            .map(|&h| h.to_string())
            .collect();
        if !peers.is_empty() {
            alerts.push(CrossHostDrownAlert {
                target: host_port.clone(),
                spki_sha256: spki.clone(),
                sslv2_hosts: peers,
            });
        }
    }
    alerts
}

/// Applies cross-host DROWN RSA key-reuse findings across a collected fleet report slice,
/// rebuilding `findings` and `rating` on affected reports without sending extra packets.
pub fn apply_cross_host_drown_post_pass(reports: &mut [ScanReport]) -> Vec<CrossHostDrownAlert> {
    let entries: Vec<(String, String, bool)> = reports
        .iter()
        .filter_map(|rep| {
            let spki = leaf_rsa_spki(rep)?;
            Some((
                format!("{}:{}", rep.target, rep.port),
                spki.to_string(),
                report_sslv2_offered(rep),
            ))
        })
        .collect();
    let alerts = compute_cross_host_drown_alerts(&entries);
    if alerts.is_empty() {
        return alerts;
    }
    let by_target: HashMap<(&str, &str), &[String]> = alerts
        .iter()
        .map(|a| ((a.target.as_str(), a.spki_sha256.as_str()), a.sslv2_hosts.as_slice()))
        .collect();
    for rep in reports.iter_mut() {
        let Some(spki) = leaf_rsa_spki(rep).map(str::to_string) else {
            continue;
        };
        let key = format!("{}:{}", rep.target, rep.port);
        let Some(peers) = by_target.get(&(key.as_str(), spki.as_str())) else {
            continue;
        };
        let status = VulnerabilityStatus {
            id: "drown_cross_host".to_string(),
            name: "DROWN (Cross-Host RSA Key Reuse)".to_string(),
            vulnerable: true,
            inconclusive: false,
            detail: format!(
                "RSA public key reused on SSLv2-enabled host(s): {}",
                peers.join(", ")
            ),
        };
        let vulns = rep.vulnerabilities.get_or_insert_with(Vec::new);
        if let Some(existing) = vulns.iter_mut().find(|v| v.id == "drown_cross_host") {
            *existing = status;
        } else {
            vulns.push(status);
        }
        if rep.rating.is_some() {
            rep.rating = Some(compute_grade_with_errors(
                rep.protocols.as_ref(),
                rep.ciphers.as_ref(),
                rep.pfs.as_ref(),
                rep.certs.as_ref(),
                rep.vulnerabilities.as_deref(),
                rep.http_headers.as_ref(),
                rep.certs_error.as_deref(),
                rep.http_error.as_deref(),
            ));
        }
        rep.build_findings();
    }
    alerts
}

/// Scans multiple targets concurrently up to `target_concurrency`, sharing one `ProbeEngine`,
/// applying the zero-packet cross-host DROWN post-pass, and preserving input order.
pub async fn run_fleet_scan(
    targets: &[ScanTarget],
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
    ip_sel: &IpSelection,
    target_concurrency: usize,
) -> Vec<(usize, Result<Vec<ScanReport>, ScanError>)> {
    let engine = Arc::new(ProbeEngine::new(probe_cfg.clone()));
    let limit = target_concurrency.max(1);
    let mut results: Vec<(usize, Result<Vec<ScanReport>, ScanError>)> =
        stream::iter(targets.iter().enumerate().map(|(idx, target)| {
            let engine = Arc::clone(&engine);
            async move {
                let res = run_scan_multi_ip_with_engine(&engine, target, options, ip_sel).await;
                (idx, res)
            }
        }))
        .buffer_unordered(limit)
        .collect()
        .await;
    results.sort_by_key(|(idx, _)| *idx);

    let mut flat: Vec<ScanReport> = Vec::new();
    let mut counts: Vec<(usize, usize)> = Vec::new();
    for (idx, res) in &mut results {
        if let Ok(reps) = res {
            counts.push((*idx, reps.len()));
            flat.append(reps);
        }
    }
    if !flat.is_empty() {
        apply_cross_host_drown_post_pass(&mut flat);
        let mut iter = flat.into_iter();
        for (target_idx, len) in counts {
            if let Some((_, Ok(reps))) = results.iter_mut().find(|(i, _)| *i == target_idx) {
                reps.extend(iter.by_ref().take(len));
            }
        }
    }
    results
}

/// Scans multiple targets concurrently up to `target_concurrency`, sharing one `ProbeEngine`,
/// invoking `on_report` as each report completes without retaining all reports in memory.
pub async fn run_fleet_scan_streaming<F>(
    targets: &[ScanTarget],
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
    ip_sel: &IpSelection,
    target_concurrency: usize,
    on_report: F,
) -> Vec<(usize, Result<(), ScanError>)>
where
    F: FnMut(&ScanReport),
{
    let (results, _alerts) = run_fleet_scan_streaming_with_drown(
        targets,
        options,
        probe_cfg,
        ip_sel,
        target_concurrency,
        Arc::new(Vec::new()),
        on_report,
    )
    .await;
    results
}

/// Streaming fleet scan with custom `--add-ca` roots and lightweight (~100 B/host)
/// cross-host DROWN RSA key-reuse tracking (never retains full `ScanReport`s in RAM).
pub async fn run_fleet_scan_streaming_with_drown<F>(
    targets: &[ScanTarget],
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
    ip_sel: &IpSelection,
    target_concurrency: usize,
    extra_roots: Arc<Vec<TrustAnchor<'static>>>,
    on_report: F,
) -> (Vec<(usize, Result<(), ScanError>)>, Vec<CrossHostDrownAlert>)
where
    F: FnMut(&ScanReport),
{
    let (results, alerts, _dropped) = run_fleet_scan_streaming_with_events(
        targets,
        options,
        probe_cfg,
        ip_sel,
        target_concurrency,
        extra_roots,
        None,
        on_report,
    )
    .await;
    (results, alerts)
}

/// Streaming fleet scan with optional non-blocking `ScanEvent` channel (zero allocation when `None`).
/// Returns `(per_target_results, cross_host_drown_alerts, dropped_events)`.
#[allow(clippy::too_many_arguments)]
pub async fn run_fleet_scan_streaming_with_events<F>(
    targets: &[ScanTarget],
    options: &ScanOptions,
    probe_cfg: &ProbeConfig,
    ip_sel: &IpSelection,
    target_concurrency: usize,
    extra_roots: Arc<Vec<TrustAnchor<'static>>>,
    event_tx: Option<tokio::sync::mpsc::Sender<ScanEvent>>,
    mut on_report: F,
) -> (
    Vec<(usize, Result<(), ScanError>)>,
    Vec<CrossHostDrownAlert>,
    u64,
)
where
    F: FnMut(&ScanReport),
{
    let fleet_started = Instant::now();
    let dropped_events = Arc::new(std::sync::atomic::AtomicU64::new(0));
    let engine = Arc::new(
        ProbeEngine::new_with_extras(
            probe_cfg.clone(),
            extra_roots,
            Arc::new(RevocationCache::new()),
        )
        .with_event_channel(event_tx, Arc::clone(&dropped_events)),
    );
    let total = targets.len();
    let limit = target_concurrency.max(1);
    let futs: Vec<_> = targets
        .iter()
        .cloned()
        .enumerate()
        .map(|(idx, target)| {
            let engine = Arc::clone(&engine);
            let options = options.clone();
            let ip_sel = ip_sel.clone();
            async move {
                engine.emit_event(ScanEvent::TargetStarted {
                    target: target.host.clone(),
                    port: target.port,
                    index: idx,
                    total,
                });
                let res = run_scan_multi_ip_with_engine(&engine, &target, &options, &ip_sel).await;
                (idx, res)
            }
        })
        .collect();
    let mut s = stream::iter(futs).buffer_unordered(limit);

    let mut results = Vec::with_capacity(total);
    let mut drown_entries: Vec<(String, String, bool)> = Vec::new();
    let mut targets_ok = 0usize;
    let mut targets_err = 0usize;
    while let Some((idx, res)) = s.next().await {
        match res {
            Ok(reports) => {
                targets_ok += 1;
                for rep in &reports {
                    if let Some(spki) = leaf_rsa_spki(rep) {
                        drown_entries.push((
                            format!("{}:{}", rep.target, rep.port),
                            spki.to_string(),
                            report_sslv2_offered(rep),
                        ));
                    }
                    if engine.has_event_tx() {
                        engine.emit_event(ScanEvent::TargetFinished {
                            target: rep.target.clone(),
                            port: rep.port,
                            report: Box::new(rep.clone()),
                        });
                    }
                    on_report(rep);
                }
                results.push((idx, Ok(())));
            }
            Err(e) => {
                targets_err += 1;
                results.push((idx, Err(e)));
            }
        }
    }
    results.sort_by_key(|(idx, _)| *idx);
    let alerts = compute_cross_host_drown_alerts(&drown_entries);
    if engine.has_event_tx() {
        for alert in &alerts {
            engine.emit_event(ScanEvent::CrossHostDrown(alert.clone()));
        }
    }
    let dropped = dropped_events.load(std::sync::atomic::Ordering::Relaxed);
    engine.emit_event(ScanEvent::FleetSummary {
        targets_total: total,
        targets_ok,
        targets_err,
        elapsed_ms: fleet_started.elapsed().as_millis() as u64,
        dropped_events: dropped,
    });
    (results, alerts, dropped)
}

pub async fn run_scan_with_engine(
    engine: &ProbeEngine,
    addrs: &[SocketAddr],
    target: &ScanTarget,
    options: &ScanOptions,
) -> Result<ScanReport, ScanError> {
    let primary_addr = *addrs
        .first()
        .ok_or_else(|| ScanError::NoAddresses(format!("{}:{}", target.host, target.port)))?;
    run_scan_with_engine_on_addr(engine, addrs, primary_addr, target, options).await
}

pub async fn run_scan_with_engine_on_addr(
    engine: &ProbeEngine,
    all_addrs: &[SocketAddr],
    scan_addr: SocketAddr,
    target: &ScanTarget,
    options: &ScanOptions,
) -> Result<ScanReport, ScanError> {
    let started = Instant::now();
    let resolved_ips: Vec<String> = all_addrs.iter().map(|a| a.ip().to_string()).collect();

    let need_vulns = options.vulnerabilities || options.opossum;
    let need_server_defaults = options.server_defaults || options.server_preference;
    let need_protocols = options.protocols
        || options.sslv2
        || options.ciphers
        || options.single_cipher.is_some()
        || options.pfs
        || need_server_defaults
        || options.certs
        || need_vulns;
    let need_ciphers = options.ciphers
        || options.single_cipher.is_some()
        || options.pfs
        || need_server_defaults
        || need_vulns;
    let need_pfs = options.pfs || need_vulns;

    if engine.config().debug_level >= 1 {
        eprintln!(
            "[debug] scanning {}:{} (ip={}) starttls={}",
            target.host,
            target.port,
            scan_addr.ip(),
            target.starttls
        );
    }

    let sec_t0 = Instant::now();
    let mut protocols_rep = if need_protocols {
        let rep = run_protocols_check_opts(engine, scan_addr, target, options.sslv2).await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "protocols",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    let offered_protocols: Vec<TlsVersion> = protocols_rep
        .as_ref()
        .map(|rep| {
            rep.protocols
                .iter()
                .filter(|p| p.offered)
                .map(|p| p.version)
                .collect()
        })
        .unwrap_or_default();

    let sec_t0 = Instant::now();
    let ciphers_rep = if need_ciphers {
        let rep = run_ciphers_check_with_options(
            engine,
            scan_addr,
            target,
            &offered_protocols,
            options.std_ciphers_only,
            options.single_cipher,
            options.show_each,
        )
        .await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "ciphers",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: !rep.incomplete,
            });
        }
        Some(rep)
    } else {
        None
    };

    let sec_t0 = Instant::now();
    let pfs_rep = if need_pfs {
        let accepted_slice = ciphers_rep
            .as_ref()
            .map(|c| c.accepted.as_slice())
            .unwrap_or(&[]);
        let rep = run_pfs_check(
            engine,
            scan_addr,
            target,
            &offered_protocols,
            accepted_slice,
        )
        .await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "pfs",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: !rep.incomplete,
            });
        }
        Some(rep)
    } else {
        None
    };

    let sec_t0 = Instant::now();
    let server_defaults_rep = if need_server_defaults {
        let pr = protocols_rep.as_ref().expect("protocols collected");
        let accepted_slice = ciphers_rep
            .as_ref()
            .map(|c| c.accepted.as_slice())
            .unwrap_or(&[]);
        let rep =
            run_server_defaults_check(engine, scan_addr, target, pr, accepted_slice).await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "server_defaults",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    // Only attempt HTTPS GET / on raw TLS targets (unless --assume-http explicitly overrides).
    let sec_t0 = Instant::now();
    let (mut http_rep, mut http_error) = if options.http_headers
        && (target.starttls == StartTlsProtocol::None || options.assume_http)
    {
        let out = match run_http_headers_check_with_options(
            engine,
            scan_addr,
            target,
            &options.breach_paths,
            &options.http_opts,
        )
        .await
        {
            Ok(rep) => (Some(rep), None),
            Err(e) => (None, Some(e.to_string())),
        };
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "http",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: out.0.is_some(),
            });
        }
        out
    } else {
        (None, None)
    };

    // Strictly opt-in --openssl legacy HTTPS fallback (never invoked unless explicitly passed).
    let openssl_bin = options
        .openssl_bin
        .as_deref()
        .or(engine.config().openssl_bin.as_deref());
    let mut openssl_chain_pem: Option<String> = None;
    if http_rep.is_none()
        && options.http_headers
        && (target.starttls == StartTlsProtocol::None || options.assume_http)
        && let Some(bin) = openssl_bin
    {
        if engine.config().debug_level >= 1 {
            eprintln!(
                "[debug] rustls HTTP check failed for {}:{}; invoking opt-in --openssl fallback {}",
                target.host,
                target.port,
                bin.display()
            );
        }
        match fetch_legacy_https_with_openssl(
            bin,
            target,
            &options.http_opts.user_agent,
            engine.config().read_timeout,
        )
        .await
        {
            Ok(res) => {
                openssl_chain_pem = res.leaf_chain_pem;
                if let Some(raw_hdrs) = res.raw_headers {
                    http_rep = Some(parse_http_headers(raw_hdrs.as_bytes()));
                    http_error = None;
                } else if let Some(note) = res.stderr_note {
                    http_error = Some(format!(
                        "{}; openssl fallback: {note}",
                        http_error.unwrap_or_default()
                    ));
                }
            }
            Err(e) => {
                http_error = Some(format!(
                    "{}; openssl fallback failed: {e}",
                    http_error.unwrap_or_default()
                ));
            }
        }
    }
    let _ = openssl_chain_pem;

    if let Some(pr) = protocols_rep.as_mut()
        && pr.alpn_negotiated.is_empty()
        && let Some(proto) = http_rep.as_ref().and_then(|h| h.alpn_protocol.as_deref())
    {
        pr.alpn_negotiated.push(proto.to_string());
    }

    let sec_t0 = Instant::now();
    let (certs_rep, certs_error) = if options.certs {
        let pr = protocols_rep.as_ref().expect("protocols collected");
        let wire_certs = if !pr.wire_certs_der.is_empty() {
            pr.wire_certs_der.as_slice()
        } else if let Some(h) = &http_rep
            && !h.peer_certs_der.is_empty()
        {
            h.peer_certs_der.as_slice()
        } else {
            &[][..]
        };
        let wire_ocsp = if pr.wire_ocsp_der.is_some() {
            pr.wire_ocsp_der.as_deref()
        } else if let Some(h) = &http_rep
            && !h.stapled_ocsp_der.is_empty()
        {
            Some(h.stapled_ocsp_der.as_slice())
        } else {
            None
        };
        let out = match run_certs_check_with_options(
            engine,
            scan_addr,
            target,
            wire_certs,
            wire_ocsp,
            options.phone_out,
        )
        .await
        {
            Ok(rep) if rep.chain_length > 0 => (Some(rep), None),
            Ok(rep) => (
                None,
                Some(
                    rep.trust_error
                        .unwrap_or_else(|| "no peer certificate chain received".to_string()),
                ),
            ),
            Err(e) => (None, Some(e.to_string())),
        };
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "certs",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: out.0.is_some(),
            });
        }
        out
    } else {
        (None, None)
    };

    let sec_t0 = Instant::now();
    let dns_rep = if options.nodns == NodnsMode::Normal
        && (options.dns_caa || options.dns_mx)
        && engine.config().proxy.is_none()
        && !is_non_public_host(&target.host)
    {
        let check_https_rr = options.dns_caa;
        let check_rdns = options.dns_caa;
        let rep = run_dns_checks_with_ip(
            &target.host,
            Some(scan_addr.ip()),
            options.dns_caa,
            options.dns_mx,
            check_https_rr,
            check_rdns,
        )
        .await;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "dns",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    let sec_t0 = Instant::now();
    let vulns_rep = if need_vulns {
        let pr = protocols_rep.as_ref().expect("protocols collected");
        let cr = ciphers_rep.as_ref().expect("ciphers collected");
        let pfs_r = pfs_rep.as_ref().expect("pfs collected");
        let rep = run_vulns_check_with_options(
            engine,
            scan_addr,
            target,
            pr,
            &CiphersReportView {
                accepted: &cr.accepted,
                incomplete: cr.incomplete,
            },
            pfs_r,
            http_rep.as_ref(),
            server_defaults_rep.as_ref(),
            options.opossum,
            options.ids_friendly,
        )
        .await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "vulns",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    let sec_t0 = Instant::now();
    let client_sims = if options.client_simulations {
        let rep =
            run_client_simulations_mode(engine, scan_addr, target, options.all_client_sims)
                .await?;
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "client_sim",
                elapsed_ms: sec_t0.elapsed().as_millis() as u64,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    let rating_rep = if options.rating {
        let rep = compute_grade_with_errors(
            protocols_rep.as_ref(),
            ciphers_rep.as_ref(),
            pfs_rep.as_ref(),
            certs_rep.as_ref(),
            vulns_rep.as_deref(),
            http_rep.as_ref(),
            certs_error.as_deref(),
            http_error.as_deref(),
        );
        if engine.has_event_tx() {
            engine.emit_event(ScanEvent::SectionComplete {
                target: target.host.clone(),
                port: target.port,
                section: "rating",
                elapsed_ms: 0,
                ok: true,
            });
        }
        Some(rep)
    } else {
        None
    };

    let elapsed_ms = started.elapsed().as_millis() as u64;
    if engine.config().debug_level >= 1 {
        eprintln!(
            "[debug] finished {}:{} in {}ms",
            target.host, target.port, elapsed_ms
        );
    }

    let mut report = ScanReport {
        target: target.host.clone(),
        port: target.port,
        scanned_ip: scan_addr.ip().to_string(),
        resolved_ips,
        starttls: target.starttls.as_str().to_string(),
        scan_duration_ms: elapsed_ms,
        protocols: if options.protocols || options.sslv2 || need_vulns {
            protocols_rep
        } else {
            None
        },
        ciphers: if options.ciphers || options.single_cipher.is_some() {
            ciphers_rep
        } else {
            None
        },
        pfs: if options.pfs { pfs_rep } else { None },
        server_defaults: if need_server_defaults {
            server_defaults_rep
        } else {
            None
        },
        certs: certs_rep,
        certs_error,
        http_headers: http_rep,
        http_error,
        dns: dns_rep,
        vulnerabilities: vulns_rep,
        client_simulations: client_sims,
        rating: rating_rep,
        findings: Vec::new(),
    };
    report.build_findings();
    Ok(report)
}

fn is_non_public_host(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || !lower.contains('.')
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".internal")
        || lower.ends_with(".local")
        || lower.ends_with(".test")
        || lower.ends_with(".invalid")
        || lower.ends_with(".example")
        || lower.ends_with(".home.arpa")
        || lower.parse::<std::net::IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::future::BoxFuture;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::Duration;
    use tls_wire::tlv::{
        EXT_ALPN, EXT_ENCRYPT_THEN_MAC, EXT_EXTENDED_MASTER_SECRET, EXT_KEY_SHARE,
        EXT_RENEGOTIATION_INFO, EXT_SESSION_TICKET, EXT_STATUS_REQUEST, EXT_SUPPORTED_GROUPS,
        EXT_SUPPORTED_VERSIONS,
    };
    use tls_wire::{TLS_FALLBACK_SCSV, TlvIter, extract_client_hello_extensions, scan_records};
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio_rustls::TlsAcceptor;

    fn parse_client_hello_offer(
        rec: &[u8],
    ) -> (u16, Vec<u8>, Vec<u16>, Vec<u16>, Vec<u16>, Vec<String>, bool, bool, bool, bool) {
        let legacy_ver = u16::from_be_bytes([rec[9], rec[10]]);
        let mut pos = 43;
        let sid_len = rec[pos] as usize;
        pos += 1;
        let sid = rec[pos..pos + sid_len].to_vec();
        pos += sid_len;
        let cs_len = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
        pos += 2;
        let mut suites = Vec::new();
        for chunk in rec[pos..pos + cs_len].chunks_exact(2) {
            suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        let exts = extract_client_hello_extensions(rec).unwrap_or(&[]);
        let mut versions = Vec::new();
        let mut groups = Vec::new();
        let mut alpn = Vec::new();
        let mut has_reneg = false;
        let mut has_etm = false;
        let mut has_ems = false;
        let mut has_ticket = false;
        for item in TlvIter::new(exts).flatten() {
            match item.ext_type {
                EXT_SUPPORTED_VERSIONS if !item.payload.is_empty() => {
                    let list_len = item.payload[0] as usize;
                    for c in item.payload[1..(1 + list_len).min(item.payload.len())].chunks_exact(2)
                    {
                        versions.push(u16::from_be_bytes([c[0], c[1]]));
                    }
                }
                EXT_SUPPORTED_GROUPS if item.payload.len() >= 2 => {
                    let list_len = u16::from_be_bytes([item.payload[0], item.payload[1]]) as usize;
                    for c in item.payload[2..(2 + list_len).min(item.payload.len())].chunks_exact(2)
                    {
                        groups.push(u16::from_be_bytes([c[0], c[1]]));
                    }
                }
                EXT_ALPN if item.payload.len() >= 2 => {
                    let mut p = 2;
                    while p < item.payload.len() {
                        let l = item.payload[p] as usize;
                        p += 1;
                        if p + l <= item.payload.len() {
                            if let Ok(s) = std::str::from_utf8(&item.payload[p..p + l]) {
                                alpn.push(s.to_string());
                            }
                            p += l;
                        } else {
                            break;
                        }
                    }
                }
                EXT_RENEGOTIATION_INFO => has_reneg = true,
                EXT_ENCRYPT_THEN_MAC => has_etm = true,
                EXT_EXTENDED_MASTER_SECRET => has_ems = true,
                EXT_SESSION_TICKET => has_ticket = true,
                _ => {}
            }
        }
        let _ = EXT_STATUS_REQUEST;
        (
            legacy_ver, sid, suites, versions, groups, alpn, has_reneg, has_etm, has_ems,
            has_ticket,
        )
    }

    fn build_record(ct: u8, ver: u16, frag: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + frag.len());
        out.push(ct);
        out.extend_from_slice(&ver.to_be_bytes());
        out.extend_from_slice(&(frag.len() as u16).to_be_bytes());
        out.extend_from_slice(frag);
        out
    }

    fn wrap_hs(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut hs = Vec::with_capacity(4 + len);
        hs.push(hs_type);
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(body);
        hs
    }

    #[derive(Clone, Copy)]
    enum MockPolicy {
        Hardened,
        WeakLegacy,
        VulnerableActive,
    }

    async fn serve_mock_connection<S>(mut sock: S, smtp_starttls: bool, policy: MockPolicy)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if smtp_starttls {
            let _ = sock.write_all(b"220 mock.example ESMTP\r\n").await;
            let mut reader = BufReader::new(&mut sock);
            let mut line = String::new();
            let _ = reader.read_line(&mut line).await;
            let _ = reader
                .get_mut()
                .write_all(b"250-mock.example\r\n250 STARTTLS\r\n")
                .await;
            line.clear();
            let _ = reader.read_line(&mut line).await;
            let _ = reader.get_mut().write_all(b"220 Ready to start TLS\r\n").await;
        }

        let mut buf = vec![0u8; 4096];
        let Ok(n) = sock.read(&mut buf).await else {
            return;
        };
        if n == 0 {
            return;
        }

        // Handle SSLv2 CLIENT-HELLO for VulnerableActive
        if (buf[0] & 0x80) != 0 && n > 4 && buf[2] == 0x01 && buf[3] == 0x00 && buf[4] == 0x02 {
            if matches!(policy, MockPolicy::VulnerableActive) {
                let mut body = vec![0x04, 0x00, 0x01, 0x00, 0x02];
                body.extend_from_slice(&0u16.to_be_bytes());
                body.extend_from_slice(&3u16.to_be_bytes());
                body.extend_from_slice(&4u16.to_be_bytes());
                body.extend_from_slice(&[0x01, 0x00, 0x80, 1, 2, 3, 4]);
                let mut rec = (0x8000u16 | body.len() as u16).to_be_bytes().to_vec();
                rec.extend_from_slice(&body);
                let _ = sock.write_all(&rec).await;
            }
            return;
        }

        let scanned = scan_records(&buf[..n]);
        if scanned.records.is_empty() {
            return;
        }
        let (legacy_ver, sid, suites, versions, groups, alpn, has_reneg, has_etm, has_ems, has_ticket) =
            parse_client_hello_offer(&buf[..n]);

        match policy {
            MockPolicy::Hardened => {
                if suites.contains(&TLS_FALLBACK_SCSV) && !versions.contains(&0x0304) {
                    let alert = build_record(0x15, 0x0303, &[0x02, 86]);
                    let _ = sock.write_all(&alert).await;
                    return;
                }

                let target_ver = if versions.contains(&0x0304) {
                    0x0304
                } else if legacy_ver >= 0x0303 && versions.is_empty() {
                    0x0303
                } else {
                    let alert = build_record(0x15, 0x0303, &[0x02, 70]);
                    let _ = sock.write_all(&alert).await;
                    return;
                };

                let allowed_13 = [0x1302u16, 0x1301];
                let allowed_12 = [0xc030u16, 0xc02f];
                let pool = if target_ver == 0x0304 {
                    &allowed_13[..]
                } else {
                    &allowed_12[..]
                };
                let chosen_cipher = pool.iter().copied().find(|c| suites.contains(c));
                let Some(cipher) = chosen_cipher else {
                    let alert = build_record(0x15, 0x0303, &[0x02, 40]);
                    let _ = sock.write_all(&alert).await;
                    return;
                };

                let allowed_groups = [0x001du16, 0x0017];
                let chosen_group = allowed_groups.iter().copied().find(|g| groups.contains(g));

                if target_ver == 0x0304 {
                    let Some(gid) = chosen_group else {
                        let alert = build_record(0x15, 0x0303, &[0x02, 40]);
                        let _ = sock.write_all(&alert).await;
                        return;
                    };
                    let mut exts = Vec::new();
                    exts.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
                    exts.extend_from_slice(&2u16.to_be_bytes());
                    exts.extend_from_slice(&0x0304u16.to_be_bytes());
                    exts.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
                    exts.extend_from_slice(&6u16.to_be_bytes());
                    exts.extend_from_slice(&gid.to_be_bytes());
                    exts.extend_from_slice(&2u16.to_be_bytes());
                    exts.extend_from_slice(&[0xaa, 0xbb]);
                    if let Some(proto) = alpn.iter().find(|p| *p == "h2") {
                        let pb = proto.as_bytes();
                        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
                        exts.extend_from_slice(&((pb.len() + 3) as u16).to_be_bytes());
                        exts.extend_from_slice(&((pb.len() + 1) as u16).to_be_bytes());
                        exts.push(pb.len() as u8);
                        exts.extend_from_slice(pb);
                    }

                    let mut sh = Vec::new();
                    sh.extend_from_slice(&0x0303u16.to_be_bytes());
                    sh.extend_from_slice(&[0x22; 32]);
                    sh.push(0);
                    sh.extend_from_slice(&cipher.to_be_bytes());
                    sh.push(0);
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);

                    let mut wire = build_record(0x16, 0x0303, &wrap_hs(0x02, &sh));
                    wire.extend_from_slice(&build_record(0x17, 0x0303, &[0x99; 24]));
                    let _ = sock.write_all(&wire).await;
                } else {
                    let gid = chosen_group.unwrap_or(0x0017);
                    let mut exts = Vec::new();
                    if has_reneg {
                        exts.extend_from_slice(&EXT_RENEGOTIATION_INFO.to_be_bytes());
                        exts.extend_from_slice(&1u16.to_be_bytes());
                        exts.push(0);
                    }
                    if has_etm {
                        exts.extend_from_slice(&EXT_ENCRYPT_THEN_MAC.to_be_bytes());
                        exts.extend_from_slice(&0u16.to_be_bytes());
                    }
                    if has_ems {
                        exts.extend_from_slice(&EXT_EXTENDED_MASTER_SECRET.to_be_bytes());
                        exts.extend_from_slice(&0u16.to_be_bytes());
                    }
                    if has_ticket {
                        exts.extend_from_slice(&EXT_SESSION_TICKET.to_be_bytes());
                        exts.extend_from_slice(&0u16.to_be_bytes());
                    }
                    if let Some(proto) = alpn.iter().find(|p| *p == "h2") {
                        let pb = proto.as_bytes();
                        exts.extend_from_slice(&EXT_ALPN.to_be_bytes());
                        exts.extend_from_slice(&((pb.len() + 3) as u16).to_be_bytes());
                        exts.extend_from_slice(&((pb.len() + 1) as u16).to_be_bytes());
                        exts.push(pb.len() as u8);
                        exts.extend_from_slice(pb);
                    }
                    let mut sh = Vec::new();
                    sh.extend_from_slice(&0x0303u16.to_be_bytes());
                    sh.extend_from_slice(&[0x33; 32]);
                    sh.push(sid.len().min(32) as u8);
                    sh.extend_from_slice(&sid[..sid.len().min(32)]);
                    sh.extend_from_slice(&cipher.to_be_bytes());
                    sh.push(0);
                    if !exts.is_empty() {
                        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                        sh.extend_from_slice(&exts);
                    }

                    let mut ske = vec![0x03];
                    ske.extend_from_slice(&gid.to_be_bytes());
                    ske.push(1);
                    ske.push(0x04);

                    let mut wire = build_record(0x16, 0x0303, &wrap_hs(0x02, &sh));
                    wire.extend_from_slice(&build_record(0x16, 0x0303, &wrap_hs(0x0c, &ske)));
                    wire.extend_from_slice(&build_record(0x16, 0x0303, &wrap_hs(0x0e, &[])));
                    let _ = sock.write_all(&wire).await;
                }
            }
            MockPolicy::WeakLegacy => {
                let ver = if legacy_ver == 0x0300 { 0x0300 } else { 0x0303 };
                let allowed = [0x000au16, 0x0005, 0x002f]; // 3DES, RC4, AES128-SHA
                let Some(cipher) = suites.iter().copied().find(|c| allowed.contains(c)) else {
                    let alert = build_record(0x15, ver, &[0x02, 40]);
                    let _ = sock.write_all(&alert).await;
                    return;
                };
                let mut sh = Vec::new();
                sh.extend_from_slice(&ver.to_be_bytes());
                sh.extend_from_slice(&[0x44; 32]);
                sh.push(0);
                sh.extend_from_slice(&cipher.to_be_bytes());
                sh.push(0);

                let mut wire = build_record(0x16, ver, &wrap_hs(0x02, &sh));
                wire.extend_from_slice(&build_record(0x16, ver, &wrap_hs(0x0e, &[])));
                let _ = sock.write_all(&wire).await;
            }
            MockPolicy::VulnerableActive => {
                // Intentionally exhibits Ticketbleed (offers SessionTicket and echoes mismatched 16B
                // session_id when 32B offered), silent early-CCS timeout (must report inconclusive,
                // not false vulnerable), and client renegotiation (answers 2nd ClientHello).
                let cipher = suites.first().copied().unwrap_or(0x002f);
                let mut exts = Vec::new();
                if has_ticket {
                    exts.extend_from_slice(&EXT_SESSION_TICKET.to_be_bytes());
                    exts.extend_from_slice(&0u16.to_be_bytes());
                }
                let mut sh = Vec::new();
                sh.extend_from_slice(&0x0303u16.to_be_bytes());
                sh.extend_from_slice(&[0x55; 32]);
                if has_ticket && sid.len() == 32 {
                    sh.push(16);
                    sh.extend_from_slice(&[0xaa; 16]);
                } else {
                    sh.push(0);
                }
                sh.extend_from_slice(&cipher.to_be_bytes());
                sh.push(0);
                if !exts.is_empty() {
                    sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                    sh.extend_from_slice(&exts);
                }

                let mut wire = build_record(0x16, 0x0303, &wrap_hs(0x02, &sh));
                wire.extend_from_slice(&build_record(0x16, 0x0303, &wrap_hs(0x0e, &[])));
                let _ = sock.write_all(&wire).await;

                let mut buf2 = vec![0u8; 2048];
                if let Ok(n2) = sock.read(&mut buf2).await
                    && n2 > 0
                {
                    if buf2[0] == 0x14 {
                        // Early CCS silently stalls past 1000ms wait (inconclusive, not false F)
                        tokio::time::sleep(Duration::from_millis(1100)).await;
                    } else if buf2[0] == 0x16 && n2 > 5 && buf2[5] == 0x01 {
                        // Accepts client-initiated renegotiation
                        let _ = sock.write_all(&wire).await;
                    }
                }
            }
        }
    }

    struct DuplexMockConnector {
        smtp_starttls: bool,
        policy: MockPolicy,
    }

    impl TransportConnector for DuplexMockConnector {
        fn connect(
            &self,
            _addr: SocketAddr,
            _connect_timeout: Duration,
        ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
            let smtp = self.smtp_starttls;
            let policy = self.policy;
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(32 * 1024);
                tokio::spawn(async move {
                    serve_mock_connection(server_io, smtp, policy).await;
                });
                Ok(Box::new(client_io) as BoxedTransport)
            })
        }
    }

    #[tokio::test]
    async fn full_scan_against_mock_tls_server() {
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(DuplexMockConnector {
                smtp_starttls: false,
                policy: MockPolicy::Hardened,
            }),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let target = ScanTarget::parse("mock.internal:443").unwrap();

        let report = run_scan_with_engine(&engine, &[addr], &target, &ScanOptions::all())
            .await
            .expect("scan succeeds");

        let protos = report.protocols.as_ref().unwrap();
        assert!(
            protos
                .protocols
                .iter()
                .any(|p| p.version == TlsVersion::Tls13 && p.offered)
        );
        assert!(
            protos
                .protocols
                .iter()
                .any(|p| p.version == TlsVersion::Tls12 && p.offered)
        );
        assert!(
            !protos
                .protocols
                .iter()
                .any(|p| p.version == TlsVersion::SslV3 && p.offered)
        );
        assert_eq!(protos.alpn_negotiated, vec!["h2"]);
        assert_eq!(protos.fallback_scsv_supported, Some(true));

        let ciphers = report.ciphers.as_ref().unwrap();
        assert_eq!(ciphers.server_cipher_order, Some(true));
        assert_eq!(
            ciphers.preferred_cipher.as_deref(),
            Some("TLS_AES_256_GCM_SHA384")
        );

        let pfs = report.pfs.as_ref().unwrap();
        assert!(pfs.pfs_offered);
        assert!(pfs.supported_groups.iter().any(|g| g.group_name == "x25519"));
        assert!(
            pfs.supported_groups
                .iter()
                .any(|g| g.group_name == "secp256r1")
        );

        let sd = report.server_defaults.as_ref().unwrap();
        assert!(sd.extended_master_secret);
        assert!(sd.encrypt_then_mac);
        assert!(sd.session_ticket_supported);

        let vulns = report.vulnerabilities.as_ref().unwrap();
        assert!(vulns.iter().all(|v| !v.vulnerable));

        let sims = report.client_simulations.as_ref().unwrap();
        assert!(
            sims.iter()
                .any(|s| s.client == "Edge 101/Chrome 101 Win 10 21H2" && s.handshake_ok)
        );
        assert!(
            sims.iter()
                .any(|s| s.client == "IE 11 Win 7" && !s.handshake_ok)
        );

        assert_eq!(report.rating.as_ref().unwrap().grade, "A");
        assert!(!report.to_csv().is_empty());
        assert!(report.to_html().contains("TLS_AES_256_GCM_SHA384") || report.to_html().contains("overall_rating"));
        assert!(
            report
                .to_json_pretty()
                .unwrap()
                .contains("TLS_AES_256_GCM_SHA384")
        );
    }

    #[tokio::test]
    async fn detects_weak_sslv3_3des_rc4_lucky13_and_missing_scsv() {
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(DuplexMockConnector {
                smtp_starttls: false,
                policy: MockPolicy::WeakLegacy,
            }),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let target = ScanTarget::parse("legacy.internal:443").unwrap();

        let report = run_scan_with_engine(&engine, &[addr], &target, &ScanOptions::all())
            .await
            .expect("scan succeeds");

        let vulns = report.vulnerabilities.as_ref().unwrap();
        let is_vuln = |id: &str| vulns.iter().any(|v| v.id == id && v.vulnerable);
        assert!(is_vuln("poodle_sslv3"));
        assert!(is_vuln("rc4"));
        assert!(is_vuln("sweet32"));
        assert!(is_vuln("lucky13"));
        assert!(is_vuln("fallback_scsv"));
        assert!(is_vuln("secure_renego"));
        assert_eq!(report.rating.as_ref().unwrap().grade, "F");
    }

    #[tokio::test]
    async fn detects_sslv2_ccs_injection_ticketbleed_and_client_renego() {
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(DuplexMockConnector {
                smtp_starttls: false,
                policy: MockPolicy::VulnerableActive,
            }),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let target = ScanTarget::parse("vuln.internal:443").unwrap();

        let report = run_scan_with_engine(&engine, &[addr], &target, &ScanOptions::all())
            .await
            .expect("scan succeeds");

        let vulns = report.vulnerabilities.as_ref().unwrap();
        let is_vuln = |id: &str| vulns.iter().any(|v| v.id == id && v.vulnerable);
        assert!(is_vuln("drown_sslv2"));
        let ccs = vulns.iter().find(|v| v.id == "ccs_injection").unwrap();
        assert!(!ccs.vulnerable && ccs.detail.contains("Inconclusive"));
        assert!(is_vuln("ticketbleed"));
        assert!(is_vuln("client_renego"));
    }

    #[tokio::test]
    async fn starttls_smtp_scan_succeeds() {
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(DuplexMockConnector {
                smtp_starttls: true,
                policy: MockPolicy::Hardened,
            }),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 25);
        let target = ScanTarget::parse("mail.internal:25")
            .unwrap()
            .with_starttls(StartTlsProtocol::Smtp);

        let opts = ScanOptions {
            protocols: true,
            ..ScanOptions::none()
        };
        let report = run_scan_with_engine(&engine, &[addr], &target, &opts)
            .await
            .expect("SMTP STARTTLS scan succeeds");
        assert_eq!(report.starttls, "smtp");
        assert!(
            report
                .protocols
                .unwrap()
                .protocols
                .iter()
                .any(|p| p.version == TlsVersion::Tls13 && p.offered)
        );
    }

    struct RustlsHttpMockConnector {
        acceptor: TlsAcceptor,
    }

    impl TransportConnector for RustlsHttpMockConnector {
        fn connect(
            &self,
            _addr: SocketAddr,
            _connect_timeout: Duration,
        ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
            let acceptor = self.acceptor.clone();
            Box::pin(async move {
                let (client_io, server_io) = tokio::io::duplex(32 * 1024);
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(server_io).await {
                        let mut req = [0u8; 1024];
                        let _ = tls.read(&mut req).await;
                        let resp = b"HTTP/1.1 200 OK\r\n\
Server: mock-tls\r\n\
Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n\
Content-Security-Policy: default-src 'self'\r\n\
Content-Encoding: gzip\r\n\
Connection: close\r\n\r\nok";
                        let _ = tls.write_all(resp).await;
                        let _ = tls.shutdown().await;
                    }
                });
                Ok(Box::new(client_io) as BoxedTransport)
            })
        }
    }

    #[tokio::test]
    async fn rustls_https_check_captures_x509_cert_and_http_headers() {
        let mut params = CertificateParams::new(vec!["api.internal".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "api.internal");
        let kp = KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der()));

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();

        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(RustlsHttpMockConnector {
                acceptor: TlsAcceptor::from(Arc::new(srv_cfg)),
            }),
        );
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let target = ScanTarget::parse("api.internal:443").unwrap();

        let opts = ScanOptions {
            protocols: true,
            certs: true,
            http_headers: true,
            vulnerabilities: true,
            rating: true,
            ..ScanOptions::none()
        };
        let rep = run_scan_with_engine(&engine, &[addr], &target, &opts)
            .await
            .expect("scan succeeds");

        let certs = rep.certs.as_ref().expect("certs extracted from rustls handshake");
        assert_eq!(certs.chain_length, 1);
        assert!(certs.hostname_matched);
        assert!(!certs.trust_verified); // self-signed

        let http = rep.http_headers.as_ref().expect("http headers captured");
        assert_eq!(http.status_code, Some(200));
        assert!(http.hsts.present);
        assert!(http.breach_possible);
        assert_eq!(rep.rating.as_ref().unwrap().grade, "T");

        let vulns = rep.vulnerabilities.as_ref().unwrap();
        assert!(vulns.iter().any(|v| v.id == "breach" && v.vulnerable));
    }

    #[tokio::test]
    async fn detects_robot_oracle_and_std_cipher_mode_works() {
        struct RobotMockConnector;
        impl TransportConnector for RobotMockConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, server_io) = tokio::io::duplex(32 * 1024);
                    tokio::spawn(async move {
                        let mut s = server_io;
                        let mut buf = vec![0u8; 4096];
                        let Ok(n) = s.read(&mut buf).await else { return };
                        if n == 0 || buf[0] != 0x16 {
                            return;
                        }
                        let (_, _, suites, versions, _, _, _, _, _, _) =
                            parse_client_hello_offer(&buf[..n]);
                        if versions.contains(&0x0304) || !suites.contains(&0x002f) {
                            let _ = s.write_all(&build_record(0x15, 0x0303, &[0x02, 40])).await;
                            return;
                        }
                        let mut sh = Vec::new();
                        sh.extend_from_slice(&0x0303u16.to_be_bytes());
                        sh.extend_from_slice(&[0x66; 32]);
                        sh.push(0);
                        sh.extend_from_slice(&0x002fu16.to_be_bytes());
                        sh.push(0);
                        let mut wire = build_record(0x16, 0x0303, &wrap_hs(0x02, &sh));
                        wire.extend_from_slice(&build_record(0x16, 0x0303, &wrap_hs(0x0e, &[])));
                        let _ = s.write_all(&wire).await;

                        let mut buf2 = vec![0u8; 2048];
                        if let Ok(n2) = s.read(&mut buf2).await
                            && n2 > 12
                            && buf2[0] == 0x16
                            && buf2[5] == 0x10
                        {
                            // Distinct alert between 0x00,0x00 vs 0x00,0x02 PKCS#1 prefix
                            if buf2[12] == 0x02 {
                                let _ = s.write_all(&build_record(0x15, 0x0303, &[0x02, 20])).await;
                            } else {
                                let _ = s.write_all(&build_record(0x15, 0x0303, &[0x02, 47])).await;
                            }
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine = ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(RobotMockConnector));
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        let target = ScanTarget::parse("robot.internal:443").unwrap();
        let opts = ScanOptions {
            protocols: true,
            ciphers: true,
            std_ciphers_only: true,
            pfs: true,
            vulnerabilities: true,
            ..ScanOptions::none()
        };
        let rep = run_scan_with_engine(&engine, &[addr], &target, &opts)
            .await
            .expect("scan succeeds");

        assert!(rep.ciphers.as_ref().unwrap().accepted.iter().any(|c| c.id_hex == "0x002f"));
        let vulns = rep.vulnerabilities.as_ref().unwrap();
        assert!(vulns.iter().any(|v| v.id == "robot" && v.vulnerable));
    }

    #[tokio::test]
    async fn run_fleet_scan_streaming_emits_reports_incrementally() {
        async fn spawn_tls12_listener() -> SocketAddr {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                loop {
                    let Ok((sock, _)) = listener.accept().await else {
                        break;
                    };
                    tokio::spawn(async move {
                        serve_mock_connection(sock, false, MockPolicy::Hardened).await;
                    });
                }
            });
            addr
        }

        let a1 = spawn_tls12_listener().await;
        let a2 = spawn_tls12_listener().await;
        let targets = vec![
            ScanTarget::parse(&format!("{}:{}", a1.ip(), a1.port())).unwrap(),
            ScanTarget::parse(&format!("{}:{}", a2.ip(), a2.port())).unwrap(),
        ];
        let opts = ScanOptions {
            protocols: true,
            ..ScanOptions::none()
        };
        let mut streamed_ports = Vec::new();
        let outcomes = run_fleet_scan_streaming(
            &targets,
            &opts,
            &ProbeConfig::default(),
            &IpSelection::One,
            2,
            |rep| streamed_ports.push(rep.port),
        )
        .await;
        assert_eq!(outcomes.len(), 2);
        assert!(outcomes.iter().all(|(_, r)| r.is_ok()));
        streamed_ports.sort();
        let mut expected = vec![a1.port(), a2.port()];
        expected.sort();
        assert_eq!(streamed_ports, expected);
    }

    #[test]
    fn cross_host_drown_post_pass_flags_shared_rsa_key_and_caps_grade_f() {
        use checks::certs::{CertInfo, CertsReport};
        use checks::ciphers::{AcceptedCipher, CiphersReport};
        use checks::pfs::PfsReport;
        use checks::protocols::{ProtocolResult, ProtocolsReport};
        use tls_wire::{CipherCategory, KeyExchange};

        fn make_rep(host: &str, sslv2: bool, spki: &str) -> ScanReport {
            let protocols = ProtocolsReport {
                protocols: vec![
                    ProtocolResult {
                        version: TlsVersion::SslV2,
                        offered: sslv2,
                        negotiated_cipher: sslv2.then(|| "SSL2_RC4_128_WITH_MD5".into()),
                        alert: None,
                        rtt_ms: Some(1.0),
                        timed_out: false,
                        probe_error: None,
                    },
                    ProtocolResult {
                        version: TlsVersion::Tls12,
                        offered: true,
                        negotiated_cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
                        alert: None,
                        rtt_ms: Some(1.0),
                        timed_out: false,
                        probe_error: None,
                    },
                ],
                alpn_negotiated: vec!["h2".into()],
                fallback_scsv_supported: Some(true),
                downgrade_sentinel: None,
                wire_certs_der: Vec::new(),
                wire_ocsp_der: None,
                ocsp_ext_offered: false,
                encrypt_then_mac_supported: true,
            };
            let ciphers = CiphersReport {
                accepted: vec![AcceptedCipher {
                    protocol: TlsVersion::Tls12,
                    id_hex: "0xc02f".into(),
                    iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                    openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".into(),
                    category: CipherCategory::High,
                    key_exchange: KeyExchange::Ecdhe,
                    cipher_bits: 128,
                    is_aead: true,
                    is_cbc: false,
                    is_rc4: false,
                    is_3des: false,
                }],
                server_cipher_order: Some(true),
                preferred_cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
                incomplete: false,
                probe_errors: 0,
                rejected: Vec::new(),
            };
            let pfs = PfsReport {
                pfs_offered: true,
                supported_groups: Vec::new(),
                dhe_min_bits: None,
                dhe_common_prime: None,
                incomplete: false,
                probe_errors: 0,
            };
            let certs = CertsReport {
                chain_length: 1,
                certs: vec![CertInfo {
                    position: "leaf".into(),
                    subject: format!("CN={host}"),
                    subject_cn: Some(host.into()),
                    issuer: "CN=CA".into(),
                    issuer_cn: Some("CA".into()),
                    serial_hex: "01".into(),
                    sha256_fingerprint: "00".into(),
                    spki_sha256: Some(spki.into()),
                    sans: vec![host.into()],
                    key_algorithm: "RSA".into(),
                    key_bits: 2048,
                    weak_key: false,
                    signature_algorithm: "sha256WithRSAEncryption".into(),
                    weak_signature: false,
                    not_before: "2025-01-01".into(),
                    not_after: "2027-01-01".into(),
                    days_remaining: 365,
                    expired: false,
                    not_yet_valid: false,
                    is_ca: false,
                    ocsp_must_staple: false,
                    embedded_sct_count: 0,
                    ocsp_urls: Vec::new(),
                    crl_urls: Vec::new(),
                    ca_issuers_urls: Vec::new(),
                }],
                hostname_matched: true,
                trust_verified: true,
                trust_error: None,
                weak_leaf_key: false,
                weak_signature_in_chain: false,
                expired_or_not_yet_valid: false,
                ocsp_stapling_offered: false,
                ocsp_stapling_response_bytes: None,
                ocsp_status: None,
                store_trust: Vec::new(),
                live_ocsp_status: None,
                live_crl_status: None,
                revocation_errors: Vec::new(),
            };
            let mut rep = ScanReport {
                target: host.into(),
                port: 443,
                scanned_ip: "127.0.0.1".into(),
                resolved_ips: vec!["127.0.0.1".into()],
                starttls: "none".into(),
                scan_duration_ms: 10,
                protocols: Some(protocols),
                ciphers: Some(ciphers),
                pfs: Some(pfs),
                server_defaults: None,
                certs: Some(certs),
                certs_error: None,
                http_headers: None,
                http_error: None,
                dns: None,
                vulnerabilities: Some(Vec::new()),
                client_simulations: None,
                rating: None,
                findings: Vec::new(),
            };
            rep.rating = Some(compute_grade_with_errors(
                rep.protocols.as_ref(),
                rep.ciphers.as_ref(),
                rep.pfs.as_ref(),
                rep.certs.as_ref(),
                rep.vulnerabilities.as_deref(),
                None,
                None,
                None,
            ));
            rep.build_findings();
            rep
        }

        let mut reports = vec![
            make_rep("sslv2.example", true, "aaaa"),
            make_rep("modern-shared.example", false, "aaaa"),
            make_rep("modern-unique.example", false, "bbbb"),
        ];
        let alerts = apply_cross_host_drown_post_pass(&mut reports);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].target, "modern-shared.example:443");
        assert_eq!(alerts[0].sslv2_hosts, vec!["sslv2.example:443"]);

        assert!(
            !reports[0]
                .vulnerabilities
                .as_ref()
                .unwrap()
                .iter()
                .any(|v| v.id == "drown_cross_host")
        );
        let shared = reports[1]
            .vulnerabilities
            .as_ref()
            .unwrap()
            .iter()
            .find(|v| v.id == "drown_cross_host")
            .expect("modern-shared flagged");
        assert!(shared.vulnerable && !shared.inconclusive);
        assert!(shared.detail.contains("sslv2.example:443"));
        assert_eq!(reports[1].rating.as_ref().unwrap().grade, "F");

        assert!(
            !reports[2]
                .vulnerabilities
                .as_ref()
                .unwrap()
                .iter()
                .any(|v| v.id == "drown_cross_host")
        );
        assert_ne!(reports[2].rating.as_ref().unwrap().grade, "F");
    }
}
