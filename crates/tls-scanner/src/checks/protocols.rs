use crate::engine::{ProbeEngine, ProbeOutcome, ScanError};
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tls_wire::{
    AlertDescription, AlertLevel, ClientHelloBuilder, DowngradeSentinel, TLS_FALLBACK_SCSV,
    TlsVersion, build_sslv2_client_hello, lookup_sslv2_cipher,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolResult {
    pub version: TlsVersion,
    pub offered: bool,
    pub negotiated_cipher: Option<String>,
    pub alert: Option<String>,
    pub rtt_ms: Option<f64>,
    #[serde(default)]
    pub timed_out: bool,
    #[serde(default)]
    pub probe_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolsReport {
    pub protocols: Vec<ProtocolResult>,
    pub alpn_negotiated: Vec<String>,
    pub fallback_scsv_supported: Option<bool>,
    pub downgrade_sentinel: Option<DowngradeSentinel>,
    #[serde(skip)]
    pub wire_certs_der: Vec<Vec<u8>>,
    #[serde(skip)]
    pub wire_ocsp_der: Option<Vec<u8>>,
    #[serde(skip)]
    pub ocsp_ext_offered: bool,
    #[serde(skip)]
    pub encrypt_then_mac_supported: bool,
}

pub async fn run_protocols_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
) -> Result<ProtocolsReport, ScanError> {
    run_protocols_check_opts(engine, addr, target, true).await
}

pub(crate) fn is_accepted_or_tls13_hrr(outcome: &ProbeOutcome) -> bool {
    if outcome.accepted() {
        return true;
    }
    let has_fatal_or_close = outcome.flight.alerts.iter().any(|a| {
        a.level == AlertLevel::Fatal || a.description == AlertDescription::CloseNotify
    });
    !has_fatal_or_close
        && outcome
            .flight
            .server_hello
            .as_ref()
            .is_some_and(|sh| sh.is_hello_retry_request && sh.negotiated_version == Some(TlsVersion::Tls13))
}

pub(crate) fn is_transient_probe_error(err: &ScanError) -> bool {
    match err {
        ScanError::ConnectTimeout(_) => true,
        ScanError::Io(io) => matches!(
            io.kind(),
            std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe
        ),
        _ => false,
    }
}

pub(crate) fn is_error_timeout(err: &ScanError) -> bool {
    match err {
        ScanError::ConnectTimeout(_) => true,
        ScanError::Io(io) => io.kind() == std::io::ErrorKind::TimedOut,
        _ => false,
    }
}

pub(crate) fn is_transient_outcome(outcome: &ProbeOutcome) -> bool {
    outcome.timed_out
        && outcome.flight.server_hello.is_none()
        && outcome.flight.alerts.is_empty()
}

fn sentinel_rank(s: DowngradeSentinel) -> u8 {
    match s {
        DowngradeSentinel::None => 0,
        DowngradeSentinel::Tls11OrLowerProtected => 1,
        DowngradeSentinel::Tls12Protected => 2,
    }
}

pub async fn run_protocols_check_opts(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    include_sslv2: bool,
) -> Result<ProtocolsReport, ScanError> {
    let mut probe_payloads = Vec::new();
    let mut probes = Vec::new();
    for &ver in TlsVersion::all_standard() {
        let mut builder = ClientHelloBuilder::for_protocol(ver);
        if ver >= TlsVersion::Tls10 {
            builder = builder
                .maybe_sni(target.sni.as_deref())
                .status_request(true)
                .encrypt_then_mac(ver == TlsVersion::Tls12);
        }
        let rec = builder.build_record()?;
        probe_payloads.push((ver, rec.clone()));
        probes.push((ver, rec));
    }

    let sslv2_fut = async {
        if !include_sslv2 {
            return None;
        }
        let hello = match build_sslv2_client_hello(&[]) {
            Ok(h) => h,
            Err(e) => return Some(Err(ScanError::Wire(e))),
        };
        Some(engine.probe_sslv2(addr, target, &hello).await)
    };

    let (mut raw_results, mut sslv2_res) =
        tokio::join!(engine.probe_batch(addr, target, probes), sslv2_fut);

    let all_standard_timed_out = !raw_results.is_empty()
        && raw_results.iter().all(|(_, res)| match res {
            Err(e) => is_error_timeout(e),
            Ok(outcome) => is_transient_outcome(outcome),
        });

    // Retry once on transient timeout/IO errors so brief packet drops don't silently hide TLS 1.0/1.1/1.2.
    let retry_probes: Vec<(TlsVersion, Vec<u8>)> = raw_results
        .iter()
        .filter_map(|(ver, res)| {
            let should_retry = match res {
                Err(e) => is_transient_probe_error(e),
                Ok(outcome) => is_transient_outcome(outcome),
            };
            if should_retry {
                probe_payloads
                    .iter()
                    .find(|(pv, _)| pv == ver)
                    .map(|(pv, rec)| (*pv, rec.clone()))
            } else {
                None
            }
        })
        .collect();

    if !retry_probes.is_empty() {
        for (ver, retry_res) in engine.probe_batch(addr, target, retry_probes).await {
            if let Some((_, slot)) = raw_results.iter_mut().find(|(v, _)| *v == ver) {
                *slot = retry_res;
            }
        }
    }

    // Retry SSLv2 once on transient error or read timeout, unless all standard TLS probes already timed out.
    if include_sslv2
        && !all_standard_timed_out
        && let Some(ref first_s2) = sslv2_res
    {
        let should_retry_s2 = match first_s2 {
            Err(e) => is_transient_probe_error(e),
            Ok(out) => out.timed_out && !out.rejected_non_sslv2 && out.server_hello.is_none(),
        };
        if should_retry_s2
            && let Ok(hello) = build_sslv2_client_hello(&[])
        {
            sslv2_res = Some(engine.probe_sslv2(addr, target, &hello).await);
        }
    }

    let mut protocols = Vec::with_capacity(TlsVersion::all_with_sslv2().len());
    if include_sslv2 {
        match sslv2_res {
            Some(Ok(out)) => {
                if let Some(sh2) = out.server_hello {
                    let cipher = sh2.cipher_specs.first().map(|&spec| {
                        lookup_sslv2_cipher(spec)
                            .map(|c| c.name.to_string())
                            .unwrap_or_else(|| format!("0x{spec:06x}"))
                    });
                    protocols.push(ProtocolResult {
                        version: TlsVersion::SslV2,
                        offered: true,
                        negotiated_cipher: cipher,
                        alert: None,
                        rtt_ms: Some(out.rtt_ms),
                        timed_out: false,
                        probe_error: None,
                    });
                } else if out.timed_out {
                    let msg = out
                        .error
                        .unwrap_or_else(|| "SSLv2 read timed out".to_string());
                    protocols.push(ProtocolResult {
                        version: TlsVersion::SslV2,
                        offered: false,
                        negotiated_cipher: None,
                        alert: None,
                        rtt_ms: Some(out.rtt_ms),
                        timed_out: true,
                        probe_error: Some(msg),
                    });
                } else if out.error.is_some() {
                    protocols.push(ProtocolResult {
                        version: TlsVersion::SslV2,
                        offered: false,
                        negotiated_cipher: None,
                        alert: None,
                        rtt_ms: Some(out.rtt_ms),
                        timed_out: false,
                        probe_error: out.error,
                    });
                } else {
                    // Clean empty EOF or non-SSLv2 plaintext/TLS alert rejection
                    protocols.push(ProtocolResult {
                        version: TlsVersion::SslV2,
                        offered: false,
                        negotiated_cipher: None,
                        alert: None,
                        rtt_ms: Some(out.rtt_ms),
                        timed_out: false,
                        probe_error: None,
                    });
                }
            }
            Some(Err(e)) => {
                let is_to = is_error_timeout(&e);
                let msg = e.to_string();
                protocols.push(ProtocolResult {
                    version: TlsVersion::SslV2,
                    offered: false,
                    negotiated_cipher: None,
                    alert: Some(format!("connection_error: {msg}")),
                    rtt_ms: None,
                    timed_out: is_to,
                    probe_error: Some(msg),
                });
            }
            None => {
                protocols.push(ProtocolResult {
                    version: TlsVersion::SslV2,
                    offered: false,
                    negotiated_cipher: None,
                    alert: Some("missing_probe_result".to_string()),
                    rtt_ms: None,
                    timed_out: false,
                    probe_error: Some("missing_probe_result".to_string()),
                });
            }
        }
    }

    let mut wire_certs_der: Vec<Vec<u8>> = Vec::new();
    let mut wire_ocsp_der: Option<Vec<u8>> = None;
    let mut ocsp_ext_offered = false;
    let mut encrypt_then_mac_supported = false;
    let mut downgrade_sentinel = None;

    // Collect metadata preferring the highest accepted version <= TLS 1.2 (since TLS 1.3 encrypts certs/OCSP).
    for ver in TlsVersion::all_standard().iter().rev() {
        let Some((_, Ok(outcome))) = raw_results.iter().find(|(v, _)| v == ver) else {
            continue;
        };
        let sh = outcome.flight.server_hello.as_ref();
        let accepted = is_accepted_or_tls13_hrr(outcome)
            && sh.and_then(|s| s.negotiated_version) == Some(*ver);
        if !accepted {
            continue;
        }
        if *ver <= TlsVersion::Tls12 {
            if wire_certs_der.is_empty() && !outcome.flight.certificates_der.is_empty() {
                wire_certs_der = outcome.flight.certificates_der.clone();
            }
            if wire_ocsp_der.is_none() && outcome.flight.ocsp_response_der.is_some() {
                wire_ocsp_der = outcome.flight.ocsp_response_der.clone();
            }
        }
        if let Some(s) = sh {
            ocsp_ext_offered |= s.ocsp_stapling_ext;
            encrypt_then_mac_supported |= s.encrypt_then_mac;
            if *ver != TlsVersion::Tls13
                && s.downgrade_sentinel != DowngradeSentinel::None
                && downgrade_sentinel
                    .is_none_or(|cur| sentinel_rank(s.downgrade_sentinel) > sentinel_rank(cur))
            {
                downgrade_sentinel = Some(s.downgrade_sentinel);
            }
        }
    }

    for ver in TlsVersion::all_standard() {
        let found = raw_results
            .iter()
            .find(|(v, _)| v == ver)
            .map(|(_, res)| res);

        match found {
            Some(Ok(outcome)) => {
                let sh = outcome.flight.server_hello.as_ref();
                let negotiated = sh.and_then(|s| s.negotiated_version);
                let accepted = is_accepted_or_tls13_hrr(outcome) && negotiated == Some(*ver);
                let downgraded = negotiated.is_some_and(|v| v != *ver);
                let timed_out = !accepted && !downgraded && outcome.timed_out;
                let probe_error = if accepted {
                    None
                } else if timed_out {
                    Some("read timed out".to_string())
                } else if outcome.flight.alerts.is_empty() && !downgraded {
                    if let Some(ref re) = outcome.read_error {
                        Some(re.clone())
                    } else if outcome.invalid_record {
                        Some("invalid TLS record header".to_string())
                    } else if outcome.eof_reached && sh.is_none() {
                        Some("closed without TLS ServerHello or alert".to_string())
                    } else {
                        None
                    }
                } else {
                    None
                };

                let cipher = if accepted {
                    sh.map(|s| {
                        tls_wire::lookup_cipher(s.cipher_suite)
                            .map(|info| info.iana_name.to_string())
                            .unwrap_or_else(|| format!("0x{:04x}", s.cipher_suite))
                    })
                } else {
                    None
                };
                let alert = outcome
                    .flight
                    .alerts
                    .first()
                    .map(|a| a.description.label().to_string());
                protocols.push(ProtocolResult {
                    version: *ver,
                    offered: accepted,
                    negotiated_cipher: cipher,
                    alert,
                    rtt_ms: Some(outcome.rtt_ms),
                    timed_out,
                    probe_error,
                });
            }
            Some(Err(e)) => {
                let is_to = is_error_timeout(e);
                let msg = e.to_string();
                protocols.push(ProtocolResult {
                    version: *ver,
                    offered: false,
                    negotiated_cipher: None,
                    alert: Some(format!("connection_error: {msg}")),
                    rtt_ms: None,
                    timed_out: is_to,
                    probe_error: Some(msg),
                });
            }
            None => {
                protocols.push(ProtocolResult {
                    version: *ver,
                    offered: false,
                    negotiated_cipher: None,
                    alert: Some("missing_probe_result".to_string()),
                    rtt_ms: None,
                    timed_out: false,
                    probe_error: Some("missing_probe_result".to_string()),
                });
            }
        }
    }

    // ALPN probe (h2, http/1.1) on the highest offered TLS <= 1.2 version via raw wire
    // (RFC 8446 encrypts TLS 1.3 ALPN in EncryptedExtensions, which lib.rs merges from rustls).
    let mut alpn_negotiated = Vec::new();
    let alpn_ver = [TlsVersion::Tls12, TlsVersion::Tls11, TlsVersion::Tls10]
        .into_iter()
        .find(|v| protocols.iter().any(|p| p.version == *v && p.offered));
    if let Some(ver) = alpn_ver {
        let mut alpn_probes = Vec::with_capacity(2);
        for proto in ["h2", "http/1.1"] {
            let ch = ClientHelloBuilder::for_protocol(ver)
                .maybe_sni(target.sni.as_deref())
                .alpn(vec![proto.to_string()])
                .build_record()?;
            alpn_probes.push((proto, ch));
        }
        let alpn_results = engine.probe_batch(addr, target, alpn_probes).await;
        for proto in ["h2", "http/1.1"] {
            if let Some((_, Ok(out))) = alpn_results.iter().find(|(p, _)| *p == proto)
                && out.accepted()
                && let Some(sh) = &out.flight.server_hello
                && sh.negotiated_version == Some(ver)
                && let Some(sel) = &sh.alpn_protocol
                && !alpn_negotiated.contains(sel)
            {
                alpn_negotiated.push(sel.clone());
            }
        }
    }

    // RFC 7507 TLS_FALLBACK_SCSV check
    let fallback_scsv_supported = if let Some(highest) = protocols
        .iter()
        .filter(|p| p.offered)
        .map(|p| p.version)
        .max()
    {
        let probe_lower = match highest {
            TlsVersion::Tls13 => Some(TlsVersion::Tls12),
            TlsVersion::Tls12 => Some(TlsVersion::Tls11),
            TlsVersion::Tls11 => Some(TlsVersion::Tls10),
            _ => None,
        };
        if let Some(lower_ver) = probe_lower {
            let mut suites = tls_wire::ciphers_for_version(lower_ver);
            suites.push(TLS_FALLBACK_SCSV);
            let ch = ClientHelloBuilder::for_cipher_probe(lower_ver, suites)
                .maybe_sni(target.sni.as_deref())
                .build_record()?;
            match engine.probe_raw(addr, target, &ch).await {
                Ok(out) => {
                    if out
                        .flight
                        .alerts
                        .iter()
                        .any(|a| a.description == AlertDescription::InappropriateFallback)
                    {
                        Some(true)
                    } else if out.accepted() {
                        Some(false)
                    } else {
                        None
                    }
                }
                Err(_) => None,
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(ProtocolsReport {
        protocols,
        alpn_negotiated,
        fallback_scsv_supported,
        downgrade_sentinel,
        wire_certs_der,
        wire_ocsp_der,
        ocsp_ext_offered,
        encrypt_then_mac_supported,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
    use futures::future::BoxFuture;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn blackhole_sslv2_sets_timed_out_and_downgrade_stall_is_not_timeout() {
        struct MixedConnector;
        impl TransportConnector for MixedConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 2048];
                        let Ok(n) = server_io.read(&mut buf).await else { return };
                        if n == 0 {
                            return;
                        }
                        // Blackhole SSLv2 ClientHello
                        if (buf[0] & 0x80) != 0 {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            return;
                        }
                        // For TLS 1.3 probe (contains supported_versions 0x002b with 0x0304),
                        // reply with a TLS 1.2 ServerHello and stall before ServerHelloDone.
                        if buf[..n].windows(4).any(|w| w == [0x00, 0x2b, 0x00, 0x03]) {
                            let mut sh = vec![0x03, 0x03];
                            sh.extend_from_slice(&[0x11; 32]);
                            sh.push(0);
                            sh.extend_from_slice(&[0xc0, 0x2f, 0x00]);
                            let mut hs = vec![0x02, 0x00, 0x00, sh.len() as u8];
                            hs.extend_from_slice(&sh);
                            let mut rec = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
                            rec.extend_from_slice(&hs);
                            let _ = server_io.write_all(&rec).await;
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            return;
                        }
                        // All other standard versions: clean TCP EOF without TLS response
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let cfg = ProbeConfig {
            connect_timeout: Duration::from_millis(250),
            read_timeout: Duration::from_millis(250),
            concurrency: 8,
            ..Default::default()
        };
        let engine = ProbeEngine::with_connector(cfg, Arc::new(MixedConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("proto.internal:443").unwrap();
        let rep = run_protocols_check_opts(&engine, addr, &target, true)
            .await
            .unwrap();

        let sslv2 = rep
            .protocols
            .iter()
            .find(|p| p.version == TlsVersion::SslV2)
            .unwrap();
        assert!(!sslv2.offered);
        assert!(sslv2.timed_out);
        assert!(sslv2.probe_error.is_some());

        // TLS 1.3 received a TLS 1.2 downgrade ServerHello then stalled -> clean rejection, NOT timeout
        let tls13 = rep
            .protocols
            .iter()
            .find(|p| p.version == TlsVersion::Tls13)
            .unwrap();
        assert!(!tls13.offered);
        assert!(!tls13.timed_out);
        assert!(tls13.probe_error.is_none());

        // Standard TLS 1.2 got empty EOF without ServerHello or alert -> probe_error set
        let tls12 = rep
            .protocols
            .iter()
            .find(|p| p.version == TlsVersion::Tls12)
            .unwrap();
        assert!(!tls12.offered);
        assert!(!tls12.timed_out);
        assert_eq!(
            tls12.probe_error.as_deref(),
            Some("closed without TLS ServerHello or alert")
        );
    }
}
