use crate::checks::ciphers::AcceptedCipher;
use crate::checks::http::{HttpHeadersReport, find_header_end, format_host_header, parse_status_line};
use crate::checks::pfs::PfsReport;
use crate::checks::protocols::ProtocolsReport;
use crate::checks::server_defaults::ServerDefaultsReport;
use crate::engine::{PrefixedStream, ProbeEngine, ScanError};
use crate::target::{ScanTarget, StartTlsProtocol};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tls_wire::{
    AlertDescription, AlertLevel, CIPHER_SUITES, CipherCategory, ClientHelloBuilder, KeyExchange,
    TlsVersion, build_ccs_record, build_rsa_client_key_exchange_record,
    build_safe_heartbeat_record,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityStatus {
    pub id: String,
    pub name: String,
    pub vulnerable: bool,
    #[serde(default)]
    pub inconclusive: bool,
    pub detail: String,
}

pub struct CiphersReportView<'a> {
    pub accepted: &'a [AcceptedCipher],
    pub incomplete: bool,
}

pub async fn run_vulns_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    ciphers: &CiphersReportView<'_>,
    pfs: &PfsReport,
) -> Result<Vec<VulnerabilityStatus>, ScanError> {
    run_vulns_check_with_http(engine, addr, target, protocols, ciphers, pfs, None).await
}

pub fn make_cross_host_drown_vuln(sslv2_hosts: &[String]) -> VulnerabilityStatus {
    VulnerabilityStatus {
        id: "drown_cross_host".into(),
        name: "DROWN (Cross-Host RSA Key Reuse)".into(),
        vulnerable: true,
        inconclusive: false,
        detail: format!(
            "Leaf RSA public key reused on SSLv2-enabled host(s): {}",
            sslv2_hosts.join(", ")
        ),
    }
}

pub async fn run_vulns_check_with_http(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    ciphers: &CiphersReportView<'_>,
    pfs: &PfsReport,
    http_headers: Option<&HttpHeadersReport>,
) -> Result<Vec<VulnerabilityStatus>, ScanError> {
    run_vulns_check_with_context(
        engine,
        addr,
        target,
        protocols,
        ciphers,
        pfs,
        http_headers,
        None,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_vulns_check_with_context(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    ciphers: &CiphersReportView<'_>,
    pfs: &PfsReport,
    http_headers: Option<&HttpHeadersReport>,
    server_defaults: Option<&ServerDefaultsReport>,
    opossum: bool,
) -> Result<Vec<VulnerabilityStatus>, ScanError> {
    run_vulns_check_with_options(
        engine,
        addr,
        target,
        protocols,
        ciphers,
        pfs,
        http_headers,
        server_defaults,
        opossum,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_vulns_check_with_options(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    ciphers: &CiphersReportView<'_>,
    pfs: &PfsReport,
    http_headers: Option<&HttpHeadersReport>,
    server_defaults: Option<&ServerDefaultsReport>,
    opossum: bool,
    ids_friendly: bool,
) -> Result<Vec<VulnerabilityStatus>, ScanError> {
    let mut results = Vec::new();

    let sni_for = |ver: TlsVersion| -> Option<&str> {
        if ver >= TlsVersion::Tls10 {
            target.sni.as_deref()
        } else {
            None
        }
    };

    let any_proto_offered = protocols.protocols.iter().any(|p| p.offered);

    let tls12_or_lower = protocols
        .protocols
        .iter()
        .filter(|p| p.offered && p.version >= TlsVersion::SslV3 && p.version <= TlsVersion::Tls12)
        .map(|p| p.version)
        .max();

    // 1. Heartbleed extension & benign matching-length heartbeat check (TLS <= 1.2 only; zero overread)
    if ids_friendly {
        results.push(VulnerabilityStatus {
            id: "heartbleed_ext".into(),
            name: "TLS Heartbeat Extension (CVE-2014-0160 indicator)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (skipped under --ids-friendly)".into(),
        });
    } else if !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "heartbleed_ext".into(),
            name: "TLS Heartbeat Extension (CVE-2014-0160 indicator)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
    } else if let Some(ver) = tls12_or_lower {
        let hb_ch = ClientHelloBuilder::for_protocol(ver)
            .maybe_sni(sni_for(ver))
            .heartbeat_mode(Some(1))
            .build_record()?;
        let (hb_supported, hb_responded, hb_inconclusive) = match engine
            .probe_raw(addr, target, &hb_ch)
            .await
        {
            Ok(out)
                if out.accepted()
                    && out
                        .flight
                        .server_hello
                        .as_ref()
                        .and_then(|sh| sh.negotiated_version)
                        == Some(ver) =>
            {
                let ext_on = out
                    .flight
                    .server_hello
                    .as_ref()
                    .and_then(|sh| sh.heartbeat_mode)
                    .is_some();
                if ext_on {
                    let hb_probe_payload =
                        build_safe_heartbeat_record(ver.wire_code(), b"testssl-hb-ok")?;
                    let responded = match engine
                        .probe_two_step(
                            addr,
                            target,
                            &hb_ch,
                            &hb_probe_payload,
                            Duration::from_millis(1000),
                        )
                        .await
                    {
                        Ok(two)
                            if two.first.accepted()
                                && !two.second_write_failed
                                && !two.second_write_timed_out
                                && !two.second_invalid_record
                                && two.second_read_error.is_none() =>
                        {
                            two.second_flight.received_heartbeat_response
                        }
                        _ => false,
                    };
                    (true, responded, false)
                } else {
                    (false, false, false)
                }
            }
            _ => (false, false, true),
        };
        results.push(VulnerabilityStatus {
            id: "heartbleed_ext".into(),
            name: "TLS Heartbeat Extension (CVE-2014-0160 indicator)".into(),
            vulnerable: hb_supported,
            inconclusive: !hb_supported && hb_inconclusive,
            detail: if hb_responded {
                "Server negotiated TLS Heartbeat (0x000f) and answered benign heartbeat request (indicator only; patched stacks may also respond)".into()
            } else if hb_supported {
                "Server echoed TLS Heartbeat extension (0x000f) (indicator only; patched stacks may also echo)".into()
            } else if hb_inconclusive {
                "Inconclusive (Heartbeat extension probe failed, timed out, or was rejected)".into()
            } else {
                "Heartbeat extension not negotiated".into()
            },
        });
    } else {
        results.push(VulnerabilityStatus {
            id: "heartbleed_ext".into(),
            name: "TLS Heartbeat Extension (CVE-2014-0160 indicator)".into(),
            vulnerable: false,
            inconclusive: false,
            detail: "TLS 1.3 only; RFC 6520 Heartbeat does not apply".into(),
        });
    }

    // 2. CCS Injection (CVE-2014-0224): early ChangeCipherSpec before ClientKeyExchange
    if ids_friendly && tls12_or_lower.is_some() {
        results.push(VulnerabilityStatus {
            id: "ccs_injection".into(),
            name: "CCS Injection (CVE-2014-0224)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (skipped under --ids-friendly)".into(),
        });
    } else if let Some(ver) = tls12_or_lower {
        let ch = ClientHelloBuilder::for_protocol(ver)
            .maybe_sni(sni_for(ver))
            .build_record()?;
        let ccs = build_ccs_record(ver.wire_code());
        let (ccs_vuln, ccs_inconclusive, ccs_detail) = match engine
            .probe_two_step(addr, target, &ch, &ccs, Duration::from_millis(1000))
            .await
        {
            Ok(two)
                if two.first.accepted()
                    && two
                        .first
                        .flight
                        .server_hello
                        .as_ref()
                        .and_then(|sh| sh.negotiated_version)
                        == Some(ver) =>
            {
                if two.second_write_failed || two.second_write_timed_out {
                    (
                        false,
                        true,
                        "Inconclusive (writing early ChangeCipherSpec failed or timed out)",
                    )
                } else if two.second_invalid_record || two.second_read_error.is_some() {
                    (
                        false,
                        true,
                        "Inconclusive (early ChangeCipherSpec read error or invalid record)",
                    )
                } else if two
                    .second_flight
                    .alerts
                    .iter()
                    .any(|a| a.level == AlertLevel::Fatal)
                {
                    (
                        false,
                        false,
                        "Server rejected early ChangeCipherSpec with fatal alert",
                    )
                } else if two.second_eof {
                    (
                        false,
                        false,
                        "Server closed connection after early ChangeCipherSpec",
                    )
                } else if two
                    .second_flight
                    .alerts
                    .iter()
                    .any(|a| a.description == AlertDescription::CloseNotify)
                {
                    (
                        false,
                        false,
                        "Server sent close_notify after early ChangeCipherSpec",
                    )
                } else if two.second_timed_out || two.second_truncated {
                    (
                        false,
                        true,
                        "Inconclusive (server timed out or truncated after early CCS without alert or EOF)",
                    )
                } else {
                    (false, false, "Server rejected early ChangeCipherSpec")
                }
            }
            _ => (
                false,
                true,
                "Inconclusive (initial handshake failed, timed out, or was rejected)",
            ),
        };
        results.push(VulnerabilityStatus {
            id: "ccs_injection".into(),
            name: "CCS Injection (CVE-2014-0224)".into(),
            vulnerable: ccs_vuln,
            inconclusive: !ccs_vuln && ccs_inconclusive,
            detail: ccs_detail.into(),
        });
    }

    // 3. Ticketbleed (CVE-2016-9244): require SessionTicket support on an accepted TLS <= 1.2 handshake,
    // then check for unexpected non-empty session_id length mismatch with a 32-byte session_id (never flag
    // normal RFC 5246 fresh 1-byte -> 32-byte session_id assignment).
    if let Some(ver) = tls12_or_lower {
        let tb_init_ch = ClientHelloBuilder::for_protocol(ver)
            .maybe_sni(sni_for(ver))
            .session_ticket(Some(Vec::new()))
            .build_record()?;
        let (tb_vuln, tb_inconclusive, tb_detail) = match engine
            .probe_raw(addr, target, &tb_init_ch)
            .await
        {
            Ok(out1)
                if out1.accepted()
                    && out1
                        .flight
                        .server_hello
                        .as_ref()
                        .and_then(|sh| sh.negotiated_version)
                        == Some(ver) =>
            {
                let ticket_offered = out1
                    .flight
                    .server_hello
                    .as_ref()
                    .is_some_and(|sh| sh.session_ticket_ext_present)
                    || out1.flight.new_session_ticket_received;
                if !ticket_offered {
                    (
                        false,
                        false,
                        "Server did not offer SessionTicket extension on accepted TLS <= 1.2 handshake",
                    )
                } else {
                    let offered_sid = vec![0x42u8; 32];
                    let tb_ch = ClientHelloBuilder::for_protocol(ver)
                        .maybe_sni(sni_for(ver))
                        .session_id(offered_sid.clone())
                        .session_ticket(Some(Vec::new()))
                        .build_record()?;
                    match engine.probe_raw(addr, target, &tb_ch).await {
                        Ok(out2)
                            if out2.accepted()
                                && out2
                                    .flight
                                    .server_hello
                                    .as_ref()
                                    .and_then(|sh| sh.negotiated_version)
                                    == Some(ver) =>
                        {
                            let mismatch = out2.flight.server_hello.as_ref().is_some_and(|sh| {
                                !sh.session_id.is_empty() && sh.session_id.len() != offered_sid.len()
                            });
                            if mismatch {
                                (
                                    true,
                                    false,
                                    "Server echoed unexpected session_id length with 32-byte session_id and SessionTicket extension",
                                )
                            } else {
                                (
                                    false,
                                    false,
                                    "No session_id length anomaly observed with 32-byte session_id and SessionTicket extension (full CVE-2016-9244 verification requires a completed ticket resumption handshake)",
                                )
                            }
                        }
                        _ => (
                            false,
                            true,
                            "Inconclusive (Ticketbleed follow-up probe failed, timed out, or was rejected)",
                        ),
                    }
                }
            }
            _ => (
                false,
                true,
                "Inconclusive (Ticketbleed initial probe failed, timed out, or was rejected)",
            ),
        };
        results.push(VulnerabilityStatus {
            id: "ticketbleed".into(),
            name: "Ticketbleed (CVE-2016-9244)".into(),
            vulnerable: tb_vuln,
            inconclusive: !tb_vuln && tb_inconclusive,
            detail: tb_detail.into(),
        });
    }

    // 4. ROBOT (CVE-2017-13099): pre-CCS RSA key-exchange alert-differential indicator check
    let rsa_kex_suites: Vec<u16> = if let Some(ver) = tls12_or_lower {
        CIPHER_SUITES
            .iter()
            .filter(|s| {
                s.key_exchange == KeyExchange::Rsa
                    && ciphers
                        .accepted
                        .iter()
                        .any(|a| a.protocol == ver && a.iana_name == s.iana_name)
            })
            .map(|s| s.id)
            .collect()
    } else {
        Vec::new()
    };
    if ids_friendly {
        results.push(VulnerabilityStatus {
            id: "robot".into(),
            name: "ROBOT (RSA Padding Oracle)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (skipped under --ids-friendly)".into(),
        });
    } else if let Some(ver) = tls12_or_lower
        && !rsa_kex_suites.is_empty()
    {
        let ch = ClientHelloBuilder::for_cipher_probe(ver, rsa_kex_suites)
            .maybe_sni(sni_for(ver))
            .build_record()?;
        let cke_a = build_rsa_client_key_exchange_record(ver.wire_code(), &[0x00; 256])?;
        let mut pms_b = [0x11u8; 256];
        pms_b[0] = 0x00;
        pms_b[1] = 0x02;
        let cke_b = build_rsa_client_key_exchange_record(ver.wire_code(), &pms_b)?;

        let (res_a, res_b) = tokio::join!(
            engine.probe_two_step(addr, target, &ch, &cke_a, Duration::from_millis(1000)),
            engine.probe_two_step(addr, target, &ch, &cke_b, Duration::from_millis(1000))
        );
        let (robot_vuln, robot_inconclusive, robot_detail) = match (res_a, res_b) {
            (Ok(a), Ok(b))
                if a.first.accepted()
                    && b.first.accepted()
                    && a.first
                        .flight
                        .server_hello
                        .as_ref()
                        .and_then(|sh| sh.negotiated_version)
                        == Some(ver)
                    && b.first
                        .flight
                        .server_hello
                        .as_ref()
                        .and_then(|sh| sh.negotiated_version)
                        == Some(ver)
                    && !a.second_write_failed
                    && !a.second_write_timed_out
                    && !a.second_invalid_record
                    && a.second_read_error.is_none()
                    && !b.second_write_failed
                    && !b.second_write_timed_out
                    && !b.second_invalid_record
                    && b.second_read_error.is_none() =>
            {
                let alert_a = a.second_flight.alerts.first().map(|x| x.description);
                let alert_b = b.second_flight.alerts.first().map(|x| x.description);
                match (alert_a, alert_b) {
                    (Some(da), Some(db)) if da != db => (
                        true,
                        false,
                        format!(
                            "Pre-CCS alert-differential indicator: server returned distinct TLS alerts ({} vs {}) across malformed RSA ClientKeyExchange probes (full Bleichenbacher oracle testing requires RSA-encrypted probes + CCS/Finished)",
                            da.label(),
                            db.label()
                        ),
                    ),
                    (Some(da), Some(_)) => (
                        false,
                        false,
                        format!(
                            "Pre-CCS alert-differential indicator: uniform TLS alert ({}) across malformed RSA ClientKeyExchange probes (full Bleichenbacher oracle testing requires RSA-encrypted probes + CCS/Finished)",
                            da.label()
                        ),
                    ),
                    _ => (
                        false,
                        true,
                        "Inconclusive (pre-CCS alert-differential indicator did not receive TLS alerts from both malformed RSA ClientKeyExchange probes)"
                            .into(),
                    ),
                }
            }
            _ => (
                false,
                true,
                "Inconclusive (ROBOT pre-CCS probe failed, timed out, or initial handshake was rejected)"
                    .into(),
            ),
        };
        results.push(VulnerabilityStatus {
            id: "robot".into(),
            name: "ROBOT (RSA Padding Oracle)".into(),
            vulnerable: robot_vuln,
            inconclusive: !robot_vuln && robot_inconclusive,
            detail: robot_detail,
        });
    } else if !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "robot".into(),
            name: "ROBOT (RSA Padding Oracle)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
    } else if tls12_or_lower.is_some() && ciphers.incomplete {
        results.push(VulnerabilityStatus {
            id: "robot".into(),
            name: "ROBOT (RSA Padding Oracle)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (cipher enumeration incomplete; static RSA suites could not be ruled out)".into(),
        });
    } else {
        results.push(VulnerabilityStatus {
            id: "robot".into(),
            name: "ROBOT (RSA Padding Oracle)".into(),
            vulnerable: false,
            inconclusive: false,
            detail: "No static RSA key-exchange cipher suites accepted".into(),
        });
    }

    // 5. CRIME (TLS DEFLATE compression 0x01; TLS <= 1.2 only, forbidden in TLS 1.3 by RFC 8446)
    if !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "crime_tls".into(),
            name: "CRIME (TLS Compression)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
    } else if let Some(crime_ver) = tls12_or_lower {
        let crime_ch = ClientHelloBuilder::for_protocol(crime_ver)
            .maybe_sni(sni_for(crime_ver))
            .compression_methods(vec![0x01, 0x00])
            .build_record()?;
        let (crime_vuln, crime_inconclusive, crime_detail) =
            match engine.probe_raw(addr, target, &crime_ch).await {
                Ok(out)
                    if out.accepted()
                        && out
                            .flight
                            .server_hello
                            .as_ref()
                            .and_then(|sh| sh.negotiated_version)
                            == Some(crime_ver) =>
                {
                    let comp = out
                        .flight
                        .server_hello
                        .is_some_and(|sh| sh.compression_method == 0x01);
                    if comp {
                        (
                            true,
                            false,
                            "Server negotiated DEFLATE TLS compression (0x01)",
                        )
                    } else {
                        (false, false, "No TLS compression negotiated")
                    }
                }
                _ => (
                    false,
                    true,
                    "Inconclusive (CRIME probe failed, timed out, or was rejected)",
                ),
            };
        results.push(VulnerabilityStatus {
            id: "crime_tls".into(),
            name: "CRIME (TLS Compression)".into(),
            vulnerable: crime_vuln,
            inconclusive: !crime_vuln && crime_inconclusive,
            detail: crime_detail.into(),
        });
    } else {
        results.push(VulnerabilityStatus {
            id: "crime_tls".into(),
            name: "CRIME (TLS Compression)".into(),
            vulnerable: false,
            inconclusive: false,
            detail: "TLS 1.3 only; TLS compression is forbidden by RFC 8446".into(),
        });
    }

    // 6. BREACH (HTTP compression over TLS)
    if !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "breach".into(),
            name: "BREACH (HTTP Compression over TLS)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
    } else if let Some(http) = http_headers {
        results.push(VulnerabilityStatus {
            id: "breach".into(),
            name: "BREACH (HTTP Compression over TLS)".into(),
            vulnerable: http.breach_possible,
            inconclusive: false,
            detail: if http.breach_possible {
                let paths = if http.breach_paths_compressed.is_empty() {
                    "/".to_string()
                } else {
                    http.breach_paths_compressed.join(", ")
                };
                format!(
                    "HTTP response uses Content-Encoding: {} on {paths}",
                    http.content_encoding.as_deref().unwrap_or("compressed")
                )
            } else {
                "No HTTP response compression observed on GET /".into()
            },
        });
    }

    // 7. Secure Renegotiation (RFC 5746) & Client-Initiated Renegotiation on TLS <= 1.2
    if !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "ccs_injection".into(),
            name: "CCS Injection (CVE-2014-0224)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
        results.push(VulnerabilityStatus {
            id: "ticketbleed".into(),
            name: "Ticketbleed (CVE-2016-9244)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
        results.push(VulnerabilityStatus {
            id: "secure_renego".into(),
            name: "Secure Renegotiation (RFC 5746)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
        results.push(VulnerabilityStatus {
            id: "client_renego".into(),
            name: "Client-Initiated Renegotiation (DoS)".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        });
    } else if let Some(ver) = tls12_or_lower {
        let reneg_ch = ClientHelloBuilder::for_protocol(ver)
            .maybe_sni(sni_for(ver))
            .renegotiation_info(true)
            .build_record()?;
        let (reneg_vuln, reneg_inconclusive, reneg_detail) =
            match engine.probe_raw(addr, target, &reneg_ch).await {
                Ok(out)
                    if out.accepted()
                        && out
                            .flight
                            .server_hello
                            .as_ref()
                            .and_then(|sh| sh.negotiated_version)
                            == Some(ver) =>
                {
                    let present = out
                        .flight
                        .server_hello
                        .is_some_and(|sh| sh.renegotiation_info_present);
                    if present {
                        (false, false, "Server echoed renegotiation_info (0xff01)")
                    } else {
                        (
                            true,
                            false,
                            "Server omitted renegotiation_info (0xff01) on TLS <= 1.2 handshake",
                        )
                    }
                }
                _ => (
                    false,
                    true,
                    "Inconclusive (renegotiation_info probe failed, timed out, or was rejected)",
                ),
            };
        results.push(VulnerabilityStatus {
            id: "secure_renego".into(),
            name: "Secure Renegotiation (RFC 5746)".into(),
            vulnerable: reneg_vuln,
            inconclusive: !reneg_vuln && reneg_inconclusive,
            detail: reneg_detail.into(),
        });

        let (client_reneg, client_reneg_inconclusive, client_reneg_detail) = if ids_friendly {
            (
                false,
                true,
                "Inconclusive (skipped under --ids-friendly)",
            )
        } else {
            match engine
                .probe_two_step(addr, target, &reneg_ch, &reneg_ch, Duration::from_millis(1000))
                .await
            {
                Ok(two)
                    if two.first.accepted()
                        && !two.second_write_failed
                        && !two.second_write_timed_out
                        && !two.second_invalid_record
                        && two.second_read_error.is_none() =>
                {
                    if two.second_flight.server_hello.is_some() {
                        (
                            true,
                            false,
                            "Server accepted unencrypted pre-CKE ClientHello (client-initiated renegotiation indicator; post-handshake renegotiation was not tested)",
                        )
                    } else if two.second_timed_out || two.second_truncated {
                        (
                            false,
                            true,
                            "Inconclusive (pre-CKE unencrypted ClientHello probe timed out; post-handshake renegotiation requires a full encrypted handshake)",
                        )
                    } else {
                        (
                            false,
                            true,
                            "Server rejected unencrypted pre-CKE ClientHello (inconclusive for post-handshake renegotiation without a full encrypted handshake)",
                        )
                    }
                }
                _ => (
                    false,
                    true,
                    "Inconclusive (pre-CKE client-initiated renegotiation probe failed or timed out; post-handshake renegotiation requires a full encrypted handshake)",
                ),
            }
        };
        results.push(VulnerabilityStatus {
            id: "client_renego".into(),
            name: "Client-Initiated Renegotiation (DoS)".into(),
            vulnerable: client_reneg,
            inconclusive: !client_reneg && client_reneg_inconclusive,
            detail: client_reneg_detail.into(),
        });
    }

    // 8. POODLE (SSLv3) & DROWN (SSLv2)
    let sslv3_res = protocols
        .protocols
        .iter()
        .find(|p| p.version == TlsVersion::SslV3);
    let sslv3_offered = sslv3_res.is_some_and(|p| p.offered);
    let sslv3_inconclusive =
        sslv3_res.is_some_and(|p| !p.offered && (p.timed_out || p.probe_error.is_some()));
    results.push(VulnerabilityStatus {
        id: "poodle_sslv3".into(),
        name: "POODLE (SSLv3)".into(),
        vulnerable: sslv3_offered,
        inconclusive: !sslv3_offered && (sslv3_inconclusive || !any_proto_offered),
        detail: if sslv3_offered {
            "SSLv3 is enabled".into()
        } else if sslv3_inconclusive {
            let reason = sslv3_res
                .and_then(|p| p.probe_error.as_deref())
                .unwrap_or("timed out");
            format!("Inconclusive (SSLv3 probe failed: {reason})")
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else {
            "SSLv3 not offered".into()
        },
    });

    if let Some(sslv2_res) = protocols
        .protocols
        .iter()
        .find(|p| p.version == TlsVersion::SslV2)
    {
        let sslv2_offered = sslv2_res.offered;
        let sslv2_inconclusive =
            !sslv2_offered && (sslv2_res.timed_out || sslv2_res.probe_error.is_some());
        results.push(VulnerabilityStatus {
            id: "drown_sslv2".into(),
            name: "DROWN (SSLv2)".into(),
            vulnerable: sslv2_offered,
            inconclusive: !sslv2_offered && (sslv2_inconclusive || !any_proto_offered),
            detail: if sslv2_offered {
                "SSLv2 is enabled".into()
            } else if sslv2_inconclusive {
                let reason = sslv2_res.probe_error.as_deref().unwrap_or(if sslv2_res.timed_out {
                    "read timed out"
                } else {
                    "probe error"
                });
                format!("Inconclusive (SSLv2 probe failed: {reason})")
            } else if !any_proto_offered {
                "Inconclusive (no SSL/TLS protocol negotiated)".into()
            } else {
                "SSLv2 not offered".into()
            },
        });
    }

    // 9. BEAST (TLS 1.0 + CBC) & LUCKY13 (CBC on TLS <= 1.2 without RFC 7366 Encrypt-then-Mac)
    let tls10_res = protocols
        .protocols
        .iter()
        .find(|p| p.version == TlsVersion::Tls10);
    let tls10_inconclusive =
        tls10_res.is_some_and(|p| !p.offered && (p.timed_out || p.probe_error.is_some()));
    let tls10_cbc = ciphers
        .accepted
        .iter()
        .any(|c| c.protocol == TlsVersion::Tls10 && c.is_cbc);
    let beast_vuln = tls10_cbc || sslv3_offered;
    let beast_inconclusive = !beast_vuln
        && (!any_proto_offered || ciphers.incomplete || tls10_inconclusive || sslv3_inconclusive);
    results.push(VulnerabilityStatus {
        id: "beast".into(),
        name: "BEAST (TLS 1.0 / SSLv3 CBC)".into(),
        vulnerable: beast_vuln,
        inconclusive: beast_inconclusive,
        detail: if tls10_cbc {
            "CBC cipher suites accepted over TLSv1.0".into()
        } else if sslv3_offered {
            "SSLv3 enabled".into()
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else if beast_inconclusive {
            "Inconclusive (TLSv1.0/SSLv3 or cipher enumeration incomplete)".into()
        } else {
            "No TLSv1.0 CBC suites accepted".into()
        },
    });

    // RFC 7366 §3 forbids servers from echoing encrypt_then_mac with AEAD suites, so probe EtM
    // explicitly with a CBC-only ClientHello per TLS <= 1.2 version that accepted CBC.
    let mut cbc_versions_no_etm: Vec<TlsVersion> = Vec::new();
    let mut cbc_versions_inconclusive: Vec<TlsVersion> = Vec::new();
    let mut etm_probes: Vec<(TlsVersion, Vec<u8>)> = Vec::new();
    let mut any_cbc_legacy = false;
    for ver in [
        TlsVersion::Tls12,
        TlsVersion::Tls11,
        TlsVersion::Tls10,
        TlsVersion::SslV3,
    ] {
        let cbc_ids: Vec<u16> = CIPHER_SUITES
            .iter()
            .filter(|s| {
                s.is_cbc
                    && ciphers
                        .accepted
                        .iter()
                        .any(|a| a.protocol == ver && a.iana_name == s.iana_name)
            })
            .map(|s| s.id)
            .collect();
        if cbc_ids.is_empty() {
            continue;
        }
        any_cbc_legacy = true;
        if ver == TlsVersion::SslV3 {
            // SSLv3 has no RFC 7366 Encrypt-then-MAC extension.
            cbc_versions_no_etm.push(ver);
            continue;
        }
        let ch = ClientHelloBuilder::for_cipher_probe(ver, cbc_ids)
            .maybe_sni(sni_for(ver))
            .encrypt_then_mac(true)
            .build_record()?;
        etm_probes.push((ver, ch));
    }
    if !etm_probes.is_empty() {
        for (ver, res) in engine.probe_batch(addr, target, etm_probes).await {
            match res {
                Ok(out)
                    if out.accepted()
                        && out
                            .flight
                            .server_hello
                            .as_ref()
                            .and_then(|sh| sh.negotiated_version)
                            == Some(ver) =>
                {
                    let etm = out
                        .flight
                        .server_hello
                        .as_ref()
                        .is_some_and(|sh| sh.encrypt_then_mac);
                    if !etm {
                        cbc_versions_no_etm.push(ver);
                    }
                }
                _ => cbc_versions_inconclusive.push(ver),
            }
        }
    }
    let lucky13 = !cbc_versions_no_etm.is_empty();
    let lucky13_inconclusive = !lucky13
        && (!any_proto_offered || !cbc_versions_inconclusive.is_empty() || ciphers.incomplete);
    let lucky13_detail = if lucky13 {
        cbc_versions_no_etm.sort();
        let labels: Vec<&str> = cbc_versions_no_etm.iter().map(|v| v.label()).collect();
        format!(
            "CBC suites accepted without Encrypt-then-Mac (0x0016) on {}",
            labels.join(", ")
        )
    } else if !any_proto_offered {
        "Inconclusive (no SSL/TLS protocol negotiated)".into()
    } else if !cbc_versions_inconclusive.is_empty() {
        cbc_versions_inconclusive.sort();
        let labels: Vec<&str> = cbc_versions_inconclusive.iter().map(|v| v.label()).collect();
        format!(
            "Inconclusive (CBC-only Encrypt-then-Mac probe failed or timed out on {})",
            labels.join(", ")
        )
    } else if ciphers.incomplete {
        "Inconclusive (cipher enumeration incomplete; CBC suites could not be ruled out)".into()
    } else if any_cbc_legacy {
        "CBC suites mitigated with Encrypt-then-Mac (0x0016) on all CBC-enabled TLS versions".into()
    } else {
        "No TLS <= 1.2 CBC cipher suites accepted".into()
    };
    results.push(VulnerabilityStatus {
        id: "lucky13".into(),
        name: "LUCKY13 (CBC MAC-then-Encrypt)".into(),
        vulnerable: lucky13,
        inconclusive: lucky13_inconclusive,
        detail: lucky13_detail,
    });

    // 10. TLS_FALLBACK_SCSV protection
    let highest_offered = protocols
        .protocols
        .iter()
        .filter(|p| p.offered)
        .map(|p| p.version)
        .max();
    let lower_applicable = highest_offered.is_some_and(|h| h >= TlsVersion::Tls11);
    let any_proto_inconclusive = protocols
        .protocols
        .iter()
        .any(|p| !p.offered && (p.timed_out || p.probe_error.is_some()));
    if let Some(scsv_ok) = protocols.fallback_scsv_supported {
        results.push(VulnerabilityStatus {
            id: "fallback_scsv".into(),
            name: "TLS_FALLBACK_SCSV Downgrade Protection".into(),
            vulnerable: !scsv_ok,
            inconclusive: false,
            detail: if scsv_ok {
                "Server rejected downgraded ClientHello with inappropriate_fallback alert".into()
            } else {
                "Server did not send inappropriate_fallback on TLS_FALLBACK_SCSV downgrade".into()
            },
        });
    } else if lower_applicable || any_proto_inconclusive || !any_proto_offered {
        results.push(VulnerabilityStatus {
            id: "fallback_scsv".into(),
            name: "TLS_FALLBACK_SCSV Downgrade Protection".into(),
            vulnerable: false,
            inconclusive: true,
            detail: "Inconclusive (TLS_FALLBACK_SCSV probe timed out, errored, or lacked a confirmed lower version)".into(),
        });
    }

    // 11. Cipher-derived weaknesses: RC4, SWEET32 (3DES), FREAK/EXPORT, NULL/ANON, LOGJAM
    let has_rc4 = ciphers.accepted.iter().any(|c| c.is_rc4);
    let rc4_inconclusive = !has_rc4 && (!any_proto_offered || ciphers.incomplete);
    results.push(VulnerabilityStatus {
        id: "rc4".into(),
        name: "RC4 Ciphers".into(),
        vulnerable: has_rc4,
        inconclusive: rc4_inconclusive,
        detail: if has_rc4 {
            "One or more RC4 cipher suites accepted".into()
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else if rc4_inconclusive {
            "Inconclusive (cipher enumeration incomplete; RC4 could not be ruled out)".into()
        } else {
            "No RC4 ciphers accepted".into()
        },
    });

    let has_3des = ciphers.accepted.iter().any(|c| c.is_3des);
    let sweet32_inconclusive = !has_3des && (!any_proto_offered || ciphers.incomplete);
    results.push(VulnerabilityStatus {
        id: "sweet32".into(),
        name: "SWEET32 (64-bit 3DES block ciphers)".into(),
        vulnerable: has_3des,
        inconclusive: sweet32_inconclusive,
        detail: if has_3des {
            "3DES cipher suites accepted".into()
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else if sweet32_inconclusive {
            "Inconclusive (cipher enumeration incomplete; 3DES could not be ruled out)".into()
        } else {
            "No 3DES ciphers accepted".into()
        },
    });

    let has_export = ciphers
        .accepted
        .iter()
        .any(|c| c.category == CipherCategory::Export);
    let weak_dhe = pfs.dhe_min_bits.is_some_and(|bits| bits < 2048);
    let logjam_vuln = has_export || weak_dhe;
    let logjam_inconclusive = !logjam_vuln
        && (!any_proto_offered || ciphers.incomplete || (pfs.incomplete && pfs.dhe_min_bits.is_none()));
    results.push(VulnerabilityStatus {
        id: "logjam_freak".into(),
        name: "LOGJAM / FREAK (Export or <2048-bit DHE)".into(),
        vulnerable: logjam_vuln,
        inconclusive: logjam_inconclusive,
        detail: if has_export {
            "EXPORT cipher suites accepted".into()
        } else if let Some(bits) = pfs.dhe_min_bits
            && bits < 2048
        {
            format!("Weak {bits}-bit DHE modulus negotiated (< 2048 bits)")
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else if logjam_inconclusive {
            "Inconclusive (cipher or DHE parameter probing incomplete)".into()
        } else {
            "No export ciphers or sub-2048-bit DHE parameters detected".into()
        },
    });

    let has_null_or_anon = ciphers
        .accepted
        .iter()
        .any(|c| matches!(c.category, CipherCategory::Null | CipherCategory::Anon));
    let null_anon_inconclusive = !has_null_or_anon && (!any_proto_offered || ciphers.incomplete);
    results.push(VulnerabilityStatus {
        id: "null_anon".into(),
        name: "NULL / Anonymous Ciphers".into(),
        vulnerable: has_null_or_anon,
        inconclusive: null_anon_inconclusive,
        detail: if has_null_or_anon {
            "Unencrypted NULL or unauthenticated ANON suites accepted".into()
        } else if !any_proto_offered {
            "Inconclusive (no SSL/TLS protocol negotiated)".into()
        } else if null_anon_inconclusive {
            "Inconclusive (cipher enumeration incomplete; NULL/ANON suites could not be ruled out)".into()
        } else {
            "No NULL or ANON cipher suites accepted".into()
        },
    });

    // 12. Winshock (CVE-2014-6321, MS14-066) — zero-packet heuristic only
    results.push(eval_winshock(
        target,
        protocols,
        ciphers,
        pfs,
        http_headers,
        server_defaults,
    ));

    // 13. Opossum (CVE-2025-49812, RFC 2817 Upgrade: TLS/1.0) — strictly opt-in via --opossum
    if opossum && target.starttls == StartTlsProtocol::None {
        if ids_friendly {
            results.push(VulnerabilityStatus {
                id: "opossum".into(),
                name: "Opossum (CVE-2025-49812)".into(),
                vulnerable: false,
                inconclusive: true,
                detail: "Inconclusive (skipped under --ids-friendly)".into(),
            });
        } else if !any_proto_offered {
            results.push(VulnerabilityStatus {
                id: "opossum".into(),
                name: "Opossum (CVE-2025-49812)".into(),
                vulnerable: false,
                inconclusive: true,
                detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
            });
        } else {
            results.push(probe_opossum(engine, addr, target).await);
        }
    }

    // 14. STARTTLS injection (CVE-2011-0411 + 2020/2021 CVEs) — native async rustls for SMTP/POP3/IMAP
    if matches!(
        target.starttls,
        StartTlsProtocol::Smtp | StartTlsProtocol::Pop3 | StartTlsProtocol::Imap
    ) {
        if ids_friendly {
            results.push(VulnerabilityStatus {
                id: "starttls_injection".into(),
                name: "STARTTLS Injection (CVE-2011-0411)".into(),
                vulnerable: false,
                inconclusive: true,
                detail: "Inconclusive (skipped under --ids-friendly)".into(),
            });
        } else if !any_proto_offered {
            results.push(VulnerabilityStatus {
                id: "starttls_injection".into(),
                name: "STARTTLS Injection (CVE-2011-0411)".into(),
                vulnerable: false,
                inconclusive: true,
                detail: "Inconclusive (no SSL/TLS protocol negotiated)".into(),
            });
        } else {
            results.push(probe_starttls_injection(engine, addr, target).await);
        }
    }

    Ok(results)
}

fn eval_winshock(
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    ciphers: &CiphersReportView<'_>,
    pfs: &PfsReport,
    http_headers: Option<&HttpHeadersReport>,
    server_defaults: Option<&ServerDefaultsReport>,
) -> VulnerabilityStatus {
    let any_proto_offered = protocols.protocols.iter().any(|p| p.offered);
    let make = |vulnerable: bool, inconclusive: bool, detail: String| VulnerabilityStatus {
        id: "winshock".into(),
        name: "Winshock (CVE-2014-6321, heuristic)".into(),
        vulnerable,
        inconclusive,
        detail,
    };
    if !any_proto_offered {
        return make(
            false,
            true,
            "Inconclusive (no SSL/TLS protocol negotiated)".into(),
        );
    }
    if protocols
        .protocols
        .iter()
        .any(|p| p.version == TlsVersion::Tls13 && p.offered)
    {
        return make(false, false, "not vulnerable (TLS 1.3 offered)".into());
    }
    for c in ciphers.accepted {
        let Ok(id) = u16::from_str_radix(c.id_hex.trim_start_matches("0x"), 16) else {
            continue;
        };
        let excluded_or_rollup = matches!(
            id,
            0xc03c..=0xc071 // ARIA
                | 0xcc13..=0xcc15 // ChaCha20 old
                | 0xcca8..=0xccae // ChaCha20-Poly1305
                | 0xc09c..=0xc0af // CCM
                | 0x1304..=0x1305 // TLS 1.3 CCM
                | 0x0041 | 0x0045 | 0x0084 | 0x0088 | 0x00ba | 0x00be | 0x00c0 | 0x00c4
                | 0xc072..=0xc08b // Camellia
                | 0xc02f | 0xc030 // ECDHE_RSA GCM (Server 2016+)
                | 0x009c..=0x009f // MS14-066 rollup GCM
        );
        if excluded_or_rollup {
            return make(
                false,
                false,
                format!(
                    "not vulnerable (post-MS14-066/excluded suite {} accepted)",
                    c.iana_name
                ),
            );
        }
    }
    if ciphers.incomplete {
        return make(
            false,
            true,
            "Inconclusive (cipher enumeration incomplete; post-MS14-066 suites could not be ruled out)".into(),
        );
    }
    if let Some(g) = pfs
        .supported_groups
        .iter()
        .find(|g| !matches!(g.group_name.as_str(), "secp256r1" | "secp384r1" | "secp521r1"))
    {
        return make(
            false,
            false,
            format!(
                "not vulnerable (group {} not supported by unpatched SChannel <= 2012 R2)",
                g.group_name
            ),
        );
    }
    if server_defaults.is_some_and(|sd| sd.encrypt_then_mac) {
        return make(
            false,
            false,
            "not vulnerable (Encrypt-then-MAC detected; absent on SChannel <= 2012 R2)".into(),
        );
    }
    if let Some(banner) = http_headers.and_then(|h| h.server_banner.as_deref()) {
        let lower = banner.to_ascii_lowercase();
        if lower.contains("microsoft-iis/8.0") || lower.contains("microsoft-iis/8.5") {
            return make(
                true,
                false,
                format!(
                    "Heuristic indicator only ({banner} without post-MS14-066 ciphers, EtM, or modern curves) — check patches locally"
                ),
            );
        }
        if lower.contains("microsoft-httpapi/2.0") {
            return make(
                false,
                true,
                "Inconclusive (heuristic only: Microsoft-HTTPAPI/2.0 banner; check patches locally)".into(),
            );
        }
        return make(
            false,
            false,
            format!("Heuristic — HTTP Server banner '{banner}' is not IIS 8.x"),
        );
    }
    if target.port == 3389 {
        return make(
            true,
            false,
            "Heuristic indicator only (RDP port 3389 without post-MS14-066 ciphers, EtM, or modern curves) — check patches locally".into(),
        );
    }
    make(
        false,
        true,
        "Inconclusive (heuristic only: HTTP banner unavailable or non-HTTP/RDP service; check patches locally)".into(),
    )
}

async fn probe_opossum(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
) -> VulnerabilityStatus {
    let make = |vulnerable: bool, inconclusive: bool, detail: String| VulnerabilityStatus {
        id: "opossum".into(),
        name: "Opossum (CVE-2025-49812)".into(),
        vulnerable,
        inconclusive,
        detail,
    };
    let http_target = ScanTarget {
        host: target.host.clone(),
        port: 80,
        sni: target.sni.clone(),
        xmpp_host: None,
        starttls: StartTlsProtocol::None,
    };
    let http_addr = SocketAddr::new(addr.ip(), 80);
    let host_hdr = if engine.config().proxy.is_some() || target.host.parse::<std::net::IpAddr>().is_err() {
        target.host.clone()
    } else {
        format_host_header(&http_target)
            .strip_suffix(":80")
            .unwrap_or(&target.host)
            .to_string()
    };
    let budget = engine.config().read_timeout.min(Duration::from_millis(2000));
    let deadline = Instant::now() + budget;

    let (mut stream, _permit) = match engine.open_raw_stream(http_addr, &http_target).await {
        Ok(pair) => pair,
        Err(e) => {
            return make(
                false,
                true,
                format!("Inconclusive (port 80 connect failed: {e})"),
            );
        }
    };

    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: TLS/1.0\r\nConnection: Upgrade\r\nUser-Agent: testssl-rs/0.1\r\n\r\n"
    );
    let write_rem = deadline.saturating_duration_since(Instant::now());
    if timeout(write_rem, stream.write_all(req.as_bytes()))
        .await
        .is_err()
    {
        return make(
            false,
            true,
            "Inconclusive (port 80 Upgrade probe write timed out)".into(),
        );
    }

    let mut raw = Vec::with_capacity(2048);
    let mut tmp = [0u8; 1024];
    loop {
        if raw.len() >= 16 * 1024 {
            break;
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&tmp[..n]);
                if find_header_end(&raw).is_some() {
                    break;
                }
            }
            Ok(Err(e)) => {
                if raw.is_empty() {
                    return make(
                        false,
                        true,
                        format!("Inconclusive (port 80 read failed: {e})"),
                    );
                }
                break;
            }
            Err(_) => {
                if raw.is_empty() {
                    return make(
                        false,
                        true,
                        "Inconclusive (port 80 Upgrade probe timed out)".into(),
                    );
                }
                break;
            }
        }
    }
    let _ = stream.shutdown().await;

    let Some((hdr_end, _)) = find_header_end(&raw) else {
        return make(
            false,
            true,
            "Inconclusive (incomplete or empty HTTP response on port 80)".into(),
        );
    };
    let text = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = text.lines();
    let status_line = lines.next().unwrap_or("").trim();
    let Some(code) = parse_status_line(status_line) else {
        return make(
            false,
            true,
            format!("Inconclusive (invalid HTTP status line on port 80: {status_line})"),
        );
    };
    let upgrade_tls = lines.any(|line| {
        if let Some((name, val)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("upgrade")
        {
            return val
                .split(',')
                .any(|tok| tok.trim().to_ascii_lowercase().starts_with("tls/"));
        }
        false
    });
    if code == 101 || upgrade_tls {
        make(
            true,
            false,
            format!("Server accepted RFC 2817 Upgrade: TLS on port 80 (HTTP {code})"),
        )
    } else {
        make(
            false,
            false,
            format!("Port 80 did not negotiate Upgrade: TLS (HTTP {code})"),
        )
    }
}

#[derive(Debug)]
struct NoVerifyCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoVerifyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn injection_ring_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        })
        .clone()
}

async fn read_line_unbuffered<S>(
    stream: &mut S,
    deadline: Instant,
) -> Result<Option<String>, std::io::Error>
where
    S: tokio::io::AsyncRead + Unpin + ?Sized,
{
    let mut line = Vec::with_capacity(128);
    let mut b = [0u8; 1];
    while line.len() < 4096 {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "STARTTLS injection line read timed out",
            ));
        }
        match timeout(rem, stream.read(&mut b)).await {
            Ok(Ok(0)) => {
                if line.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Ok(Ok(_)) => {
                line.push(b[0]);
                if b[0] == b'\n' {
                    break;
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "STARTTLS injection line read timed out",
                ));
            }
        }
    }
    Ok(Some(String::from_utf8_lossy(&line).into_owned()))
}

fn matches_injection_reply(proto: StartTlsProtocol, data: &[u8], imap_tag: &str) -> bool {
    let text = String::from_utf8_lossy(data);
    match proto {
        StartTlsProtocol::Smtp => text
            .lines()
            .any(|l| l.starts_with("250-") || l.starts_with("250 ") || l.starts_with("503 ")),
        StartTlsProtocol::Pop3 => text.lines().any(|l| {
            let up = l.to_ascii_uppercase();
            up.starts_with("USER") || up.starts_with("PIPELINING") || up.starts_with("+OK ")
        }),
        StartTlsProtocol::Imap => {
            let needle = format!("{} OK", imap_tag.to_ascii_uppercase());
            text.to_ascii_uppercase().contains(&needle)
        }
        _ => false,
    }
}

async fn probe_starttls_injection(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
) -> VulnerabilityStatus {
    let make = |vulnerable: bool, inconclusive: bool, detail: String| VulnerabilityStatus {
        id: "starttls_injection".into(),
        name: "STARTTLS Injection (CVE-2011-0411)".into(),
        vulnerable,
        inconclusive,
        detail,
    };
    let deadline = Instant::now() + engine.config().read_timeout;
    let (mut stream, _permit) = match engine.open_raw_stream(addr, target).await {
        Ok(pair) => pair,
        Err(e) => {
            return make(
                false,
                true,
                format!("Inconclusive (connect failed: {e})"),
            );
        }
    };

    let ehlo = target.sni.as_deref().unwrap_or("localhost");
    let imap_tag = "A7K9Q";
    let starttls_ok = match target.starttls {
        StartTlsProtocol::Smtp => {
            let mut ok = false;
            let mut saw_banner = false;
            for _ in 0..64 {
                match read_line_unbuffered(&mut *stream, deadline).await {
                    Ok(Some(l)) => {
                        let t = l.trim_end();
                        if t.starts_with("220 ") || t == "220" {
                            saw_banner = true;
                            break;
                        }
                        if !t.starts_with("220-") {
                            break;
                        }
                    }
                    _ => break,
                }
            }
            if saw_banner
                && timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    stream.write_all(format!("EHLO {ehlo}\r\n").as_bytes()),
                )
                .await
                .is_ok()
            {
                let mut ehlo_ok = false;
                for _ in 0..64 {
                    match read_line_unbuffered(&mut *stream, deadline).await {
                        Ok(Some(l)) => {
                            let t = l.trim_end();
                            if t.starts_with("250 ") || t == "250" {
                                ehlo_ok = true;
                                break;
                            }
                            if !t.starts_with("250-") {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
                if ehlo_ok
                    && timeout(
                        deadline.saturating_duration_since(Instant::now()),
                        stream.write_all(b"STARTTLS\r\nEHLO testssl.invalid\r\n"),
                    )
                    .await
                    .is_ok()
                {
                    if let Ok(Some(l)) = read_line_unbuffered(&mut *stream, deadline).await {
                        ok = l.starts_with("220");
                    }
                }
            }
            ok
        }
        StartTlsProtocol::Pop3 => {
            let mut ok = false;
            if let Ok(Some(banner)) = read_line_unbuffered(&mut *stream, deadline).await
                && banner.starts_with("+OK")
                && timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    stream.write_all(b"STLS\r\nCAPA\r\n"),
                )
                .await
                .is_ok()
                && let Ok(Some(l)) = read_line_unbuffered(&mut *stream, deadline).await
            {
                ok = l.starts_with("+OK");
            }
            ok
        }
        StartTlsProtocol::Imap => {
            let mut ok = false;
            if let Ok(Some(banner)) = read_line_unbuffered(&mut *stream, deadline).await
                && (banner.starts_with("* OK") || banner.starts_with("* PREAUTH"))
                && timeout(
                    deadline.saturating_duration_since(Instant::now()),
                    stream.write_all(format!("{imap_tag} STARTTLS\r\n{imap_tag} NOOP\r\n").as_bytes()),
                )
                .await
                .is_ok()
            {
                for _ in 0..8 {
                    match read_line_unbuffered(&mut *stream, deadline).await {
                        Ok(Some(l)) if l.starts_with(&format!("{imap_tag} OK")) => {
                            ok = true;
                            break;
                        }
                        Ok(Some(l)) if l.starts_with("* ") => continue,
                        _ => break,
                    }
                }
            }
            ok
        }
        _ => false,
    };

    if !starttls_ok {
        return make(
            false,
            true,
            "Inconclusive (server did not accept STARTTLS preamble for injection test)".into(),
        );
    }

    // Check briefly for any coalesced/plaintext reply right after STARTTLS acceptance.
    let mut leftover = Vec::new();
    let mut peek_buf = [0u8; 1024];
    if let Ok(Ok(n)) = timeout(Duration::from_millis(120), stream.read(&mut peek_buf)).await
        && n > 0
    {
        if peek_buf[0] != 0x16 && matches_injection_reply(target.starttls, &peek_buf[..n], imap_tag)
        {
            return make(
                true,
                false,
                "Server answered pipelined plaintext command immediately after STARTTLS acceptance".into(),
            );
        }
        leftover.extend_from_slice(&peek_buf[..n]);
    }

    let prefixed = if leftover.is_empty() {
        stream
    } else {
        Box::new(PrefixedStream::new(stream, leftover))
    };

    let provider = injection_ring_provider();
    let verifier = Arc::new(NoVerifyCert {
        provider: provider.clone(),
    });
    let Ok(cfg) = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map(|b| {
            b.dangerous()
                .with_custom_certificate_verifier(verifier)
                .with_no_client_auth()
        })
    else {
        return make(
            false,
            true,
            "Inconclusive (failed to initialize rustls client config)".into(),
        );
    };

    let name_str = target.sni.as_deref().unwrap_or(target.host.as_str());
    let Ok(server_name) = ServerName::try_from(name_str.to_string()) else {
        return make(
            false,
            true,
            format!("Inconclusive (invalid TLS server name '{name_str}')"),
        );
    };

    let connector = TlsConnector::from(Arc::new(cfg));
    let mut tls = match timeout(
        engine.config().read_timeout,
        connector.connect(server_name, prefixed),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            return make(
                false,
                true,
                format!(
                    "Inconclusive (TLS handshake via rustls failed: {e}; legacy TLS 1.0/1.1 servers cannot be verified for STARTTLS injection without legacy backend)"
                ),
            );
        }
        Err(_) => {
            return make(
                false,
                true,
                "Inconclusive (TLS handshake timed out during STARTTLS injection test)".into(),
            );
        }
    };

    // Read passively for up to 750ms with zero further writes to see if the injected command executed.
    let read_budget = engine.config().read_timeout.min(Duration::from_millis(750));
    let read_deadline = Instant::now() + read_budget;
    let mut post_tls = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while post_tls.len() < 4096 {
        let rem = read_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                post_tls.extend_from_slice(&chunk[..n]);
                if matches_injection_reply(target.starttls, &post_tls, imap_tag) {
                    let _ = tls.shutdown().await;
                    return make(
                        true,
                        false,
                        "Server returned reply to pipelined pre-TLS command inside encrypted TLS session".into(),
                    );
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    let _ = tls.shutdown().await;

    make(
        false,
        false,
        "No reply to pipelined pre-TLS command observed inside TLS session".into(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::protocols::ProtocolResult;
    use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
    use futures::future::BoxFuture;
    use std::sync::Arc;

    #[tokio::test]
    async fn marks_drown_and_incomplete_cipher_or_pfs_vulns_inconclusive() {
        struct InstantCloseConnector;
        impl TransportConnector for InstantCloseConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, server_io) = tokio::io::duplex(256);
                    drop(server_io);
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine =
            ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(InstantCloseConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("inc.internal:443").unwrap();
        let protos = ProtocolsReport {
            protocols: vec![
                ProtocolResult {
                    version: TlsVersion::SslV2,
                    offered: false,
                    negotiated_cipher: None,
                    alert: None,
                    rtt_ms: Some(5000.0),
                    timed_out: true,
                    probe_error: Some("SSLv2 read timed out".into()),
                },
                ProtocolResult {
                    version: TlsVersion::Tls12,
                    offered: true,
                    negotiated_cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
                    alert: None,
                    rtt_ms: Some(5.0),
                    timed_out: false,
                    probe_error: None,
                },
            ],
            alpn_negotiated: Vec::new(),
            fallback_scsv_supported: None,
            downgrade_sentinel: None,
            wire_certs_der: Vec::new(),
            wire_ocsp_der: None,
            ocsp_ext_offered: false,
            encrypt_then_mac_supported: false,
        };
        let pfs = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: true,
            probe_errors: 2,
        };
        let vulns = run_vulns_check_with_http(
            &engine,
            addr,
            &target,
            &protos,
            &CiphersReportView {
                accepted: &[],
                incomplete: true,
            },
            &pfs,
            None,
        )
        .await
        .unwrap();

        let by_id = |id: &str| vulns.iter().find(|v| v.id == id).unwrap();
        let drown = by_id("drown_sslv2");
        assert!(!drown.vulnerable && drown.inconclusive);
        assert!(drown.detail.contains("SSLv2 read timed out"));
        for id in [
            "rc4",
            "sweet32",
            "null_anon",
            "robot",
            "beast",
            "lucky13",
            "logjam_freak",
            "fallback_scsv",
        ] {
            let v = by_id(id);
            assert!(!v.vulnerable && v.inconclusive, "{id} should be inconclusive: {v:?}");
        }
    }

    #[tokio::test]
    async fn zero_offered_protocols_marks_every_vuln_inconclusive_without_tls13_only_claim() {
        struct InstantCloseConnector;
        impl TransportConnector for InstantCloseConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, server_io) = tokio::io::duplex(256);
                    drop(server_io);
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine =
            ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(InstantCloseConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("blackhole.internal:443").unwrap();
        let protos = ProtocolsReport {
            protocols: vec![
                ProtocolResult {
                    version: TlsVersion::SslV2,
                    offered: false,
                    negotiated_cipher: None,
                    alert: None,
                    rtt_ms: Some(0.5),
                    timed_out: false,
                    probe_error: None,
                },
                ProtocolResult {
                    version: TlsVersion::SslV3,
                    offered: false,
                    negotiated_cipher: None,
                    alert: None,
                    rtt_ms: Some(0.5),
                    timed_out: false,
                    probe_error: Some("invalid TLS record header".into()),
                },
                ProtocolResult {
                    version: TlsVersion::Tls12,
                    offered: false,
                    negotiated_cipher: None,
                    alert: None,
                    rtt_ms: Some(800.0),
                    timed_out: true,
                    probe_error: Some("read timed out".into()),
                },
            ],
            alpn_negotiated: Vec::new(),
            fallback_scsv_supported: None,
            downgrade_sentinel: None,
            wire_certs_der: Vec::new(),
            wire_ocsp_der: None,
            ocsp_ext_offered: false,
            encrypt_then_mac_supported: false,
        };
        let pfs = PfsReport {
            pfs_offered: false,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let vulns = run_vulns_check_with_http(
            &engine,
            addr,
            &target,
            &protos,
            &CiphersReportView {
                accepted: &[],
                incomplete: false,
            },
            &pfs,
            None,
        )
        .await
        .unwrap();

        assert!(vulns.len() >= 15);
        for v in &vulns {
            assert!(!v.vulnerable, "{} should not be vulnerable", v.id);
            assert!(v.inconclusive, "{} should be inconclusive: {v:?}", v.id);
            assert!(
                !v.detail.contains("TLS 1.3 only"),
                "{} must not claim TLS 1.3 only: {}",
                v.id,
                v.detail
            );
        }
    }

    #[test]
    fn winshock_heuristic_handles_iis85_tls13_and_incomplete_ciphers() {
        let target = ScanTarget::parse("win.internal:443").unwrap();
        let tls12_only = ProtocolsReport {
            protocols: vec![ProtocolResult {
                version: TlsVersion::Tls12,
                offered: true,
                negotiated_cipher: Some("TLS_RSA_WITH_AES_128_CBC_SHA".into()),
                alert: None,
                rtt_ms: Some(1.0),
                timed_out: false,
                probe_error: None,
            }],
            alpn_negotiated: Vec::new(),
            fallback_scsv_supported: None,
            downgrade_sentinel: None,
            wire_certs_der: Vec::new(),
            wire_ocsp_der: None,
            ocsp_ext_offered: false,
            encrypt_then_mac_supported: false,
        };
        let pfs_empty = PfsReport {
            pfs_offered: false,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let iis85 = HttpHeadersReport {
            status_code: Some(200),
            status_line: Some("HTTP/1.1 200 OK".into()),
            server_banner: Some("Microsoft-IIS/8.5".into()),
            x_powered_by: None,
            content_encoding: None,
            breach_possible: false,
            redirect_location: None,
            hsts: crate::checks::http::HstsInfo {
                present: false,
                max_age: None,
                include_subdomains: false,
                preload: false,
                raw: None,
            },
            hpkp: None,
            hpkp_report_only: None,
            http_date: None,
            clock_skew_secs: None,
            alt_svc: None,
            http3_advertised: false,
            csp: None,
            x_frame_options: None,
            x_content_type_options: None,
            referrer_policy: None,
            permissions_policy: None,
            expect_ct: None,
            cookies: Vec::new(),
            breach_paths_compressed: Vec::new(),
            peer_certs_der: Vec::new(),
            stapled_ocsp_der: Vec::new(),
            alpn_protocol: None,
        };
        let v_iis = eval_winshock(
            &target,
            &tls12_only,
            &CiphersReportView {
                accepted: &[],
                incomplete: false,
            },
            &pfs_empty,
            Some(&iis85),
            None,
        );
        assert!(v_iis.vulnerable && !v_iis.inconclusive);
        assert!(v_iis.detail.contains("check patches locally"));

        let v_inc = eval_winshock(
            &target,
            &tls12_only,
            &CiphersReportView {
                accepted: &[],
                incomplete: true,
            },
            &pfs_empty,
            Some(&iis85),
            None,
        );
        assert!(!v_inc.vulnerable && v_inc.inconclusive);

        let mut tls13 = tls12_only;
        tls13.protocols.push(ProtocolResult {
            version: TlsVersion::Tls13,
            offered: true,
            negotiated_cipher: Some("TLS_AES_256_GCM_SHA384".into()),
            alert: None,
            rtt_ms: Some(1.0),
            timed_out: false,
            probe_error: None,
        });
        let v_13 = eval_winshock(
            &target,
            &tls13,
            &CiphersReportView {
                accepted: &[],
                incomplete: false,
            },
            &pfs_empty,
            Some(&iis85),
            None,
        );
        assert!(!v_13.vulnerable && !v_13.inconclusive);
    }

    #[tokio::test]
    async fn opossum_detects_upgrade_tls_clean_200_and_unreachable() {
        use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
        struct HttpRespConnector(Option<&'static [u8]>);
        impl TransportConnector for HttpRespConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let resp = self.0;
                Box::pin(async move {
                    let Some(bytes) = resp else {
                        return Err(ScanError::Io(std::io::Error::new(
                            std::io::ErrorKind::ConnectionRefused,
                            "refused",
                        )));
                    };
                    let (client_io, mut server_io) = tokio::io::duplex(2048);
                    tokio::spawn(async move {
                        let mut req = [0u8; 1024];
                        let _ = server_io.read(&mut req).await;
                        let _ = server_io.write_all(bytes).await;
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("opossum.internal:443").unwrap();

        let eng_vuln = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(HttpRespConnector(Some(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: TLS/1.0, HTTP/1.1\r\nConnection: Upgrade\r\n\r\n",
            ))),
        );
        let v_vuln = probe_opossum(&eng_vuln, addr, &target).await;
        assert!(v_vuln.vulnerable && !v_vuln.inconclusive);

        let eng_ok = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(HttpRespConnector(Some(b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\n"))),
        );
        let v_ok = probe_opossum(&eng_ok, addr, &target).await;
        assert!(!v_ok.vulnerable && !v_ok.inconclusive);

        let eng_down = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(HttpRespConnector(None)),
        );
        let v_down = probe_opossum(&eng_down, addr, &target).await;
        assert!(!v_down.vulnerable && v_down.inconclusive);
    }

    #[tokio::test]
    async fn starttls_injection_detects_echo_clean_silence_and_legacy_inconclusive() {
        use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
        use rcgen::{CertificateParams, DnType, KeyPair};
        use rustls::ServerConfig;
        use rustls_pki_types::PrivateKeyDer;
        use tokio_rustls::TlsAcceptor;

        #[derive(Clone, Copy)]
        enum SmtpMode {
            Injected,
            Clean,
            FailTls,
        }
        struct SmtpMockConnector {
            mode: SmtpMode,
            acceptor: TlsAcceptor,
        }
        impl TransportConnector for SmtpMockConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let mode = self.mode;
                let acceptor = self.acceptor.clone();
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(8192);
                    tokio::spawn(async move {
                        let _ = server_io.write_all(b"220 mail.internal ESMTP\r\n").await;
                        let mut buf = [0u8; 1024];
                        let _ = server_io.read(&mut buf).await;
                        let _ = server_io.write_all(b"250-mail.internal\r\n250 STARTTLS\r\n").await;
                        let _ = server_io.read(&mut buf).await;
                        let _ = server_io.write_all(b"220 Ready to start TLS\r\n").await;
                        if matches!(mode, SmtpMode::FailTls) {
                            let _ = server_io
                                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 70])
                                .await;
                            return;
                        }
                        if let Ok(mut tls) = acceptor.accept(server_io).await {
                            if matches!(mode, SmtpMode::Injected) {
                                let _ = tls.write_all(b"250-mail.internal\r\n250 SIZE\r\n").await;
                                let _ = tls.flush().await;
                            }
                            tokio::time::sleep(Duration::from_millis(200)).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let mut params = CertificateParams::new(vec!["mail.internal".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "mail.internal");
        let kp = KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let cert_der = CertificateDer::from(cert.der().to_vec());
        let key_der = PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
            kp.serialize_der(),
        ));
        let srv_cfg = ServerConfig::builder_with_provider(injection_ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));

        let addr: SocketAddr = "127.0.0.1:25".parse().unwrap();
        let target = ScanTarget::parse("mail.internal:25")
            .unwrap()
            .with_starttls(StartTlsProtocol::Smtp);
        let cfg = ProbeConfig {
            connect_timeout: Duration::from_secs(2),
            read_timeout: Duration::from_millis(400),
            ..Default::default()
        };

        let v_inj = probe_starttls_injection(
            &ProbeEngine::with_connector(
                cfg.clone(),
                Arc::new(SmtpMockConnector {
                    mode: SmtpMode::Injected,
                    acceptor: acceptor.clone(),
                }),
            ),
            addr,
            &target,
        )
        .await;
        assert!(v_inj.vulnerable && !v_inj.inconclusive);

        let v_clean = probe_starttls_injection(
            &ProbeEngine::with_connector(
                cfg.clone(),
                Arc::new(SmtpMockConnector {
                    mode: SmtpMode::Clean,
                    acceptor: acceptor.clone(),
                }),
            ),
            addr,
            &target,
        )
        .await;
        assert!(!v_clean.vulnerable && !v_clean.inconclusive);

        let v_legacy = probe_starttls_injection(
            &ProbeEngine::with_connector(
                cfg,
                Arc::new(SmtpMockConnector {
                    mode: SmtpMode::FailTls,
                    acceptor,
                }),
            ),
            addr,
            &target,
        )
        .await;
        assert!(!v_legacy.vulnerable && v_legacy.inconclusive);
    }

    #[tokio::test]
    async fn ids_friendly_skips_aggressive_probes_as_inconclusive() {
        struct FailIfCalledConnector;
        impl TransportConnector for FailIfCalledConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (c, s) = tokio::io::duplex(256);
                    drop(s);
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let engine =
            ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(FailIfCalledConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("ids.internal:443").unwrap();
        let protos = ProtocolsReport {
            protocols: vec![ProtocolResult {
                version: TlsVersion::Tls12,
                offered: true,
                negotiated_cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
                alert: None,
                rtt_ms: Some(1.0),
                timed_out: false,
                probe_error: None,
            }],
            alpn_negotiated: Vec::new(),
            fallback_scsv_supported: None,
            downgrade_sentinel: None,
            wire_certs_der: Vec::new(),
            wire_ocsp_der: None,
            ocsp_ext_offered: false,
            encrypt_then_mac_supported: false,
        };
        let pfs = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let vulns = run_vulns_check_with_options(
            &engine,
            addr,
            &target,
            &protos,
            &CiphersReportView {
                accepted: &[],
                incomplete: false,
            },
            &pfs,
            None,
            None,
            true,
            true,
        )
        .await
        .unwrap();
        for id in [
            "heartbleed_ext",
            "ccs_injection",
            "robot",
            "client_renego",
            "opossum",
        ] {
            let v = vulns.iter().find(|v| v.id == id).expect(id);
            assert!(!v.vulnerable && v.inconclusive, "{id}: {v:?}");
            assert!(v.detail.contains("--ids-friendly"), "{id}: {}", v.detail);
        }
    }
}
