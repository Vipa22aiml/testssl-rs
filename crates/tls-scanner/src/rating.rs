use crate::checks::certs::CertsReport;
use crate::checks::ciphers::CiphersReport;
use crate::checks::http::HttpHeadersReport;
use crate::checks::pfs::PfsReport;
use crate::checks::protocols::ProtocolsReport;
use crate::checks::vulns::VulnerabilityStatus;
use serde::{Deserialize, Serialize};
use tls_wire::{CipherCategory, TlsVersion};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GradeReport {
    pub grade: String,
    pub overall_score: u8,
    pub protocol_score: u8,
    pub key_exchange_score: u8,
    pub cipher_strength_score: u8,
    pub cert_trust_score: u8,
    pub cap_reasons: Vec<String>,
    #[serde(default)]
    pub partial: bool,
    #[serde(default)]
    pub inconclusive_reasons: Vec<String>,
}

pub fn compute_grade(
    protocols: Option<&ProtocolsReport>,
    ciphers: Option<&CiphersReport>,
    pfs: Option<&PfsReport>,
    certs: Option<&CertsReport>,
    vulns: Option<&[VulnerabilityStatus]>,
    http: Option<&HttpHeadersReport>,
) -> GradeReport {
    compute_grade_with_errors(protocols, ciphers, pfs, certs, vulns, http, None, None)
}

#[allow(clippy::too_many_arguments)]
pub fn compute_grade_with_errors(
    protocols: Option<&ProtocolsReport>,
    ciphers: Option<&CiphersReport>,
    pfs: Option<&PfsReport>,
    certs: Option<&CertsReport>,
    vulns: Option<&[VulnerabilityStatus]>,
    http: Option<&HttpHeadersReport>,
    certs_error: Option<&str>,
    http_error: Option<&str>,
) -> GradeReport {
    let mut cap_reasons: Vec<String> = Vec::new();
    let mut inconclusive_reasons: Vec<String> = Vec::new();
    let mut partial = false;
    let mut max_grade_rank: u8 = 10; // 10=A+, 9=A, 8=A-, 7=B, 6=C, 5=D, 4=E, 3=F, 1=T
    let mut weighted_sum: u32 = 0;
    let mut total_weight: u32 = 0;
    let mut core_evaluated = false;
    let mut capped_sslv2 = false;
    let mut capped_sslv3 = false;
    let mut capped_dhe = false;
    let mut capped_null_anon = false;
    let mut capped_rc4 = false;
    let mut capped_3des = false;

    let any_proto_offered = protocols.is_some_and(|pr| pr.protocols.iter().any(|p| p.offered));
    let any_proto_inconclusive = protocols.is_some_and(|pr| {
        pr.protocols
            .iter()
            .any(|p| !p.offered && (p.timed_out || p.probe_error.is_some()))
    });

    // 1. Protocol score
    let protocol_score = if let Some(pr) = protocols {
        let has = |v: TlsVersion| pr.protocols.iter().any(|p| p.version == v && p.offered);
        let inc = |v: TlsVersion| {
            pr.protocols
                .iter()
                .any(|p| p.version == v && !p.offered && (p.timed_out || p.probe_error.is_some()))
        };
        if !any_proto_offered {
            if any_proto_inconclusive {
                for p in pr
                    .protocols
                    .iter()
                    .filter(|p| !p.offered && (p.timed_out || p.probe_error.is_some()))
                {
                    let reason = p.probe_error.as_deref().unwrap_or("read timed out");
                    inconclusive_reasons.push(format!("{} probe inconclusive ({reason})", p.version.label()));
                }
            } else {
                inconclusive_reasons.push("No SSL/TLS protocol negotiated".into());
            }
            0
        } else {
            core_evaluated = true;
            if any_proto_inconclusive {
                partial = true;
                for p in pr
                    .protocols
                    .iter()
                    .filter(|p| !p.offered && (p.timed_out || p.probe_error.is_some()))
                {
                    let reason = p.probe_error.as_deref().unwrap_or("read timed out");
                    inconclusive_reasons.push(format!("{} probe inconclusive ({reason})", p.version.label()));
                }
            }
            let mut score: u8 = if has(TlsVersion::Tls13) {
                100
            } else if has(TlsVersion::Tls12) {
                95
            } else if has(TlsVersion::Tls11) {
                70
            } else if has(TlsVersion::Tls10) {
                65
            } else {
                0
            };
            if has(TlsVersion::SslV2) {
                score = 0;
                max_grade_rank = max_grade_rank.min(3);
                capped_sslv2 = true;
                cap_reasons.push("SSLv2 enabled (DROWN; capped at F)".into());
            }
            if has(TlsVersion::SslV3) {
                score = score.min(20);
                max_grade_rank = max_grade_rank.min(3);
                capped_sslv3 = true;
                cap_reasons.push("SSLv3 enabled (POODLE; capped at F)".into());
            }
            if has(TlsVersion::Tls10) || has(TlsVersion::Tls11) {
                score = score.min(80);
                max_grade_rank = max_grade_rank.min(7);
                cap_reasons.push("Deprecated TLS 1.0/1.1 offered (capped at B)".into());
            }
            if !has(TlsVersion::Tls12) && !has(TlsVersion::Tls13) {
                if inc(TlsVersion::Tls12) || inc(TlsVersion::Tls13) {
                    max_grade_rank = max_grade_rank.min(9);
                    inconclusive_reasons.push("TLS 1.2/1.3 support unconfirmed (probe inconclusive)".into());
                } else {
                    max_grade_rank = max_grade_rank.min(5);
                    cap_reasons.push("No TLS 1.2 or TLS 1.3 support (capped at D)".into());
                }
            } else if inc(TlsVersion::Tls13) || inc(TlsVersion::Tls12) {
                max_grade_rank = max_grade_rank.min(9);
            }
            weighted_sum += score as u32 * 30;
            total_weight += 30;
            score
        }
    } else {
        0
    };

    let protocols_all_empty = protocols.is_some() && !any_proto_offered;

    // 2. Key exchange score
    let key_exchange_score = if let Some(pf) = pfs {
        let suppress_no_pfs = !pf.pfs_offered
            && (protocols_all_empty
                || ciphers.is_some_and(|c| c.incomplete || c.accepted.is_empty()));
        if pf.incomplete {
            partial = true;
            max_grade_rank = max_grade_rank.min(9);
            inconclusive_reasons.push(format!(
                "PFS/DHE group probing incomplete ({} probe errors)",
                pf.probe_errors
            ));
        }
        if protocols_all_empty || suppress_no_pfs {
            0
        } else {
            core_evaluated = true;
            let score = if !pf.pfs_offered {
                max_grade_rank = max_grade_rank.min(7);
                cap_reasons.push("No Forward Secrecy cipher suites (capped at B)".into());
                75
            } else if pf.dhe_min_bits.is_some_and(|b| b < 2048) {
                max_grade_rank = max_grade_rank.min(3);
                capped_dhe = true;
                cap_reasons.push("Weak DHE < 2048 bits (LOGJAM; capped at F)".into());
                20
            } else {
                100
            };
            weighted_sum += score as u32 * 30;
            total_weight += 30;
            score
        }
    } else {
        0
    };

    // 3. Cipher strength score
    let cipher_strength_score = if let Some(cr) = ciphers {
        if cr.incomplete {
            partial = true;
            max_grade_rank = max_grade_rank.min(9);
            inconclusive_reasons.push(format!(
                "Cipher enumeration incomplete ({} probe errors)",
                cr.probe_errors
            ));
        }
        if protocols_all_empty || (cr.accepted.is_empty() && cr.incomplete) {
            0
        } else {
            core_evaluated = true;
            let score = if cr.accepted.is_empty() {
                cap_reasons.push("No accepted cipher suites observed".into());
                0
            } else {
                let has_null_or_export = cr
                    .accepted
                    .iter()
                    .any(|c| matches!(c.category, CipherCategory::Null | CipherCategory::Export));
                let has_anon = cr.accepted.iter().any(|c| c.category == CipherCategory::Anon);
                let has_low = cr.accepted.iter().any(|c| c.category == CipherCategory::Low);
                let has_rc4 = cr.accepted.iter().any(|c| c.is_rc4);
                let has_3des = cr.accepted.iter().any(|c| c.is_3des);
                let all_aead = cr.accepted.iter().all(|c| c.is_aead);

                if has_null_or_export || has_anon {
                    max_grade_rank = max_grade_rank.min(3);
                    capped_null_anon = true;
                    cap_reasons.push("NULL, EXPORT, or ANON cipher suite accepted (capped at F)".into());
                    0
                } else if has_low {
                    max_grade_rank = max_grade_rank.min(4);
                    cap_reasons.push("LOW (<64-bit) cipher suite accepted (capped at E)".into());
                    30
                } else if has_rc4 {
                    max_grade_rank = max_grade_rank.min(7);
                    capped_rc4 = true;
                    cap_reasons.push("RC4 cipher suite accepted (capped at B)".into());
                    60
                } else if has_3des {
                    max_grade_rank = max_grade_rank.min(7);
                    capped_3des = true;
                    cap_reasons.push("3DES (SWEET32) cipher suite accepted (capped at B)".into());
                    70
                } else if !all_aead {
                    max_grade_rank = max_grade_rank.min(9);
                    cap_reasons.push("Non-AEAD cipher suite accepted (capped at A)".into());
                    90
                } else {
                    100
                }
            };
            weighted_sum += score as u32 * 40;
            total_weight += 40;
            score
        }
    } else {
        0
    };

    // 4. Certificate trust score (treat missing/empty chain as unevaluated, never 95/A+)
    let mut trust_issue = false;
    let cert_trust_opt = if let Some(cr) = certs {
        if cr.chain_length == 0 {
            partial = true;
            max_grade_rank = max_grade_rank.min(9);
            inconclusive_reasons.push("Certificate chain unavailable; trust not verified".into());
            None
        } else {
            core_evaluated = true;
            let live_revoked = cr
                .live_ocsp_status
                .as_deref()
                .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"))
                || cr
                    .live_crl_status
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"));
            if live_revoked {
                max_grade_rank = max_grade_rank.min(3);
                cap_reasons.push("Certificate revoked per live OCSP/CRL check (capped at F)".into());
                Some(0)
            } else if cr.expired_or_not_yet_valid || cr.weak_leaf_key || cr.weak_signature_in_chain {
                max_grade_rank = max_grade_rank.min(3);
                cap_reasons.push(
                    "Expired cert, weak leaf key, or weak SHA-1/MD5 signature (capped at F)".into(),
                );
                Some(0)
            } else if !cr.trust_verified || !cr.hostname_matched {
                trust_issue = true;
                max_grade_rank = max_grade_rank.min(1);
                cap_reasons.push("Untrusted chain or hostname mismatch (T)".into());
                Some(20)
            } else {
                Some(100)
            }
        }
    } else if let Some(err) = certs_error {
        partial = true;
        max_grade_rank = max_grade_rank.min(9);
        inconclusive_reasons.push(format!("Certificate trust not verified ({err})"));
        None
    } else {
        None
    };
    let cert_trust_score = cert_trust_opt.unwrap_or(0);

    if !core_evaluated {
        let reasons = if protocols.is_some() && !any_proto_offered {
            if any_proto_inconclusive {
                vec!["Target unreachable or all protocol probes inconclusive".into()]
            } else {
                vec!["No SSL/TLS protocol negotiated".into()]
            }
        } else {
            vec!["No core security sections were evaluated".into()]
        };
        return GradeReport {
            grade: "N/A".into(),
            overall_score: 0,
            protocol_score: 0,
            key_exchange_score: 0,
            cipher_strength_score: 0,
            cert_trust_score: 0,
            cap_reasons: reasons,
            partial: false,
            inconclusive_reasons,
        };
    }

    // 5. Vulnerabilities & HSTS caps (skip duplicates already explained above)
    if let Some(vs) = vulns {
        for v in vs.iter().filter(|v| v.vulnerable) {
            match v.id.as_str() {
                "poodle_sslv3" if capped_sslv3 => continue,
                "drown_sslv2" if capped_sslv2 => continue,
                "logjam_freak" if capped_dhe => continue,
                "null_anon" if capped_null_anon => continue,
                "rc4" if capped_rc4 => continue,
                "sweet32" if capped_3des => continue,
                "ccs_injection" | "ticketbleed" | "robot" | "crime_tls" | "poodle_sslv3"
                | "drown_sslv2" | "drown_cross_host" | "opossum" | "null_anon"
                | "logjam_freak" => {
                    max_grade_rank = max_grade_rank.min(3);
                    cap_reasons.push(format!("Vulnerable to {} (capped at F)", v.name));
                }
                "heartbleed_ext" => {
                    max_grade_rank = max_grade_rank.min(7);
                    cap_reasons.push("TLS Heartbeat extension enabled (capped at B)".into());
                }
                "rc4" | "sweet32" => {
                    max_grade_rank = max_grade_rank.min(7);
                    cap_reasons.push(format!("Vulnerable to {} (capped at B)", v.name));
                }
                "secure_renego" | "fallback_scsv" | "client_renego" | "starttls_injection" => {
                    max_grade_rank = max_grade_rank.min(6);
                    cap_reasons.push(format!("{} (capped at C)", v.name));
                }
                "beast" | "lucky13" | "breach" => {
                    max_grade_rank = max_grade_rank.min(8);
                    cap_reasons.push(format!("{} (capped at A-)", v.name));
                }
                // "winshock" is a zero-packet heuristic only: do NOT cap grade at F.
                "winshock" => {}
                _ => {}
            }
        }
    }

    // A+ requires HSTS >= 6 months when HTTP headers were evaluated
    if let Some(h) = http {
        let strong_hsts = h.hsts.present && h.hsts.max_age.unwrap_or(0) >= 15_552_000;
        if !strong_hsts && max_grade_rank > 9 {
            max_grade_rank = 9;
            cap_reasons.push("Missing or short HSTS (< 180 days; capped at A)".into());
        }
    } else if let Some(err) = http_error {
        partial = true;
        max_grade_rank = max_grade_rank.min(9);
        inconclusive_reasons.push(format!("HTTP headers failed ({err}; HSTS unconfirmed)"));
    } else if max_grade_rank > 9 {
        max_grade_rank = 9;
        cap_reasons.push("HTTP headers not evaluated; HSTS unconfirmed (capped at A)".into());
    }

    let base_score = if total_weight > 0 {
        (weighted_sum / total_weight) as u8
    } else {
        cert_trust_opt.unwrap_or(0)
    };
    let overall_score = match cert_trust_opt {
        Some(cs) => base_score.min(cs),
        None => base_score,
    };

    let score_rank = match overall_score {
        95..=100 => 10,
        85..=94 => 9,
        80..=84 => 8,
        65..=79 => 7,
        50..=64 => 6,
        35..=49 => 5,
        20..=34 => 4,
        _ => 3,
    };

    let final_rank = if trust_issue {
        1
    } else {
        score_rank.min(max_grade_rank)
    };

    let grade = match final_rank {
        10 => "A+",
        9 => "A",
        8 => "A-",
        7 => "B",
        6 => "C",
        5 => "D",
        4 => "E",
        3 => "F",
        _ => "T",
    }
    .to_string();

    GradeReport {
        grade,
        overall_score,
        protocol_score,
        key_exchange_score,
        cipher_strength_score,
        cert_trust_score,
        cap_reasons,
        partial,
        inconclusive_reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::http::{HstsInfo, HttpHeadersReport};
    use crate::checks::protocols::ProtocolResult;

    #[test]
    fn grades_a_plus_with_hsts_and_valid_cert_and_caps_sslv3_at_f() {
        let protos_ok = ProtocolsReport {
            protocols: vec![
                ProtocolResult {
                    version: TlsVersion::Tls13,
                    offered: true,
                    negotiated_cipher: Some("TLS_AES_256_GCM_SHA384".into()),
                    alert: None,
                    rtt_ms: Some(1.0),
                    timed_out: false,
                    probe_error: None,
                },
                ProtocolResult {
                    version: TlsVersion::Tls12,
                    offered: true,
                    negotiated_cipher: Some("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()),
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
            ocsp_ext_offered: true,
            encrypt_then_mac_supported: true,
        };
        let pfs_ok = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let certs_ok = CertsReport {
            chain_length: 2,
            certs: Vec::new(),
            hostname_matched: true,
            trust_verified: true,
            trust_error: None,
            weak_leaf_key: false,
            weak_signature_in_chain: false,
            expired_or_not_yet_valid: false,
            ocsp_stapling_offered: true,
            ocsp_stapling_response_bytes: None,
            ocsp_status: None,
            store_trust: Vec::new(),
            live_ocsp_status: None,
            live_crl_status: None,
            revocation_errors: Vec::new(),
        };
        let http_hsts = HttpHeadersReport {
            status_code: Some(200),
            status_line: None,
            server_banner: None,
            x_powered_by: None,
            content_encoding: None,
            breach_possible: false,
            redirect_location: None,
            hsts: HstsInfo {
                present: true,
                max_age: Some(31_536_000),
                include_subdomains: true,
                preload: true,
                raw: Some("max-age=31536000".into()),
            },
            csp: None,
            x_frame_options: None,
            x_content_type_options: None,
            referrer_policy: None,
            permissions_policy: None,
            expect_ct: None,
            hpkp: None,
            hpkp_report_only: None,
            http_date: None,
            clock_skew_secs: None,
            alt_svc: None,
            http3_advertised: false,
            cookies: Vec::new(),
            breach_paths_compressed: Vec::new(),
            peer_certs_der: Vec::new(),
            stapled_ocsp_der: Vec::new(),
            alpn_protocol: None,
        };

        let a_plus = compute_grade(
            Some(&protos_ok),
            None,
            Some(&pfs_ok),
            Some(&certs_ok),
            Some(&[]),
            Some(&http_hsts),
        );
        assert_eq!(a_plus.grade, "A+");

        let mut protos_sslv3 = protos_ok;
        protos_sslv3.protocols.push(ProtocolResult {
            version: TlsVersion::SslV3,
            offered: true,
            negotiated_cipher: Some("TLS_RSA_WITH_AES_128_CBC_SHA".into()),
            alert: None,
            rtt_ms: Some(1.0),
            timed_out: false,
            probe_error: None,
        });
        let f_grade = compute_grade(
            Some(&protos_sslv3),
            None,
            Some(&pfs_ok),
            Some(&certs_ok),
            Some(&[]),
            Some(&http_hsts),
        );
        assert_eq!(f_grade.grade, "F");
    }

    #[test]
    fn returns_na_without_core_sections_and_caps_dhe1024_rc4_sweet32() {
        let na = compute_grade(None, None, None, None, None, None);
        assert_eq!(na.grade, "N/A");
        assert_eq!(na.overall_score, 0);

        let empty_certs = CertsReport {
            chain_length: 0,
            certs: Vec::new(),
            hostname_matched: false,
            trust_verified: false,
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
        let na_empty_cert = compute_grade(None, None, None, Some(&empty_certs), None, None);
        assert_eq!(na_empty_cert.grade, "N/A");

        let dhe_1024 = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: Some(1024),
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let f_dhe = compute_grade(None, None, Some(&dhe_1024), None, None, None);
        assert_eq!(f_dhe.grade, "F");

        let pfs_ok = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let vulns = vec![
            VulnerabilityStatus {
                id: "rc4".into(),
                name: "RC4 Ciphers".into(),
                vulnerable: true,
                inconclusive: false,
                detail: "rc4".into(),
            },
            VulnerabilityStatus {
                id: "sweet32".into(),
                name: "SWEET32".into(),
                vulnerable: true,
                inconclusive: false,
                detail: "3des".into(),
            },
        ];
        let b_grade = compute_grade(None, None, Some(&pfs_ok), None, Some(&vulns), None);
        assert_eq!(b_grade.grade, "B");
        assert!(b_grade.cap_reasons.iter().any(|r| r.contains("RC4")));
        assert!(b_grade.cap_reasons.iter().any(|r| r.contains("SWEET32")));
    }

    fn mk_proto(
        version: TlsVersion,
        offered: bool,
        timed_out: bool,
        probe_error: Option<&str>,
    ) -> ProtocolResult {
        ProtocolResult {
            version,
            offered,
            negotiated_cipher: offered.then(|| "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA".into()),
            alert: (!offered && !timed_out && probe_error.is_none())
                .then(|| "handshake_failure".into()),
            rtt_ms: Some(10.0),
            timed_out,
            probe_error: probe_error.map(str::to_string),
        }
    }

    fn mk_protos(list: Vec<ProtocolResult>) -> ProtocolsReport {
        ProtocolsReport {
            protocols: list,
            alpn_negotiated: Vec::new(),
            fallback_scsv_supported: None,
            downgrade_sentinel: None,
            wire_certs_der: Vec::new(),
            wire_ocsp_der: None,
            ocsp_ext_offered: false,
            encrypt_then_mac_supported: false,
        }
    }

    fn mk_hsts_http() -> HttpHeadersReport {
        HttpHeadersReport {
            status_code: Some(200),
            status_line: Some("HTTP/1.1 200 OK".into()),
            server_banner: None,
            x_powered_by: None,
            content_encoding: None,
            breach_possible: false,
            redirect_location: None,
            hsts: HstsInfo {
                present: true,
                max_age: Some(31_536_000),
                include_subdomains: true,
                preload: true,
                raw: Some("max-age=31536000; includeSubDomains; preload".into()),
            },
            csp: None,
            x_frame_options: None,
            x_content_type_options: None,
            referrer_policy: None,
            permissions_policy: None,
            expect_ct: None,
            hpkp: None,
            hpkp_report_only: None,
            http_date: None,
            clock_skew_secs: None,
            alt_svc: None,
            http3_advertised: false,
            cookies: Vec::new(),
            breach_paths_compressed: Vec::new(),
            peer_certs_der: Vec::new(),
            stapled_ocsp_der: Vec::new(),
            alpn_protocol: None,
        }
    }

    #[test]
    fn unreachable_and_all_rejected_protocols_grade_na_without_bogus_caps() {
        let timed_out_protos = mk_protos(vec![
            mk_proto(TlsVersion::SslV2, false, true, Some("SSLv2 read timed out")),
            mk_proto(TlsVersion::SslV3, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls10, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls11, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls12, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls13, false, true, Some("read timed out")),
        ]);
        let empty_ciphers = CiphersReport {
            accepted: Vec::new(),
            server_cipher_order: None,
            preferred_cipher: None,
            incomplete: false,
            probe_errors: 0,
            rejected: Vec::new(),
        };
        let empty_pfs = PfsReport {
            pfs_offered: false,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let g = compute_grade_with_errors(
            Some(&timed_out_protos),
            Some(&empty_ciphers),
            Some(&empty_pfs),
            None,
            Some(&[]),
            None,
            Some("timed out"),
            Some("timed out"),
        );
        assert_eq!(g.grade, "N/A");
        assert_eq!(g.overall_score, 0);
        assert!(!g.cap_reasons.iter().any(|r| r.contains("TLS 1.2 or TLS 1.3")));
        assert!(!g.cap_reasons.iter().any(|r| r.contains("Forward Secrecy")));
        assert!(!g.cap_reasons.iter().any(|r| r.contains("No accepted cipher")));
        assert!(g.inconclusive_reasons.iter().any(|r| r.contains("SSLv2")));

        let rejected_protos = mk_protos(vec![
            mk_proto(TlsVersion::SslV3, false, false, None),
            mk_proto(TlsVersion::Tls10, false, false, None),
            mk_proto(TlsVersion::Tls11, false, false, None),
            mk_proto(TlsVersion::Tls12, false, false, None),
            mk_proto(TlsVersion::Tls13, false, false, None),
        ]);
        let g_rej = compute_grade(
            Some(&rejected_protos),
            Some(&empty_ciphers),
            Some(&empty_pfs),
            None,
            None,
            None,
        );
        assert_eq!(g_rej.grade, "N/A");
        assert_eq!(g_rej.overall_score, 0);
        assert!(g_rej.cap_reasons.iter().any(|r| r.contains("No SSL/TLS protocol")));
    }

    #[test]
    fn partial_timeouts_suppress_d_cap_and_cap_incomplete_sections_at_a() {
        let wrong_host_protos = mk_protos(vec![
            mk_proto(TlsVersion::SslV2, false, true, Some("SSLv2 read timed out")),
            mk_proto(TlsVersion::SslV3, false, false, None),
            mk_proto(TlsVersion::Tls10, true, false, None),
            mk_proto(TlsVersion::Tls11, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls12, false, true, Some("read timed out")),
            mk_proto(TlsVersion::Tls13, false, false, None),
        ]);
        let wrong_host_cert = CertsReport {
            chain_length: 2,
            certs: Vec::new(),
            hostname_matched: false,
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
        let g_t = compute_grade(
            Some(&wrong_host_protos),
            None,
            None,
            Some(&wrong_host_cert),
            None,
            None,
        );
        assert_eq!(g_t.grade, "T");
        assert!(g_t.partial);
        assert!(g_t.cap_reasons.iter().any(|r| r.contains("Deprecated TLS 1.0/1.1")));
        assert!(!g_t.cap_reasons.iter().any(|r| r.contains("No TLS 1.2 or TLS 1.3")));
        assert!(g_t.inconclusive_reasons.iter().any(|r| r.contains("TLSv1.1")));
        assert!(g_t.inconclusive_reasons.iter().any(|r| r.contains("TLSv1.2")));

        let valid_cert = CertsReport {
            hostname_matched: true,
            ..wrong_host_cert
        };
        let g_b = compute_grade(
            Some(&wrong_host_protos),
            None,
            None,
            Some(&valid_cert),
            None,
            Some(&mk_hsts_http()),
        );
        assert_eq!(g_b.grade, "B");
        assert!(g_b.partial);
        assert!(!g_b.cap_reasons.iter().any(|r| r.contains("No TLS 1.2 or TLS 1.3")));

        // TLS 1.2 offered + TLS 1.3 timed out -> capped at A (not A+), partial=true
        let tls12_13_to = mk_protos(vec![
            mk_proto(TlsVersion::Tls12, true, false, None),
            mk_proto(TlsVersion::Tls13, false, true, Some("read timed out")),
        ]);
        let g_a = compute_grade(
            Some(&tls12_13_to),
            None,
            None,
            Some(&valid_cert),
            None,
            Some(&mk_hsts_http()),
        );
        assert_eq!(g_a.grade, "A");
        assert!(g_a.partial);
        assert!(g_a.inconclusive_reasons.iter().any(|r| r.contains("TLSv1.3")));

        // Incomplete ciphers + incomplete pfs with empty accepted -> skip bogus 0 / no-PFS caps
        let inc_ciphers = CiphersReport {
            accepted: Vec::new(),
            server_cipher_order: None,
            preferred_cipher: None,
            incomplete: true,
            probe_errors: 3,
            rejected: Vec::new(),
        };
        let inc_pfs = PfsReport {
            pfs_offered: false,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: true,
            probe_errors: 2,
        };
        let modern = mk_protos(vec![mk_proto(TlsVersion::Tls13, true, false, None)]);
        let g_inc = compute_grade(
            Some(&modern),
            Some(&inc_ciphers),
            Some(&inc_pfs),
            Some(&valid_cert),
            None,
            Some(&mk_hsts_http()),
        );
        assert_eq!(g_inc.grade, "A");
        assert!(g_inc.partial);
        assert!(!g_inc.cap_reasons.iter().any(|r| r.contains("Forward Secrecy")));
        assert!(!g_inc.cap_reasons.iter().any(|r| r.contains("No accepted cipher")));

        // certs_error and http_error individually cap at A and mark partial=true
        let g_ce = compute_grade_with_errors(
            Some(&modern),
            None,
            None,
            None,
            None,
            Some(&mk_hsts_http()),
            Some("handshake failed"),
            None,
        );
        assert_eq!(g_ce.grade, "A");
        assert!(g_ce.partial);
        assert!(g_ce.inconclusive_reasons.iter().any(|r| r.contains("Certificate trust")));

        let g_he = compute_grade_with_errors(
            Some(&modern),
            None,
            None,
            Some(&valid_cert),
            None,
            None,
            None,
            Some("HTTP read timed out"),
        );
        assert_eq!(g_he.grade, "A");
        assert!(g_he.partial);
        assert!(g_he.inconclusive_reasons.iter().any(|r| r.contains("HTTP headers failed")));
    }

    #[test]
    fn caps_opossum_drown_cross_host_and_live_revoked_at_f_starttls_at_c_and_winshock_non_f() {
        let protos = mk_protos(vec![
            mk_proto(TlsVersion::Tls13, true, false, None),
            mk_proto(TlsVersion::Tls12, true, false, None),
        ]);
        let pfs = PfsReport {
            pfs_offered: true,
            supported_groups: Vec::new(),
            dhe_min_bits: None,
            dhe_common_prime: None,
            incomplete: false,
            probe_errors: 0,
        };
        let valid_cert = CertsReport {
            chain_length: 2,
            certs: Vec::new(),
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
        let http = mk_hsts_http();

        let winshock_v = vec![VulnerabilityStatus {
            id: "winshock".into(),
            name: "Winshock (CVE-2014-6321, heuristic)".into(),
            vulnerable: true,
            inconclusive: false,
            detail: "Heuristic indicator only — check patches locally".into(),
        }];
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&valid_cert), Some(&winshock_v), Some(&http)).grade,
            "A+"
        );

        let inj_v = vec![VulnerabilityStatus {
            id: "starttls_injection".into(),
            name: "STARTTLS Injection (CVE-2011-0411)".into(),
            vulnerable: true,
            inconclusive: false,
            detail: "injected".into(),
        }];
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&valid_cert), Some(&inj_v), Some(&http)).grade,
            "C"
        );

        let op_v = vec![VulnerabilityStatus {
            id: "opossum".into(),
            name: "Opossum (CVE-2025-49812)".into(),
            vulnerable: true,
            inconclusive: false,
            detail: "Upgrade: TLS/1.0".into(),
        }];
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&valid_cert), Some(&op_v), Some(&http)).grade,
            "F"
        );

        let dch_v = vec![VulnerabilityStatus {
            id: "drown_cross_host".into(),
            name: "DROWN (Cross-Host RSA Key Reuse)".into(),
            vulnerable: true,
            inconclusive: false,
            detail: "shared".into(),
        }];
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&valid_cert), Some(&dch_v), Some(&http)).grade,
            "F"
        );

        let ocsp_rev = CertsReport {
            live_ocsp_status: Some("successful: revoked".into()),
            ..valid_cert.clone()
        };
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&ocsp_rev), Some(&[]), Some(&http)).grade,
            "F"
        );
        let crl_rev = CertsReport {
            live_crl_status: Some("revoked".into()),
            ..valid_cert
        };
        assert_eq!(
            compute_grade(Some(&protos), None, Some(&pfs), Some(&crl_rev), Some(&[]), Some(&http)).grade,
            "F"
        );
    }
}
