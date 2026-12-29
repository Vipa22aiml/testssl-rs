use crate::checks::certs::CertsReport;
use crate::checks::ciphers::CiphersReport;
use crate::checks::client_sim::ClientSimulationResult;
use crate::checks::dns::DnsReport;
use crate::checks::http::HttpHeadersReport;
use crate::checks::pfs::PfsReport;
use crate::checks::protocols::ProtocolsReport;
use crate::checks::server_defaults::ServerDefaultsReport;
use crate::checks::vulns::VulnerabilityStatus;
use crate::rating::GradeReport;
use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::str::FromStr;
use tls_wire::{CipherCategory, TlsVersion};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

impl FromStr for ColorMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "always" | "yes" | "1" | "2" => Ok(Self::Always),
            "never" | "no" | "0" => Ok(Self::Never),
            other => Err(format!(
                "invalid --color value '{other}' (expected auto, always, or never)"
            )),
        }
    }
}

impl ColorMode {
    pub fn should_color_stdout(self) -> bool {
        match self {
            Self::Always => true,
            Self::Never => false,
            Self::Auto => std::io::stdout().is_terminal(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Ok,
    Info,
    Warn,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CipherMapping {
    #[default]
    Iana,
    Openssl,
}

impl FromStr for CipherMapping {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "iana" | "rfc" => Ok(Self::Iana),
            "openssl" => Ok(Self::Openssl),
            other => Err(format!(
                "invalid --mapping value '{other}' (expected iana or openssl)"
            )),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RenderOptions {
    pub color: ColorMode,
    pub colorblind: bool,
    pub mapping: CipherMapping,
    pub wide: bool,
    pub hints: bool,
    pub min_severity: Option<Severity>,
}

impl Default for RenderOptions {
    fn default() -> Self {
        Self {
            color: ColorMode::Never,
            colorblind: false,
            mapping: CipherMapping::Iana,
            wide: false,
            hints: false,
            min_severity: None,
        }
    }
}

impl Severity {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        }
    }

    fn ansi_wrap_cb(self, text: &str, use_color: bool, colorblind: bool) -> String {
        if !use_color {
            return text.to_string();
        }
        let code = if colorblind {
            match self {
                Self::Ok => "34",       // blue instead of green
                Self::Info => "36",     // cyan
                Self::Warn => "35",     // magenta
                Self::Low => "33",      // amber
                Self::Medium => "1;33", // bold amber
                Self::High => "33",     // amber instead of red
                Self::Critical => "1;35", // bold magenta instead of bold red
            }
        } else {
            match self {
                Self::Ok => "32",
                Self::Info => "36",
                Self::Warn => "35",
                Self::Low => "33",
                Self::Medium => "1;33",
                Self::High => "31",
                Self::Critical => "1;31",
            }
        };
        format!("\x1b[{code}m{text}\x1b[0m")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub section: String,
    pub severity: Severity,
    pub finding: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub target: String,
    pub port: u16,
    pub scanned_ip: String,
    pub resolved_ips: Vec<String>,
    pub starttls: String,
    pub scan_duration_ms: u64,
    pub protocols: Option<ProtocolsReport>,
    pub ciphers: Option<CiphersReport>,
    pub pfs: Option<PfsReport>,
    pub server_defaults: Option<ServerDefaultsReport>,
    pub certs: Option<CertsReport>,
    #[serde(default)]
    pub certs_error: Option<String>,
    pub http_headers: Option<HttpHeadersReport>,
    #[serde(default)]
    pub http_error: Option<String>,
    pub dns: Option<DnsReport>,
    pub vulnerabilities: Option<Vec<VulnerabilityStatus>>,
    pub client_simulations: Option<Vec<ClientSimulationResult>>,
    pub rating: Option<GradeReport>,
    pub findings: Vec<Finding>,
}

impl ScanReport {
    pub fn build_findings(&mut self) {
        let mut findings = Vec::new();

        if let Some(protos) = &self.protocols {
            for p in &protos.protocols {
                let inconclusive = !p.offered && (p.timed_out || p.probe_error.is_some());
                let sev = if inconclusive {
                    Severity::Warn
                } else {
                    match (p.version, p.offered) {
                        (TlsVersion::SslV2 | TlsVersion::SslV3, true) => Severity::Critical,
                        (TlsVersion::Tls10 | TlsVersion::Tls11, true) => Severity::Medium,
                        (TlsVersion::Tls12 | TlsVersion::Tls13, true) => Severity::Ok,
                        (TlsVersion::Tls12, false) => Severity::Warn,
                        (TlsVersion::Tls13, false) => Severity::Info,
                        _ => Severity::Ok,
                    }
                };
                findings.push(Finding {
                    id: format!("proto_{}", p.version.label().to_ascii_lowercase()),
                    section: "protocols".into(),
                    severity: sev,
                    finding: if p.offered {
                        format!(
                            "{} offered ({})",
                            p.version.label(),
                            p.negotiated_cipher.as_deref().unwrap_or("unknown")
                        )
                    } else if inconclusive {
                        let reason = p.probe_error.as_deref().unwrap_or(if p.timed_out {
                            "timeout"
                        } else {
                            "probe error"
                        });
                        format!("{} inconclusive ({reason})", p.version.label())
                    } else {
                        format!("{} not offered", p.version.label())
                    },
                });
            }
            if !protos.alpn_negotiated.is_empty() {
                findings.push(Finding {
                    id: "alpn".into(),
                    section: "protocols".into(),
                    severity: Severity::Info,
                    finding: format!("ALPN negotiated: {}", protos.alpn_negotiated.join(", ")),
                });
            }
        }

        if let Some(ciphers) = &self.ciphers {
            for c in &ciphers.accepted {
                let sev = match c.category {
                    CipherCategory::Null | CipherCategory::Export | CipherCategory::Anon => {
                        Severity::Critical
                    }
                    CipherCategory::Low => Severity::High,
                    CipherCategory::Medium => Severity::Medium,
                    CipherCategory::High | CipherCategory::Tls13 => Severity::Ok,
                };
                findings.push(Finding {
                    id: format!("cipher_{}_{}", c.protocol.label(), c.id_hex),
                    section: "ciphers".into(),
                    severity: sev,
                    finding: format!(
                        "{} {} {} ({}, {} bits)",
                        c.protocol.label(),
                        c.category.label(),
                        c.iana_name,
                        c.openssl_name,
                        c.cipher_bits
                    ),
                });
            }
            if let Some(order) = ciphers.server_cipher_order {
                findings.push(Finding {
                    id: "cipher_order".into(),
                    section: "ciphers".into(),
                    severity: if order { Severity::Ok } else { Severity::Info },
                    finding: if order {
                        format!(
                            "Server enforces cipher order (preferred: {})",
                            ciphers.preferred_cipher.as_deref().unwrap_or("unknown")
                        )
                    } else {
                        "Client cipher order honored".into()
                    },
                });
            }
        }

        if let Some(pfs) = &self.pfs {
            let pfs_unevaluated = !pfs.pfs_offered
                && (self
                    .protocols
                    .as_ref()
                    .is_some_and(|pr| pr.protocols.iter().all(|p| !p.offered))
                    || self
                        .ciphers
                        .as_ref()
                        .is_some_and(|cr| cr.accepted.is_empty() || cr.incomplete));
            let pfs_sev = if pfs_unevaluated {
                Severity::Warn
            } else if !pfs.pfs_offered {
                Severity::Medium
            } else if pfs.dhe_min_bits.is_some_and(|b| b < 2048) {
                Severity::High
            } else {
                Severity::Ok
            };
            findings.push(Finding {
                id: "pfs_offered".into(),
                section: "pfs".into(),
                severity: pfs_sev,
                finding: if pfs.pfs_offered {
                    let groups: Vec<String> = pfs
                        .supported_groups
                        .iter()
                        .map(|g| format!("{}:{}", g.protocol.label(), g.group_name))
                        .collect();
                    let dhe_suffix = match (pfs.dhe_min_bits, pfs.dhe_common_prime.as_deref()) {
                        (Some(b), Some(name)) => format!("; min DHE={b} bits [{name}]"),
                        (Some(b), None) => format!("; min DHE={b} bits"),
                        (None, _) => String::new(),
                    };
                    if groups.is_empty() {
                        format!("Forward secrecy offered{dhe_suffix}")
                    } else {
                        format!("Forward secrecy offered ({}){dhe_suffix}", groups.join(", "))
                    }
                } else if pfs_unevaluated {
                    "Forward secrecy not evaluated (no negotiated protocols or incomplete cipher scan)".into()
                } else {
                    "No forward secrecy cipher suites offered".into()
                },
            });
        }

        if let Some(sd) = &self.server_defaults {
            findings.push(Finding {
                id: "server_defaults_tls_exts".into(),
                section: "server_defaults".into(),
                severity: Severity::Info,
                finding: format!(
                    "EMS={}, ETM={}, SessionTicket={}, OCSP-Ext={}, SCT-Ext={}",
                    sd.extended_master_secret,
                    sd.encrypt_then_mac,
                    sd.session_ticket_supported,
                    sd.ocsp_stapling_supported,
                    sd.sct_tls_extension
                ),
            });
            if let Some(resumed) = sd.session_id_resumption_supported {
                findings.push(Finding {
                    id: "session_id_resumption".into(),
                    section: "server_defaults".into(),
                    severity: Severity::Info,
                    finding: if resumed {
                        "TLS 1.2 session ID resumption supported".into()
                    } else {
                        "TLS 1.2 session ID resumption not reused".into()
                    },
                });
            }
            if let Some(resumed) = sd.session_ticket_resumption_supported {
                findings.push(Finding {
                    id: "session_ticket_resumption".into(),
                    section: "server_defaults".into(),
                    severity: Severity::Info,
                    finding: if resumed {
                        "TLS session ticket/PSK resumption supported".into()
                    } else {
                        "TLS session ticket/PSK resumption not reused".into()
                    },
                });
            }
            if sd.npn_supported {
                findings.push(Finding {
                    id: "server_npn".into(),
                    section: "server_defaults".into(),
                    severity: Severity::Info,
                    finding: "NPN extension (0x3374) echoed by server".into(),
                });
            }
            if let Some(tol) = sd.grease_tolerated {
                findings.push(Finding {
                    id: "server_grease".into(),
                    section: "server_defaults".into(),
                    severity: if tol { Severity::Ok } else { Severity::Warn },
                    finding: if tol {
                        "Server tolerates RFC 8701 GREASE values".into()
                    } else {
                        "Server rejected ClientHello containing RFC 8701 GREASE values".into()
                    },
                });
            }
            if let Some(ref cc) = sd.cert_compression_probe {
                findings.push(Finding {
                    id: "server_cert_compression".into(),
                    section: "server_defaults".into(),
                    severity: Severity::Info,
                    finding: format!("Certificate compression (0x001b): {cc}"),
                });
            }
        }

        if let Some(certs) = &self.certs
            && certs.chain_length > 0
        {
            if let Some(leaf) = certs.certs.first() {
                let validity_sev = if leaf.expired || leaf.not_yet_valid {
                    Severity::Critical
                } else if leaf.days_remaining < 30 {
                    Severity::Warn
                } else {
                    Severity::Ok
                };
                findings.push(Finding {
                    id: "cert_validity".into(),
                    section: "certificates".into(),
                    severity: validity_sev,
                    finding: format!(
                        "CN={} ({} {} bits, sig={}, expires {} [{}d])",
                        leaf.subject_cn.as_deref().unwrap_or(&leaf.subject),
                        leaf.key_algorithm,
                        leaf.key_bits,
                        leaf.signature_algorithm,
                        leaf.not_after,
                        leaf.days_remaining
                    ),
                });
            }

            findings.push(Finding {
                id: "cert_trust".into(),
                section: "certificates".into(),
                severity: if certs.trust_verified && certs.hostname_matched {
                    Severity::Ok
                } else {
                    Severity::High
                },
                finding: format!(
                    "Chain len={}, trust_verified={}, hostname_matched={}{}",
                    certs.chain_length,
                    certs.trust_verified,
                    certs.hostname_matched,
                    certs
                        .trust_error
                        .as_deref()
                        .map(|e| format!(" ({e})"))
                        .unwrap_or_default()
                ),
            });

            if certs.weak_leaf_key || certs.weak_signature_in_chain {
                findings.push(Finding {
                    id: "cert_weak_crypto".into(),
                    section: "certificates".into(),
                    severity: Severity::High,
                    finding: "Certificate uses weak key (<2048 RSA / <256 EC) or weak signature (SHA-1/MD5)".into(),
                });
            }

            let is_revoked = certs
                .ocsp_status
                .as_deref()
                .is_some_and(|s| s.contains("revoked"));
            let has_ocsp_bytes = certs.ocsp_stapling_response_bytes.is_some_and(|n| n > 0);
            findings.push(Finding {
                id: "cert_ocsp_stapling".into(),
                section: "certificates".into(),
                severity: if is_revoked {
                    Severity::Critical
                } else if has_ocsp_bytes {
                    Severity::Ok
                } else {
                    Severity::Info
                },
                finding: if has_ocsp_bytes {
                    format!(
                        "OCSP stapling active ({})",
                        certs.ocsp_status.as_deref().unwrap_or("unparsed response")
                    )
                } else if certs.ocsp_stapling_offered {
                    "OCSP status_request extension echoed without stapled response".into()
                } else {
                    "OCSP stapling not offered".into()
                },
            });

            if !certs.store_trust.is_empty() {
                let trusted: Vec<&str> = certs
                    .store_trust
                    .iter()
                    .filter(|s| s.trusted)
                    .map(|s| s.store.as_str())
                    .collect();
                let untrusted: Vec<&str> = certs
                    .store_trust
                    .iter()
                    .filter(|s| !s.trusted)
                    .map(|s| s.store.as_str())
                    .collect();
                let (sev, msg) = if !trusted.is_empty() && !untrusted.is_empty() {
                    (
                        Severity::Warn,
                        format!(
                            "Trust store disagreement: trusted=[{}], untrusted=[{}]",
                            trusted.join(", "),
                            untrusted.join(", ")
                        ),
                    )
                } else if !trusted.is_empty() {
                    (
                        Severity::Ok,
                        format!("Trusted across all {} store(s): {}", trusted.len(), trusted.join(", ")),
                    )
                } else {
                    (
                        Severity::Info,
                        format!("Untrusted across all {} store(s): {}", untrusted.len(), untrusted.join(", ")),
                    )
                };
                findings.push(Finding {
                    id: "cert_store_trust".into(),
                    section: "certificates".into(),
                    severity: sev,
                    finding: msg,
                });
            }

            if certs.live_ocsp_status.is_some()
                || certs.live_crl_status.is_some()
                || !certs.revocation_errors.is_empty()
            {
                let live_rev = certs
                    .live_ocsp_status
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"))
                    || certs
                        .live_crl_status
                        .as_deref()
                        .is_some_and(|s| s.to_ascii_lowercase().contains("revoked"));
                let sev = if live_rev {
                    Severity::Critical
                } else if !certs.revocation_errors.is_empty() {
                    Severity::Warn
                } else {
                    Severity::Ok
                };
                let mut parts = Vec::new();
                if let Some(ref o) = certs.live_ocsp_status {
                    parts.push(format!("OCSP={o}"));
                }
                if let Some(ref c) = certs.live_crl_status {
                    parts.push(format!("CRL={c}"));
                }
                if !certs.revocation_errors.is_empty() {
                    parts.push(format!("errors={}", certs.revocation_errors.join("; ")));
                }
                findings.push(Finding {
                    id: "cert_live_revocation".into(),
                    section: "certificates".into(),
                    severity: sev,
                    finding: format!("Live revocation (--phone-out): {}", parts.join(", ")),
                });
            }
        }

        if let Some(err) = &self.certs_error {
            findings.push(Finding {
                id: "certs_error".into(),
                section: "certificates".into(),
                severity: Severity::Warn,
                finding: format!("Certificate inspection failed: {err}"),
            });
        }

        if let Some(http) = &self.http_headers {
            findings.push(Finding {
                id: "http_hsts".into(),
                section: "http_headers".into(),
                severity: if http.hsts.present && http.hsts.max_age.unwrap_or(0) >= 15_552_000 {
                    Severity::Ok
                } else if http.hsts.present {
                    Severity::Low
                } else {
                    Severity::Medium
                },
                finding: if let Some(raw) = &http.hsts.raw {
                    format!("Strict-Transport-Security: {raw}")
                } else {
                    "Strict-Transport-Security header missing".into()
                },
            });
            for cookie in &http.cookies {
                if !cookie.secure || !cookie.http_only {
                    findings.push(Finding {
                        id: format!("cookie_{}", cookie.name),
                        section: "http_headers".into(),
                        severity: Severity::Low,
                        finding: format!(
                            "Cookie '{}' missing flags: secure={}, HttpOnly={}",
                            cookie.name, cookie.secure, cookie.http_only
                        ),
                    });
                }
            }
            if let Some(ref hpkp) = http.hpkp {
                findings.push(Finding {
                    id: "http_hpkp".into(),
                    section: "http_headers".into(),
                    severity: Severity::Info,
                    finding: format!("Public-Key-Pins (deprecated): {hpkp}"),
                });
            }
            if let Some(ref hpkp_ro) = http.hpkp_report_only {
                findings.push(Finding {
                    id: "http_hpkp_ro".into(),
                    section: "http_headers".into(),
                    severity: Severity::Info,
                    finding: format!("Public-Key-Pins-Report-Only (deprecated): {hpkp_ro}"),
                });
            }
            if let Some(skew) = http.clock_skew_secs {
                let sev = if skew.abs() > 120 {
                    Severity::Warn
                } else {
                    Severity::Info
                };
                findings.push(Finding {
                    id: "http_clock_skew".into(),
                    section: "http_headers".into(),
                    severity: sev,
                    finding: format!(
                        "HTTP Date clock skew: {}s{}",
                        skew,
                        http.http_date
                            .as_deref()
                            .map(|d| format!(" ({d})"))
                            .unwrap_or_default()
                    ),
                });
            }
            if http.http3_advertised {
                findings.push(Finding {
                    id: "http_alt_svc_h3".into(),
                    section: "http_headers".into(),
                    severity: Severity::Info,
                    finding: format!(
                        "HTTP/3 advertised via Alt-Svc: {}",
                        http.alt_svc.as_deref().unwrap_or("h3")
                    ),
                });
            }
        }

        if let Some(err) = &self.http_error {
            findings.push(Finding {
                id: "http_error".into(),
                section: "http_headers".into(),
                severity: Severity::Warn,
                finding: format!("HTTP header audit failed: {err}"),
            });
        }

        if let Some(dns) = &self.dns {
            if dns.caa_checked {
                findings.push(Finding {
                    id: "dns_caa".into(),
                    section: "dns".into(),
                    severity: Severity::Info,
                    finding: if dns.caa_records.is_empty() {
                        "No CAA records published".into()
                    } else {
                        let vals: Vec<String> = dns
                            .caa_records
                            .iter()
                            .map(|c| format!("{}={}", c.tag, c.value))
                            .collect();
                        format!("CAA: {}", vals.join(", "))
                    },
                });
            }
            if dns.mx_checked && !dns.mx_records.is_empty() {
                let vals: Vec<String> = dns
                    .mx_records
                    .iter()
                    .map(|m| format!("{}({})", m.exchange, m.preference))
                    .collect();
                findings.push(Finding {
                    id: "dns_mx".into(),
                    section: "dns".into(),
                    severity: Severity::Info,
                    finding: format!("MX: {}", vals.join(", ")),
                });
            }
            if dns.https_rr_checked {
                let (sev, msg) = if let Some(ref err) = dns.https_rr_error {
                    (Severity::Warn, format!("DNS HTTPS RR lookup error: {err}"))
                } else if dns.https_rr_records.is_empty() {
                    (Severity::Info, "No DNS HTTPS RR (SVCB/65) published".into())
                } else {
                    (
                        Severity::Info,
                        format!("DNS HTTPS RR: {}", dns.https_rr_records.join("; ")),
                    )
                };
                findings.push(Finding {
                    id: "dns_https_rr".into(),
                    section: "dns".into(),
                    severity: sev,
                    finding: msg,
                });
            }
            if dns.rdns_checked {
                let (sev, msg) = if let Some(ref err) = dns.rdns_error {
                    (Severity::Warn, format!("rDNS PTR lookup error: {err}"))
                } else if let Some(ref ptr) = dns.rdns_ptr {
                    (Severity::Info, format!("rDNS PTR: {ptr}"))
                } else {
                    (Severity::Info, "No rDNS PTR record found".into())
                };
                findings.push(Finding {
                    id: "dns_rdns".into(),
                    section: "dns".into(),
                    severity: sev,
                    finding: msg,
                });
            }
        }

        if let Some(vulns) = &self.vulnerabilities {
            for v in vulns {
                findings.push(Finding {
                    id: v.id.clone(),
                    section: "vulnerabilities".into(),
                    severity: vuln_severity(v),
                    finding: format!("{}: {}", v.name, v.detail),
                });
            }
        }

        if let Some(sims) = &self.client_simulations {
            for sim in sims {
                findings.push(Finding {
                    id: format!("client_{}", sim.client.to_ascii_lowercase().replace(' ', "_")),
                    section: "client_simulation".into(),
                    severity: if sim.handshake_ok {
                        Severity::Ok
                    } else {
                        Severity::Warn
                    },
                    finding: if sim.handshake_ok {
                        format!(
                            "{} -> {} / {} ({})",
                            sim.client,
                            sim.protocol.map(|p| p.label()).unwrap_or("?"),
                            sim.cipher.as_deref().unwrap_or("?"),
                            sim.key_exchange.as_deref().unwrap_or("static")
                        )
                    } else {
                        format!(
                            "{} -> failed ({})",
                            sim.client,
                            sim.error.as_deref().unwrap_or("unknown")
                        )
                    },
                });
            }
        }

        if let Some(grade) = &self.rating {
            let sev = match grade.grade.as_str() {
                "A+" | "A" | "A-" => Severity::Ok,
                "B" => Severity::Info,
                "C" => Severity::Medium,
                "N/A" => Severity::Warn,
                _ => Severity::High,
            };
            let partial_suffix = if grade.partial { " [partial]" } else { "" };
            findings.push(Finding {
                id: "overall_rating".into(),
                section: "rating".into(),
                severity: sev,
                finding: format!(
                    "Grade {}{partial_suffix} (score={}/100: proto={}, kex={}, cipher={}, cert={})",
                    grade.grade,
                    grade.overall_score,
                    grade.protocol_score,
                    grade.key_exchange_score,
                    grade.cipher_strength_score,
                    grade.cert_trust_score
                ),
            });
        }

        self.findings = findings;
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    pub fn to_ndjson_line(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    pub fn to_csv(&self) -> String {
        let mut out = String::from("target,port,scanned_ip,id,section,severity,finding\n");
        for f in &self.findings {
            out.push_str(&format!(
                "{},{},{},{},{},{},{}\n",
                csv_escape(&self.target),
                self.port,
                csv_escape(&self.scanned_ip),
                csv_escape(&f.id),
                csv_escape(&f.section),
                csv_escape(f.severity.label()),
                csv_escape(&f.finding)
            ));
        }
        out
    }

    pub fn filtered_findings(&self, min_severity: Severity) -> Vec<Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity >= min_severity)
            .cloned()
            .collect()
    }

    pub fn to_terminal_summary(&self) -> String {
        self.to_terminal_summary_colored(ColorMode::Never)
    }

    pub fn to_terminal_summary_colored(&self, color: ColorMode) -> String {
        self.to_terminal_summary_with_options(&RenderOptions {
            color,
            ..RenderOptions::default()
        })
    }

    pub fn to_terminal_summary_with_options(&self, opts: &RenderOptions) -> String {
        let use_color = opts.color.should_color_stdout();
        let cb = opts.colorblind;
        let bold = |s: &str| {
            if use_color {
                format!("\x1b[1m{s}\x1b[0m")
            } else {
                s.to_string()
            }
        };

        let mut out = String::new();
        out.push_str(&bold(&format!(
            "=== testssl-rs | {}:{} [ip={}] (resolved: {}) [starttls={}] in {} ms ===\n",
            self.target,
            self.port,
            self.scanned_ip,
            self.resolved_ips.join(", "),
            self.starttls,
            self.scan_duration_ms
        )));

        if let Some(protos) = &self.protocols {
            out.push_str(&format!("\n{}\n", bold("[Testing protocols]")));
            for p in &protos.protocols {
                let status = if p.offered {
                    let msg = format!(
                        "offered (cipher={})",
                        p.negotiated_cipher.as_deref().unwrap_or("-")
                    );
                    let sev = match p.version {
                        TlsVersion::SslV2 | TlsVersion::SslV3 => Severity::Critical,
                        TlsVersion::Tls10 | TlsVersion::Tls11 => Severity::Medium,
                        _ => Severity::Ok,
                    };
                    sev.ansi_wrap_cb(&msg, use_color, cb)
                } else if p.timed_out || p.probe_error.is_some() {
                    let reason = p.probe_error.as_deref().unwrap_or(if p.timed_out {
                        "timeout"
                    } else {
                        "probe error"
                    });
                    Severity::Warn.ansi_wrap_cb(&format!("inconclusive ({reason})"), use_color, cb)
                } else {
                    "not offered".into()
                };
                out.push_str(&format!("  {:<10} : {}\n", p.version.label(), status));
            }
            if !protos.alpn_negotiated.is_empty() {
                out.push_str(&format!(
                    "  {:<10} : {}\n",
                    "ALPN",
                    protos.alpn_negotiated.join(", ")
                ));
            }
        }

        if let Some(ciphers) = &self.ciphers {
            out.push_str(&format!("\n{}\n", bold("[Testing ciphers]")));
            if ciphers.accepted.is_empty() {
                out.push_str("  (none matched)\n");
            } else {
                for c in &ciphers.accepted {
                    let sev = match c.category {
                        CipherCategory::Null | CipherCategory::Export | CipherCategory::Anon => {
                            Severity::Critical
                        }
                        CipherCategory::Low => Severity::High,
                        CipherCategory::Medium => Severity::Medium,
                        _ => Severity::Ok,
                    };
                    let (primary, secondary) = match opts.mapping {
                        CipherMapping::Iana => (&c.iana_name, &c.openssl_name),
                        CipherMapping::Openssl => (&c.openssl_name, &c.iana_name),
                    };
                    if opts.wide {
                        let mut flags = Vec::new();
                        if c.is_aead {
                            flags.push("AEAD");
                        }
                        if c.is_cbc {
                            flags.push("CBC");
                        }
                        if c.is_rc4 {
                            flags.push("RC4");
                        }
                        if c.is_3des {
                            flags.push("3DES");
                        }
                        out.push_str(&format!(
                            "  {:<7} {} {} {:<40} {:<32} kx={:?} {}b [{}]\n",
                            c.protocol.label(),
                            sev.ansi_wrap_cb(&format!("{:<7}", c.category.label()), use_color, cb),
                            c.id_hex,
                            primary,
                            secondary,
                            c.key_exchange,
                            c.cipher_bits,
                            flags.join(",")
                        ));
                    } else {
                        out.push_str(&format!(
                            "  {:<7} {} {:<44} {}\n",
                            c.protocol.label(),
                            sev.ansi_wrap_cb(&format!("{:<7}", c.category.label()), use_color, cb),
                            primary,
                            secondary
                        ));
                    }
                }
            }
            if !ciphers.rejected.is_empty() {
                out.push_str(&format!("  Rejected ({}):\n", ciphers.rejected.len()));
                for r in &ciphers.rejected {
                    let name = match opts.mapping {
                        CipherMapping::Iana => &r.iana_name,
                        CipherMapping::Openssl => &r.openssl_name,
                    };
                    out.push_str(&format!(
                        "    {:<7} {:<7} {:<40} ({})\n",
                        r.protocol.label(),
                        r.id_hex,
                        name,
                        r.reason
                    ));
                }
            }
            if let Some(order) = ciphers.server_cipher_order {
                out.push_str(&format!(
                    "  Server cipher order: {}\n",
                    if order {
                        "yes"
                    } else {
                        "no (client preference)"
                    }
                ));
            }
        }

        if let Some(pfs) = &self.pfs {
            out.push_str(&format!("\n{}\n", bold("[Testing forward secrecy]")));
            out.push_str(&format!("  PFS offered: {}\n", pfs.pfs_offered));
            if let Some(bits) = pfs.dhe_min_bits {
                if let Some(ref name) = pfs.dhe_common_prime {
                    out.push_str(&format!("  DHE min    : {bits} bits ({name})\n"));
                } else {
                    out.push_str(&format!("  DHE min    : {bits} bits\n"));
                }
            }
            if !pfs.supported_groups.is_empty() {
                let list: Vec<String> = pfs
                    .supported_groups
                    .iter()
                    .map(|g| format!("{}:{}", g.protocol.label(), g.group_name))
                    .collect();
                out.push_str(&format!("  Groups     : {}\n", list.join(", ")));
            }
        }

        if let Some(sd) = &self.server_defaults {
            out.push_str(&format!("\n{}\n", bold("[Testing server defaults]")));
            out.push_str(&format!(
                "  Extensions : EMS={}, ETM={}, RenegInfo={}, OCSP-Ext={}, SCT-Ext={}, Ticket={}\n",
                sd.extended_master_secret,
                sd.encrypt_then_mac,
                sd.renegotiation_info_supported,
                sd.ocsp_stapling_supported,
                sd.sct_tls_extension,
                sd.session_ticket_supported
            ));
            if let Some(res) = sd.session_id_resumption_supported {
                out.push_str(&format!("  Session ID : reuse={res}\n"));
            }
            if let Some(res) = sd.session_ticket_resumption_supported {
                out.push_str(&format!("  Ticket     : reuse={res}\n"));
            }
            if sd.npn_supported {
                out.push_str("  NPN        : offered (0x3374)\n");
            }
            if let Some(tol) = sd.grease_tolerated {
                out.push_str(&format!("  GREASE     : tolerated={tol}\n"));
            }
            if let Some(ref cc) = sd.cert_compression_probe {
                out.push_str(&format!("  Cert Comp  : {cc}\n"));
            }
            for ord in &sd.cipher_order_per_protocol {
                out.push_str(&format!(
                    "  Order ({:<7}): server_enforced={} (preferred={})\n",
                    ord.protocol.label(),
                    ord.server_enforced,
                    ord.preferred_cipher.as_deref().unwrap_or("-")
                ));
            }
        }

        if let Some(certs) = &self.certs
            && certs.chain_length > 0
        {
            out.push_str(&format!("\n{}\n", bold("[Testing certificates]")));
            let trust_txt = if certs.trust_verified && certs.hostname_matched {
                Severity::Ok.ansi_wrap_cb("TRUSTED & HOSTNAME MATCHED", use_color, cb)
            } else {
                Severity::High.ansi_wrap_cb(
                    &format!(
                        "trust={}, hostname_match={} ({})",
                        certs.trust_verified,
                        certs.hostname_matched,
                        certs.trust_error.as_deref().unwrap_or("mismatch")
                    ),
                    use_color,
                    cb,
                )
            };
            out.push_str(&format!(
                "  Chain ({}) : {}\n",
                certs.chain_length, trust_txt
            ));
            if let Some(leaf) = certs.certs.first() {
                out.push_str(&format!(
                    "  Leaf       : CN={}, {} {} bits, sig={}, expires {} ({}d)\n",
                    leaf.subject_cn.as_deref().unwrap_or(&leaf.subject),
                    leaf.key_algorithm,
                    leaf.key_bits,
                    leaf.signature_algorithm,
                    leaf.not_after,
                    leaf.days_remaining
                ));
                if !leaf.sans.is_empty() {
                    out.push_str(&format!("  SANs       : {}\n", leaf.sans.join(", ")));
                }
            }
            let ocsp_txt = if let Some(n) = certs.ocsp_stapling_response_bytes.filter(|&n| n > 0) {
                format!(
                    "active ({}, {n} bytes)",
                    certs.ocsp_status.as_deref().unwrap_or("unparsed")
                )
            } else if certs.ocsp_stapling_offered {
                "extension echoed (no stapled response)".into()
            } else {
                "not offered".into()
            };
            out.push_str(&format!("  OCSP Staple: {ocsp_txt}\n"));
            if !certs.store_trust.is_empty() {
                let summary: Vec<String> = certs
                    .store_trust
                    .iter()
                    .map(|s| format!("{}={}", s.store, if s.trusted { "ok" } else { "fail" }))
                    .collect();
                out.push_str(&format!("  CA Stores  : {}\n", summary.join(", ")));
            }
            if certs.live_ocsp_status.is_some()
                || certs.live_crl_status.is_some()
                || !certs.revocation_errors.is_empty()
            {
                let mut parts = Vec::new();
                if let Some(ref o) = certs.live_ocsp_status {
                    parts.push(format!("OCSP={o}"));
                }
                if let Some(ref c) = certs.live_crl_status {
                    parts.push(format!("CRL={c}"));
                }
                if !certs.revocation_errors.is_empty() {
                    parts.push(format!("errors={}", certs.revocation_errors.join("; ")));
                }
                out.push_str(&format!("  Revocation : {}\n", parts.join(", ")));
            }
        } else if let Some(err) = &self.certs_error {
            out.push_str(&format!("\n{}\n", bold("[Testing certificates]")));
            out.push_str(&format!(
                "  Error      : {}\n",
                Severity::Warn.ansi_wrap_cb(err, use_color, cb)
            ));
        }

        if let Some(http) = &self.http_headers {
            out.push_str(&format!("\n{}\n", bold("[Testing HTTP headers]")));
            out.push_str(&format!(
                "  Status     : {}\n",
                http.status_line.as_deref().unwrap_or("-")
            ));
            out.push_str(&format!(
                "  HSTS       : {}\n",
                http.hsts.raw.as_deref().unwrap_or("not set")
            ));
            if let Some(csp) = &http.csp {
                out.push_str(&format!("  CSP        : {csp}\n"));
            }
            if let Some(srv) = &http.server_banner {
                out.push_str(&format!("  Server     : {srv}\n"));
            }
            if let Some(hpkp) = &http.hpkp {
                out.push_str(&format!("  HPKP       : {hpkp} (deprecated)\n"));
            }
            if let Some(hpkp_ro) = &http.hpkp_report_only {
                out.push_str(&format!("  HPKP-RO    : {hpkp_ro} (deprecated)\n"));
            }
            if let Some(skew) = http.clock_skew_secs {
                out.push_str(&format!(
                    "  Clock skew : {skew}s{}\n",
                    http.http_date
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default()
                ));
            }
            if http.http3_advertised {
                out.push_str(&format!(
                    "  Alt-Svc H3 : {}\n",
                    http.alt_svc.as_deref().unwrap_or("h3")
                ));
            }
        } else if let Some(err) = &self.http_error {
            out.push_str(&format!("\n{}\n", bold("[Testing HTTP headers]")));
            out.push_str(&format!(
                "  Error      : {}\n",
                Severity::Warn.ansi_wrap_cb(err, use_color, cb)
            ));
        }

        if let Some(dns) = &self.dns
            && (dns.caa_checked || dns.mx_checked || dns.https_rr_checked || dns.rdns_checked)
        {
            out.push_str(&format!("\n{}\n", bold("[Testing DNS]")));
            if dns.caa_checked {
                let caa_str = if dns.caa_records.is_empty() {
                    "none".to_string()
                } else {
                    dns.caa_records
                        .iter()
                        .map(|r| format!("{}={} ({})", r.tag, r.value, r.domain))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                out.push_str(&format!("  CAA        : {caa_str}\n"));
            }
            if dns.mx_checked {
                let mx_str = if dns.mx_records.is_empty() {
                    "none".to_string()
                } else {
                    let list = dns
                        .mx_records
                        .iter()
                        .map(|m| format!("{} {}", m.preference, m.exchange))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("{list} (use --mx-scan to test STARTTLS on port 25)")
                };
                out.push_str(&format!("  MX         : {mx_str}\n"));
            }
            if dns.https_rr_checked {
                let hrr = if let Some(ref err) = dns.https_rr_error {
                    format!("error ({err})")
                } else if dns.https_rr_records.is_empty() {
                    "none".into()
                } else {
                    dns.https_rr_records.join("; ")
                };
                out.push_str(&format!("  HTTPS RR   : {hrr}\n"));
            }
            if dns.rdns_checked {
                let ptr = if let Some(ref err) = dns.rdns_error {
                    format!("error ({err})")
                } else {
                    dns.rdns_ptr.clone().unwrap_or_else(|| "none".into())
                };
                out.push_str(&format!("  rDNS PTR   : {ptr}\n"));
            }
        }

        if let Some(vulns) = &self.vulnerabilities {
            out.push_str(&format!("\n{}\n", bold("[Testing vulnerabilities]")));
            for v in vulns {
                let sev = vuln_severity(v);
                let tag = if v.vulnerable {
                    sev.ansi_wrap_cb("VULNERABLE", use_color, cb)
                } else if v.inconclusive {
                    Severity::Warn.ansi_wrap_cb("inconclusive", use_color, cb)
                } else {
                    Severity::Ok.ansi_wrap_cb("not vulnerable", use_color, cb)
                };
                out.push_str(&format!("  {:<46} : {} ({})\n", v.name, tag, v.detail));
                if opts.hints
                    && v.vulnerable
                    && let Some(hint) = remediation_hint(&v.id)
                {
                    out.push_str(&format!("    Hint: {hint}\n"));
                }
            }
        }

        if let Some(sims) = &self.client_simulations {
            out.push_str(&format!("\n{}\n", bold("[Running client simulations]")));
            for s in sims {
                if s.handshake_ok {
                    out.push_str(&format!(
                        "  {:<26} : {} / {} ({})\n",
                        s.client,
                        s.protocol.map(|p| p.label()).unwrap_or("-"),
                        s.cipher.as_deref().unwrap_or("-"),
                        s.key_exchange.as_deref().unwrap_or("-")
                    ));
                } else {
                    out.push_str(&format!(
                        "  {:<26} : {} ({})\n",
                        s.client,
                        Severity::Warn.ansi_wrap_cb("FAILED", use_color, cb),
                        s.error.as_deref().unwrap_or("unknown")
                    ));
                }
            }
        }

        if let Some(grade) = &self.rating {
            out.push_str(&format!("\n{}\n", bold("[Rating]")));
            if grade.grade == "N/A" {
                out.push_str(&format!(
                    "  Overall Grade: {} (inconclusive)\n",
                    Severity::Warn.ansi_wrap_cb("N/A", use_color, cb)
                ));
            } else if grade.partial {
                out.push_str(&format!(
                    "  Overall Grade: {} (partial, score {}/100 | proto={} kex={} cipher={} cert={})\n",
                    bold(&grade.grade),
                    grade.overall_score,
                    grade.protocol_score,
                    grade.key_exchange_score,
                    grade.cipher_strength_score,
                    grade.cert_trust_score
                ));
            } else {
                out.push_str(&format!(
                    "  Overall Grade: {} (score {}/100 | proto={} kex={} cipher={} cert={})\n",
                    bold(&grade.grade),
                    grade.overall_score,
                    grade.protocol_score,
                    grade.key_exchange_score,
                    grade.cipher_strength_score,
                    grade.cert_trust_score
                ));
            }
            for reason in &grade.cap_reasons {
                out.push_str(&format!("  Note         : {reason}\n"));
            }
            for reason in &grade.inconclusive_reasons {
                out.push_str(&format!("  Inconclusive : {reason}\n"));
            }
        }

        if opts.hints {
            let mut printed = false;
            for f in &self.findings {
                if f.severity >= Severity::Low
                    && !self
                        .vulnerabilities
                        .as_ref()
                        .is_some_and(|vs| vs.iter().any(|v| v.id == f.id && v.vulnerable))
                    && let Some(hint) = remediation_hint(&f.id)
                {
                    if !printed {
                        out.push_str(&format!("\n{}\n", bold("[Hints]")));
                        printed = true;
                    }
                    out.push_str(&format!("  {}: {hint}\n", f.id));
                }
            }
        }

        out
    }

    pub fn to_html(&self) -> String {
        render_html_document(std::slice::from_ref(self))
    }
}

pub fn remediation_hint(id: &str) -> Option<&'static str> {
    match id {
        "proto_tlsv1" | "proto_tlsv1.1" => {
            Some("Disable TLS 1.0 and TLS 1.1; serve TLS 1.2+ (prefer TLS 1.3).")
        }
        "proto_sslv3" | "poodle_sslv3" => Some("Disable SSLv3 immediately (POODLE)."),
        "proto_sslv2" | "drown_sslv2" | "drown_cross_host" => {
            Some("Disable SSLv2 across every host sharing this RSA certificate/key (DROWN).")
        }
        "http_hsts" => {
            Some("Send Strict-Transport-Security: max-age=31536000; includeSubDomains on HTTPS.")
        }
        "lucky13" => Some("Prefer AEAD ciphers (GCM/ChaCha20-Poly1305) or enable Encrypt-then-MAC."),
        "sweet32" => Some("Remove 3DES (64-bit block) cipher suites."),
        "rc4" => Some("Remove all RC4 cipher suites."),
        "logjam_freak" => Some("Disable EXPORT suites and use >= 2048-bit DHE or ECDHE."),
        "cert_trust" | "cert_validity" => {
            Some("Serve the full valid intermediate chain with matching SANs and non-expired leaf.")
        }
        "cert_weak_crypto" => Some("Reissue using >= 2048-bit RSA or P-256+/Ed25519 with SHA-256+."),
        "winshock" => Some("Verify Windows MS14-066 (KB2992611) patching locally."),
        "opossum" => Some("Disable RFC 2817 HTTP Upgrade: TLS/1.0 on port 80; redirect 80 -> 443."),
        "starttls_injection" => {
            Some("Upgrade mail server and flush plaintext command buffers on STARTTLS transition.")
        }
        "breach" => Some("Avoid HTTP compression on responses reflecting secrets/CSRF tokens."),
        _ => None,
    }
}

fn vuln_severity(v: &VulnerabilityStatus) -> Severity {
    if !v.vulnerable {
        return if v.inconclusive {
            Severity::Warn
        } else {
            Severity::Ok
        };
    }
    match v.id.as_str() {
        "poodle_sslv3" | "drown_sslv2" | "drown_cross_host" | "opossum" | "ccs_injection"
        | "ticketbleed" | "robot" | "null_anon" | "logjam_freak" => Severity::Critical,
        "crime_tls" | "rc4" | "heartbleed_ext" | "starttls_injection" => Severity::High,
        "breach" | "beast" | "lucky13" | "winshock" => Severity::Medium,
        _ => Severity::Medium,
    }
}

fn grade_css_class(grade: &str) -> &'static str {
    match grade {
        "A+" | "A" | "A-" => "grade-good",
        "B" | "C" => "grade-mid",
        "D" | "E" | "F" | "T" => "grade-bad",
        _ => "grade-na",
    }
}

pub fn render_html_document(reports: &[ScanReport]) -> String {
    let mut h = String::new();
    let title = if reports.len() == 1 {
        html_escape(&format!("{}:{}", reports[0].target, reports[0].port))
    } else {
        format!("{} Targets", reports.len())
    };
    h.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    h.push_str(&format!("<title>testssl-rs Report — {title}</title>"));
    h.push_str("<style>");
    h.push_str("body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0b1117;color:#e6edf3;margin:0;padding:24px;line-height:1.5}");
    h.push_str(".wrap{max-width:1100px;margin:0 auto}");
    h.push_str(".report{margin-bottom:48px;padding-bottom:28px;border-bottom:2px solid #30363d}");
    h.push_str(".hdr{display:flex;justify-content:space-between;align-items:center;border-bottom:1px solid #30363d;padding-bottom:16px;margin-bottom:20px}");
    h.push_str(".grade{font-size:2rem;font-weight:800;padding:10px 22px;border-radius:10px;background:#161b22;border:2px solid #6e7681;color:#8b949e}");
    h.push_str(".grade-good{border-color:#2ea043;color:#3fb950}");
    h.push_str(".grade-mid{border-color:#d29922;color:#e3b341}");
    h.push_str(".grade-bad{border-color:#f85149;color:#ff7b72}");
    h.push_str(".grade-na{border-color:#6e7681;color:#8b949e}");
    h.push_str(".err{background:#35250c;border:1px solid #9e6a03;color:#e3b341;padding:10px 14px;border-radius:6px;margin:10px 0}");
    h.push_str("h2{font-size:1.05rem;text-transform:uppercase;letter-spacing:.05em;color:#79c0ff;margin:24px 0 10px}");
    h.push_str("table{width:100%;border-collapse:collapse;background:#161b22;border:1px solid #30363d;border-radius:8px;overflow:hidden;font-size:.9rem}");
    h.push_str("th,td{padding:8px 12px;border-bottom:1px solid #21262d;text-align:left;vertical-align:top}");
    h.push_str("th{background:#1c2128;color:#8b949e;font-weight:600}");
    h.push_str(".sev{display:inline-block;padding:2px 8px;border-radius:999px;font-size:.75rem;font-weight:700}");
    h.push_str(".OK{background:#132f1c;color:#3fb950}.INFO{background:#122a3f;color:#58a6ff}.WARN{background:#341a38;color:#d2a8ff}");
    h.push_str(".LOW,.MEDIUM{background:#35250c;color:#e3b341}.HIGH,.CRITICAL{background:#3c1618;color:#ff7b72}");
    h.push_str("</style></head><body><div class=\"wrap\">");

    if reports.is_empty() {
        h.push_str("<h1>testssl-rs Security Report</h1><p>No completed target reports.</p>");
    }

    for rep in reports {
        let target_esc = html_escape(&format!("{}:{}", rep.target, rep.port));
        let grade_str = rep.rating.as_ref().map(|r| r.grade.as_str()).unwrap_or("N/A");
        let grade_cls = grade_css_class(grade_str);
        h.push_str("<section class=\"report\"><div class=\"hdr\"><div>");
        h.push_str(&format!("<h1 style=\"margin:0\">testssl-rs Security Report — {target_esc}</h1>"));
        h.push_str(&format!(
            "<div style=\"color:#8b949e\">IP: {} | Resolved: {} | STARTTLS: {} | Duration: {} ms</div>",
            html_escape(&rep.scanned_ip),
            html_escape(&rep.resolved_ips.join(", ")),
            html_escape(&rep.starttls),
            rep.scan_duration_ms
        ));
        if let Some(r) = &rep.rating {
            if !r.cap_reasons.is_empty() {
                h.push_str("<div style=\"color:#8b949e;font-size:.85rem;margin-top:4px\">Notes: ");
                h.push_str(&html_escape(&r.cap_reasons.join("; ")));
                h.push_str("</div>");
            }
            if !r.inconclusive_reasons.is_empty() {
                h.push_str("<div style=\"color:#e3b341;font-size:.85rem;margin-top:4px\">Inconclusive: ");
                h.push_str(&html_escape(&r.inconclusive_reasons.join("; ")));
                h.push_str("</div>");
            }
        }
        let grade_badge = if rep.rating.as_ref().is_some_and(|r| r.partial) {
            format!(
                "{}<span style=\"font-size:.75rem;font-weight:600;display:block;text-align:center\">(partial)</span>",
                html_escape(grade_str)
            )
        } else {
            html_escape(grade_str)
        };
        h.push_str(&format!(
            "</div><div class=\"grade {grade_cls}\">{grade_badge}</div></div>"
        ));

        h.push_str("<h2>Findings Summary</h2><table><thead><tr><th>Severity</th><th>Section</th><th>ID</th><th>Finding</th></tr></thead><tbody>");
        for f in &rep.findings {
            let sev = f.severity.label();
            h.push_str(&format!(
                "<tr><td><span class=\"sev {sev}\">{sev}</span></td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&f.section),
                html_escape(&f.id),
                html_escape(&f.finding)
            ));
        }
        h.push_str("</tbody></table>");

        if let Some(protos) = &rep.protocols {
            h.push_str("<h2>Protocols</h2><table><thead><tr><th>Protocol</th><th>Status</th><th>Cipher</th><th>Alert</th><th>RTT (ms)</th></tr></thead><tbody>");
            for p in &protos.protocols {
                let status = if p.offered {
                    "offered".to_string()
                } else if p.timed_out || p.probe_error.is_some() {
                    format!(
                        "inconclusive ({})",
                        p.probe_error.as_deref().unwrap_or("timeout")
                    )
                } else {
                    "not offered".to_string()
                };
                h.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    html_escape(p.version.label()),
                    html_escape(&status),
                    html_escape(p.negotiated_cipher.as_deref().unwrap_or("-")),
                    html_escape(p.alert.as_deref().unwrap_or("-")),
                    p.rtt_ms.map(|ms| format!("{ms:.1}")).unwrap_or_else(|| "-".into())
                ));
            }
            h.push_str("</tbody></table>");
        }

        if let Some(vulns) = &rep.vulnerabilities {
            h.push_str("<h2>Vulnerabilities</h2><table><thead><tr><th>Vulnerability</th><th>Severity</th><th>Status</th><th>Detail</th></tr></thead><tbody>");
            for v in vulns {
                let sev = vuln_severity(v).label();
                let st = if v.vulnerable {
                    "VULNERABLE"
                } else if v.inconclusive {
                    "inconclusive"
                } else {
                    "not vulnerable"
                };
                h.push_str(&format!(
                    "<tr><td>{}</td><td><span class=\"sev {sev}\">{sev}</span></td><td>{st}</td><td>{}</td></tr>",
                    html_escape(&v.name),
                    html_escape(&v.detail)
                ));
            }
            h.push_str("</tbody></table>");
        }

        if let Some(certs) = &rep.certs
            && !certs.certs.is_empty()
        {
            h.push_str("<h2>Certificate Chain</h2><table><thead><tr><th>Role</th><th>Subject</th><th>Issuer</th><th>Key</th><th>Signature</th><th>Expires (Days)</th></tr></thead><tbody>");
            for c in &certs.certs {
                h.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{} {} bits</td><td>{}</td><td>{} ({}d)</td></tr>",
                    html_escape(&c.position),
                    html_escape(&c.subject),
                    html_escape(&c.issuer),
                    html_escape(&c.key_algorithm),
                    c.key_bits,
                    html_escape(&c.signature_algorithm),
                    html_escape(&c.not_after),
                    c.days_remaining
                ));
            }
            h.push_str("</tbody></table>");
            if !certs.store_trust.is_empty() {
                h.push_str("<table><thead><tr><th>Trust Store</th><th>Status</th><th>Error</th></tr></thead><tbody>");
                for s in &certs.store_trust {
                    let st = if s.trusted { "trusted" } else { "untrusted" };
                    h.push_str(&format!(
                        "<tr><td>{}</td><td>{st}</td><td>{}</td></tr>",
                        html_escape(&s.store),
                        html_escape(s.error.as_deref().unwrap_or("-"))
                    ));
                }
                h.push_str("</tbody></table>");
            }
            if certs.live_ocsp_status.is_some()
                || certs.live_crl_status.is_some()
                || !certs.revocation_errors.is_empty()
            {
                h.push_str(&format!(
                    "<p>Live revocation (--phone-out): OCSP={} | CRL={} | Errors={}</p>",
                    html_escape(certs.live_ocsp_status.as_deref().unwrap_or("-")),
                    html_escape(certs.live_crl_status.as_deref().unwrap_or("-")),
                    html_escape(&if certs.revocation_errors.is_empty() {
                        "none".into()
                    } else {
                        certs.revocation_errors.join("; ")
                    })
                ));
            }
        } else if let Some(err) = &rep.certs_error {
            h.push_str(&format!(
                "<h2>Certificate Chain</h2><div class=\"err\">Certificate inspection failed: {}</div>",
                html_escape(err)
            ));
        }

        if let Some(http) = &rep.http_headers {
            h.push_str("<h2>HTTP Headers</h2><table><thead><tr><th>Header</th><th>Value</th></tr></thead><tbody>");
            let rows = [
                ("Status", http.status_line.as_deref().unwrap_or("-")),
                ("Server", http.server_banner.as_deref().unwrap_or("-")),
                ("X-Powered-By", http.x_powered_by.as_deref().unwrap_or("-")),
                ("Content-Encoding", http.content_encoding.as_deref().unwrap_or("-")),
                ("Location", http.redirect_location.as_deref().unwrap_or("-")),
                ("Strict-Transport-Security", http.hsts.raw.as_deref().unwrap_or("not set")),
                ("Content-Security-Policy", http.csp.as_deref().unwrap_or("-")),
                ("X-Frame-Options", http.x_frame_options.as_deref().unwrap_or("-")),
                ("X-Content-Type-Options", http.x_content_type_options.as_deref().unwrap_or("-")),
                ("Referrer-Policy", http.referrer_policy.as_deref().unwrap_or("-")),
                ("Permissions-Policy", http.permissions_policy.as_deref().unwrap_or("-")),
                ("Expect-CT", http.expect_ct.as_deref().unwrap_or("-")),
            ];
            for (k, v) in rows {
                h.push_str(&format!(
                    "<tr><td>{k}</td><td>{}</td></tr>",
                    html_escape(v)
                ));
            }
            h.push_str("</tbody></table>");
        } else if let Some(err) = &rep.http_error {
            h.push_str(&format!(
                "<h2>HTTP Headers</h2><div class=\"err\">HTTP header audit failed: {}</div>",
                html_escape(err)
            ));
        }

        if let Some(dns) = &rep.dns
            && (dns.caa_checked || dns.mx_checked)
        {
            h.push_str("<h2>DNS CAA / MX</h2><table><thead><tr><th>Type</th><th>Value</th></tr></thead><tbody>");
            if dns.caa_checked {
                let caa = if dns.caa_records.is_empty() {
                    "none".to_string()
                } else {
                    dns.caa_records
                        .iter()
                        .map(|r| format!("{}={} ({})", r.tag, r.value, r.domain))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                h.push_str(&format!("<tr><td>CAA</td><td>{}</td></tr>", html_escape(&caa)));
            }
            if dns.mx_checked {
                let mx = if dns.mx_records.is_empty() {
                    "none".to_string()
                } else {
                    dns.mx_records
                        .iter()
                        .map(|m| format!("{} {}", m.preference, m.exchange))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                h.push_str(&format!("<tr><td>MX</td><td>{}</td></tr>", html_escape(&mx)));
            }
            h.push_str("</tbody></table>");
        }

        h.push_str("</section>");
    }

    h.push_str("</div></body></html>");
    h
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn csv_escape(s: &str) -> String {
    let neutralized = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if neutralized.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutralized.replace('"', "\"\""))
    } else {
        neutralized
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_na_partial_and_inconclusive_vulns_across_all_outputs() {
        let mut rep = ScanReport {
            target: "unreachable.example".into(),
            port: 443,
            scanned_ip: "127.0.0.1".into(),
            resolved_ips: vec!["127.0.0.1".into()],
            starttls: "none".into(),
            scan_duration_ms: 5000,
            protocols: None,
            ciphers: None,
            pfs: None,
            server_defaults: None,
            certs: None,
            certs_error: Some("timed out".into()),
            http_headers: None,
            http_error: None,
            dns: None,
            vulnerabilities: Some(vec![VulnerabilityStatus {
                id: "drown_sslv2".into(),
                name: "DROWN (SSLv2)".into(),
                vulnerable: false,
                inconclusive: true,
                detail: "Inconclusive (SSLv2 read timed out)".into(),
            }]),
            client_simulations: None,
            rating: Some(GradeReport {
                grade: "N/A".into(),
                overall_score: 0,
                protocol_score: 0,
                key_exchange_score: 0,
                cipher_strength_score: 0,
                cert_trust_score: 0,
                cap_reasons: vec!["Target unreachable or all protocol probes inconclusive".into()],
                partial: false,
                inconclusive_reasons: vec!["SSLv2 probe inconclusive (SSLv2 read timed out)".into()],
            }),
            findings: Vec::new(),
        };
        rep.build_findings();

        let rating_f = rep.findings.iter().find(|f| f.id == "overall_rating").unwrap();
        assert_eq!(rating_f.severity, Severity::Warn);
        let drown_f = rep.findings.iter().find(|f| f.id == "drown_sslv2").unwrap();
        assert_eq!(drown_f.severity, Severity::Warn);

        let term = rep.to_terminal_summary();
        assert!(term.contains("N/A (inconclusive)"));
        assert!(term.contains("Inconclusive : SSLv2 probe inconclusive"));
        assert!(term.contains(": inconclusive (Inconclusive (SSLv2 read timed out))"));

        let html = rep.to_html();
        assert!(html.contains("grade-na"));
        assert!(html.contains("Inconclusive: SSLv2 probe inconclusive"));
        assert!(html.contains("<td>inconclusive</td>"));

        let csv = rep.to_csv();
        assert!(csv.starts_with("target,port,scanned_ip,id,section,severity,finding\n"));
        assert!(csv.contains(",overall_rating,rating,WARN,"));

        let ndjson = rep.to_ndjson_line().unwrap();
        assert!(ndjson.contains("\"inconclusive\":true"));
        assert!(ndjson.contains("\"grade\":\"N/A\""));

        // Partial grade renders [partial] / (partial)
        rep.rating.as_mut().unwrap().grade = "B".into();
        rep.rating.as_mut().unwrap().partial = true;
        rep.build_findings();
        assert!(rep.to_terminal_summary().contains("partial, score"));
        assert!(rep.to_html().contains("(partial)"));
        assert!(
            rep.findings
                .iter()
                .find(|f| f.id == "overall_rating")
                .unwrap()
                .finding
                .contains("[partial]")
        );
    }

    #[test]
    fn pfs_offered_emits_warn_when_protocols_empty_or_ciphers_incomplete() {
        let mut rep = ScanReport {
            target: "blackhole.example".into(),
            port: 443,
            scanned_ip: "127.0.0.1".into(),
            resolved_ips: vec!["127.0.0.1".into()],
            starttls: "none".into(),
            scan_duration_ms: 800,
            protocols: Some(ProtocolsReport {
                protocols: vec![crate::checks::protocols::ProtocolResult {
                    version: TlsVersion::Tls12,
                    offered: false,
                    negotiated_cipher: None,
                    alert: None,
                    rtt_ms: Some(800.0),
                    timed_out: true,
                    probe_error: Some("read timed out".into()),
                }],
                alpn_negotiated: Vec::new(),
                fallback_scsv_supported: None,
                downgrade_sentinel: None,
                wire_certs_der: Vec::new(),
                wire_ocsp_der: None,
                ocsp_ext_offered: false,
                encrypt_then_mac_supported: false,
            }),
            ciphers: Some(CiphersReport {
                accepted: Vec::new(),
                server_cipher_order: None,
                preferred_cipher: None,
                incomplete: false,
                probe_errors: 0,
                rejected: Vec::new(),
            }),
            pfs: Some(PfsReport {
                pfs_offered: false,
                supported_groups: Vec::new(),
                dhe_min_bits: None,
                dhe_common_prime: None,
                incomplete: false,
                probe_errors: 0,
            }),
            server_defaults: None,
            certs: None,
            certs_error: None,
            http_headers: None,
            http_error: None,
            dns: None,
            vulnerabilities: None,
            client_simulations: None,
            rating: None,
            findings: Vec::new(),
        };
        rep.build_findings();
        let pfs_f = rep.findings.iter().find(|f| f.id == "pfs_offered").unwrap();
        assert_eq!(pfs_f.severity, Severity::Warn);
        assert!(pfs_f.finding.contains("not evaluated"));
        assert!(!rep.findings.iter().any(|f| f.severity >= Severity::Medium));

        // Incomplete cipher scan with offered protocol also emits WARN (not MEDIUM)
        rep.protocols.as_mut().unwrap().protocols[0].offered = true;
        rep.ciphers.as_mut().unwrap().incomplete = true;
        rep.build_findings();
        let pfs_f2 = rep.findings.iter().find(|f| f.id == "pfs_offered").unwrap();
        assert_eq!(pfs_f2.severity, Severity::Warn);
        assert!(!rep.findings.iter().any(|f| f.severity >= Severity::Medium));
    }

    #[test]
    fn renders_store_trust_live_revocation_common_prime_new_vulns_and_mx_hint() {
        let mut rep = ScanReport {
            target: "app.example".into(),
            port: 443,
            scanned_ip: "1.2.3.4".into(),
            resolved_ips: vec!["1.2.3.4".into()],
            starttls: "none".into(),
            scan_duration_ms: 100,
            protocols: None,
            ciphers: Some(CiphersReport {
                accepted: vec![crate::checks::ciphers::AcceptedCipher {
                    protocol: TlsVersion::Tls12,
                    id_hex: "0xc02f".into(),
                    iana_name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                    openssl_name: "ECDHE-RSA-AES128-GCM-SHA256".into(),
                    category: CipherCategory::High,
                    key_exchange: tls_wire::KeyExchange::Ecdhe,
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
                rejected: vec![crate::checks::ciphers::RejectedCipher {
                    id_hex: "0x0005".into(),
                    iana_name: "TLS_RSA_WITH_RC4_128_SHA".into(),
                    openssl_name: "RC4-SHA".into(),
                    protocol: TlsVersion::Tls12,
                    reason: "handshake_failure".into(),
                }],
            }),
            pfs: Some(PfsReport {
                pfs_offered: true,
                supported_groups: Vec::new(),
                dhe_min_bits: Some(1024),
                dhe_common_prime: Some("weakdh.org/1024-bit MODP".into()),
                incomplete: false,
                probe_errors: 0,
            }),
            server_defaults: Some(ServerDefaultsReport {
                alpn_protocols: Vec::new(),
                downgrade_sentinel: None,
                extended_master_secret: true,
                encrypt_then_mac: true,
                renegotiation_info_supported: true,
                ocsp_stapling_supported: false,
                sct_tls_extension: false,
                session_ticket_supported: true,
                session_id_resumption_supported: Some(true),
                session_ticket_resumption_supported: Some(true),
                npn_supported: true,
                grease_tolerated: Some(true),
                cert_compression_probe: Some("inconclusive (TLS 1.3)".into()),
                server_extensions: Vec::new(),
                cipher_order_per_protocol: Vec::new(),
            }),
            certs: Some(CertsReport {
                chain_length: 1,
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
                store_trust: vec![
                    crate::checks::certs::StoreTrustResult {
                        store: "Mozilla".into(),
                        trusted: true,
                        error: None,
                    },
                    crate::checks::certs::StoreTrustResult {
                        store: "Java".into(),
                        trusted: false,
                        error: Some("UnknownIssuer".into()),
                    },
                ],
                live_ocsp_status: Some("successful: revoked".into()),
                live_crl_status: Some("good".into()),
                revocation_errors: Vec::new(),
            }),
            certs_error: None,
            http_headers: Some(HttpHeadersReport {
                status_code: Some(200),
                status_line: Some("HTTP/1.1 200 OK".into()),
                server_banner: None,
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
                csp: None,
                x_frame_options: None,
                x_content_type_options: None,
                referrer_policy: None,
                permissions_policy: None,
                expect_ct: None,
                cookies: Vec::new(),
                breach_paths_compressed: Vec::new(),
                hpkp: Some("max-age=60".into()),
                hpkp_report_only: None,
                http_date: Some("Mon, 29 Dec 2026 11:00:00 GMT".into()),
                clock_skew_secs: Some(300),
                alt_svc: Some("h3=\":443\"".into()),
                http3_advertised: true,
                peer_certs_der: Vec::new(),
                stapled_ocsp_der: Vec::new(),
                alpn_protocol: None,
            }),
            http_error: None,
            dns: Some(DnsReport {
                caa_checked: false,
                caa_records: Vec::new(),
                mx_checked: true,
                mx_records: vec![crate::checks::dns::MxRecord {
                    preference: 10,
                    exchange: "mail.app.example".into(),
                }],
                https_rr_checked: true,
                https_rr_records: vec!["1 . alpn=h3,h2".into()],
                https_rr_error: None,
                rdns_checked: true,
                rdns_ptr: Some("host.app.example".into()),
                rdns_error: None,
            }),
            vulnerabilities: Some(vec![
                VulnerabilityStatus {
                    id: "winshock".into(),
                    name: "Winshock (CVE-2014-6321, heuristic)".into(),
                    vulnerable: true,
                    inconclusive: false,
                    detail: "Heuristic indicator only — check patches locally".into(),
                },
                VulnerabilityStatus {
                    id: "opossum".into(),
                    name: "Opossum (CVE-2025-49812)".into(),
                    vulnerable: true,
                    inconclusive: false,
                    detail: "Upgrade: TLS/1.0".into(),
                },
                VulnerabilityStatus {
                    id: "drown_cross_host".into(),
                    name: "DROWN (Cross-Host RSA Key Reuse)".into(),
                    vulnerable: true,
                    inconclusive: false,
                    detail: "shared".into(),
                },
                VulnerabilityStatus {
                    id: "starttls_injection".into(),
                    name: "STARTTLS Injection (CVE-2011-0411)".into(),
                    vulnerable: true,
                    inconclusive: false,
                    detail: "echoed".into(),
                },
            ]),
            client_simulations: None,
            rating: None,
            findings: Vec::new(),
        };
        rep.build_findings();

        let by_id = |id: &str| rep.findings.iter().find(|f| f.id == id).unwrap();
        assert!(by_id("pfs_offered").finding.contains("weakdh.org/1024-bit MODP"));
        assert_eq!(by_id("cert_store_trust").severity, Severity::Warn);
        assert_eq!(by_id("cert_live_revocation").severity, Severity::Critical);
        assert_eq!(by_id("winshock").severity, Severity::Medium);
        assert_eq!(by_id("opossum").severity, Severity::Critical);
        assert_eq!(by_id("drown_cross_host").severity, Severity::Critical);
        assert_eq!(by_id("starttls_injection").severity, Severity::High);

        let term = rep.to_terminal_summary();
        assert!(term.contains("use --mx-scan to test STARTTLS on port 25"));
        assert!(term.contains("CA Stores  : Mozilla=ok, Java=fail"));
        assert!(term.contains("Revocation : OCSP=successful: revoked, CRL=good"));
        assert!(term.contains("weakdh.org/1024-bit MODP"));
        assert!(term.contains("NPN        : offered (0x3374)"));
        assert!(term.contains("GREASE     : tolerated=true"));
        assert!(term.contains("Ticket     : reuse=true"));
        assert!(term.contains("HPKP       : max-age=60"));
        assert!(term.contains("Clock skew : 300s"));
        assert!(term.contains("Alt-Svc H3 : h3=\":443\""));
        assert!(term.contains("HTTPS RR   : 1 . alpn=h3,h2"));
        assert!(term.contains("rDNS PTR   : host.app.example"));
        assert!(term.contains("Rejected (1):"));

        // Verify RenderOptions: --mapping openssl, --wide, --hints, --colorblind, filtered_findings
        let rendered = rep.to_terminal_summary_with_options(&RenderOptions {
            color: ColorMode::Always,
            colorblind: true,
            mapping: CipherMapping::Openssl,
            wide: true,
            hints: true,
            min_severity: None,
        });
        assert!(rendered.contains("ECDHE-RSA-AES128-GCM-SHA256"));
        assert!(rendered.contains("0xc02f"));
        assert!(rendered.contains("kx=Ecdhe 128b [AEAD]"));
        assert!(rendered.contains("Hint: Verify Windows MS14-066"));
        assert!(rendered.contains("\x1b[34m")); // colorblind blue for OK
        assert!(!rendered.contains("\x1b[32m")); // no standard green

        assert!(rep.filtered_findings(Severity::High).iter().all(|f| f.severity >= Severity::High));
        assert!(by_id("http_clock_skew").severity == Severity::Warn);
        assert!(by_id("http_alt_svc_h3").severity == Severity::Info);
        assert!(by_id("dns_https_rr").severity == Severity::Info);
        assert!(by_id("dns_rdns").severity == Severity::Info);
    }
}
