use crate::checks::revocation;
use crate::engine::{BoxedTransport, ProbeEngine, ScanError};
use crate::target::ScanTarget;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, TrustAnchor, UnixTime};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use webpki::{ALL_VERIFICATION_ALGS, EndEntityCert, KeyUsage as WebpkiKeyUsage, anchor_from_trusted_cert};
use x509_parser::extensions::{DistributionPointName, GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

#[cfg(feature = "bundled-ca-stores")]
mod bundled_ca_data {
    pub const ROOTS_DER: &[u8] = include_bytes!("../../data/ca_stores/roots_der.bin");
    include!("../../data/ca_stores/index.rs");
}

#[cfg(feature = "bundled-ca-stores")]
struct BundledCaStores {
    mozilla: Vec<TrustAnchor<'static>>,
    apple: Vec<TrustAnchor<'static>>,
    java: Vec<TrustAnchor<'static>>,
    linux: Vec<TrustAnchor<'static>>,
    microsoft: Vec<TrustAnchor<'static>>,
    #[cfg_attr(not(test), allow(dead_code))]
    skipped_roots: usize,
}

#[cfg(feature = "bundled-ca-stores")]
fn bundled_ca_stores() -> &'static BundledCaStores {
    static STORES: OnceLock<BundledCaStores> = OnceLock::new();
    STORES.get_or_init(|| {
        let mut parsed: Vec<Option<TrustAnchor<'static>>> =
            Vec::with_capacity(bundled_ca_data::ROOT_OFFSETS.len());
        let mut skipped_roots = 0usize;
        for &(off, len) in bundled_ca_data::ROOT_OFFSETS {
            let start = off as usize;
            let end = start + len as usize;
            let der = CertificateDer::from(&bundled_ca_data::ROOTS_DER[start..end]);
            match anchor_from_trusted_cert(&der) {
                Ok(anchor) => parsed.push(Some(anchor.to_owned())),
                Err(_) => {
                    parsed.push(None);
                    skipped_roots += 1;
                }
            }
        }
        let collect = |idxs: &[u16]| -> Vec<TrustAnchor<'static>> {
            idxs.iter()
                .filter_map(|&i| parsed.get(i as usize).and_then(|o| o.clone()))
                .collect()
        };
        BundledCaStores {
            mozilla: collect(bundled_ca_data::STORE_MOZILLA),
            apple: collect(bundled_ca_data::STORE_APPLE),
            java: collect(bundled_ca_data::STORE_JAVA),
            linux: collect(bundled_ca_data::STORE_LINUX),
            microsoft: collect(bundled_ca_data::STORE_MICROSOFT),
            skipped_roots,
        }
    })
}

fn decode_base64_ascii(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(input.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    let mut ended = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            ended = true;
            continue;
        }
        if ended {
            return Err("unexpected data after base64 padding".into());
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("invalid base64 character '{}'", b as char)),
        } as u32;
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Ok(out)
}

fn parse_roots_from_bytes(bytes: &[u8], source_label: &str) -> Result<Vec<TrustAnchor<'static>>, String> {
    let mut out = Vec::new();
    let text = String::from_utf8_lossy(bytes);
    let mut search = text.as_ref();
    let begin_marker = "-----BEGIN CERTIFICATE-----";
    let end_marker = "-----END CERTIFICATE-----";
    let mut saw_pem = false;

    while let Some(start) = search.find(begin_marker) {
        saw_pem = true;
        let after_begin = &search[start + begin_marker.len()..];
        let Some(end) = after_begin.find(end_marker) else {
            return Err(format!("{source_label}: unterminated PEM CERTIFICATE block"));
        };
        let b64 = &after_begin[..end];
        let der_bytes = decode_base64_ascii(b64)
            .map_err(|e| format!("{source_label}: invalid PEM base64: {e}"))?;
        let der = CertificateDer::from(der_bytes.as_slice());
        let anchor = anchor_from_trusted_cert(&der)
            .map_err(|e| format!("{source_label}: invalid X.509 CA certificate: {e:?}"))?
            .to_owned();
        out.push(anchor);
        search = &after_begin[end + end_marker.len()..];
    }

    if !saw_pem {
        let der = CertificateDer::from(bytes);
        let anchor = anchor_from_trusted_cert(&der)
            .map_err(|e| format!("{source_label}: invalid DER CA certificate: {e:?}"))?
            .to_owned();
        out.push(anchor);
    }

    Ok(out)
}

/// Loads custom CA trust anchors from PEM/DER files or directories (`*.pem`, `*.crt`, `*.cer`, `*.der`).
/// Fails fast if any supplied path cannot be read, contains invalid cert data, or yields zero certs.
pub fn load_custom_roots(paths: &[PathBuf]) -> Result<Vec<TrustAnchor<'static>>, String> {
    let mut roots = Vec::new();
    for path in paths {
        let mut loaded_here = 0usize;
        if path.is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(path)
                .map_err(|e| format!("failed to read --add-ca directory {}: {e}", path.display()))?
                .filter_map(|res| res.ok().map(|e| e.path()))
                .filter(|p| {
                    p.is_file()
                        && p.extension()
                            .and_then(|e| e.to_str())
                            .is_some_and(|ext| {
                                matches!(
                                    ext.to_ascii_lowercase().as_str(),
                                    "pem" | "crt" | "cer" | "der"
                                )
                            })
                })
                .collect();
            entries.sort();
            for file in entries {
                let data = fs::read(&file)
                    .map_err(|e| format!("failed to read --add-ca file {}: {e}", file.display()))?;
                let parsed = parse_roots_from_bytes(&data, &file.display().to_string())?;
                loaded_here += parsed.len();
                roots.extend(parsed);
            }
        } else {
            let data = fs::read(path)
                .map_err(|e| format!("failed to read --add-ca file {}: {e}", path.display()))?;
            let parsed = parse_roots_from_bytes(&data, &path.display().to_string())?;
            loaded_here += parsed.len();
            roots.extend(parsed);
        }
        if loaded_here == 0 {
            return Err(format!(
                "--add-ca path {} contained zero valid CA certificates",
                path.display()
            ));
        }
    }
    Ok(roots)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoreTrustResult {
    pub store: String,
    pub trusted: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertInfo {
    pub position: String,
    pub subject: String,
    pub subject_cn: Option<String>,
    pub issuer: String,
    pub issuer_cn: Option<String>,
    pub serial_hex: String,
    pub sha256_fingerprint: String,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    pub sans: Vec<String>,
    pub key_algorithm: String,
    pub key_bits: usize,
    pub weak_key: bool,
    pub signature_algorithm: String,
    pub weak_signature: bool,
    pub not_before: String,
    pub not_after: String,
    pub days_remaining: i64,
    pub expired: bool,
    pub not_yet_valid: bool,
    pub is_ca: bool,
    pub ocsp_must_staple: bool,
    pub embedded_sct_count: usize,
    pub ocsp_urls: Vec<String>,
    pub crl_urls: Vec<String>,
    pub ca_issuers_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertsReport {
    pub chain_length: usize,
    pub certs: Vec<CertInfo>,
    pub hostname_matched: bool,
    pub trust_verified: bool,
    pub trust_error: Option<String>,
    pub weak_leaf_key: bool,
    pub weak_signature_in_chain: bool,
    pub expired_or_not_yet_valid: bool,
    pub ocsp_stapling_offered: bool,
    pub ocsp_stapling_response_bytes: Option<usize>,
    pub ocsp_status: Option<String>,
    #[serde(default)]
    pub store_trust: Vec<StoreTrustResult>,
    #[serde(default)]
    pub live_ocsp_status: Option<String>,
    #[serde(default)]
    pub live_crl_status: Option<String>,
    #[serde(default)]
    pub revocation_errors: Vec<String>,
}

#[derive(Debug, Default)]
pub struct CapturedPeerTls {
    pub certs_der: Vec<Vec<u8>>,
    pub ocsp_der: Vec<u8>,
    pub alpn_protocol: Option<String>,
}

#[derive(Debug)]
struct AuditInspectVerifier {
    provider: Arc<CryptoProvider>,
    captured: Arc<Mutex<CapturedPeerTls>>,
}

impl ServerCertVerifier for AuditInspectVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let mut guard = self.captured.lock().expect("mutex not poisoned");
        guard.certs_der.clear();
        guard.certs_der.push(end_entity.as_ref().to_vec());
        for inter in intermediates {
            guard.certs_der.push(inter.as_ref().to_vec());
        }
        guard.ocsp_der = ocsp_response.to_vec();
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

static RING_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();

fn shared_ring_provider() -> Arc<CryptoProvider> {
    RING_PROVIDER
        .get_or_init(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        })
        .clone()
}

/// Opens a classical (ring-backed, non-PQC) TLS session over `ProbeEngine::open_stream`
/// and returns the TLS stream alongside captured peer certificates and stapled OCSP bytes.
pub async fn connect_rustls_for_audit(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<(tokio_rustls::client::TlsStream<BoxedTransport>, CapturedPeerTls), ScanError> {
    let provider = shared_ring_provider();
    let captured = Arc::new(Mutex::new(CapturedPeerTls::default()));
    let verifier = Arc::new(AuditInspectVerifier {
        provider: provider.clone(),
        captured: captured.clone(),
    });

    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| ScanError::Io(std::io::Error::other(e.to_string())))?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut config = if let Some(ref mtls) = engine.config().mtls_identity {
        builder
            .with_client_auth_cert(mtls.certs(), mtls.key())
            .map_err(|e| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("invalid --mtls client certificate/key: {e}"),
                ))
            })?
    } else {
        builder.with_no_client_auth()
    };
    config.alpn_protocols = alpn_protocols;

    let name_str = target.sni.as_deref().unwrap_or(target.host.as_str());
    let server_name = ServerName::try_from(name_str.to_string())
        .map_err(|e| ScanError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;

    let stream = engine.open_stream(addr, target).await?;
    let connector = TlsConnector::from(Arc::new(config));
    let tls_stream = timeout(engine.config().read_timeout, connector.connect(server_name, stream))
        .await
        .map_err(|_| {
            ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "TLS audit handshake timed out",
            ))
        })??;

    let alpn_protocol = tls_stream
        .get_ref()
        .1
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned());

    let snap = {
        let guard = captured.lock().expect("mutex not poisoned");
        CapturedPeerTls {
            certs_der: guard.certs_der.clone(),
            ocsp_der: guard.ocsp_der.clone(),
            alpn_protocol,
        }
    };
    Ok((tls_stream, snap))
}

pub async fn run_certs_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    wire_certs_der: &[Vec<u8>],
    wire_ocsp_der: Option<&[u8]>,
    ocsp_ext_offered: bool,
) -> Result<CertsReport, ScanError> {
    run_certs_check_inner(
        engine,
        addr,
        target,
        wire_certs_der,
        wire_ocsp_der,
        ocsp_ext_offered,
        false,
    )
    .await
}

pub async fn run_certs_check_with_options(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    wire_certs_der: &[Vec<u8>],
    wire_ocsp_der: Option<&[u8]>,
    phone_out: bool,
) -> Result<CertsReport, ScanError> {
    run_certs_check_inner(
        engine,
        addr,
        target,
        wire_certs_der,
        wire_ocsp_der,
        false,
        phone_out,
    )
    .await
}

async fn run_certs_check_inner(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    wire_certs_der: &[Vec<u8>],
    wire_ocsp_der: Option<&[u8]>,
    ocsp_ext_offered: bool,
    phone_out: bool,
) -> Result<CertsReport, ScanError> {
    let mut certs_der = wire_certs_der.to_vec();
    let mut ocsp_der = wire_ocsp_der.map(|b| b.to_vec());
    let mut fallback_err: Option<String> = None;

    // If TLS 1.3-only (no plaintext 0x0b Certificate), obtain peer certs via classical rustls handshake.
    if certs_der.is_empty() {
        match connect_rustls_for_audit(engine, addr, target, vec![b"http/1.1".to_vec()]).await {
            Ok((mut stream, captured)) => {
                let _ = stream.shutdown().await;
                if !captured.certs_der.is_empty() {
                    certs_der = captured.certs_der;
                }
                if ocsp_der.is_none() && !captured.ocsp_der.is_empty() {
                    ocsp_der = Some(captured.ocsp_der);
                }
            }
            Err(e) => {
                fallback_err = Some(e.to_string());
            }
        }
    }

    let mut report = inspect_cert_chain(
        &certs_der,
        target,
        ocsp_der.as_deref(),
        ocsp_ext_offered || ocsp_der.as_ref().is_some_and(|b| !b.is_empty()),
        engine.extra_roots(),
    );
    if report.certs.is_empty()
        && let Some(err) = fallback_err
    {
        report.trust_error = Some(err);
    }

    if phone_out
        && !certs_der.is_empty()
        && let Some(leaf_info) = report.certs.first()
    {
        let rev = revocation::check_revocation(
            &certs_der,
            &leaf_info.ocsp_urls,
            &leaf_info.crl_urls,
            engine.revocation_cache(),
        )
        .await;
        report.live_ocsp_status = rev.live_ocsp_status;
        report.live_crl_status = rev.live_crl_status;
        report.revocation_errors = rev.errors;
    }

    Ok(report)
}

/// Parses X.509 DER chain metadata and verifies hostname + CA trust against Mozilla roots (`extra_roots` for tests).
pub fn inspect_cert_chain(
    certs_der: &[Vec<u8>],
    target: &ScanTarget,
    ocsp_stapled: Option<&[u8]>,
    ocsp_ext_offered: bool,
    extra_roots: &[TrustAnchor<'_>],
) -> CertsReport {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut certs = Vec::with_capacity(certs_der.len());
    for (idx, der) in certs_der.iter().enumerate() {
        let position = if idx == 0 {
            "leaf"
        } else if idx + 1 == certs_der.len() && is_self_issued(der) {
            "root"
        } else {
            "intermediate"
        };
        if let Some(info) = parse_single_cert(der, position, now_secs) {
            certs.push(info);
        }
    }

    let weak_leaf_key = certs
        .first()
        .is_some_and(|c| c.position == "leaf" && c.weak_key);
    let weak_signature_in_chain = certs
        .iter()
        .any(|c| c.position != "root" && c.weak_signature);
    let expired_or_not_yet_valid = certs.iter().any(|c| c.expired || c.not_yet_valid);

    let (hostname_matched, trust_verified, trust_error, store_trust) =
        verify_chain_with_stores(certs_der, target, extra_roots);

    let ocsp_stapling_response_bytes = ocsp_stapled.filter(|b| !b.is_empty()).map(|b| b.len());
    let ocsp_status = ocsp_stapled
        .filter(|b| !b.is_empty())
        .and_then(parse_ocsp_status);

    CertsReport {
        chain_length: certs.len(),
        certs,
        hostname_matched,
        trust_verified,
        trust_error,
        weak_leaf_key,
        weak_signature_in_chain,
        expired_or_not_yet_valid,
        ocsp_stapling_offered: ocsp_ext_offered || ocsp_stapling_response_bytes.is_some(),
        ocsp_stapling_response_bytes,
        ocsp_status,
        store_trust,
        live_ocsp_status: None,
        live_crl_status: None,
        revocation_errors: Vec::new(),
    }
}

fn is_self_issued(der: &[u8]) -> bool {
    X509Certificate::from_der(der)
        .map(|(_, c)| c.subject() == c.issuer())
        .unwrap_or(false)
}

fn parse_single_cert(der: &[u8], position: &str, now_secs: i64) -> Option<CertInfo> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let sha256_fingerprint = hex_colon(&Sha256::digest(der));
    let serial_hex = hex_plain(cert.raw_serial());

    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let subject_cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|cn| cn.as_str().ok())
        .map(str::to_string);

    let (key_algorithm, key_bits, weak_key) = extract_key_info(&cert);
    let spki_sha256 = spki_sha256_for_rsa(&key_algorithm, cert.public_key().raw);
    let (signature_algorithm, weak_signature) = describe_sig_alg(&cert.signature_algorithm.algorithm);

    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();
    let days_remaining = (na - now_secs) / 86_400;
    let expired = now_secs > na;
    let not_yet_valid = now_secs < nb;

    let mut sans = Vec::new();
    let mut is_ca = false;
    let mut ocsp_must_staple = false;
    let mut embedded_sct_count = 0usize;
    let mut ocsp_urls = Vec::new();
    let mut crl_urls = Vec::new();
    let mut ca_issuers_urls = Vec::new();

    for ext in cert.extensions() {
        let oid_str = ext.oid.to_id_string();
        if oid_str == "1.3.6.1.5.5.7.1.24" {
            // TLS Feature extension: ASN.1 SEQUENCE OF INTEGER containing status_request (5)
            if parse_tls_feature_must_staple(ext.value) {
                ocsp_must_staple = true;
            }
        }
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    match name {
                        GeneralName::DNSName(dns) => sans.push((*dns).to_string()),
                        GeneralName::IPAddress(ip_bytes) => {
                            if ip_bytes.len() == 4 {
                                let ip = IpAddr::from([
                                    ip_bytes[0],
                                    ip_bytes[1],
                                    ip_bytes[2],
                                    ip_bytes[3],
                                ]);
                                sans.push(ip.to_string());
                            } else if ip_bytes.len() == 16 {
                                let arr: [u8; 16] = (*ip_bytes).try_into().unwrap_or([0; 16]);
                                sans.push(IpAddr::from(arr).to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            ParsedExtension::BasicConstraints(bc) => {
                is_ca = bc.ca;
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for desc in &aia.accessdescs {
                    let method = desc.access_method.to_id_string();
                    if let GeneralName::URI(uri) = desc.access_location {
                        if method == "1.3.6.1.5.5.7.48.1" {
                            ocsp_urls.push(uri.to_string());
                        } else if method == "1.3.6.1.5.5.7.48.2" {
                            ca_issuers_urls.push(uri.to_string());
                        }
                    }
                }
            }
            ParsedExtension::CRLDistributionPoints(crls) => {
                for pt in &crls.points {
                    if let Some(DistributionPointName::FullName(names)) = &pt.distribution_point {
                        for n in names {
                            if let GeneralName::URI(uri) = n {
                                crl_urls.push(uri.to_string());
                            }
                        }
                    }
                }
            }
            ParsedExtension::SCT(scts) => {
                embedded_sct_count += scts.len();
            }
            _ => {
                if oid_str == "1.3.6.1.4.1.11129.2.4.2" && embedded_sct_count == 0 {
                    embedded_sct_count = 1;
                }
            }
        }
    }

    Some(CertInfo {
        position: position.to_string(),
        subject,
        subject_cn,
        issuer,
        issuer_cn,
        serial_hex,
        sha256_fingerprint,
        spki_sha256,
        sans,
        key_algorithm,
        key_bits,
        weak_key,
        signature_algorithm,
        weak_signature,
        not_before: cert.validity().not_before.to_string(),
        not_after: cert.validity().not_after.to_string(),
        days_remaining,
        expired,
        not_yet_valid,
        is_ca,
        ocsp_must_staple,
        embedded_sct_count,
        ocsp_urls,
        crl_urls,
        ca_issuers_urls,
    })
}

fn rsa_modulus_bits(modulus: &[u8]) -> usize {
    let stripped = modulus
        .iter()
        .position(|&b| b != 0)
        .map(|i| &modulus[i..])
        .unwrap_or(&[]);
    if stripped.is_empty() {
        0
    } else {
        stripped.len() * 8 - stripped[0].leading_zeros() as usize
    }
}

fn ec_curve_bits_from_oid(oid: &str) -> Option<usize> {
    match oid {
        "1.2.840.10045.3.1.7" => Some(256), // prime256v1 / secp256r1 / P-256
        "1.3.132.0.33" => Some(224),        // secp224r1 / P-224
        "1.3.132.0.34" => Some(384),        // secp384r1 / P-384
        "1.3.132.0.35" => Some(521),        // secp521r1 / P-521
        _ => None,
    }
}

fn dsa_prime_bits_from_params(params_bytes: &[u8]) -> Option<usize> {
    let p_tlv = read_der_tlv(params_bytes)?;
    if p_tlv.tag != 0x02 {
        return None;
    }
    let q_tlv = read_der_tlv(p_tlv.rest)?;
    if q_tlv.tag != 0x02 {
        return None;
    }
    let g_tlv = read_der_tlv(q_tlv.rest)?;
    if g_tlv.tag != 0x02 || !g_tlv.rest.is_empty() {
        return None;
    }
    Some(rsa_modulus_bits(p_tlv.value))
}

fn extract_key_info(cert: &X509Certificate<'_>) -> (String, usize, bool) {
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    if alg_oid == "1.3.101.112" {
        return ("Ed25519".to_string(), 256, false);
    }
    if alg_oid == "1.3.101.113" {
        return ("Ed448".to_string(), 448, false);
    }
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits = rsa_modulus_bits(rsa.modulus);
            ("RSA".to_string(), bits, bits < 2048)
        }
        Ok(PublicKey::EC(ec)) => {
            let bits = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .and_then(|oid| ec_curve_bits_from_oid(&oid.to_id_string()))
                .unwrap_or_else(|| ec.key_size());
            ("ECDSA".to_string(), bits, bits < 256)
        }
        Ok(PublicKey::DSA(_)) => {
            let bits = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| dsa_prime_bits_from_params(p.data))
                .unwrap_or_else(|| spki.parsed().map(|p| p.key_size()).unwrap_or(0));
            ("DSA".to_string(), bits, bits < 2048)
        }
        _ => ("Unknown".to_string(), 0, false),
    }
}

fn describe_sig_alg_oid_str(oid_str: &str) -> (String, bool) {
    match oid_str {
        "1.2.840.113549.1.1.2" => ("md2WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.3" => ("md4WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.4" => ("md5WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.5" => ("sha1WithRSAEncryption".into(), true),
        "1.3.14.3.2.29" => ("sha1WithRSAEncryption".into(), true),
        "1.2.840.113549.1.1.11" => ("sha256WithRSAEncryption".into(), false),
        "1.2.840.113549.1.1.12" => ("sha384WithRSAEncryption".into(), false),
        "1.2.840.113549.1.1.13" => ("sha512WithRSAEncryption".into(), false),
        "1.2.840.113549.1.1.10" => ("rsassa-pss".into(), false),
        "1.2.840.10040.4.3" => ("dsa-with-sha1".into(), true),
        "1.2.840.10045.4.1" => ("ecdsa-with-SHA1".into(), true),
        "1.2.840.10045.4.3.2" => ("ecdsa-with-SHA256".into(), false),
        "1.2.840.10045.4.3.3" => ("ecdsa-with-SHA384".into(), false),
        "1.2.840.10045.4.3.4" => ("ecdsa-with-SHA512".into(), false),
        "1.3.101.112" => ("Ed25519".into(), false),
        "1.3.101.113" => ("Ed448".into(), false),
        other => (other.to_string(), false),
    }
}

fn describe_sig_alg(oid: &x509_parser::oid_registry::Oid<'_>) -> (String, bool) {
    describe_sig_alg_oid_str(&oid.to_id_string())
}

fn spki_sha256_for_rsa(key_algorithm: &str, spki_raw_der: &[u8]) -> Option<String> {
    if key_algorithm == "RSA" {
        Some(hex_plain(&Sha256::digest(spki_raw_der)))
    } else {
        None
    }
}

fn verify_against_anchors(
    ee: &EndEntityCert<'_>,
    intermediates: &[CertificateDer<'_>],
    anchors: &[TrustAnchor<'_>],
    now: UnixTime,
) -> (bool, Option<String>) {
    match ee.verify_for_usage(
        ALL_VERIFICATION_ALGS,
        anchors,
        intermediates,
        now,
        WebpkiKeyUsage::server_auth(),
        None,
        None,
    ) {
        Ok(_) => (true, None),
        Err(e) => (false, Some(format!("{e:?}"))),
    }
}

fn verify_chain_with_stores(
    certs_der: &[Vec<u8>],
    target: &ScanTarget,
    extra_roots: &[TrustAnchor<'_>],
) -> (bool, bool, Option<String>, Vec<StoreTrustResult>) {
    let Some(leaf_bytes) = certs_der.first() else {
        return (
            false,
            false,
            Some("no certificates presented by server".into()),
            Vec::new(),
        );
    };

    let leaf_der = CertificateDer::from(leaf_bytes.as_slice());
    let Ok(ee) = EndEntityCert::try_from(&leaf_der) else {
        return (
            false,
            false,
            Some("malformed leaf X.509 DER".into()),
            Vec::new(),
        );
    };

    let name_str = target.sni.as_deref().unwrap_or(target.host.as_str());
    let hostname_matched = ServerName::try_from(name_str)
        .ok()
        .is_some_and(|sn| ee.verify_is_valid_for_subject_name(&sn).is_ok());

    let intermediates: Vec<CertificateDer<'_>> = certs_der[1..]
        .iter()
        .map(|b| CertificateDer::from(b.as_slice()))
        .collect();

    let owned_anchors: Vec<TrustAnchor<'_>>;
    let baseline_anchors: &[TrustAnchor<'_>] = if extra_roots.is_empty() {
        webpki_roots::TLS_SERVER_ROOTS
    } else {
        let mut combined =
            Vec::with_capacity(webpki_roots::TLS_SERVER_ROOTS.len() + extra_roots.len());
        combined.extend_from_slice(webpki_roots::TLS_SERVER_ROOTS);
        combined.extend_from_slice(extra_roots);
        owned_anchors = combined;
        &owned_anchors
    };

    let now = UnixTime::now();
    let (trust_verified, trust_error) =
        verify_against_anchors(&ee, &intermediates, baseline_anchors, now);

    let mut store_trust = Vec::new();
    #[cfg(feature = "bundled-ca-stores")]
    {
        let stores = bundled_ca_stores();
        for (name, anchors) in [
            ("Mozilla", stores.mozilla.as_slice()),
            ("Apple", stores.apple.as_slice()),
            ("Java", stores.java.as_slice()),
            ("Linux", stores.linux.as_slice()),
            ("Microsoft", stores.microsoft.as_slice()),
        ] {
            let (trusted, error) = verify_against_anchors(&ee, &intermediates, anchors, now);
            store_trust.push(StoreTrustResult {
                store: name.to_string(),
                trusted,
                error,
            });
        }
    }
    #[cfg(not(feature = "bundled-ca-stores"))]
    {
        let (trusted, error) =
            verify_against_anchors(&ee, &intermediates, webpki_roots::TLS_SERVER_ROOTS, now);
        store_trust.push(StoreTrustResult {
            store: "Mozilla (webpki)".to_string(),
            trusted,
            error,
        });
    }

    if !extra_roots.is_empty() {
        let (trusted, error) = verify_against_anchors(&ee, &intermediates, extra_roots, now);
        store_trust.push(StoreTrustResult {
            store: "Custom (--add-ca)".to_string(),
            trusted,
            error,
        });
    }

    (hostname_matched, trust_verified, trust_error, store_trust)
}

pub(crate) struct DerTlv<'a> {
    pub(crate) tag: u8,
    pub(crate) value: &'a [u8],
    pub(crate) rest: &'a [u8],
}

pub(crate) fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let (&tag, after_tag) = input.split_first()?;
    let (&first_len, after_len) = after_tag.split_first()?;
    let (len, content_start) = if first_len < 0x80 {
        (first_len as usize, after_len)
    } else if first_len == 0x80 {
        return None;
    } else {
        let num_octets = (first_len & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || after_len.len() < num_octets {
            return None;
        }
        if after_len[0] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &after_len[..num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (len, &after_len[num_octets..])
    };
    if content_start.len() < len {
        return None;
    }
    let (value, rest) = content_start.split_at(len);
    Some(DerTlv { tag, value, rest })
}

fn parse_tls_feature_must_staple(ext_value: &[u8]) -> bool {
    let Some(seq) = read_der_tlv(ext_value) else {
        return false;
    };
    if seq.tag != 0x30 || !seq.rest.is_empty() {
        return false;
    }
    let mut cursor = seq.value;
    while !cursor.is_empty() {
        let Some(item) = read_der_tlv(cursor) else {
            return false;
        };
        if item.tag == 0x02 && item.value == [0x05] {
            return true;
        }
        cursor = item.rest;
    }
    false
}

const ID_PKIX_OCSP_BASIC_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01];

/// Inspects DER-encoded RFC 6960 OCSPResponse via TLV decoding to extract response & cert status.
pub fn parse_ocsp_status(der: &[u8]) -> Option<String> {
    // OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }
    let outer = read_der_tlv(der)?;
    if outer.tag != 0x30 || !outer.rest.is_empty() {
        return None;
    }
    let status_tlv = read_der_tlv(outer.value)?;
    if status_tlv.tag != 0x0a || status_tlv.value.len() != 1 {
        return None;
    }
    let resp_status = match status_tlv.value[0] {
        0 => "successful",
        1 => return Some("malformed_request".into()),
        2 => return Some("internal_error".into()),
        3 => return Some("try_later".into()),
        5 => return Some("sig_required".into()),
        6 => return Some("unauthorized".into()),
        other => return Some(format!("status_{other}")),
    };
    if status_tlv.rest.is_empty() {
        return Some(resp_status.to_string());
    }

    // responseBytes [0] EXPLICIT SEQUENCE { responseType OID, response OCTET STRING }
    let resp_bytes_ctx = read_der_tlv(status_tlv.rest)?;
    if resp_bytes_ctx.tag != 0xa0 || !resp_bytes_ctx.rest.is_empty() {
        return None;
    }
    let resp_bytes_seq = read_der_tlv(resp_bytes_ctx.value)?;
    if resp_bytes_seq.tag != 0x30 || !resp_bytes_seq.rest.is_empty() {
        return None;
    }
    let resp_type = read_der_tlv(resp_bytes_seq.value)?;
    if resp_type.tag != 0x06 || resp_type.value != ID_PKIX_OCSP_BASIC_OID {
        return Some(resp_status.to_string());
    }
    let resp_octet = read_der_tlv(resp_type.rest)?;
    if resp_octet.tag != 0x04 || !resp_octet.rest.is_empty() {
        return None;
    }

    // BasicOCSPResponse ::= SEQUENCE { tbsResponseData ResponseData, signatureAlgorithm, signature, certs [0] OPTIONAL }
    let basic_seq = read_der_tlv(resp_octet.value)?;
    if basic_seq.tag != 0x30 || !basic_seq.rest.is_empty() {
        return None;
    }
    let tbs = read_der_tlv(basic_seq.value)?;
    if tbs.tag != 0x30 {
        return None;
    }

    // ResponseData ::= SEQUENCE { version [0] OPTIONAL, responderID CHOICE([1]/[2]), producedAt GeneralizedTime, responses SEQUENCE OF SingleResponse, ... }
    let first = read_der_tlv(tbs.value)?;
    let responder_id = if first.tag == 0xa0 {
        read_der_tlv(first.rest)?
    } else {
        first
    };
    if responder_id.tag != 0xa1 && responder_id.tag != 0xa2 {
        return None;
    }
    let produced_at = read_der_tlv(responder_id.rest)?;
    if produced_at.tag != 0x18 {
        return None;
    }
    let responses = read_der_tlv(produced_at.rest)?;
    if responses.tag != 0x30 {
        return None;
    }
    let single = read_der_tlv(responses.value)?;
    if single.tag != 0x30 {
        return None;
    }
    let cert_id = read_der_tlv(single.value)?;
    if cert_id.tag != 0x30 {
        return None;
    }
    let cert_status = read_der_tlv(cert_id.rest)?;
    match cert_status.tag {
        0x80 if cert_status.value.is_empty() => Some(format!("{resp_status}: good")),
        0xa1 => Some(format!("{resp_status}: revoked")),
        0x82 if cert_status.value.is_empty() => Some(format!("{resp_status}: unknown")),
        _ => None,
    }
}

fn hex_colon(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn hex_plain(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    use webpki::anchor_from_trusted_cert;

    #[test]
    fn parses_and_verifies_ca_signed_and_self_signed_certs() {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Test Root CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["app.example.test".to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "app.example.test");
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let chain = vec![leaf_cert.der().to_vec(), ca_cert.der().to_vec()];
        let target = ScanTarget::parse("app.example.test:443").unwrap();

        // Without custom trust anchor -> untrusted against Mozilla roots, but hostname matches
        let untrusted = inspect_cert_chain(&chain, &target, None, false, &[]);
        assert_eq!(untrusted.chain_length, 2);
        assert!(untrusted.hostname_matched);
        assert!(!untrusted.trust_verified);
        assert_eq!(untrusted.certs[0].subject_cn.as_deref(), Some("app.example.test"));
        assert!(!untrusted.certs[0].expired);

        // With CA trust anchor -> fully verified
        let ca_der = CertificateDer::from(ca_cert.der().as_ref());
        let anchor = anchor_from_trusted_cert(&ca_der).unwrap();
        let trusted = inspect_cert_chain(&chain, &target, None, false, &[anchor.to_owned()]);
        assert!(trusted.trust_verified);
        assert!(trusted.hostname_matched);
    }

    fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if val.len() < 0x80 {
            out.push(val.len() as u8);
        } else if val.len() <= 0xff {
            out.push(0x81);
            out.push(val.len() as u8);
        } else {
            out.push(0x82);
            out.push((val.len() >> 8) as u8);
            out.push((val.len() & 0xff) as u8);
        }
        out.extend_from_slice(val);
        out
    }

    fn build_ocsp_der(cert_status_tlv: &[u8], sig_noise: &[u8]) -> Vec<u8> {
        let mut single_inner = Vec::new();
        single_inner.extend_from_slice(&der_tlv(0x30, &[0x05, 0x00])); // certID stub
        single_inner.extend_from_slice(cert_status_tlv);
        single_inner.extend_from_slice(&der_tlv(0x18, b"20261228000000Z")); // thisUpdate
        let responses = der_tlv(0x30, &der_tlv(0x30, &single_inner));

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&der_tlv(0xa2, &der_tlv(0x04, &[0xaa; 20]))); // byKey
        tbs_inner.extend_from_slice(&der_tlv(0x18, b"20261228000000Z")); // producedAt
        tbs_inner.extend_from_slice(&responses);
        tbs_inner.extend_from_slice(&der_tlv(0xa1, &[0x30, 0x00])); // responseExtensions [1]

        let mut basic_inner = der_tlv(0x30, &tbs_inner);
        basic_inner.extend_from_slice(&der_tlv(0x30, &[])); // signatureAlgorithm stub
        let mut sig_val = vec![0x00];
        sig_val.extend_from_slice(sig_noise);
        basic_inner.extend_from_slice(&der_tlv(0x03, &sig_val)); // signature containing decoy bytes
        let basic = der_tlv(0x30, &basic_inner);

        let mut rb_inner = der_tlv(0x06, ID_PKIX_OCSP_BASIC_OID);
        rb_inner.extend_from_slice(&der_tlv(0x04, &basic));
        let resp_bytes = der_tlv(0xa0, &der_tlv(0x30, &rb_inner));

        let mut outer_inner = der_tlv(0x0a, &[0x00]); // successful
        outer_inner.extend_from_slice(&resp_bytes);
        der_tlv(0x30, &outer_inner)
    }

    #[test]
    fn parses_ocsp_status_der_without_false_byte_collisions() {
        let good = build_ocsp_der(&[0x80, 0x00], &[0xa1, 0x05, 0x82, 0x00, 0xa1]);
        assert_eq!(parse_ocsp_status(&good).as_deref(), Some("successful: good"));

        let revoked = build_ocsp_der(&der_tlv(0xa1, &der_tlv(0x18, b"20261227000000Z")), &[0x80, 0x00, 0x82, 0x00]);
        assert_eq!(parse_ocsp_status(&revoked).as_deref(), Some("successful: revoked"));

        let unknown = build_ocsp_der(&[0x82, 0x00], &[0x80, 0x00, 0xa1, 0xa1]);
        assert_eq!(parse_ocsp_status(&unknown).as_deref(), Some("successful: unknown"));

        // Malformed payload carrying decoy ENUMERATED + 0xa1 + 0x80 0x00 bytes
        let malformed = [0x30, 0x09, 0x0a, 0x01, 0x00, 0x80, 0x00, 0xa1, 0x01, 0x02, 0x03];
        assert_eq!(parse_ocsp_status(&malformed), None);
    }

    #[test]
    fn computes_rsa_2047_bits_p521_oid_and_must_staple_der() {
        let mut mod_2047 = vec![0x7f];
        mod_2047.resize(256, 0xff);
        assert_eq!(rsa_modulus_bits(&mod_2047), 2047);

        let mut mod_2048 = vec![0x00, 0x80];
        mod_2048.resize(257, 0x01);
        assert_eq!(rsa_modulus_bits(&mod_2048), 2048);

        assert_eq!(ec_curve_bits_from_oid("1.2.840.10045.3.1.7"), Some(256));
        assert_eq!(ec_curve_bits_from_oid("1.3.132.0.33"), Some(224));
        assert_eq!(ec_curve_bits_from_oid("1.3.132.0.34"), Some(384));
        assert_eq!(ec_curve_bits_from_oid("1.3.132.0.35"), Some(521));

        assert!(parse_tls_feature_must_staple(&[0x30, 0x03, 0x02, 0x01, 0x05]));
        assert!(!parse_tls_feature_must_staple(&[0x30, 0x05, 0x02, 0x03, 0x01, 0x00, 0x00]));
        assert!(!parse_tls_feature_must_staple(&[0x30, 0x04, 0x02, 0x02, 0x05, 0x00]));

        assert!(describe_sig_alg_oid_str("1.2.840.113549.1.1.2").1);
        assert!(describe_sig_alg_oid_str("1.2.840.113549.1.1.3").1);
        assert!(describe_sig_alg_oid_str("1.3.14.3.2.29").1);
        assert!(describe_sig_alg_oid_str("1.2.840.10040.4.3").1);
    }

    #[test]
    fn loads_custom_ca_bundle_checks_spki_and_bundled_stores() {
        #[cfg(feature = "bundled-ca-stores")]
        {
            let stores = bundled_ca_stores();
            assert!(stores.mozilla.len() > 100);
            assert!(stores.apple.len() > 100);
            assert!(stores.java.len() > 90);
            assert!(stores.linux.len() > 100);
            assert!(stores.microsoft.len() > 400);
            let _ = stores.skipped_roots;
        }

        // Fail fast on missing --add-ca path
        assert!(load_custom_roots(&[PathBuf::from("/nonexistent/testssl_rs_ca.pem")]).is_err());

        // Custom self-signed CA with comment preamble (like Mozilla.pem / Java.pem)
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Corp Internal CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["intranet.corp.test".into()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "intranet.corp.test");
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let tmp_path = std::env::temp_dir().join(format!(
            "testssl_rs_add_ca_{}.pem",
            std::process::id()
        ));
        let pem_with_comment = format!("# Corporate Root CA\n{}\n", encode_pem_cert_for_test(ca_cert.der()));
        fs::write(&tmp_path, pem_with_comment).unwrap();
        let custom_roots = load_custom_roots(std::slice::from_ref(&tmp_path)).unwrap();
        let _ = fs::remove_file(&tmp_path);
        assert_eq!(custom_roots.len(), 1);

        let chain = vec![leaf_cert.der().to_vec(), ca_cert.der().to_vec()];
        let target = ScanTarget::parse("intranet.corp.test:443").unwrap();
        let rep = inspect_cert_chain(&chain, &target, None, false, &custom_roots);
        assert!(rep.trust_verified);
        assert!(rep.store_trust.iter().any(|s| s.store == "Custom (--add-ca)" && s.trusted));

        // spki_sha256 only populated for RSA leaves
        assert_eq!(spki_sha256_for_rsa("ECDSA", &[1, 2, 3]), None);
        let rsa_fp = spki_sha256_for_rsa("RSA", &[1, 2, 3]).unwrap();
        assert_eq!(rsa_fp.len(), 64);
        assert!(rep.certs[0].spki_sha256.is_none());
    }

    fn encode_pem_cert_for_test(der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len() * 4 / 3 + 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                b64.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            } else {
                b64.push('=');
            }
            if chunk.len() > 2 {
                b64.push(TABLE[(n & 0x3f) as usize] as char);
            } else {
                b64.push('=');
            }
        }
        let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
        for i in (0..b64.len()).step_by(64) {
            pem.push_str(&b64[i..(i + 64).min(b64.len())]);
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----");
        pem
    }
}
