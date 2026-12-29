use crate::checks::ciphers::AcceptedCipher;
use crate::checks::protocols::ProtocolsReport;
use crate::engine::{ProbeEngine, ScanError};
use crate::target::ScanTarget;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{
    ClientSessionMemoryCache, ClientSessionStore, Resumption, Tls12Resumption,
};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error as RustlsError, HandshakeKind, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tls_wire::{
    AlertDescription, AlertLevel, CIPHER_SUITES, ClientHelloBuilder, DowngradeSentinel, TlsVersion,
    lookup_cipher,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PerProtocolOrder {
    pub protocol: TlsVersion,
    pub server_enforced: bool,
    pub preferred_cipher: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerDefaultsReport {
    pub alpn_protocols: Vec<String>,
    pub downgrade_sentinel: Option<DowngradeSentinel>,
    pub renegotiation_info_supported: bool,
    pub extended_master_secret: bool,
    pub encrypt_then_mac: bool,
    pub sct_tls_extension: bool,
    pub ocsp_stapling_supported: bool,
    pub session_ticket_supported: bool,
    pub session_id_resumption_supported: Option<bool>,
    #[serde(default)]
    pub session_ticket_resumption_supported: Option<bool>,
    #[serde(default)]
    pub npn_supported: bool,
    #[serde(default)]
    pub grease_tolerated: Option<bool>,
    #[serde(default)]
    pub cert_compression_probe: Option<String>,
    pub server_extensions: Vec<u16>,
    pub cipher_order_per_protocol: Vec<PerProtocolOrder>,
}

#[derive(Debug)]
struct NoVerifyCertDefaults {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for NoVerifyCertDefaults {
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

fn defaults_ring_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            #[allow(deprecated)]
            Arc::new(rustls::crypto::ring::default_provider())
        })
        .clone()
}

#[derive(Debug)]
struct ObservingSessionStore {
    inner: Arc<ClientSessionMemoryCache>,
    saw_tls12_session: AtomicBool,
    saw_tls13_ticket: AtomicBool,
}

impl ObservingSessionStore {
    fn new() -> Self {
        Self {
            inner: ClientSessionMemoryCache::new(8).into(),
            saw_tls12_session: AtomicBool::new(false),
            saw_tls13_ticket: AtomicBool::new(false),
        }
    }
}

impl ClientSessionStore for ObservingSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: rustls::NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.saw_tls12_session.store(true, Ordering::Relaxed);
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.saw_tls13_ticket.store(true, Ordering::Relaxed);
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        self.inner.take_tls13_ticket(server_name)
    }
}

pub async fn run_server_defaults_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    protocols: &ProtocolsReport,
    accepted_ciphers: &[AcceptedCipher],
) -> Result<ServerDefaultsReport, ScanError> {
    let offered_versions: Vec<TlsVersion> = protocols
        .protocols
        .iter()
        .filter(|p| p.offered && p.version != TlsVersion::SslV2)
        .map(|p| p.version)
        .collect();

    let best_ver = offered_versions
        .iter()
        .copied()
        .max()
        .unwrap_or(TlsVersion::Tls12);

    let tls12_or_lower = offered_versions
        .iter()
        .copied()
        .filter(|&v| v <= TlsVersion::Tls12)
        .max();

    // Rich defaults probe on TLS <= 1.2 (captures EMS, ETM, OCSP stapling, SessionTicket, RenegInfo, SCT)
    let mut renegotiation_info_supported = false;
    let mut extended_master_secret = false;
    let mut encrypt_then_mac = false;
    let mut sct_tls_extension = false;
    let mut ocsp_stapling_supported = protocols.wire_ocsp_der.is_some();
    let mut session_ticket_supported = false;
    let mut npn_supported = false;
    let mut grease_tolerated: Option<bool> = None;
    let mut cert_compression_probe: Option<String> = None;
    let mut server_extensions = Vec::new();
    let bugs_mode = engine.config().bugs_mode;
    let sni_for = |ver: TlsVersion| -> Option<&str> {
        if ver >= TlsVersion::Tls10 {
            target.sni.as_deref()
        } else {
            None
        }
    };

    if let Some(ver12) = tls12_or_lower {
        let mut builder = ClientHelloBuilder::for_protocol(ver12);
        if ver12 >= TlsVersion::Tls10 {
            builder = builder
                .maybe_sni(sni_for(ver12))
                .renegotiation_info(true)
                .session_ticket(Some(Vec::new()));
            if !bugs_mode {
                builder = builder
                    .extended_master_secret(true)
                    .encrypt_then_mac(true)
                    .status_request(true)
                    .signed_cert_timestamp(true);
            }
        }
        let ch = builder.build_record()?;

        if let Ok(outcome) = engine.probe_raw(addr, target, &ch).await
            && outcome.accepted()
            && let Some(sh) = &outcome.flight.server_hello
            && sh.negotiated_version == Some(ver12)
        {
            renegotiation_info_supported = sh.renegotiation_info_present;
            extended_master_secret = sh.extended_master_secret;
            encrypt_then_mac = sh.encrypt_then_mac;
            sct_tls_extension = sh.sct_ext_present;
            ocsp_stapling_supported |=
                sh.ocsp_stapling_ext || outcome.flight.ocsp_response_der.is_some();
            session_ticket_supported =
                sh.session_ticket_ext_present || outcome.flight.new_session_ticket_received;
            server_extensions = sh.extension_ids.clone();
        }
        // RFC 7366 §3 forbids echoing encrypt_then_mac with AEAD suites; retry with CBC-only suites if needed.
        if !bugs_mode && !encrypt_then_mac && ver12 >= TlsVersion::Tls10 {
            let cbc_ids: Vec<u16> = CIPHER_SUITES
                .iter()
                .filter(|s| {
                    s.is_cbc
                        && accepted_ciphers
                            .iter()
                            .any(|a| a.protocol == ver12 && a.iana_name == s.iana_name)
                })
                .map(|s| s.id)
                .collect();
            if !cbc_ids.is_empty() {
                let etm_ch = ClientHelloBuilder::for_cipher_probe(ver12, cbc_ids)
                    .maybe_sni(sni_for(ver12))
                    .encrypt_then_mac(true)
                    .build_record()?;
                if let Ok(etm_out) = engine.probe_raw(addr, target, &etm_ch).await
                    && etm_out.accepted()
                    && let Some(sh) = &etm_out.flight.server_hello
                    && sh.negotiated_version == Some(ver12)
                {
                    encrypt_then_mac = sh.encrypt_then_mac;
                }
            }
        }
        // Separate 1-socket NPN (0x3374) probe on highest TLS <= 1.2 so unknown-ext rejections never mask EMS/ETM.
        if !bugs_mode && ver12 >= TlsVersion::Tls10 {
            let npn_ch = ClientHelloBuilder::for_protocol(ver12)
                .maybe_sni(sni_for(ver12))
                .npn(true)
                .build_record()?;
            if let Ok(npn_out) = engine.probe_raw(addr, target, &npn_ch).await
                && npn_out.accepted()
                && let Some(sh) = &npn_out.flight.server_hello
                && sh.negotiated_version == Some(ver12)
            {
                npn_supported = sh.npn_offered;
            }
        }
    } else if best_ver == TlsVersion::Tls13 {
        // RFC 8446 §4.2 forbids status_request and signed_cert_timestamp in TLS 1.3 ServerHello
        // (they live inside the encrypted Certificate message), so do not expect them here.
        let ch = ClientHelloBuilder::for_protocol(TlsVersion::Tls13)
            .maybe_sni(target.sni.as_deref())
            .build_record()?;
        if let Ok(outcome) = engine.probe_raw(addr, target, &ch).await
            && outcome.accepted()
            && let Some(sh) = &outcome.flight.server_hello
            && sh.negotiated_version == Some(TlsVersion::Tls13)
        {
            server_extensions = sh.extension_ids.clone();
        }
    }

    // Separate 1-socket RFC 8701 GREASE tolerance probe on highest offered TLS version.
    if !bugs_mode && !offered_versions.is_empty() {
        let grease_ch = ClientHelloBuilder::for_protocol(best_ver)
            .maybe_sni(sni_for(best_ver))
            .grease(true)
            .build_record()?;
        if let Ok(out) = engine.probe_raw(addr, target, &grease_ch).await {
            if out.accepted()
                && out
                    .flight
                    .server_hello
                    .as_ref()
                    .and_then(|sh| sh.negotiated_version)
                    == Some(best_ver)
            {
                grease_tolerated = Some(true);
            } else if out.flight.alerts.iter().any(|a| {
                a.level == AlertLevel::Fatal
                    && matches!(
                        a.description,
                        AlertDescription::IllegalParameter
                            | AlertDescription::DecodeError
                            | AlertDescription::UnsupportedExtension
                            | AlertDescription::HandshakeFailure
                    )
            }) {
                grease_tolerated = Some(false);
            }
        }
    }

    // RFC 8879 certificate compression (0x001b): TLS 1.3 CompressedCertificate (0x19) is encrypted.
    if !offered_versions.is_empty() {
        if offered_versions.contains(&TlsVersion::Tls13) {
            cert_compression_probe = Some(
                "inconclusive (TLS 1.3 CompressedCertificate is encrypted; requires TLS 1.3 decrypt/codec support)".into(),
            );
        } else if !bugs_mode && let Some(ver12) = tls12_or_lower {
            let cc_ch = ClientHelloBuilder::for_protocol(ver12)
                .maybe_sni(sni_for(ver12))
                .compress_certificate(vec![0x0002, 0x0001, 0x0003])
                .build_record()?;
            if let Ok(out) = engine.probe_raw(addr, target, &cc_ch).await
                && out.accepted()
                && let Some(sh) = &out.flight.server_hello
            {
                cert_compression_probe = match sh.cert_compression_alg {
                    Some(0x0001) => Some("zlib (0x0001)".into()),
                    Some(0x0002) => Some("brotli (0x0002)".into()),
                    Some(0x0003) => Some("zstd (0x0003)".into()),
                    Some(other) => Some(format!("0x{other:04x}")),
                    None => Some("not echoed on TLS <= 1.2 (RFC 8879 targets TLS 1.3)".into()),
                };
            }
        }
    }

    // Pure-Rust rustls 0.23 TLS 1.2 Session ID and TLS 1.3/1.2 Ticket resumption checks (zero OpenSSL deps).
    let session_id_resumption_supported = if offered_versions.contains(&TlsVersion::Tls12) {
        probe_tls12_session_id_resumption(engine, addr, target).await
    } else {
        None
    };
    let session_ticket_resumption_supported = if offered_versions.contains(&TlsVersion::Tls13) {
        probe_ticket_resumption(engine, addr, target, true).await
    } else if offered_versions.contains(&TlsVersion::Tls12) {
        probe_ticket_resumption(engine, addr, target, false).await
    } else {
        None
    };

    // Per-protocol server cipher order test
    let mut cipher_order_per_protocol = Vec::new();
    for ver in offered_versions.into_iter().rev() {
        let ids: Vec<u16> = CIPHER_SUITES
            .iter()
            .filter(|s| {
                accepted_ciphers
                    .iter()
                    .any(|a| a.protocol == ver && a.iana_name == s.iana_name)
            })
            .map(|s| s.id)
            .collect();
        if ids.len() < 2 {
            continue;
        }
        let a = ids[0];
        let b = ids[1];
        let ch_ab = ClientHelloBuilder::for_cipher_probe(ver, vec![a, b])
            .maybe_sni(sni_for(ver))
            .build_record()?;
        let ch_ba = ClientHelloBuilder::for_cipher_probe(ver, vec![b, a])
            .maybe_sni(sni_for(ver))
            .build_record()?;

        let (res_ab, res_ba) = tokio::join!(
            engine.probe_raw(addr, target, &ch_ab),
            engine.probe_raw(addr, target, &ch_ba)
        );
        if let (Ok(out_ab), Ok(out_ba)) = (res_ab, res_ba)
            && out_ab.accepted()
            && out_ba.accepted()
            && let (Some(sh_ab), Some(sh_ba)) =
                (out_ab.flight.server_hello, out_ba.flight.server_hello)
            && sh_ab.negotiated_version == Some(ver)
            && sh_ba.negotiated_version == Some(ver)
        {
            let enforced = sh_ab.cipher_suite == sh_ba.cipher_suite;
            let preferred_cipher = if enforced {
                lookup_cipher(sh_ab.cipher_suite)
                    .map(|c| c.iana_name.to_string())
                    .or_else(|| Some(format!("0x{:04x}", sh_ab.cipher_suite)))
            } else {
                None
            };
            cipher_order_per_protocol.push(PerProtocolOrder {
                protocol: ver,
                server_enforced: enforced,
                preferred_cipher,
            });
        }
    }

    Ok(ServerDefaultsReport {
        alpn_protocols: protocols.alpn_negotiated.clone(),
        downgrade_sentinel: protocols.downgrade_sentinel,
        renegotiation_info_supported,
        extended_master_secret,
        encrypt_then_mac,
        sct_tls_extension,
        ocsp_stapling_supported,
        session_ticket_supported,
        session_id_resumption_supported,
        session_ticket_resumption_supported,
        npn_supported,
        grease_tolerated,
        cert_compression_probe,
        server_extensions,
        cipher_order_per_protocol,
    })
}

fn build_resumption_config(
    engine: &ProbeEngine,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    store: Arc<ObservingSessionStore>,
    tls12_mode: Tls12Resumption,
) -> Option<Arc<ClientConfig>> {
    let provider = defaults_ring_provider();
    let verifier = Arc::new(NoVerifyCertDefaults {
        provider: provider.clone(),
    });
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .ok()?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let mut cfg = if let Some(ref mtls) = engine.config().mtls_identity {
        builder
            .with_client_auth_cert(mtls.certs(), mtls.key())
            .ok()?
    } else {
        builder.with_no_client_auth()
    };
    cfg.resumption = Resumption::store(store).tls12_resumption(tls12_mode);
    Some(Arc::new(cfg))
}

const TLS12_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
const TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];

async fn probe_tls12_session_id_resumption(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
) -> Option<bool> {
    let store = Arc::new(ObservingSessionStore::new());
    let cfg = build_resumption_config(
        engine,
        TLS12_ONLY,
        Arc::clone(&store),
        Tls12Resumption::SessionIdOnly,
    )?;
    let name_str = target.sni.as_deref().unwrap_or(target.host.as_str());
    let sname1 = ServerName::try_from(name_str.to_string()).ok()?;
    let sname2 = ServerName::try_from(name_str.to_string()).ok()?;
    let connector = TlsConnector::from(cfg);

    let s1 = engine.open_stream(addr, target).await.ok()?;
    let mut t1 = timeout(engine.config().read_timeout, connector.connect(sname1, s1))
        .await
        .ok()?
        .ok()?;
    let _ = t1.shutdown().await;
    if !store.saw_tls12_session.load(Ordering::Relaxed) {
        return Some(false);
    }

    let s2 = engine.open_stream(addr, target).await.ok()?;
    let mut t2 = timeout(engine.config().read_timeout, connector.connect(sname2, s2))
        .await
        .ok()?
        .ok()?;
    let kind = t2.get_ref().1.handshake_kind();
    let _ = t2.shutdown().await;
    match kind {
        Some(HandshakeKind::Resumed) => Some(true),
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => Some(false),
        None => None,
    }
}

async fn probe_ticket_resumption(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    tls13: bool,
) -> Option<bool> {
    let store = Arc::new(ObservingSessionStore::new());
    let versions = if tls13 { TLS13_ONLY } else { TLS12_ONLY };
    let cfg = build_resumption_config(
        engine,
        versions,
        Arc::clone(&store),
        Tls12Resumption::SessionIdOrTickets,
    )?;
    let name_str = target.sni.as_deref().unwrap_or(target.host.as_str());
    let sname1 = ServerName::try_from(name_str.to_string()).ok()?;
    let sname2 = ServerName::try_from(name_str.to_string()).ok()?;
    let connector = TlsConnector::from(cfg);

    let s1 = engine.open_stream(addr, target).await.ok()?;
    let mut t1 = timeout(engine.config().read_timeout, connector.connect(sname1, s1))
        .await
        .ok()?
        .ok()?;
    if tls13 {
        // TLS 1.3 delivers NewSessionTicket post-Finished; briefly poll for incoming post-handshake records.
        let mut buf = [0u8; 512];
        let _ = timeout(Duration::from_millis(200), t1.read(&mut buf)).await;
    }
    let _ = t1.shutdown().await;

    let saw = if tls13 {
        store.saw_tls13_ticket.load(Ordering::Relaxed)
    } else {
        store.saw_tls12_session.load(Ordering::Relaxed)
    };
    if !saw {
        return Some(false);
    }

    let s2 = engine.open_stream(addr, target).await.ok()?;
    let mut t2 = timeout(engine.config().read_timeout, connector.connect(sname2, s2))
        .await
        .ok()?
        .ok()?;
    let kind = t2.get_ref().1.handshake_kind();
    let _ = t2.shutdown().await;
    match kind {
        Some(HandshakeKind::Resumed) => Some(true),
        Some(HandshakeKind::Full | HandshakeKind::FullWithHelloRetryRequest) => Some(false),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checks::protocols::ProtocolResult;
    use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
    use futures::future::BoxFuture;
    use rcgen::{CertificateParams, DnType, KeyPair};
    use rustls::ServerConfig;
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn probes_npn_grease_cert_compression_and_pure_rust_tls12_tls13_resumption() {
        struct MixedDefaultsConnector {
            acceptor: TlsAcceptor,
        }
        impl TransportConnector for MixedDefaultsConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let acceptor = self.acceptor.clone();
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        let mut peek = [0u8; 4096];
                        let Ok(n) = server_io.read(&mut peek).await else { return };
                        if n == 0 {
                            return;
                        }
                        // Real rustls handshakes include key_share or ECDHE suites for TLS 1.2/1.3 resumption;
                        // detect our synthetic raw NPN/GREASE probes by the fixed "TESTSSL-RS" random prefix.
                        let is_raw_probe = peek[..n].windows(10).any(|w| w == b"TESTSSL-RS");
                        if !is_raw_probe {
                            let prefixed = crate::engine::PrefixedStream::new(server_io, peek[..n].to_vec());
                            if let Ok(mut tls) = acceptor.accept(prefixed).await {
                                let mut buf = [0u8; 256];
                                let _ = timeout(Duration::from_millis(250), tls.read(&mut buf)).await;
                                let _ = tls.shutdown().await;
                            }
                            return;
                        }
                        let has_npn = peek[..n].windows(4).any(|w| w == [0x33, 0x74, 0x00, 0x00]);
                        let is_tls13 = peek[..n].windows(4).any(|w| w == [0x00, 0x2b, 0x00, 0x03]);
                        let has_grease = peek[..n].windows(2).any(|w| w == [0x0a, 0x0a]);
                        if has_grease {
                            // Simulate fatal illegal_parameter alert to verify false GREASE tolerance detection
                            let _ = server_io.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 47]).await;
                            return;
                        }
                        let mut exts = Vec::new();
                        if is_tls13 {
                            exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
                        } else if has_npn {
                            exts.extend_from_slice(&[0x33, 0x74, 0x00, 0x00]);
                        }
                        let mut sh = vec![0x03, 0x03];
                        sh.extend_from_slice(&[0x22; 32]);
                        sh.push(0);
                        sh.extend_from_slice(if is_tls13 { &[0x13, 0x01, 0x00] } else { &[0xc0, 0x2f, 0x00] });
                        sh.extend_from_slice(&(exts.len() as u16).to_be_bytes());
                        sh.extend_from_slice(&exts);
                        let mut hs = vec![0x02, 0x00, 0x00, sh.len() as u8];
                        hs.extend_from_slice(&sh);
                        let mut rec = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
                        rec.extend_from_slice(&hs);
                        if !is_tls13 {
                            rec.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
                        } else {
                            rec.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5]);
                        }
                        let _ = server_io.write_all(&rec).await;
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let mut params = CertificateParams::new(vec!["defaults.internal".to_string()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, "defaults.internal");
        let kp = KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let mut srv_cfg = ServerConfig::builder_with_provider(defaults_ring_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
            )
            .unwrap();
        srv_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(16);
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(MixedDefaultsConnector {
                acceptor: TlsAcceptor::from(Arc::new(srv_cfg)),
            }),
        );
        let protos = ProtocolsReport {
            protocols: vec![
                ProtocolResult {
                    version: TlsVersion::Tls12,
                    offered: true,
                    negotiated_cipher: Some("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into()),
                    alert: None,
                    rtt_ms: Some(1.0),
                    timed_out: false,
                    probe_error: None,
                },
                ProtocolResult {
                    version: TlsVersion::Tls13,
                    offered: true,
                    negotiated_cipher: Some("TLS_AES_128_GCM_SHA256".into()),
                    alert: None,
                    rtt_ms: Some(1.0),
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
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("defaults.internal:443").unwrap();
        let rep = run_server_defaults_check(&engine, addr, &target, &protos, &[])
            .await
            .unwrap();
        assert!(rep.npn_supported);
        assert_eq!(rep.grease_tolerated, Some(false));
        assert!(rep.cert_compression_probe.as_deref().unwrap().contains("inconclusive"));
        assert_eq!(rep.session_id_resumption_supported, Some(true));
        assert_eq!(rep.session_ticket_resumption_supported, Some(true));
    }
}
