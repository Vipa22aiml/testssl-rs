use crate::checks::revocation::RevocationCache;
use crate::events::{ProbeOutcomeKind, ScanEvent, WireDirection, WireFrameEvent, truncate_preview};
use crate::target::{ProxyConfig, ScanTarget, StartTlsError, negotiate_starttls};
use bytes::BytesMut;
use futures::future::BoxFuture;
use futures::stream::{self, StreamExt};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, TrustAnchor};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use thiserror::Error;
use tls_wire::{
    AlertDescription, AlertLevel, ServerFlight, SslV2ServerHello, WireError, parse_server_flight,
    parse_sslv2_server_hello, validate_record_header,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{Semaphore, mpsc};
use tokio::time::timeout;

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("DNS resolution failed for {host}:{port}: {source}")]
    Dns {
        host: String,
        port: u16,
        source: std::io::Error,
    },
    #[error("no socket addresses resolved for {0}")]
    NoAddresses(String),
    #[error("connect timed out after {0:?}")]
    ConnectTimeout(Duration),
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
    #[error("STARTTLS error: {0}")]
    StartTls(#[from] StartTlsError),
    #[error("HTTP CONNECT proxy error: {0}")]
    Proxy(String),
    #[error("TLS wire parse error: {0}")]
    Wire(#[from] WireError),
}

/// Client certificate chain + private key loaded from PEM for mutual TLS (`--client-cert`/`--client-key`).
/// Custom `Debug` deliberately redacts key material.
pub struct MtlsIdentity {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

impl fmt::Debug for MtlsIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MtlsIdentity")
            .field("cert_count", &self.certs.len())
            .field("key", &"<redacted>")
            .finish()
    }
}

impl MtlsIdentity {
    pub fn from_pem_files(cert_path: &Path, key_path: &Path) -> Result<Self, String> {
        let cert_bytes = std::fs::read(cert_path).map_err(|e| {
            format!(
                "failed to read client certificate {}: {e}",
                cert_path.display()
            )
        })?;
        let key_bytes = std::fs::read(key_path)
            .map_err(|e| format!("failed to read client key {}: {e}", key_path.display()))?;

        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| {
                format!(
                    "failed to parse client certificate PEM {}: {e}",
                    cert_path.display()
                )
            })?;
        if certs.is_empty() {
            return Err(format!(
                "client certificate PEM {} contained zero certificates",
                cert_path.display()
            ));
        }

        let key = PrivateKeyDer::from_pem_slice(&key_bytes).map_err(|e| {
            format!(
                "failed to parse client private key PEM {}: {e}",
                key_path.display()
            )
        })?;

        Ok(Self { certs, key })
    }

    pub fn certs(&self) -> Vec<CertificateDer<'static>> {
        self.certs.clone()
    }

    pub fn key(&self) -> PrivateKeyDer<'static> {
        self.key.clone_key()
    }
}

#[derive(Debug, Clone)]
pub struct ProbeConfig {
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub concurrency: usize,
    pub probe_delay: Duration,
    pub proxy: Option<ProxyConfig>,
    pub bugs_mode: bool,
    pub debug_level: u8,
    pub mtls_identity: Option<Arc<MtlsIdentity>>,
    pub openssl_bin: Option<PathBuf>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(4),
            read_timeout: Duration::from_secs(4),
            concurrency: 16,
            probe_delay: Duration::ZERO,
            proxy: None,
            bugs_mode: false,
            debug_level: 0,
            mtls_identity: None,
            openssl_bin: None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProbeOutcome {
    pub flight: ServerFlight,
    pub bytes_received: usize,
    pub rtt_ms: f64,
    pub eof_reached: bool,
    pub timed_out: bool,
    pub truncated: bool,
    pub invalid_record: bool,
    pub read_error: Option<String>,
}

impl ProbeOutcome {
    pub fn accepted(&self) -> bool {
        let Some(sh) = self.flight.server_hello.as_ref() else {
            return false;
        };
        if sh.is_hello_retry_request {
            return false;
        }
        !self
            .flight
            .alerts
            .iter()
            .any(|a| a.level == AlertLevel::Fatal || a.description == AlertDescription::CloseNotify)
    }
}

#[derive(Debug, Clone)]
pub struct Sslv2Outcome {
    pub server_hello: Option<SslV2ServerHello>,
    pub rtt_ms: f64,
    pub eof_reached: bool,
    pub timed_out: bool,
    pub truncated: bool,
    pub rejected_non_sslv2: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct TwoStepOutcome {
    pub first: ProbeOutcome,
    pub second_flight: ServerFlight,
    pub second_raw: Vec<u8>,
    pub second_eof: bool,
    pub second_timed_out: bool,
    pub second_write_failed: bool,
    pub second_write_timed_out: bool,
    pub second_invalid_record: bool,
    pub second_read_error: Option<String>,
    pub second_truncated: bool,
}

pub trait TransportStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> TransportStream for T {}

pub type BoxedTransport = Box<dyn TransportStream>;

/// Abstracts connection establishment so scans run over real TCP sockets, HTTP proxies, or in-memory test duplex streams.
pub trait TransportConnector: Send + Sync {
    fn connect(
        &self,
        addr: SocketAddr,
        connect_timeout: Duration,
    ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>>;

    fn connect_target<'a>(
        &'a self,
        addr: SocketAddr,
        _target: &'a ScanTarget,
        connect_timeout: Duration,
    ) -> BoxFuture<'a, Result<BoxedTransport, ScanError>> {
        self.connect(addr, connect_timeout)
    }
}

#[derive(Debug, Default)]
pub struct TcpConnector {
    pub proxy: Option<ProxyConfig>,
}

impl TcpConnector {
    pub fn new(proxy: Option<ProxyConfig>) -> Self {
        Self { proxy }
    }
}

fn effective_proxy<'a>(
    proxy: Option<&'a ProxyConfig>,
    host: Option<&str>,
    addr: SocketAddr,
) -> Option<&'a ProxyConfig> {
    let px = proxy?;
    if host.is_some_and(ProxyConfig::no_proxy_matches)
        || ProxyConfig::no_proxy_matches(&addr.ip().to_string())
    {
        return None;
    }
    Some(px)
}

impl TransportConnector for TcpConnector {
    fn connect(
        &self,
        addr: SocketAddr,
        connect_timeout: Duration,
    ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
        let proxy = self.proxy.clone();
        Box::pin(async move {
            let active_proxy = effective_proxy(proxy.as_ref(), None, addr);
            connect_tcp_with_proxy(addr, &addr.to_string(), active_proxy, connect_timeout).await
        })
    }

    fn connect_target<'a>(
        &'a self,
        addr: SocketAddr,
        target: &'a ScanTarget,
        connect_timeout: Duration,
    ) -> BoxFuture<'a, Result<BoxedTransport, ScanError>> {
        let proxy = self.proxy.clone();
        let host = target.host.clone();
        let authority = format_authority(&target.host, target.port);
        Box::pin(async move {
            let active_proxy = effective_proxy(proxy.as_ref(), Some(&host), addr);
            connect_tcp_with_proxy(addr, &authority, active_proxy, connect_timeout).await
        })
    }
}

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub(crate) fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let to_copy = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix.clear();
                self.prefix.shrink_to_fit();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

const MAX_PROXY_HEADER_BYTES: usize = 16 * 1024;
const MAX_PROXY_HEADER_LINES: usize = 64;

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, i + 2));
        }
    }
    None
}

async fn connect_tcp_with_proxy(
    addr: SocketAddr,
    target_authority: &str,
    proxy: Option<&ProxyConfig>,
    connect_timeout: Duration,
) -> Result<BoxedTransport, ScanError> {
    let deadline = tokio::time::Instant::now() + connect_timeout;
    let remaining = || deadline.saturating_duration_since(tokio::time::Instant::now());

    let mut stream = if let Some(px) = proxy {
        if target_authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(ScanError::Proxy(format!(
                "invalid CONNECT authority '{target_authority}'"
            )));
        }
        let s = timeout(remaining(), TcpStream::connect((px.host.as_str(), px.port)))
            .await
            .map_err(|_| ScanError::ConnectTimeout(connect_timeout))??;
        let _ = s.set_nodelay(true);
        s
    } else {
        let s = timeout(remaining(), TcpStream::connect(addr))
            .await
            .map_err(|_| ScanError::ConnectTimeout(connect_timeout))??;
        let _ = s.set_nodelay(true);
        return Ok(Box::new(s) as BoxedTransport);
    };

    let req = format!(
        "CONNECT {target_authority} HTTP/1.1\r\nHost: {target_authority}\r\nProxy-Connection: Keep-Alive\r\n\r\n"
    );
    timeout(remaining(), stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| ScanError::ConnectTimeout(connect_timeout))??;

    let leftover = read_proxy_connect_response(&mut stream, deadline, connect_timeout).await?;
    if leftover.is_empty() {
        Ok(Box::new(stream) as BoxedTransport)
    } else {
        Ok(Box::new(PrefixedStream::new(stream, leftover)) as BoxedTransport)
    }
}

async fn read_proxy_connect_response<S>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    connect_timeout: Duration,
) -> Result<Vec<u8>, ScanError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 2048];
    let (hdr_end, sep_end) = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_PROXY_HEADER_BYTES {
            return Err(ScanError::Proxy(
                "HTTP CONNECT response headers exceeded 16 KiB".into(),
            ));
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err(ScanError::ConnectTimeout(connect_timeout));
        }
        let to_read = tmp.len().min(MAX_PROXY_HEADER_BYTES - buf.len());
        let n = timeout(rem, stream.read(&mut tmp[..to_read]))
            .await
            .map_err(|_| ScanError::ConnectTimeout(connect_timeout))??;
        if n == 0 {
            return Err(ScanError::Proxy(
                "proxy closed connection before CONNECT response completed".into(),
            ));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let headers_raw = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = headers_raw.lines();
    let status_line = lines.next().unwrap_or("").trim();
    let mut tokens = status_line.split_ascii_whitespace();
    let version = tokens.next().unwrap_or("");
    let code = tokens.next().unwrap_or("");
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || code != "200" {
        return Err(ScanError::Proxy(status_line.to_string()));
    }
    let header_lines = lines.count();
    if header_lines > MAX_PROXY_HEADER_LINES {
        return Err(ScanError::Proxy(
            "HTTP CONNECT response exceeded 64 header lines".into(),
        ));
    }

    Ok(buf[sep_end..].to_vec())
}

const DEFAULT_READ_BUF_CAP: usize = 4096;
const MAX_SERVER_FLIGHT_BYTES: usize = 256 * 1024;
const MAX_POOLED_BUF_CAP: usize = 64 * 1024;

struct BufferPool {
    bufs: Mutex<Vec<BytesMut>>,
    max_cached: usize,
}

impl BufferPool {
    fn new(max_cached: usize) -> Self {
        Self {
            bufs: Mutex::new(Vec::with_capacity(max_cached)),
            max_cached,
        }
    }

    fn take(&self) -> PooledBuf<'_> {
        let mut buf = self
            .bufs
            .lock()
            .expect("buffer pool mutex not poisoned")
            .pop()
            .unwrap_or_else(|| BytesMut::with_capacity(DEFAULT_READ_BUF_CAP));
        buf.clear();
        PooledBuf { pool: self, buf }
    }
}

struct PooledBuf<'a> {
    pool: &'a BufferPool,
    buf: BytesMut,
}

impl Deref for PooledBuf<'_> {
    type Target = BytesMut;
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl DerefMut for PooledBuf<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

impl Drop for PooledBuf<'_> {
    fn drop(&mut self) {
        if self.buf.capacity() <= MAX_POOLED_BUF_CAP {
            self.buf.clear();
            let mut guard = self.pool.bufs.lock().expect("buffer pool mutex not poisoned");
            if guard.len() < self.pool.max_cached {
                let empty = BytesMut::new();
                let recycled = std::mem::replace(&mut self.buf, empty);
                guard.push(recycled);
            }
        }
    }
}

/// Concurrent async probe engine mirroring testssl.sh's raw socket loop (`tls_sockets`).
pub struct ProbeEngine {
    cfg: ProbeConfig,
    limiter: Arc<Semaphore>,
    connector: Arc<dyn TransportConnector>,
    pool: BufferPool,
    extra_roots: Arc<Vec<TrustAnchor<'static>>>,
    revocation_cache: Arc<RevocationCache>,
    event_tx: Option<mpsc::Sender<ScanEvent>>,
    dropped_events: Arc<AtomicU64>,
}

impl ProbeEngine {
    pub fn new(cfg: ProbeConfig) -> Self {
        let proxy = cfg.proxy.clone();
        Self::with_connector(cfg, Arc::new(TcpConnector::new(proxy)))
    }

    pub fn new_with_extras(
        cfg: ProbeConfig,
        extra_roots: Arc<Vec<TrustAnchor<'static>>>,
        revocation_cache: Arc<RevocationCache>,
    ) -> Self {
        let mut engine = Self::new(cfg);
        engine.extra_roots = extra_roots;
        engine.revocation_cache = revocation_cache;
        engine
    }

    pub fn with_connector(cfg: ProbeConfig, connector: Arc<dyn TransportConnector>) -> Self {
        let permits = cfg.concurrency.max(1);
        Self {
            cfg,
            limiter: Arc::new(Semaphore::new(permits)),
            connector,
            pool: BufferPool::new(permits.saturating_mul(2)),
            extra_roots: Arc::new(Vec::new()),
            revocation_cache: Arc::new(RevocationCache::new()),
            event_tx: None,
            dropped_events: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn with_event_tx(mut self, tx: mpsc::Sender<ScanEvent>) -> Self {
        self.event_tx = Some(tx);
        self
    }

    pub fn with_event_channel(
        mut self,
        tx: Option<mpsc::Sender<ScanEvent>>,
        dropped: Arc<AtomicU64>,
    ) -> Self {
        self.event_tx = tx;
        self.dropped_events = dropped;
        self
    }

    #[inline]
    pub fn has_event_tx(&self) -> bool {
        self.event_tx.is_some()
    }

    #[inline]
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_permits_used(&self) -> usize {
        self.cfg
            .concurrency
            .max(1)
            .saturating_sub(self.limiter.available_permits())
    }

    /// Non-blocking event emission. Drops events on backpressure and increments `dropped_events`;
    /// never awaits or stalls probe tasks.
    #[inline]
    pub(crate) fn emit_event(&self, ev: ScanEvent) {
        if let Some(tx) = &self.event_tx
            && let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(ev)
        {
            self.dropped_events.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn with_extra_roots(mut self, roots: Arc<Vec<TrustAnchor<'static>>>) -> Self {
        self.extra_roots = roots;
        self
    }

    pub fn with_extras(
        mut self,
        extra_roots: Arc<Vec<TrustAnchor<'static>>>,
        revocation_cache: Arc<RevocationCache>,
    ) -> Self {
        self.extra_roots = extra_roots;
        self.revocation_cache = revocation_cache;
        self
    }

    pub fn config(&self) -> &ProbeConfig {
        &self.cfg
    }

    pub fn extra_roots(&self) -> &[TrustAnchor<'static>] {
        &self.extra_roots
    }

    pub fn revocation_cache(&self) -> &Arc<RevocationCache> {
        &self.revocation_cache
    }

    pub async fn resolve(&self, target: &ScanTarget) -> Result<Vec<SocketAddr>, ScanError> {
        if let Some(px) = &self.cfg.proxy {
            // When tunneling through an HTTP proxy, resolve locally if possible or fall back to a placeholder addr
            if let Ok(ip) = target.host.parse() {
                return Ok(vec![SocketAddr::new(ip, target.port)]);
            }
            if let Ok(iter) = lookup_host((target.host.as_str(), target.port)).await {
                let addrs: Vec<SocketAddr> = iter.collect();
                if !addrs.is_empty() {
                    return Ok(addrs);
                }
            }
            // Proxy performs DNS resolution remotely
            let px_addrs: Vec<SocketAddr> = lookup_host((px.host.as_str(), px.port))
                .await
                .map_err(|source| ScanError::Dns {
                    host: px.host.clone(),
                    port: px.port,
                    source,
                })?
                .collect();
            return px_addrs
                .into_iter()
                .take(1)
                .collect::<Vec<_>>()
                .into_iter()
                .next()
                .map(|a| vec![a])
                .ok_or_else(|| ScanError::NoAddresses(format!("{}:{}", px.host, px.port)));
        }

        let addrs: Vec<SocketAddr> = lookup_host((target.host.as_str(), target.port))
            .await
            .map_err(|source| ScanError::Dns {
                host: target.host.clone(),
                port: target.port,
                source,
            })?
            .collect();
        if addrs.is_empty() {
            return Err(ScanError::NoAddresses(format!(
                "{}:{}",
                target.host, target.port
            )));
        }
        Ok(addrs)
    }

    /// Opens a raw TCP connection (via proxy if configured) without running STARTTLS.
    /// Acquires and returns an owned concurrency permit so callers respect `cfg.concurrency`.
    pub async fn open_raw_stream(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
    ) -> Result<(BoxedTransport, tokio::sync::OwnedSemaphorePermit), ScanError> {
        let permit = Arc::clone(&self.limiter)
            .acquire_owned()
            .await
            .expect("semaphore not closed");

        if !self.cfg.probe_delay.is_zero() {
            tokio::time::sleep(self.cfg.probe_delay).await;
        }

        let stream = self
            .connector
            .connect_target(addr, target, self.cfg.connect_timeout)
            .await?;
        Ok((stream, permit))
    }

    /// Opens a TCP connection (via proxy if configured) and executes any STARTTLS preamble.
    /// Acquires a concurrency permit and honors `probe_delay`.
    pub async fn open_stream(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
    ) -> Result<BoxedTransport, ScanError> {
        let _permit = self
            .limiter
            .acquire()
            .await
            .expect("semaphore not closed");

        if !self.cfg.probe_delay.is_zero() {
            tokio::time::sleep(self.cfg.probe_delay).await;
        }

        self.open_stream_unlocked(addr, target).await
    }

    /// Internal helper for callers that already hold a `self.limiter` permit.
    async fn open_stream_unlocked(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
    ) -> Result<BoxedTransport, ScanError> {
        let mut stream = self
            .connector
            .connect_target(addr, target, self.cfg.connect_timeout)
            .await?;

        if target.starttls != crate::target::StartTlsProtocol::None {
            let domain = if matches!(
                target.starttls,
                crate::target::StartTlsProtocol::Xmpp | crate::target::StartTlsProtocol::XmppServer
            ) {
                target
                    .xmpp_host
                    .as_deref()
                    .or(target.sni.as_deref())
                    .unwrap_or("localhost")
            } else {
                target.sni.as_deref().unwrap_or("localhost")
            };
            timeout(
                self.cfg.read_timeout,
                negotiate_starttls(&mut *stream, target.starttls, domain),
            )
            .await
            .map_err(|_| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "STARTTLS preamble timed out",
                ))
            })??;
        }
        Ok(stream)
    }

    pub async fn probe_raw(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
        client_hello: &[u8],
    ) -> Result<ProbeOutcome, ScanError> {
        let _permit = self
            .limiter
            .acquire()
            .await
            .expect("semaphore not closed");

        if !self.cfg.probe_delay.is_zero() {
            tokio::time::sleep(self.cfg.probe_delay).await;
        }

        let compact_buf;
        let payload = if self.cfg.bugs_mode {
            compact_buf = strip_client_hello_optional_extensions(client_hello);
            compact_buf.as_slice()
        } else {
            client_hello
        };

        let ev_ctx = self.has_event_tx().then(|| ProbeEventCtx {
            target: target.host.clone(),
            port: target.port,
            scanned_ip: addr.ip().to_string(),
            label: summarize_client_hello_label(payload),
        });
        if let Some(ctx) = &ev_ctx {
            self.emit_event(ScanEvent::ProbeStarted {
                target: ctx.target.clone(),
                port: ctx.port,
                label: ctx.label.clone(),
            });
        }

        let mut stream = match self.open_stream_unlocked(addr, target).await {
            Ok(s) => s,
            Err(e) => {
                if let Some(ctx) = &ev_ctx {
                    let outcome = if matches!(e, ScanError::ConnectTimeout(_)) {
                        ProbeOutcomeKind::Timeout
                    } else {
                        ProbeOutcomeKind::Error(e.to_string())
                    };
                    self.emit_event(ScanEvent::ProbeFinished {
                        target: ctx.target.clone(),
                        port: ctx.port,
                        label: ctx.label.clone(),
                        rtt_ms: 0.0,
                        bytes_rx: 0,
                        outcome,
                    });
                }
                return Err(e);
            }
        };
        let res = self
            .write_and_read_flight_with_ctx(&mut *stream, payload, ev_ctx.as_ref())
            .await;
        if let Some(ctx) = &ev_ctx {
            match &res {
                Ok(out) => {
                    self.emit_event(ScanEvent::ProbeFinished {
                        target: ctx.target.clone(),
                        port: ctx.port,
                        label: ctx.label.clone(),
                        rtt_ms: out.rtt_ms,
                        bytes_rx: out.bytes_received,
                        outcome: outcome_kind_from_probe(out),
                    });
                }
                Err(e) => {
                    self.emit_event(ScanEvent::ProbeFinished {
                        target: ctx.target.clone(),
                        port: ctx.port,
                        label: ctx.label.clone(),
                        rtt_ms: 0.0,
                        bytes_rx: 0,
                        outcome: ProbeOutcomeKind::Error(e.to_string()),
                    });
                }
            }
        }
        if self.cfg.debug_level >= 2 {
            match &res {
                Ok(out) if out.timed_out => {
                    eprintln!("[debug] probe timeout on {addr} ({} bytes rx)", out.bytes_received);
                }
                Ok(out) if out.invalid_record => {
                    eprintln!("[debug] probe invalid TLS record header on {addr}");
                }
                Ok(out) if self.cfg.debug_level >= 3 => {
                    let sh = out
                        .flight
                        .server_hello
                        .as_ref()
                        .map(|s| format!("ver={:?} cs=0x{:04x}", s.negotiated_version, s.cipher_suite))
                        .unwrap_or_else(|| "none".into());
                    let alerts: Vec<&str> = out
                        .flight
                        .alerts
                        .iter()
                        .map(|a| a.description.label())
                        .collect();
                    eprintln!(
                        "[debug] probe {addr}: sh=({sh}) alerts={alerts:?} rtt={:.1}ms",
                        out.rtt_ms
                    );
                }
                Err(e) => {
                    eprintln!("[debug] probe error on {addr}: {e}");
                }
                _ => {}
            }
        }
        res
    }

    pub async fn probe_stream<S>(
        &self,
        stream: &mut S,
        target: &ScanTarget,
        client_hello: &[u8],
        _started: Instant,
    ) -> Result<ProbeOutcome, ScanError>
    where
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        if target.starttls != crate::target::StartTlsProtocol::None {
            let domain = if matches!(
                target.starttls,
                crate::target::StartTlsProtocol::Xmpp | crate::target::StartTlsProtocol::XmppServer
            ) {
                target
                    .xmpp_host
                    .as_deref()
                    .or(target.sni.as_deref())
                    .unwrap_or("localhost")
            } else {
                target.sni.as_deref().unwrap_or("localhost")
            };
            timeout(
                self.cfg.read_timeout,
                negotiate_starttls(stream, target.starttls, domain),
            )
            .await
            .map_err(|_| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "STARTTLS preamble timed out",
                ))
            })??;
        }

        self.write_and_read_flight(stream, client_hello).await
    }

    async fn write_and_read_flight<S>(
        &self,
        stream: &mut S,
        payload: &[u8],
    ) -> Result<ProbeOutcome, ScanError>
    where
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        self.write_and_read_flight_with_ctx(stream, payload, None)
            .await
    }

    async fn write_and_read_flight_with_ctx<S>(
        &self,
        stream: &mut S,
        payload: &[u8],
        ev_ctx: Option<&ProbeEventCtx>,
    ) -> Result<ProbeOutcome, ScanError>
    where
        S: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        if let Some(ctx) = ev_ctx {
            let (preview, truncated) = truncate_preview(payload);
            let ct = payload.first().copied().unwrap_or(0);
            let rv = if payload.len() >= 3 {
                u16::from_be_bytes([payload[1], payload[2]])
            } else {
                0
            };
            self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
                target: ctx.target.clone(),
                port: ctx.port,
                scanned_ip: ctx.scanned_ip.clone(),
                dir: WireDirection::Tx,
                content_type: ct,
                record_version: rv,
                record_len: payload.len().saturating_sub(5),
                summary: ctx.label.clone(),
                preview,
                truncated,
            }));
        }

        let overall_deadline = tokio::time::Instant::now() + self.cfg.read_timeout;
        let tls_started = Instant::now();

        let write_rem = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
        timeout(write_rem, stream.write_all(payload))
            .await
            .map_err(|_| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "ClientHello write timed out",
                ))
            })??;

        let mut buf = self.pool.take();
        let mut eof_reached = false;
        let mut timed_out = false;
        let mut truncated = false;
        let mut invalid_record = false;
        let mut read_error: Option<String> = None;
        let mut first_byte_rtt_ms: Option<f64> = None;
        let mut latest_flight = ServerFlight::default();
        let mut consumed_bytes = 0usize;
        let mut scanned_end = 0usize;
        let mut rx_emitted = false;

        loop {
            if buf.len() >= MAX_SERVER_FLIGHT_BYTES {
                truncated = true;
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= overall_deadline {
                timed_out = true;
                break;
            }
            let remaining = overall_deadline - now;
            let step_wait = if latest_flight.server_hello.is_some() {
                Duration::from_millis(750).min(remaining)
            } else {
                remaining
            };

            match timeout(step_wait, stream.read_buf(&mut *buf)).await {
                Ok(Ok(0)) => {
                    eof_reached = true;
                    break;
                }
                Ok(Ok(_n)) => {
                    if first_byte_rtt_ms.is_none() {
                        first_byte_rtt_ms = Some(round_ms(tls_started.elapsed()));
                    }
                    let mut newly_complete = false;
                    while buf.len() >= scanned_end + 5 {
                        if !validate_record_header(&buf[scanned_end..]) {
                            invalid_record = true;
                            break;
                        }
                        let rec_len =
                            u16::from_be_bytes([buf[scanned_end + 3], buf[scanned_end + 4]])
                                as usize;
                        if buf.len() >= scanned_end + 5 + rec_len {
                            scanned_end += 5 + rec_len;
                            newly_complete = true;
                        } else {
                            break;
                        }
                    }
                    if newly_complete {
                        match parse_server_flight(&buf) {
                            Ok(fl) => {
                                consumed_bytes = fl.bytes_consumed;
                                let done = fl.is_complete();
                                if !rx_emitted
                                    && let Some(ctx) = ev_ctx
                                    && (fl.server_hello.is_some()
                                        || !fl.alerts.is_empty()
                                        || done)
                                {
                                    rx_emitted = true;
                                    self.emit_rx_frame(ctx, &buf, &fl);
                                }
                                latest_flight = fl;
                                if done {
                                    break;
                                }
                            }
                            Err(e) => {
                                if latest_flight.server_hello.is_none()
                                    && latest_flight.alerts.is_empty()
                                {
                                    return Err(ScanError::Wire(e));
                                }
                                read_error = Some(format!("wire parse error: {e}"));
                                break;
                            }
                        }
                    }
                    if invalid_record {
                        if !rx_emitted
                            && let Some(ctx) = ev_ctx
                            && !buf.is_empty()
                        {
                            let (preview, prev_trunc) = truncate_preview(&buf);
                            self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
                                target: ctx.target.clone(),
                                port: ctx.port,
                                scanned_ip: ctx.scanned_ip.clone(),
                                dir: WireDirection::Rx,
                                content_type: buf[0],
                                record_version: if buf.len() >= 3 {
                                    u16::from_be_bytes([buf[1], buf[2]])
                                } else {
                                    0
                                },
                                record_len: buf.len().saturating_sub(5),
                                summary: "invalid TLS record header".into(),
                                preview,
                                truncated: prev_trunc,
                            }));
                        }
                        break;
                    }
                }
                Ok(Err(e)) => {
                    if buf.is_empty() {
                        return Err(ScanError::Io(e));
                    }
                    read_error = Some(e.to_string());
                    break;
                }
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        }

        if consumed_bytes == 0 && !buf.is_empty() && !invalid_record && read_error.is_none() {
            latest_flight = parse_server_flight(&buf)?;
        }

        let rtt_ms = first_byte_rtt_ms.unwrap_or_else(|| round_ms(tls_started.elapsed()));
        Ok(ProbeOutcome {
            flight: latest_flight,
            bytes_received: buf.len(),
            rtt_ms,
            eof_reached,
            timed_out,
            truncated,
            invalid_record,
            read_error,
        })
    }

    /// Sends an initial ClientHello, reads the ServerFlight, then writes `follow_up` on the same TLS socket.
    pub async fn probe_two_step(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
        client_hello: &[u8],
        follow_up: &[u8],
        follow_up_wait: Duration,
    ) -> Result<TwoStepOutcome, ScanError> {
        let _permit = self
            .limiter
            .acquire()
            .await
            .expect("semaphore not closed");

        if !self.cfg.probe_delay.is_zero() {
            tokio::time::sleep(self.cfg.probe_delay).await;
        }

        let ev_ctx = self.has_event_tx().then(|| ProbeEventCtx {
            target: target.host.clone(),
            port: target.port,
            scanned_ip: addr.ip().to_string(),
            label: format!("two-step:{}", summarize_client_hello_label(client_hello)),
        });
        if let Some(ctx) = &ev_ctx {
            self.emit_event(ScanEvent::ProbeStarted {
                target: ctx.target.clone(),
                port: ctx.port,
                label: ctx.label.clone(),
            });
        }

        let mut stream = self.open_stream_unlocked(addr, target).await?;
        let first = self
            .write_and_read_flight_with_ctx(&mut *stream, client_hello, ev_ctx.as_ref())
            .await?;

        if !first.accepted() {
            if let Some(ctx) = &ev_ctx {
                self.emit_event(ScanEvent::ProbeFinished {
                    target: ctx.target.clone(),
                    port: ctx.port,
                    label: ctx.label.clone(),
                    rtt_ms: first.rtt_ms,
                    bytes_rx: first.bytes_received,
                    outcome: outcome_kind_from_probe(&first),
                });
            }
            return Ok(TwoStepOutcome {
                first,
                second_flight: ServerFlight::default(),
                second_raw: Vec::new(),
                second_eof: false,
                second_timed_out: false,
                second_write_failed: false,
                second_write_timed_out: false,
                second_invalid_record: false,
                second_read_error: None,
                second_truncated: false,
            });
        }

        if let Some(ctx) = &ev_ctx {
            let (preview, prev_trunc) = truncate_preview(follow_up);
            let ct = follow_up.first().copied().unwrap_or(0);
            let rv = if follow_up.len() >= 3 {
                u16::from_be_bytes([follow_up[1], follow_up[2]])
            } else {
                0
            };
            self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
                target: ctx.target.clone(),
                port: ctx.port,
                scanned_ip: ctx.scanned_ip.clone(),
                dir: WireDirection::Tx,
                content_type: ct,
                record_version: rv,
                record_len: follow_up.len().saturating_sub(5),
                summary: format!("follow-up ct=0x{ct:02x} ({}B)", follow_up.len()),
                preview,
                truncated: prev_trunc,
            }));
        }

        match timeout(self.cfg.read_timeout, stream.write_all(follow_up)).await {
            Ok(Ok(())) => {}
            Ok(Err(_io)) => {
                return Ok(TwoStepOutcome {
                    first,
                    second_flight: ServerFlight::default(),
                    second_raw: Vec::new(),
                    second_eof: false,
                    second_timed_out: false,
                    second_write_failed: true,
                    second_write_timed_out: false,
                    second_invalid_record: false,
                    second_read_error: None,
                    second_truncated: false,
                });
            }
            Err(_elapsed) => {
                return Ok(TwoStepOutcome {
                    first,
                    second_flight: ServerFlight::default(),
                    second_raw: Vec::new(),
                    second_eof: false,
                    second_timed_out: false,
                    second_write_failed: false,
                    second_write_timed_out: true,
                    second_invalid_record: false,
                    second_read_error: None,
                    second_truncated: false,
                });
            }
        }

        let mut raw = self.pool.take();
        let mut second_eof = false;
        let mut second_timed_out = false;
        let mut second_invalid_record = false;
        let mut second_read_error: Option<String> = None;
        let mut second_truncated = false;
        let mut second_flight = ServerFlight::default();
        let mut scanned_end = 0usize;

        let deadline = tokio::time::Instant::now() + follow_up_wait;
        loop {
            if raw.len() >= MAX_SERVER_FLIGHT_BYTES {
                second_truncated = true;
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                second_timed_out = true;
                break;
            }
            let step = if !raw.is_empty() {
                Duration::from_millis(300).min(deadline - now)
            } else {
                deadline - now
            };
            match timeout(step, stream.read_buf(&mut *raw)).await {
                Ok(Ok(0)) => {
                    second_eof = true;
                    break;
                }
                Ok(Ok(_n)) => {
                    let mut newly_complete = false;
                    while raw.len() >= scanned_end + 5 {
                        if !validate_record_header(&raw[scanned_end..]) {
                            second_invalid_record = true;
                            break;
                        }
                        let rec_len =
                            u16::from_be_bytes([raw[scanned_end + 3], raw[scanned_end + 4]])
                                as usize;
                        if raw.len() >= scanned_end + 5 + rec_len {
                            scanned_end += 5 + rec_len;
                            newly_complete = true;
                        } else {
                            break;
                        }
                    }
                    if newly_complete {
                        match parse_server_flight(&raw) {
                            Ok(fl) => {
                                let done = !fl.alerts.is_empty()
                                    || fl.server_hello.is_some()
                                    || fl.received_heartbeat_response
                                    || fl.received_ccs;
                                second_flight = fl;
                                if done {
                                    break;
                                }
                            }
                            Err(e) => {
                                second_read_error = Some(format!("wire parse error: {e}"));
                                break;
                            }
                        }
                    }
                    if second_invalid_record {
                        break;
                    }
                }
                Ok(Err(e)) => {
                    second_read_error = Some(e.to_string());
                    break;
                }
                Err(_) => {
                    second_timed_out = true;
                    break;
                }
            }
        }

        if let Some(ctx) = &ev_ctx {
            if !raw.is_empty() {
                self.emit_rx_frame(ctx, &raw, &second_flight);
            }
            let outcome = if second_timed_out {
                ProbeOutcomeKind::Timeout
            } else if second_invalid_record {
                ProbeOutcomeKind::InvalidRecord
            } else if let Some(err) = &second_read_error {
                ProbeOutcomeKind::Error(err.clone())
            } else if let Some(alert) = second_flight.alerts.first() {
                ProbeOutcomeKind::Rejected {
                    alert: Some(alert.description.label().to_string()),
                }
            } else {
                ProbeOutcomeKind::Accepted {
                    version: second_flight
                        .server_hello
                        .as_ref()
                        .and_then(|s| s.negotiated_version),
                    cipher: second_flight.server_hello.as_ref().map(|s| s.cipher_suite),
                    group: second_flight
                        .server_hello
                        .as_ref()
                        .and_then(|s| s.selected_key_share_group),
                }
            };
            self.emit_event(ScanEvent::ProbeFinished {
                target: ctx.target.clone(),
                port: ctx.port,
                label: ctx.label.clone(),
                rtt_ms: first.rtt_ms,
                bytes_rx: first.bytes_received + raw.len(),
                outcome,
            });
        }

        Ok(TwoStepOutcome {
            first,
            second_flight,
            second_raw: raw.to_vec(),
            second_eof,
            second_timed_out,
            second_write_failed: false,
            second_write_timed_out: false,
            second_invalid_record,
            second_read_error,
            second_truncated,
        })
    }

    /// Probes a target with a raw SSLv2 CLIENT-HELLO and classifies every response or failure path.
    pub async fn probe_sslv2(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
        sslv2_hello: &[u8],
    ) -> Result<Sslv2Outcome, ScanError> {
        let _permit = self
            .limiter
            .acquire()
            .await
            .expect("semaphore not closed");

        if !self.cfg.probe_delay.is_zero() {
            tokio::time::sleep(self.cfg.probe_delay).await;
        }

        let ev_ctx = self.has_event_tx().then(|| ProbeEventCtx {
            target: target.host.clone(),
            port: target.port,
            scanned_ip: addr.ip().to_string(),
            label: "proto:SSLv2".into(),
        });
        if let Some(ctx) = &ev_ctx {
            self.emit_event(ScanEvent::ProbeStarted {
                target: ctx.target.clone(),
                port: ctx.port,
                label: ctx.label.clone(),
            });
        }

        let mut stream = self.open_stream_unlocked(addr, target).await?;
        if let Some(ctx) = &ev_ctx {
            let (preview, prev_trunc) = truncate_preview(sslv2_hello);
            self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
                target: ctx.target.clone(),
                port: ctx.port,
                scanned_ip: ctx.scanned_ip.clone(),
                dir: WireDirection::Tx,
                content_type: sslv2_hello.first().copied().unwrap_or(0),
                record_version: 0x0002,
                record_len: sslv2_hello.len().saturating_sub(2),
                summary: "SSLv2 CLIENT-HELLO".into(),
                preview,
                truncated: prev_trunc,
            }));
        }
        let overall_deadline = tokio::time::Instant::now() + self.cfg.read_timeout;
        let tls_started = Instant::now();

        let write_rem = overall_deadline.saturating_duration_since(tokio::time::Instant::now());
        timeout(write_rem, stream.write_all(sslv2_hello))
            .await
            .map_err(|_| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "SSLv2 ClientHello write timed out",
                ))
            })??;

        let mut buf = self.pool.take();
        let mut first_byte_rtt_ms: Option<f64> = None;
        let mut server_hello = None;
        let mut eof_reached = false;
        let mut timed_out = false;
        let mut truncated = false;
        let mut rejected_non_sslv2 = false;
        let mut error = None;

        loop {
            if buf.len() >= MAX_SERVER_FLIGHT_BYTES {
                truncated = true;
                error = Some("SSLv2 response exceeded 256 KiB".to_string());
                break;
            }
            let now = tokio::time::Instant::now();
            if now >= overall_deadline {
                timed_out = true;
                error = Some("SSLv2 read timed out".to_string());
                break;
            }
            match timeout(overall_deadline - now, stream.read_buf(&mut *buf)).await {
                Ok(Ok(0)) => {
                    eof_reached = true;
                    break;
                }
                Ok(Ok(_n)) => {
                    if first_byte_rtt_ms.is_none() {
                        first_byte_rtt_ms = Some(round_ms(tls_started.elapsed()));
                    }
                    match parse_sslv2_server_hello(&buf) {
                        Ok(Some(sh)) => {
                            server_hello = Some(sh);
                            break;
                        }
                        Ok(None) => continue,
                        Err(_) => {
                            rejected_non_sslv2 = true;
                            break;
                        }
                    }
                }
                Ok(Err(e)) => {
                    error = Some(e.to_string());
                    break;
                }
                Err(_) => {
                    timed_out = true;
                    error = Some("SSLv2 read timed out".to_string());
                    break;
                }
            }
        }
        let rtt_ms = first_byte_rtt_ms.unwrap_or_else(|| round_ms(tls_started.elapsed()));
        if let Some(ctx) = &ev_ctx {
            if !buf.is_empty() {
                let (preview, prev_trunc) = truncate_preview(&buf);
                let summary = if server_hello.is_some() {
                    "SSLv2 SERVER-HELLO"
                } else if rejected_non_sslv2 {
                    "non-SSLv2 reply"
                } else {
                    "SSLv2 raw response"
                };
                self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
                    target: ctx.target.clone(),
                    port: ctx.port,
                    scanned_ip: ctx.scanned_ip.clone(),
                    dir: WireDirection::Rx,
                    content_type: buf[0],
                    record_version: if server_hello.is_some() { 0x0002 } else { 0 },
                    record_len: buf.len(),
                    summary: summary.into(),
                    preview,
                    truncated: prev_trunc,
                }));
            }
            let outcome = if server_hello.is_some() {
                ProbeOutcomeKind::Accepted {
                    version: Some(tls_wire::TlsVersion::SslV2),
                    cipher: None,
                    group: None,
                }
            } else if timed_out {
                ProbeOutcomeKind::Timeout
            } else if let Some(err) = &error {
                ProbeOutcomeKind::Error(err.clone())
            } else {
                ProbeOutcomeKind::Rejected {
                    alert: rejected_non_sslv2.then(|| "non_sslv2".into()),
                }
            };
            self.emit_event(ScanEvent::ProbeFinished {
                target: ctx.target.clone(),
                port: ctx.port,
                label: ctx.label.clone(),
                rtt_ms,
                bytes_rx: buf.len(),
                outcome,
            });
        }
        Ok(Sslv2Outcome {
            server_hello,
            rtt_ms,
            eof_reached,
            timed_out,
            truncated,
            rejected_non_sslv2,
            error,
        })
    }

    /// Runs a batch of named probes concurrently, bounded by `cfg.concurrency`.
    pub async fn probe_batch<K>(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
        probes: Vec<(K, Vec<u8>)>,
    ) -> Vec<(K, Result<ProbeOutcome, ScanError>)>
    where
        K: Send + 'static,
    {
        let concurrency = self.cfg.concurrency.max(1);
        stream::iter(probes.into_iter().map(|(key, payload)| async move {
            let res = self.probe_raw(addr, target, &payload).await;
            (key, res)
        }))
        .buffer_unordered(concurrency)
        .collect()
        .await
    }

    /// Lazily constructs each `ClientHello` inside the bounded concurrency window instead of pre-allocating all payloads.
    pub async fn probe_batch_iter<K, I, F>(
        &self,
        addr: SocketAddr,
        target: &ScanTarget,
        items: I,
        build_payload: F,
    ) -> Vec<(K, Result<ProbeOutcome, ScanError>)>
    where
        K: Send + 'static,
        I: IntoIterator<Item = K>,
        F: Fn(&K) -> Result<Vec<u8>, WireError> + Sync,
    {
        let concurrency = self.cfg.concurrency.max(1);
        let build_ref = &build_payload;
        stream::iter(items.into_iter().map(|key| async move {
            let res = match build_ref(&key) {
                Ok(payload) => self.probe_raw(addr, target, &payload).await,
                Err(e) => Err(ScanError::Wire(e)),
            };
            (key, res)
        }))
        .buffer_unordered(concurrency)
        .collect()
        .await
    }
}

fn round_ms(d: Duration) -> f64 {
    (d.as_secs_f64() * 100_000.0).round() / 100.0
}

struct ProbeEventCtx {
    target: String,
    port: u16,
    scanned_ip: String,
    label: String,
}

impl ProbeEngine {
    fn emit_rx_frame(&self, ctx: &ProbeEventCtx, buf: &[u8], fl: &ServerFlight) {
        let (preview, truncated) = truncate_preview(buf);
        let content_type = buf.first().copied().unwrap_or(0);
        let record_version = if buf.len() >= 3 {
            u16::from_be_bytes([buf[1], buf[2]])
        } else {
            0
        };
        let record_len = if buf.len() >= 5 {
            u16::from_be_bytes([buf[3], buf[4]]) as usize
        } else {
            buf.len()
        };
        let summary = if let Some(sh) = &fl.server_hello {
            let ver = sh
                .negotiated_version
                .map(|v| v.label())
                .unwrap_or("unknown");
            if sh.is_hello_retry_request {
                format!("HelloRetryRequest {ver} cs=0x{:04x}", sh.cipher_suite)
            } else {
                format!("ServerHello {ver} cs=0x{:04x}", sh.cipher_suite)
            }
        } else if let Some(alert) = fl.alerts.first() {
            format!("Alert {:?}:{}", alert.level, alert.description.label())
        } else if fl.received_heartbeat_response {
            "HeartbeatResponse".into()
        } else {
            format!("{} record(s) ({}B)", fl.records_parsed, buf.len())
        };
        self.emit_event(ScanEvent::WireFrame(WireFrameEvent {
            target: ctx.target.clone(),
            port: ctx.port,
            scanned_ip: ctx.scanned_ip.clone(),
            dir: WireDirection::Rx,
            content_type,
            record_version,
            record_len,
            summary,
            preview,
            truncated,
        }));
    }
}

fn outcome_kind_from_probe(out: &ProbeOutcome) -> ProbeOutcomeKind {
    if let Some(sh) = &out.flight.server_hello
        && (out.accepted() || sh.is_hello_retry_request)
    {
        return ProbeOutcomeKind::Accepted {
            version: sh.negotiated_version,
            cipher: Some(sh.cipher_suite),
            group: sh.selected_key_share_group,
        };
    }
    if out.timed_out {
        ProbeOutcomeKind::Timeout
    } else if out.invalid_record {
        ProbeOutcomeKind::InvalidRecord
    } else if let Some(err) = &out.read_error {
        ProbeOutcomeKind::Error(err.clone())
    } else {
        ProbeOutcomeKind::Rejected {
            alert: out
                .flight
                .alerts
                .first()
                .map(|a| a.description.label().to_string()),
        }
    }
}

fn summarize_client_hello_label(payload: &[u8]) -> String {
    if payload.len() >= 11 && payload[0] == 0x16 && payload[5] == 0x01 {
        let ver = u16::from_be_bytes([payload[9], payload[10]]);
        let vstr = match ver {
            0x0300 => "SSLv3",
            0x0301 => "TLSv1.0",
            0x0302 => "TLSv1.1",
            0x0303 => "TLSv1.2+",
            _ => "TLS",
        };
        let mut suites = 0usize;
        if payload.len() >= 44 {
            let sid_len = payload[43] as usize;
            let cs_pos = 44 + sid_len;
            if cs_pos + 2 <= payload.len() {
                suites = (u16::from_be_bytes([payload[cs_pos], payload[cs_pos + 1]]) as usize) / 2;
            }
        }
        format!("ClientHello {vstr} ({suites} suites)")
    } else if let Some(&ct) = payload.first() {
        format!("raw ct=0x{ct:02x} ({}B)", payload.len())
    } else {
        "empty".into()
    }
}

/// Removes optional modern extensions (EMS 0x0017, ETM 0x0016, SCT 0x0012, status_request 0x0005)
/// from a raw TLS ClientHello record for `--bugs` middlebox compatibility.
fn strip_client_hello_optional_extensions(rec: &[u8]) -> Vec<u8> {
    if rec.len() < 44 || rec[0] != 0x16 || rec[5] != 0x01 {
        return rec.to_vec();
    }
    let rec_len = u16::from_be_bytes([rec[3], rec[4]]) as usize;
    let rec_end = (5 + rec_len).min(rec.len());
    let hs_len = ((rec[6] as usize) << 16) | ((rec[7] as usize) << 8) | (rec[8] as usize);
    let hs_end = (9 + hs_len).min(rec_end);
    let mut pos = 43; // 5 rec + 4 hs + 2 ver + 32 random
    if pos >= hs_end {
        return rec.to_vec();
    }
    let sid_len = rec[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > hs_end {
        return rec.to_vec();
    }
    let cs_len = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= hs_end {
        return rec.to_vec();
    }
    let comp_len = rec[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > hs_end {
        return rec.to_vec();
    }
    let ext_len_pos = pos;
    let ext_total = u16::from_be_bytes([rec[pos], rec[pos + 1]]) as usize;
    let ext_start = pos + 2;
    let ext_end = (ext_start + ext_total).min(hs_end);

    let mut filtered = Vec::with_capacity(ext_total);
    let mut p = ext_start;
    let mut removed = false;
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([rec[p], rec[p + 1]]);
        let elen = u16::from_be_bytes([rec[p + 2], rec[p + 3]]) as usize;
        if p + 4 + elen > ext_end {
            return rec.to_vec();
        }
        if matches!(etype, 0x0005 | 0x0012 | 0x0016 | 0x0017) {
            removed = true;
        } else {
            filtered.extend_from_slice(&rec[p..p + 4 + elen]);
        }
        p += 4 + elen;
    }
    if !removed {
        return rec.to_vec();
    }

    let mut out = Vec::with_capacity(ext_len_pos + 2 + filtered.len());
    out.extend_from_slice(&rec[..ext_len_pos]);
    out.extend_from_slice(&(filtered.len() as u16).to_be_bytes());
    out.extend_from_slice(&filtered);
    let new_hs_len = out.len() - 9;
    let new_rec_len = out.len() - 5;
    out[3..5].copy_from_slice(&(new_rec_len as u16).to_be_bytes());
    out[6] = ((new_hs_len >> 16) & 0xff) as u8;
    out[7] = ((new_hs_len >> 8) & 0xff) as u8;
    out[8] = (new_hs_len & 0xff) as u8;
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[test]
    fn buffer_pool_reuses_recycled_bytesmut_without_growing_unbounded() {
        let pool = BufferPool::new(2);
        {
            let mut b1 = pool.take();
            b1.extend_from_slice(&[0xaa; 128]);
        }
        {
            let mut b2 = pool.take();
            assert!(b2.is_empty());
            assert!(b2.capacity() >= 4096);
            b2.extend_from_slice(&[0xbb; 64]);
        }
        assert_eq!(pool.bufs.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn enforces_max_server_flight_bytes_cap() {
        struct FloodConnector;
        impl TransportConnector for FloodConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
                    tokio::spawn(async move {
                        let mut req = [0u8; 512];
                        let _ = server_io.read(&mut req).await;
                        // Stream 320 KiB of valid-header TLS handshake records (single unfinished handshake msg)
                        let mut hdr = vec![0x16, 0x03, 0x03, 0x40, 0x00];
                        hdr.resize(16384 + 5, 0x11);
                        for _ in 0..20 {
                            if server_io.write_all(&hdr).await.is_err() {
                                break;
                            }
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine = ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(FloodConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("flood.internal:443").unwrap();
        let outcome = engine
            .probe_raw(addr, &target, &[0x16, 0x03, 0x01, 0x00, 0x01, 0x00])
            .await
            .unwrap();
        assert!(outcome.truncated);
        assert!(outcome.bytes_received >= MAX_SERVER_FLIGHT_BYTES);
        assert!(outcome.bytes_received <= MAX_SERVER_FLIGHT_BYTES + 65536);
    }

    #[tokio::test]
    async fn proxy_connect_preserves_coalesced_banner_bytes() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let px_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = sock.read(&mut req).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n\r\n220 mail.test ESMTP\r\n")
                .await;
        });

        let px = ProxyConfig {
            host: px_addr.ip().to_string(),
            port: px_addr.port(),
        };
        let mut stream = connect_tcp_with_proxy(
            px_addr,
            "mail.test:25",
            Some(&px),
            Duration::from_secs(2),
        )
        .await
        .expect("proxy connect succeeds");

        let mut banner = [0u8; 19];
        stream.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, b"220 mail.test ESMTP");

        // Reject bogus status containing " 200 " inside error phrase
        let mut mock_bad = &b"HTTP/1.1 403 Error 200 blocked\r\n\r\n"[..];
        let err = read_proxy_connect_response(
            &mut mock_bad,
            tokio::time::Instant::now() + Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .expect_err("must reject 403 containing 200");
        assert!(err.to_string().contains("403"));
    }

    #[tokio::test]
    async fn probe_two_step_reports_write_failure_distinct_from_eof() {
        struct DropAfterFirstFlight;
        impl TransportConnector for DropAfterFirstFlight {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let mut req = [0u8; 256];
                        let _ = server_io.read(&mut req).await;
                        // Minimal TLS 1.2 ServerHello + ServerHelloDone
                        let mut sh = vec![0x03, 0x03];
                        sh.extend_from_slice(&[0x11; 32]);
                        sh.push(0);
                        sh.extend_from_slice(&[0xc0, 0x2f, 0x00]);
                        let mut hs = vec![0x02, 0x00, 0x00, sh.len() as u8];
                        hs.extend_from_slice(&sh);
                        let mut wire = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
                        wire.extend_from_slice(&hs);
                        wire.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
                        let _ = server_io.write_all(&wire).await;
                        // Close immediately so follow_up write hits BrokenPipe
                        drop(server_io);
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine = ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(DropAfterFirstFlight));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("drop.internal:443").unwrap();
        let out = engine
            .probe_two_step(
                addr,
                &target,
                &[0x16, 0x03, 0x01, 0x00, 0x01, 0x00],
                &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                Duration::from_millis(500),
            )
            .await
            .unwrap();
        assert!(out.first.accepted());
        assert!(out.second_write_failed);
        assert!(!out.second_write_timed_out);
        assert!(!out.second_eof);
    }

    fn sslv2_engine(read_timeout_ms: u64, connector: Arc<dyn TransportConnector>) -> ProbeEngine {
        ProbeEngine::with_connector(
            ProbeConfig {
                connect_timeout: Duration::from_millis(500),
                read_timeout: Duration::from_millis(read_timeout_ms),
                ..ProbeConfig::default()
            },
            connector,
        )
    }

    fn make_err_stream(kind: io::ErrorKind, msg: &'static str, partial: Vec<u8>) -> BoxedTransport {
        struct PartialErrStream {
            prefix: Vec<u8>,
            pos: usize,
            kind: io::ErrorKind,
            msg: &'static str,
        }
        impl AsyncRead for PartialErrStream {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.pos < self.prefix.len() {
                    let avail = &self.prefix[self.pos..];
                    let n = avail.len().min(buf.remaining());
                    buf.put_slice(&avail[..n]);
                    self.pos += n;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(io::Error::new(self.kind, self.msg)))
            }
        }
        impl AsyncWrite for PartialErrStream {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }
        Box::new(PartialErrStream {
            prefix: partial,
            pos: 0,
            kind,
            msg,
        })
    }

    #[tokio::test]
    async fn probe_sslv2_classifies_timeout_eof_rejection_reset_and_accept() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("sslv2.internal:443").unwrap();
        let hello = tls_wire::build_sslv2_client_hello(&[]).unwrap();

        // 1. Blackhole timeout
        struct Blackhole;
        impl TransportConnector for Blackhole {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (c, s) = tokio::io::duplex(1024);
                    tokio::spawn(async move {
                        let _keep = s;
                        tokio::time::sleep(Duration::from_millis(500)).await;
                    });
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let out = sslv2_engine(120, Arc::new(Blackhole))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(out.timed_out);
        assert!(out.server_hello.is_none());
        assert!(!out.eof_reached);
        assert!(!out.rejected_non_sslv2);
        assert_eq!(out.error.as_deref(), Some("SSLv2 read timed out"));

        // 2. Clean EOF
        struct CleanEof;
        impl TransportConnector for CleanEof {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (c, mut s) = tokio::io::duplex(1024);
                    tokio::spawn(async move {
                        let mut req = [0u8; 256];
                        let _ = s.read(&mut req).await;
                    });
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let out = sslv2_engine(300, Arc::new(CleanEof))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(out.eof_reached);
        assert!(!out.timed_out);
        assert!(!out.rejected_non_sslv2);
        assert!(out.error.is_none());

        // 3. TLS Alert rejection
        struct FixedReply(&'static [u8]);
        impl TransportConnector for FixedReply {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let bytes = self.0;
                Box::pin(async move {
                    let (c, mut s) = tokio::io::duplex(1024);
                    tokio::spawn(async move {
                        let mut req = [0u8; 256];
                        let _ = s.read(&mut req).await;
                        let _ = s.write_all(bytes).await;
                    });
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let out = sslv2_engine(300, Arc::new(FixedReply(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(out.rejected_non_sslv2);
        assert!(!out.timed_out);
        assert!(!out.eof_reached);
        assert!(out.error.is_none());

        // 4. Plaintext HTTP rejection
        let out = sslv2_engine(300, Arc::new(FixedReply(b"HTTP/1.1 400 Bad Request\r\n\r\n")))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(out.rejected_non_sslv2);
        assert!(!out.timed_out);
        assert!(out.error.is_none());

        // 5. TCP reset / read error
        struct ResetConnector;
        impl TransportConnector for ResetConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    Ok(make_err_stream(io::ErrorKind::ConnectionReset, "peer reset", Vec::new()))
                })
            }
        }
        let out = sslv2_engine(300, Arc::new(ResetConnector))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(!out.timed_out);
        assert!(!out.eof_reached);
        assert!(!out.rejected_non_sslv2);
        assert!(out.error.as_deref().is_some_and(|s| s.contains("peer reset")));

        // 6. Valid SSLv2 ServerHello
        const VALID_SSLV2_SH: &[u8] = &[
            0x80, 0x18, 0x04, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x06, 0x00, 0x04, 0x30,
            0x82, 0x01, 0x01, 0x00, 0x80, 0x07, 0x00, 0xc0, 0xaa, 0xbb, 0xcc, 0xdd,
        ];
        let out = sslv2_engine(300, Arc::new(FixedReply(VALID_SSLV2_SH)))
            .probe_sslv2(addr, &target, &hello)
            .await
            .unwrap();
        assert!(out.server_hello.is_some());
        assert!(!out.timed_out);
        assert!(!out.rejected_non_sslv2);
        assert!(out.error.is_none());
    }

    #[tokio::test]
    async fn probe_raw_and_two_step_preserve_read_errors_and_invalid_headers() {
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("err.internal:443").unwrap();

        // Partial TLS 1.2 ServerHello followed by ConnectionReset
        struct PartialReset;
        impl TransportConnector for PartialReset {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let mut sh = vec![0x03, 0x03];
                sh.extend_from_slice(&[0x11; 32]);
                sh.push(0);
                sh.extend_from_slice(&[0xc0, 0x2f, 0x00]);
                let mut wire = vec![0x16, 0x03, 0x03, 0x00, (sh.len() + 4) as u8, 0x02, 0x00, 0x00, sh.len() as u8];
                wire.extend_from_slice(&sh);
                Box::pin(async move {
                    Ok(make_err_stream(io::ErrorKind::ConnectionReset, "reset mid-flight", wire))
                })
            }
        }
        let out = sslv2_engine(300, Arc::new(PartialReset))
            .probe_raw(addr, &target, &[0x16, 0x03, 0x01, 0x00, 0x01, 0x00])
            .await
            .unwrap();
        assert!(out.flight.server_hello.is_some());
        assert!(!out.eof_reached);
        assert!(!out.timed_out);
        assert!(out.read_error.as_deref().is_some_and(|s| s.contains("reset mid-flight")));

        // Two-step read error after accepted first flight must set second_read_error, NOT second_eof
        struct TwoStepReset;
        impl TransportConnector for TwoStepReset {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let mut sh = vec![0x03, 0x03];
                sh.extend_from_slice(&[0x22; 32]);
                sh.push(0);
                sh.extend_from_slice(&[0xc0, 0x2f, 0x00]);
                let mut wire = vec![0x16, 0x03, 0x03, 0x00, (sh.len() + 4) as u8, 0x02, 0x00, 0x00, sh.len() as u8];
                wire.extend_from_slice(&sh);
                wire.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
                Box::pin(async move {
                    Ok(make_err_stream(io::ErrorKind::ConnectionReset, "reset on follow-up", wire))
                })
            }
        }
        let out2 = sslv2_engine(300, Arc::new(TwoStepReset))
            .probe_two_step(
                addr,
                &target,
                &[0x16, 0x03, 0x01, 0x00, 0x01, 0x00],
                &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01],
                Duration::from_millis(300),
            )
            .await
            .unwrap();
        assert!(out2.first.accepted());
        assert!(!out2.second_eof);
        assert!(!out2.second_timed_out);
        assert!(
            out2.second_read_error
                .as_deref()
                .is_some_and(|s| s.contains("reset on follow-up"))
        );

        // Plaintext HTTP reply sets invalid_record
        struct PlainHttp;
        impl TransportConnector for PlainHttp {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (c, mut s) = tokio::io::duplex(1024);
                    tokio::spawn(async move {
                        let mut req = [0u8; 256];
                        let _ = s.read(&mut req).await;
                        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                    });
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let out3 = sslv2_engine(300, Arc::new(PlainHttp))
            .probe_raw(addr, &target, &[0x16, 0x03, 0x01, 0x00, 0x01, 0x00])
            .await
            .unwrap();
        assert!(out3.invalid_record);
        assert!(!out3.timed_out);
    }

    fn encode_pem(label: &str, der: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
            let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
            let n = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((n >> 18) & 63) as usize] as char);
            b64.push(TABLE[((n >> 12) & 63) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 63) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(n & 63) as usize] as char
            } else {
                '='
            });
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    #[test]
    fn mtls_identity_debug_redacts_key_material() {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["client.internal".into()]).unwrap();
        let cert = params.self_signed(&kp).unwrap();
        let dir = std::env::temp_dir().join(format!("testssl-mtls-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, encode_pem("CERTIFICATE", cert.der().as_ref())).unwrap();
        std::fs::write(&key_path, encode_pem("PRIVATE KEY", &kp.serialize_der())).unwrap();

        let id = MtlsIdentity::from_pem_files(&cert_path, &key_path).expect("loads valid mTLS PEM");
        let dbg = format!("{id:?}");
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("PRIVATE KEY"));
        assert_eq!(id.certs().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn effective_proxy_respects_no_proxy_for_ipv4_ipv6_and_hostname() {
        let px = ProxyConfig {
            host: "127.0.0.1".into(),
            port: 8888,
        };
        let v4: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let v6: SocketAddr = "[::1]:443".parse().unwrap();
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();

        // Save/restore NO_PROXY only within this single test
        let prev = std::env::var("NO_PROXY").ok();
        let prev_lo = std::env::var("no_proxy").ok();
        unsafe {
            std::env::set_var("NO_PROXY", "127.0.0.1, [::1], .internal");
            std::env::remove_var("no_proxy");
        }
        assert!(effective_proxy(Some(&px), None, v4).is_none());
        assert!(effective_proxy(Some(&px), None, v6).is_none());
        assert!(effective_proxy(Some(&px), Some("api.internal"), pub_addr).is_none());
        assert!(effective_proxy(Some(&px), Some("example.com"), pub_addr).is_some());
        unsafe {
            match prev {
                Some(v) => std::env::set_var("NO_PROXY", v),
                None => std::env::remove_var("NO_PROXY"),
            }
            match prev_lo {
                Some(v) => std::env::set_var("no_proxy", v),
                None => std::env::remove_var("no_proxy"),
            }
        }
    }

    #[tokio::test]
    async fn event_tx_emits_wire_frames_and_drops_on_backpressure_without_blocking() {
        // 1. Bounded channel capacity=1 drops excess events and increments dropped_events without awaiting
        let (tx_full, mut rx_full) = mpsc::channel(1);
        let engine_full = ProbeEngine::new(ProbeConfig::default()).with_event_tx(tx_full);
        for i in 0..5usize {
            engine_full.emit_event(ScanEvent::TargetStarted {
                target: "drop.internal".into(),
                port: 443,
                index: i,
                total: 5,
            });
        }
        assert_eq!(engine_full.dropped_events(), 4);
        assert!(rx_full.try_recv().is_ok());

        // 2. Loopback probe_raw emits ProbeStarted, WireFrame(Tx), WireFrame(Rx), ProbeFinished
        struct EchoHello;
        impl TransportConnector for EchoHello {
            fn connect(
                &self,
                _addr: SocketAddr,
                _t: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (c, mut s) = tokio::io::duplex(2048);
                    tokio::spawn(async move {
                        let mut req = [0u8; 256];
                        let _ = s.read(&mut req).await;
                        let mut sh = vec![0x03, 0x03];
                        sh.extend_from_slice(&[0x11; 32]);
                        sh.push(0);
                        sh.extend_from_slice(&[0xc0, 0x2f, 0x00]);
                        let mut wire = vec![
                            0x16,
                            0x03,
                            0x03,
                            0x00,
                            (sh.len() + 4) as u8,
                            0x02,
                            0x00,
                            0x00,
                            sh.len() as u8,
                        ];
                        wire.extend_from_slice(&sh);
                        wire.extend_from_slice(&[
                            0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00,
                        ]);
                        let _ = s.write_all(&wire).await;
                    });
                    Ok(Box::new(c) as BoxedTransport)
                })
            }
        }
        let (tx, mut rx) = mpsc::channel(32);
        let eng = ProbeEngine::with_connector(ProbeConfig::default(), Arc::new(EchoHello))
            .with_event_tx(tx);
        let ch = tls_wire::ClientHelloBuilder::for_protocol(tls_wire::TlsVersion::Tls12)
            .build_record()
            .unwrap();
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("ev.internal:443").unwrap();
        let out = eng.probe_raw(addr, &target, &ch).await.unwrap();
        assert!(out.accepted());

        let mut saw_start = false;
        let mut saw_tx = false;
        let mut saw_rx = false;
        let mut saw_finish = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                ScanEvent::ProbeStarted { .. } => saw_start = true,
                ScanEvent::WireFrame(w) if w.dir == WireDirection::Tx => {
                    assert!(w.preview.len() <= crate::events::MAX_WIRE_PREVIEW_BYTES);
                    saw_tx = true;
                }
                ScanEvent::WireFrame(w) if w.dir == WireDirection::Rx => {
                    assert!(w.summary.contains("ServerHello"));
                    saw_rx = true;
                }
                ScanEvent::ProbeFinished {
                    outcome: ProbeOutcomeKind::Accepted { cipher: Some(0xc02f), .. },
                    ..
                } => saw_finish = true,
                _ => {}
            }
        }
        assert!(saw_start && saw_tx && saw_rx && saw_finish);
    }
}
