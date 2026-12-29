use crate::checks::certs::{parse_ocsp_status, read_der_tlv};
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{Mutex, OnceCell};
use tokio::time::{Instant, timeout};
use tokio_rustls::TlsConnector;
use webpki::{CertRevocationList, OwnedCertRevocationList};
use x509_parser::prelude::X509Certificate;
use x509_parser::prelude::FromDer;

const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_REDIRECTS: usize = 3;
const MAX_CRL_BYTES: usize = 10 * 1024 * 1024; // 10 MiB
const MAX_OCSP_BYTES: usize = 64 * 1024; // 64 KiB
const MAX_HEADER_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, Default)]
pub struct RevocationCheckResult {
    pub live_ocsp_status: Option<String>,
    pub live_crl_status: Option<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone)]
enum CachedEntry {
    Bytes(Vec<u8>),
    Error(String),
}

/// Shared fleet-wide revocation download cache with per-URL async in-flight deduplication.
#[derive(Debug, Default)]
pub struct RevocationCache {
    entries: Mutex<HashMap<String, Arc<OnceCell<CachedEntry>>>>,
}

impl RevocationCache {
    pub fn new() -> Self {
        Self::default()
    }

    async fn get_or_fetch<F, Fut>(&self, key: String, fetch: F) -> Result<Vec<u8>, String>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<Vec<u8>, String>>,
    {
        let cell = {
            let mut guard = self.entries.lock().await;
            Arc::clone(guard.entry(key).or_insert_with(|| Arc::new(OnceCell::new())))
        };
        let entry = cell
            .get_or_init(|| async move {
                match fetch().await {
                    Ok(bytes) => CachedEntry::Bytes(bytes),
                    Err(err) => CachedEntry::Error(err),
                }
            })
            .await;
        match entry {
            CachedEntry::Bytes(b) => Ok(b.clone()),
            CachedEntry::Error(e) => Err(e.clone()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedUrl {
    is_https: bool,
    host: String,
    port: u16,
    path_and_query: String,
}

impl ParsedUrl {
    fn host_header(&self) -> String {
        let host = match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
            _ => self.host.clone(),
        };
        let default_port = if self.is_https { 443 } else { 80 };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (64..=127).contains(&oct[1]);
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || is_cgnat
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || is_ula || is_link_local
        }
    }
}

fn parse_and_validate_url(raw: &str, block_private: bool) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed
            .bytes()
            .any(|b| b == b'\r' || b == b'\n' || b < 0x20 || b == 0x7f || b.is_ascii_whitespace())
    {
        return Err("invalid URL characters".into());
    }
    let lower = trimmed.to_ascii_lowercase();
    let (is_https, rest) = if let Some(s) = lower.strip_prefix("http://") {
        (false, &trimmed[trimmed.len() - s.len()..])
    } else if let Some(s) = lower.strip_prefix("https://") {
        (true, &trimmed[trimmed.len() - s.len()..])
    } else {
        return Err("unsupported URL scheme (only http:// and https:// allowed)".into());
    };

    let no_frag = rest.split('#').next().unwrap_or(rest);
    let (authority, path_and_query) = match no_frag.find('/') {
        Some(idx) => (&no_frag[..idx], no_frag[idx..].to_string()),
        None => (no_frag, "/".to_string()),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("invalid URL authority".into());
    }

    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ip6, tail)) = after_bracket.split_once(']') else {
            return Err("unclosed IPv6 literal in URL".into());
        };
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid URL port".to_string())?
        } else {
            return Err("unexpected suffix after IPv6 literal in URL".into());
        };
        (ip6.to_string(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| "invalid URL port".to_string())?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err("empty URL host".into());
    }
    if block_private {
        if host.eq_ignore_ascii_case("localhost") || host.to_ascii_lowercase().ends_with(".localhost")
        {
            return Err("blocked loopback URL host".into());
        }
        if let Ok(ip) = host.parse::<IpAddr>()
            && is_blocked_ip(ip)
        {
            return Err(format!("blocked private/loopback IP {ip}"));
        }
    }
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> String {
    let loc = location.trim();
    let lower = loc.to_ascii_lowercase();
    if lower.starts_with("http://") || lower.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with("//") {
        let scheme = if base.is_https { "https:" } else { "http:" };
        format!("{scheme}{loc}")
    } else if loc.starts_with('/') {
        let scheme = if base.is_https { "https" } else { "http" };
        format!("{scheme}://{}{loc}", base.host_header())
    } else {
        let scheme = if base.is_https { "https" } else { "http" };
        format!("{scheme}://{}/{loc}", base.host_header())
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn decode_chunked_body(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let rel_end = raw[pos..]
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "incomplete chunked size line".to_string())?;
        let line = std::str::from_utf8(&raw[pos..pos + rel_end])
            .map_err(|_| "invalid chunked size encoding".to_string())?;
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("invalid chunk size '{size_hex}'"))?;
        pos += rel_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > max_bytes {
            return Err(format!("response exceeded {max_bytes}-byte limit"));
        }
        if pos.saturating_add(size + 2) > raw.len() {
            return Err("truncated chunked response body".into());
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size + 2;
    }
}

async fn http_exchange_once<S>(
    stream: &mut S,
    url: &ParsedUrl,
    accept: &str,
    post_body: Option<&[u8]>,
    content_type: Option<&str>,
    max_bytes: usize,
    deadline: Instant,
) -> Result<(u16, Option<String>, Vec<u8>), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let host_hdr = url.host_header();
    let req = if let Some(body) = post_body {
        let ct = content_type.unwrap_or("application/octet-stream");
        let mut head = format!(
            "POST {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: testssl-rs/0.1\r\nAccept: {accept}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            url.path_and_query,
            body.len()
        )
        .into_bytes();
        head.extend_from_slice(body);
        head
    } else {
        format!(
            "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: testssl-rs/0.1\r\nAccept: {accept}\r\nConnection: close\r\n\r\n",
            url.path_and_query
        )
        .into_bytes()
    };

    let rem = deadline.saturating_duration_since(Instant::now());
    timeout(rem, stream.write_all(&req))
        .await
        .map_err(|_| "write timed out".to_string())?
        .map_err(|e| format!("write error: {e}"))?;

    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<usize> = None;
    let mut is_chunked = false;
    let mut status_code = 0u16;
    let mut location: Option<String> = None;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err("read timed out".into());
        }
        let n = timeout(deadline - now, stream.read(&mut tmp))
            .await
            .map_err(|_| "read timed out".to_string())?
            .map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);

        if header_end.is_none() {
            if let Some(pos) = find_crlf_crlf(&raw) {
                header_end = Some(pos + 4);
                let hdr_text = String::from_utf8_lossy(&raw[..pos]);
                let mut lines = hdr_text.lines();
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let proto = parts.next().unwrap_or("");
                if !proto.starts_with("HTTP/") {
                    return Err("invalid HTTP response status line".into());
                }
                status_code = parts
                    .next()
                    .and_then(|c| c.parse::<u16>().ok())
                    .ok_or_else(|| "invalid HTTP status code".to_string())?;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_ascii_lowercase();
                        let val = v.trim();
                        if key == "content-length" {
                            if let Ok(len) = val.parse::<usize>() {
                                if len > max_bytes {
                                    return Err(format!(
                                        "Content-Length {len} exceeds {max_bytes}-byte limit"
                                    ));
                                }
                                content_length = Some(len);
                            }
                        } else if key == "transfer-encoding"
                            && val.to_ascii_lowercase().contains("chunked")
                        {
                            is_chunked = true;
                        } else if key == "location" {
                            location = Some(val.to_string());
                        }
                    }
                }
            } else if raw.len() > MAX_HEADER_BYTES {
                return Err("HTTP response headers exceeded 32 KiB limit".into());
            }
        }

        if let Some(body_start) = header_end {
            let body_len = raw.len().saturating_sub(body_start);
            if body_len > max_bytes.saturating_add(if is_chunked { 64 * 1024 } else { 0 }) {
                return Err(format!("response exceeded {max_bytes}-byte limit"));
            }
            if let Some(cl) = content_length
                && body_len >= cl
            {
                break;
            }
        }
    }

    let body_start = header_end.ok_or_else(|| "incomplete HTTP headers".to_string())?;
    let body_slice = &raw[body_start..];
    let body = if is_chunked {
        decode_chunked_body(body_slice, max_bytes)?
    } else if let Some(cl) = content_length {
        if body_slice.len() < cl {
            return Err("truncated HTTP response body".into());
        }
        body_slice[..cl].to_vec()
    } else {
        if body_slice.len() > max_bytes {
            return Err(format!("response exceeded {max_bytes}-byte limit"));
        }
        body_slice.to_vec()
    };

    Ok((status_code, location, body))
}

async fn fetch_http_bytes(
    initial_url: &str,
    accept: &str,
    post_body: Option<&[u8]>,
    content_type: Option<&str>,
    max_bytes: usize,
    block_private: bool,
) -> Result<Vec<u8>, String> {
    let mut current_url = initial_url.to_string();
    let mut current_post = post_body;

    for hop in 0..=MAX_REDIRECTS {
        let parsed = parse_and_validate_url(&current_url, block_private)?;
        let deadline = Instant::now() + FETCH_TIMEOUT;
        let rem = || deadline.saturating_duration_since(Instant::now());

        let addrs: Vec<std::net::SocketAddr> =
            timeout(rem(), lookup_host((parsed.host.as_str(), parsed.port)))
                .await
                .map_err(|_| "DNS lookup timed out".to_string())?
                .map_err(|e| format!("DNS lookup failed: {e}"))?
                .collect();
        if addrs.is_empty() {
            return Err("no addresses resolved".into());
        }
        if block_private {
            for addr in &addrs {
                if is_blocked_ip(addr.ip()) {
                    return Err(format!("blocked private/loopback resolved IP {}", addr.ip()));
                }
            }
        }

        let target_addr = addrs[0];
        let tcp = timeout(rem(), TcpStream::connect(target_addr))
            .await
            .map_err(|_| "connect timed out".to_string())?
            .map_err(|e| format!("connect failed: {e}"))?;

        let (status, location, body) = if parsed.is_https {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let cfg = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let server_name = ServerName::try_from(parsed.host.clone())
                .map_err(|e| format!("invalid TLS hostname: {e}"))?;
            let connector = TlsConnector::from(Arc::new(cfg));
            let mut tls = timeout(rem(), connector.connect(server_name, tcp))
                .await
                .map_err(|_| "TLS handshake timed out".to_string())?
                .map_err(|e| format!("TLS handshake failed: {e}"))?;
            let res = http_exchange_once(
                &mut tls,
                &parsed,
                accept,
                current_post,
                content_type,
                max_bytes,
                deadline,
            )
            .await?;
            let _ = tls.shutdown().await;
            res
        } else {
            let mut tcp = tcp;
            let res = http_exchange_once(
                &mut tcp,
                &parsed,
                accept,
                current_post,
                content_type,
                max_bytes,
                deadline,
            )
            .await?;
            let _ = tcp.shutdown().await;
            res
        };

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if hop == MAX_REDIRECTS {
                return Err("too many redirects".into());
            }
            let loc = location.ok_or_else(|| "redirect missing Location header".to_string())?;
            current_url = resolve_redirect(&parsed, &loc);
            if status == 303 {
                current_post = None;
            }
            continue;
        }
        if !(200..300).contains(&status) {
            return Err(format!("HTTP {status}"));
        }
        return Ok(body);
    }
    Err("too many redirects".into())
}

fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xff {
        out.push(0x81);
        out.push(val.len() as u8);
    } else if val.len() <= 0xffff {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xff) as u8);
    } else {
        out.push(0x83);
        out.push((val.len() >> 16) as u8);
        out.push(((val.len() >> 8) & 0xff) as u8);
        out.push((val.len() & 0xff) as u8);
    }
    out.extend_from_slice(val);
    out
}

/// Builds a minimal RFC 6960 DER `OCSPRequest` using SHA-1 CertID.
pub(crate) fn build_ocsp_request_der(leaf_der: &[u8], issuer_der: &[u8]) -> Result<Vec<u8>, String> {
    let (_, leaf) = X509Certificate::from_der(leaf_der)
        .map_err(|_| "failed to parse leaf DER for OCSP request".to_string())?;
    let (_, issuer) = X509Certificate::from_der(issuer_der)
        .map_err(|_| "failed to parse issuer DER for OCSP request".to_string())?;

    let issuer_name_hash = Sha1::digest(issuer.subject().as_raw());
    let issuer_key_hash = Sha1::digest(issuer.public_key().subject_public_key.data.as_ref());

    // AlgorithmIdentifier: sha1 (1.3.14.3.2.26) + NULL
    let hash_alg = [
        0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00,
    ];
    let mut cert_id_inner = Vec::with_capacity(hash_alg.len() + 64);
    cert_id_inner.extend_from_slice(&hash_alg);
    cert_id_inner.extend_from_slice(&der_tlv(0x04, &issuer_name_hash));
    cert_id_inner.extend_from_slice(&der_tlv(0x04, &issuer_key_hash));
    cert_id_inner.extend_from_slice(&der_tlv(0x02, leaf.raw_serial()));
    let cert_id = der_tlv(0x30, &cert_id_inner);
    let request = der_tlv(0x30, &cert_id);
    let request_list = der_tlv(0x30, &request);
    let tbs_request = der_tlv(0x30, &request_list);
    Ok(der_tlv(0x30, &tbs_request))
}

/// Checks a DER-encoded CRL against `leaf_der` using `rustls-webpki`'s CRL parser.
pub(crate) fn check_crl_for_leaf(leaf_der: &[u8], crl_der: &[u8]) -> Result<String, String> {
    let (_, leaf) = X509Certificate::from_der(leaf_der)
        .map_err(|_| "failed to parse leaf DER for CRL check".to_string())?;
    let crl = CertRevocationList::Owned(
        OwnedCertRevocationList::from_der(crl_der)
            .map_err(|e| format!("invalid CRL DER: {e:?}"))?,
    );

    let leaf_issuer_inner = read_der_tlv(leaf.issuer().as_raw())
        .map(|t| t.value)
        .ok_or_else(|| "invalid leaf issuer DER".to_string())?;
    if crl.issuer() != leaf_issuer_inner {
        return Err("CRL issuer does not match leaf issuer".into());
    }

    match crl.find_serial(leaf.raw_serial()) {
        Ok(Some(_)) => Ok("revoked".into()),
        Ok(None) => Ok("good".into()),
        Err(e) => Err(format!("CRL lookup failed: {e:?}")),
    }
}

fn normalize_ocsp_status(parsed: &str) -> String {
    if parsed.contains("revoked") {
        "revoked".to_string()
    } else if parsed.contains("good") {
        "good".to_string()
    } else {
        parsed.to_string()
    }
}

/// Performs opt-in live AIA OCSP and CRL revocation checks (`--phone-out`).
pub async fn check_revocation(
    certs_der: &[Vec<u8>],
    ocsp_urls: &[String],
    crl_urls: &[String],
    cache: &RevocationCache,
) -> RevocationCheckResult {
    let mut out = RevocationCheckResult::default();
    let Some(leaf_der) = certs_der.first() else {
        out.errors.push("no leaf certificate for revocation check".into());
        return out;
    };
    let issuer_der = certs_der.get(1).map(Vec::as_slice);

    if !ocsp_urls.is_empty() {
        match issuer_der {
            Some(issuer) => match build_ocsp_request_der(leaf_der, issuer) {
                Ok(req_der) => {
                    let req_hash = Sha256::digest(&req_der);
                    let req_key_hex: String = req_hash.iter().map(|b| format!("{b:02x}")).collect();
                    for url in ocsp_urls.iter().take(2) {
                        let cache_key = format!("POST:{url}:{req_key_hex}");
                        let req_clone = req_der.clone();
                        match cache
                            .get_or_fetch(cache_key, || {
                                let url = url.clone();
                                async move {
                                    fetch_http_bytes(
                                        &url,
                                        "application/ocsp-response",
                                        Some(&req_clone),
                                        Some("application/ocsp-request"),
                                        MAX_OCSP_BYTES,
                                        true,
                                    )
                                    .await
                                }
                            })
                            .await
                        {
                            Ok(resp) => match parse_ocsp_status(&resp) {
                                Some(status) => {
                                    out.live_ocsp_status = Some(normalize_ocsp_status(&status));
                                    break;
                                }
                                None => out
                                    .errors
                                    .push(format!("OCSP {url}: malformed OCSP response DER")),
                            },
                            Err(e) => out.errors.push(format!("OCSP {url}: {e}")),
                        }
                    }
                }
                Err(e) => out.errors.push(format!("OCSP request build failed: {e}")),
            },
            None => out
                .errors
                .push("OCSP AIA skipped: issuing certificate not present in chain".into()),
        }
    }

    for url in crl_urls.iter().take(2) {
        let cache_key = format!("GET:{url}");
        match cache
            .get_or_fetch(cache_key, || {
                let url = url.clone();
                async move {
                    fetch_http_bytes(&url, "*/*", None, None, MAX_CRL_BYTES, true).await
                }
            })
            .await
        {
            Ok(crl_bytes) => match check_crl_for_leaf(leaf_der, &crl_bytes) {
                Ok(status) => {
                    out.live_crl_status = Some(status);
                    break;
                }
                Err(e) => out.errors.push(format!("CRL {url}: {e}")),
            },
            Err(e) => out.errors.push(format!("CRL {url}: {e}")),
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn ssrf_guard_rejects_non_http_and_private_or_loopback_urls() {
        assert!(parse_and_validate_url("file:///etc/passwd", true).is_err());
        assert!(parse_and_validate_url("ftp://example.com/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://127.0.0.1/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://10.0.0.1/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://172.16.0.5/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://192.168.1.1/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://169.254.169.254/latest", true).is_err());
        assert!(parse_and_validate_url("http://[::1]/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://localhost/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://user:pass@crl.example.com/a.crl", true).is_err());
        assert!(parse_and_validate_url("http://crl.example.com/a.crl\r\nX: y", true).is_err());

        let ok = parse_and_validate_url("http://crl.example.com/root.crl", true).unwrap();
        assert!(!ok.is_https);
        assert_eq!(ok.port, 80);
        assert_eq!(ok.path_and_query, "/root.crl");
    }

    #[tokio::test]
    async fn revocation_cache_deduplicates_concurrent_fetches() {
        let cache = Arc::new(RevocationCache::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = Arc::clone(&cache);
            let calls = Arc::clone(&calls);
            handles.push(tokio::spawn(async move {
                cache
                    .get_or_fetch("GET:http://crl.example.com/test.crl".into(), || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        Ok(vec![1, 2, 3, 4])
                    })
                    .await
                    .unwrap()
            }));
        }
        for h in handles {
            assert_eq!(h.await.unwrap(), vec![1, 2, 3, 4]);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn builds_ocsp_request_and_checks_chunked_decoder() {
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "OCSP Test CA");
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let mut leaf_params = CertificateParams::new(vec!["ocsp.example.test".into()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, "ocsp.example.test");
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let req = build_ocsp_request_der(leaf_cert.der(), ca_cert.der()).unwrap();
        assert_eq!(req[0], 0x30);
        assert!(req.len() > 50);

        let chunked = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(chunked, 1024).unwrap(), b"Wikipedia");
        assert!(decode_chunked_body(chunked, 5).is_err());

        // Invalid CRL DER returns Err cleanly
        assert!(check_crl_for_leaf(leaf_cert.der(), &[0x30, 0x03, 0x01, 0x01, 0x00]).is_err());
    }
}
