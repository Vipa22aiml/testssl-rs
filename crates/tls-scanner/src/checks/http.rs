use crate::checks::certs::connect_rustls_for_audit;
use crate::engine::{ProbeEngine, ScanError};
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization" | "proxy-authorization" | "cookie"
    )
}

#[derive(Clone)]
pub struct HttpRequestOptions {
    pub user_agent: String,
    pub extra_headers: Vec<(String, String)>,
}

impl Default for HttpRequestOptions {
    fn default() -> Self {
        Self {
            user_agent: "testssl-rs/0.1".to_string(),
            extra_headers: Vec::new(),
        }
    }
}

impl fmt::Debug for HttpRequestOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted: Vec<(&str, &str)> = self
            .extra_headers
            .iter()
            .map(|(k, _)| {
                let v = if is_sensitive_header(k) {
                    "<redacted>"
                } else {
                    "<set>"
                };
                (k.as_str(), v)
            })
            .collect();
        f.debug_struct("HttpRequestOptions")
            .field("user_agent", &self.user_agent)
            .field("extra_headers", &redacted)
            .finish()
    }
}

pub fn validate_http_header_pair(name: &str, value: &str) -> Result<(String, String), String> {
    let k = name.trim();
    let v = value.trim();
    if k.is_empty() {
        return Err("HTTP header name must not be empty".into());
    }
    if k.chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == ':')
    {
        return Err(format!("HTTP header name '{k}' contains invalid characters"));
    }
    if v.chars().any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control()) {
        return Err(format!(
            "HTTP header '{k}' value contains CR/LF or control characters"
        ));
    }
    let lower = k.to_ascii_lowercase();
    if matches!(lower.as_str(), "host" | "connection" | "content-length") {
        return Err(format!("HTTP header '{k}' cannot be overridden"));
    }
    Ok((k.to_string(), v.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CookieAudit {
    pub name: String,
    pub secure: bool,
    pub http_only: bool,
    pub same_site: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HstsInfo {
    pub present: bool,
    pub max_age: Option<u64>,
    pub include_subdomains: bool,
    pub preload: bool,
    pub raw: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpHeadersReport {
    pub status_code: Option<u16>,
    pub status_line: Option<String>,
    pub server_banner: Option<String>,
    pub x_powered_by: Option<String>,
    pub content_encoding: Option<String>,
    pub breach_possible: bool,
    pub redirect_location: Option<String>,
    pub hsts: HstsInfo,
    #[serde(default)]
    pub hpkp: Option<String>,
    #[serde(default)]
    pub hpkp_report_only: Option<String>,
    #[serde(default)]
    pub http_date: Option<String>,
    #[serde(default)]
    pub clock_skew_secs: Option<i64>,
    #[serde(default)]
    pub alt_svc: Option<String>,
    #[serde(default)]
    pub http3_advertised: bool,
    pub csp: Option<String>,
    pub x_frame_options: Option<String>,
    pub x_content_type_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub expect_ct: Option<String>,
    pub cookies: Vec<CookieAudit>,
    #[serde(default)]
    pub breach_paths_compressed: Vec<String>,
    #[serde(skip)]
    pub peer_certs_der: Vec<Vec<u8>>,
    #[serde(skip)]
    pub stapled_ocsp_der: Vec<u8>,
    #[serde(skip)]
    pub alpn_protocol: Option<String>,
}

const MAX_BREACH_PATHS: usize = 3;

pub fn validate_breach_path(path: &str) -> Result<String, String> {
    if !path.starts_with('/') {
        return Err(format!("BREACH path '{path}' must start with '/'"));
    }
    if path.len() > 512 {
        return Err(format!("BREACH path '{path}' exceeds 512 bytes"));
    }
    if path
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(format!("BREACH path '{path}' must not contain whitespace or control chars"));
    }
    Ok(path.to_string())
}

pub(crate) fn format_host_header(target: &ScanTarget) -> String {
    let raw_host = if target.host.parse::<IpAddr>().is_ok() {
        target.sni.as_deref().unwrap_or(target.host.as_str())
    } else {
        target.host.as_str()
    };
    let host = match raw_host.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => raw_host.to_string(),
    };
    if target.port == 443 {
        host
    } else {
        format!("{host}:{}", target.port)
    }
}

pub(crate) fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, 4));
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i, 2));
        }
        i += 1;
    }
    None
}

pub(crate) fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    let code_str = parts.next()?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code = code_str.parse::<u16>().ok()?;
    (100..=599).contains(&code).then_some(code)
}

fn extract_final_header_block(raw: &[u8]) -> Result<&[u8], ScanError> {
    let mut offset = 0usize;
    loop {
        let Some((rel_end, sep_len)) = find_header_end(&raw[offset..]) else {
            return Err(ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "incomplete HTTP response headers",
            )));
        };
        let block = &raw[offset..offset + rel_end];
        let text = String::from_utf8_lossy(block);
        let first_line = text.lines().next().unwrap_or("").trim();
        let Some(code) = parse_status_line(first_line) else {
            return Err(ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("invalid HTTP status line: {first_line}"),
            )));
        };
        if (100..200).contains(&code) {
            offset += rel_end + sep_len;
            continue;
        }
        return Ok(block);
    }
}

pub async fn run_http_headers_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
) -> Result<HttpHeadersReport, ScanError> {
    run_http_headers_check_with_breach_paths(engine, addr, target, &[]).await
}

async fn fetch_http_headers_once(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    req: &str,
    read_budget: std::time::Duration,
) -> Result<(HttpHeadersReport, crate::checks::certs::CapturedPeerTls), ScanError> {
    let (mut tls_stream, captured) =
        connect_rustls_for_audit(engine, addr, target, vec![b"http/1.1".to_vec()]).await?;

    let deadline = tokio::time::Instant::now() + read_budget;
    let write_budget = deadline.saturating_duration_since(tokio::time::Instant::now());
    timeout(write_budget, tls_stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| {
            ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "HTTPS request write timed out",
            ))
        })??;

    let mut raw = Vec::with_capacity(8192);
    let mut tmp = [0u8; 4096];
    let mut read_err: Option<std::io::Error> = None;
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline || raw.len() >= 64 * 1024 {
            break;
        }
        match timeout(deadline - now, tls_stream.read(&mut tmp)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                raw.extend_from_slice(&tmp[..n]);
                match extract_final_header_block(&raw) {
                    Ok(_) => break,
                    Err(ScanError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        continue;
                    }
                    Err(e) => {
                        let _ = tls_stream.shutdown().await;
                        return Err(e);
                    }
                }
            }
            Ok(Err(e)) => {
                read_err = Some(e);
                break;
            }
            Err(_) => {
                read_err = Some(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "HTTPS header read timed out",
                ));
                break;
            }
        }
    }

    let _ = tls_stream.shutdown().await;

    if raw.is_empty() {
        return Err(ScanError::Io(read_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "empty HTTP response",
            )
        })));
    }
    let header_block = match extract_final_header_block(&raw) {
        Ok(b) => b,
        Err(e) => return Err(if let Some(re) = read_err { ScanError::Io(re) } else { e }),
    };

    Ok((parse_http_headers(header_block), captured))
}

fn format_extra_headers(opts: &HttpRequestOptions) -> Result<String, ScanError> {
    let mut out = String::new();
    for (k, v) in &opts.extra_headers {
        let (clean_k, clean_v) = validate_http_header_pair(k, v)
            .map_err(|e| ScanError::Io(std::io::Error::new(std::io::ErrorKind::InvalidInput, e)))?;
        out.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    Ok(out)
}

fn validate_user_agent(ua: &str) -> Result<&str, ScanError> {
    if ua.chars().any(|c| matches!(c, '\r' | '\n' | '\0') || c.is_control()) {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "User-Agent contains CR/LF or control characters",
        )));
    }
    Ok(if ua.is_empty() { "testssl-rs/0.1" } else { ua })
}

pub async fn run_http_headers_check_with_breach_paths(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    breach_paths: &[String],
) -> Result<HttpHeadersReport, ScanError> {
    run_http_headers_check_with_options(
        engine,
        addr,
        target,
        breach_paths,
        &HttpRequestOptions::default(),
    )
    .await
}

pub async fn run_http_headers_check_with_options(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    breach_paths: &[String],
    http_opts: &HttpRequestOptions,
) -> Result<HttpHeadersReport, ScanError> {
    let host_hdr = format_host_header(target);
    let ua = validate_user_agent(&http_opts.user_agent)?;
    let extra = format_extra_headers(http_opts)?;
    // Do NOT send a forged Referer on default GET / (avoids 403/WAF drops).
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {ua}\r\n{extra}Accept: */*\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: close\r\n\r\n"
    );

    let (mut report, captured) =
        fetch_http_headers_once(engine, addr, target, &req, engine.config().read_timeout).await?;
    report.peer_certs_der = captured.certs_der;
    report.stapled_ocsp_der = captured.ocsp_der;
    report.alpn_protocol = captured.alpn_protocol;

    if report.breach_possible {
        report.breach_paths_compressed.push("/".to_string());
    }

    // Opt-in multi-path BREACH check (bounded: max 3 unique non-'/' paths, <= 2s each).
    if !breach_paths.is_empty() {
        let mut tested: Vec<String> = Vec::new();
        let budget = engine
            .config()
            .read_timeout
            .min(std::time::Duration::from_millis(2000));
        for raw_path in breach_paths {
            if tested.len() >= MAX_BREACH_PATHS {
                break;
            }
            let Ok(path) = validate_breach_path(raw_path) else {
                continue;
            };
            if path == "/" || tested.contains(&path) {
                continue;
            }
            tested.push(path.clone());
            let path_req = format!(
                "GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {ua}\r\n{extra}Referer: https://{host_hdr}/\r\nAccept: */*\r\nAccept-Encoding: gzip, deflate, br\r\nConnection: close\r\n\r\n"
            );
            match fetch_http_headers_once(engine, addr, target, &path_req, budget).await {
                Ok((path_rep, _)) => {
                    if path_rep.breach_possible {
                        report.breach_possible = true;
                        if report.content_encoding.is_none() {
                            report.content_encoding = path_rep.content_encoding;
                        }
                        report.breach_paths_compressed.push(path);
                    }
                }
                Err(_) => break,
            }
        }
    }

    Ok(report)
}

pub fn parse_http_headers(raw: &[u8]) -> HttpHeadersReport {
    let mut offset = 0usize;
    let header_slice = loop {
        match find_header_end(&raw[offset..]) {
            Some((rel_end, sep_len)) => {
                let candidate = &raw[offset..offset + rel_end];
                let first_line = String::from_utf8_lossy(candidate)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if let Some(code) = parse_status_line(&first_line)
                    && (100..200).contains(&code)
                {
                    offset += rel_end + sep_len;
                    continue;
                }
                break candidate;
            }
            None => break &raw[offset..],
        }
    };
    let text = String::from_utf8_lossy(header_slice);
    let mut lines = text.lines();

    let status_line = lines.next().map(|s| s.trim().to_string());
    let status_code = status_line.as_deref().and_then(parse_status_line);

    let mut server_banner = None;
    let mut x_powered_by = None;
    let mut content_encoding = None;
    let mut redirect_location = None;
    let mut hsts_raw: Option<String> = None;
    let mut hpkp = None;
    let mut hpkp_report_only = None;
    let mut http_date = None;
    let mut alt_svc = None;
    let mut csp = None;
    let mut x_frame_options = None;
    let mut x_content_type_options = None;
    let mut referrer_policy = None;
    let mut permissions_policy = None;
    let mut expect_ct = None;
    let mut cookies = Vec::new();

    for line in lines {
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        let key = name.trim().to_ascii_lowercase();
        let value = val.trim().to_string();
        match key.as_str() {
            "server" => server_banner = Some(value),
            "x-powered-by" => x_powered_by = Some(value),
            "content-encoding" => content_encoding = Some(value),
            "location" => redirect_location = Some(value),
            "strict-transport-security" => {
                if hsts_raw.is_none() {
                    hsts_raw = Some(value);
                }
            }
            "public-key-pins" => hpkp = Some(value),
            "public-key-pins-report-only" => hpkp_report_only = Some(value),
            "date" => {
                if http_date.is_none() {
                    http_date = Some(value);
                }
            }
            "alt-svc" => alt_svc = Some(value),
            "content-security-policy" => csp = Some(value),
            "x-frame-options" => x_frame_options = Some(value),
            "x-content-type-options" => x_content_type_options = Some(value),
            "referrer-policy" => referrer_policy = Some(value),
            "permissions-policy" => permissions_policy = Some(value),
            "expect-ct" => expect_ct = Some(value),
            "set-cookie" => cookies.push(parse_set_cookie(&value)),
            _ => {}
        }
    }

    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs() as i64);
    let clock_skew_secs = http_date
        .as_deref()
        .and_then(parse_imf_fixdate_unix)
        .and_then(|srv_ts| now_unix.map(|now_ts| srv_ts - now_ts));
    let http3_advertised = alt_svc.as_deref().is_some_and(alt_svc_advertises_h3);

    let breach_possible = content_encoding
        .as_deref()
        .is_some_and(|ce| {
            ce.split(',').any(|tok| {
                matches!(
                    tok.trim().to_ascii_lowercase().as_str(),
                    "gzip" | "x-gzip" | "deflate" | "br" | "zstd"
                )
            })
        });

    let hsts = parse_hsts(hsts_raw);

    HttpHeadersReport {
        status_code,
        status_line,
        server_banner,
        x_powered_by,
        content_encoding,
        breach_possible,
        redirect_location,
        hsts,
        hpkp,
        hpkp_report_only,
        http_date,
        clock_skew_secs,
        alt_svc,
        http3_advertised,
        csp,
        x_frame_options,
        x_content_type_options,
        referrer_policy,
        permissions_policy,
        expect_ct,
        cookies,
        breach_paths_compressed: Vec::new(),
        peer_certs_der: Vec::new(),
        stapled_ocsp_der: Vec::new(),
        alpn_protocol: None,
    }
}

/// Passive Alt-Svc check for HTTP/3 (`h3=` or `h3-NN=`), zero UDP noise.
fn alt_svc_advertises_h3(val: &str) -> bool {
    val.split(',').any(|entry| {
        let proto = entry.trim().split('=').next().unwrap_or("").trim().to_ascii_lowercase();
        proto == "h3" || proto.starts_with("h3-")
    })
}

/// Pure-Rust RFC 9110 IMF-fixdate parser (e.g. `Sun, 06 Nov 1994 08:49:37 GMT`) via Hinnant days_from_civil.
pub(crate) fn parse_imf_fixdate_unix(raw: &str) -> Option<i64> {
    let after_day = raw.split_once(',').map(|(_, r)| r).unwrap_or(raw).trim();
    let mut parts = after_day.split_ascii_whitespace();
    let day: i64 = parts.next()?.parse().ok()?;
    let mon_str = parts.next()?;
    let year: i64 = parts.next()?.parse().ok()?;
    let time_str = parts.next()?;
    let tz = parts.next()?;
    if !tz.eq_ignore_ascii_case("GMT") && !tz.eq_ignore_ascii_case("UTC") {
        return None;
    }
    let month: i64 = match mon_str.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    if !(1..=31).contains(&day) || !(1970..=9999).contains(&year) {
        return None;
    }
    let mut tparts = time_str.split(':');
    let hour: i64 = tparts.next()?.parse().ok()?;
    let min: i64 = tparts.next()?.parse().ok()?;
    let sec: i64 = tparts.next()?.parse().ok()?;
    if tparts.next().is_some() || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    // Howard Hinnant civil-from/to-days algorithm (public domain)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn parse_hsts(raw: Option<String>) -> HstsInfo {
    let Some(val) = raw else {
        return HstsInfo {
            present: false,
            max_age: None,
            include_subdomains: false,
            preload: false,
            raw: None,
        };
    };
    let lower = val.to_ascii_lowercase();
    let mut max_age = None;
    let mut include_subdomains = false;
    let mut preload = false;

    for part in lower.split(';') {
        let p = part.trim();
        if let Some((k, v)) = p.split_once('=')
            && k.trim() == "max-age"
        {
            max_age = v.trim().trim_matches('"').parse::<u64>().ok();
        } else if p == "includesubdomains" {
            include_subdomains = true;
        } else if p == "preload" {
            preload = true;
        }
    }

    HstsInfo {
        present: true,
        max_age,
        include_subdomains,
        preload,
        raw: Some(val),
    }
}

fn parse_set_cookie(raw: &str) -> CookieAudit {
    let mut parts = raw.split(';');
    let name = parts
        .next()
        .map(|nv| nv.split_once('=').map(|(n, _)| n).unwrap_or(nv).trim())
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| "cookie".to_string());

    let mut secure = false;
    let mut http_only = false;
    let mut same_site = None;

    for attr in parts {
        let trimmed = attr.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower == "secure" {
            secure = true;
        } else if lower == "httponly" {
            http_only = true;
        } else if let Some(ss) = lower.strip_prefix("samesite=") {
            same_site = Some(ss.to_string());
        }
    }

    CookieAudit {
        name,
        secure,
        http_only,
        same_site,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_security_headers_cookies_and_breach_encoding() {
        let raw = b"HTTP/1.1 200 OK\r\n\
Server: nginx\r\n\
Content-Encoding: gzip\r\n\
Strict-Transport-Security: max-age=31536000; includeSubDomains; preload\r\n\
Content-Security-Policy: default-src 'self'\r\n\
X-Frame-Options: DENY\r\n\
X-Content-Type-Options: nosniff\r\n\
Set-Cookie: sid=abc; Secure; HttpOnly; SameSite=Lax\r\n\
Set-Cookie: pref=1\r\n\r\n";

        let rep = parse_http_headers(raw);
        assert_eq!(rep.status_code, Some(200));
        assert!(rep.breach_possible);
        assert!(rep.hsts.present);
        assert_eq!(rep.hsts.max_age, Some(31536000));
        assert!(rep.hsts.include_subdomains);
        assert!(rep.hsts.preload);
        assert_eq!(rep.x_frame_options.as_deref(), Some("DENY"));
        assert_eq!(rep.cookies.len(), 2);
        assert!(rep.cookies[0].secure && rep.cookies[0].http_only);
        assert!(!rep.cookies[1].secure && !rep.cookies[1].http_only);
    }

    #[test]
    fn skips_1xx_keeps_first_hsts_brackets_ipv6_and_checks_exact_encoding_tokens() {
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n\
HTTP/1.1 200 OK\n\
Content-Encoding: x-brand\n\
Strict-Transport-Security: max-age=31536000; includeSubDomains\n\
Strict-Transport-Security: max-age=0\n\n";
        let rep = parse_http_headers(raw);
        assert_eq!(rep.status_code, Some(200));
        assert_eq!(rep.hsts.max_age, Some(31_536_000));
        assert!(!rep.breach_possible);

        let br_rep = parse_http_headers(b"HTTP/1.1 200 OK\r\nContent-Encoding: identity, br\r\n\r\n");
        assert!(br_rep.breach_possible);

        let v6_443 = ScanTarget::parse("[::1]:443").unwrap();
        assert_eq!(format_host_header(&v6_443), "[::1]");
        let v6_8443 = ScanTarget::parse("[2001:db8::1]:8443").unwrap();
        assert_eq!(format_host_header(&v6_8443), "[2001:db8::1]:8443");
        let sni_override = ScanTarget::parse("app.example.com:443")
            .unwrap()
            .with_sni(Some("cdn.example.com".into()));
        assert_eq!(format_host_header(&sni_override), "app.example.com");

        assert!(extract_final_header_block(b"NOT-HTTP\r\n\r\n").is_err());
        assert!(extract_final_header_block(b"HTTP/1.1 200 OK\r\nServer: x\r\n").is_err());

        assert_eq!(validate_breach_path("/login").unwrap(), "/login");
        assert!(validate_breach_path("login").is_err());
        assert!(validate_breach_path("/a\r\nHost: evil").is_err());
        assert!(validate_breach_path("/a b").is_err());
    }

    #[tokio::test]
    async fn default_get_sends_br_without_referer_and_opt_in_breach_paths_work() {
        use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
        use futures::future::BoxFuture;
        use rcgen::{CertificateParams, DnType, KeyPair};
        use rustls::ServerConfig;
        use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::sync::{Arc, Mutex};
        use tokio_rustls::TlsAcceptor;

        struct HttpTlsMock {
            acceptor: TlsAcceptor,
            seen_reqs: Arc<Mutex<Vec<String>>>,
        }
        impl TransportConnector for HttpTlsMock {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: std::time::Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let acceptor = self.acceptor.clone();
                let seen_reqs = Arc::clone(&self.seen_reqs);
                Box::pin(async move {
                    let (client_io, server_io) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(server_io).await {
                            let mut buf = [0u8; 2048];
                            if let Ok(n) = tls.read(&mut buf).await {
                                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                                let resp: &[u8] = if req.starts_with("GET /login ") {
                                    b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nConnection: close\r\n\r\nok"
                                } else {
                                    b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nok"
                                };
                                seen_reqs.lock().unwrap().push(req);
                                let _ = tls.write_all(resp).await;
                                let _ = tls.shutdown().await;
                            }
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let mut params = CertificateParams::new(vec!["breach.internal".to_string()]).unwrap();
        params
            .distinguished_name
            .push(DnType::CommonName, "breach.internal");
        let kp = KeyPair::generate().unwrap();
        let cert = params.self_signed(&kp).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let srv_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(kp.serialize_der())),
            )
            .unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(HttpTlsMock {
                acceptor: TlsAcceptor::from(Arc::new(srv_cfg)),
                seen_reqs: Arc::clone(&seen),
            }),
        );
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("breach.internal:443").unwrap();
        let rep = run_http_headers_check_with_breach_paths(
            &engine,
            addr,
            &target,
            &["/login".to_string(), "/login".to_string(), "bad".to_string()],
        )
        .await
        .unwrap();

        assert!(rep.breach_possible);
        assert_eq!(rep.content_encoding.as_deref(), Some("br"));
        assert_eq!(rep.breach_paths_compressed, vec!["/login"]);

        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        assert!(reqs[0].contains("Accept-Encoding: gzip, deflate, br"));
        assert!(!reqs[0].contains("Referer:"));
        assert!(reqs[1].starts_with("GET /login "));
        assert!(reqs[1].contains("Referer: https://breach.internal/"));
    }

    #[test]
    fn parses_hpkp_date_skew_alt_svc_h3_and_redacts_http_request_options() {
        let raw = b"HTTP/1.1 200 OK\r\n\
Public-Key-Pins: pin-sha256=\"abc=\"; max-age=60\r\n\
Public-Key-Pins-Report-Only: pin-sha256=\"def=\"; max-age=60\r\n\
Date: Sun, 06 Nov 1994 08:49:37 GMT\r\n\
Alt-Svc: h3=\":443\"; ma=86400, h2=\":443\"\r\n\r\n";
        let rep = parse_http_headers(raw);
        assert!(rep.hpkp.as_deref().unwrap().contains("pin-sha256"));
        assert!(rep.hpkp_report_only.as_deref().unwrap().contains("def="));
        assert_eq!(parse_imf_fixdate_unix("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert!(rep.clock_skew_secs.is_some_and(|s| s < -100_000));
        assert!(rep.http3_advertised);
        assert!(rep.alt_svc.is_some());

        let rep_h2 = parse_http_headers(b"HTTP/1.1 200 OK\r\nAlt-Svc: h2=\":443\"\r\n\r\n");
        assert!(!rep_h2.http3_advertised);

        let opts = HttpRequestOptions {
            user_agent: "custom-ua/1.0".into(),
            extra_headers: vec![
                ("Authorization".into(), "Basic c2VjcmV0OnBhc3M=".into()),
                ("X-Env".into(), "staging".into()),
            ],
        };
        let dbg = format!("{opts:?}");
        assert!(!dbg.contains("c2VjcmV0OnBhc3M="));
        assert!(dbg.contains("<redacted>"));
        assert!(!dbg.contains("staging"));

        assert!(validate_http_header_pair("Host", "evil.example").is_err());
        assert!(validate_http_header_pair("X-Bad", "a\r\nb").is_err());
        assert!(validate_http_header_pair("X-Ok", "value").is_ok());
    }
}
