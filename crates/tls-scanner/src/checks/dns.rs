use crate::engine::ScanError;
use futures::future::BoxFuture;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout};

static DNS_TX_COUNTER: AtomicU16 = AtomicU16::new(1);

fn next_tx_id() -> u16 {
    let seq = DNS_TX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = (std::process::id() & 0xffff) as u16;
    seq.wrapping_mul(0x9e37) ^ pid.rotate_left(5)
}

pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_CAA: u16 = 257;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaaRecord {
    pub domain: String,
    pub flags: u8,
    pub tag: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MxRecord {
    pub preference: u16,
    pub exchange: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsReport {
    pub caa_checked: bool,
    pub caa_records: Vec<CaaRecord>,
    pub mx_checked: bool,
    pub mx_records: Vec<MxRecord>,
    #[serde(default)]
    pub https_rr_checked: bool,
    #[serde(default)]
    pub https_rr_records: Vec<String>,
    #[serde(default)]
    pub https_rr_error: Option<String>,
    #[serde(default)]
    pub rdns_checked: bool,
    #[serde(default)]
    pub rdns_ptr: Option<String>,
    #[serde(default)]
    pub rdns_error: Option<String>,
}

pub trait DnsTransport: Send + Sync {
    fn query<'a>(
        &'a self,
        qname: &'a str,
        qtype: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, ScanError>>;
}

#[derive(Debug, Clone)]
pub struct UdpDnsTransport {
    pub servers: Vec<SocketAddr>,
    pub timeout_dur: Duration,
}

impl Default for UdpDnsTransport {
    fn default() -> Self {
        Self {
            servers: load_system_resolvers().into_iter().take(2).collect(),
            timeout_dur: Duration::from_millis(1200),
        }
    }
}

async fn query_dns_tcp(
    ns: SocketAddr,
    pkt: &[u8],
    tx_id: u16,
    timeout_dur: Duration,
) -> Result<Vec<u8>, ScanError> {
    let deadline = Instant::now() + timeout_dur;
    let remaining = || deadline.saturating_duration_since(Instant::now());
    let mut stream = timeout(remaining(), TcpStream::connect(ns))
        .await
        .map_err(|_| {
            ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DNS TCP connect timed out",
            ))
        })??;
    let len_prefix = (pkt.len() as u16).to_be_bytes();
    timeout(remaining(), async {
        stream.write_all(&len_prefix).await?;
        stream.write_all(pkt).await
    })
    .await
    .map_err(|_| {
        ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "DNS TCP write timed out",
        ))
    })??;

    let mut hdr = [0u8; 2];
    timeout(remaining(), stream.read_exact(&mut hdr))
        .await
        .map_err(|_| {
            ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DNS TCP length read timed out",
            ))
        })??;
    let resp_len = u16::from_be_bytes(hdr) as usize;
    if resp_len < 12 {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS TCP response shorter than 12 bytes",
        )));
    }
    let mut buf = vec![0u8; resp_len];
    timeout(remaining(), stream.read_exact(&mut buf))
        .await
        .map_err(|_| {
            ScanError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "DNS TCP body read timed out",
            ))
        })??;
    validate_dns_response_header(&buf, tx_id)?;
    if (buf[2] & 0x02) != 0 {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS TCP response unexpectedly marked truncated",
        )));
    }
    Ok(buf)
}

fn validate_dns_response_header(buf: &[u8], expected_tx_id: u16) -> Result<(), ScanError> {
    if buf.len() < 12 {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS response shorter than 12 bytes",
        )));
    }
    let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
    if resp_id != expected_tx_id {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS transaction ID mismatch",
        )));
    }
    if (buf[2] & 0x80) == 0 {
        return Err(ScanError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "DNS packet missing QR response bit",
        )));
    }
    let rcode = buf[3] & 0x0f;
    if rcode != 0 {
        let name = match rcode {
            1 => "FORMERR",
            2 => "SERVFAIL",
            3 => "NXDOMAIN",
            4 => "NOTIMP",
            5 => "REFUSED",
            _ => "ERROR",
        };
        return Err(ScanError::Io(std::io::Error::other(format!(
            "DNS error response RCODE={rcode} ({name})"
        ))));
    }
    Ok(())
}

impl DnsTransport for UdpDnsTransport {
    fn query<'a>(
        &'a self,
        qname: &'a str,
        qtype: u16,
    ) -> BoxFuture<'a, Result<Vec<u8>, ScanError>> {
        Box::pin(async move {
            let tx_id = next_tx_id();
            let pkt = build_dns_query(tx_id, qname, qtype);
            let mut last_err = None;
            for &ns in self.servers.iter().take(2) {
                let bind_addr = if ns.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
                let sock = match UdpSocket::bind(bind_addr).await {
                    Ok(s) => s,
                    Err(e) => {
                        last_err = Some(ScanError::Io(e));
                        continue;
                    }
                };
                if let Err(e) = sock.send_to(&pkt, ns).await {
                    last_err = Some(ScanError::Io(e));
                    continue;
                }
                let deadline = Instant::now() + self.timeout_dur;
                let mut buf = vec![0u8; 2048];
                loop {
                    let now = Instant::now();
                    if now >= deadline {
                        last_err = Some(ScanError::Io(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "DNS query timed out",
                        )));
                        break;
                    }
                    match timeout(deadline - now, sock.recv_from(&mut buf)).await {
                        Ok(Ok((n, src))) => {
                            if src.ip().to_canonical() != ns.ip().to_canonical()
                                || src.port() != ns.port()
                                || n < 12
                            {
                                continue;
                            }
                            let resp_id = u16::from_be_bytes([buf[0], buf[1]]);
                            if resp_id != tx_id || (buf[2] & 0x80) == 0 {
                                continue;
                            }
                            buf.truncate(n);
                            if let Err(e) = validate_dns_response_header(&buf, tx_id) {
                                last_err = Some(e);
                                break;
                            }
                            if (buf[2] & 0x02) != 0 {
                                // TC bit set: retry over TCP port 53
                                match query_dns_tcp(ns, &pkt, tx_id, self.timeout_dur).await {
                                    Ok(tcp_buf) => return Ok(tcp_buf),
                                    Err(e) => {
                                        last_err = Some(ScanError::Io(std::io::Error::other(
                                            format!("DNS response truncated (TC=1); TCP retry failed: {e}"),
                                        )));
                                        break;
                                    }
                                }
                            }
                            return Ok(buf);
                        }
                        Ok(Err(e)) => {
                            last_err = Some(ScanError::Io(e));
                            break;
                        }
                        Err(_) => {
                            last_err = Some(ScanError::Io(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "DNS query timed out",
                            )));
                            break;
                        }
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| {
                ScanError::Io(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no DNS resolver available",
                ))
            }))
        })
    }
}

pub fn load_system_resolvers() -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let ip_str = rest.trim().split('#').next().unwrap_or("").trim();
                if let Ok(ip) = ip_str.parse::<IpAddr>() {
                    out.push(SocketAddr::new(ip, 53));
                }
            }
        }
    }
    if out.is_empty() {
        out.push("1.1.1.1:53".parse().unwrap());
        out.push("8.8.8.8:53".parse().unwrap());
    }
    out
}

pub fn filter_valid_mx_hosts(records: &[MxRecord]) -> Vec<String> {
    let mut sorted = records.to_vec();
    sorted.sort_by_key(|m| m.preference);
    let mut out: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    for rec in sorted {
        let host = rec.exchange.trim().trim_end_matches('.');
        if host.is_empty() {
            continue; // RFC 7505 null MX ("0 .")
        }
        let lower = host.to_ascii_lowercase();
        if !seen.contains(&lower) {
            seen.push(lower);
            out.push(host.to_string());
        }
    }
    out
}

pub async fn run_dns_checks(
    host: &str,
    check_caa: bool,
    check_mx: bool,
) -> DnsReport {
    run_dns_checks_with_ip(host, None, check_caa, check_mx, false, false).await
}

pub async fn run_dns_checks_with_ip(
    host: &str,
    scan_ip: Option<IpAddr>,
    check_caa: bool,
    check_mx: bool,
    check_https_rr: bool,
    check_rdns: bool,
) -> DnsReport {
    let transport = UdpDnsTransport::default();
    run_dns_checks_with_transport_ext(
        host,
        scan_ip,
        check_caa,
        check_mx,
        check_https_rr,
        check_rdns,
        &transport,
    )
    .await
}

pub async fn run_dns_checks_with_transport(
    host: &str,
    check_caa: bool,
    check_mx: bool,
    transport: &dyn DnsTransport,
) -> DnsReport {
    run_dns_checks_with_transport_ext(host, None, check_caa, check_mx, false, false, transport)
        .await
}

pub async fn run_dns_checks_with_transport_ext(
    host: &str,
    scan_ip: Option<IpAddr>,
    check_caa: bool,
    check_mx: bool,
    check_https_rr: bool,
    check_rdns: bool,
    transport: &dyn DnsTransport,
) -> DnsReport {
    let mut report = DnsReport::default();

    if check_rdns && let Some(ip) = scan_ip {
        let ptr_name = reverse_ptr_name(ip);
        match transport.query(&ptr_name, QTYPE_PTR).await {
            Ok(pkt) => {
                report.rdns_checked = true;
                report.rdns_ptr = parse_ptr_response(&pkt).into_iter().next();
            }
            Err(e) => {
                report.rdns_error = Some(e.to_string());
            }
        }
    }

    if host.parse::<IpAddr>().is_ok() {
        return report;
    }

    let trimmed_host = host.trim_end_matches('.');
    if trimmed_host.is_empty() {
        return report;
    }

    if check_caa {
        // Walk up parent labels per RFC 8659 until CAA records are found or apex reached.
        // Single-label hosts have no parent domain to query; leave caa_checked = false.
        let labels: Vec<&str> = trimmed_host.split('.').filter(|l| !l.is_empty()).collect();
        if labels.len() >= 2 {
            let mut caa_ok = false;
            for start in 0..labels.len() - 1 {
                let candidate = labels[start..].join(".");
                if let Ok(pkt) = transport.query(&candidate, QTYPE_CAA).await {
                    if pkt.len() >= 12 && (pkt[3] & 0x0f) != 0 {
                        continue;
                    }
                    caa_ok = true;
                    let recs = parse_caa_response(&pkt, &candidate);
                    if !recs.is_empty() {
                        report.caa_records = recs;
                        break;
                    }
                }
            }
            report.caa_checked = caa_ok;
        }
    }

    if check_mx {
        if let Ok(pkt) = transport.query(trimmed_host, QTYPE_MX).await
            && (pkt.len() < 12 || (pkt[3] & 0x0f) == 0)
        {
            report.mx_checked = true;
            let mut mx = parse_mx_response(&pkt);
            mx.sort_by_key(|m| m.preference);
            report.mx_records = mx;
        }
    }

    if check_https_rr {
        match transport.query(trimmed_host, QTYPE_HTTPS).await {
            Ok(pkt) => {
                report.https_rr_checked = true;
                report.https_rr_records = parse_https_response(&pkt);
            }
            Err(e) => {
                report.https_rr_error = Some(e.to_string());
            }
        }
    }

    report
}

pub fn reverse_ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let octs = v6.octets();
            let mut parts = Vec::with_capacity(32);
            for &byte in octs.iter().rev() {
                parts.push(format!("{:x}", byte & 0x0f));
                parts.push(format!("{:x}", (byte >> 4) & 0x0f));
            }
            format!("{}.ip6.arpa", parts.join("."))
        }
    }
}

pub fn parse_ptr_response(pkt: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (rtype, rdata_range, full_pkt) in parse_answers_with_offset(pkt) {
        if rtype == QTYPE_PTR
            && let Some((name, end_pos)) = decode_dns_name(full_pkt, rdata_range.start)
            && end_pos <= rdata_range.end
            && !name.is_empty()
        {
            out.push(name);
        }
    }
    out
}

pub fn parse_https_response(pkt: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for (rtype, rdata_range, full_pkt) in parse_answers_with_offset(pkt) {
        if rtype != QTYPE_HTTPS || rdata_range.len() < 3 {
            continue;
        }
        let prio = u16::from_be_bytes([full_pkt[rdata_range.start], full_pkt[rdata_range.start + 1]]);
        let Some((target, mut pos)) = decode_dns_name(full_pkt, rdata_range.start + 2) else {
            continue;
        };
        if pos > rdata_range.end {
            continue;
        }
        let target_disp = if target.is_empty() { "." } else { &target };
        let mut params = Vec::new();
        while pos + 4 <= rdata_range.end {
            let key = u16::from_be_bytes([full_pkt[pos], full_pkt[pos + 1]]);
            let vlen = u16::from_be_bytes([full_pkt[pos + 2], full_pkt[pos + 3]]) as usize;
            pos += 4;
            if pos + vlen > rdata_range.end {
                break;
            }
            let val = &full_pkt[pos..pos + vlen];
            match key {
                1 => {
                    let mut alpns = Vec::new();
                    let mut ap = 0usize;
                    while ap < val.len() {
                        let al = val[ap] as usize;
                        ap += 1;
                        if ap + al > val.len() {
                            break;
                        }
                        alpns.push(String::from_utf8_lossy(&val[ap..ap + al]).into_owned());
                        ap += al;
                    }
                    if !alpns.is_empty() {
                        params.push(format!("alpn={}", alpns.join(",")));
                    }
                }
                4 if val.len() % 4 == 0 => {
                    let ips: Vec<String> = val
                        .chunks_exact(4)
                        .map(|c| format!("{}.{}.{}.{}", c[0], c[1], c[2], c[3]))
                        .collect();
                    if !ips.is_empty() {
                        params.push(format!("ipv4hint={}", ips.join(",")));
                    }
                }
                5 => params.push("ech=present".to_string()),
                6 if val.len() % 16 == 0 => {
                    let ips: Vec<String> = val
                        .chunks_exact(16)
                        .map(|c| {
                            let arr: [u8; 16] = c.try_into().unwrap();
                            std::net::Ipv6Addr::from(arr).to_string()
                        })
                        .collect();
                    if !ips.is_empty() {
                        params.push(format!("ipv6hint={}", ips.join(",")));
                    }
                }
                _ => {}
            }
            pos += vlen;
        }
        if params.is_empty() {
            out.push(format!("{prio} {target_disp}"));
        } else {
            out.push(format!("{prio} {target_disp} {}", params.join(" ")));
        }
    }
    out
}

pub fn build_dns_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&0x0100u16.to_be_bytes()); // standard query, RD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    for label in qname.trim_end_matches('.').split('.') {
        if label.is_empty() {
            continue;
        }
        let b = label.as_bytes();
        pkt.push(b.len().min(63) as u8);
        pkt.extend_from_slice(&b[..b.len().min(63)]);
    }
    pkt.push(0);
    pkt.extend_from_slice(&qtype.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
    pkt
}

pub fn parse_caa_response(pkt: &[u8], queried_domain: &str) -> Vec<CaaRecord> {
    let mut out = Vec::new();
    for (rtype, rdata, _pkt) in parse_answers(pkt) {
        if rtype == QTYPE_CAA && rdata.len() >= 2 {
            let flags = rdata[0];
            let tag_len = rdata[1] as usize;
            if 2 + tag_len <= rdata.len() {
                let tag = String::from_utf8_lossy(&rdata[2..2 + tag_len]).to_string();
                let value = String::from_utf8_lossy(&rdata[2 + tag_len..]).to_string();
                out.push(CaaRecord {
                    domain: queried_domain.to_string(),
                    flags,
                    tag,
                    value,
                });
            }
        }
    }
    out
}

pub fn parse_mx_response(pkt: &[u8]) -> Vec<MxRecord> {
    let mut out = Vec::new();
    for (rtype, rdata_range, full_pkt) in parse_answers_with_offset(pkt) {
        if rtype == QTYPE_MX && rdata_range.len() >= 3 {
            let rdata = &full_pkt[rdata_range.start..rdata_range.end];
            let preference = u16::from_be_bytes([rdata[0], rdata[1]]);
            if let Some((exchange, end_pos)) = decode_dns_name(full_pkt, rdata_range.start + 2)
                && end_pos <= rdata_range.end
            {
                out.push(MxRecord {
                    preference,
                    exchange,
                });
            }
        }
    }
    out
}

fn parse_answers(pkt: &[u8]) -> Vec<(u16, &[u8], &[u8])> {
    parse_answers_with_offset(pkt)
        .into_iter()
        .map(|(t, r, p)| (t, &p[r], p))
        .collect()
}

fn parse_answers_with_offset(pkt: &[u8]) -> Vec<(u16, std::ops::Range<usize>, &[u8])> {
    if pkt.len() < 12 {
        return Vec::new();
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut pos = 12usize;

    for _ in 0..qdcount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            return Vec::new();
        };
        pos = next + 4;
        if pos > pkt.len() {
            return Vec::new();
        }
    }

    let mut answers = Vec::with_capacity(ancount.min(64));
    for _ in 0..ancount {
        let Some((_, next)) = decode_dns_name(pkt, pos) else {
            break;
        };
        pos = next;
        if pos + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            break;
        }
        answers.push((rtype, pos..pos + rdlen, pkt));
        pos += rdlen;
    }
    answers
}

fn decode_dns_name(pkt: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut steps = 0usize;

    while pos < pkt.len() && steps < 128 {
        steps += 1;
        let len = pkt[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            return Some((labels.join("."), end_pos));
        }
        let kind = len & 0xc0;
        if kind == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr;
            continue;
        }
        if kind != 0 {
            // Reject reserved/extended DNS label types (0x40 / 0x80)
            return None;
        }
        let l = len as usize;
        pos += 1;
        if pos + l > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[pos..pos + l]).to_string());
        pos += l;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockDns;
    impl DnsTransport for MockDns {
        fn query<'a>(
            &'a self,
            qname: &'a str,
            qtype: u16,
        ) -> BoxFuture<'a, Result<Vec<u8>, ScanError>> {
            Box::pin(async move {
                let mut pkt = build_dns_query(0x5453, qname, qtype);
                pkt[2] = 0x81;
                pkt[3] = 0x80;
                if qtype == QTYPE_CAA && qname == "example.com" {
                    pkt[7] = 1; // ANCOUNT=1
                    pkt.extend_from_slice(&[0xc0, 0x0c]); // ptr to qname
                    pkt.extend_from_slice(&QTYPE_CAA.to_be_bytes());
                    pkt.extend_from_slice(&1u16.to_be_bytes());
                    pkt.extend_from_slice(&300u32.to_be_bytes());
                    let mut rdata = vec![0u8, 5]; // flags=0, tag_len=5
                    rdata.extend_from_slice(b"issue");
                    rdata.extend_from_slice(b"letsencrypt.org");
                    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    pkt.extend_from_slice(&rdata);
                } else if qtype == QTYPE_MX {
                    pkt[7] = 1;
                    pkt.extend_from_slice(&[0xc0, 0x0c]);
                    pkt.extend_from_slice(&QTYPE_MX.to_be_bytes());
                    pkt.extend_from_slice(&1u16.to_be_bytes());
                    pkt.extend_from_slice(&300u32.to_be_bytes());
                    let mut rdata = Vec::new();
                    rdata.extend_from_slice(&10u16.to_be_bytes());
                    rdata.extend_from_slice(&[4, b'm', b'a', b'i', b'l', 0xc0, 0x0c]);
                    pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    pkt.extend_from_slice(&rdata);
                }
                Ok(pkt)
            })
        }
    }

    #[tokio::test]
    async fn resolves_parent_caa_and_compressed_mx_records() {
        let rep = run_dns_checks_with_transport("sub.example.com", true, true, &MockDns).await;
        assert!(rep.caa_checked);
        assert_eq!(rep.caa_records.len(), 1);
        assert_eq!(rep.caa_records[0].tag, "issue");
        assert_eq!(rep.caa_records[0].value, "letsencrypt.org");
        assert_eq!(rep.mx_records.len(), 1);
        assert_eq!(rep.mx_records[0].exchange, "mail.sub.example.com");
    }

    #[tokio::test]
    async fn handles_single_label_errors_and_invalid_dns_labels() {
        struct FailDns;
        impl DnsTransport for FailDns {
            fn query<'a>(
                &'a self,
                _qname: &'a str,
                _qtype: u16,
            ) -> BoxFuture<'a, Result<Vec<u8>, ScanError>> {
                Box::pin(async move {
                    Err(ScanError::Io(std::io::Error::other("SERVFAIL")))
                })
            }
        }

        let single = run_dns_checks_with_transport("intranet", true, false, &MockDns).await;
        assert!(!single.caa_checked);

        let failed = run_dns_checks_with_transport("example.com", true, true, &FailDns).await;
        assert!(!failed.caa_checked);
        assert!(!failed.mx_checked);

        // Extended label type 0x40 must be rejected
        assert_eq!(decode_dns_name(&[0x40, b'a', 0x00], 0), None);
        // Header RCODE check rejects SERVFAIL and mismatched tx ID
        let mut bad = build_dns_query(0x1234, "example.com", QTYPE_CAA);
        bad[2] = 0x81;
        bad[3] = 0x82; // SERVFAIL
        assert!(validate_dns_response_header(&bad, 0x1234).is_err());
        bad[3] = 0x80;
        assert!(validate_dns_response_header(&bad, 0x9999).is_err());
    }

    #[test]
    fn filters_null_mx_sorts_by_preference_and_deduplicates() {
        let recs = vec![
            MxRecord { preference: 0, exchange: ".".into() },
            MxRecord { preference: 20, exchange: "mx2.example.com.".into() },
            MxRecord { preference: 10, exchange: "MX1.Example.COM".into() },
            MxRecord { preference: 30, exchange: "mx1.example.com.".into() },
            MxRecord { preference: 5, exchange: "".into() },
        ];
        assert_eq!(
            filter_valid_mx_hosts(&recs),
            vec!["MX1.Example.COM".to_string(), "mx2.example.com".to_string()]
        );
    }

    #[tokio::test]
    async fn parses_https_rr_and_ptr_rdns_for_ipv4_and_ipv6() {
        assert_eq!(
            reverse_ptr_name("1.2.3.4".parse().unwrap()),
            "4.3.2.1.in-addr.arpa"
        );
        assert_eq!(
            reverse_ptr_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );

        struct HttpsPtrDns;
        impl DnsTransport for HttpsPtrDns {
            fn query<'a>(
                &'a self,
                qname: &'a str,
                qtype: u16,
            ) -> BoxFuture<'a, Result<Vec<u8>, ScanError>> {
                Box::pin(async move {
                    let mut pkt = build_dns_query(0x7777, qname, qtype);
                    pkt[2] = 0x81;
                    pkt[3] = 0x80;
                    pkt[7] = 1;
                    pkt.extend_from_slice(&[0xc0, 0x0c]);
                    pkt.extend_from_slice(&qtype.to_be_bytes());
                    pkt.extend_from_slice(&1u16.to_be_bytes());
                    pkt.extend_from_slice(&300u32.to_be_bytes());
                    if qtype == QTYPE_HTTPS {
                        // prio=1, target=".", param alpn(1)="h3","h2", param ipv4hint(4)=93.184.216.34, param ech(5)
                        let rdata: Vec<u8> = vec![
                            0x00, 0x01, 0x00,
                            0x00, 0x01, 0x00, 0x06, 2, b'h', b'3', 2, b'h', b'2',
                            0x00, 0x04, 0x00, 0x04, 93, 184, 216, 34,
                            0x00, 0x05, 0x00, 0x01, 0x00,
                        ];
                        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                        pkt.extend_from_slice(&rdata);
                    } else if qtype == QTYPE_PTR {
                        let rdata = [3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0];
                        pkt.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                        pkt.extend_from_slice(&rdata);
                    }
                    Ok(pkt)
                })
            }
        }

        let rep = run_dns_checks_with_transport_ext(
            "example.com",
            Some("93.184.216.34".parse().unwrap()),
            false,
            false,
            true,
            true,
            &HttpsPtrDns,
        )
        .await;
        assert!(rep.https_rr_checked);
        assert_eq!(rep.https_rr_records, vec!["1 . alpn=h3,h2 ipv4hint=93.184.216.34 ech=present"]);
        assert!(rep.rdns_checked);
        assert_eq!(rep.rdns_ptr.as_deref(), Some("www.example.com"));
    }
}
