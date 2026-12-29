use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX_STARTTLS_LINES: usize = 128;
const MAX_STARTTLS_TOTAL_BYTES: usize = 32 * 1024;
const MAX_STARTTLS_LINE_BYTES: usize = 4096;
const MAX_MYSQL_GREETING_BYTES: usize = 65_535;
const MAX_LDAP_RESPONSE_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartTlsProtocol {
    None,
    Smtp,
    Imap,
    Pop3,
    Ftp,
    Postgres,
    Xmpp,
    XmppServer,
    Ldap,
    Lmtp,
    Nntp,
    Mysql,
    Telnet,
    Sieve,
}

impl StartTlsProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Smtp => "smtp",
            Self::Imap => "imap",
            Self::Pop3 => "pop3",
            Self::Ftp => "ftp",
            Self::Postgres => "postgres",
            Self::Xmpp => "xmpp",
            Self::XmppServer => "xmpp-server",
            Self::Ldap => "ldap",
            Self::Lmtp => "lmtp",
            Self::Nntp => "nntp",
            Self::Mysql => "mysql",
            Self::Telnet => "telnet",
            Self::Sieve => "sieve",
        }
    }
}

impl FromStr for StartTlsProtocol {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "none" => Ok(Self::None),
            "smtp" => Ok(Self::Smtp),
            "imap" => Ok(Self::Imap),
            "pop3" => Ok(Self::Pop3),
            "ftp" => Ok(Self::Ftp),
            "postgres" | "postgresql" => Ok(Self::Postgres),
            "xmpp" | "jabber" => Ok(Self::Xmpp),
            "xmpp-server" => Ok(Self::XmppServer),
            "ldap" => Ok(Self::Ldap),
            "lmtp" => Ok(Self::Lmtp),
            "nntp" => Ok(Self::Nntp),
            "mysql" => Ok(Self::Mysql),
            "telnet" => Ok(Self::Telnet),
            "sieve" => Ok(Self::Sieve),
            other => Err(format!(
                "unsupported STARTTLS protocol '{other}' (expected smtp, imap, pop3, ftp, postgres, xmpp, xmpp-server, ldap, lmtp, nntp, mysql, telnet, or sieve)"
            )),
        }
    }
}

impl fmt::Display for StartTlsProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpSelection {
    One,
    All,
    Specific(IpAddr),
}

impl FromStr for IpSelection {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "" | "one" => Ok(Self::One),
            "all" => Ok(Self::All),
            _ => trimmed
                .parse::<IpAddr>()
                .map(Self::Specific)
                .map_err(|_| format!("invalid --ip value '{trimmed}' (expected one, all, or an IP address)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub host: String,
    pub port: u16,
}

impl ProxyConfig {
    pub fn parse(input: &str) -> Result<Self, TargetParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(TargetParseError::Empty);
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("https://") {
            return Err(TargetParseError::UnsupportedProxyScheme);
        }
        if lower.starts_with("socks") && lower.contains("://") {
            return Err(TargetParseError::UnsupportedProxyScheme);
        }
        let no_scheme = if lower.starts_with("http://") {
            &trimmed[7..]
        } else {
            trimmed
        };
        let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
        let (host, port) = split_host_port(authority, 8080)?;
        Ok(Self { host, port })
    }

    /// Parses an explicit proxy URL or resolves `HTTPS_PROXY`/`ALL_PROXY`/`HTTP_PROXY` when `raw == "auto"`.
    pub fn parse_or_auto(raw: &str) -> Result<Option<Self>, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if !trimmed.eq_ignore_ascii_case("auto") {
            return Self::parse(trimmed).map(Some).map_err(|e| e.to_string());
        }
        for var in [
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            if let Ok(val) = std::env::var(var) {
                let v = val.trim();
                if v.is_empty() {
                    continue;
                }
                let lower = v.to_ascii_lowercase();
                if lower.starts_with("socks") && lower.contains("://") {
                    return Err(format!(
                        "{var} uses unsupported SOCKS proxy scheme (only plaintext http:// CONNECT proxies are supported)"
                    ));
                }
                if lower.starts_with("https://") {
                    return Err(format!(
                        "{var} uses unsupported https:// proxy scheme (only plaintext http:// CONNECT proxies are supported)"
                    ));
                }
                return Self::parse(v)
                    .map(Some)
                    .map_err(|e| format!("invalid proxy in {var}: {e}"));
            }
        }
        Ok(None)
    }

    /// Returns true if `host` matches `NO_PROXY` / `no_proxy` (exact, suffix `.example.com`, or `*`).
    pub fn no_proxy_matches(host: &str) -> bool {
        let val = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .unwrap_or_default();
        no_proxy_list_matches(&val, host)
    }
}

fn no_proxy_list_matches(list: &str, host: &str) -> bool {
    let target = host
        .trim()
        .trim_end_matches('.')
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    for entry in list.split(',') {
        let e = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if e.is_empty() {
            continue;
        }
        if e == "*" {
            return true;
        }
        let e_host = e
            .rsplit_once(':')
            .and_then(|(h, p)| p.parse::<u16>().ok().map(|_| h))
            .unwrap_or(e.as_str())
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Some(suffix) = e_host.strip_prefix('.') {
            if target == suffix || target.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if target == e_host || target.ends_with(&format!(".{e_host}")) {
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTarget {
    pub host: String,
    pub port: u16,
    pub sni: Option<String>,
    pub starttls: StartTlsProtocol,
    pub xmpp_host: Option<String>,
}

#[derive(Debug, Error)]
pub enum TargetParseError {
    #[error("empty target specification")]
    Empty,
    #[error("invalid port in target '{0}'")]
    InvalidPort(String),
    #[error("invalid hostname in target '{0}'")]
    InvalidHost(String),
    #[error("only plaintext http:// CONNECT proxies are supported (HTTPS/SOCKS proxies are unsupported)")]
    UnsupportedProxyScheme,
}

impl ScanTarget {
    pub fn parse(input: &str) -> Result<Self, TargetParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(TargetParseError::Empty);
        }
        let lower = trimmed.to_ascii_lowercase();
        let no_scheme = if lower.starts_with("https://") {
            &trimmed[8..]
        } else if lower.starts_with("tls://") {
            &trimmed[6..]
        } else {
            trimmed
        };
        let authority = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
        let (host, port) = split_host_port(authority, 443)?;

        let sni = if host.parse::<IpAddr>().is_ok() {
            None
        } else {
            let clean = host.trim_end_matches('.');
            if clean.is_empty() {
                None
            } else {
                Some(clean.to_string())
            }
        };

        Ok(Self {
            host,
            port,
            sni,
            starttls: StartTlsProtocol::None,
            xmpp_host: None,
        })
    }

    pub fn with_sni(mut self, sni: Option<String>) -> Self {
        if let Some(s) = sni {
            let clean = s.trim_end_matches('.');
            self.sni = if clean.is_empty() {
                None
            } else {
                Some(clean.to_string())
            };
        }
        self
    }

    pub fn with_starttls(mut self, proto: StartTlsProtocol) -> Self {
        self.starttls = proto;
        self
    }

    pub fn with_xmpp_host(mut self, xmpp_host: Option<String>) -> Self {
        self.xmpp_host = xmpp_host.and_then(|s| {
            let clean = s.trim().trim_end_matches('.');
            (!clean.is_empty()).then(|| clean.to_string())
        });
        self
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), TargetParseError> {
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        if let Some((ip6, tail)) = rest.split_once(']') {
            let port = if tail.is_empty() {
                default_port
            } else if let Some(p) = tail.strip_prefix(':') {
                p.parse::<u16>()
                    .map_err(|_| TargetParseError::InvalidPort(authority.to_string()))?
            } else {
                return Err(TargetParseError::InvalidPort(authority.to_string()));
            };
            (ip6.to_string(), port)
        } else {
            return Err(TargetParseError::InvalidPort(authority.to_string()));
        }
    } else if authority.parse::<IpAddr>().is_ok() {
        (authority.to_string(), default_port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| TargetParseError::InvalidPort(authority.to_string()))?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(TargetParseError::Empty);
    }
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(TargetParseError::InvalidHost(authority.to_string()));
    }
    Ok((host, port))
}

#[derive(Debug, Error)]
pub enum StartTlsError {
    #[error("I/O error during STARTTLS preamble: {0}")]
    Io(#[from] std::io::Error),
    #[error("STARTTLS rejected by server ({protocol}): {detail}")]
    Rejected {
        protocol: &'static str,
        detail: String,
    },
}

/// Executes the plaintext STARTTLS upgrade handshake before sending TLS ClientHello.
pub async fn negotiate_starttls<S>(
    stream: &mut S,
    proto: StartTlsProtocol,
    ehlo_domain: &str,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let mut budget = MAX_STARTTLS_TOTAL_BYTES;
    match proto {
        StartTlsProtocol::None => Ok(()),
        StartTlsProtocol::Smtp => {
            read_smtp_multiline(stream, "220", "smtp", &mut budget).await?;
            stream
                .write_all(format!("EHLO {ehlo_domain}\r\n").as_bytes())
                .await?;
            read_smtp_multiline(stream, "250", "smtp", &mut budget).await?;
            stream.write_all(b"STARTTLS\r\n").await?;
            read_smtp_multiline(stream, "220", "smtp", &mut budget).await?;
            Ok(())
        }
        StartTlsProtocol::Lmtp => {
            read_smtp_multiline(stream, "220", "lmtp", &mut budget).await?;
            stream
                .write_all(format!("LHLO {ehlo_domain}\r\n").as_bytes())
                .await?;
            read_smtp_multiline(stream, "250", "lmtp", &mut budget).await?;
            stream.write_all(b"STARTTLS\r\n").await?;
            read_smtp_multiline(stream, "220", "lmtp", &mut budget).await?;
            Ok(())
        }
        StartTlsProtocol::Imap => {
            let line = read_line_limited(stream, "imap", MAX_STARTTLS_LINE_BYTES, &mut budget)
                .await?
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "imap",
                    detail: "unexpected EOF waiting for greeting".into(),
                })?;
            let upper = line.to_ascii_uppercase();
            if !upper.starts_with("* OK") {
                return Err(StartTlsError::Rejected {
                    protocol: "imap",
                    detail: line.trim().to_string(),
                });
            }
            stream.write_all(b"a001 STARTTLS\r\n").await?;
            for _ in 0..MAX_STARTTLS_LINES {
                let line = read_line_limited(stream, "imap", MAX_STARTTLS_LINE_BYTES, &mut budget)
                    .await?
                    .ok_or_else(|| StartTlsError::Rejected {
                        protocol: "imap",
                        detail: "unexpected EOF".into(),
                    })?;
                let upper = line.to_ascii_uppercase();
                let trimmed = upper.trim_end_matches(['\r', '\n']);
                if trimmed == "A001 OK" || trimmed.starts_with("A001 OK ") {
                    return Ok(());
                }
                if trimmed == "A001 NO"
                    || trimmed.starts_with("A001 NO ")
                    || trimmed == "A001 BAD"
                    || trimmed.starts_with("A001 BAD ")
                {
                    return Err(StartTlsError::Rejected {
                        protocol: "imap",
                        detail: line.trim().to_string(),
                    });
                }
            }
            Err(StartTlsError::Rejected {
                protocol: "imap",
                detail: "IMAP STARTTLS response exceeded line limit".into(),
            })
        }
        StartTlsProtocol::Pop3 => {
            let line = read_line_limited(stream, "pop3", MAX_STARTTLS_LINE_BYTES, &mut budget)
                .await?
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "pop3",
                    detail: "unexpected EOF waiting for greeting".into(),
                })?;
            if !line.starts_with("+OK") {
                return Err(StartTlsError::Rejected {
                    protocol: "pop3",
                    detail: line.trim().to_string(),
                });
            }
            stream.write_all(b"STLS\r\n").await?;
            let reply = read_line_limited(stream, "pop3", MAX_STARTTLS_LINE_BYTES, &mut budget)
                .await?
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "pop3",
                    detail: "unexpected EOF waiting for STLS reply".into(),
                })?;
            if !reply.starts_with("+OK") {
                return Err(StartTlsError::Rejected {
                    protocol: "pop3",
                    detail: reply.trim().to_string(),
                });
            }
            Ok(())
        }
        StartTlsProtocol::Ftp => {
            read_smtp_multiline(stream, "220", "ftp", &mut budget).await?;
            stream.write_all(b"AUTH TLS\r\n").await?;
            read_smtp_multiline(stream, "234", "ftp", &mut budget).await?;
            Ok(())
        }
        StartTlsProtocol::Postgres => {
            // PostgreSQL SSLRequest: int32(8), int32(80877103)
            stream
                .write_all(&[0x00, 0x00, 0x00, 0x08, 0x04, 0xd2, 0x16, 0x2f])
                .await?;
            let mut reply = [0u8; 1];
            stream.read_exact(&mut reply).await?;
            if reply[0] != b'S' {
                return Err(StartTlsError::Rejected {
                    protocol: "postgres",
                    detail: format!("expected 'S', got 0x{:02x}", reply[0]),
                });
            }
            Ok(())
        }
        StartTlsProtocol::Xmpp | StartTlsProtocol::XmppServer => {
            let xmlns = if proto == StartTlsProtocol::XmppServer {
                "jabber:server"
            } else {
                "jabber:client"
            };
            let escaped_domain = xml_escape(ehlo_domain);
            let open = format!(
                "<?xml version='1.0'?><stream:stream xmlns='{xmlns}' xmlns:stream='http://etherx.jabber.org/streams' to='{escaped_domain}' version='1.0'>"
            );
            stream.write_all(open.as_bytes()).await?;
            read_xmpp_features_starttls(stream, &mut budget).await?;
            stream
                .write_all(b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
                .await?;
            read_xmpp_proceed(stream, &mut budget).await?;
            Ok(())
        }
        StartTlsProtocol::Ldap => {
            // LDAPv3 ExtendedRequest (msgId=1, StartTLS OID 1.3.6.1.4.1.1466.20037)
            const LDAP_STARTTLS_REQ: &[u8] = &[
                0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, 0x31, 0x2e, 0x33, 0x2e, 0x36,
                0x2e, 0x31, 0x2e, 0x34, 0x2e, 0x31, 0x2e, 0x31, 0x34, 0x36, 0x36, 0x2e, 0x32, 0x30,
                0x30, 0x33, 0x37,
            ];
            stream.write_all(LDAP_STARTTLS_REQ).await?;
            read_ldap_starttls_response(stream).await
        }
        StartTlsProtocol::Nntp => {
            let line = read_line_limited(stream, "nntp", MAX_STARTTLS_LINE_BYTES, &mut budget)
                .await?
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "nntp",
                    detail: "unexpected EOF waiting for greeting".into(),
                })?;
            if !line.starts_with("200") && !line.starts_with("201") {
                return Err(StartTlsError::Rejected {
                    protocol: "nntp",
                    detail: line.trim().to_string(),
                });
            }
            stream.write_all(b"STARTTLS\r\n").await?;
            let reply = read_line_limited(stream, "nntp", MAX_STARTTLS_LINE_BYTES, &mut budget)
                .await?
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "nntp",
                    detail: "unexpected EOF waiting for STARTTLS reply".into(),
                })?;
            if !reply.starts_with("382") {
                return Err(StartTlsError::Rejected {
                    protocol: "nntp",
                    detail: reply.trim().to_string(),
                });
            }
            Ok(())
        }
        StartTlsProtocol::Mysql => {
            // Read Server Greeting packet (4-byte header + payload)
            let mut hdr = [0u8; 4];
            stream.read_exact(&mut hdr).await?;
            let payload_len =
                (hdr[0] as usize) | ((hdr[1] as usize) << 8) | ((hdr[2] as usize) << 16);
            if payload_len == 0 || payload_len > MAX_MYSQL_GREETING_BYTES {
                return Err(StartTlsError::Rejected {
                    protocol: "mysql",
                    detail: format!("invalid MySQL greeting length {payload_len}"),
                });
            }
            let mut greeting = vec![0u8; payload_len];
            stream.read_exact(&mut greeting).await?;
            if greeting[0] != 0x0a {
                return Err(StartTlsError::Rejected {
                    protocol: "mysql",
                    detail: format!("unexpected MySQL greeting protocol byte 0x{:02x}", greeting[0]),
                });
            }
            // Capability flags lower 2 bytes sit after proto(1) + version(NUL) + conn_id(4) + auth1(8) + filler(1)
            let nul_pos = greeting[1..]
                .iter()
                .position(|&b| b == 0)
                .map(|p| 1 + p)
                .ok_or_else(|| StartTlsError::Rejected {
                    protocol: "mysql",
                    detail: "malformed MySQL greeting".into(),
                })?;
            let cap_offset = nul_pos + 1 + 4 + 8 + 1;
            if greeting.len() < cap_offset + 2 {
                return Err(StartTlsError::Rejected {
                    protocol: "mysql",
                    detail: "truncated MySQL capability flags".into(),
                });
            }
            let cap_lo = u16::from_le_bytes([greeting[cap_offset], greeting[cap_offset + 1]]);
            if (cap_lo & 0x0800) == 0 {
                return Err(StartTlsError::Rejected {
                    protocol: "mysql",
                    detail: "server does not advertise CLIENT_SSL capability".into(),
                });
            }
            // Send 32-byte SSLRequest (seq=1) with CLIENT_PROTOCOL_41 | CLIENT_SSL
            let mut pkt = vec![0x20, 0x00, 0x00, 0x01];
            let caps: u32 = 0x0000_0200 | 0x0000_0800 | 0x0000_8000;
            pkt.extend_from_slice(&caps.to_le_bytes());
            pkt.extend_from_slice(&0x0100_0000u32.to_le_bytes()); // max_packet_size
            pkt.push(45); // utf8mb4_general_ci
            pkt.extend_from_slice(&[0u8; 23]);
            stream.write_all(&pkt).await?;
            Ok(())
        }
        StartTlsProtocol::Telnet => {
            // RFC Telnet STARTTLS (option 46 = 0x2e)
            const IAC: u8 = 0xff;
            const DO: u8 = 0xfd;
            const WILL: u8 = 0xfb;
            const SB: u8 = 0xfa;
            const SE: u8 = 0xf0;
            const OPT_STARTTLS: u8 = 0x2e;

            stream.write_all(&[IAC, DO, OPT_STARTTLS]).await?;
            read_until_bytes_exact(
                stream,
                &[IAC, WILL, OPT_STARTTLS],
                "telnet",
                &mut budget,
                "server rejected TELNET WILL STARTTLS",
            )
            .await?;
            stream
                .write_all(&[IAC, SB, OPT_STARTTLS, 0x01, IAC, SE])
                .await?;
            read_until_bytes_exact(
                stream,
                &[IAC, SB, OPT_STARTTLS, 0x01, IAC, SE],
                "telnet",
                &mut budget,
                "server did not confirm TELNET STARTTLS FOLLOWS",
            )
            .await?;
            Ok(())
        }
        StartTlsProtocol::Sieve => {
            read_until_sieve_ok(stream, &mut budget).await?;
            stream.write_all(b"STARTTLS\r\n").await?;
            read_until_sieve_ok(stream, &mut budget).await?;
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[tokio::test]
    async fn negotiates_lmtp_nntp_sieve_xmpp_and_ldap_starttls() {
        // LMTP
        let (mut c, mut s) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let _ = s.write_all(b"220 lmtp.local LMTP\r\n").await;
            let mut r = BufReader::new(&mut s);
            let mut l = String::new();
            let _ = r.read_line(&mut l).await;
            assert!(l.starts_with("LHLO "));
            let _ = r.get_mut().write_all(b"250 STARTTLS\r\n").await;
            l.clear();
            let _ = r.read_line(&mut l).await;
            let _ = r.get_mut().write_all(b"220 Go ahead\r\n").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Lmtp, "lmtp.local")
            .await
            .expect("LMTP STARTTLS");

        // NNTP
        let (mut c, mut s) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let _ = s.write_all(b"200 news.local NNTP\r\n").await;
            let mut r = BufReader::new(&mut s);
            let mut l = String::new();
            let _ = r.read_line(&mut l).await;
            assert_eq!(l, "STARTTLS\r\n");
            let _ = r.get_mut().write_all(b"382 Continue with TLS\r\n").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Nntp, "news.local")
            .await
            .expect("NNTP STARTTLS");

        // ManageSieve
        let (mut c, mut s) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let _ = s.write_all(b"\"IMPLEMENTATION\" \"Dovecot\"\r\nOK\r\n").await;
            let mut r = BufReader::new(&mut s);
            let mut l = String::new();
            let _ = r.read_line(&mut l).await;
            assert_eq!(l, "STARTTLS\r\n");
            let _ = r.get_mut().write_all(b"OK \"Begin TLS\"\r\n").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Sieve, "sieve.local")
            .await
            .expect("Sieve STARTTLS");

        // XMPP
        let (mut c, mut s) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>").await;
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Xmpp, "xmpp.local")
            .await
            .expect("XMPP STARTTLS");

        // LDAP
        let (mut c, mut s) = tokio::io::duplex(2048);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            assert!(n >= 10);
            let _ = s.write_all(&[0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00]).await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Ldap, "ldap.local")
            .await
            .expect("LDAP STARTTLS");

        assert_eq!(
            ProxyConfig::parse("http://127.0.0.1:8888").unwrap(),
            ProxyConfig {
                host: "127.0.0.1".into(),
                port: 8888
            }
        );
        assert!(ProxyConfig::parse("https://127.0.0.1:8443").is_err());
        assert_eq!("all".parse::<IpSelection>().unwrap(), IpSelection::All);
    }

    #[tokio::test]
    async fn rejects_zero_length_and_oversized_mysql_greetings_and_validates_target_parsing() {
        // 0-length MySQL packet must return Err, never panic
        let (mut c, mut s) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = s.write_all(&[0x00, 0x00, 0x00, 0x00]).await;
        });
        let err = negotiate_starttls(&mut c, StartTlsProtocol::Mysql, "db.local")
            .await
            .expect_err("zero-length greeting rejected");
        assert!(err.to_string().contains("invalid MySQL greeting length"));

        // Oversized MySQL packet length (e.g. HTTP "HTT" = 5.5 MiB) must reject before allocating
        let (mut c, mut s) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        });
        let err = negotiate_starttls(&mut c, StartTlsProtocol::Mysql, "db.local")
            .await
            .expect_err("oversized greeting rejected");
        assert!(err.to_string().contains("invalid MySQL greeting length"));

        // Non-0x0a MySQL ERR packet must reject cleanly
        let (mut c, mut s) = tokio::io::duplex(64);
        tokio::spawn(async move {
            let _ = s.write_all(&[0x04, 0x00, 0x00, 0x00, 0xff, 0x01, 0x02, 0x00]).await;
        });
        let err = negotiate_starttls(&mut c, StartTlsProtocol::Mysql, "db.local")
            .await
            .expect_err("ERR packet rejected");
        assert!(err.to_string().contains("0xff"));

        // Bare IPv6, trailing dot SNI, trailing junk after ], CRLF rejection
        let ip6 = ScanTarget::parse("2001:db8::1").unwrap();
        assert_eq!(ip6.host, "2001:db8::1");
        assert_eq!(ip6.port, 443);
        assert_eq!(ip6.sni, None);
        let dotted = ScanTarget::parse("example.com.").unwrap();
        assert_eq!(dotted.sni.as_deref(), Some("example.com"));
        assert!(ScanTarget::parse("[::1]junk").is_err());
        assert!(ScanTarget::parse("example.com\r\nX-Inj: 1").is_err());

        // SMTP bare 220\r\n final line accepted and trailing byte preserved
        let (mut c, mut s) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let _ = s.write_all(b"220\r\n").await;
            let mut buf = [0u8; 64];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"250\r\n").await;
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"220\r\n\x16").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Smtp, "mail.local")
            .await
            .expect("bare SMTP replies succeed");
        let mut next = [0u8; 1];
        c.read_exact(&mut next).await.unwrap();
        assert_eq!(next[0], 0x16);
    }

    #[test]
    fn proxy_no_proxy_and_xmpp_host_helpers_work() {
        assert!(ProxyConfig::parse("socks5://127.0.0.1:1080").is_err());
        assert!(ProxyConfig::parse("https://proxy.example:8443").is_err());
        assert_eq!(
            ProxyConfig::parse("http://proxy.example:3128").unwrap(),
            ProxyConfig {
                host: "proxy.example".into(),
                port: 3128
            }
        );
        assert!(no_proxy_list_matches("localhost, .internal, example.com:443", "localhost"));
        assert!(no_proxy_list_matches("localhost, .internal, example.com:443", "api.internal"));
        assert!(no_proxy_list_matches("localhost, .internal, example.com:443", "sub.example.com"));
        assert!(!no_proxy_list_matches("localhost, .internal", "public.example.org"));
        assert!(no_proxy_list_matches("*", "anything.example"));

        let t = ScanTarget::parse("xmpp.internal:5222")
            .unwrap()
            .with_starttls(StartTlsProtocol::Xmpp)
            .with_xmpp_host(Some("chat.example.org.".into()));
        assert_eq!(t.xmpp_host.as_deref(), Some("chat.example.org"));
    }

    #[tokio::test]
    async fn xmpp_starttls_uses_xmpp_host_domain_escaped() {
        let (mut c, mut s) = tokio::io::duplex(2048);
        let received = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let rec_clone = received.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).await.unwrap();
            *rec_clone.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
            let _ = s.write_all(b"<stream:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/></stream:features>").await;
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>").await;
        });
        negotiate_starttls(&mut c, StartTlsProtocol::Xmpp, "a&b.example")
            .await
            .expect("XMPP STARTTLS with custom xmpp_host");
        assert!(received.lock().unwrap().contains("to='a&amp;b.example'"));
    }
}

fn xml_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\'' => out.push_str("&apos;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

async fn read_byte_budgeted<S>(
    stream: &mut S,
    protocol: &'static str,
    remaining_budget: &mut usize,
) -> Result<Option<u8>, StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    if *remaining_budget == 0 {
        return Err(StartTlsError::Rejected {
            protocol,
            detail: "STARTTLS preamble exceeded 32 KiB limit".into(),
        });
    }
    let mut b = [0u8; 1];
    let n = stream.read(&mut b).await?;
    if n == 0 {
        return Ok(None);
    }
    *remaining_budget -= 1;
    Ok(Some(b[0]))
}

async fn read_line_limited<S>(
    stream: &mut S,
    protocol: &'static str,
    max_line_bytes: usize,
    remaining_budget: &mut usize,
) -> Result<Option<String>, StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut buf = Vec::with_capacity(128);
    loop {
        match read_byte_budgeted(stream, protocol, remaining_budget).await? {
            None => {
                if buf.is_empty() {
                    return Ok(None);
                }
                break;
            }
            Some(b) => {
                buf.push(b);
                if b == b'\n' {
                    break;
                }
                if buf.len() >= max_line_bytes {
                    return Err(StartTlsError::Rejected {
                        protocol,
                        detail: format!("STARTTLS response line exceeded {max_line_bytes} bytes"),
                    });
                }
            }
        }
    }
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

async fn read_until_bytes_exact<S>(
    stream: &mut S,
    needle: &[u8],
    protocol: &'static str,
    remaining_budget: &mut usize,
    eof_detail: &'static str,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut window = Vec::with_capacity(needle.len());
    loop {
        let Some(b) = read_byte_budgeted(stream, protocol, remaining_budget).await? else {
            return Err(StartTlsError::Rejected {
                protocol,
                detail: eof_detail.into(),
            });
        };
        if window.len() == needle.len() {
            window.remove(0);
        }
        window.push(b);
        if window.as_slice() == needle {
            return Ok(());
        }
    }
}

async fn read_xmpp_features_starttls<S>(
    stream: &mut S,
    remaining_budget: &mut usize,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut acc = Vec::with_capacity(512);
    loop {
        let Some(b) = read_byte_budgeted(stream, "xmpp", remaining_budget).await? else {
            return Err(StartTlsError::Rejected {
                protocol: "xmpp",
                detail: "unexpected EOF waiting for </stream:features>".into(),
            });
        };
        acc.push(b);
        let text = String::from_utf8_lossy(&acc);
        if text.contains("<failure") || text.contains("</stream:error>") {
            return Err(StartTlsError::Rejected {
                protocol: "xmpp",
                detail: "server returned XMPP error before STARTTLS".into(),
            });
        }
        if text.contains("</stream:features>") {
            if text.contains("<starttls") {
                return Ok(());
            }
            return Err(StartTlsError::Rejected {
                protocol: "xmpp",
                detail: "server did not advertise <starttls> in stream features".into(),
            });
        }
    }
}

async fn read_xmpp_proceed<S>(
    stream: &mut S,
    remaining_budget: &mut usize,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut acc = Vec::with_capacity(128);
    loop {
        let Some(b) = read_byte_budgeted(stream, "xmpp", remaining_budget).await? else {
            return Err(StartTlsError::Rejected {
                protocol: "xmpp",
                detail: "unexpected EOF waiting for <proceed/>".into(),
            });
        };
        acc.push(b);
        let text = String::from_utf8_lossy(&acc);
        if text.contains("<failure") || text.contains("</stream:error>") {
            return Err(StartTlsError::Rejected {
                protocol: "xmpp",
                detail: "server rejected XMPP STARTTLS with <failure>".into(),
            });
        }
        if let Some(idx) = text.find("<proceed") {
            let tail = &text[idx..];
            if tail.contains("/>") || tail.contains("</proceed>") {
                return Ok(());
            }
        }
    }
}

async fn read_ber_length<S>(
    stream: &mut S,
    out: &mut Vec<u8>,
) -> Result<usize, StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut first = [0u8; 1];
    stream.read_exact(&mut first).await?;
    out.push(first[0]);
    if (first[0] & 0x80) == 0 {
        return Ok(first[0] as usize);
    }
    let count = (first[0] & 0x7f) as usize;
    if count == 0 || count > 4 {
        return Err(StartTlsError::Rejected {
            protocol: "ldap",
            detail: "unsupported BER length encoding in LDAP response".into(),
        });
    }
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes[..count]).await?;
    out.extend_from_slice(&len_bytes[..count]);
    let mut val = 0usize;
    for &b in &len_bytes[..count] {
        val = (val << 8) | (b as usize);
    }
    Ok(val)
}

fn decode_ber_tlv(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = buf.first()?;
    let &len0 = buf.get(1)?;
    let (hdr_len, len) = if (len0 & 0x80) == 0 {
        (2usize, len0 as usize)
    } else {
        let count = (len0 & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count {
            return None;
        }
        let mut v = 0usize;
        for &b in &buf[2..2 + count] {
            v = (v << 8) | (b as usize);
        }
        (2 + count, v)
    };
    let end = hdr_len.checked_add(len)?;
    if buf.len() < end {
        return None;
    }
    Some((tag, &buf[hdr_len..end], &buf[end..]))
}

async fn read_ldap_starttls_response<S>(stream: &mut S) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    let mut msg = Vec::with_capacity(64);
    let mut tag = [0u8; 1];
    stream.read_exact(&mut tag).await?;
    msg.push(tag[0]);
    if tag[0] != 0x30 {
        return Err(StartTlsError::Rejected {
            protocol: "ldap",
            detail: format!("expected LDAP SEQUENCE tag 0x30, got 0x{:02x}", tag[0]),
        });
    }
    let body_len = read_ber_length(stream, &mut msg).await?;
    if body_len > MAX_LDAP_RESPONSE_BYTES {
        return Err(StartTlsError::Rejected {
            protocol: "ldap",
            detail: format!("LDAP response too large ({body_len} bytes)"),
        });
    }
    let start = msg.len();
    msg.resize(start + body_len, 0);
    stream.read_exact(&mut msg[start..]).await?;

    let (_, seq_body, _) = decode_ber_tlv(&msg).ok_or_else(|| StartTlsError::Rejected {
        protocol: "ldap",
        detail: "malformed LDAPMessage DER".into(),
    })?;
    // Skip messageID INTEGER (0x02)
    let (id_tag, _, rest) = decode_ber_tlv(seq_body).ok_or_else(|| StartTlsError::Rejected {
        protocol: "ldap",
        detail: "missing LDAP messageID".into(),
    })?;
    if id_tag != 0x02 {
        return Err(StartTlsError::Rejected {
            protocol: "ldap",
            detail: "invalid LDAP messageID tag".into(),
        });
    }
    // ExtendedResponse [APPLICATION 24] = 0x78
    let (op_tag, op_body, _) = decode_ber_tlv(rest).ok_or_else(|| StartTlsError::Rejected {
        protocol: "ldap",
        detail: "missing LDAP ExtendedResponse".into(),
    })?;
    if op_tag != 0x78 {
        return Err(StartTlsError::Rejected {
            protocol: "ldap",
            detail: format!("expected LDAP ExtendedResponse 0x78, got 0x{op_tag:02x}"),
        });
    }
    // First field: resultCode ENUMERATED (0x0a), success == 0
    let (rc_tag, rc_val, _) = decode_ber_tlv(op_body).ok_or_else(|| StartTlsError::Rejected {
        protocol: "ldap",
        detail: "missing LDAP resultCode".into(),
    })?;
    if rc_tag == 0x0a && rc_val == [0x00] {
        return Ok(());
    }
    Err(StartTlsError::Rejected {
        protocol: "ldap",
        detail: format!("LDAP StartTLS ExtendedResponse resultCode != success(0) (tag=0x{rc_tag:02x}, val={rc_val:?})"),
    })
}

async fn read_until_sieve_ok<S>(
    stream: &mut S,
    remaining_budget: &mut usize,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    for _ in 0..MAX_STARTTLS_LINES {
        let line = read_line_limited(stream, "sieve", MAX_STARTTLS_LINE_BYTES, remaining_budget)
            .await?
            .ok_or_else(|| StartTlsError::Rejected {
                protocol: "sieve",
                detail: "unexpected EOF waiting for OK".into(),
            })?;
        let upper = line.to_ascii_uppercase();
        let trimmed = upper.trim_end_matches(['\r', '\n']);
        if trimmed == "OK" || trimmed.starts_with("OK ") {
            return Ok(());
        }
        if trimmed == "NO"
            || trimmed.starts_with("NO ")
            || trimmed == "BYE"
            || trimmed.starts_with("BYE ")
        {
            return Err(StartTlsError::Rejected {
                protocol: "sieve",
                detail: line.trim().to_string(),
            });
        }
    }
    Err(StartTlsError::Rejected {
        protocol: "sieve",
        detail: "ManageSieve response exceeded line limit".into(),
    })
}

async fn read_smtp_multiline<S>(
    stream: &mut S,
    expected_code: &str,
    protocol: &'static str,
    remaining_budget: &mut usize,
) -> Result<(), StartTlsError>
where
    S: AsyncRead + Unpin + ?Sized,
{
    for _ in 0..MAX_STARTTLS_LINES {
        let line = read_line_limited(stream, protocol, MAX_STARTTLS_LINE_BYTES, remaining_budget)
            .await?
            .ok_or_else(|| StartTlsError::Rejected {
                protocol,
                detail: "unexpected EOF waiting for reply".into(),
            })?;
        if !line.starts_with(expected_code) {
            return Err(StartTlsError::Rejected {
                protocol,
                detail: line.trim().to_string(),
            });
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let bytes = trimmed.as_bytes();
        if bytes.len() == 3 || (bytes.len() >= 4 && bytes[3] == b' ') {
            return Ok(());
        }
        if bytes.len() >= 4 && bytes[3] != b'-' {
            return Err(StartTlsError::Rejected {
                protocol,
                detail: line.trim().to_string(),
            });
        }
    }
    Err(StartTlsError::Rejected {
        protocol,
        detail: "multi-line reply exceeded line limit".into(),
    })
}
