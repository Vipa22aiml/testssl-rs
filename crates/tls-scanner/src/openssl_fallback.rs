use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_OPENSSL_OUTPUT_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LegacyOpensslResult {
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub leaf_chain_pem: Option<String>,
    pub raw_headers: Option<String>,
    pub stderr_note: Option<String>,
}

fn validate_safe_host_arg(value: &str, label: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("empty {label} for --openssl fallback"));
    }
    if value.starts_with('-') {
        return Err(format!(
            "refusing leading-'-' {label} '{value}' for --openssl fallback"
        ));
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!(
            "refusing whitespace/control characters in {label} for --openssl fallback"
        ));
    }
    Ok(())
}

fn read_capped<R: Read>(mut reader: R, cap: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::with_capacity(4096.min(cap));
    let mut chunk = [0u8; 4096];
    loop {
        if out.len() >= cap {
            break;
        }
        let max_read = (cap - out.len()).min(chunk.len());
        let n = reader.read(&mut chunk[..max_read])?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

fn extract_pem_chain(stdout: &str) -> Option<String> {
    let mut chain = String::new();
    let mut rest = stdout;
    while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
        let from_start = &rest[start..];
        let Some(end_rel) = from_start.find("-----END CERTIFICATE-----") else {
            break;
        };
        let end = end_rel + "-----END CERTIFICATE-----".len();
        chain.push_str(&from_start[..end]);
        chain.push('\n');
        rest = &from_start[end..];
    }
    (!chain.is_empty()).then_some(chain)
}

fn extract_http_headers_from_stdout(stdout: &str) -> Option<String> {
    let pos = stdout
        .find("HTTP/1.1 ")
        .or_else(|| stdout.find("HTTP/1.0 "))?;
    let tail = &stdout[pos..];
    let end = tail
        .find("\r\n\r\n")
        .or_else(|| tail.find("\n\n"))
        .unwrap_or_else(|| tail.len().min(16 * 1024));
    Some(tail[..end].to_string())
}

fn extract_field(text: &str, prefix: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            let v = rest.trim();
            if !v.is_empty() && v != "(NONE)" && v != "0000" {
                return Some(v.to_string());
            }
        }
    }
    None
}

/// Strictly opt-in legacy HTTPS / chain fallback using a user-supplied `openssl` binary.
/// - NEVER executes via a shell.
/// - Rejects leading-`-` hostnames, whitespace, and control chars.
/// - Sends the HTTP `GET /` payload via stdin only (never secrets in argv).
/// - Bounds execution time and caps stdout/stderr at 256 KiB each.
pub async fn fetch_legacy_https_with_openssl(
    openssl_bin: &Path,
    target: &ScanTarget,
    user_agent: &str,
    read_timeout: Duration,
) -> Result<LegacyOpensslResult, String> {
    validate_safe_host_arg(&target.host, "host")?;
    if let Some(sni) = &target.sni {
        validate_safe_host_arg(sni, "servername")?;
    }
    if user_agent.chars().any(|c| c == '\r' || c == '\n' || c.is_control()) {
        return Err("refusing control/CR/LF characters in User-Agent for --openssl".into());
    }

    let bin = openssl_bin.to_path_buf();
    let host = target.host.clone();
    let port = target.port;
    let sni = target.sni.clone();
    let ua = user_agent.to_string();
    let budget = read_timeout.max(Duration::from_secs(2));

    tokio::task::spawn_blocking(move || {
        let connect_arg = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };

        let mut cmd = Command::new(&bin);
        cmd.arg("s_client")
            .arg("-connect")
            .arg(&connect_arg)
            .arg("-showcerts")
            .arg("-ign_eof");

        if let Some(name) = &sni {
            cmd.arg("-servername").arg(name);
        } else if host.parse::<IpAddr>().is_err() {
            cmd.arg("-servername").arg(&host);
        } else {
            cmd.arg("-noservername");
        }

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn --openssl {}: {e}", bin.display()))?;

        let host_hdr = if host.parse::<IpAddr>().is_ok() {
            let base = sni.as_deref().unwrap_or(host.as_str());
            match base.parse::<IpAddr>() {
                Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
                _ => base.to_string(),
            }
        } else {
            host.clone()
        };
        let host_hdr = if port == 443 {
            host_hdr
        } else {
            format!("{host_hdr}:{port}")
        };
        let http_req = format!(
            "GET / HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        );

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(http_req.as_bytes());
            let _ = stdin.flush();
            drop(stdin);
        }

        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| "missing stdout pipe for --openssl".to_string())?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| "missing stderr pipe for --openssl".to_string())?;

        let out_thread =
            std::thread::spawn(move || read_capped(stdout_pipe, MAX_OPENSSL_OUTPUT_BYTES));
        let err_thread =
            std::thread::spawn(move || read_capped(stderr_pipe, MAX_OPENSSL_OUTPUT_BYTES));

        let deadline = Instant::now() + budget;
        loop {
            match child.try_wait() {
                Ok(Some(_status)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = out_thread.join();
                        let _ = err_thread.join();
                        return Err(format!("--openssl timed out after {:?}", read_timeout));
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!("--openssl wait error: {e}"));
                }
            }
        }

        let stdout_bytes = out_thread
            .join()
            .map_err(|_| "--openssl stdout reader panicked".to_string())?
            .map_err(|e| format!("--openssl stdout read error: {e}"))?;
        let stderr_bytes = err_thread
            .join()
            .map_err(|_| "--openssl stderr reader panicked".to_string())?
            .map_err(|e| format!("--openssl stderr read error: {e}"))?;

        let stdout = String::from_utf8_lossy(&stdout_bytes);
        let stderr = String::from_utf8_lossy(&stderr_bytes);

        let protocol = extract_field(&stdout, "Protocol  :")
            .or_else(|| extract_field(&stdout, "Protocol:"));
        let cipher = extract_field(&stdout, "Cipher    :")
            .or_else(|| extract_field(&stdout, "Cipher:"));
        let leaf_chain_pem = extract_pem_chain(&stdout);
        let raw_headers = extract_http_headers_from_stdout(&stdout);
        let stderr_trim = stderr.trim();
        let stderr_note = (!stderr_trim.is_empty()).then(|| stderr_trim.to_string());

        if raw_headers.is_none() && leaf_chain_pem.is_none() && protocol.is_none() {
            return Err(
                stderr_note.unwrap_or_else(|| "openssl s_client produced no TLS output".into())
            );
        }

        Ok(LegacyOpensslResult {
            protocol,
            cipher,
            leaf_chain_pem,
            raw_headers,
            stderr_note,
        })
    })
    .await
    .map_err(|e| format!("--openssl worker task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_leading_dash_and_control_chars_without_spawning() {
        let bad_host = ScanTarget {
            host: "-servername".into(),
            port: 443,
            sni: None,
            starttls: crate::target::StartTlsProtocol::None,
            xmpp_host: None,
        };
        let err = fetch_legacy_https_with_openssl(
            Path::new("/nonexistent/openssl"),
            &bad_host,
            "testssl-rs/0.1",
            Duration::from_secs(1),
        )
        .await
        .expect_err("leading dash host must be rejected");
        assert!(err.contains("leading-'-'"));

        let crlf_sni = ScanTarget {
            host: "example.com".into(),
            port: 443,
            sni: Some("bad\r\nhost".into()),
            starttls: crate::target::StartTlsProtocol::None,
            xmpp_host: None,
        };
        let err2 = fetch_legacy_https_with_openssl(
            Path::new("/nonexistent/openssl"),
            &crlf_sni,
            "testssl-rs/0.1",
            Duration::from_secs(1),
        )
        .await
        .expect_err("CRLF sni must be rejected");
        assert!(err2.contains("control"));
    }

    #[test]
    fn extracts_pem_chain_and_http_headers() {
        let sample = "CONNECTED(00000003)\nProtocol  : TLSv1.2\nCipher    : AES128-SHA\n-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\nHTTP/1.1 200 OK\r\nServer: legacy\r\n\r\nbody";
        assert_eq!(
            extract_field(sample, "Protocol  :").as_deref(),
            Some("TLSv1.2")
        );
        assert_eq!(
            extract_field(sample, "Cipher    :").as_deref(),
            Some("AES128-SHA")
        );
        assert!(extract_pem_chain(sample).unwrap().contains("AAAA"));
        assert_eq!(
            extract_http_headers_from_stdout(sample).as_deref(),
            Some("HTTP/1.1 200 OK\r\nServer: legacy")
        );
    }
}
