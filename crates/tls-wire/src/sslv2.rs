use crate::tlv::WireError;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SslV2CipherInfo {
    pub spec: u32,
    pub name: &'static str,
    pub cipher_bits: u16,
    pub is_export: bool,
}

/// Standard SSLv2 24-bit cipher-spec entries (13 suites, derived from testssl.sh `etc/cipher-mapping.txt`, GPL-2.0-only).
pub const SSLV2_CIPHERS: &[SslV2CipherInfo] = &[
    SslV2CipherInfo { spec: 0x000000, name: "SSL_CK_NULL_WITH_MD5", cipher_bits: 0, is_export: true },
    SslV2CipherInfo { spec: 0x010080, name: "SSL_CK_RC4_128_WITH_MD5", cipher_bits: 128, is_export: false },
    SslV2CipherInfo { spec: 0x020080, name: "SSL_CK_RC4_128_EXPORT40_WITH_MD5", cipher_bits: 40, is_export: true },
    SslV2CipherInfo { spec: 0x030080, name: "SSL_CK_RC2_128_CBC_WITH_MD5", cipher_bits: 128, is_export: false },
    SslV2CipherInfo { spec: 0x040080, name: "SSL_CK_RC2_128_CBC_EXPORT40_WITH_MD5", cipher_bits: 40, is_export: true },
    SslV2CipherInfo { spec: 0x050080, name: "SSL_CK_IDEA_128_CBC_WITH_MD5", cipher_bits: 128, is_export: false },
    SslV2CipherInfo { spec: 0x060040, name: "SSL_CK_DES_64_CBC_WITH_MD5", cipher_bits: 56, is_export: false },
    SslV2CipherInfo { spec: 0x060140, name: "SSL_CK_DES_64_CBC_WITH_SHA", cipher_bits: 56, is_export: false },
    SslV2CipherInfo { spec: 0x0700c0, name: "SSL_CK_DES_192_EDE3_CBC_WITH_MD5", cipher_bits: 112, is_export: false },
    SslV2CipherInfo { spec: 0x0701c0, name: "SSL_CK_DES_192_EDE3_CBC_WITH_SHA", cipher_bits: 112, is_export: false },
    SslV2CipherInfo { spec: 0x080080, name: "SSL_CK_RC4_64_WITH_MD5", cipher_bits: 64, is_export: false },
    SslV2CipherInfo { spec: 0xff8000, name: "SSL_CK_DES_64_CFB64_WITH_MD5_1", cipher_bits: 64, is_export: false },
    SslV2CipherInfo { spec: 0xff8010, name: "SSL_CK_NULL", cipher_bits: 0, is_export: false },
];

pub fn lookup_sslv2_cipher(spec: u32) -> Option<&'static SslV2CipherInfo> {
    SSLV2_CIPHERS.iter().find(|c| c.spec == spec)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SslV2ServerHello {
    pub session_id_hit: bool,
    pub cert_type: u8,
    pub server_version: u16,
    pub certificate_der: Vec<u8>,
    pub cipher_specs: Vec<u32>,
    pub connection_id: Vec<u8>,
}

/// Builds a raw SSLv2 CLIENT-HELLO record (2-byte length header with 0x8000 bit set).
pub fn build_sslv2_client_hello(ciphers: &[u32]) -> Result<Vec<u8>, WireError> {
    let specs: &[SslV2CipherInfo] = SSLV2_CIPHERS;
    let cipher_bytes_len = if ciphers.is_empty() {
        specs.len() * 3
    } else {
        ciphers.len() * 3
    };
    let challenge = [
        0x54, 0x45, 0x53, 0x54, 0x53, 0x53, 0x4c, 0x32, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08,
    ];
    // msg_type(1) + version(2) + cipher_specs_len(2) + sid_len(2) + challenge_len(2)
    let body_len = 9 + cipher_bytes_len + challenge.len();
    if body_len > 0x7fff {
        return Err(WireError::LengthOverflow("SSLv2 ClientHello too large"));
    }

    let mut out = Vec::with_capacity(2 + body_len);
    let hdr = 0x8000u16 | (body_len as u16);
    out.extend_from_slice(&hdr.to_be_bytes());
    out.push(0x01); // CLIENT-HELLO
    out.extend_from_slice(&0x0002u16.to_be_bytes()); // SSLv2
    out.extend_from_slice(&(cipher_bytes_len as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // session_id_length
    out.extend_from_slice(&(challenge.len() as u16).to_be_bytes());

    if ciphers.is_empty() {
        for c in specs {
            out.push(((c.spec >> 16) & 0xff) as u8);
            out.push(((c.spec >> 8) & 0xff) as u8);
            out.push((c.spec & 0xff) as u8);
        }
    } else {
        for &spec in ciphers {
            out.push(((spec >> 16) & 0xff) as u8);
            out.push(((spec >> 8) & 0xff) as u8);
            out.push((spec & 0xff) as u8);
        }
    }
    out.extend_from_slice(&challenge);
    Ok(out)
}

/// Attempts to parse an SSLv2 SERVER-HELLO from `buf`.
/// Returns `Ok(None)` when more bytes are needed, or `Err` if the buffer is clearly not SSLv2.
pub fn parse_sslv2_server_hello(buf: &[u8]) -> Result<Option<SslV2ServerHello>, WireError> {
    if buf.len() < 2 {
        return Ok(None);
    }

    // Reject TLS records (0x14..=0x18 with major version 0x03) immediately.
    if matches!(buf[0], 0x14..=0x18) && buf[1] == 0x03 {
        return Err(WireError::UnexpectedRecordType(buf[0]));
    }

    let (header_len, rec_len, padding_len) = if (buf[0] & 0x80) != 0 {
        let len = (((buf[0] & 0x7f) as usize) << 8) | (buf[1] as usize);
        if !(11..=16384).contains(&len) {
            return Err(WireError::MalformedHandshake(
                "implausible SSLv2 record length",
            ));
        }
        if buf.len() >= 3 && buf[2] != 0x04 && buf[2] != 0x00 {
            return Err(WireError::UnexpectedHandshakeType(buf[2]));
        }
        // Fail fast on a 2-byte record header carrying an implausible server_version.
        if buf.len() >= 7 && buf[2] == 0x04 {
            let ver = u16::from_be_bytes([buf[5], buf[6]]);
            if ver != 0x0002 {
                return Err(WireError::MalformedHandshake(
                    "SSLv2 server version mismatch",
                ));
            }
        }
        (2usize, len, 0usize)
    } else {
        // In a 3-byte SSLv2 header, buf[0..2] encodes is_escape (0x40) + 14-bit length,
        // buf[2] is padding_len, and buf[3] is msg_type. Validate length as soon as 2 bytes arrive.
        let is_escape = (buf[0] & 0x40) != 0;
        let len = (((buf[0] & 0x3f) as usize) << 8) | (buf[1] as usize);
        if is_escape || !(11..=16384).contains(&len) {
            return Err(WireError::MalformedHandshake(
                "implausible SSLv2 record header",
            ));
        }
        if buf.len() >= 3 {
            let pad = buf[2] as usize;
            if pad >= len || len - pad < 11 {
                return Err(WireError::MalformedHandshake(
                    "implausible SSLv2 padding length",
                ));
            }
            if buf.len() >= 4 {
                if buf[3] != 0x04 && buf[3] != 0x00 {
                    return Err(WireError::UnexpectedHandshakeType(buf[3]));
                }
                if buf.len() >= 8 && buf[3] == 0x04 {
                    let ver = u16::from_be_bytes([buf[6], buf[7]]);
                    if ver != 0x0002 {
                        return Err(WireError::MalformedHandshake(
                            "SSLv2 server version mismatch",
                        ));
                    }
                }
            } else {
                return Ok(None);
            }
            (3usize, len, pad)
        } else {
            return Ok(None);
        }
    };

    if buf.len() < header_len + rec_len {
        return Ok(None);
    }

    let msg_len = rec_len - padding_len;
    let body = &buf[header_len..header_len + msg_len];
    // msg_type(1) + session_id_hit(1) + cert_type(1) + server_version(2) + cert_len(2) + cipher_len(2) + conn_id_len(2) = 11
    if body.len() < 11 {
        return Err(WireError::Truncated {
            needed: 11,
            available: body.len(),
        });
    }
    if body[0] != 0x04 {
        return Err(WireError::UnexpectedHandshakeType(body[0]));
    }

    let session_id_hit = body[1] != 0;
    let cert_type = body[2];
    let server_version = u16::from_be_bytes([body[3], body[4]]);
    if server_version != 0x0002 {
        return Err(WireError::MalformedHandshake(
            "SSLv2 server version mismatch",
        ));
    }

    let cert_len = u16::from_be_bytes([body[5], body[6]]) as usize;
    let cipher_len = u16::from_be_bytes([body[7], body[8]]) as usize;
    let conn_id_len = u16::from_be_bytes([body[9], body[10]]) as usize;

    let expected_end = 11 + cert_len + cipher_len + conn_id_len;
    if body.len() < expected_end {
        return Err(WireError::Truncated {
            needed: expected_end,
            available: body.len(),
        });
    }
    if body.len() != expected_end {
        return Err(WireError::MalformedHandshake(
            "SSLv2 SERVER-HELLO trailing bytes mismatch",
        ));
    }

    let mut pos = 11;
    let certificate_der = body[pos..pos + cert_len].to_vec();
    pos += cert_len;

    if cipher_len % 3 != 0 {
        return Err(WireError::MalformedHandshake(
            "SSLv2 cipher_specs length not divisible by 3",
        ));
    }
    let mut cipher_specs = Vec::with_capacity(cipher_len / 3);
    for chunk in body[pos..pos + cipher_len].chunks_exact(3) {
        let spec = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        cipher_specs.push(spec);
    }
    pos += cipher_len;

    let connection_id = body[pos..pos + conn_id_len].to_vec();

    Ok(Some(SslV2ServerHello {
        session_id_hit,
        cert_type,
        server_version,
        certificate_der,
        cipher_specs,
        connection_id,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_sslv2_client_and_server_hello() {
        assert_eq!(SSLV2_CIPHERS.len(), 13);
        let mut seen = std::collections::HashSet::new();
        for c in SSLV2_CIPHERS {
            assert!(seen.insert(c.spec), "duplicate SSLv2 spec 0x{:06x}", c.spec);
        }
        let ch = build_sslv2_client_hello(&[]).expect("builds SSLv2 ClientHello");
        assert_eq!(ch.len(), 2 + 9 + 13 * 3 + 16); // 66 bytes total
        assert_eq!(ch[0] & 0x80, 0x80);
        assert_eq!(ch[2], 0x01);
        assert_eq!(&ch[3..5], &[0x00, 0x02]);

        let mut body = Vec::new();
        body.push(0x04); // SERVER-HELLO
        body.push(0x00); // session_id_hit
        body.push(0x01); // X.509 cert
        body.extend_from_slice(&0x0002u16.to_be_bytes());
        body.extend_from_slice(&3u16.to_be_bytes()); // cert_len
        body.extend_from_slice(&6u16.to_be_bytes()); // cipher_len
        body.extend_from_slice(&4u16.to_be_bytes()); // conn_id_len
        body.extend_from_slice(&[0x30, 0x82, 0x01]);
        body.extend_from_slice(&[0x01, 0x00, 0x80, 0x07, 0x00, 0xc0]);
        body.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);

        let mut rec = Vec::new();
        rec.extend_from_slice(&(0x8000u16 | (body.len() as u16)).to_be_bytes());
        rec.extend_from_slice(&body);

        let parsed = parse_sslv2_server_hello(&rec)
            .expect("parses cleanly")
            .expect("complete SSLv2 ServerHello");
        assert_eq!(parsed.server_version, 0x0002);
        assert_eq!(parsed.cipher_specs, vec![0x010080, 0x0700c0]);
        assert_eq!(parsed.certificate_der, vec![0x30, 0x82, 0x01]);
    }

    #[test]
    fn rejects_plaintext_and_implausible_sslv2_replies() {
        assert!(parse_sslv2_server_hello(b"HTTP/1.1 400 Bad Request").is_err());
        assert!(parse_sslv2_server_hello(b"SSH-2.0-OpenSSH").is_err());
        assert!(parse_sslv2_server_hello(b"\x00\x05").is_err()); // 3-byte header len < 11
        assert!(parse_sslv2_server_hello(b"\x40\x20").is_err()); // 3-byte header is_escape set
        assert!(parse_sslv2_server_hello(b"OK").is_err()); // 0x4f has is_escape bit set (0x40)
        assert!(parse_sslv2_server_hello(b"HT").is_err()); // 0x48 has is_escape bit set (0x40)
        assert!(parse_sslv2_server_hello(b"SS").is_err()); // 0x53 has is_escape bit set (0x40)
        assert!(parse_sslv2_server_hello(b"\x14\x03").is_err()); // TLS CCS
        assert!(parse_sslv2_server_hello(b"\x15\x03").is_err()); // TLS Alert
        assert!(parse_sslv2_server_hello(b"\x16\x03").is_err()); // TLS Handshake
        assert!(parse_sslv2_server_hello(b"\x18\x03").is_err()); // TLS Heartbeat
        assert!(parse_sslv2_server_hello(&[0x80, 0x03, 0x00, 0x00, 0x01]).is_err()); // len < 11
        assert!(parse_sslv2_server_hello(&[0xff, 0xff, 0x04]).is_err()); // len > 16384
        assert!(parse_sslv2_server_hello(&[0x80, 0x20, 0x48]).is_err()); // bad msg_type
        assert!(parse_sslv2_server_hello(&[0x80, 0x20, 0x04, 0x00, 0x01, 0x03, 0x03]).is_err()); // bad server_version
        assert_eq!(parse_sslv2_server_hello(&[0x80, 0x20, 0x04]).unwrap(), None);
        assert_eq!(parse_sslv2_server_hello(&[0x80, 0x20, 0x00]).unwrap(), None);
    }

    #[test]
    fn parses_padded_three_byte_sslv2_header() {
        let mut msg = vec![0x04, 0x00, 0x01, 0x00, 0x02];
        msg.extend_from_slice(&0u16.to_be_bytes());
        msg.extend_from_slice(&3u16.to_be_bytes());
        msg.extend_from_slice(&4u16.to_be_bytes());
        msg.extend_from_slice(&[0x01, 0x00, 0x80, 1, 2, 3, 4]); // 18 bytes
        let padding = [0xaa, 0xbb]; // 2 bytes padding -> rec_len = 20

        let mut rec = vec![0x00, (msg.len() + padding.len()) as u8, padding.len() as u8];
        rec.extend_from_slice(&msg);
        rec.extend_from_slice(&padding);

        assert_eq!(parse_sslv2_server_hello(&rec[..3]).unwrap(), None);
        assert!(parse_sslv2_server_hello(&[0x00, 0x20, 0x02, 0x48]).is_err());
        assert!(parse_sslv2_server_hello(&[0x00, 0x20, 0x02, 0x04, 0x00, 0x01, 0x03, 0x03]).is_err());
        // Impossible padding: padding_len >= rec_len or rec_len - padding_len < 11
        assert!(parse_sslv2_server_hello(&[0x00, 0x10, 0x10]).is_err());
        assert!(parse_sslv2_server_hello(&[0x00, 0x10, 0x11]).is_err());
        assert!(parse_sslv2_server_hello(&[0x00, 0x10, 0x06]).is_err()); // 16 - 6 = 10 < 11
        // Trailing unpadded bytes inside msg_len must fail.
        let mut extra = vec![0x00, (msg.len() + 2) as u8, 0x00];
        extra.extend_from_slice(&msg);
        extra.extend_from_slice(&padding);
        assert!(parse_sslv2_server_hello(&extra).is_err());

        let parsed = parse_sslv2_server_hello(&rec).unwrap().unwrap();
        assert_eq!(parsed.server_version, 0x0002);
        assert_eq!(parsed.cipher_specs, vec![0x010080]);
    }
}
