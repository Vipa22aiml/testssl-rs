use crate::ciphers::{KeyExchange, TlsVersion, lookup_cipher};
use crate::tlv::{
    AlpnExt, EXT_ALPN, EXT_COMPRESS_CERTIFICATE, EXT_ENCRYPT_THEN_MAC,
    EXT_EXTENDED_MASTER_SECRET, EXT_HEARTBEAT, EXT_KEY_SHARE, EXT_NPN, EXT_RENEGOTIATION_INFO,
    EXT_SESSION_TICKET, EXT_SIGNED_CERT_TIMESTAMP, EXT_STATUS_REQUEST, EXT_SUPPORTED_VERSIONS,
    HrrKeyShareExt, SelectedVersionExt, ServerKeyShareExt, TlvIter, TlvReadable, WireError,
};
use serde::{Deserialize, Serialize};

/// RFC 8446 Section 4.1.3 fixed Random value indicating HelloRetryRequest.
pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// RFC 8446 Section 4.1.3 downgrade canary trailing bytes in ServerHello.random[24..32].
const DOWNGRADE_CANARY_TLS12: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
const DOWNGRADE_CANARY_TLS11_OR_LOWER: [u8; 8] = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordContentType {
    ChangeCipherSpec,
    Alert,
    Handshake,
    ApplicationData,
    Unknown(u8),
}

impl From<u8> for RecordContentType {
    fn from(val: u8) -> Self {
        match val {
            0x14 => Self::ChangeCipherSpec,
            0x15 => Self::Alert,
            0x16 => Self::Handshake,
            0x17 => Self::ApplicationData,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecord<'a> {
    pub content_type: RecordContentType,
    pub record_version: u16,
    pub fragment: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertLevel {
    Warning,
    Fatal,
    Unknown(u8),
}

impl From<u8> for AlertLevel {
    fn from(val: u8) -> Self {
        match val {
            1 => Self::Warning,
            2 => Self::Fatal,
            other => Self::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertDescription {
    CloseNotify,
    UnexpectedMessage,
    BadRecordMac,
    DecryptionFailed,
    RecordOverflow,
    DecompressionFailure,
    HandshakeFailure,
    NoCertificate,
    BadCertificate,
    UnsupportedCertificate,
    CertificateRevoked,
    CertificateExpired,
    CertificateUnknown,
    IllegalParameter,
    UnknownCa,
    AccessDenied,
    DecodeError,
    DecryptError,
    ProtocolVersion,
    InsufficientSecurity,
    InternalError,
    InappropriateFallback,
    UserCanceled,
    NoRenegotiation,
    MissingExtension,
    UnsupportedExtension,
    UnrecognizedName,
    NoApplicationProtocol,
    Other(u8),
}

impl AlertDescription {
    pub const fn from_u8(code: u8) -> Self {
        match code {
            0 => Self::CloseNotify,
            10 => Self::UnexpectedMessage,
            20 => Self::BadRecordMac,
            21 => Self::DecryptionFailed,
            22 => Self::RecordOverflow,
            30 => Self::DecompressionFailure,
            40 => Self::HandshakeFailure,
            41 => Self::NoCertificate,
            42 => Self::BadCertificate,
            43 => Self::UnsupportedCertificate,
            44 => Self::CertificateRevoked,
            45 => Self::CertificateExpired,
            46 => Self::CertificateUnknown,
            47 => Self::IllegalParameter,
            48 => Self::UnknownCa,
            49 => Self::AccessDenied,
            50 => Self::DecodeError,
            51 => Self::DecryptError,
            70 => Self::ProtocolVersion,
            71 => Self::InsufficientSecurity,
            80 => Self::InternalError,
            86 => Self::InappropriateFallback,
            90 => Self::UserCanceled,
            100 => Self::NoRenegotiation,
            109 => Self::MissingExtension,
            110 => Self::UnsupportedExtension,
            112 => Self::UnrecognizedName,
            120 => Self::NoApplicationProtocol,
            other => Self::Other(other),
        }
    }

    pub const fn code(self) -> u8 {
        match self {
            Self::CloseNotify => 0,
            Self::UnexpectedMessage => 10,
            Self::BadRecordMac => 20,
            Self::DecryptionFailed => 21,
            Self::RecordOverflow => 22,
            Self::DecompressionFailure => 30,
            Self::HandshakeFailure => 40,
            Self::NoCertificate => 41,
            Self::BadCertificate => 42,
            Self::UnsupportedCertificate => 43,
            Self::CertificateRevoked => 44,
            Self::CertificateExpired => 45,
            Self::CertificateUnknown => 46,
            Self::IllegalParameter => 47,
            Self::UnknownCa => 48,
            Self::AccessDenied => 49,
            Self::DecodeError => 50,
            Self::DecryptError => 51,
            Self::ProtocolVersion => 70,
            Self::InsufficientSecurity => 71,
            Self::InternalError => 80,
            Self::InappropriateFallback => 86,
            Self::UserCanceled => 90,
            Self::NoRenegotiation => 100,
            Self::MissingExtension => 109,
            Self::UnsupportedExtension => 110,
            Self::UnrecognizedName => 112,
            Self::NoApplicationProtocol => 120,
            Self::Other(c) => c,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::CloseNotify => "close_notify",
            Self::UnexpectedMessage => "unexpected_message",
            Self::BadRecordMac => "bad_record_mac",
            Self::DecryptionFailed => "decryption_failed",
            Self::RecordOverflow => "record_overflow",
            Self::DecompressionFailure => "decompression_failure",
            Self::HandshakeFailure => "handshake_failure",
            Self::NoCertificate => "no_certificate",
            Self::BadCertificate => "bad_certificate",
            Self::UnsupportedCertificate => "unsupported_certificate",
            Self::CertificateRevoked => "certificate_revoked",
            Self::CertificateExpired => "certificate_expired",
            Self::CertificateUnknown => "certificate_unknown",
            Self::IllegalParameter => "illegal_parameter",
            Self::UnknownCa => "unknown_ca",
            Self::AccessDenied => "access_denied",
            Self::DecodeError => "decode_error",
            Self::DecryptError => "decrypt_error",
            Self::ProtocolVersion => "protocol_version",
            Self::InsufficientSecurity => "insufficient_security",
            Self::InternalError => "internal_error",
            Self::InappropriateFallback => "inappropriate_fallback",
            Self::UserCanceled => "user_canceled",
            Self::NoRenegotiation => "no_renegotiation",
            Self::MissingExtension => "missing_extension",
            Self::UnsupportedExtension => "unsupported_extension",
            Self::UnrecognizedName => "unrecognized_name",
            Self::NoApplicationProtocol => "no_application_protocol",
            Self::Other(_) => "other_alert",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsAlert {
    pub level: AlertLevel,
    pub description: AlertDescription,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DowngradeSentinel {
    None,
    Tls12Protected,
    Tls11OrLowerProtected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerHello {
    pub legacy_version: u16,
    pub negotiated_version: Option<TlsVersion>,
    pub is_hello_retry_request: bool,
    pub downgrade_sentinel: DowngradeSentinel,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression_method: u8,
    pub selected_key_share_group: Option<u16>,
    pub alpn_protocol: Option<String>,
    pub renegotiation_info_present: bool,
    pub ocsp_stapling_ext: bool,
    pub encrypt_then_mac: bool,
    pub extended_master_secret: bool,
    pub sct_ext_present: bool,
    pub session_ticket_ext_present: bool,
    pub heartbeat_mode: Option<u8>,
    pub npn_offered: bool,
    pub cert_compression_alg: Option<u16>,
    pub grease_echoed: bool,
    pub extension_ids: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServerKeyExchangeInfo {
    EcdheNamedCurve { curve_id: u16 },
    DheParams { prime_bits: usize },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerFlight {
    pub server_hello: Option<ServerHello>,
    pub certificates_der: Vec<Vec<u8>>,
    pub ocsp_response_der: Option<Vec<u8>>,
    pub new_session_ticket_received: bool,
    pub new_session_ticket: Option<Vec<u8>>,
    pub server_key_exchange: Option<ServerKeyExchangeInfo>,
    /// Leading-`0x00`-stripped big-endian DHE modulus `p` from ServerKeyExchange, when present.
    pub dhe_prime_bytes: Option<Vec<u8>>,
    pub server_hello_done: bool,
    pub received_ccs: bool,
    pub received_encrypted_data: bool,
    pub received_heartbeat_response: bool,
    pub alerts: Vec<TlsAlert>,
    pub records_parsed: usize,
    pub bytes_consumed: usize,
    pub trailing_incomplete_bytes: usize,
}

impl ServerFlight {
    /// Returns true when the server response has reached a clean handshake decision point
    /// (fatal alert, TLS <= 1.2 ServerHelloDone, HelloRetryRequest, or TLS 1.3 ServerHello + encrypted flight).
    pub fn is_complete(&self) -> bool {
        if self
            .alerts
            .iter()
            .any(|a| a.level == AlertLevel::Fatal || a.description == AlertDescription::CloseNotify)
        {
            return true;
        }
        if self.server_hello_done {
            return true;
        }
        if self.received_heartbeat_response {
            return true;
        }
        if self.received_ccs && self.received_encrypted_data && self.server_hello.is_some() {
            return true;
        }
        if let Some(sh) = &self.server_hello {
            if sh.is_hello_retry_request {
                return true;
            }
            if sh.negotiated_version == Some(TlsVersion::Tls13) && self.received_encrypted_data {
                return true;
            }
        }
        false
    }
}

pub struct ScannedRecords<'a> {
    pub records: Vec<TlsRecord<'a>>,
    pub bytes_consumed: usize,
    pub trailing_incomplete_bytes: usize,
}

/// Returns `true` when `buf` starts with a plausible 5-byte TLS record header
/// (`content_type` in `0x14..=0x18`, major version `0x03`, fragment length `<= 18432`).
pub fn validate_record_header(buf: &[u8]) -> bool {
    if buf.len() < 5 {
        return false;
    }
    if !matches!(buf[0], 0x14..=0x18) || buf[1] != 0x03 {
        return false;
    }
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    len <= 18432
}

/// Scans zero or more complete 5-byte TLS records from a TCP receive buffer.
pub fn scan_records(buf: &[u8]) -> ScannedRecords<'_> {
    let mut records = Vec::new();
    let mut pos = 0usize;

    while pos + 5 <= buf.len() {
        if !validate_record_header(&buf[pos..]) {
            break;
        }
        let content_type = RecordContentType::from(buf[pos]);
        let record_version = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]);
        let len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
        if pos + 5 + len > buf.len() {
            break;
        }
        let fragment = &buf[pos + 5..pos + 5 + len];
        records.push(TlsRecord {
            content_type,
            record_version,
            fragment,
        });
        pos += 5 + len;
    }

    ScannedRecords {
        records,
        bytes_consumed: pos,
        trailing_incomplete_bytes: buf.len() - pos,
    }
}

/// Parses a complete ServerHello handshake body (after the 4-byte Handshake header).
pub fn parse_server_hello_body(body: &[u8]) -> Result<ServerHello, WireError> {
    // legacy_version(2) + random(32) + sid_len(1) = 35
    if body.len() < 35 {
        return Err(WireError::Truncated {
            needed: 35,
            available: body.len(),
        });
    }

    let legacy_version = u16::from_be_bytes([body[0], body[1]]);
    let mut random = [0u8; 32];
    random.copy_from_slice(&body[2..34]);

    let is_hello_retry_request = random == HRR_RANDOM;

    let sid_len = body[34] as usize;
    let mut pos = 35 + sid_len;
    if body.len() < pos + 3 {
        return Err(WireError::Truncated {
            needed: pos + 3,
            available: body.len(),
        });
    }
    let session_id = body[35..pos].to_vec();
    let cipher_suite = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let compression_method = body[pos + 2];
    pos += 3;

    let mut negotiated_version = TlsVersion::from_wire(legacy_version);
    let mut selected_key_share_group = None;
    let mut alpn_protocol = None;
    let mut renegotiation_info_present = false;
    let mut ocsp_stapling_ext = false;
    let mut encrypt_then_mac = false;
    let mut extended_master_secret = false;
    let mut sct_ext_present = false;
    let mut session_ticket_ext_present = false;
    let mut heartbeat_mode = None;
    let mut npn_offered = false;
    let mut cert_compression_alg = None;
    let mut grease_echoed = (cipher_suite & 0x0f0f) == 0x0a0a;
    let mut extension_ids = Vec::new();

    if pos < body.len() {
        if body.len() < pos + 2 {
            return Err(WireError::Truncated {
                needed: pos + 2,
                available: body.len(),
            });
        }
        let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        if body.len() < pos + ext_total {
            return Err(WireError::Truncated {
                needed: pos + ext_total,
                available: body.len(),
            });
        }

        for ext_res in TlvIter::new(&body[pos..pos + ext_total]) {
            let ext = ext_res?;
            extension_ids.push(ext.ext_type);
            if (ext.ext_type & 0x0f0f) == 0x0a0a {
                grease_echoed = true;
            }
            match ext.ext_type {
                EXT_SUPPORTED_VERSIONS => {
                    let sv = SelectedVersionExt::from_tlv(ext)?;
                    if (sv.version & 0x0f0f) == 0x0a0a {
                        grease_echoed = true;
                    }
                    negotiated_version = TlsVersion::from_wire(sv.version);
                }
                EXT_KEY_SHARE => {
                    if is_hello_retry_request {
                        let hrr = HrrKeyShareExt::from_tlv(ext)?;
                        if (hrr.selected_group & 0x0f0f) == 0x0a0a {
                            grease_echoed = true;
                        }
                        selected_key_share_group = Some(hrr.selected_group);
                    } else {
                        let ks = ServerKeyShareExt::from_tlv(ext)?;
                        if (ks.group & 0x0f0f) == 0x0a0a {
                            grease_echoed = true;
                        }
                        selected_key_share_group = Some(ks.group);
                    }
                }
                EXT_NPN => {
                    npn_offered = true;
                }
                EXT_COMPRESS_CERTIFICATE => {
                    if ext.payload.len() >= 3 && ext.payload[0] as usize >= 2 {
                        cert_compression_alg =
                            Some(u16::from_be_bytes([ext.payload[1], ext.payload[2]]));
                    } else if ext.payload.len() == 2 {
                        cert_compression_alg =
                            Some(u16::from_be_bytes([ext.payload[0], ext.payload[1]]));
                    }
                }
                EXT_ALPN => {
                    let alpn = AlpnExt::from_tlv(ext)?;
                    alpn_protocol = Some(alpn.selected_protocol.to_string());
                }
                EXT_RENEGOTIATION_INFO => {
                    renegotiation_info_present = true;
                }
                EXT_STATUS_REQUEST => {
                    ocsp_stapling_ext = true;
                }
                EXT_ENCRYPT_THEN_MAC => {
                    encrypt_then_mac = true;
                }
                EXT_EXTENDED_MASTER_SECRET => {
                    extended_master_secret = true;
                }
                EXT_SIGNED_CERT_TIMESTAMP => {
                    sct_ext_present = true;
                }
                EXT_SESSION_TICKET => {
                    session_ticket_ext_present = true;
                }
                EXT_HEARTBEAT => {
                    if let Some(&mode) = ext.payload.first() {
                        heartbeat_mode = Some(mode);
                    }
                }
                _ => {}
            }
        }
    }

    let downgrade_sentinel = if negotiated_version == Some(TlsVersion::Tls13) {
        DowngradeSentinel::None
    } else if random[24..32] == DOWNGRADE_CANARY_TLS12 {
        DowngradeSentinel::Tls12Protected
    } else if random[24..32] == DOWNGRADE_CANARY_TLS11_OR_LOWER {
        DowngradeSentinel::Tls11OrLowerProtected
    } else {
        DowngradeSentinel::None
    };

    Ok(ServerHello {
        legacy_version,
        negotiated_version,
        is_hello_retry_request,
        downgrade_sentinel,
        random,
        session_id,
        cipher_suite,
        compression_method,
        selected_key_share_group,
        alpn_protocol,
        renegotiation_info_present,
        ocsp_stapling_ext,
        encrypt_then_mac,
        extended_master_secret,
        sct_ext_present,
        session_ticket_ext_present,
        heartbeat_mode,
        npn_offered,
        cert_compression_alg,
        grease_echoed,
        extension_ids,
    })
}

/// Parses all complete TLS records in `buf` into a unified `ServerFlight` summary.
pub fn parse_server_flight(buf: &[u8]) -> Result<ServerFlight, WireError> {
    let scanned = scan_records(buf);
    let mut flight = ServerFlight {
        records_parsed: scanned.records.len(),
        bytes_consumed: scanned.bytes_consumed,
        trailing_incomplete_bytes: scanned.trailing_incomplete_bytes,
        ..Default::default()
    };

    let mut hs_reassembly = Vec::new();

    for rec in scanned.records {
        match rec.content_type {
            RecordContentType::Alert => {
                if flight.received_ccs
                    && flight
                        .server_hello
                        .as_ref()
                        .and_then(|s| s.negotiated_version)
                        != Some(TlsVersion::Tls13)
                {
                    flight.received_encrypted_data = true;
                    continue;
                }
                for pair in rec.fragment.chunks_exact(2) {
                    flight.alerts.push(TlsAlert {
                        level: AlertLevel::from(pair[0]),
                        description: AlertDescription::from_u8(pair[1]),
                    });
                }
            }
            RecordContentType::ChangeCipherSpec => {
                flight.received_ccs = true;
            }
            RecordContentType::ApplicationData => {
                flight.received_encrypted_data = true;
            }
            RecordContentType::Unknown(0x18) => {
                flight.received_heartbeat_response = true;
            }
            RecordContentType::Handshake => {
                // Once CCS is active in TLS <= 1.2 or TLS 1.3 ServerHello has moved to encrypted records,
                // encrypted handshake records look like opaque Handshake payloads only under TLS <= 1.2 CCS.
                if flight.received_ccs
                    && flight
                        .server_hello
                        .as_ref()
                        .and_then(|s| s.negotiated_version)
                        != Some(TlsVersion::Tls13)
                {
                    flight.received_encrypted_data = true;
                    continue;
                }
                hs_reassembly.extend_from_slice(rec.fragment);
                parse_handshake_stream(&mut hs_reassembly, &mut flight)?;
            }
            RecordContentType::Unknown(_) => {}
        }
    }

    Ok(flight)
}

fn parse_handshake_stream(buf: &mut Vec<u8>, flight: &mut ServerFlight) -> Result<(), WireError> {
    let mut pos = 0usize;
    while pos + 4 <= buf.len() {
        let msg_type = buf[pos];
        let msg_len =
            ((buf[pos + 1] as usize) << 16) | ((buf[pos + 2] as usize) << 8) | (buf[pos + 3] as usize);
        if pos + 4 + msg_len > buf.len() {
            break;
        }
        let body = &buf[pos + 4..pos + 4 + msg_len];
        match msg_type {
            0x02 => {
                flight.server_hello = Some(parse_server_hello_body(body)?);
            }
            0x04 => {
                flight.new_session_ticket_received = true;
                // NewSessionTicket (RFC 5077): lifetime_hint(4) + ticket_len(2) + ticket
                if body.len() >= 6 {
                    let tlen = u16::from_be_bytes([body[4], body[5]]) as usize;
                    if body.len() >= 6 + tlen {
                        flight.new_session_ticket = Some(body[6..6 + tlen].to_vec());
                    }
                }
            }
            0x0b => {
                flight.certificates_der = parse_certificate_list(body)?;
            }
            0x0c => {
                let kex = flight
                    .server_hello
                    .as_ref()
                    .and_then(|sh| lookup_cipher(sh.cipher_suite))
                    .map(|info| info.key_exchange);
                flight.server_key_exchange = Some(parse_server_key_exchange(body, kex));
                if matches!(kex, Some(KeyExchange::Dhe) | Some(KeyExchange::DhAnon))
                    && let Some(trimmed) = parse_server_dh_prime(body)
                {
                    flight.dhe_prime_bytes = Some(trimmed.to_vec());
                }
            }
            0x0e => {
                flight.server_hello_done = true;
            }
            0x16 => {
                // CertificateStatus (RFC 6066): status_type(1) == 0x01 (ocsp), response_len(3), response
                if body.len() >= 4 && body[0] == 0x01 {
                    let rlen = ((body[1] as usize) << 16)
                        | ((body[2] as usize) << 8)
                        | (body[3] as usize);
                    if body.len() >= 4 + rlen {
                        flight.ocsp_response_der = Some(body[4..4 + rlen].to_vec());
                    }
                }
            }
            _ => {}
        }
        pos += 4 + msg_len;
    }

    if pos > 0 {
        buf.drain(..pos);
    }
    Ok(())
}

fn parse_certificate_list(body: &[u8]) -> Result<Vec<Vec<u8>>, WireError> {
    if body.len() < 3 {
        return Err(WireError::Truncated {
            needed: 3,
            available: body.len(),
        });
    }
    let total_len = ((body[0] as usize) << 16) | ((body[1] as usize) << 8) | (body[2] as usize);
    if body.len() < 3 + total_len {
        return Err(WireError::Truncated {
            needed: 3 + total_len,
            available: body.len(),
        });
    }
    let mut certs = Vec::new();
    let mut pos = 3;
    let end = 3 + total_len;
    while pos + 3 <= end {
        let len = ((body[pos] as usize) << 16) | ((body[pos + 1] as usize) << 8) | (body[pos + 2] as usize);
        pos += 3;
        if pos + len > end {
            return Err(WireError::MalformedHandshake(
                "certificate entry exceeds list bounds",
            ));
        }
        certs.push(body[pos..pos + len].to_vec());
        pos += len;
    }
    if pos != end {
        return Err(WireError::MalformedHandshake(
            "certificate list has trailing truncated bytes",
        ));
    }
    Ok(certs)
}

/// Extracts the big-endian DH modulus `p` from `ServerDHParams` with leading `0x00` bytes stripped.
fn parse_server_dh_prime(body: &[u8]) -> Option<&[u8]> {
    if body.len() < 2 {
        return None;
    }
    let p_len = u16::from_be_bytes([body[0], body[1]]) as usize;
    if p_len == 0 || body.len() < 2 + p_len {
        return None;
    }
    let raw = &body[2..2 + p_len];
    let first_nonzero = raw.iter().position(|&b| b != 0)?;
    Some(&raw[first_nonzero..])
}

fn parse_server_key_exchange(body: &[u8], kex: Option<KeyExchange>) -> ServerKeyExchangeInfo {
    match kex {
        Some(KeyExchange::Ecdhe) | Some(KeyExchange::EcdhAnon) => {
            // ServerECDHParams: curve_type(1) == 0x03 (named_curve), named_curve(2)
            if body.len() >= 3 && body[0] == 0x03 {
                let curve_id = u16::from_be_bytes([body[1], body[2]]);
                return ServerKeyExchangeInfo::EcdheNamedCurve { curve_id };
            }
            ServerKeyExchangeInfo::Other
        }
        Some(KeyExchange::Dhe) | Some(KeyExchange::DhAnon) => {
            // ServerDHParams: p_len(2) + p[p_len]
            if body.len() >= 2 {
                let p_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if p_len > 0 && body.len() >= 2 + p_len {
                    let prime = &body[2..2 + p_len];
                    let leading_zeros = prime
                        .iter()
                        .take_while(|&&b| b == 0)
                        .count()
                        * 8
                        + prime
                            .iter()
                            .find(|&&b| b != 0)
                            .map(|b| b.leading_zeros() as usize)
                            .unwrap_or(0);
                    let prime_bits = (p_len * 8).saturating_sub(leading_zeros);
                    return ServerKeyExchangeInfo::DheParams { prime_bits };
                }
            }
            ServerKeyExchangeInfo::Other
        }
        _ => ServerKeyExchangeInfo::Other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_handshake(hs_type: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut hs = Vec::with_capacity(4 + len);
        hs.push(hs_type);
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(body);

        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16);
        rec.extend_from_slice(&0x0303u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_tls13_server_hello_and_hrr() {
        let mut ext = Vec::new();
        // supported_versions = 0x0304
        ext.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        ext.extend_from_slice(&2u16.to_be_bytes());
        ext.extend_from_slice(&0x0304u16.to_be_bytes());
        // key_share = secp256r1 (2-byte HRR form)
        ext.extend_from_slice(&EXT_KEY_SHARE.to_be_bytes());
        ext.extend_from_slice(&2u16.to_be_bytes());
        ext.extend_from_slice(&0x0017u16.to_be_bytes());

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&HRR_RANDOM);
        body.push(0);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let rec = wrap_handshake(0x02, &body);
        let flight = parse_server_flight(&rec).expect("valid HRR flight");
        assert!(flight.is_complete());
        let sh = flight.server_hello.expect("ServerHello present");
        assert!(sh.is_hello_retry_request);
        assert_eq!(sh.negotiated_version, Some(TlsVersion::Tls13));
        assert_eq!(sh.selected_key_share_group, Some(0x0017));
    }

    #[test]
    fn parses_tls12_flight_with_ecdhe_curve_and_alert() {
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x11; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes()); // ECDHE_RSA_AES_128_GCM
        sh_body.push(0);

        let mut wire = wrap_handshake(0x02, &sh_body);
        // ServerKeyExchange: curve_type=0x03, secp256r1=0x0017, point_len=1, point=0x04
        wire.extend_from_slice(&wrap_handshake(0x0c, &[0x03, 0x00, 0x17, 0x01, 0x04]));
        wire.extend_from_slice(&wrap_handshake(0x0e, &[]));

        let flight = parse_server_flight(&wire).expect("valid TLS 1.2 flight");
        assert!(flight.is_complete());
        assert_eq!(
            flight.server_key_exchange,
            Some(ServerKeyExchangeInfo::EcdheNamedCurve { curve_id: 0x0017 })
        );

        let alert_rec = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 86];
        let alert_flight = parse_server_flight(&alert_rec).expect("valid alert");
        assert!(alert_flight.is_complete());
        assert_eq!(
            alert_flight.alerts,
            vec![TlsAlert {
                level: AlertLevel::Fatal,
                description: AlertDescription::InappropriateFallback,
            }]
        );
    }

    #[test]
    fn parses_certificate_status_and_session_ticket_extensions() {
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SESSION_TICKET.to_be_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&EXT_SIGNED_CERT_TIMESTAMP.to_be_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x12; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes());
        sh_body.push(0);
        sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&ext);

        let mut wire = wrap_handshake(0x02, &sh_body);
        // CertificateStatus: type=1 (OCSP), len=4, bytes=[0x30, 0x02, 0x0a, 0x00]
        wire.extend_from_slice(&wrap_handshake(0x16, &[0x01, 0x00, 0x00, 0x04, 0x30, 0x02, 0x0a, 0x00]));
        // NewSessionTicket: lifetime=300, ticket_len=3, ticket=[1,2,3]
        wire.extend_from_slice(&wrap_handshake(0x04, &[0x00, 0x00, 0x01, 0x2c, 0x00, 0x03, 1, 2, 3]));
        wire.extend_from_slice(&wrap_handshake(0x0e, &[]));

        let flight = parse_server_flight(&wire).expect("parses flight");
        let sh = flight.server_hello.as_ref().unwrap();
        assert!(sh.session_ticket_ext_present);
        assert!(sh.sct_ext_present);
        assert_eq!(flight.ocsp_response_der.as_deref(), Some(&[0x30, 0x02, 0x0a, 0x00][..]));
        assert!(flight.new_session_ticket_received);
        assert_eq!(flight.new_session_ticket.as_deref(), Some(&[1, 2, 3][..]));
    }

    #[test]
    fn validate_record_header_rejects_plaintext_and_oversized() {
        assert!(!validate_record_header(b"HTTP"));
        assert!(!validate_record_header(b"HTTP/1.1 400 Bad Request"));
        assert!(!validate_record_header(&[0x19, 0x03, 0x03, 0x00, 0x01]));
        assert!(!validate_record_header(&[0x16, 0x02, 0x00, 0x00, 0x01]));
        assert!(!validate_record_header(&[0x16, 0x03, 0x03, 0x48, 0x01])); // 18433 > 18432
        assert!(validate_record_header(&[0x16, 0x03, 0x03, 0x48, 0x00])); // 18432
        assert!(validate_record_header(&[0x18, 0x03, 0x03, 0x00, 0x03]));

        let scanned = scan_records(b"HTTP/1.1 400 Bad Request");
        assert!(scanned.records.is_empty());
        assert_eq!(scanned.bytes_consumed, 0);
        assert_eq!(scanned.trailing_incomplete_bytes, 24);
    }

    #[test]
    fn post_ccs_alert_is_treated_as_encrypted_data_in_tls12() {
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x22; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes());
        sh_body.push(0);

        let mut wire = wrap_handshake(0x02, &sh_body);
        wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // CCS
        wire.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40]); // Encrypted Alert ciphertext

        let flight = parse_server_flight(&wire).expect("parses flight");
        assert!(flight.alerts.is_empty());
        assert!(flight.received_ccs);
        assert!(flight.received_encrypted_data);
        assert!(flight.is_complete());
    }

    #[test]
    fn is_complete_handles_heartbeat_and_resumed_tls12() {
        let mut hb = ServerFlight::default();
        assert!(!hb.is_complete());
        hb.received_heartbeat_response = true;
        assert!(hb.is_complete());

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x33; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes());
        sh_body.push(0);
        let mut wire = wrap_handshake(0x02, &sh_body);
        wire.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        wire.extend_from_slice(&wrap_handshake(0x14, &[0xde, 0xad, 0xbe, 0xef]));

        let flight = parse_server_flight(&wire).expect("parses resumed flight");
        assert!(!flight.server_hello_done);
        assert!(flight.is_complete());
    }

    #[test]
    fn tls13_suppresses_downgrade_sentinel_and_cert_list_rejects_trailing_bytes() {
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_SUPPORTED_VERSIONS.to_be_bytes());
        ext.extend_from_slice(&2u16.to_be_bytes());
        ext.extend_from_slice(&0x0304u16.to_be_bytes());

        let mut random = [0x44u8; 32];
        random[24..32].copy_from_slice(&DOWNGRADE_CANARY_TLS12);

        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&random);
        body.push(0);
        body.extend_from_slice(&0x1301u16.to_be_bytes());
        body.push(0);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);

        let sh = parse_server_hello_body(&body).expect("valid TLS 1.3 ServerHello");
        assert_eq!(sh.negotiated_version, Some(TlsVersion::Tls13));
        assert_eq!(sh.downgrade_sentinel, DowngradeSentinel::None);

        let err = parse_certificate_list(&[0x00, 0x00, 0x02, 0xaa, 0xbb])
            .expect_err("trailing truncated cert length bytes must fail");
        assert_eq!(
            err,
            WireError::MalformedHandshake("certificate list has trailing truncated bytes")
        );
    }

    #[test]
    fn dhe_prime_bytes_strips_leading_zero_prefix() {
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x55; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0x009eu16.to_be_bytes()); // DHE_RSA_AES_128_GCM_SHA256
        sh_body.push(0);

        // Encode 4-byte wire prime with leading 0x00 padding byte (0x00, 0x00, 0x80, 0x01).
        let mut ske = vec![0x00, 0x04, 0x00, 0x00, 0x80, 0x01];
        ske.extend_from_slice(&[0x00, 0x01, 0x02]); // g
        ske.extend_from_slice(&[0x00, 0x01, 0x03]); // Ys

        let mut wire = wrap_handshake(0x02, &sh_body);
        wire.extend_from_slice(&wrap_handshake(0x0c, &ske));
        wire.extend_from_slice(&wrap_handshake(0x0e, &[]));

        let flight = parse_server_flight(&wire).expect("valid DHE flight");
        assert_eq!(
            flight.server_key_exchange,
            Some(ServerKeyExchangeInfo::DheParams { prime_bits: 16 })
        );
        assert_eq!(flight.dhe_prime_bytes.as_deref(), Some(&[0x80, 0x01][..]));
    }

    #[test]
    fn parses_npn_cert_compression_and_grease_echo() {
        let mut ext = Vec::new();
        ext.extend_from_slice(&EXT_NPN.to_be_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&EXT_COMPRESS_CERTIFICATE.to_be_bytes());
        ext.extend_from_slice(&3u16.to_be_bytes());
        ext.extend_from_slice(&[0x02, 0x00, 0x02]); // brotli
        ext.extend_from_slice(&0x2a2au16.to_be_bytes());
        ext.extend_from_slice(&0u16.to_be_bytes());

        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&0x0303u16.to_be_bytes());
        sh_body.extend_from_slice(&[0x66; 32]);
        sh_body.push(0);
        sh_body.extend_from_slice(&0xc02fu16.to_be_bytes());
        sh_body.push(0);
        sh_body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&ext);

        let sh = parse_server_hello_body(&sh_body).expect("valid ServerHello");
        assert!(sh.npn_offered);
        assert_eq!(sh.cert_compression_alg, Some(0x0002));
        assert!(sh.grease_echoed);
    }
}
