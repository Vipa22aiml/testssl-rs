use crate::ciphers::{TLS_EMPTY_RENEGOTIATION_INFO_SCSV, TlsVersion, ciphers_for_version};
use crate::tlv::{
    EXT_ALPN, EXT_COMPRESS_CERTIFICATE, EXT_EC_POINT_FORMATS, EXT_ENCRYPT_THEN_MAC,
    EXT_EXTENDED_MASTER_SECRET, EXT_HEARTBEAT, EXT_KEY_SHARE, EXT_NPN,
    EXT_PSK_KEY_EXCHANGE_MODES, EXT_RENEGOTIATION_INFO, EXT_SERVER_NAME, EXT_SESSION_TICKET,
    EXT_SIGNATURE_ALGORITHMS, EXT_SIGNED_CERT_TIMESTAMP, EXT_STATUS_REQUEST, EXT_SUPPORTED_GROUPS,
    EXT_SUPPORTED_VERSIONS, WireError,
};

/// Default classical signature algorithms offered in TLS 1.2 / 1.3 ClientHellos.
const DEFAULT_SIG_ALGS: &[u16] = &[
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0603, // ecdsa_secp521r1_sha512
    0x0807, // ed25519
    0x0808, // ed448
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0401, // rsa_pkcs1_sha256
    0x0501, // rsa_pkcs1_sha384
    0x0601, // rsa_pkcs1_sha512
];

/// Valid non-zero X25519 basepoint-derived dummy share (32 B) for classical probing.
const DUMMY_X25519_SHARE: [u8; 32] = [
    0x9b, 0xe7, 0x20, 0x1d, 0x45, 0x99, 0x8a, 0x0f, 0x21, 0x77, 0x63, 0x10, 0x5c, 0x3b, 0x91, 0x2e,
    0x44, 0x82, 0xaa, 0x17, 0x6e, 0xd4, 0x3f, 0x89, 0x12, 0x54, 0xbc, 0x78, 0x90, 0x0e, 0x3d, 0x41,
];

/// Byte-exact TLS ClientHello constructor replacing testssl.sh's static hex payloads.
#[derive(Debug, Clone)]
pub struct ClientHelloBuilder {
    record_version: u16,
    client_version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    cipher_suites: Vec<u16>,
    compression_methods: Vec<u8>,
    sni: Option<String>,
    supported_versions: Vec<u16>,
    named_groups: Vec<u16>,
    ec_point_formats: Vec<u8>,
    signature_algorithms: Vec<u16>,
    alpn: Vec<String>,
    key_shares: Vec<(u16, Vec<u8>)>,
    psk_key_exchange_modes: Vec<u8>,
    include_renegotiation_info: bool,
    include_status_request: bool,
    include_encrypt_then_mac: bool,
    include_extended_master_secret: bool,
    include_signed_cert_timestamp: bool,
    session_ticket: Option<Vec<u8>>,
    heartbeat_mode: Option<u8>,
    include_npn: bool,
    compress_certificate_algs: Vec<u16>,
    include_grease: bool,
    extra_extensions: Vec<(u16, Vec<u8>)>,
}

impl Default for ClientHelloBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientHelloBuilder {
    pub fn new() -> Self {
        Self {
            record_version: 0x0301,
            client_version: 0x0303,
            random: [
                0x54, 0x45, 0x53, 0x54, 0x53, 0x53, 0x4c, 0x2d, 0x52, 0x53, 0x00, 0x01, 0x02, 0x03,
                0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11,
                0x12, 0x13, 0x14, 0x15,
            ],
            session_id: vec![0x33; 32],
            cipher_suites: vec![
                0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e,
                0x009f,
            ],
            compression_methods: vec![0x00],
            sni: None,
            supported_versions: vec![0x0304, 0x0303],
            named_groups: vec![0x001d, 0x0017, 0x0018], // x25519, secp256r1, secp384r1
            ec_point_formats: vec![0x00],
            signature_algorithms: DEFAULT_SIG_ALGS.to_vec(),
            alpn: Vec::new(),
            key_shares: vec![(0x001d, DUMMY_X25519_SHARE.to_vec())],
            psk_key_exchange_modes: vec![0x01],
            include_renegotiation_info: false,
            include_status_request: false,
            include_encrypt_then_mac: false,
            include_extended_master_secret: false,
            include_signed_cert_timestamp: false,
            session_ticket: None,
            heartbeat_mode: None,
            include_npn: false,
            compress_certificate_algs: Vec::new(),
            include_grease: false,
            extra_extensions: Vec::new(),
        }
    }

    /// Creates a targeted ClientHello configured to probe a single SSL/TLS protocol version.
    pub fn for_protocol(ver: TlsVersion) -> Self {
        let suites = ciphers_for_version(ver);
        let mut builder = Self::new().cipher_suites(suites);
        match ver {
            TlsVersion::SslV2 | TlsVersion::SslV3 => {
                builder.record_version = 0x0300;
                builder.client_version = 0x0300;
                builder.session_id.clear();
                builder.supported_versions.clear();
                builder.named_groups.clear();
                builder.ec_point_formats.clear();
                builder.signature_algorithms.clear();
                builder.key_shares.clear();
                builder.psk_key_exchange_modes.clear();
                builder
                    .cipher_suites
                    .push(TLS_EMPTY_RENEGOTIATION_INFO_SCSV);
            }
            TlsVersion::Tls10 | TlsVersion::Tls11 => {
                builder.record_version = 0x0301;
                builder.client_version = ver.wire_code();
                builder.session_id.clear();
                builder.supported_versions.clear();
                builder.signature_algorithms.clear();
                builder.key_shares.clear();
                builder.psk_key_exchange_modes.clear();
                builder.include_renegotiation_info = true;
            }
            TlsVersion::Tls12 => {
                builder.record_version = 0x0301;
                builder.client_version = 0x0303;
                builder.session_id.clear();
                builder.supported_versions.clear();
                builder.key_shares.clear();
                builder.psk_key_exchange_modes.clear();
                builder.include_renegotiation_info = true;
                builder.include_extended_master_secret = true;
            }
            TlsVersion::Tls13 => {
                builder.record_version = 0x0301;
                builder.client_version = 0x0303;
                builder.supported_versions = vec![0x0304];
            }
        }
        builder
    }

    /// Creates a targeted probe offering a specific cipher list under `ver`.
    pub fn for_cipher_probe(ver: TlsVersion, suites: Vec<u16>) -> Self {
        Self::for_protocol(ver).cipher_suites(suites)
    }

    /// Creates a targeted probe for a single classical named group (`x25519`, `secp256r1`, `ffdhe2048`, etc.).
    pub fn for_group_probe(ver: TlsVersion, group_id: u16) -> Self {
        let mut b = Self::for_protocol(ver).named_groups(vec![group_id]);
        if ver == TlsVersion::Tls13 {
            // Send an empty key_share list so the server returns HelloRetryRequest selecting `group_id`,
            // or a valid dummy X25519 share when testing X25519 directly.
            if group_id == 0x001d {
                b = b.key_shares(vec![(0x001d, DUMMY_X25519_SHARE.to_vec())]);
            } else {
                b = b.key_shares(Vec::new());
            }
        } else {
            b = b.cipher_suites(ciphers_for_version(TlsVersion::Tls12));
        }
        b
    }

    pub fn record_version(mut self, ver: u16) -> Self {
        self.record_version = ver;
        self
    }

    pub fn client_version(mut self, ver: u16) -> Self {
        self.client_version = ver;
        self
    }

    pub fn random(mut self, random: [u8; 32]) -> Self {
        self.random = random;
        self
    }

    pub fn session_id(mut self, sid: Vec<u8>) -> Self {
        self.session_id = sid;
        self
    }

    pub fn sni(mut self, host: impl Into<String>) -> Self {
        self.sni = Some(host.into());
        self
    }

    pub fn maybe_sni(mut self, host: Option<&str>) -> Self {
        self.sni = host.map(str::to_string);
        self
    }

    pub fn cipher_suites(mut self, suites: Vec<u16>) -> Self {
        self.cipher_suites = suites;
        self
    }

    pub fn compression_methods(mut self, methods: Vec<u8>) -> Self {
        self.compression_methods = methods;
        self
    }

    pub fn supported_versions(mut self, versions: Vec<u16>) -> Self {
        self.supported_versions = versions;
        self
    }

    pub fn named_groups(mut self, groups: Vec<u16>) -> Self {
        self.named_groups = groups;
        self
    }

    pub fn signature_algorithms(mut self, algs: Vec<u16>) -> Self {
        self.signature_algorithms = algs;
        self
    }

    pub fn alpn(mut self, protocols: Vec<String>) -> Self {
        self.alpn = protocols;
        self
    }

    pub fn key_shares(mut self, shares: Vec<(u16, Vec<u8>)>) -> Self {
        self.key_shares = shares;
        self
    }

    pub fn ec_point_formats(mut self, formats: Vec<u8>) -> Self {
        self.ec_point_formats = formats;
        self
    }

    pub fn psk_key_exchange_modes(mut self, modes: Vec<u8>) -> Self {
        self.psk_key_exchange_modes = modes;
        self
    }

    pub fn renegotiation_info(mut self, enabled: bool) -> Self {
        self.include_renegotiation_info = enabled;
        self
    }

    pub fn status_request(mut self, enabled: bool) -> Self {
        self.include_status_request = enabled;
        self
    }

    pub fn encrypt_then_mac(mut self, enabled: bool) -> Self {
        self.include_encrypt_then_mac = enabled;
        self
    }

    pub fn extended_master_secret(mut self, enabled: bool) -> Self {
        self.include_extended_master_secret = enabled;
        self
    }

    pub fn signed_cert_timestamp(mut self, enabled: bool) -> Self {
        self.include_signed_cert_timestamp = enabled;
        self
    }

    pub fn session_ticket(mut self, ticket: Option<Vec<u8>>) -> Self {
        self.session_ticket = ticket;
        self
    }

    pub fn heartbeat_mode(mut self, mode: Option<u8>) -> Self {
        self.heartbeat_mode = mode;
        self
    }

    pub fn npn(mut self, enable: bool) -> Self {
        self.include_npn = enable;
        self
    }

    pub fn compress_certificate(mut self, algs: Vec<u16>) -> Self {
        self.compress_certificate_algs = algs;
        self
    }

    /// Prepends RFC 8701 GREASE values to cipher suites, extensions, groups,
    /// supported_versions, and (when TLS 1.3 is offered) key_share.
    pub fn grease(mut self, enable: bool) -> Self {
        self.include_grease = enable;
        self
    }

    pub fn push_extension(mut self, ext_type: u16, payload: Vec<u8>) -> Self {
        self.extra_extensions.push((ext_type, payload));
        self
    }

    /// Serializes a complete 5-byte TLS Record wrapping the ClientHello Handshake message.
    pub fn build_record(&self) -> Result<Vec<u8>, WireError> {
        if self.session_id.len() > 32 {
            return Err(WireError::LengthOverflow("session_id exceeds 32 bytes"));
        }
        if self.cipher_suites.is_empty() || self.cipher_suites.len() * 2 > u16::MAX as usize {
            return Err(WireError::LengthOverflow("invalid cipher_suites length"));
        }
        if self.compression_methods.is_empty() || self.compression_methods.len() > u8::MAX as usize
        {
            return Err(WireError::LengthOverflow(
                "invalid compression_methods length",
            ));
        }

        let mut exts = Vec::with_capacity(256);

        if self.include_grease {
            push_tlv(&mut exts, 0x2a2a, &[])?;
        }

        if let Some(host) = &self.sni {
            let name = host.as_bytes();
            let list_len = 1 + 2 + name.len();
            if list_len > u16::MAX as usize {
                return Err(WireError::LengthOverflow("SNI hostname too long"));
            }
            let mut payload = Vec::with_capacity(2 + list_len);
            payload.extend_from_slice(&(list_len as u16).to_be_bytes());
            payload.push(0x00);
            payload.extend_from_slice(&(name.len() as u16).to_be_bytes());
            payload.extend_from_slice(name);
            push_tlv(&mut exts, EXT_SERVER_NAME, &payload)?;
        }

        if !self.ec_point_formats.is_empty() {
            if self.ec_point_formats.len() > u8::MAX as usize {
                return Err(WireError::LengthOverflow("ec_point_formats too long"));
            }
            let mut payload = Vec::with_capacity(1 + self.ec_point_formats.len());
            payload.push(self.ec_point_formats.len() as u8);
            payload.extend_from_slice(&self.ec_point_formats);
            push_tlv(&mut exts, EXT_EC_POINT_FORMATS, &payload)?;
        }

        if !self.named_groups.is_empty() {
            let extra = usize::from(self.include_grease);
            let len = (self.named_groups.len() + extra) * 2;
            if len > u16::MAX as usize {
                return Err(WireError::LengthOverflow("named_groups too long"));
            }
            let mut payload = Vec::with_capacity(2 + len);
            payload.extend_from_slice(&(len as u16).to_be_bytes());
            if self.include_grease {
                payload.extend_from_slice(&0x4a4au16.to_be_bytes());
            }
            for g in &self.named_groups {
                payload.extend_from_slice(&g.to_be_bytes());
            }
            push_tlv(&mut exts, EXT_SUPPORTED_GROUPS, &payload)?;
        }

        if !self.signature_algorithms.is_empty() {
            let len = self.signature_algorithms.len() * 2;
            if len > u16::MAX as usize {
                return Err(WireError::LengthOverflow("signature_algorithms too long"));
            }
            let mut payload = Vec::with_capacity(2 + len);
            payload.extend_from_slice(&(len as u16).to_be_bytes());
            for s in &self.signature_algorithms {
                payload.extend_from_slice(&s.to_be_bytes());
            }
            push_tlv(&mut exts, EXT_SIGNATURE_ALGORITHMS, &payload)?;
        }

        if !self.alpn.is_empty() {
            let mut list = Vec::new();
            for proto in &self.alpn {
                let b = proto.as_bytes();
                if b.is_empty() || b.len() > u8::MAX as usize {
                    return Err(WireError::LengthOverflow("invalid ALPN entry length"));
                }
                list.push(b.len() as u8);
                list.extend_from_slice(b);
            }
            if list.len() > u16::MAX as usize {
                return Err(WireError::LengthOverflow("ALPN list too long"));
            }
            let mut payload = Vec::with_capacity(2 + list.len());
            payload.extend_from_slice(&(list.len() as u16).to_be_bytes());
            payload.extend_from_slice(&list);
            push_tlv(&mut exts, EXT_ALPN, &payload)?;
        }

        if self.include_status_request {
            // OCSP status_request (type=1, empty responder_id_list, empty request_extensions)
            push_tlv(&mut exts, EXT_STATUS_REQUEST, &[0x01, 0x00, 0x00, 0x00, 0x00])?;
        }

        if self.include_encrypt_then_mac {
            push_tlv(&mut exts, EXT_ENCRYPT_THEN_MAC, &[])?;
        }

        if self.include_extended_master_secret {
            push_tlv(&mut exts, EXT_EXTENDED_MASTER_SECRET, &[])?;
        }

        if self.include_signed_cert_timestamp {
            push_tlv(&mut exts, EXT_SIGNED_CERT_TIMESTAMP, &[])?;
        }

        if let Some(ticket) = &self.session_ticket {
            push_tlv(&mut exts, EXT_SESSION_TICKET, ticket)?;
        }

        if let Some(mode) = self.heartbeat_mode {
            push_tlv(&mut exts, EXT_HEARTBEAT, &[mode])?;
        }

        if self.include_renegotiation_info {
            push_tlv(&mut exts, EXT_RENEGOTIATION_INFO, &[0x00])?;
        }

        if self.include_npn {
            push_tlv(&mut exts, EXT_NPN, &[])?;
        }

        if !self.compress_certificate_algs.is_empty() {
            let len = self.compress_certificate_algs.len() * 2;
            if len > u8::MAX as usize {
                return Err(WireError::LengthOverflow(
                    "compress_certificate algorithms too long",
                ));
            }
            let mut payload = Vec::with_capacity(1 + len);
            payload.push(len as u8);
            for alg in &self.compress_certificate_algs {
                payload.extend_from_slice(&alg.to_be_bytes());
            }
            push_tlv(&mut exts, EXT_COMPRESS_CERTIFICATE, &payload)?;
        }

        if !self.supported_versions.is_empty() {
            let extra = usize::from(self.include_grease);
            let len = (self.supported_versions.len() + extra) * 2;
            if len > u8::MAX as usize {
                return Err(WireError::LengthOverflow("supported_versions too long"));
            }
            let mut payload = Vec::with_capacity(1 + len);
            payload.push(len as u8);
            if self.include_grease {
                payload.extend_from_slice(&0x6a6au16.to_be_bytes());
            }
            for v in &self.supported_versions {
                payload.extend_from_slice(&v.to_be_bytes());
            }
            push_tlv(&mut exts, EXT_SUPPORTED_VERSIONS, &payload)?;
        }

        if !self.psk_key_exchange_modes.is_empty() {
            if self.psk_key_exchange_modes.len() > u8::MAX as usize {
                return Err(WireError::LengthOverflow("psk_key_exchange_modes too long"));
            }
            let mut payload = Vec::with_capacity(1 + self.psk_key_exchange_modes.len());
            payload.push(self.psk_key_exchange_modes.len() as u8);
            payload.extend_from_slice(&self.psk_key_exchange_modes);
            push_tlv(&mut exts, EXT_PSK_KEY_EXCHANGE_MODES, &payload)?;
        }

        if !self.key_shares.is_empty() || self.supported_versions.contains(&0x0304) {
            let mut entries = Vec::new();
            if self.include_grease && self.supported_versions.contains(&0x0304) {
                entries.extend_from_slice(&0x8a8au16.to_be_bytes());
                entries.extend_from_slice(&1u16.to_be_bytes());
                entries.push(0x00);
            }
            for (group, key) in &self.key_shares {
                if key.len() > u16::MAX as usize {
                    return Err(WireError::LengthOverflow("key_share entry too long"));
                }
                entries.extend_from_slice(&group.to_be_bytes());
                entries.extend_from_slice(&(key.len() as u16).to_be_bytes());
                entries.extend_from_slice(key);
            }
            if entries.len() > u16::MAX as usize {
                return Err(WireError::LengthOverflow("key_shares total too long"));
            }
            let mut payload = Vec::with_capacity(2 + entries.len());
            payload.extend_from_slice(&(entries.len() as u16).to_be_bytes());
            payload.extend_from_slice(&entries);
            push_tlv(&mut exts, EXT_KEY_SHARE, &payload)?;
        }

        for (ext_type, payload) in &self.extra_extensions {
            push_tlv(&mut exts, *ext_type, payload)?;
        }

        if exts.len() > u16::MAX as usize {
            return Err(WireError::LengthOverflow("extensions block exceeds 64 KiB"));
        }

        let mut body = Vec::with_capacity(64 + exts.len());
        body.extend_from_slice(&self.client_version.to_be_bytes());
        body.extend_from_slice(&self.random);
        body.push(self.session_id.len() as u8);
        body.extend_from_slice(&self.session_id);
        let cs_count = self.cipher_suites.len() + usize::from(self.include_grease);
        if cs_count * 2 > u16::MAX as usize {
            return Err(WireError::LengthOverflow("invalid cipher_suites length"));
        }
        body.extend_from_slice(&((cs_count * 2) as u16).to_be_bytes());
        if self.include_grease {
            body.extend_from_slice(&0x0a0au16.to_be_bytes());
        }
        for cs in &self.cipher_suites {
            body.extend_from_slice(&cs.to_be_bytes());
        }
        body.push(self.compression_methods.len() as u8);
        body.extend_from_slice(&self.compression_methods);

        if !exts.is_empty() {
            body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
            body.extend_from_slice(&exts);
        }

        let hs_len = body.len();
        let mut handshake = Vec::with_capacity(4 + hs_len);
        handshake.push(0x01);
        handshake.push(((hs_len >> 16) & 0xff) as u8);
        handshake.push(((hs_len >> 8) & 0xff) as u8);
        handshake.push((hs_len & 0xff) as u8);
        handshake.extend_from_slice(&body);

        if handshake.len() > u16::MAX as usize {
            return Err(WireError::LengthOverflow(
                "ClientHello exceeds single TLS record",
            ));
        }

        let mut record = Vec::with_capacity(5 + handshake.len());
        record.push(0x16);
        record.extend_from_slice(&self.record_version.to_be_bytes());
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        Ok(record)
    }
}

fn push_tlv(out: &mut Vec<u8>, ext_type: u16, payload: &[u8]) -> Result<(), WireError> {
    if payload.len() > u16::MAX as usize {
        return Err(WireError::LengthOverflow("extension payload exceeds 64 KiB"));
    }
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Builds a 1-byte ChangeCipherSpec record (0x14) for CCS Injection state-machine testing.
pub fn build_ccs_record(record_version: u16) -> Vec<u8> {
    let mut rec = Vec::with_capacity(6);
    rec.push(0x14);
    rec.extend_from_slice(&record_version.to_be_bytes());
    rec.extend_from_slice(&1u16.to_be_bytes());
    rec.push(0x01);
    rec
}

/// Builds a TLS ClientKeyExchange (0x10) record carrying an RSA EncryptedPreMasterSecret.
pub fn build_rsa_client_key_exchange_record(
    record_version: u16,
    encrypted_pms: &[u8],
) -> Result<Vec<u8>, WireError> {
    match encrypted_pms.len().checked_add(6) {
        Some(n) if n <= u16::MAX as usize && n <= 16384 => {}
        _ => {
            return Err(WireError::LengthOverflow(
                "ClientKeyExchange payload exceeds 16 KiB TLS record limit",
            ));
        }
    }
    let include_len_prefix = record_version != 0x0300;
    let body_len = if include_len_prefix {
        2 + encrypted_pms.len()
    } else {
        encrypted_pms.len()
    };
    let hs_len = 4 + body_len;
    let mut rec = Vec::with_capacity(5 + hs_len);
    rec.push(0x16);
    rec.extend_from_slice(&record_version.to_be_bytes());
    rec.extend_from_slice(&(hs_len as u16).to_be_bytes());
    rec.push(0x10);
    rec.push(((body_len >> 16) & 0xff) as u8);
    rec.push(((body_len >> 8) & 0xff) as u8);
    rec.push((body_len & 0xff) as u8);
    if include_len_prefix {
        rec.extend_from_slice(&(encrypted_pms.len() as u16).to_be_bytes());
    }
    rec.extend_from_slice(encrypted_pms);
    Ok(rec)
}

/// Builds a benign, non-overread RFC 6520 HeartbeatRequest record (0x18) whose declared length matches `payload.len()`.
pub fn build_safe_heartbeat_record(
    record_version: u16,
    payload: &[u8],
) -> Result<Vec<u8>, WireError> {
    if payload.len() + 19 > u16::MAX as usize {
        return Err(WireError::LengthOverflow("heartbeat payload too large"));
    }
    let padding_len = 16usize;
    let frag_len = 1 + 2 + payload.len() + padding_len;
    let mut rec = Vec::with_capacity(5 + frag_len);
    rec.push(0x18);
    rec.extend_from_slice(&record_version.to_be_bytes());
    rec.extend_from_slice(&(frag_len as u16).to_be_bytes());
    rec.push(0x01); // heartbeat_request
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec.extend_from_slice(&[0x00; 16]);
    Ok(rec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tlv::{TlvIter, extract_client_hello_extensions};

    #[test]
    fn round_trip_client_hello_through_tlv_parser() {
        let record = ClientHelloBuilder::new()
            .sni("example.com")
            .alpn(vec!["h2".into(), "http/1.1".into()])
            .build_record()
            .expect("valid ClientHello");

        let ext_slice = extract_client_hello_extensions(&record).expect("valid ClientHello");
        let types: Vec<u16> = TlvIter::new(ext_slice)
            .map(|res| res.expect("valid TLV").ext_type)
            .collect();

        assert!(types.contains(&EXT_SERVER_NAME));
        assert!(types.contains(&EXT_SUPPORTED_VERSIONS));
        assert!(types.contains(&EXT_SUPPORTED_GROUPS));
        assert!(types.contains(&EXT_SIGNATURE_ALGORITHMS));
        assert!(types.contains(&EXT_ALPN));
        assert!(types.contains(&EXT_KEY_SHARE));
    }

    #[test]
    fn sslv3_probe_builds_cleanly() {
        let record = ClientHelloBuilder::for_protocol(TlsVersion::SslV3)
            .build_record()
            .expect("valid SSLv3 ClientHello");
        assert_eq!(record[0..3], [0x16, 0x03, 0x00]);
        assert_eq!(record[9..11], [0x03, 0x00]);
        let ext_slice = extract_client_hello_extensions(&record).expect("valid SSLv3 record");
        assert!(ext_slice.is_empty());
    }

    #[test]
    fn default_sig_algs_include_eddsa_and_p521() {
        assert!(DEFAULT_SIG_ALGS.contains(&0x0603));
        assert!(DEFAULT_SIG_ALGS.contains(&0x0807));
        assert!(DEFAULT_SIG_ALGS.contains(&0x0808));
    }

    #[test]
    fn rsa_cke_enforces_limit_and_omits_prefix_for_sslv3() {
        assert!(build_rsa_client_key_exchange_record(0x0303, &[0u8; 16379]).is_err());
        let tls12 = build_rsa_client_key_exchange_record(0x0303, &[0xaa, 0xbb, 0xcc])
            .expect("valid TLS 1.2 CKE");
        assert_eq!(&tls12[9..14], &[0x00, 0x03, 0xaa, 0xbb, 0xcc]);

        let sslv3 = build_rsa_client_key_exchange_record(0x0300, &[0xaa, 0xbb, 0xcc])
            .expect("valid SSLv3 CKE");
        assert_eq!(u16::from_be_bytes([sslv3[3], sslv3[4]]), 7);
        assert_eq!(&sslv3[9..12], &[0xaa, 0xbb, 0xcc]);
    }

    #[test]
    fn builds_npn_compress_certificate_and_grease_extensions() {
        let rec = ClientHelloBuilder::for_protocol(TlsVersion::Tls13)
            .sni("example.com")
            .npn(true)
            .compress_certificate(vec![0x0001, 0x0002])
            .grease(true)
            .build_record()
            .expect("valid GREASE ClientHello");

        let sid_len = rec[43] as usize;
        let cs_off = 44 + sid_len;
        let first_suite = u16::from_be_bytes([rec[cs_off + 2], rec[cs_off + 3]]);
        assert_eq!(first_suite, 0x0a0a);

        let ext_slice = extract_client_hello_extensions(&rec).expect("valid extensions");
        let exts: Vec<_> = TlvIter::new(ext_slice)
            .map(|r| r.expect("valid TLV"))
            .collect();
        assert!(exts.iter().any(|e| e.ext_type == 0x2a2a && e.payload.is_empty()));
        assert!(exts.iter().any(|e| e.ext_type == EXT_NPN && e.payload.is_empty()));
        assert!(
            exts.iter()
                .any(|e| e.ext_type == EXT_COMPRESS_CERTIFICATE && e.payload == [0x04, 0x00, 0x01, 0x00, 0x02])
        );
        let groups = exts.iter().find(|e| e.ext_type == EXT_SUPPORTED_GROUPS).unwrap();
        assert_eq!(&groups.payload[2..4], &[0x4a, 0x4a]);
        let vers = exts.iter().find(|e| e.ext_type == EXT_SUPPORTED_VERSIONS).unwrap();
        assert_eq!(&vers.payload[1..3], &[0x6a, 0x6a]);
        let ks = exts.iter().find(|e| e.ext_type == EXT_KEY_SHARE).unwrap();
        assert_eq!(&ks.payload[2..7], &[0x8a, 0x8a, 0x00, 0x01, 0x00]);
    }
}
