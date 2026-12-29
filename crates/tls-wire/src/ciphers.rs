use serde::{Deserialize, Serialize};
use std::fmt;

/// TLS Empty Renegotiation Info SCSV (RFC 5746).
pub const TLS_EMPTY_RENEGOTIATION_INFO_SCSV: u16 = 0x00ff;
/// TLS Fallback SCSV (RFC 7507).
pub const TLS_FALLBACK_SCSV: u16 = 0x5600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TlsVersion {
    SslV2,
    SslV3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

impl TlsVersion {
    pub const fn wire_code(self) -> u16 {
        match self {
            Self::SslV2 => 0x0002,
            Self::SslV3 => 0x0300,
            Self::Tls10 => 0x0301,
            Self::Tls11 => 0x0302,
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }

    pub const fn from_wire(code: u16) -> Option<Self> {
        match code {
            0x0002 => Some(Self::SslV2),
            0x0300 => Some(Self::SslV3),
            0x0301 => Some(Self::Tls10),
            0x0302 => Some(Self::Tls11),
            0x0303 => Some(Self::Tls12),
            0x0304 => Some(Self::Tls13),
            _ => None,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::SslV2 => "SSLv2",
            Self::SslV3 => "SSLv3",
            Self::Tls10 => "TLSv1",
            Self::Tls11 => "TLSv1.1",
            Self::Tls12 => "TLSv1.2",
            Self::Tls13 => "TLSv1.3",
        }
    }

    pub const fn all_standard() -> &'static [TlsVersion] {
        &[
            Self::SslV3,
            Self::Tls10,
            Self::Tls11,
            Self::Tls12,
            Self::Tls13,
        ]
    }

    pub const fn all_with_sslv2() -> &'static [TlsVersion] {
        &[
            Self::SslV2,
            Self::SslV3,
            Self::Tls10,
            Self::Tls11,
            Self::Tls12,
            Self::Tls13,
        ]
    }
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Cipher strength buckets mirroring testssl.sh's `--ciphers` categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CipherCategory {
    Null,
    Anon,
    Export,
    Low,
    Medium,
    High,
    Tls13,
}

impl CipherCategory {
    pub const fn label(self) -> &'static str {
        match self {
            Self::Null => "NULL",
            Self::Anon => "ANON",
            Self::Export => "EXPORT",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Tls13 => "TLSv1.3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum KeyExchange {
    Rsa,
    Dh,
    Dhe,
    Ecdh,
    Ecdhe,
    DhAnon,
    EcdhAnon,
    Psk,
    DhePsk,
    EcdhePsk,
    Srp,
    Krb5,
    Gost,
    Cecpq1,
    Tls13,
}

impl KeyExchange {
    pub const fn is_forward_secret(self) -> bool {
        matches!(
            self,
            Self::Dhe | Self::Ecdhe | Self::DhePsk | Self::EcdhePsk | Self::Tls13
        )
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rsa => "RSA",
            Self::Dh => "DH",
            Self::Dhe => "DHE",
            Self::Ecdh => "ECDH",
            Self::Ecdhe => "ECDHE",
            Self::DhAnon => "ADH",
            Self::EcdhAnon => "AECDH",
            Self::Psk => "PSK",
            Self::DhePsk => "DHE-PSK",
            Self::EcdhePsk => "ECDHE-PSK",
            Self::Srp => "SRP",
            Self::Krb5 => "KRB5",
            Self::Gost => "GOST",
            Self::Cecpq1 => "CECPQ1",
            Self::Tls13 => "TLSv1.3",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CipherSuiteInfo {
    pub id: u16,
    pub iana_name: &'static str,
    pub openssl_name: &'static str,
    pub min_version: TlsVersion,
    pub key_exchange: KeyExchange,
    pub cipher_bits: u16,
    pub is_aead: bool,
    pub is_cbc: bool,
    pub is_rc4: bool,
    pub is_3des: bool,
    pub category: CipherCategory,
}

impl CipherSuiteInfo {
    /// Returns `false` for niche/unprobed suites (PSK, SRP, KRB5, GOST, CECPQ1,
    /// `0x0000` NULL, TLS 1.3 integrity-only NULL `0xc0b4`/`0xc0b5`, and SM4 `0x00c6`/`0x00c7`)
    /// so default ClientHellos stay compact and avoid middlebox/F5 512-byte intolerance.
    pub const fn is_default_probeable(&self) -> bool {
        if matches!(
            self.key_exchange,
            KeyExchange::Psk
                | KeyExchange::DhePsk
                | KeyExchange::EcdhePsk
                | KeyExchange::Srp
                | KeyExchange::Krb5
                | KeyExchange::Gost
                | KeyExchange::Cecpq1
        ) {
            return false;
        }
        !matches!(self.id, 0x0000 | 0xc0b4 | 0xc0b5 | 0x00c6 | 0x00c7)
    }
}

/// Complete 361-suite classical 2-byte TLS cipher registry derived from
/// testssl.sh `etc/cipher-mapping.txt` (GPL-2.0-only; Copyright testssl.sh contributors).
pub const CIPHER_SUITES: &[CipherSuiteInfo] = &[
    cs(0x00c6, "TLS_SM4_GCM_SM3", "TLS_SM4_GCM_SM3", TlsVersion::Tls13, KeyExchange::Tls13, 128, true, false, false, false, CipherCategory::Tls13),
    cs(0x00c7, "TLS_SM4_CCM_SM3", "TLS_SM4_CCM_SM3", TlsVersion::Tls13, KeyExchange::Tls13, 128, true, false, false, false, CipherCategory::Tls13),
    cs(0x1301, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256", TlsVersion::Tls13, KeyExchange::Tls13, 128, true, false, false, false, CipherCategory::Tls13),
    cs(0x1302, "TLS_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", TlsVersion::Tls13, KeyExchange::Tls13, 256, true, false, false, false, CipherCategory::Tls13),
    cs(0x1303, "TLS_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256", TlsVersion::Tls13, KeyExchange::Tls13, 256, true, false, false, false, CipherCategory::Tls13),
    cs(0x1304, "TLS_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256", TlsVersion::Tls13, KeyExchange::Tls13, 128, true, false, false, false, CipherCategory::Tls13),
    cs(0x1305, "TLS_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256", TlsVersion::Tls13, KeyExchange::Tls13, 128, true, false, false, false, CipherCategory::Tls13),
    cs(0x002f, "TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::High),
    cs(0x0030, "TLS_DH_DSS_WITH_AES_128_CBC_SHA", "DH-DSS-AES128-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x0031, "TLS_DH_RSA_WITH_AES_128_CBC_SHA", "DH-RSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "DHE-DSS-AES128-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 256, false, true, false, false, CipherCategory::High),
    cs(0x0036, "TLS_DH_DSS_WITH_AES_256_CBC_SHA", "DH-DSS-AES256-SHA", TlsVersion::SslV3, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x0037, "TLS_DH_RSA_WITH_AES_256_CBC_SHA", "DH-RSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "DHE-DSS-AES256-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x003c, "TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::High),
    cs(0x003d, "TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 256, false, true, false, false, CipherCategory::High),
    cs(0x003e, "TLS_DH_DSS_WITH_AES_128_CBC_SHA256", "DH-DSS-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x003f, "TLS_DH_RSA_WITH_AES_128_CBC_SHA256", "DH-RSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "DHE-DSS-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::High),
    cs(0x0042, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA", "DH-DSS-CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x0043, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA", "DH-RSA-CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x0044, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", "DHE-DSS-CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE-RSA-CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x0068, "TLS_DH_DSS_WITH_AES_256_CBC_SHA256", "DH-DSS-AES256-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x0069, "TLS_DH_RSA_WITH_AES_256_CBC_SHA256", "DH-RSA-AES256-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x006a, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "DHE-DSS-AES256-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x006b, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x0080, "TLS_GOSTR341094_WITH_28147_CNT_IMIT", "GOST94-GOST89-GOST89", TlsVersion::Tls10, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0x0081, "TLS_GOSTR341001_WITH_28147_CNT_IMIT", "GOST2001-GOST89-GOST89", TlsVersion::SslV3, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 256, false, true, false, false, CipherCategory::High),
    cs(0x0085, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA", "DH-DSS-CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x0086, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA", "DH-RSA-CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x0087, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", "DHE-DSS-CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE-RSA-CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x008c, "TLS_PSK_WITH_AES_128_CBC_SHA", "PSK-AES128-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0x008d, "TLS_PSK_WITH_AES_256_CBC_SHA", "PSK-AES256-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0x0090, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "DHE-PSK-AES128-CBC-SHA", TlsVersion::SslV3, KeyExchange::DhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0x0091, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "DHE-PSK-AES256-CBC-SHA", TlsVersion::SslV3, KeyExchange::DhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0x0094, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA", "RSA-PSK-AES128-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0x0095, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA", "RSA-PSK-AES256-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0x009c, "TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, true, false, false, false, CipherCategory::High),
    cs(0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Rsa, 256, true, false, false, false, CipherCategory::High),
    cs(0x009e, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0x009f, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0x00a0, "TLS_DH_RSA_WITH_AES_128_GCM_SHA256", "DH-RSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0x00a1, "TLS_DH_RSA_WITH_AES_256_GCM_SHA384", "DH-RSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0x00a2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "DHE-DSS-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0x00a3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "DHE-DSS-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0x00a4, "TLS_DH_DSS_WITH_AES_128_GCM_SHA256", "DH-DSS-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0x00a5, "TLS_DH_DSS_WITH_AES_256_GCM_SHA384", "DH-DSS-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0x00a8, "TLS_PSK_WITH_AES_128_GCM_SHA256", "PSK-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0x00a9, "TLS_PSK_WITH_AES_256_GCM_SHA384", "PSK-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0x00aa, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "DHE-PSK-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::DhePsk, 128, true, false, false, false, CipherCategory::High),
    cs(0x00ab, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "DHE-PSK-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0x00ac, "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "RSA-PSK-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0x00ad, "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", "RSA-PSK-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0x00ae, "TLS_PSK_WITH_AES_128_CBC_SHA256", "PSK-AES128-CBC-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0x00af, "TLS_PSK_WITH_AES_256_CBC_SHA384", "PSK-AES256-CBC-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0x00b2, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "DHE-PSK-AES128-CBC-SHA256", TlsVersion::Tls10, KeyExchange::DhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0x00b3, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", "DHE-PSK-AES256-CBC-SHA384", TlsVersion::Tls10, KeyExchange::DhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0x00b6, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "RSA-PSK-AES128-CBC-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0x00b7, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", "RSA-PSK-AES256-CBC-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0x00ba, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::High),
    cs(0x00bb, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256", "DH-DSS-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x00bc, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DH-RSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0x00bd, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", "DHE-DSS-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x00be, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DHE-RSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0x00c0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 256, false, true, false, false, CipherCategory::High),
    cs(0x00c1, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256", "DH-DSS-CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x00c2, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DH-RSA-CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0x00c3, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", "DHE-DSS-CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x00c4, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DHE-RSA-CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0x16b7, "TLS_CECPQ1_RSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_CECPQ1_RSA_WITH_CHACHA20_POLY1305_SHA256", TlsVersion::Tls12, KeyExchange::Cecpq1, 256, true, false, false, false, CipherCategory::High),
    cs(0x16b8, "TLS_CECPQ1_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "TLS_CECPQ1_ECDSA_WITH_CHACHA20_POLY1305_SHA256", TlsVersion::Tls12, KeyExchange::Cecpq1, 256, true, false, false, false, CipherCategory::High),
    cs(0x16b9, "TLS_CECPQ1_RSA_WITH_AES_256_GCM_SHA384", "TLS_CECPQ1_RSA_WITH_AES_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Cecpq1, 256, true, false, false, false, CipherCategory::High),
    cs(0x16ba, "TLS_CECPQ1_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_CECPQ1_ECDSA_WITH_AES_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Cecpq1, 256, true, false, false, false, CipherCategory::High),
    cs(0xc004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA", "ECDH-ECDSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA", "ECDH-ECDSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc00a, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc00e, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA", "ECDH-RSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc00f, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA", "ECDH-RSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc01d, "TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "SRP-AES-128-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 128, false, true, false, false, CipherCategory::High),
    cs(0xc01e, "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", "SRP-RSA-AES-128-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 128, false, true, false, false, CipherCategory::High),
    cs(0xc01f, "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA", "SRP-DSS-AES-128-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 128, false, true, false, false, CipherCategory::High),
    cs(0xc020, "TLS_SRP_SHA_WITH_AES_256_CBC_SHA", "SRP-AES-256-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 256, false, true, false, false, CipherCategory::High),
    cs(0xc021, "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", "SRP-RSA-AES-256-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 256, false, true, false, false, CipherCategory::High),
    cs(0xc022, "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA", "SRP-DSS-AES-256-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 256, false, true, false, false, CipherCategory::High),
    cs(0xc023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc025, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256", "ECDH-ECDSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc026, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384", "ECDH-ECDSA-AES256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc029, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256", "ECDH-RSA-AES128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc02a, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384", "ECDH-RSA-AES256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc02b, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc02c, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc02d, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256", "ECDH-ECDSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc02e, "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384", "ECDH-ECDSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc02f, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "ECDH-RSA-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc032, "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384", "ECDH-RSA-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc035, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "ECDHE-PSK-AES128-CBC-SHA", TlsVersion::SslV3, KeyExchange::EcdhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc036, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "ECDHE-PSK-AES256-CBC-SHA", TlsVersion::SslV3, KeyExchange::EcdhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc037, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "ECDHE-PSK-AES128-CBC-SHA256", TlsVersion::Tls10, KeyExchange::EcdhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc038, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "ECDHE-PSK-AES256-CBC-SHA384", TlsVersion::Tls10, KeyExchange::EcdhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc03c, "TLS_RSA_WITH_ARIA_128_CBC_SHA256", "ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::High),
    cs(0xc03d, "TLS_RSA_WITH_ARIA_256_CBC_SHA384", "ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::Rsa, 256, false, true, false, false, CipherCategory::High),
    cs(0xc03e, "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256", "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc03f, "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384", "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc040, "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256", "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc041, "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384", "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc042, "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256", "DHE-DSS-ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc043, "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384", "DHE-DSS-ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc044, "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256", "DHE-RSA-ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc045, "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384", "DHE-RSA-ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc048, "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256", "ECDHE-ECDSA-ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc049, "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384", "ECDHE-ECDSA-ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc04a, "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256", "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc04b, "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384", "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc04c, "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256", "ECDHE-RSA-ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc04d, "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384", "ECDHE-RSA-ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc04e, "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256", "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc04f, "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384", "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc050, "TLS_RSA_WITH_ARIA_128_GCM_SHA256", "ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, true, false, false, false, CipherCategory::High),
    cs(0xc051, "TLS_RSA_WITH_ARIA_256_GCM_SHA384", "ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Rsa, 256, true, false, false, false, CipherCategory::High),
    cs(0xc052, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE-RSA-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc053, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE-RSA-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc054, "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256", "DH-RSA-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc055, "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384", "DH-RSA-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc056, "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", "DHE-DSS-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc057, "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", "DHE-DSS-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc058, "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256", "DH-DSS-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc059, "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384", "DH-DSS-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc05c, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ECDSA-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc05d, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ECDSA-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc05e, "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDH-ECDSA-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc05f, "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDH-ECDSA-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc060, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc061, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc062, "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256", "ECDH-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc063, "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384", "ECDH-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc064, "TLS_PSK_WITH_ARIA_128_CBC_SHA256", "TLS_PSK_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc065, "TLS_PSK_WITH_ARIA_256_CBC_SHA384", "TLS_PSK_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc066, "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256", "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls10, KeyExchange::DhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc067, "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384", "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls10, KeyExchange::DhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc068, "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256", "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc069, "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384", "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc06a, "TLS_PSK_WITH_ARIA_128_GCM_SHA256", "PSK-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc06b, "TLS_PSK_WITH_ARIA_256_GCM_SHA384", "PSK-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc06c, "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", "DHE-PSK-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::DhePsk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc06d, "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384", "DHE-PSK-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc06e, "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256", "RSA-PSK-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc06f, "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384", "RSA-PSK-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc070, "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256", "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256", TlsVersion::Tls10, KeyExchange::EcdhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc071, "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384", "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384", TlsVersion::Tls10, KeyExchange::EcdhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-ECDSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-ECDSA-CAMELLIA256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc074, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDH-ECDSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc075, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDH-ECDSA-CAMELLIA256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-RSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, false, true, false, false, CipherCategory::High),
    cs(0xc077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-RSA-CAMELLIA256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, false, true, false, false, CipherCategory::High),
    cs(0xc078, "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDH-RSA-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, false, true, false, false, CipherCategory::High),
    cs(0xc079, "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDH-RSA-CAMELLIA256-SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, false, true, false, false, CipherCategory::High),
    cs(0xc07a, "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 128, true, false, false, false, CipherCategory::High),
    cs(0xc07b, "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Rsa, 256, true, false, false, false, CipherCategory::High),
    cs(0xc07c, "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc07d, "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc07e, "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc07f, "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc080, "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc081, "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc082, "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Dh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc083, "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Dh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc086, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc087, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc088, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc089, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc08a, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc08b, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc08c, "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256", "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Ecdh, 128, true, false, false, false, CipherCategory::High),
    cs(0xc08d, "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384", "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Ecdh, 256, true, false, false, false, CipherCategory::High),
    cs(0xc08e, "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256", "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc08f, "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384", "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc090, "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::DhePsk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc091, "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc092, "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256", "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc093, "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384", "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc094, "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256", "PSK-CAMELLIA128-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc095, "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384", "PSK-CAMELLIA256-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc096, "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "DHE-PSK-CAMELLIA128-SHA256", TlsVersion::Tls10, KeyExchange::DhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc097, "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "DHE-PSK-CAMELLIA256-SHA384", TlsVersion::Tls10, KeyExchange::DhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc098, "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256", "RSA-PSK-CAMELLIA128-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc099, "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384", "RSA-PSK-CAMELLIA256-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc09a, "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-PSK-CAMELLIA128-SHA256", TlsVersion::Tls10, KeyExchange::EcdhePsk, 128, false, true, false, false, CipherCategory::High),
    cs(0xc09b, "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-PSK-CAMELLIA256-SHA384", TlsVersion::Tls10, KeyExchange::EcdhePsk, 256, false, true, false, false, CipherCategory::High),
    cs(0xc09c, "TLS_RSA_WITH_AES_128_CCM", "AES128-CCM", TlsVersion::Tls12, KeyExchange::Rsa, 128, true, false, false, false, CipherCategory::High),
    cs(0xc09d, "TLS_RSA_WITH_AES_256_CCM", "AES256-CCM", TlsVersion::Tls12, KeyExchange::Rsa, 256, true, false, false, false, CipherCategory::High),
    cs(0xc09e, "TLS_DHE_RSA_WITH_AES_128_CCM", "DHE-RSA-AES128-CCM", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc09f, "TLS_DHE_RSA_WITH_AES_256_CCM", "DHE-RSA-AES256-CCM", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0a0, "TLS_RSA_WITH_AES_128_CCM_8", "AES128-CCM8", TlsVersion::Tls12, KeyExchange::Rsa, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0a1, "TLS_RSA_WITH_AES_256_CCM_8", "AES256-CCM8", TlsVersion::Tls12, KeyExchange::Rsa, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0a2, "TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE-RSA-AES128-CCM8", TlsVersion::Tls12, KeyExchange::Dhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0a3, "TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE-RSA-AES256-CCM8", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0a4, "TLS_PSK_WITH_AES_128_CCM", "PSK-AES128-CCM", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0a5, "TLS_PSK_WITH_AES_256_CCM", "PSK-AES256-CCM", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0a6, "TLS_DHE_PSK_WITH_AES_128_CCM", "DHE-PSK-AES128-CCM", TlsVersion::Tls12, KeyExchange::DhePsk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0a7, "TLS_DHE_PSK_WITH_AES_256_CCM", "DHE-PSK-AES256-CCM", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0a8, "TLS_PSK_WITH_AES_128_CCM_8", "PSK-AES128-CCM8", TlsVersion::Tls12, KeyExchange::Psk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0a9, "TLS_PSK_WITH_AES_256_CCM_8", "PSK-AES256-CCM8", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0aa, "TLS_PSK_DHE_WITH_AES_128_CCM_8", "DHE-PSK-AES128-CCM8", TlsVersion::Tls12, KeyExchange::DhePsk, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0ab, "TLS_PSK_DHE_WITH_AES_256_CCM_8", "DHE-PSK-AES256-CCM8", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0ac, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0ad, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xc0ae, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE-ECDSA-AES128-CCM8", TlsVersion::Tls12, KeyExchange::Ecdhe, 128, true, false, false, false, CipherCategory::High),
    cs(0xc0af, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE-ECDSA-AES256-CCM8", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xcc13, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD", "ECDHE-RSA-CHACHA20-POLY1305-OLD", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xcc14, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD", "ECDHE-ECDSA-CHACHA20-POLY1305-OLD", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xcc15, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD", "DHE-RSA-CHACHA20-POLY1305-OLD", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xcca8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xcca9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::Ecdhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xccaa, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::Dhe, 256, true, false, false, false, CipherCategory::High),
    cs(0xccab, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "PSK-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xccac, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-PSK-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::EcdhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xccad, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "DHE-PSK-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::DhePsk, 256, true, false, false, false, CipherCategory::High),
    cs(0xccae, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "RSA-PSK-CHACHA20-POLY1305", TlsVersion::Tls12, KeyExchange::Psk, 256, true, false, false, false, CipherCategory::High),
    cs(0xff00, "TLS_GOSTR341094_RSA_WITH_28147_CNT_MD5", "GOST-MD5", TlsVersion::Tls10, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0xff01, "TLS_RSA_WITH_28147_CNT_GOST94", "GOST-GOST94", TlsVersion::Tls10, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0xff02, "GOST-GOST89MAC", "GOST-GOST89MAC", TlsVersion::Tls10, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0xff03, "GOST-GOST89STREAM", "GOST-GOST89STREAM", TlsVersion::Tls10, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0xff85, "GOST2012256-GOST89-GOST89", "GOST2012256-GOST89-GOST89", TlsVersion::SslV3, KeyExchange::Gost, 256, false, false, false, false, CipherCategory::High),
    cs(0x0004, "TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x0005, "TLS_RSA_WITH_RC4_128_SHA", "RC4-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA-CBC-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x000a, "TLS_RSA_WITH_3DES_EDE_CBC_SHA", "DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x000d, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA", "DH-DSS-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Dh, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0010, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA", "DH-RSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Dh, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "EDH-DSS-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "EDH-RSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x001f, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA", "KRB5-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0020, "TLS_KRB5_WITH_RC4_128_SHA", "KRB5-RC4-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x0021, "TLS_KRB5_WITH_IDEA_CBC_SHA", "KRB5-IDEA-CBC-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x0023, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5", "KRB5-DES-CBC3-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0024, "TLS_KRB5_WITH_RC4_128_MD5", "KRB5-RC4-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x0025, "TLS_KRB5_WITH_IDEA_CBC_MD5", "KRB5-IDEA-CBC-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x0066, "TLS_DHE_DSS_WITH_RC4_128_SHA", "DHE-DSS-RC4-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x008a, "TLS_PSK_WITH_RC4_128_SHA", "PSK-RC4-SHA", TlsVersion::SslV3, KeyExchange::Psk, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x008b, "TLS_PSK_WITH_3DES_EDE_CBC_SHA", "PSK-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x008e, "TLS_DHE_PSK_WITH_RC4_128_SHA", "DHE-PSK-RC4-SHA", TlsVersion::SslV3, KeyExchange::DhePsk, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x008f, "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA", "DHE-PSK-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::DhePsk, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0092, "TLS_RSA_PSK_WITH_RC4_128_SHA", "RSA-PSK-RC4-SHA", TlsVersion::SslV3, KeyExchange::Psk, 128, false, false, true, false, CipherCategory::Medium),
    cs(0x0093, "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA", "RSA-PSK-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::Psk, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0096, "TLS_RSA_WITH_SEED_CBC_SHA", "SEED-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x0097, "TLS_DH_DSS_WITH_SEED_CBC_SHA", "DH-DSS-SEED-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x0098, "TLS_DH_RSA_WITH_SEED_CBC_SHA", "DH-RSA-SEED-SHA", TlsVersion::SslV3, KeyExchange::Dh, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x0099, "TLS_DHE_DSS_WITH_SEED_CBC_SHA", "DHE-DSS-SEED-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::Medium),
    cs(0x009a, "TLS_DHE_RSA_WITH_SEED_CBC_SHA", "DHE-RSA-SEED-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 128, false, true, false, false, CipherCategory::Medium),
    cs(0xc002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA", "ECDH-ECDSA-RC4-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 128, false, false, true, false, CipherCategory::Medium),
    cs(0xc003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDH-ECDSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", "ECDHE-ECDSA-RC4-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 128, false, false, true, false, CipherCategory::Medium),
    cs(0xc008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-ECDSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc00c, "TLS_ECDH_RSA_WITH_RC4_128_SHA", "ECDH-RSA-RC4-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 128, false, false, true, false, CipherCategory::Medium),
    cs(0xc00d, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA", "ECDH-RSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA", "ECDHE-RSA-RC4-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 128, false, false, true, false, CipherCategory::Medium),
    cs(0xc012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-RSA-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc01a, "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA", "SRP-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc01b, "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA", "SRP-RSA-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc01c, "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA", "SRP-DSS-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::Srp, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xc033, "TLS_ECDHE_PSK_WITH_RC4_128_SHA", "ECDHE-PSK-RC4-SHA", TlsVersion::SslV3, KeyExchange::EcdhePsk, 128, false, false, true, false, CipherCategory::Medium),
    cs(0xc034, "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA", "ECDHE-PSK-3DES-EDE-CBC-SHA", TlsVersion::SslV3, KeyExchange::EcdhePsk, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xfeff, "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", TlsVersion::SslV3, KeyExchange::Rsa, 112, false, true, false, true, CipherCategory::Medium),
    cs(0xffe0, "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA", TlsVersion::SslV3, KeyExchange::Rsa, 112, false, true, false, true, CipherCategory::Medium),
    cs(0x0009, "TLS_RSA_WITH_DES_CBC_SHA", "DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, true, false, false, CipherCategory::Low),
    cs(0x000c, "TLS_DH_DSS_WITH_DES_CBC_SHA", "DH-DSS-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dh, 56, false, true, false, false, CipherCategory::Low),
    cs(0x000f, "TLS_DH_RSA_WITH_DES_CBC_SHA", "DH-RSA-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dh, 56, false, true, false, false, CipherCategory::Low),
    cs(0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA", "EDH-DSS-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 56, false, true, false, false, CipherCategory::Low),
    cs(0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA", "EDH-RSA-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 56, false, true, false, false, CipherCategory::Low),
    cs(0x001e, "TLS_KRB5_WITH_DES_CBC_SHA", "KRB5-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 56, false, true, false, false, CipherCategory::Low),
    cs(0x0022, "TLS_KRB5_WITH_DES_CBC_MD5", "KRB5-DES-CBC-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 56, false, true, false, false, CipherCategory::Low),
    cs(0xfefe, "SSL_RSA_FIPS_WITH_DES_CBC_SHA", "SSL_RSA_FIPS_WITH_DES_CBC_SHA", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, true, false, false, CipherCategory::Low),
    cs(0xffe1, "SSL_RSA_FIPS_WITH_DES_CBC_SHA", "SSL_RSA_FIPS_WITH_DES_CBC_SHA", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, true, false, false, CipherCategory::Low),
    cs(0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5", "EXP-RC4-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 40, false, false, true, false, CipherCategory::Export),
    cs(0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5", "EXP-RC2-CBC-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 40, false, true, false, false, CipherCategory::Export),
    cs(0x000b, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA", "EXP-DH-DSS-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dh, 40, false, true, false, false, CipherCategory::Export),
    cs(0x000e, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-DH-RSA-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dh, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA", "EXP-EDH-DSS-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "EXP-EDH-RSA-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0026, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA", "EXP-KRB5-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0027, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA", "EXP-KRB5-RC2-CBC-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, true, false, false, CipherCategory::Export),
    cs(0x0028, "TLS_KRB5_EXPORT_WITH_RC4_40_SHA", "EXP-KRB5-RC4-SHA", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, false, true, false, CipherCategory::Export),
    cs(0x0029, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5", "EXP-KRB5-DES-CBC-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, true, false, false, CipherCategory::Export),
    cs(0x002a, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5", "EXP-KRB5-RC2-CBC-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, true, false, false, CipherCategory::Export),
    cs(0x002b, "TLS_KRB5_EXPORT_WITH_RC4_40_MD5", "EXP-KRB5-RC4-MD5", TlsVersion::SslV3, KeyExchange::Krb5, 40, false, false, true, false, CipherCategory::Export),
    cs(0x0060, "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5", "EXP1024-RC4-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, false, true, false, CipherCategory::Export),
    cs(0x0061, "TLS_RSA_EXPORT1024_WITH_RC2_56_MD5", "EXP1024-RC2-CBC-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, true, false, false, CipherCategory::Export),
    cs(0x0062, "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA", "EXP1024-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, true, false, false, CipherCategory::Export),
    cs(0x0063, "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA", "EXP1024-DHE-DSS-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 56, false, true, false, false, CipherCategory::Export),
    cs(0x0064, "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA", "EXP1024-RC4-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 56, false, false, true, false, CipherCategory::Export),
    cs(0x0065, "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA", "EXP1024-DHE-DSS-RC4-SHA", TlsVersion::SslV3, KeyExchange::Dhe, 56, false, false, true, false, CipherCategory::Export),
    cs(0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5", "EXP-ADH-RC4-MD5", TlsVersion::SslV3, KeyExchange::DhAnon, 40, false, false, true, false, CipherCategory::Anon),
    cs(0x0018, "TLS_DH_anon_WITH_RC4_128_MD5", "ADH-RC4-MD5", TlsVersion::SslV3, KeyExchange::DhAnon, 128, false, false, true, false, CipherCategory::Anon),
    cs(0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA", "EXP-ADH-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 40, false, true, false, false, CipherCategory::Anon),
    cs(0x001a, "TLS_DH_anon_WITH_DES_CBC_SHA", "ADH-DES-CBC-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 56, false, true, false, false, CipherCategory::Anon),
    cs(0x001b, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA", "ADH-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 112, false, true, false, true, CipherCategory::Anon),
    cs(0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA", "ADH-AES128-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0x003a, "TLS_DH_anon_WITH_AES_256_CBC_SHA", "ADH-AES256-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0x0046, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", "ADH-CAMELLIA128-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0x006c, "TLS_DH_anon_WITH_AES_128_CBC_SHA256", "ADH-AES128-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0x006d, "TLS_DH_anon_WITH_AES_256_CBC_SHA256", "ADH-AES256-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0x0089, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", "ADH-CAMELLIA256-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0x009b, "TLS_DH_anon_WITH_SEED_CBC_SHA", "ADH-SEED-SHA", TlsVersion::SslV3, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0x00a6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256", "ADH-AES128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, true, false, false, false, CipherCategory::Anon),
    cs(0x00a7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384", "ADH-AES256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::DhAnon, 256, true, false, false, false, CipherCategory::Anon),
    cs(0x00bf, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", "ADH-CAMELLIA128-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0x00c5, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", "ADH-CAMELLIA256-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0xc016, "TLS_ECDH_anon_WITH_RC4_128_SHA", "AECDH-RC4-SHA", TlsVersion::SslV3, KeyExchange::EcdhAnon, 128, false, false, true, false, CipherCategory::Anon),
    cs(0xc017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA", "AECDH-DES-CBC3-SHA", TlsVersion::SslV3, KeyExchange::EcdhAnon, 112, false, true, false, true, CipherCategory::Anon),
    cs(0xc018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "AECDH-AES128-SHA", TlsVersion::SslV3, KeyExchange::EcdhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0xc019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "AECDH-AES256-SHA", TlsVersion::SslV3, KeyExchange::EcdhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0xc046, "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256", "DH-anon-ARIA128-CBC-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, false, true, false, false, CipherCategory::Anon),
    cs(0xc047, "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384", "DH-anon-ARIA256-CBC-SHA384", TlsVersion::Tls12, KeyExchange::DhAnon, 256, false, true, false, false, CipherCategory::Anon),
    cs(0xc05a, "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256", "ADH-ARIA128-GCM-SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, true, false, false, false, CipherCategory::Anon),
    cs(0xc05b, "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384", "ADH-ARIA256-GCM-SHA384", TlsVersion::Tls12, KeyExchange::DhAnon, 256, true, false, false, false, CipherCategory::Anon),
    cs(0xc084, "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256", "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256", TlsVersion::Tls12, KeyExchange::DhAnon, 128, true, false, false, false, CipherCategory::Anon),
    cs(0xc085, "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384", "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384", TlsVersion::Tls12, KeyExchange::DhAnon, 256, true, false, false, false, CipherCategory::Anon),
    cs(0x0000, "TLS_NULL_WITH_NULL_NULL", "NULL", TlsVersion::SslV3, KeyExchange::Rsa, 0, false, false, false, false, CipherCategory::Null),
    cs(0x0001, "TLS_RSA_WITH_NULL_MD5", "NULL-MD5", TlsVersion::SslV3, KeyExchange::Rsa, 0, false, false, false, false, CipherCategory::Null),
    cs(0x0002, "TLS_RSA_WITH_NULL_SHA", "NULL-SHA", TlsVersion::SslV3, KeyExchange::Rsa, 0, false, false, false, false, CipherCategory::Null),
    cs(0x002c, "TLS_PSK_WITH_NULL_SHA", "PSK-NULL-SHA", TlsVersion::SslV3, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x002d, "TLS_DHE_PSK_WITH_NULL_SHA", "DHE-PSK-NULL-SHA", TlsVersion::SslV3, KeyExchange::DhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x002e, "TLS_RSA_PSK_WITH_NULL_SHA", "RSA-PSK-NULL-SHA", TlsVersion::SslV3, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x003b, "TLS_RSA_WITH_NULL_SHA256", "NULL-SHA256", TlsVersion::Tls12, KeyExchange::Rsa, 0, false, false, false, false, CipherCategory::Null),
    cs(0x0082, "TLS_GOSTR341094_WITH_NULL_GOSTR3411", "GOST94-NULL-GOST94", TlsVersion::Tls10, KeyExchange::Gost, 0, false, false, false, false, CipherCategory::Null),
    cs(0x0083, "TLS_GOSTR341001_WITH_NULL_GOSTR3411", "GOST2001-NULL-GOST94", TlsVersion::SslV3, KeyExchange::Gost, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b0, "TLS_PSK_WITH_NULL_SHA256", "PSK-NULL-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b1, "TLS_PSK_WITH_NULL_SHA384", "PSK-NULL-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b4, "TLS_DHE_PSK_WITH_NULL_SHA256", "DHE-PSK-NULL-SHA256", TlsVersion::Tls10, KeyExchange::DhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b5, "TLS_DHE_PSK_WITH_NULL_SHA384", "DHE-PSK-NULL-SHA384", TlsVersion::Tls10, KeyExchange::DhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b8, "TLS_RSA_PSK_WITH_NULL_SHA256", "RSA-PSK-NULL-SHA256", TlsVersion::Tls10, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0x00b9, "TLS_RSA_PSK_WITH_NULL_SHA384", "RSA-PSK-NULL-SHA384", TlsVersion::Tls10, KeyExchange::Psk, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc001, "TLS_ECDH_ECDSA_WITH_NULL_SHA", "ECDH-ECDSA-NULL-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA", "ECDHE-ECDSA-NULL-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc00b, "TLS_ECDH_RSA_WITH_NULL_SHA", "ECDH-RSA-NULL-SHA", TlsVersion::SslV3, KeyExchange::Ecdh, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc010, "TLS_ECDHE_RSA_WITH_NULL_SHA", "ECDHE-RSA-NULL-SHA", TlsVersion::SslV3, KeyExchange::Ecdhe, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc015, "TLS_ECDH_anon_WITH_NULL_SHA", "AECDH-NULL-SHA", TlsVersion::SslV3, KeyExchange::EcdhAnon, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc039, "TLS_ECDHE_PSK_WITH_NULL_SHA", "ECDHE-PSK-NULL-SHA", TlsVersion::SslV3, KeyExchange::EcdhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc03a, "TLS_ECDHE_PSK_WITH_NULL_SHA256", "ECDHE-PSK-NULL-SHA256", TlsVersion::Tls10, KeyExchange::EcdhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc03b, "TLS_ECDHE_PSK_WITH_NULL_SHA384", "ECDHE-PSK-NULL-SHA384", TlsVersion::Tls10, KeyExchange::EcdhePsk, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc0b4, "TLS_SHA256_SHA256", "TLS_SHA256_SHA256", TlsVersion::Tls13, KeyExchange::Tls13, 0, false, false, false, false, CipherCategory::Null),
    cs(0xc0b5, "TLS_SHA384_SHA384", "TLS_SHA384_SHA384", TlsVersion::Tls13, KeyExchange::Tls13, 0, false, false, false, false, CipherCategory::Null),
    cs(0xff87, "GOST2012256-NULL-STREEBOG256", "GOST2012256-NULL-STREEBOG256", TlsVersion::SslV3, KeyExchange::Gost, 0, false, false, false, false, CipherCategory::Null),
];

#[allow(clippy::too_many_arguments)]
const fn cs(
    id: u16,
    iana_name: &'static str,
    openssl_name: &'static str,
    min_version: TlsVersion,
    key_exchange: KeyExchange,
    cipher_bits: u16,
    is_aead: bool,
    is_cbc: bool,
    is_rc4: bool,
    is_3des: bool,
    category: CipherCategory,
) -> CipherSuiteInfo {
    CipherSuiteInfo {
        id,
        iana_name,
        openssl_name,
        min_version,
        key_exchange,
        cipher_bits,
        is_aead,
        is_cbc,
        is_rc4,
        is_3des,
        category,
    }
}

pub fn lookup_cipher(id: u16) -> Option<&'static CipherSuiteInfo> {
    CIPHER_SUITES.iter().find(|c| c.id == id)
}

pub fn ciphers_by_category(cat: CipherCategory) -> Vec<u16> {
    CIPHER_SUITES
        .iter()
        .filter(|c| c.category == cat)
        .map(|c| c.id)
        .collect()
}

pub fn ciphers_for_version(ver: TlsVersion) -> Vec<u16> {
    match ver {
        TlsVersion::Tls13 => CIPHER_SUITES
            .iter()
            .filter(|c| c.category == CipherCategory::Tls13 && c.is_default_probeable())
            .map(|c| c.id)
            .collect(),
        TlsVersion::Tls12 => CIPHER_SUITES
            .iter()
            .filter(|c| {
                c.category == CipherCategory::High
                    && c.min_version <= TlsVersion::Tls12
                    && c.is_default_probeable()
                    && !matches!(c.key_exchange, KeyExchange::Dh | KeyExchange::Ecdh)
            })
            .map(|c| c.id)
            .collect(),
        TlsVersion::Tls11 | TlsVersion::Tls10 => CIPHER_SUITES
            .iter()
            .filter(|c| {
                c.min_version <= ver
                    && matches!(c.category, CipherCategory::High | CipherCategory::Medium)
                    && c.is_default_probeable()
                    && !matches!(c.key_exchange, KeyExchange::Dh | KeyExchange::Ecdh)
            })
            .map(|c| c.id)
            .collect(),
        TlsVersion::SslV3 | TlsVersion::SslV2 => CIPHER_SUITES
            .iter()
            .filter(|c| {
                c.min_version == TlsVersion::SslV3
                    && matches!(c.category, CipherCategory::High | CipherCategory::Medium)
                    && c.is_default_probeable()
                    && !matches!(c.key_exchange, KeyExchange::Dh | KeyExchange::Ecdh)
            })
            .map(|c| c.id)
            .collect(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NamedGroupInfo {
    pub id: u16,
    pub name: &'static str,
    pub bits: u16,
    pub is_ffdhe: bool,
    pub default_probe: bool,
}

impl NamedGroupInfo {
    pub const fn is_default_probeable(&self) -> bool {
        self.default_probe
    }
}

/// Classical elliptic curves and FFDHE groups (46 groups: 41 EC + 5 FFDHE),
/// derived from testssl.sh `etc/curves-mapping.txt` (GPL-2.0-only).
/// All PQC and hybrid groups (`0x0200..=0x0202`, `0x11e9..=0x11ef`, `0x6399`) and NULL (`0x0000`) are excluded.
pub const NAMED_GROUPS: &[NamedGroupInfo] = &[
    // 14 default-probed modern/common classical groups:
    NamedGroupInfo { id: 0x001d, name: "x25519", bits: 253, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x0017, name: "secp256r1", bits: 256, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x0018, name: "secp384r1", bits: 384, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x0019, name: "secp521r1", bits: 521, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x001e, name: "x448", bits: 448, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x0015, name: "secp224r1", bits: 224, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x001a, name: "brainpoolP256r1", bits: 256, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x001b, name: "brainpoolP384r1", bits: 384, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x001c, name: "brainpoolP512r1", bits: 512, is_ffdhe: false, default_probe: true },
    NamedGroupInfo { id: 0x0100, name: "ffdhe2048", bits: 2048, is_ffdhe: true, default_probe: true },
    NamedGroupInfo { id: 0x0101, name: "ffdhe3072", bits: 3072, is_ffdhe: true, default_probe: true },
    NamedGroupInfo { id: 0x0102, name: "ffdhe4096", bits: 4096, is_ffdhe: true, default_probe: true },
    NamedGroupInfo { id: 0x0103, name: "ffdhe6144", bits: 6144, is_ffdhe: true, default_probe: true },
    NamedGroupInfo { id: 0x0104, name: "ffdhe8192", bits: 8192, is_ffdhe: true, default_probe: true },
    // 32 additional classical curves (legacy binary/prime, Brainpool TLS 1.3, GOST, SM2) for decoding/reporting:
    NamedGroupInfo { id: 0x0001, name: "sect163k1", bits: 163, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0002, name: "sect163r1", bits: 163, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0003, name: "sect163r2", bits: 163, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0004, name: "sect193r1", bits: 193, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0005, name: "sect193r2", bits: 193, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0006, name: "sect233k1", bits: 233, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0007, name: "sect233r1", bits: 233, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0008, name: "sect239k1", bits: 239, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0009, name: "sect283k1", bits: 283, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000a, name: "sect283r1", bits: 283, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000b, name: "sect409k1", bits: 409, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000c, name: "sect409r1", bits: 409, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000d, name: "sect571k1", bits: 571, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000e, name: "sect571r1", bits: 571, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x000f, name: "secp160k1", bits: 160, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0010, name: "secp160r1", bits: 160, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0011, name: "secp160r2", bits: 160, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0012, name: "secp192k1", bits: 192, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0013, name: "secp192r1", bits: 192, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0014, name: "secp224k1", bits: 224, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0016, name: "secp256k1", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x001f, name: "brainpoolP256r1tls13", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0020, name: "brainpoolP384r1tls13", bits: 384, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0021, name: "brainpoolP512r1tls13", bits: 512, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0022, name: "GC256A", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0023, name: "GC256B", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0024, name: "GC256C", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0025, name: "GC256D", bits: 256, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0026, name: "GC512A", bits: 512, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0027, name: "GC512B", bits: 512, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0028, name: "GC512C", bits: 512, is_ffdhe: false, default_probe: false },
    NamedGroupInfo { id: 0x0029, name: "curveSM2", bits: 256, is_ffdhe: false, default_probe: false },
];

pub fn lookup_group(id: u16) -> Option<&'static NamedGroupInfo> {
    NAMED_GROUPS.iter().find(|g| g.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registries_have_exact_counts_and_unique_ids() {
        assert_eq!(CIPHER_SUITES.len(), 361);
        let mut seen_ciphers = HashSet::new();
        for c in CIPHER_SUITES {
            assert!(
                seen_ciphers.insert(c.id),
                "duplicate cipher id 0x{:04x}",
                c.id
            );
        }
        assert_eq!(NAMED_GROUPS.len(), 46);
        assert_eq!(
            NAMED_GROUPS.iter().filter(|g| g.is_default_probeable()).count(),
            14
        );
        assert_eq!(NAMED_GROUPS.iter().filter(|g| g.is_ffdhe).count(), 5);
        assert_eq!(NAMED_GROUPS.iter().filter(|g| !g.is_ffdhe).count(), 41);
        let pqc_ids = [
            0x0000u16, 0x0200, 0x0201, 0x0202, 0x11e9, 0x11ea, 0x11eb, 0x11ec, 0x11ed, 0x11ee,
            0x11ef, 0x6399,
        ];
        let mut seen_groups = HashSet::new();
        for g in NAMED_GROUPS {
            assert!(!pqc_ids.contains(&g.id), "forbidden group 0x{:04x}", g.id);
            assert!(
                seen_groups.insert(g.id),
                "duplicate group id 0x{:04x}",
                g.id
            );
        }
    }

    #[test]
    fn sslv3_default_ciphers_exclude_weak_categories() {
        let suites = ciphers_for_version(TlsVersion::SslV3);
        assert!(!suites.is_empty());
        for id in suites {
            let info = lookup_cipher(id).expect("known cipher");
            assert!(matches!(
                info.category,
                CipherCategory::High | CipherCategory::Medium
            ));
            assert!(info.is_default_probeable());
        }
    }

    #[test]
    fn default_probeable_excludes_niche_and_null_tls13() {
        for id in [0x0000, 0xc0b4, 0xc0b5, 0x00c6, 0x00c7, 0x008e, 0xc021, 0x001f, 0x0080, 0x16b7] {
            let info = lookup_cipher(id).expect("present in full registry");
            assert!(!info.is_default_probeable(), "0x{id:04x} must not be default-probeable");
        }
        assert_eq!(lookup_cipher(0x0000).unwrap().category, CipherCategory::Null);
        assert_eq!(lookup_cipher(0xc0b4).unwrap().category, CipherCategory::Null);
        assert_eq!(lookup_cipher(0xc0b5).unwrap().category, CipherCategory::Null);
        for id in [0xcc13, 0xcc14, 0xcc15] {
            let info = lookup_cipher(id).expect("CHACHA20-OLD present");
            assert_eq!(info.category, CipherCategory::High);
            assert!(info.is_aead);
            assert!(info.is_default_probeable());
        }
        assert!(lookup_cipher(0xccac).unwrap().key_exchange.is_forward_secret());
        assert!(lookup_cipher(0xccad).unwrap().key_exchange.is_forward_secret());
        assert!(!lookup_cipher(0x00a5).unwrap().key_exchange.is_forward_secret());
        assert!(!lookup_cipher(0xc032).unwrap().key_exchange.is_forward_secret());
        assert_eq!(ciphers_for_version(TlsVersion::Tls13).len(), 5);
        assert!(ciphers_for_version(TlsVersion::Tls12).len() < 120);
        assert!(ciphers_for_version(TlsVersion::Tls10).len() < 60);
    }
}
