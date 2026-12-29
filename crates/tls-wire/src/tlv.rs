use thiserror::Error;

pub const EXT_SERVER_NAME: u16 = 0x0000;
pub const EXT_STATUS_REQUEST: u16 = 0x0005;
pub const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
pub const EXT_EC_POINT_FORMATS: u16 = 0x000b;
pub const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
pub const EXT_HEARTBEAT: u16 = 0x000f;
pub const EXT_ALPN: u16 = 0x0010;
pub const EXT_SIGNED_CERT_TIMESTAMP: u16 = 0x0012;
pub const EXT_ENCRYPT_THEN_MAC: u16 = 0x0016;
pub const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
pub const EXT_SESSION_TICKET: u16 = 0x0023;
pub const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
pub const EXT_NPN: u16 = 0x3374;
pub const EXT_PRE_SHARED_KEY: u16 = 0x0029;
pub const EXT_EARLY_DATA: u16 = 0x002a;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
pub const EXT_COOKIE: u16 = 0x002c;
pub const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
pub const EXT_KEY_SHARE: u16 = 0x0033;
pub const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireError {
    #[error("buffer truncated: needed {needed} bytes, had {available}")]
    Truncated { needed: usize, available: usize },
    #[error("unexpected record content type: 0x{0:02x}")]
    UnexpectedRecordType(u8),
    #[error("unexpected handshake type: 0x{0:02x}")]
    UnexpectedHandshakeType(u8),
    #[error(
        "malformed TLV extension 0x{ext_type:04x}: declared {declared} bytes, remaining {remaining}"
    )]
    MalformedExtension {
        ext_type: u16,
        declared: usize,
        remaining: usize,
    },
    #[error("malformed handshake message: {0}")]
    MalformedHandshake(&'static str),
    #[error("length overflow building TLS structure: {0}")]
    LengthOverflow(&'static str),
}

/// Zero-copy view into a single 4-byte-header TLS Extension (Type + Length + Value).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlvExtension<'a> {
    pub ext_type: u16,
    pub payload: &'a [u8],
}

/// Trait implemented by typed extension views decoded from raw TLV extensions.
pub trait TlvReadable<'a>: Sized {
    fn from_tlv(ext: TlvExtension<'a>) -> Result<Self, WireError>;
}

/// Zero-copy iterator over a raw TLS extensions block (after the 2-byte total extensions length).
pub struct TlvIter<'a> {
    buf: &'a [u8],
}

impl<'a> TlvIter<'a> {
    pub fn new(extensions_block: &'a [u8]) -> Self {
        Self {
            buf: extensions_block,
        }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len()
    }
}

impl<'a> Iterator for TlvIter<'a> {
    type Item = Result<TlvExtension<'a>, WireError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.is_empty() {
            return None;
        }
        if self.buf.len() < 4 {
            let available = self.buf.len();
            self.buf = &[];
            return Some(Err(WireError::Truncated {
                needed: 4,
                available,
            }));
        }

        let ext_type = u16::from_be_bytes([self.buf[0], self.buf[1]]);
        let ext_len = u16::from_be_bytes([self.buf[2], self.buf[3]]) as usize;
        let rest = &self.buf[4..];

        if rest.len() < ext_len {
            let remaining = rest.len();
            self.buf = &[];
            return Some(Err(WireError::MalformedExtension {
                ext_type,
                declared: ext_len,
                remaining,
            }));
        }

        let payload = &rest[..ext_len];
        self.buf = &rest[ext_len..];
        Some(Ok(TlvExtension { ext_type, payload }))
    }
}

/// Extracts the raw extensions slice from a complete TLS Record containing a ClientHello.
/// Returns `&[]` when a legacy SSLv3/TLS ClientHello cleanly ends without an extensions block.
pub fn extract_client_hello_extensions(record: &[u8]) -> Result<&[u8], WireError> {
    // 5-byte TLS Record Header + 4-byte Handshake Header + 2-byte version + 32-byte random
    if record.len() < 43 {
        return Err(WireError::Truncated {
            needed: 43,
            available: record.len(),
        });
    }
    if record[0] != 0x16 {
        return Err(WireError::UnexpectedRecordType(record[0]));
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let record_end = 5 + rec_len;
    if record.len() < record_end {
        return Err(WireError::Truncated {
            needed: record_end,
            available: record.len(),
        });
    }
    if record[5] != 0x01 {
        return Err(WireError::UnexpectedHandshakeType(record[5]));
    }

    let hs_len = ((record[6] as usize) << 16) | ((record[7] as usize) << 8) | (record[8] as usize);
    let hs_end = 9 + hs_len;
    if hs_end > record_end {
        return Err(WireError::MalformedHandshake(
            "handshake length exceeds record length",
        ));
    }

    let mut pos = 43;

    let sid_len = *record.get(pos).ok_or(WireError::Truncated {
        needed: pos + 1,
        available: record.len(),
    })? as usize;
    pos += 1 + sid_len;

    if hs_end < pos + 2 {
        return Err(WireError::Truncated {
            needed: pos + 2,
            available: hs_end,
        });
    }
    let cs_len = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2 + cs_len;

    if hs_end < pos + 1 {
        return Err(WireError::Truncated {
            needed: pos + 1,
            available: hs_end,
        });
    }
    let comp_len = record[pos] as usize;
    pos += 1 + comp_len;

    if pos > hs_end {
        return Err(WireError::MalformedHandshake(
            "ClientHello fields exceed handshake bounds",
        ));
    }
    if pos == hs_end {
        return Ok(&[]);
    }

    if hs_end < pos + 2 {
        return Err(WireError::Truncated {
            needed: pos + 2,
            available: hs_end,
        });
    }
    let ext_total = u16::from_be_bytes([record[pos], record[pos + 1]]) as usize;
    pos += 2;

    if hs_end < pos + ext_total {
        return Err(WireError::Truncated {
            needed: pos + ext_total,
            available: hs_end,
        });
    }

    Ok(&record[pos..pos + ext_total])
}

/// Decoded ServerHello `supported_versions` (0x002b) extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedVersionExt {
    pub version: u16,
}

impl<'a> TlvReadable<'a> for SelectedVersionExt {
    fn from_tlv(ext: TlvExtension<'a>) -> Result<Self, WireError> {
        if ext.payload.len() != 2 {
            return Err(WireError::MalformedExtension {
                ext_type: ext.ext_type,
                declared: 2,
                remaining: ext.payload.len(),
            });
        }
        Ok(Self {
            version: u16::from_be_bytes([ext.payload[0], ext.payload[1]]),
        })
    }
}

/// Decoded ServerHello `key_share` (0x0033) extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerKeyShareExt<'a> {
    pub group: u16,
    pub key_exchange: &'a [u8],
}

impl<'a> TlvReadable<'a> for ServerKeyShareExt<'a> {
    fn from_tlv(ext: TlvExtension<'a>) -> Result<Self, WireError> {
        if ext.payload.len() < 4 {
            return Err(WireError::Truncated {
                needed: 4,
                available: ext.payload.len(),
            });
        }
        let group = u16::from_be_bytes([ext.payload[0], ext.payload[1]]);
        let key_len = u16::from_be_bytes([ext.payload[2], ext.payload[3]]) as usize;
        let rest = &ext.payload[4..];
        if rest.len() < key_len {
            return Err(WireError::MalformedExtension {
                ext_type: ext.ext_type,
                declared: key_len,
                remaining: rest.len(),
            });
        }
        Ok(Self {
            group,
            key_exchange: &rest[..key_len],
        })
    }
}

/// Decoded HelloRetryRequest `key_share` (0x0033) extension (2-byte selected group only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HrrKeyShareExt {
    pub selected_group: u16,
}

impl<'a> TlvReadable<'a> for HrrKeyShareExt {
    fn from_tlv(ext: TlvExtension<'a>) -> Result<Self, WireError> {
        if ext.payload.len() != 2 {
            return Err(WireError::MalformedExtension {
                ext_type: ext.ext_type,
                declared: 2,
                remaining: ext.payload.len(),
            });
        }
        Ok(Self {
            selected_group: u16::from_be_bytes([ext.payload[0], ext.payload[1]]),
        })
    }
}

/// Decoded ALPN (0x0010) protocol selection from ServerHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlpnExt<'a> {
    pub selected_protocol: &'a str,
}

impl<'a> TlvReadable<'a> for AlpnExt<'a> {
    fn from_tlv(ext: TlvExtension<'a>) -> Result<Self, WireError> {
        if ext.payload.len() < 3 {
            return Err(WireError::Truncated {
                needed: 3,
                available: ext.payload.len(),
            });
        }
        let list_len = u16::from_be_bytes([ext.payload[0], ext.payload[1]]) as usize;
        if ext.payload.len() < 2 + list_len || list_len < 1 {
            return Err(WireError::MalformedExtension {
                ext_type: ext.ext_type,
                declared: 2 + list_len,
                remaining: ext.payload.len(),
            });
        }
        let proto_len = ext.payload[2] as usize;
        if 3 + proto_len > 2 + list_len {
            return Err(WireError::MalformedExtension {
                ext_type: ext.ext_type,
                declared: proto_len,
                remaining: (2 + list_len).saturating_sub(3),
            });
        }
        let proto = std::str::from_utf8(&ext.payload[3..3 + proto_len])
            .map_err(|_| WireError::MalformedHandshake("non-UTF8 ALPN identifier"))?;
        Ok(Self {
            selected_protocol: proto,
        })
    }
}
