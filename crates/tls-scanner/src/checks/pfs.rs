use crate::checks::ciphers::AcceptedCipher;
use crate::checks::protocols::{is_accepted_or_tls13_hrr, is_transient_outcome};
use crate::engine::{ProbeEngine, ScanError};
use crate::target::ScanTarget;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use tls_wire::{
    CIPHER_SUITES, CipherCategory, ClientHelloBuilder, KeyExchange, NAMED_GROUPS, ServerFlight,
    ServerKeyExchangeInfo, TlsVersion, lookup_common_prime_sha256,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SupportedGroupResult {
    pub protocol: TlsVersion,
    pub group_name: String,
    pub bits: u16,
    pub is_ffdhe: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PfsReport {
    pub pfs_offered: bool,
    pub supported_groups: Vec<SupportedGroupResult>,
    pub dhe_min_bits: Option<usize>,
    #[serde(default)]
    pub dhe_common_prime: Option<String>,
    #[serde(default)]
    pub incomplete: bool,
    #[serde(default)]
    pub probe_errors: usize,
}

fn record_dhe_params(
    flight: &ServerFlight,
    prime_bits: usize,
    dhe_min_bits: &mut Option<usize>,
    dhe_common_prime: &mut Option<String>,
) {
    let is_smaller = dhe_min_bits.is_none_or(|cur| prime_bits < cur);
    let is_same_min = dhe_min_bits.is_some_and(|cur| prime_bits == cur);
    if is_smaller {
        *dhe_min_bits = Some(prime_bits);
    }
    if (is_smaller || (is_same_min && dhe_common_prime.is_none()))
        && let Some(ref prime_bytes) = flight.dhe_prime_bytes
    {
        let digest: [u8; 32] = Sha256::digest(prime_bytes).into();
        if let Some(matched) = lookup_common_prime_sha256(&digest) {
            *dhe_common_prime = Some(matched.name.to_string());
        } else if is_smaller {
            *dhe_common_prime = None;
        }
    } else if is_smaller {
        *dhe_common_prime = None;
    }
}

pub async fn run_pfs_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    offered_protocols: &[TlsVersion],
    accepted_ciphers: &[AcceptedCipher],
) -> Result<PfsReport, ScanError> {
    let pfs_offered = accepted_ciphers
        .iter()
        .any(|c| c.key_exchange.is_forward_secret());

    let tls12_dhe_suites: Vec<u16> = CIPHER_SUITES
        .iter()
        .filter(|c| {
            c.category != CipherCategory::Tls13
                && matches!(c.category, CipherCategory::High | CipherCategory::Medium)
                && c.is_default_probeable()
                && c.min_version <= TlsVersion::Tls12
                && c.key_exchange == KeyExchange::Dhe
        })
        .map(|c| c.id)
        .collect();
    let tls12_ecdhe_suites: Vec<u16> = CIPHER_SUITES
        .iter()
        .filter(|c| {
            c.category != CipherCategory::Tls13
                && matches!(c.category, CipherCategory::High | CipherCategory::Medium)
                && c.is_default_probeable()
                && c.min_version <= TlsVersion::Tls12
                && c.key_exchange == KeyExchange::Ecdhe
        })
        .map(|c| c.id)
        .collect();

    let has_tls12_dhe = accepted_ciphers
        .iter()
        .any(|c| c.protocol == TlsVersion::Tls12 && c.key_exchange == KeyExchange::Dhe);
    let has_tls12_ecdhe = accepted_ciphers
        .iter()
        .any(|c| c.protocol == TlsVersion::Tls12 && c.key_exchange == KeyExchange::Ecdhe);

    let mut probes = Vec::new();
    for ver in [TlsVersion::Tls13, TlsVersion::Tls12] {
        if !offered_protocols.contains(&ver) {
            continue;
        }
        for group in NAMED_GROUPS.iter().filter(|g| g.is_default_probeable()) {
            let mut builder =
                ClientHelloBuilder::for_group_probe(ver, group.id).maybe_sni(target.sni.as_deref());
            if ver == TlsVersion::Tls12 {
                if group.is_ffdhe {
                    // Skip FFDHE probes under TLS 1.2 if no DHE cipher is accepted
                    if !has_tls12_dhe || tls12_dhe_suites.is_empty() {
                        continue;
                    }
                    builder = builder.cipher_suites(tls12_dhe_suites.clone());
                } else {
                    // On TLS 1.2 curve probes, offer only ECDHE suites so RSA-preferring servers don't mask curves.
                    if (!has_tls12_ecdhe && !accepted_ciphers.is_empty())
                        || tls12_ecdhe_suites.is_empty()
                    {
                        continue;
                    }
                    builder = builder.cipher_suites(tls12_ecdhe_suites.clone());
                }
            }
            probes.push(((ver, group), builder.build_record()?));
        }
    }

    let results = engine.probe_batch(addr, target, probes).await;
    let mut supported_groups = Vec::new();
    let mut dhe_min_bits: Option<usize> = None;
    let mut dhe_common_prime: Option<String> = None;
    let mut probe_errors = 0usize;

    for ((ver, group), res) in results {
        let Ok(outcome) = res else {
            probe_errors += 1;
            continue;
        };
        if is_transient_outcome(&outcome) || outcome.read_error.is_some() || outcome.invalid_record
        {
            probe_errors += 1;
            continue;
        }
        if !is_accepted_or_tls13_hrr(&outcome) {
            continue;
        }
        match ver {
            TlsVersion::Tls13 => {
                if let Some(sh) = &outcome.flight.server_hello
                    && sh.negotiated_version == Some(TlsVersion::Tls13)
                    && sh.selected_key_share_group == Some(group.id)
                {
                    supported_groups.push(SupportedGroupResult {
                        protocol: ver,
                        group_name: group.name.to_string(),
                        bits: group.bits,
                        is_ffdhe: group.is_ffdhe,
                    });
                }
            }
            TlsVersion::Tls12 => {
                if outcome
                    .flight
                    .server_hello
                    .as_ref()
                    .and_then(|sh| sh.negotiated_version)
                    != Some(TlsVersion::Tls12)
                {
                    continue;
                }
                match outcome.flight.server_key_exchange {
                    Some(ServerKeyExchangeInfo::EcdheNamedCurve { curve_id })
                        if curve_id == group.id =>
                    {
                        supported_groups.push(SupportedGroupResult {
                            protocol: ver,
                            group_name: group.name.to_string(),
                            bits: group.bits,
                            is_ffdhe: false,
                        });
                    }
                    Some(ServerKeyExchangeInfo::DheParams { prime_bits }) => {
                        record_dhe_params(
                            &outcome.flight,
                            prime_bits,
                            &mut dhe_min_bits,
                            &mut dhe_common_prime,
                        );
                        // Only record as RFC 7919 FFDHE group when prime size matches the probed FFDHE group ID.
                        if group.is_ffdhe && prime_bits == group.bits as usize {
                            supported_groups.push(SupportedGroupResult {
                                protocol: ver,
                                group_name: group.name.to_string(),
                                bits: group.bits,
                                is_ffdhe: true,
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    // Measure DHE prime bits across TLS 1.2, TLS 1.1, TLS 1.0, and SSLv3 (catches classic RFC 5246 DHE & legacy Logjam).
    let mut dhe_probes = Vec::new();
    for ver in [
        TlsVersion::Tls12,
        TlsVersion::Tls11,
        TlsVersion::Tls10,
        TlsVersion::SslV3,
    ] {
        if !offered_protocols.contains(&ver) {
            continue;
        }
        let accepted_dhe_ids: Vec<u16> = CIPHER_SUITES
            .iter()
            .filter(|c| {
                c.key_exchange == KeyExchange::Dhe
                    && accepted_ciphers
                        .iter()
                        .any(|a| a.protocol == ver && a.iana_name == c.iana_name)
            })
            .map(|c| c.id)
            .collect();
        let dhe_suites: Vec<u16> = if !accepted_dhe_ids.is_empty() {
            accepted_dhe_ids
        } else if accepted_ciphers.is_empty() {
            CIPHER_SUITES
                .iter()
                .filter(|c| {
                    c.category != CipherCategory::Tls13
                        && matches!(c.category, CipherCategory::High | CipherCategory::Medium)
                        && c.is_default_probeable()
                        && c.min_version <= ver
                        && c.key_exchange == KeyExchange::Dhe
                })
                .map(|c| c.id)
                .collect()
        } else {
            continue;
        };
        if dhe_suites.is_empty() {
            continue;
        }
        let mut builder = ClientHelloBuilder::for_cipher_probe(ver, dhe_suites);
        if ver >= TlsVersion::Tls10 {
            builder = builder.maybe_sni(target.sni.as_deref());
        }
        dhe_probes.push((ver, builder.build_record()?));
    }

    if !dhe_probes.is_empty() {
        for (ver, res) in engine.probe_batch(addr, target, dhe_probes).await {
            let Ok(outcome) = res else {
                probe_errors += 1;
                continue;
            };
            if is_transient_outcome(&outcome)
                || outcome.read_error.is_some()
                || outcome.invalid_record
            {
                probe_errors += 1;
                continue;
            }
            if outcome.accepted()
                && outcome
                    .flight
                    .server_hello
                    .as_ref()
                    .and_then(|sh| sh.negotiated_version)
                    == Some(ver)
                && let Some(ServerKeyExchangeInfo::DheParams { prime_bits }) =
                    outcome.flight.server_key_exchange
            {
                record_dhe_params(
                    &outcome.flight,
                    prime_bits,
                    &mut dhe_min_bits,
                    &mut dhe_common_prime,
                );
            }
        }
    }

    // Deduplicate any repeated group entries
    supported_groups.sort_by(|a, b| {
        b.protocol
            .cmp(&a.protocol)
            .then_with(|| a.group_name.cmp(&b.group_name))
    });
    supported_groups.dedup_by(|a, b| a.protocol == b.protocol && a.group_name == b.group_name);

    Ok(PfsReport {
        pfs_offered,
        supported_groups,
        dhe_min_bits,
        dhe_common_prime,
        incomplete: probe_errors > 0,
        probe_errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
    use futures::future::BoxFuture;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn group_probe_timeouts_mark_pfs_report_incomplete() {
        struct TimeoutConnector;
        impl TransportConnector for TimeoutConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                Box::pin(async move {
                    let (client_io, server_io) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        let _hold = server_io;
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let cfg = ProbeConfig {
            connect_timeout: Duration::from_millis(80),
            read_timeout: Duration::from_millis(80),
            concurrency: 8,
            ..Default::default()
        };
        let engine = ProbeEngine::with_connector(cfg, Arc::new(TimeoutConnector));
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("pfs-lossy.internal:443").unwrap();
        assert_eq!(
            NAMED_GROUPS.iter().filter(|g| g.is_default_probeable()).count(),
            14
        );
        let rep = run_pfs_check(&engine, addr, &target, &[TlsVersion::Tls13], &[])
            .await
            .unwrap();
        assert!(rep.incomplete);
        assert_eq!(rep.probe_errors, 14);
        assert!(rep.dhe_min_bits.is_none());
    }

    #[test]
    fn matches_weakdh_1024_common_prime_from_sha256_even_with_leading_zero_trimmed() {
        let hex_p = "829FEBFCE3EE0434862D3364A62BDE7B65F0C74A3A53B555291414FCAE5E86D734B16DBDCC952B1C5EB443B154B3B46662E811E11D8BC73134018A5EA7B5B6A9720D84BC28B74822C5AF24C904E5BB5ADABF8FF2A5ED7B456688D6CAB82F8AF0188A456C3ED62D2FEACF6BD3FD47337D884DFA09F0A3D69675E35806E3AE9593";
        let bytes: Vec<u8> = (0..hex_p.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_p[i..i + 2], 16).unwrap())
            .collect();
        let flight = ServerFlight {
            dhe_prime_bytes: Some(bytes),
            ..Default::default()
        };
        let mut min_bits = None;
        let mut common = None;
        record_dhe_params(&flight, 1024, &mut min_bits, &mut common);
        assert_eq!(min_bits, Some(1024));
        assert!(
            common.as_deref().is_some_and(|n| n.contains("weakdh.org/1024-bit")),
            "expected weakdh 1024 common prime match, got {common:?}"
        );
    }
}
