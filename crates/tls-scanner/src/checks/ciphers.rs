use crate::checks::protocols::{
    is_accepted_or_tls13_hrr, is_transient_outcome, is_transient_probe_error,
};
use crate::engine::{ProbeEngine, ScanError};
use crate::target::ScanTarget;
use futures::stream::{FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tls_wire::{
    CIPHER_SUITES, CipherCategory, ClientHelloBuilder, KeyExchange, TlsVersion, lookup_cipher,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcceptedCipher {
    pub protocol: TlsVersion,
    pub id_hex: String,
    pub iana_name: String,
    pub openssl_name: String,
    pub category: CipherCategory,
    pub key_exchange: KeyExchange,
    pub cipher_bits: u16,
    pub is_aead: bool,
    pub is_cbc: bool,
    pub is_rc4: bool,
    pub is_3des: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RejectedCipher {
    pub id_hex: String,
    pub iana_name: String,
    pub openssl_name: String,
    pub protocol: TlsVersion,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CiphersReport {
    pub accepted: Vec<AcceptedCipher>,
    pub server_cipher_order: Option<bool>,
    pub preferred_cipher: Option<String>,
    #[serde(default)]
    pub incomplete: bool,
    #[serde(default)]
    pub probe_errors: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<RejectedCipher>,
}

pub async fn run_ciphers_check(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    offered_protocols: &[TlsVersion],
) -> Result<CiphersReport, ScanError> {
    run_ciphers_check_with_options(engine, addr, target, offered_protocols, false, None, false)
        .await
}

pub async fn run_ciphers_check_mode(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    offered_protocols: &[TlsVersion],
    std_categories_only: bool,
) -> Result<CiphersReport, ScanError> {
    run_ciphers_check_with_options(
        engine,
        addr,
        target,
        offered_protocols,
        std_categories_only,
        None,
        false,
    )
    .await
}

pub async fn run_ciphers_check_with_options(
    engine: &ProbeEngine,
    addr: SocketAddr,
    target: &ScanTarget,
    offered_protocols: &[TlsVersion],
    std_categories_only: bool,
    single_cipher: Option<u16>,
    show_each: bool,
) -> Result<CiphersReport, ScanError> {
    let probe_versions: Vec<TlsVersion> = offered_protocols
        .iter()
        .copied()
        .filter(|&v| v != TlsVersion::SslV2)
        .collect();
    if probe_versions.is_empty() {
        return Ok(CiphersReport {
            accepted: Vec::new(),
            server_cipher_order: None,
            preferred_cipher: None,
            incomplete: false,
            probe_errors: 0,
            rejected: Vec::new(),
        });
    }

    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut probe_errors = 0usize;
    let sni_for = |ver: TlsVersion| -> Option<&str> {
        if ver >= TlsVersion::Tls10 {
            target.sni.as_deref()
        } else {
            None
        }
    };

    if let Some(target_id) = single_cipher {
        let Some(suite) = lookup_cipher(target_id) else {
            return Ok(CiphersReport {
                accepted,
                server_cipher_order: None,
                preferred_cipher: None,
                incomplete: false,
                probe_errors: 0,
                rejected,
            });
        };
        let items: Vec<(TlsVersion, &'static tls_wire::CipherSuiteInfo)> = probe_versions
            .iter()
            .copied()
            .filter(|&ver| match ver {
                TlsVersion::Tls13 => suite.category == CipherCategory::Tls13,
                _ => suite.category != CipherCategory::Tls13 && suite.min_version <= ver,
            })
            .map(|ver| (ver, suite))
            .collect();
        let results = engine
            .probe_batch_iter(addr, target, items, |&(ver, s)| {
                ClientHelloBuilder::for_cipher_probe(ver, vec![s.id])
                    .maybe_sni(sni_for(ver))
                    .build_record()
            })
            .await;
        for ((ver, s), res) in results {
            match res {
                Ok(outcome) => {
                    if is_transient_outcome(&outcome)
                        || outcome.read_error.is_some()
                        || outcome.invalid_record
                    {
                        probe_errors += 1;
                        if show_each {
                            rejected.push(RejectedCipher {
                                id_hex: format!("0x{:04x}", s.id),
                                iana_name: s.iana_name.to_string(),
                                openssl_name: s.openssl_name.to_string(),
                                protocol: ver,
                                reason: outcome
                                    .read_error
                                    .unwrap_or_else(|| "timeout or invalid record".into()),
                            });
                        }
                    } else if is_accepted_or_tls13_hrr(&outcome)
                        && let Some(sh) = outcome.flight.server_hello
                        && sh.negotiated_version == Some(ver)
                        && sh.cipher_suite == s.id
                    {
                        accepted.push(to_accepted(ver, s));
                    } else if show_each {
                        let reason = outcome
                            .flight
                            .alerts
                            .first()
                            .map(|a| a.description.label().to_string())
                            .unwrap_or_else(|| "rejected".into());
                        rejected.push(RejectedCipher {
                            id_hex: format!("0x{:04x}", s.id),
                            iana_name: s.iana_name.to_string(),
                            openssl_name: s.openssl_name.to_string(),
                            protocol: ver,
                            reason,
                        });
                    }
                }
                Err(e) => {
                    probe_errors += 1;
                    if show_each {
                        rejected.push(RejectedCipher {
                            id_hex: format!("0x{:04x}", s.id),
                            iana_name: s.iana_name.to_string(),
                            openssl_name: s.openssl_name.to_string(),
                            protocol: ver,
                            reason: e.to_string(),
                        });
                    }
                }
            }
        }
    } else if std_categories_only {
        const MAX_CATEGORY_ITERS: usize = 6;
        const MAX_CIPHERS_PER_HELLO: usize = 64;
        const ALL_CATS: &[CipherCategory] = &[
            CipherCategory::Tls13,
            CipherCategory::High,
            CipherCategory::Medium,
            CipherCategory::Low,
            CipherCategory::Export,
            CipherCategory::Anon,
            CipherCategory::Null,
        ];
        let mut jobs: Vec<(TlsVersion, Vec<u16>)> = Vec::new();
        for &ver in &probe_versions {
            for &cat in ALL_CATS {
                let ids: Vec<u16> = CIPHER_SUITES
                    .iter()
                    .filter(|s| {
                        let compat = match ver {
                            TlsVersion::Tls13 => s.category == CipherCategory::Tls13,
                            _ => s.category != CipherCategory::Tls13 && s.min_version <= ver,
                        };
                        compat && s.category == cat && s.is_default_probeable()
                    })
                    .map(|s| s.id)
                    .collect();
                for chunk in ids.chunks(MAX_CIPHERS_PER_HELLO) {
                    jobs.push((ver, chunk.to_vec()));
                }
            }
        }

        // Pipeline each (ver, category, <=64-suite chunk) independently via FuturesUnordered so fast
        // chunks never wait behind unrelated slow/dropping chunks; concurrency remains bounded by
        // engine.limiter while preserving fail-fast lossy_target short-circuiting.
        let lossy_target = Arc::new(AtomicBool::new(false));
        let transient_total = Arc::new(AtomicUsize::new(0));
        let retries_used = Arc::new(AtomicUsize::new(0));
        let mut futs = FuturesUnordered::new();

        for (ver, mut ids) in jobs {
            let sni = sni_for(ver).map(str::to_string);
            let lossy = Arc::clone(&lossy_target);
            let transients = Arc::clone(&transient_total);
            let retries = Arc::clone(&retries_used);
            futs.push(async move {
                let mut found: Vec<AcceptedCipher> = Vec::new();
                let mut local_errors = 0usize;
                for iter in 0..MAX_CATEGORY_ITERS {
                    if ids.is_empty() || lossy.load(Ordering::Relaxed) {
                        break;
                    }
                    let ch = match ClientHelloBuilder::for_cipher_probe(ver, ids.clone())
                        .maybe_sni(sni.as_deref())
                        .build_record()
                    {
                        Ok(rec) => rec,
                        Err(_) => {
                            local_errors += 1;
                            break;
                        }
                    };
                    let mut res = engine.probe_raw(addr, target, &ch).await;
                    let is_transient = match &res {
                        Err(e) => is_transient_probe_error(e),
                        Ok(out) => is_transient_outcome(out),
                    };
                    if is_transient {
                        let mut claimed_retry = false;
                        if iter == 0 && !lossy.load(Ordering::Relaxed) {
                            let mut cur = retries.load(Ordering::Relaxed);
                            while cur < 2 {
                                match retries.compare_exchange(
                                    cur,
                                    cur + 1,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                ) {
                                    Ok(_) => {
                                        claimed_retry = true;
                                        break;
                                    }
                                    Err(actual) => cur = actual,
                                }
                            }
                        }
                        if claimed_retry {
                            res = engine.probe_raw(addr, target, &ch).await;
                        }
                        let still_transient = match &res {
                            Err(e) => is_transient_probe_error(e),
                            Ok(out) => is_transient_outcome(out),
                        };
                        if still_transient && transients.fetch_add(1, Ordering::Relaxed) + 1 >= 2 {
                            lossy.store(true, Ordering::Relaxed);
                        }
                    }

                    let Ok(outcome) = res else {
                        local_errors += 1;
                        break;
                    };
                    if is_transient_outcome(&outcome)
                        || outcome.read_error.is_some()
                        || outcome.invalid_record
                    {
                        local_errors += 1;
                        break;
                    }
                    if !is_accepted_or_tls13_hrr(&outcome) {
                        break;
                    }
                    let Some(sh) = &outcome.flight.server_hello else {
                        break;
                    };
                    if sh.negotiated_version != Some(ver) || !ids.contains(&sh.cipher_suite) {
                        break;
                    }
                    if let Some(suite) = lookup_cipher(sh.cipher_suite)
                        && !found
                            .iter()
                            .any(|a| a.protocol == ver && a.iana_name == suite.iana_name)
                    {
                        found.push(to_accepted(ver, suite));
                    }
                    ids.retain(|&id| id != sh.cipher_suite);
                }
                (found, local_errors)
            });
        }

        while let Some((found, errs)) = futs.next().await {
            probe_errors += errs;
            for item in found {
                if !accepted
                    .iter()
                    .any(|a: &AcceptedCipher| a.protocol == item.protocol && a.iana_name == item.iana_name)
                {
                    accepted.push(item);
                }
            }
        }
    } else {
        let mut items = Vec::new();
        for &ver in &probe_versions {
            for suite in CIPHER_SUITES {
                let compatible = match ver {
                    TlsVersion::Tls13 => suite.category == CipherCategory::Tls13,
                    _ => suite.category != CipherCategory::Tls13 && suite.min_version <= ver,
                };
                if compatible {
                    items.push((ver, suite));
                }
            }
        }

        let results = engine
            .probe_batch_iter(addr, target, items, |&(ver, suite)| {
                ClientHelloBuilder::for_cipher_probe(ver, vec![suite.id])
                    .maybe_sni(sni_for(ver))
                    .build_record()
            })
            .await;
        for ((ver, suite), res) in results {
            match res {
                Ok(outcome) => {
                    if is_transient_outcome(&outcome)
                        || outcome.read_error.is_some()
                        || outcome.invalid_record
                    {
                        probe_errors += 1;
                        if show_each {
                            rejected.push(RejectedCipher {
                                id_hex: format!("0x{:04x}", suite.id),
                                iana_name: suite.iana_name.to_string(),
                                openssl_name: suite.openssl_name.to_string(),
                                protocol: ver,
                                reason: outcome
                                    .read_error
                                    .unwrap_or_else(|| "timeout or invalid record".into()),
                            });
                        }
                    } else if is_accepted_or_tls13_hrr(&outcome)
                        && let Some(sh) = outcome.flight.server_hello
                        && sh.negotiated_version == Some(ver)
                        && sh.cipher_suite == suite.id
                    {
                        accepted.push(to_accepted(ver, suite));
                    } else if show_each {
                        let reason = outcome
                            .flight
                            .alerts
                            .first()
                            .map(|a| a.description.label().to_string())
                            .unwrap_or_else(|| "rejected".into());
                        rejected.push(RejectedCipher {
                            id_hex: format!("0x{:04x}", suite.id),
                            iana_name: suite.iana_name.to_string(),
                            openssl_name: suite.openssl_name.to_string(),
                            protocol: ver,
                            reason,
                        });
                    }
                }
                Err(e) => {
                    probe_errors += 1;
                    if show_each {
                        rejected.push(RejectedCipher {
                            id_hex: format!("0x{:04x}", suite.id),
                            iana_name: suite.iana_name.to_string(),
                            openssl_name: suite.openssl_name.to_string(),
                            protocol: ver,
                            reason: e.to_string(),
                        });
                    }
                }
            }
        }
    }

    accepted.sort_by(|a, b| {
        b.protocol
            .cmp(&a.protocol)
            .then_with(|| a.id_hex.cmp(&b.id_hex))
    });
    rejected.sort_by(|a, b| {
        b.protocol
            .cmp(&a.protocol)
            .then_with(|| a.id_hex.cmp(&b.id_hex))
    });

    // Server cipher preference test on highest protocol with >= 2 accepted suites
    let mut server_cipher_order = None;
    let mut preferred_cipher = None;

    if single_cipher.is_none()
        && let Some(&top_ver) = probe_versions.iter().max()
    {
        let top_ids: Vec<u16> = CIPHER_SUITES
            .iter()
            .filter(|s| {
                accepted
                    .iter()
                    .any(|a| a.protocol == top_ver && a.iana_name == s.iana_name)
            })
            .map(|s| s.id)
            .collect();

        if top_ids.len() >= 2 {
            let a = top_ids[0];
            let b = top_ids[1];
            let ch_ab = ClientHelloBuilder::for_cipher_probe(top_ver, vec![a, b])
                .maybe_sni(sni_for(top_ver))
                .build_record()?;
            let ch_ba = ClientHelloBuilder::for_cipher_probe(top_ver, vec![b, a])
                .maybe_sni(sni_for(top_ver))
                .build_record()?;

            let (res_ab, res_ba) = tokio::join!(
                engine.probe_raw(addr, target, &ch_ab),
                engine.probe_raw(addr, target, &ch_ba)
            );
            if let (Ok(out_ab), Ok(out_ba)) = (res_ab, res_ba)
                && is_accepted_or_tls13_hrr(&out_ab)
                && is_accepted_or_tls13_hrr(&out_ba)
                && let (Some(sh_ab), Some(sh_ba)) =
                    (out_ab.flight.server_hello, out_ba.flight.server_hello)
                && sh_ab.negotiated_version == Some(top_ver)
                && sh_ba.negotiated_version == Some(top_ver)
            {
                let enforced = sh_ab.cipher_suite == sh_ba.cipher_suite;
                server_cipher_order = Some(enforced);
                if enforced {
                    preferred_cipher = lookup_cipher(sh_ab.cipher_suite)
                        .map(|c| c.iana_name.to_string())
                        .or_else(|| Some(format!("0x{:04x}", sh_ab.cipher_suite)));
                }
            }
        } else if top_ids.len() == 1 {
            preferred_cipher = lookup_cipher(top_ids[0]).map(|c| c.iana_name.to_string());
        }
    }

    Ok(CiphersReport {
        accepted,
        server_cipher_order,
        preferred_cipher,
        incomplete: probe_errors > 0,
        probe_errors,
        rejected,
    })
}

fn to_accepted(protocol: TlsVersion, suite: &tls_wire::CipherSuiteInfo) -> AcceptedCipher {
    AcceptedCipher {
        protocol,
        id_hex: format!("0x{:04x}", suite.id),
        iana_name: suite.iana_name.to_string(),
        openssl_name: suite.openssl_name.to_string(),
        category: suite.category,
        key_exchange: suite.key_exchange,
        cipher_bits: suite.cipher_bits,
        is_aead: suite.is_aead,
        is_cbc: suite.is_cbc,
        is_rc4: suite.is_rc4,
        is_3des: suite.is_3des,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{BoxedTransport, ProbeConfig, TransportConnector};
    use futures::future::BoxFuture;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test]
    async fn std_category_timeouts_mark_ciphers_report_incomplete() {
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
        let target = ScanTarget::parse("lossy.internal:443").unwrap();
        let rep = run_ciphers_check_mode(&engine, addr, &target, &[TlsVersion::Tls12], true)
            .await
            .unwrap();
        assert!(rep.incomplete);
        assert!(rep.probe_errors >= 2);
        assert!(rep.accepted.is_empty());
    }

    #[tokio::test]
    async fn std_mode_chunks_high_batches_and_filters_default_probeable() {
        use std::sync::Mutex;

        struct CaptureConnector {
            seen: Arc<Mutex<Vec<Vec<u8>>>>,
        }
        impl TransportConnector for CaptureConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let seen = Arc::clone(&self.seen);
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(4096);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buf = [0u8; 2048];
                        if let Ok(n) = server_io.read(&mut buf).await
                            && n > 0
                        {
                            seen.lock().unwrap().push(buf[..n].to_vec());
                            // handshake_failure fatal alert
                            let _ = server_io
                                .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40])
                                .await;
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let seen = Arc::new(Mutex::new(Vec::new()));
        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(CaptureConnector {
                seen: Arc::clone(&seen),
            }),
        );
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("compact.internal:443").unwrap();
        let _ = run_ciphers_check_mode(&engine, addr, &target, &[TlsVersion::Tls12, TlsVersion::Tls13], true)
            .await
            .unwrap();

        let hellos = seen.lock().unwrap();
        assert!(!hellos.is_empty());
        for rec in hellos.iter() {
            assert!(
                rec.len() < 400,
                "ClientHello record too large for F5 safety: {} bytes",
                rec.len()
            );
            let sid_len = rec[43] as usize;
            let cs_off = 44 + sid_len;
            let cs_len = u16::from_be_bytes([rec[cs_off], rec[cs_off + 1]]) as usize;
            assert!(cs_len / 2 <= 64, "batch exceeded 64 suites: {}", cs_len / 2);
            for chunk in rec[cs_off + 2..cs_off + 2 + cs_len].chunks_exact(2) {
                let id = u16::from_be_bytes([chunk[0], chunk[1]]);
                let info = lookup_cipher(id).expect("suite in registry");
                assert!(
                    info.is_default_probeable(),
                    "non-default-probeable suite 0x{id:04x} ({}) leaked into -s probe",
                    info.iana_name
                );
            }
        }
    }

    #[tokio::test]
    async fn single_cipher_and_show_each_report_accepted_and_rejected() {
        struct SingleAcceptConnector(u16);
        impl TransportConnector for SingleAcceptConnector {
            fn connect(
                &self,
                _addr: SocketAddr,
                _connect_timeout: Duration,
            ) -> BoxFuture<'_, Result<BoxedTransport, ScanError>> {
                let ok_suite = self.0;
                Box::pin(async move {
                    let (client_io, mut server_io) = tokio::io::duplex(2048);
                    tokio::spawn(async move {
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        let mut buf = [0u8; 1024];
                        if let Ok(n) = server_io.read(&mut buf).await
                            && n > 46
                        {
                            let sid_len = buf[43] as usize;
                            let cs_off = 44 + sid_len;
                            let offered = u16::from_be_bytes([buf[cs_off + 2], buf[cs_off + 3]]);
                            if offered == ok_suite {
                                let mut sh = vec![0x03, 0x03];
                                sh.extend_from_slice(&[0x11; 32]);
                                sh.push(0);
                                sh.extend_from_slice(&ok_suite.to_be_bytes());
                                sh.push(0);
                                let mut hs = vec![0x02, 0x00, 0x00, sh.len() as u8];
                                hs.extend_from_slice(&sh);
                                let mut rec = vec![0x16, 0x03, 0x03, 0x00, hs.len() as u8];
                                rec.extend_from_slice(&hs);
                                rec.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x04, 0x0e, 0x00, 0x00, 0x00]);
                                let _ = server_io.write_all(&rec).await;
                            } else {
                                let _ = server_io
                                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 40])
                                    .await;
                            }
                        }
                    });
                    Ok(Box::new(client_io) as BoxedTransport)
                })
            }
        }

        let engine = ProbeEngine::with_connector(
            ProbeConfig::default(),
            Arc::new(SingleAcceptConnector(0xc02f)),
        );
        let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let target = ScanTarget::parse("single.internal:443").unwrap();

        let rep_hit = run_ciphers_check_with_options(
            &engine,
            addr,
            &target,
            &[TlsVersion::Tls12],
            false,
            Some(0xc02f),
            true,
        )
        .await
        .unwrap();
        assert_eq!(rep_hit.accepted.len(), 1);
        assert!(rep_hit.rejected.is_empty());

        let rep_miss = run_ciphers_check_with_options(
            &engine,
            addr,
            &target,
            &[TlsVersion::Tls12],
            false,
            Some(0xc030),
            true,
        )
        .await
        .unwrap();
        assert!(rep_miss.accepted.is_empty());
        assert_eq!(rep_miss.rejected.len(), 1);
        assert_eq!(rep_miss.rejected[0].reason, "handshake_failure");
    }
}
