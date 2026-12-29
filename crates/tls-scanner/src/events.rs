use crate::CrossHostDrownAlert;
use crate::report::ScanReport;
use tls_wire::TlsVersion;

/// Hard cap for raw record bytes captured inside a `WireFrameEvent` preview.
pub const MAX_WIRE_PREVIEW_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireDirection {
    Tx,
    Rx,
}

#[derive(Debug, Clone)]
pub struct WireFrameEvent {
    pub target: String,
    pub port: u16,
    pub scanned_ip: String,
    pub dir: WireDirection,
    pub content_type: u8,
    pub record_version: u16,
    pub record_len: usize,
    pub summary: String,
    pub preview: Vec<u8>,
    pub truncated: bool,
}

#[derive(Debug, Clone)]
pub enum ProbeOutcomeKind {
    Accepted {
        version: Option<TlsVersion>,
        cipher: Option<u16>,
        group: Option<u16>,
    },
    Rejected {
        alert: Option<String>,
    },
    Timeout,
    InvalidRecord,
    Error(String),
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    TargetStarted {
        target: String,
        port: u16,
        index: usize,
        total: usize,
    },
    TargetResolved {
        target: String,
        port: u16,
        ips: Vec<String>,
    },
    ProbeStarted {
        target: String,
        port: u16,
        label: String,
    },
    ProbeFinished {
        target: String,
        port: u16,
        label: String,
        rtt_ms: f64,
        bytes_rx: usize,
        outcome: ProbeOutcomeKind,
    },
    WireFrame(WireFrameEvent),
    SectionComplete {
        target: String,
        port: u16,
        section: &'static str,
        elapsed_ms: u64,
        ok: bool,
    },
    TargetFinished {
        target: String,
        port: u16,
        report: Box<ScanReport>,
    },
    CrossHostDrown(CrossHostDrownAlert),
    FleetSummary {
        targets_total: usize,
        targets_ok: usize,
        targets_err: usize,
        elapsed_ms: u64,
        dropped_events: u64,
    },
}

/// Copies at most `MAX_WIRE_PREVIEW_BYTES` (512 B) from `bytes` for bounded TUI rendering.
pub fn truncate_preview(bytes: &[u8]) -> (Vec<u8>, bool) {
    if bytes.len() <= MAX_WIRE_PREVIEW_BYTES {
        (bytes.to_vec(), false)
    } else {
        (bytes[..MAX_WIRE_PREVIEW_BYTES].to_vec(), true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncate_preview_caps_at_512_bytes() {
        let small = vec![0x16u8; 128];
        let (p_small, t_small) = truncate_preview(&small);
        assert_eq!(p_small.len(), 128);
        assert!(!t_small);

        let exact = vec![0x16u8; MAX_WIRE_PREVIEW_BYTES];
        let (p_exact, t_exact) = truncate_preview(&exact);
        assert_eq!(p_exact.len(), MAX_WIRE_PREVIEW_BYTES);
        assert!(!t_exact);

        let large = vec![0xaau8; MAX_WIRE_PREVIEW_BYTES + 300];
        let (p_large, t_large) = truncate_preview(&large);
        assert_eq!(p_large.len(), MAX_WIRE_PREVIEW_BYTES);
        assert!(t_large);
        assert!(p_large.iter().all(|&b| b == 0xaa));
    }
}
