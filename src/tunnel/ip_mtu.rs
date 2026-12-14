//! Pure CONNECT-IP effective MTU, DPLPMTUD bounds, and ICMP PTB rate limiter.
//!
//! Kept free of external crate dependencies so Kani harnesses in
//! `verification/rust` can import and verify the production functions directly.

use std::time::{Duration, Instant};

/// Minimum allowed `quic.pmtud_max_probes` setting.
pub const MIN_PMTUD_MAX_PROBES: u8 = 1;
/// Maximum allowed `quic.pmtud_max_probes` setting.
pub const MAX_PMTUD_MAX_PROBES: u8 = 10;
/// Default `quic.pmtud_max_probes` setting aligned with RFC 8899 §5.1.2.
pub const DEFAULT_PMTUD_MAX_PROBES: u8 = 3;

/// Per-direction burst allowance for proxy-generated ICMP Packet Too Big errors.
pub const PTB_BURST_TOKENS: u32 = 8;
/// Token refill interval in milliseconds (10 tokens/sec sustained per direction).
pub const PTB_REFILL_INTERVAL_MS: u64 = 100;
/// Minimum IPv6 path MTU required by RFC 9484 §7.2 for QUIC DATAGRAM carriage.
pub const IPV6_MIN_TUNNEL_MTU: usize = 1280;
/// Lower bound on QUIC short-header packet overhead (1-byte header + max 4-byte
/// packet number + 16-byte AEAD tag, excluding variable DCID length), matching
/// `quiche::Connection::dgram_max_writable_len`.
pub const MIN_QUIC_PACKET_OVERHEAD: usize = 21;
/// Minimum RFC 9221 DATAGRAM frame overhead (1-byte frame type without length).
pub const MIN_QUIC_DGRAM_FRAME_OVERHEAD: usize = 1;
/// QUIC DATAGRAM framing overhead subtracted by quiche's `dgram_max_writable_len`
/// (1-byte frame type + 2-byte `MAX_DGRAM_OVERHEAD`).
pub const QUIC_DGRAM_FRAME_OVERHEAD: usize = 3;
/// Maximum seconds to wait for DPLPMTUD probing or migration revalidation
/// before aborting an IPv6 CONNECT-IP tunnel whose effective MTU stays below 1280.
pub const IPV6_PMTUD_PROBE_WAIT_SECS: u64 = 5;

/// Classification of whether an HTTP/3 native-DATAGRAM CONNECT-IP tunnel can
/// satisfy RFC 9484 §7.2's 1280-byte minimum IPv6 MTU requirement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv6MtuStatus {
    /// Either native DATAGRAMs are not used for IPv6 or the active writable MTU
    /// is at least 1280 bytes.
    ConfirmedSufficient,
    /// DPLPMTUD probing or migration revalidation is still in progress and the
    /// transport/peer ceiling allows reaching at least 1280 bytes once a probe
    /// completes within the bounded deadline.
    Probing,
    /// The path cannot or did not reach an effective MTU of at least 1280 bytes.
    ConfirmedInsufficient,
}

#[inline]
const fn clamp_u64_to_usize(value: u64) -> usize {
    #[cfg(target_pointer_width = "64")]
    {
        value as usize
    }
    #[cfg(not(target_pointer_width = "64"))]
    if value > usize::MAX as u64 {
        usize::MAX
    } else {
        value as usize
    }
}

/// Compute the upper bound on inner IP packet size achievable over native HTTP/3
/// DATAGRAMs once DPLPMTUD finishes, given local and peer transport parameters.
///
/// Returns `None` if the peer did not advertise `max_datagram_frame_size`.
#[inline]
pub const fn max_probable_h3_ip_mtu(
    local_max_datagram_size: usize,
    peer_max_udp_payload_size: Option<u64>,
    peer_max_datagram_frame_size: Option<u64>,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(peer_frame_raw) = peer_max_datagram_frame_size else {
        return None;
    };
    let peer_frame = clamp_u64_to_usize(peer_frame_raw);
    let peer_udp = match peer_max_udp_payload_size {
        Some(limit) => clamp_u64_to_usize(limit),
        None => local_max_datagram_size,
    };
    let udp_ceiling = if local_max_datagram_size < peer_udp {
        local_max_datagram_size
    } else {
        peer_udp
    };
    let quic_payload_ceiling = udp_ceiling.saturating_sub(MIN_QUIC_PACKET_OVERHEAD);
    let dgram_frame_ceiling = if peer_frame < quic_payload_ceiling {
        peer_frame
    } else {
        quic_payload_ceiling
    };
    Some(
        dgram_frame_ceiling
            .saturating_sub(MIN_QUIC_DGRAM_FRAME_OVERHEAD)
            .saturating_sub(datagram_header_len),
    )
}

/// Classify whether a native HTTP/3 DATAGRAM IPv6 tunnel is sufficient, still
/// waiting on DPLPMTUD probing/revalidation, or confirmed below RFC 9484 §7.2's
/// 1280-byte minimum MTU.
#[inline]
pub const fn classify_h3_ipv6_mtu(
    native_datagrams: bool,
    has_ipv6: bool,
    effective_mtu: Option<usize>,
    discover_pmtu: bool,
    pmtu_confirmed: bool,
    max_probable_mtu: Option<usize>,
    probe_deadline_expired: bool,
) -> Ipv6MtuStatus {
    if !native_datagrams || !has_ipv6 {
        return Ipv6MtuStatus::ConfirmedSufficient;
    }
    match effective_mtu {
        Some(mtu) if mtu >= IPV6_MIN_TUNNEL_MTU => Ipv6MtuStatus::ConfirmedSufficient,
        _ => {
            if !discover_pmtu || pmtu_confirmed || probe_deadline_expired {
                return Ipv6MtuStatus::ConfirmedInsufficient;
            }
            match max_probable_mtu {
                Some(ceiling) if ceiling >= IPV6_MIN_TUNNEL_MTU => Ipv6MtuStatus::Probing,
                _ => Ipv6MtuStatus::ConfirmedInsufficient,
            }
        }
    }
}

/// Return whether `value` is within the allowed `quic.pmtud_max_probes` range.
#[inline]
pub const fn validate_pmtud_max_probes(value: u8) -> bool {
    value >= MIN_PMTUD_MAX_PROBES && value <= MAX_PMTUD_MAX_PROBES
}

/// Decide whether an accepted `PeerMigrated` event should trigger QUIC PMTU
/// revalidation on the replacement active path.
#[inline]
pub const fn should_revalidate_pmtu_on_migration(
    discover_pmtu: bool,
    source_rebound: bool,
) -> bool {
    discover_pmtu && source_rebound
}

/// Compute the maximum inner IP packet size writable as one native HTTP/3
/// CONNECT-IP DATAGRAM frame from `dgram_max_writable_len` and framing length.
#[inline]
pub const fn effective_h3_ip_mtu(
    dgram_max_writable_len: Option<usize>,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(writable) = dgram_max_writable_len else {
        return None;
    };
    Some(writable.saturating_sub(datagram_header_len))
}

/// Compute the validated maximum inner IP packet size writable as one native
/// HTTP/3 CONNECT-IP DATAGRAM frame.
///
/// Constrains `quiche`'s `dgram_max_writable_len` (peer `max_datagram_frame_size`,
/// AEAD overhead, and current send limit — which may temporarily reflect an
/// unvalidated in-flight DPLPMTUD probe candidate) by the active path's
/// validated `PathStats::pmtu` minus short-header, DCID, AEAD, and DATAGRAM
/// framing overhead. Fails closed (`None`) if either bound is unavailable.
#[inline]
pub const fn validated_h3_ip_mtu(
    dgram_max_writable_len: Option<usize>,
    active_path_pmtu: Option<usize>,
    dcid_len: usize,
    datagram_header_len: usize,
) -> Option<usize> {
    let Some(writable) = dgram_max_writable_len else {
        return None;
    };
    let Some(path_pmtu) = active_path_pmtu else {
        return None;
    };
    let writable_inner = writable.saturating_sub(datagram_header_len);
    let path_overhead = MIN_QUIC_PACKET_OVERHEAD
        .saturating_add(dcid_len)
        .saturating_add(QUIC_DGRAM_FRAME_OVERHEAD)
        .saturating_add(datagram_header_len);
    let path_inner = path_pmtu.saturating_sub(path_overhead);
    if path_inner < writable_inner {
        Some(path_inner)
    } else {
        Some(writable_inner)
    }
}

/// Decide whether RFC 9484 §7.2 requires aborting an IPv6-capable CONNECT-IP
/// tunnel over native QUIC DATAGRAMs because the effective inner IP MTU is below 1280.
#[inline]
pub const fn should_abort_h3_ipv6_tunnel(
    native_datagrams: bool,
    has_ipv6: bool,
    effective_mtu: Option<usize>,
) -> bool {
    matches!(
        classify_h3_ipv6_mtu(
            native_datagrams,
            has_ipv6,
            effective_mtu,
            false,
            true,
            None,
            false,
        ),
        Ipv6MtuStatus::ConfirmedInsufficient
    )
}

/// Open-channel tracking for HTTP/2 CONNECT-IP response draining after request FIN.
///
/// Ensures both the control-reply queue and the accepted PTB queue drain to
/// completion before emitting response `END_STREAM`, while refusing to pull new
/// TUN return packets once `control_open` closes on client FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2IpDrainState {
    pub control_open: bool,
    pub ptb_open: bool,
}

impl H2IpDrainState {
    #[inline]
    pub const fn new() -> Self {
        Self {
            control_open: true,
            ptb_open: true,
        }
    }

    #[inline]
    pub const fn is_finished(self) -> bool {
        !self.control_open && !self.ptb_open
    }

    #[inline]
    pub const fn accepts_tun_returns(self) -> bool {
        self.control_open
    }

    #[inline]
    pub const fn close_control(&mut self) {
        self.control_open = false;
    }

    #[inline]
    pub const fn close_ptb(&mut self) {
        self.ptb_open = false;
    }
}

impl Default for H2IpDrainState {
    fn default() -> Self {
        Self::new()
    }
}

/// Advance a pure token-bucket rate limiter by `elapsed_millis` and consume one
/// token if available, returning `(allowed, next_tokens, next_carry_millis)`.
#[inline]
pub const fn ptb_limiter_step(
    tokens: u32,
    carry_millis: u64,
    elapsed_millis: u64,
    burst: u32,
    refill_interval_ms: u64,
) -> (bool, u32, u64) {
    if burst == 0 {
        return (false, 0, 0);
    }
    if refill_interval_ms == 0 {
        return (true, burst - 1, 0);
    }
    let bounded_tokens = if tokens > burst { burst } else { tokens };
    let total_ms = carry_millis.saturating_add(elapsed_millis);
    let gained_u64 = total_ms / refill_interval_ms;
    let rem_ms = total_ms % refill_interval_ms;
    let gained = if gained_u64 > u32::MAX as u64 {
        u32::MAX
    } else {
        gained_u64 as u32
    };
    let replenished = bounded_tokens.saturating_add(gained);
    let (capped, next_carry) = if replenished >= burst {
        (burst, 0)
    } else {
        (replenished, rem_ms)
    };
    if capped > 0 {
        (true, capped - 1, next_carry)
    } else {
        (false, 0, next_carry)
    }
}

/// Per-tunnel, per-direction token bucket bounding generated ICMP PTB messages.
#[derive(Debug, Clone)]
pub(crate) struct PacketTooBigLimiter {
    tokens: u32,
    carry_millis: u64,
    last_update: Instant,
}

impl PacketTooBigLimiter {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: PTB_BURST_TOKENS,
            carry_millis: 0,
            last_update: now,
        }
    }

    pub(crate) fn try_take(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last_update);
        let elapsed_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        if elapsed_ms > 0 {
            self.last_update = self
                .last_update
                .checked_add(Duration::from_millis(elapsed_ms))
                .unwrap_or(now);
        }
        let (allowed, next_tokens, next_carry) = ptb_limiter_step(
            self.tokens,
            self.carry_millis,
            elapsed_ms,
            PTB_BURST_TOKENS,
            PTB_REFILL_INTERVAL_MS,
        );
        self.tokens = next_tokens;
        self.carry_millis = next_carry;
        allowed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_and_migration_helpers_respect_bounds() {
        assert!(!validate_pmtud_max_probes(0));
        assert!(validate_pmtud_max_probes(1));
        assert!(validate_pmtud_max_probes(DEFAULT_PMTUD_MAX_PROBES));
        assert!(validate_pmtud_max_probes(10));
        assert!(!validate_pmtud_max_probes(11));

        assert!(should_revalidate_pmtu_on_migration(true, true));
        assert!(!should_revalidate_pmtu_on_migration(false, true));
        assert!(!should_revalidate_pmtu_on_migration(true, false));

        assert_eq!(effective_h3_ip_mtu(None, 2), None);
        assert_eq!(effective_h3_ip_mtu(Some(1), 2), Some(0));
        assert_eq!(effective_h3_ip_mtu(Some(1300), 2), Some(1298));

        assert!(!should_abort_h3_ipv6_tunnel(false, true, None));
        assert!(!should_abort_h3_ipv6_tunnel(false, true, Some(1200)));
        assert!(!should_abort_h3_ipv6_tunnel(true, false, None));
        assert!(!should_abort_h3_ipv6_tunnel(true, false, Some(1200)));
        assert!(should_abort_h3_ipv6_tunnel(true, true, None));
        assert!(should_abort_h3_ipv6_tunnel(true, true, Some(1279)));
        assert!(!should_abort_h3_ipv6_tunnel(true, true, Some(1280)));
        assert!(!should_abort_h3_ipv6_tunnel(true, true, Some(1350)));

        let mut drain_a = H2IpDrainState::new();
        assert!(!drain_a.is_finished() && drain_a.accepts_tun_returns());
        drain_a.close_control();
        assert!(!drain_a.is_finished() && !drain_a.accepts_tun_returns());
        drain_a.close_ptb();
        assert!(drain_a.is_finished() && !drain_a.accepts_tun_returns());

        let mut drain_b = H2IpDrainState::default();
        drain_b.close_ptb();
        assert!(!drain_b.is_finished() && drain_b.accepts_tun_returns());
        drain_b.close_control();
        assert!(drain_b.is_finished() && !drain_b.accepts_tun_returns());
    }

    #[test]
    fn ptb_limiter_enforces_burst_sub_ms_preservation_and_saturation() {
        let start = Instant::now();
        let mut limiter = PacketTooBigLimiter::new(start);

        for _ in 0..PTB_BURST_TOKENS {
            assert!(limiter.try_take(start));
        }
        assert!(!limiter.try_take(start));

        // Sub-millisecond calls must not drop accumulated progress toward the next ms.
        for step in 1..=200 {
            let t = start + Duration::from_micros(step * 500);
            let allowed = limiter.try_take(t);
            if step == 200 {
                assert!(allowed, "100ms elapsed should refill one token");
            } else {
                assert!(!allowed);
            }
        }

        // Pure helper saturates without panicking at u64::MAX.
        assert_eq!(
            ptb_limiter_step(0, 99, u64::MAX, PTB_BURST_TOKENS, PTB_REFILL_INTERVAL_MS),
            (true, PTB_BURST_TOKENS - 1, 0)
        );
    }

    #[test]
    fn ipv6_pmtud_ceiling_and_three_state_classification_cover_all_transitions() {
        assert_eq!(max_probable_h3_ip_mtu(1450, Some(1450), None, 2), None);
        assert_eq!(
            max_probable_h3_ip_mtu(1200, Some(1450), Some(65_535), 2),
            Some(1200 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1350, Some(1350), Some(1350), 2),
            Some(1350 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, Some(u64::MAX), Some(u64::MAX), 2),
            Some(1450 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, Some(1250), Some(1400), 2),
            Some(1250 - MIN_QUIC_PACKET_OVERHEAD - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );
        assert_eq!(
            max_probable_h3_ip_mtu(1450, None, Some(1281), 2),
            Some(1281 - MIN_QUIC_DGRAM_FRAME_OVERHEAD - 2)
        );

        let high_ceiling = max_probable_h3_ip_mtu(1450, Some(1450), Some(65_535), 2);
        let low_ceiling = max_probable_h3_ip_mtu(1200, Some(1450), Some(65_535), 2);
        assert!(high_ceiling.unwrap() >= IPV6_MIN_TUNNEL_MTU);
        assert!(low_ceiling.unwrap() < IPV6_MIN_TUNNEL_MTU);

        // Non-native-datagram or IPv4-only tunnels are always sufficient.
        assert_eq!(
            classify_h3_ipv6_mtu(false, true, Some(1154), true, false, low_ceiling, true),
            Ipv6MtuStatus::ConfirmedSufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, false, Some(1154), true, false, low_ceiling, true),
            Ipv6MtuStatus::ConfirmedSufficient
        );

        // Server-created migrated paths can have pmtu() == None while effective_mtu >= 1280.
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1280), true, false, None, true),
            Ipv6MtuStatus::ConfirmedSufficient
        );

        // Transient 1200-byte probing window with sufficient ceiling waits in Probing.
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), true, false, high_ceiling, false),
            Ipv6MtuStatus::Probing
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, None, true, false, high_ceiling, false),
            Ipv6MtuStatus::Probing
        );

        // Confirmed < 1280, disabled discovery, expired probe deadline, or narrow ceiling aborts.
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), true, true, high_ceiling, false),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), false, false, high_ceiling, false),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), true, false, high_ceiling, true),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), true, false, low_ceiling, false),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, Some(1154), true, false, None, false),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Unvalidated in-flight probe candidate (e.g. dgram_writable=1406) must be clamped by
        // active_path_pmtu=1200 (yields 1154) and stay Probing or abort when confirmed/expired.
        let candidate_clamped = validated_h3_ip_mtu(Some(1406), Some(1200), 20, 2);
        assert_eq!(candidate_clamped, Some(1154));
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                true,
                false,
                high_ceiling,
                false
            ),
            Ipv6MtuStatus::Probing
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                true,
                true,
                high_ceiling,
                false
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );
        assert_eq!(
            classify_h3_ipv6_mtu(
                true,
                true,
                candidate_clamped,
                true,
                false,
                high_ceiling,
                true
            ),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Once active_path_pmtu confirms 1450, validated_h3_ip_mtu yields 1404 -> ConfirmedSufficient.
        let validated_1450 = validated_h3_ip_mtu(Some(1406), Some(1450), 20, 2);
        assert_eq!(validated_1450, Some(1404));
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, validated_1450, true, false, high_ceiling, true),
            Ipv6MtuStatus::ConfirmedSufficient
        );

        // Peer DATAGRAM limit still constrains the result even when active_path_pmtu is large.
        let peer_limited = validated_h3_ip_mtu(Some(1200), Some(1450), 20, 2);
        assert_eq!(peer_limited, Some(1198));
        assert_eq!(
            classify_h3_ipv6_mtu(true, true, peer_limited, true, true, high_ceiling, false),
            Ipv6MtuStatus::ConfirmedInsufficient
        );

        // Missing active_path_pmtu or dgram_max_writable_len fails closed (None).
        assert_eq!(validated_h3_ip_mtu(Some(1406), None, 20, 2), None);
        assert_eq!(validated_h3_ip_mtu(None, Some(1450), 20, 2), None);
    }
}
