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
}
