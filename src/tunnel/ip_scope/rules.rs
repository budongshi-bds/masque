//! Zero-dependency scope primitives shared with `verification/rust`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeFamily {
    V4,
    V6,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeError {
    UnsupportedHostname,
    UnsupportedProtocolZero,
}

/// Normalize optional `ipproto` from a parsed CONNECT-IP URI template.
/// RFC 9484 uses `ip_protocol = 0` in `ROUTE_ADVERTISEMENT` to mean wildcard,
/// so an explicit `"0"` URI variable cannot be represented unambiguously.
#[inline]
pub const fn validate_ipproto(ipproto: Option<u8>) -> Result<Option<u8>, ScopeError> {
    match ipproto {
        Some(0) => Err(ScopeError::UnsupportedProtocolZero),
        other => Ok(other),
    }
}

/// Check upper-layer protocol against a normalized `ipproto` (`None` or `Some(1..=255)`).
/// Non-initial IPv6 fragments have unknown upper-layer protocol (`None`) and fail
/// closed whenever the tunnel is scoped to a specific `ipproto`.
#[inline]
pub const fn allows_protocol(scoped_proto: Option<u8>, upper_proto: Option<u8>) -> bool {
    match scoped_proto {
        None => true,
        Some(expected) => matches!(upper_proto, Some(actual) if actual == expected),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawTargetBounds {
    Any,
    V4(u32, u32),
    V6(u128, u128),
}

/// Pure, family-exact target bound check shared with Kani proofs.
#[inline]
pub const fn allows_target_addr(
    bounds: RawTargetBounds,
    addr_v4: Option<u32>,
    addr_v6: Option<u128>,
) -> bool {
    match bounds {
        RawTargetBounds::Any => true,
        RawTargetBounds::V4(start, end) => match addr_v4 {
            Some(ip) => start <= ip && ip <= end,
            None => false,
        },
        RawTargetBounds::V6(start, end) => match addr_v6 {
            Some(ip) => start <= ip && ip <= end,
            None => false,
        },
    }
}
