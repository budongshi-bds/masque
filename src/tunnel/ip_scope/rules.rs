//! Zero-dependency scope primitives shared with `verification/rust`.

/// Upper bound on `ROUTE_ADVERTISEMENT` ranges encoded for a scoped tunnel.
pub const MAX_ADVERTISED_ROUTES: usize = 256;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAdvertisementError {
    NoUsableFamily,
    TooManyRoutes,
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
///
/// Per RFC 9484 §4.6 and §4.7.3, ICMP is always permitted within target scope
/// (ICMPv4 = protocol 1 on IPv4; ICMPv6 = protocol 58 on IPv6), regardless of
/// any `ipproto` scoping. Non-initial IPv6 fragments have unknown upper-layer
/// protocol (`None`) and fail closed whenever the tunnel is scoped to a
/// specific `ipproto`.
#[inline]
pub const fn allows_protocol(
    scoped_proto: Option<u8>,
    ip_version: u8,
    upper_proto: Option<u8>,
) -> bool {
    match scoped_proto {
        None => true,
        Some(expected) => match upper_proto {
            Some(actual) if actual == expected => true,
            Some(1) if ip_version == 4 => true,
            Some(58) if ip_version == 6 => true,
            _ => false,
        },
    }
}

/// Determine which IP address families should be leased for a CONNECT-IP request.
///
/// Unscoped unrestricted tunnels lease every configured family. When either a
/// request scope or a narrowed account policy restricts destinations, only
/// families with allowed routes are leased.
#[inline]
pub const fn select_leased_families(
    required_family: Option<ScopeFamily>,
    narrow_by_policy: bool,
    policy_has_v4: bool,
    policy_has_v6: bool,
) -> (bool, bool) {
    let family_v4 = !matches!(required_family, Some(ScopeFamily::V6));
    let family_v6 = !matches!(required_family, Some(ScopeFamily::V4));
    if narrow_by_policy {
        (family_v4 && policy_has_v4, family_v6 && policy_has_v6)
    } else {
        (family_v4, family_v6)
    }
}

/// Verify that advertised routes for the leased IP families are non-empty and do
/// not exceed `MAX_ADVERTISED_ROUTES` without silent truncation.
#[inline]
pub const fn check_scoped_route_capacity(
    leased_v4: bool,
    leased_v6: bool,
    v4_routes: usize,
    v6_routes: usize,
) -> Result<usize, RouteAdvertisementError> {
    let active_v4 = if leased_v4 { v4_routes } else { 0 };
    let active_v6 = if leased_v6 { v6_routes } else { 0 };
    let Some(total) = active_v4.checked_add(active_v6) else {
        return Err(RouteAdvertisementError::TooManyRoutes);
    };
    if total == 0 {
        return Err(RouteAdvertisementError::NoUsableFamily);
    }
    if total > MAX_ADVERTISED_ROUTES {
        return Err(RouteAdvertisementError::TooManyRoutes);
    }
    Ok(total)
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
