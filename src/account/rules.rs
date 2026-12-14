//! Pure policy-narrowing, revocation, and tunnel-quota decision rules.
//!
//! Kept free of external crate dependencies so Kani harnesses in
//! `verification/rust` can import and verify the production decision functions
//! directly.

/// Proxy protocol classes subject to per-account feature gates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyProtocol {
    Tcp,
    Udp,
    Ip,
}

/// Evaluate whether an authenticated account may open a tunnel for `protocol`.
///
/// Account settings may only narrow the global service gate: disabling an
/// account or setting an override to `false` denies the protocol, whereas
/// `Some(true)` never enables a globally disabled protocol.
#[inline]
pub fn protocol_allowed(
    global_enabled: bool,
    account_enabled: bool,
    allow_tcp: Option<bool>,
    allow_udp: Option<bool>,
    allow_ip: Option<bool>,
    protocol: ProxyProtocol,
) -> bool {
    if !global_enabled || !account_enabled {
        return false;
    }
    match protocol {
        ProxyProtocol::Tcp => allow_tcp.unwrap_or(true),
        ProxyProtocol::Udp => allow_udp.unwrap_or(true),
        ProxyProtocol::Ip => allow_ip.unwrap_or(true),
    }
}

/// Compute the monotonic session revocation epoch for an account snapshot across a reload.
///
/// Only an account that was already present, enabled before and after the reload,
/// and unchanged in credentials/bindings and effective policy inherits `previous_epoch`.
/// Any disablement, removal, edit, or re-enablement stamps `reload_epoch` so an old
/// session carrying an earlier epoch can never be re-authorized by a later restore.
#[inline]
pub const fn next_revocation_epoch(
    previous_epoch: Option<u64>,
    previous_enabled: bool,
    incoming_enabled: bool,
    unchanged_binding_and_policy: bool,
    reload_epoch: u64,
) -> u64 {
    match previous_epoch {
        Some(prev) if previous_enabled && incoming_enabled && unchanged_binding_and_policy => prev,
        _ => reload_epoch,
    }
}

/// Evaluate whether an active session's credential, policy, and revocation-epoch
/// snapshot still authorize the session after a configuration reload.
#[inline]
pub const fn account_still_authorized(
    current_enabled: bool,
    credential_matches: bool,
    policy_matches: bool,
    session_epoch: u64,
    current_epoch: u64,
) -> bool {
    current_enabled && credential_matches && policy_matches && session_epoch == current_epoch
}

/// Verify that entries sharing an explicit `account_id` declare identical
/// concurrent tunnel limits (`None == None` or `Some(a) == Some(b)`).
#[inline]
pub const fn shared_account_cap_consistent(
    existing_cap: Option<usize>,
    incoming_cap: Option<usize>,
) -> bool {
    match (existing_cap, incoming_cap) {
        (None, None) => true,
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Evaluate whether a client-originated CONNECT-IP packet satisfies source lease,
/// effective account IP policy, and tunnel scope rules.
#[inline]
pub const fn connect_ip_egress_allowed(
    src_assigned: bool,
    dst_allowed_by_policy: bool,
    dst_allowed_by_scope: bool,
) -> bool {
    src_assigned && dst_allowed_by_policy && dst_allowed_by_scope
}

/// Evaluate whether a TUN-originated CONNECT-IP ingress packet satisfies
/// effective account IP policy and tunnel scope rules (or the RFC 9484 §6
/// quoted ICMP error exception for an allowed outbound target).
#[inline]
pub const fn connect_ip_ingress_allowed(
    src_allowed_by_policy: bool,
    src_allowed_by_scope: bool,
    quoted_icmp_error_allowed: bool,
) -> bool {
    (src_allowed_by_policy && src_allowed_by_scope) || quoted_icmp_error_allowed
}

/// Intersect two optional sorted, deduplicated port allow-lists monotonically into
/// `out`, returning `None` only when both layers leave ports unrestricted.
///
/// When both are present, `out` must have length at least `outer.len().min(inner.len())`;
/// when only one is present, `out` must fit that slice.
#[allow(clippy::manual_memcpy)]
pub fn narrow_ports_into(
    outer: Option<&[u16]>,
    inner: Option<&[u16]>,
    out: &mut [u16],
) -> Option<usize> {
    match (outer, inner) {
        (None, None) => None,
        (Some(ports), None) | (None, Some(ports)) => {
            assert!(out.len() >= ports.len());
            let mut idx = 0;
            while idx < ports.len() {
                out[idx] = ports[idx];
                idx += 1;
            }
            Some(ports.len())
        }
        (Some(outer), Some(inner)) => {
            let (mut i, mut j, mut out_len) = (0usize, 0usize, 0usize);
            while i < outer.len() && j < inner.len() {
                match outer[i].cmp(&inner[j]) {
                    std::cmp::Ordering::Less => i += 1,
                    std::cmp::Ordering::Greater => j += 1,
                    std::cmp::Ordering::Equal => {
                        if out_len == 0 || out[out_len - 1] != outer[i] {
                            out[out_len] = outer[i];
                            out_len += 1;
                        }
                        i += 1;
                        j += 1;
                    }
                }
            }
            Some(out_len)
        }
    }
}

/// Intersect two optional sorted, deduplicated port allow-lists monotonically.
///
/// Returns `None` only when both layers leave ports unrestricted.
pub fn narrow_ports(outer: Option<&[u16]>, inner: Option<&[u16]>) -> Option<Vec<u16>> {
    let cap = match (outer, inner) {
        (None, None) => return None,
        (Some(ports), None) | (None, Some(ports)) => ports.len(),
        (Some(outer), Some(inner)) => outer.len().min(inner.len()),
    };
    let mut out = vec![0u16; cap];
    let len = narrow_ports_into(outer, inner, &mut out)?;
    out.truncate(len);
    Some(out)
}

/// Admit one more concurrent tunnel under an optional per-account limit.
#[inline]
pub fn quota_admit_step(active: usize, limit: Option<usize>) -> (bool, usize) {
    let cap = limit.unwrap_or(usize::MAX);
    if active < cap && active < usize::MAX {
        (true, active + 1)
    } else {
        (false, active)
    }
}

/// Release one concurrent tunnel slot on guard drop.
#[inline]
pub fn quota_release_step(active: usize) -> usize {
    active.saturating_sub(1)
}
