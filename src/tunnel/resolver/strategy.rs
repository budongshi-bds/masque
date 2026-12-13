use std::net::IpAddr;

/// Address-family ordering and filtering applied to resolved DNS results.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IpFamilyOrder {
    Ipv6First,
    Ipv4First,
    Ipv4Only,
    Ipv6Only,
}

fn append_unique_family<T: Copy + Eq>(
    items: &[T],
    is_v4: impl Fn(T) -> bool,
    want_v4: bool,
    out: &mut [T],
    count: &mut usize,
) {
    let mut i = 0;
    while i < items.len() {
        let item = items[i];
        if is_v4(item) == want_v4 {
            let mut seen = false;
            let mut k = 0;
            while k < *count {
                if out[k] == item {
                    seen = true;
                    break;
                }
                k += 1;
            }
            if !seen {
                out[*count] = item;
                *count += 1;
            }
        }
        i += 1;
    }
}

/// Partition, deduplicate, and order arbitrary items by IP family according to `order`,
/// writing the result into `out` (which must have length >= `items.len()`) and keeping
/// first-seen order within each family.
pub(crate) fn partition_unique_into<T: Copy + Eq>(
    items: &[T],
    is_v4: impl Fn(T) -> bool + Copy,
    order: IpFamilyOrder,
    out: &mut [T],
) -> usize {
    let mut count = 0;
    match order {
        IpFamilyOrder::Ipv6First => {
            append_unique_family(items, is_v4, false, out, &mut count);
            append_unique_family(items, is_v4, true, out, &mut count);
        }
        IpFamilyOrder::Ipv4First => {
            append_unique_family(items, is_v4, true, out, &mut count);
            append_unique_family(items, is_v4, false, out, &mut count);
        }
        IpFamilyOrder::Ipv4Only => append_unique_family(items, is_v4, true, out, &mut count),
        IpFamilyOrder::Ipv6Only => append_unique_family(items, is_v4, false, out, &mut count),
    }
    count
}

/// Partition, deduplicate, and order addresses according to `order`, keeping
/// first-seen order within each IP family.
pub(crate) fn apply_ip_strategy(ips: &[IpAddr], order: IpFamilyOrder) -> Vec<IpAddr> {
    if ips.is_empty() {
        return Vec::new();
    }
    let mut out = vec![ips[0]; ips.len()];
    let len = partition_unique_into(ips, |ip| ip.is_ipv4(), order, &mut out);
    out.truncate(len);
    out
}

/// Deduplicate addresses while preserving their first-seen order.
pub(crate) fn dedup_ips(ips: Vec<IpAddr>) -> Vec<IpAddr> {
    let mut unique = Vec::with_capacity(ips.len());
    for ip in ips {
        if !unique.contains(&ip) {
            unique.push(ip);
        }
    }
    unique
}

/// Failover decision for a decoded DNS upstream response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ResponseAction {
    AcceptAddresses,
    AcceptNxDomain,
    RetryNextUpstream,
}

/// Truncated responses are incomplete snapshots and must never terminate
/// upstream failover as a complete answer or NXDOMAIN.
pub(crate) fn classify_upstream_response(truncated: bool, rcode: u8) -> ResponseAction {
    if truncated {
        return ResponseAction::RetryNextUpstream;
    }
    match rcode {
        0 => ResponseAction::AcceptAddresses,
        3 => ResponseAction::AcceptNxDomain,
        _ => ResponseAction::RetryNextUpstream,
    }
}

/// Terminal outcome of an admitted DNS lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) enum LookupOutcome {
    Success,
    UpstreamError,
    Timeout,
    Cancelled,
}

/// Bounded two-level (per-connection local + resolver global) permit state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct PermitAccounting {
    pub(crate) local_used: usize,
    pub(crate) local_cap: usize,
    pub(crate) global_used: usize,
    pub(crate) global_cap: usize,
}

#[allow(dead_code)]
impl PermitAccounting {
    pub(crate) fn try_acquire(&mut self) -> Result<LookupPermit, ()> {
        if self.local_used >= self.local_cap {
            return Err(());
        }
        self.local_used += 1;
        if self.global_used >= self.global_cap {
            // Waiting or failing after acquiring local capacity must release
            // the local slot before returning.
            self.local_used -= 1;
            return Err(());
        }
        self.global_used += 1;
        Ok(LookupPermit { active: true })
    }

    pub(crate) fn finish(&mut self, permit: LookupPermit, _outcome: LookupOutcome) {
        if permit.active {
            self.local_used -= 1;
            self.global_used -= 1;
        }
    }
}

/// Linear permit token representing one local and one global concurrency slot.
#[derive(Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub(crate) struct LookupPermit {
    pub(crate) active: bool,
}
