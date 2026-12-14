use std::net::{IpAddr, SocketAddr};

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

fn apply_ip_strategy_items<T: Copy + Eq>(
    items: &[T],
    is_v4: impl Fn(T) -> bool + Copy,
    order: IpFamilyOrder,
) -> Vec<T> {
    if items.is_empty() {
        return Vec::new();
    }
    let mut out = vec![items[0]; items.len()];
    let len = partition_unique_into(items, is_v4, order, &mut out);
    out.truncate(len);
    out
}

/// Partition, deduplicate, and order addresses according to `order`, keeping
/// first-seen order within each IP family.
pub(crate) fn apply_ip_strategy(ips: &[IpAddr], order: IpFamilyOrder) -> Vec<IpAddr> {
    apply_ip_strategy_items(ips, |ip| ip.is_ipv4(), order)
}

/// Partition, deduplicate, and order socket addresses according to `order`,
/// preserving IPv6 `flowinfo` / `scope_id` and first-seen order within each family.
pub(crate) fn apply_ip_strategy_socket_addrs(
    addrs: &[SocketAddr],
    order: IpFamilyOrder,
) -> Vec<SocketAddr> {
    apply_ip_strategy_items(addrs, |addr| addr.is_ipv4(), order)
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

/// Outcome of one upstream DNS transport exchange attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ExchangeAttemptOutcome {
    Response { truncated: bool, rcode: u8 },
    SnapshotIncomplete,
    TimedOut,
    IoError,
}

/// Control-flow transition returned by [`FailoverState::on_attempt`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailoverStep {
    AcceptAddresses,
    AcceptNxDomain,
    FallbackToTcp,
    RetryNextUpstream,
    FailSnapshotIncomplete,
}

/// Final classification returned by [`FailoverState::on_exhausted`] after every upstream failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailoverExhausted {
    SnapshotIncomplete,
    TimedOut,
    IoError,
}

/// Explicit failover and UDP-to-TCP fallback state shared between production
/// resolution and Kani verification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct FailoverState {
    pub(crate) saw_truncated: bool,
    pub(crate) last_was_timeout: bool,
}

impl FailoverState {
    pub(crate) fn on_attempt(
        &mut self,
        outcome: ExchangeAttemptOutcome,
        can_tcp_fallback: bool,
    ) -> FailoverStep {
        match outcome {
            ExchangeAttemptOutcome::Response { truncated, rcode } => {
                match classify_upstream_response(truncated, rcode) {
                    ResponseAction::AcceptAddresses => FailoverStep::AcceptAddresses,
                    ResponseAction::AcceptNxDomain => FailoverStep::AcceptNxDomain,
                    ResponseAction::RetryNextUpstream => {
                        self.last_was_timeout = false;
                        if truncated {
                            self.saw_truncated = true;
                            if can_tcp_fallback {
                                FailoverStep::FallbackToTcp
                            } else {
                                FailoverStep::RetryNextUpstream
                            }
                        } else {
                            FailoverStep::RetryNextUpstream
                        }
                    }
                }
            }
            ExchangeAttemptOutcome::SnapshotIncomplete => {
                self.saw_truncated = true;
                self.last_was_timeout = false;
                FailoverStep::FailSnapshotIncomplete
            }
            ExchangeAttemptOutcome::TimedOut => {
                self.last_was_timeout = true;
                FailoverStep::RetryNextUpstream
            }
            ExchangeAttemptOutcome::IoError => {
                self.last_was_timeout = false;
                FailoverStep::RetryNextUpstream
            }
        }
    }

    pub(crate) const fn on_exhausted(self) -> FailoverExhausted {
        if self.saw_truncated {
            FailoverExhausted::SnapshotIncomplete
        } else if self.last_was_timeout {
            FailoverExhausted::TimedOut
        } else {
            FailoverExhausted::IoError
        }
    }
}

/// Normalized result of one address-family DNS failover chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DualStackFamily {
    Addresses,
    Empty,
    SnapshotIncomplete,
    TimedOut,
    OtherError,
}

/// Fail-closed decision when merging first-choice and fallback address families.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DualStackDecision {
    CombineBoth,
    TakeFirst,
    TakeSecond,
    FailFirst,
    FailSecond,
}

/// Combine dual-stack lookup outcomes without discarding snapshot-completeness
/// failures (`TooManyRecords`, unresolved truncation) from the sibling family.
pub(crate) const fn combine_dual_stack_decision(
    first: DualStackFamily,
    second: DualStackFamily,
) -> DualStackDecision {
    match (first, second) {
        (DualStackFamily::SnapshotIncomplete, _) => DualStackDecision::FailFirst,
        (_, DualStackFamily::SnapshotIncomplete) => DualStackDecision::FailSecond,
        (
            DualStackFamily::Addresses | DualStackFamily::Empty,
            DualStackFamily::Addresses | DualStackFamily::Empty,
        ) => DualStackDecision::CombineBoth,
        (DualStackFamily::Addresses, DualStackFamily::TimedOut | DualStackFamily::OtherError) => {
            DualStackDecision::TakeFirst
        }
        (DualStackFamily::TimedOut | DualStackFamily::OtherError, DualStackFamily::Addresses) => {
            DualStackDecision::TakeSecond
        }
        (DualStackFamily::Empty, DualStackFamily::TimedOut | DualStackFamily::OtherError) => {
            DualStackDecision::FailSecond
        }
        (DualStackFamily::TimedOut | DualStackFamily::OtherError, DualStackFamily::Empty) => {
            DualStackDecision::FailFirst
        }
        (DualStackFamily::OtherError, DualStackFamily::TimedOut) => DualStackDecision::FailSecond,
        (
            DualStackFamily::TimedOut | DualStackFamily::OtherError,
            DualStackFamily::TimedOut | DualStackFamily::OtherError,
        ) => DualStackDecision::FailFirst,
    }
}

/// Execution mode under which a DNS concurrency permit is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupMode {
    Async,
    BlockingSystem,
}

/// Terminal outcome of an admitted DNS lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LookupOutcome {
    Success,
    UpstreamError,
    Timeout,
    Cancelled,
}

/// When two-level permits are released for a given `(mode, outcome)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PermitReleaseTiming {
    Immediate,
    DeferredUntilBlockingExit,
}

/// Async lookups release both permits immediately on every outcome including
/// timeout and caller cancellation. Blocking `getaddrinfo` lookups cannot be
/// cancelled once dispatched, so on caller timeout or cancellation both slots
/// remain held until the blocking task finishes.
pub(crate) const fn permit_release_timing(
    mode: LookupMode,
    outcome: LookupOutcome,
) -> PermitReleaseTiming {
    match (mode, outcome) {
        (LookupMode::BlockingSystem, LookupOutcome::Timeout | LookupOutcome::Cancelled) => {
            PermitReleaseTiming::DeferredUntilBlockingExit
        }
        _ => PermitReleaseTiming::Immediate,
    }
}

/// Bounded two-level (per-connection local + resolver global) permit state
/// verified by Kani against `permit_release_timing`.
#[cfg(any(test, kani))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PermitAccounting {
    pub(crate) local_used: usize,
    pub(crate) local_cap: usize,
    pub(crate) global_used: usize,
    pub(crate) global_cap: usize,
    pub(crate) deferred_blocking: usize,
}

#[cfg(any(test, kani))]
impl PermitAccounting {
    pub(crate) fn try_acquire_local(&mut self) -> Result<LocalPermit, ()> {
        if self.local_used >= self.local_cap {
            return Err(());
        }
        self.local_used += 1;
        Ok(LocalPermit { active: true })
    }

    pub(crate) fn abort_local(&mut self, local: LocalPermit) {
        if local.active {
            self.local_used -= 1;
        }
    }

    pub(crate) fn try_acquire_global(
        &mut self,
        local: LocalPermit,
        mode: LookupMode,
    ) -> Result<LookupPermit, LocalPermit> {
        if self.global_used >= self.global_cap {
            return Err(local);
        }
        self.global_used += 1;
        Ok(LookupPermit {
            active: local.active,
            mode,
        })
    }

    pub(crate) fn finish(
        &mut self,
        permit: LookupPermit,
        outcome: LookupOutcome,
    ) -> Option<BlockingPermit> {
        if !permit.active {
            return None;
        }
        match permit_release_timing(permit.mode, outcome) {
            PermitReleaseTiming::Immediate => {
                self.local_used -= 1;
                self.global_used -= 1;
                None
            }
            PermitReleaseTiming::DeferredUntilBlockingExit => {
                self.deferred_blocking += 1;
                Some(BlockingPermit { active: true })
            }
        }
    }

    pub(crate) fn finish_blocking(&mut self, permit: BlockingPermit) {
        if permit.active {
            self.deferred_blocking -= 1;
            self.local_used -= 1;
            self.global_used -= 1;
        }
    }
}

/// Partial token representing the per-connection slot held while awaiting a global slot.
#[cfg(any(test, kani))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LocalPermit {
    pub(crate) active: bool,
}

/// Linear permit token representing one local and one global concurrency slot.
#[cfg(any(test, kani))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct LookupPermit {
    pub(crate) active: bool,
    pub(crate) mode: LookupMode,
}

/// Linear token representing permits retained by a running `spawn_blocking` task
/// after the async caller timed out or cancelled.
#[cfg(any(test, kani))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlockingPermit {
    pub(crate) active: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permit_accounting_matches_release_timing_policy() {
        let initial = PermitAccounting {
            local_used: 1,
            local_cap: 2,
            global_used: 0,
            global_cap: 1,
            deferred_blocking: 0,
        };
        let mut acct = initial;

        // Abort before acquiring global releases only local slot.
        let local = acct.try_acquire_local().unwrap();
        assert_eq!(acct.local_used, 2);
        assert_eq!(acct.global_used, 0);
        acct.abort_local(local);
        assert_eq!(acct, initial);

        // Async outcomes release both slots immediately.
        for outcome in [
            LookupOutcome::Success,
            LookupOutcome::UpstreamError,
            LookupOutcome::Timeout,
            LookupOutcome::Cancelled,
        ] {
            let local = acct.try_acquire_local().unwrap();
            let permit = acct.try_acquire_global(local, LookupMode::Async).unwrap();
            assert!(acct.finish(permit, outcome).is_none());
            assert_eq!(acct, initial);
        }

        // BlockingSystem defers release until blocking exit on Timeout/Cancelled.
        for outcome in [LookupOutcome::Timeout, LookupOutcome::Cancelled] {
            let local = acct.try_acquire_local().unwrap();
            let permit = acct
                .try_acquire_global(local, LookupMode::BlockingSystem)
                .unwrap();
            let blocking = acct
                .finish(permit, outcome)
                .expect("expected deferred exit");
            assert_eq!(acct.local_used, 2);
            assert_eq!(acct.global_used, 1);
            assert_eq!(acct.deferred_blocking, 1);
            acct.finish_blocking(blocking);
            assert_eq!(acct, initial);
        }
    }
}
