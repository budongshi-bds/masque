//! IPv6 has a usable final host even when the network is ::/0.
pub(super) fn next_v6(candidate: u128, last: u128) -> (u128, u128) {
    let current = if candidate > last { 2 } else { candidate };
    let next = if current == last { 2 } else { current + 1 };
    (current, next)
}
