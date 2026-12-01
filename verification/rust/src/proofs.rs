//! Kani compiles the same private modules used by the server.

#[path = "../../../src/policy/intervals.rs"]
mod intervals;

macro_rules! interval_proof {
    ($name:ident, $address:ty) => {
        #[kani::proof]
        #[kani::unwind(6)]
        fn $name() {
            let (a, b, c, d, x): ($address, $address, $address, $address, $address) = kani::any();
            kani::assume(a <= b && c <= d);
            let left = [(a, b)];
            let right = [(c, d)];
            let in_left = a <= x && x <= b;
            let in_right = c <= x && x <= d;
            let union = intervals::union_intervals(&left, &right);
            let common = intervals::intersect_intervals(&left, &right);
            assert_eq!(intervals::contains_interval(x, &union), in_left || in_right);
            assert_eq!(
                intervals::contains_interval(x, &common),
                in_left && in_right
            );
        }
    };
}
interval_proof!(ipv4_intervals, u32);
// The cell proof avoids bit-blasting the standard library sorter for IPv6.
// Ordering of input cells is a precondition here.
#[kani::proof]
#[kani::unwind(4)]
fn ipv6_intervals() {
    let (a, b, c, d, x): (u128, u128, u128, u128, u128) = kani::any();
    kani::assume(a <= b && a <= c && c <= d);
    let merged = intervals::merged_end(b, (c, d));
    let found = if let Some(end) = merged {
        intervals::contains_interval(x, &[(a, end)])
    } else {
        intervals::contains_interval(x, &[(a, b), (c, d)])
    };
    assert_eq!(found, (a <= x && x <= b) || (c <= x && x <= d));
}

#[path = "../../../src/net/target_udp/plan.rs"]
mod batch;
#[path = "../../../src/tunnel/budget.rs"]
mod budget;

#[kani::proof]
fn reservation_and_release() {
    let (used, amount, limit) = kani::any::<(usize, usize, usize)>();
    let result = budget::reserve(used, amount, limit);
    assert_eq!(result.is_some(), used <= limit && amount <= limit - used);
    if let Some(next) = result {
        assert_eq!(next - amount, used);
        assert!(next <= limit);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn batch_groups_cover_reported_prefix() {
    use batch::TARGET_BATCH_SIZE;
    let sizes: [u16; TARGET_BATCH_SIZE] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= TARGET_BATCH_SIZE);
    let enable_gso = kani::any();
    let (groups, count) = batch::plan_send(n, |i| usize::from(sizes[i]), enable_gso);
    let mut covered = 0;
    let reported: usize = kani::any();
    kani::assume(reported <= count);
    let probe: usize = kani::any();
    kani::assume(probe < TARGET_BATCH_SIZE);
    for group in &groups[..count] {
        assert_eq!(group.first, covered);
        assert!(group.segments > 0);
        if group.segments > 1 {
            assert!(enable_gso);
            assert!(group.segment_size >= 512);
            let tail = group.first + group.segments - 1;
            if (group.first..tail).contains(&probe) {
                assert_eq!(usize::from(sizes[probe]), group.segment_size);
            }
            let tail_len = usize::from(sizes[tail]);
            assert!(tail_len > 0 && tail_len <= group.segment_size);
            let total = (group.segments - 1) * group.segment_size + tail_len;
            assert!(total <= 65_507);
        }
        covered += group.segments;
    }
    assert_eq!(covered, n);
    // Model a successful prefix, EMSGSIZE or WouldBlock. A plain retry
    // may itself accept a prefix or return an error. No physical syscall
    // is executed by the verifier.
    let outcome: u8 = kani::any();
    let fallback: usize = kani::any();
    kani::assume(fallback <= n);
    let retry_result = if kani::any() { Ok(fallback) } else { Err(2u8) };
    let syscall = match outcome {
        0 => Ok(reported),
        1 => Err(1u8),
        _ => Err(2u8),
    };
    let mut retried = false;
    let result = batch::sent_datagrams(
        &groups[..count],
        syscall,
        |code| *code == 1,
        || {
            retried = true;
            retry_result
        },
    );
    assert_eq!(retried, outcome == 1);
    let expected = match outcome {
        0 if reported == count => Ok(n),
        0 => Ok(groups[reported].first),
        1 => retry_result,
        _ => Err(2),
    };
    assert_eq!(result, expected);
    let (len, max, truncated): (u16, u16, bool) = kani::any();
    assert_eq!(
        batch::deliverable(len.into(), max.into(), truncated),
        !truncated && len <= max
    );
}

#[path = "../../../src/address_pool/cursor.rs"]
mod cursor;

#[kani::proof]
fn ipv6_pool_cursor() {
    let (candidate, last): (u128, u128) = kani::any();
    kani::assume(candidate >= 2 && last >= 2);
    let (host, next) = cursor::next_v6(candidate, last);
    assert!((2..=last).contains(&host));
    assert!((2..=last).contains(&next));
    assert_eq!(host, if candidate > last { 2 } else { candidate });
    assert_eq!(next == 2, host == last);
    if host < last {
        assert_eq!(next - host, 1);
    }
}
