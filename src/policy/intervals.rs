pub(super) trait CheckedAddOne: Sized {
    fn checked_add_one(self) -> Option<Self>;
}

impl CheckedAddOne for u32 {
    #[inline]
    fn checked_add_one(self) -> Option<Self> {
        self.checked_add(1)
    }
}

impl CheckedAddOne for u128 {
    #[inline]
    fn checked_add_one(self) -> Option<Self> {
        self.checked_add(1)
    }
}

pub(super) trait CheckedSubOne: Sized {
    fn checked_sub_one(self) -> Option<Self>;
}

impl CheckedSubOne for u32 {
    #[inline]
    fn checked_sub_one(self) -> Option<Self> {
        self.checked_sub(1)
    }
}

impl CheckedSubOne for u128 {
    #[inline]
    fn checked_sub_one(self) -> Option<Self> {
        self.checked_sub(1)
    }
}

pub(super) const IPV4_MAPPED_V6_START: u128 = 0x0000_0000_0000_0000_0000_ffff_0000_0000;
pub(super) const IPV4_MAPPED_V6_END: u128 = 0x0000_0000_0000_0000_0000_ffff_ffff_ffff;

/// A sorted next interval can extend its predecessor across at most one
/// address. Checked addition also handles the final IPv4/IPv6 address.
#[inline]
pub(super) fn merged_end<T: Ord + Copy + CheckedAddOne>(end: T, next: (T, T)) -> Option<T> {
    (next.0 <= end || end.checked_add_one().is_some_and(|v| next.0 <= v)).then_some(end.max(next.1))
}

#[allow(dead_code)]
pub(super) fn merge_intervals<T: Ord + Copy + CheckedAddOne>(
    mut intervals: Vec<(T, T)>,
) -> Box<[(T, T)]> {
    if intervals.is_empty() {
        return Box::default();
    }
    intervals.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let mut merged: Vec<(T, T)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && let Some(extended) = merged_end(last.1, (start, end))
        {
            last.1 = extended;
            continue;
        }
        merged.push((start, end));
    }
    merged.into_boxed_slice()
}

#[allow(dead_code)]
pub(super) fn union_intervals<T: Ord + Copy + CheckedAddOne>(
    a: &[(T, T)],
    b: &[(T, T)],
) -> Box<[(T, T)]> {
    if b.is_empty() {
        return a.into();
    }
    if a.is_empty() {
        return b.into();
    }
    let mut combined = Vec::with_capacity(a.len() + b.len());
    combined.extend_from_slice(a);
    combined.extend_from_slice(b);
    merge_intervals(combined)
}

#[allow(dead_code)]
pub(super) fn union_canonical_into<T: Ord + Copy + CheckedAddOne>(
    a: &[(T, T)],
    b: &[(T, T)],
    out: &mut [(T, T)],
) -> usize {
    let (mut i, mut j, mut out_len) = (0, 0, 0);
    while i < a.len() || j < b.len() {
        let next = if j >= b.len() || (i < a.len() && a[i].0 <= b[j].0) {
            let item = a[i];
            i += 1;
            item
        } else {
            let item = b[j];
            j += 1;
            item
        };
        if out_len > 0
            && let Some(extended) = merged_end(out[out_len - 1].1, next)
        {
            out[out_len - 1].1 = extended;
        } else {
            out[out_len] = next;
            out_len += 1;
        }
    }
    out_len
}

/// Subtract canonical `deny` intervals from canonical `allow` intervals into `out`.
/// `out` must have length at least `allow.len() + deny.len()`.
#[allow(dead_code)]
pub(super) fn subtract_intervals_into<T: Ord + Copy + CheckedAddOne + CheckedSubOne>(
    allow: &[(T, T)],
    deny: &[(T, T)],
    out: &mut [(T, T)],
) -> usize {
    let mut j = 0;
    let mut out_len = 0;
    for &(a_start, a_end) in allow {
        while j < deny.len() && deny[j].1 < a_start {
            j += 1;
        }
        let mut cur = a_start;
        let mut exhausted = false;
        while j < deny.len() && deny[j].0 <= a_end {
            if deny[j].0 > cur {
                out[out_len] = (
                    cur,
                    deny[j]
                        .0
                        .checked_sub_one()
                        .expect("deny start strictly exceeds cur"),
                );
                out_len += 1;
            }
            if deny[j].1 >= a_end {
                exhausted = true;
                break;
            }
            cur = deny[j]
                .1
                .checked_add_one()
                .expect("deny end is strictly below a_end");
            j += 1;
        }
        if !exhausted {
            out[out_len] = (cur, a_end);
            out_len += 1;
        }
    }
    out_len
}

#[allow(dead_code)]
pub(super) fn subtract_intervals<T: Ord + Copy + CheckedAddOne + CheckedSubOne>(
    allow: &[(T, T)],
    deny: &[(T, T)],
) -> Box<[(T, T)]> {
    if allow.is_empty() {
        return Box::default();
    }
    if deny.is_empty() {
        return allow.into();
    }
    let mut out = vec![allow[0]; allow.len() + deny.len()];
    let len = subtract_intervals_into(allow, deny, &mut out);
    out.truncate(len);
    out.into_boxed_slice()
}

#[allow(dead_code)]
pub(super) struct MappedV6Scratch<'a> {
    pub(super) v4: &'a mut [(u32, u32)],
    pub(super) mapped: &'a mut [(u128, u128)],
    pub(super) v6_raw: &'a mut [(u128, u128)],
    pub(super) v6_non_mapped: &'a mut [(u128, u128)],
}

/// Compute effective IPv6 ranges while enforcing canonical IPv4 policy rules on
/// `::ffff:0:0/96` IPv4-mapped IPv6 addresses.
#[allow(dead_code)]
pub(super) fn effective_v6_with_mapped_v4_into(
    v4_allow: &[(u32, u32)],
    v4_deny: &[(u32, u32)],
    v6_allow: &[(u128, u128)],
    v6_deny: &[(u128, u128)],
    scratch: &mut MappedV6Scratch<'_>,
    out: &mut [(u128, u128)],
) -> usize {
    let v4_len = subtract_intervals_into(v4_allow, v4_deny, scratch.v4);
    for idx in 0..v4_len {
        let (s, e) = scratch.v4[idx];
        scratch.mapped[idx] = (
            IPV4_MAPPED_V6_START + u128::from(s),
            IPV4_MAPPED_V6_START + u128::from(e),
        );
    }
    let v6_raw_len = subtract_intervals_into(v6_allow, v6_deny, scratch.v6_raw);
    let non_mapped_len = subtract_intervals_into(
        &scratch.v6_raw[..v6_raw_len],
        &[(IPV4_MAPPED_V6_START, IPV4_MAPPED_V6_END)],
        scratch.v6_non_mapped,
    );
    union_canonical_into(
        &scratch.v6_non_mapped[..non_mapped_len],
        &scratch.mapped[..v4_len],
        out,
    )
}

#[allow(dead_code)]
pub(super) fn effective_v6_with_mapped_v4(
    v4_allow: &[(u32, u32)],
    v4_deny: &[(u32, u32)],
    v6_allow: &[(u128, u128)],
    v6_deny: &[(u128, u128)],
) -> Box<[(u128, u128)]> {
    let v4_max = v4_allow.len() + v4_deny.len();
    let v6_raw_max = v6_allow.len() + v6_deny.len();
    let non_mapped_max = v6_raw_max + 1;
    let total_max = non_mapped_max + v4_max;
    if total_max == 0 {
        return Box::default();
    }
    let mut scratch_v4 = vec![(0u32, 0u32); v4_max];
    let mut scratch_mapped = vec![(0u128, 0u128); v4_max];
    let mut scratch_v6_raw = vec![(0u128, 0u128); v6_raw_max];
    let mut scratch_v6_non_mapped = vec![(0u128, 0u128); non_mapped_max];
    let mut scratch = MappedV6Scratch {
        v4: &mut scratch_v4,
        mapped: &mut scratch_mapped,
        v6_raw: &mut scratch_v6_raw,
        v6_non_mapped: &mut scratch_v6_non_mapped,
    };
    let mut out = vec![(0u128, 0u128); total_max];
    let len = effective_v6_with_mapped_v4_into(
        v4_allow,
        v4_deny,
        v6_allow,
        v6_deny,
        &mut scratch,
        &mut out,
    );
    out.truncate(len);
    out.into_boxed_slice()
}

/// Intersect two sorted, canonical interval lists into `out`.
/// `out` must have length at least `a.len() + b.len()`.
#[allow(dead_code)]
pub(super) fn intersect_intervals_into<T: Ord + Copy>(
    a: &[(T, T)],
    b: &[(T, T)],
    out: &mut [(T, T)],
) -> usize {
    let (mut i, mut j, mut out_len) = (0, 0, 0);
    while i < a.len() && j < b.len() {
        let start = a[i].0.max(b[j].0);
        let end = a[i].1.min(b[j].1);
        if start <= end {
            out[out_len] = (start, end);
            out_len += 1;
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out_len
}

pub(super) fn intersect_intervals<T: Ord + Copy>(a: &[(T, T)], b: &[(T, T)]) -> Box<[(T, T)]> {
    if a.is_empty() || b.is_empty() {
        return Box::default();
    }
    let mut out = vec![a[0]; a.len() + b.len()];
    let len = intersect_intervals_into(a, b, &mut out);
    out.truncate(len);
    out.into_boxed_slice()
}

#[inline]
pub(super) fn contains_interval<T: Ord + Copy>(addr: T, ranges: &[(T, T)]) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr <= ranges[idx - 1].1
}
