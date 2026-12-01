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

/// A sorted next interval can extend its predecessor across at most one
/// address. Checked addition also handles the final IPv4/IPv6 address.
#[inline]
pub(super) fn merged_end<T: Ord + Copy + CheckedAddOne>(end: T, next: (T, T)) -> Option<T> {
    (next.0 <= end || end.checked_add_one().is_some_and(|v| next.0 <= v)).then_some(end.max(next.1))
}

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

pub(super) fn intersect_intervals<T: Ord + Copy>(a: &[(T, T)], b: &[(T, T)]) -> Box<[(T, T)]> {
    if a.is_empty() || b.is_empty() {
        return Box::default();
    }
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0, 0);
    while i < a.len() && j < b.len() {
        let start = a[i].0.max(b[j].0);
        let end = a[i].1.min(b[j].1);
        if start <= end {
            out.push((start, end));
        }
        if a[i].1 < b[j].1 {
            i += 1;
        } else {
            j += 1;
        }
    }
    out.into_boxed_slice()
}

#[inline]
pub(super) fn contains_interval<T: Ord + Copy>(addr: T, ranges: &[(T, T)]) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= addr);
    idx > 0 && addr <= ranges[idx - 1].1
}
