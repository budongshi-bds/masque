/// Datagrams moved per syscall in either direction.
pub const TARGET_BATCH_SIZE: usize = 16;

#[cfg(any(target_os = "linux", kani))]
const UDP_MAX_GSO_PAYLOAD: usize = 65_507;

/// `sendmmsg` already amortizes the syscall for small datagrams. Below this
/// size, building a UDP_SEGMENT message costs more than the kernel work it
/// saves on the Linux loopback path used by the benchmark suite.
#[cfg(any(target_os = "linux", kani))]
pub(super) const UDP_MIN_GSO_SEGMENT_SIZE: usize = 512;

/// One kernel message in a target-side UDP send batch.
///
/// With GSO, several payload vectors become scatter/gather segments of one
/// UDP super-packet. The kernel splits their concatenated contents back into
/// datagrams without a userspace copy.
#[cfg(any(target_os = "linux", kani))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct SendGroup {
    pub(super) first: usize,
    pub(super) segments: usize,
    pub(super) segment_size: usize,
}

#[cfg(any(target_os = "linux", kani))]
pub(super) fn plan_send(
    len: usize,
    size: impl Fn(usize) -> usize,
    enable_gso: bool,
) -> ([SendGroup; TARGET_BATCH_SIZE], usize) {
    let mut groups = [SendGroup::default(); TARGET_BATCH_SIZE];
    let count = len.min(TARGET_BATCH_SIZE);
    let mut group_count = 0;
    let mut first = 0;

    while first < count {
        let segment_size = size(first);
        let mut segments = 1;
        let mut total = segment_size;

        if enable_gso
            && segment_size >= UDP_MIN_GSO_SEGMENT_SIZE
            && segment_size <= u16::MAX as usize
        {
            while first + segments < count && segments < TARGET_BATCH_SIZE {
                let next = size(first + segments);
                if next == 0 || next > segment_size || total + next > UDP_MAX_GSO_PAYLOAD {
                    break;
                }

                // Equal segments may continue the aggregate. One shorter
                // segment is a legal tail, but it must end this message so the
                // following datagram cannot be merged behind it.
                segments += 1;
                total += next;
                if next < segment_size {
                    break;
                }
            }
        }

        groups[group_count] = SendGroup {
            first,
            segments,
            segment_size,
        };
        group_count += 1;
        first += segments;
    }

    (groups, group_count)
}

/// Interpret the first syscall's prefix in units of original datagrams.
/// The kernel reports at most the number of groups passed to sendmmsg.
#[cfg(any(target_os = "linux", kani))]
pub(super) fn sent_datagrams<E>(
    groups: &[SendGroup],
    result: Result<usize, E>,
    too_large: impl FnOnce(&E) -> bool,
    retry_plain: impl FnOnce() -> Result<usize, E>,
) -> Result<usize, E> {
    match result {
        Ok(count) => Ok(groups[..count].iter().map(|group| group.segments).sum()),
        Err(error) if too_large(&error) => retry_plain(),
        Err(error) => Err(error),
    }
}

pub(super) fn deliverable(length: usize, max: usize, truncated: bool) -> bool {
    length <= max && !truncated
}
