//! Linux `io_uring` backend for HTTP/3 shard event loops.
//!
//! Uses a kernel-provided buffer ring (`PBUF_RING`) with multishot `recvmsg`
//! (`RecvMsgMulti`) for QUIC packet ingress, pinned slot pools for asynchronous
//! QUIC and target-UDP `send`/`sendmsg` (with UDP GSO where enabled),
//! nanosecond `SubmitArgs::timespec` timeouts, and an `eventfd` wake bridge for
//! background Tokio tasks. Falls back cleanly to the portable Tokio loop on any
//! unsupported kernel or setup failure.

use std::io;
use std::mem::size_of;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::{self, NonNull};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::time::{Duration, Instant};

use bytes::Bytes;
use io_uring::types::{self, BufRingEntry, SubmitArgs, Timespec};
use io_uring::{IoUring, Probe, cqueue, opcode};
use tracing::{debug, warn};

use super::quic::{self, ControlBuffer, MAX_BATCH_PACKETS, MAX_DATAGRAM_SIZE, UDP_MAX_GSO_PAYLOAD};
use super::target_udp::{self, TARGET_BATCH_SIZE, UDP_MIN_GSO_SEGMENT_SIZE};
use crate::metrics::ShardMetrics;

const URING_SQ_ENTRIES: u32 = 512;
const URING_CQ_ENTRIES: u32 = 1024;
const QUIC_RECV_BGID: u16 = 0;
const QUIC_SEND_SLOTS: usize = 128;
const TARGET_SEND_SLOTS: usize = 256;

const TAG_MASK: u64 = 0xff << 56;
const TAG_QUIC_RECV: u64 = 1 << 56;
const TAG_QUIC_SEND: u64 = 2 << 56;
const TAG_TARGET_SEND: u64 = 3 << 56;
const TAG_WAKE_POLL: u64 = 4 << 56;
const TAG_QUIC_WRITABLE: u64 = 5 << 56;
const TAG_CANCEL: u64 = 6 << 56;

/// Lock-free `eventfd` wakeup bridge pairing a Tokio worker/channel producer
/// with a blocking `io_uring` shard event loop via Dekker synchronization.
pub(crate) struct ShardWake {
    fd: OwnedFd,
    sleeping: AtomicBool,
}

impl ShardWake {
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: `eventfd` initializes a fresh nonblocking kernel descriptor
        // owned exclusively by the returned `OwnedFd`.
        let raw = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw` is a valid non-negative file descriptor just returned by `eventfd`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        Ok(Self {
            fd,
            sleeping: AtomicBool::new(false),
        })
    }

    #[inline]
    pub(crate) fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Arm the sleeping bit before the shard re-checks cross-thread queues.
    #[inline]
    pub(crate) fn enter_sleep(&self) {
        self.sleeping.store(true, Ordering::SeqCst);
    }

    /// Clear the sleeping bit after waking or aborting sleep before wait.
    #[inline]
    pub(crate) fn leave_sleep(&self) {
        self.sleeping.store(false, Ordering::Relaxed);
    }

    /// Notify the shard thread if it is entering or inside `submit_and_wait`.
    #[inline]
    pub(crate) fn notify(&self) {
        fence(Ordering::SeqCst);
        if self.sleeping.load(Ordering::Relaxed) && self.sleeping.swap(false, Ordering::AcqRel) {
            self.write_eventfd();
        }
    }

    /// Unconditionally wake the shard (used during shutdown or cancellation).
    pub(crate) fn wake_always(&self) {
        self.sleeping.store(false, Ordering::SeqCst);
        self.write_eventfd();
    }

    /// Drain pending counter notifications from the `eventfd`.
    pub(crate) fn drain(&self) {
        let mut value = 0u64;
        loop {
            // SAFETY: `self.fd` is a valid open `eventfd` and `value` is a
            // writable 8-byte stack slot that does not outlive this syscall.
            let count = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    (&mut value as *mut u64).cast(),
                    size_of::<u64>(),
                )
            };
            if count < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                break;
            }
            if count == 0 {
                break;
            }
        }
    }

    fn write_eventfd(&self) {
        let value = 1u64;
        loop {
            // SAFETY: `self.fd` is a valid open `eventfd` and `value` is an
            // initialized 8-byte integer readable for this nonblocking write.
            let count = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    (&value as *const u64).cast(),
                    size_of::<u64>(),
                )
            };
            if count < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
    }
}

/// Page-aligned kernel-provided buffer ring backing multishot QUIC receives.
struct ProvidedBufRing {
    ring_ptr: NonNull<BufRingEntry>,
    ring_mmap_len: usize,
    ring_entries: u16,
    slot_stride: usize,
    storage: Box<[u8]>,
    local_tail: u16,
    dirty: bool,
}

// SAFETY: `ProvidedBufRing` is owned exclusively by its single shard thread;
// `ring_ptr` points to a private anonymous mmap freed once in `Drop`.
unsafe impl Send for ProvidedBufRing {}

impl ProvidedBufRing {
    fn new(ring_entries: u16, slot_stride: usize) -> io::Result<Self> {
        debug_assert!(ring_entries.is_power_of_two());
        debug_assert!(slot_stride > 0);

        let total_bytes = (ring_entries as usize)
            .checked_mul(slot_stride)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "buf ring size overflow"))?;
        let mut storage = vec![0u8; total_bytes].into_boxed_slice();

        // SAFETY: `_SC_PAGESIZE` is a read-only POSIX query.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(page_size).unwrap_or(4096).max(4096);
        let ring_bytes = (ring_entries as usize) * size_of::<BufRingEntry>();
        let ring_mmap_len = ((ring_bytes + page_size - 1) / page_size) * page_size;

        // SAFETY: Anonymous private mapping with zeroed readable/writable memory;
        // checked for `MAP_FAILED` immediately below and unmapped in `Drop`.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ring_mmap_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        let Some(ring_ptr) = NonNull::new(mapped.cast::<BufRingEntry>()) else {
            return Err(io::Error::other("mmap returned null for buf ring"));
        };

        let mask = (ring_entries - 1) as usize;
        for bid in 0..ring_entries {
            let offset = (bid as usize) * slot_stride;
            let addr = storage[offset..].as_mut_ptr() as u64;
            // SAFETY: `bid <= mask < ring_entries` is inside the mapped
            // `BufRingEntry` array, and `addr` points inside the pinned
            // heap-allocated `storage` for `slot_stride` bytes.
            unsafe {
                let entry = &mut *ring_ptr.as_ptr().add((bid as usize) & mask);
                entry.set_addr(addr);
                entry.set_len(slot_stride as u32);
                entry.set_bid(bid);
            }
        }
        // SAFETY: All `ring_entries` descriptors before `ring_entries` are fully
        // initialized and `ring_ptr` is page-aligned.
        unsafe { BufRingEntry::publish_tail(ring_ptr.as_ptr(), ring_entries) };

        Ok(Self {
            ring_ptr,
            ring_mmap_len,
            ring_entries,
            slot_stride,
            storage,
            local_tail: ring_entries,
            dirty: false,
        })
    }

    #[inline]
    fn slot_mut(&mut self, bid: u16) -> Option<&mut [u8]> {
        if bid >= self.ring_entries {
            return None;
        }
        let start = (bid as usize) * self.slot_stride;
        Some(&mut self.storage[start..start + self.slot_stride])
    }

    #[inline]
    fn recycle(&mut self, bid: u16) {
        if bid >= self.ring_entries {
            return;
        }
        let mask = (self.ring_entries - 1) as usize;
        let idx = (self.local_tail as usize) & mask;
        let offset = (bid as usize) * self.slot_stride;
        let addr = self.storage[offset..].as_mut_ptr() as u64;
        // SAFETY: `idx < self.ring_entries` is within the mapped ring array and
        // `addr` points into `self.storage` after the slot has finished processing.
        unsafe {
            let entry = &mut *self.ring_ptr.as_ptr().add(idx);
            entry.set_addr(addr);
            entry.set_len(self.slot_stride as u32);
            entry.set_bid(bid);
        }
        self.local_tail = self.local_tail.wrapping_add(1);
        self.dirty = true;
    }

    #[inline]
    fn publish(&mut self) {
        if self.dirty {
            // SAFETY: Every ring entry prior to `self.local_tail` was written
            // with a valid, idle slice of `self.storage`.
            unsafe { BufRingEntry::publish_tail(self.ring_ptr.as_ptr(), self.local_tail) };
            self.dirty = false;
        }
    }
}

impl Drop for ProvidedBufRing {
    fn drop(&mut self) {
        // SAFETY: `self.ring_ptr` came from `libc::mmap` with length
        // `self.ring_mmap_len` and `ShardUring::drop` unregisters the ring from
        // the kernel before dropping `ProvidedBufRing`.
        unsafe {
            libc::munmap(self.ring_ptr.as_ptr().cast(), self.ring_mmap_len);
        }
    }
}

struct QuicSendSlot {
    data: Vec<u8>,
    len: usize,
    segment_size: usize,
    segments: usize,
    shared: bool,
    from: SocketAddr,
    to: SocketAddr,
    raw_addr: libc::sockaddr_storage,
    iov: libc::iovec,
    control: ControlBuffer,
    hdr: libc::msghdr,
    in_flight: bool,
}

impl QuicSendSlot {
    fn empty() -> Self {
        // SAFETY: Zero is a valid empty initial state for `sockaddr_storage`,
        // `iovec`, and `msghdr`; every field used by `sendmsg` is written before submission.
        unsafe {
            Self {
                data: Vec::new(),
                len: 0,
                segment_size: 0,
                segments: 0,
                shared: false,
                from: SocketAddr::from(([0, 0, 0, 0], 0)),
                to: SocketAddr::from(([0, 0, 0, 0], 0)),
                raw_addr: std::mem::zeroed(),
                iov: std::mem::zeroed(),
                control: ControlBuffer::default(),
                hdr: std::mem::zeroed(),
                in_flight: false,
            }
        }
    }

    fn ensure_len(&mut self, needed: usize) {
        if self.data.len() < needed {
            self.data.resize(needed, 0);
        }
    }

    fn reset(&mut self, packet: &[u8], info: quiche::SendInfo, shared: bool) {
        self.ensure_len(packet.len());
        self.data[..packet.len()].copy_from_slice(packet);
        self.len = packet.len();
        self.segment_size = packet.len();
        self.segments = 1;
        self.shared = shared;
        self.from = info.from;
        self.to = info.to;
    }

    fn can_append(
        &self,
        packet_len: usize,
        info: quiche::SendInfo,
        aggregate_limit: usize,
        shared: bool,
    ) -> bool {
        self.shared == shared
            && self.segment_size > 0
            && self.segments < MAX_BATCH_PACKETS
            && self.from == info.from
            && self.to == info.to
            && self.len.is_multiple_of(self.segment_size)
            && packet_len <= self.segment_size
            && self.len + packet_len <= aggregate_limit
    }

    fn send_individually(&self, std_socket: &std::net::UdpSocket, metrics: &ShardMetrics) {
        let mut sent_segs = 0usize;
        let mut sent_bytes = 0usize;
        for seg in self.data[..self.len].chunks(self.segment_size.max(1)) {
            match std_socket.send_to(seg, self.to) {
                Ok(n) if n == seg.len() => {
                    sent_segs += 1;
                    sent_bytes += n;
                }
                Ok(_) | Err(_) => break,
            }
        }
        if sent_segs > 0 {
            metrics.record_send_batch(sent_segs, sent_bytes);
        }
    }

    fn prepare_sqe(
        &mut self,
        slot_id: u16,
        quic_fd: RawFd,
        enable_gso: bool,
    ) -> io_uring::squeue::Entry {
        let (addr, addr_len) = quic::socket_addr_to_raw(self.to);
        self.raw_addr = addr;
        self.iov = libc::iovec {
            iov_base: self.data.as_ptr().cast_mut().cast(),
            iov_len: self.len,
        };
        let (control, control_len) = if enable_gso && self.segments > 1 {
            let len = self.control.set_udp_segment(self.segment_size as u16);
            (self.control.as_mut_ptr().cast(), len)
        } else {
            (ptr::null_mut(), 0usize)
        };
        // SAFETY: Zero initializes private/padding fields; all used pointers
        // and lengths are populated immediately below and point into `self`.
        self.hdr = unsafe { std::mem::zeroed() };
        self.hdr.msg_name = (&mut self.raw_addr as *mut libc::sockaddr_storage).cast();
        self.hdr.msg_namelen = addr_len;
        self.hdr.msg_iov = &mut self.iov;
        self.hdr.msg_iovlen = 1;
        self.hdr.msg_control = control;
        #[cfg(target_env = "musl")]
        {
            self.hdr.msg_controllen = control_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            self.hdr.msg_controllen = control_len;
        }
        self.hdr.msg_flags = 0;

        opcode::SendMsg::new(types::Fd(quic_fd), &self.hdr)
            .build()
            .user_data(TAG_QUIC_SEND | u64::from(slot_id))
    }
}

struct QuicSendPool {
    slots: Box<[QuicSendSlot]>,
    free: Vec<u16>,
    active: Option<u16>,
    active_group_locked: bool,
    in_flight: usize,
    pending_retries: Vec<u16>,
    writable_armed: bool,
}

impl QuicSendPool {
    fn new() -> Self {
        let slots = (0..QUIC_SEND_SLOTS)
            .map(|_| QuicSendSlot::empty())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let free = (0..QUIC_SEND_SLOTS as u16).rev().collect();
        Self {
            slots,
            free,
            active: None,
            active_group_locked: false,
            in_flight: 0,
            pending_retries: Vec::new(),
            writable_armed: false,
        }
    }
}

struct TargetSendSlot {
    socket: Option<Arc<std::net::UdpSocket>>,
    conn_index: u64,
    stream_id: u64,
    payloads: [Option<Bytes>; TARGET_BATCH_SIZE],
    iovecs: [libc::iovec; TARGET_BATCH_SIZE],
    control: ControlBuffer,
    hdr: libc::msghdr,
    used_len: usize,
    segments: usize,
    segment_size: usize,
    in_flight: bool,
}

impl TargetSendSlot {
    fn empty() -> Self {
        // SAFETY: Zero is a valid empty initial state for `iovec` and `msghdr`;
        // every field used by `send`/`sendmsg` is written before submission.
        unsafe {
            Self {
                socket: None,
                conn_index: 0,
                stream_id: 0,
                payloads: [const { None }; TARGET_BATCH_SIZE],
                iovecs: [std::mem::zeroed(); TARGET_BATCH_SIZE],
                control: ControlBuffer::default(),
                hdr: std::mem::zeroed(),
                used_len: 0,
                segments: 0,
                segment_size: 0,
                in_flight: false,
            }
        }
    }

    fn release(&mut self) {
        self.socket = None;
        for slot in &mut self.payloads[..self.segments] {
            *slot = None;
        }
        self.segments = 0;
        self.used_len = 0;
        self.segment_size = 0;
        self.in_flight = false;
    }
}

struct TargetSendPool {
    slots: Box<[TargetSendSlot]>,
    free: Vec<u16>,
    in_flight: usize,
}

impl TargetSendPool {
    fn new() -> Self {
        let slots = (0..TARGET_SEND_SLOTS)
            .map(|_| TargetSendSlot::empty())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        let free = (0..TARGET_SEND_SLOTS as u16).rev().collect();
        Self {
            slots,
            free,
            in_flight: 0,
        }
    }
}

/// Completed QUIC packet extracted from `ProvidedBufRing`.
pub(crate) struct UringRecvPacket<'a> {
    pub(crate) from: SocketAddr,
    slot: &'a mut [u8],
    payload_start: usize,
    payload_end: usize,
    segment_size: usize,
}

impl<'a> UringRecvPacket<'a> {
    pub(crate) fn for_each_segment_mut(self, mut visit: impl FnMut(&mut [u8], SocketAddr)) {
        let payload = &mut self.slot[self.payload_start..self.payload_end];
        let seg_size = match self.segment_size {
            1..=MAX_DATAGRAM_SIZE => self.segment_size.min(payload.len()),
            _ => payload.len(),
        };
        for packet in payload.chunks_mut(seg_size) {
            visit(packet, self.from);
        }
    }
}

/// Owns the per-shard `io_uring` instance and all kernel-referenced pinned
/// buffers. `ring` MUST stay first so it is torn down before any pinned
/// buffers, slots, or headers are dropped.
pub(crate) struct ShardUring {
    ring: IoUring,
    recv_ring: ProvidedBufRing,
    recv_hdr: Box<libc::msghdr>,
    quic_send: QuicSendPool,
    target_send: TargetSendPool,
    deferred_cqes: Vec<cqueue::Entry>,
    cqe_scratch: Vec<cqueue::Entry>,
    pending_target_gso_disables: Vec<(u64, u64)>,
    quic_fd: RawFd,
    wake: Arc<ShardWake>,
    udp_gro: bool,
    udp_gso: bool,
    recv_armed: bool,
    wake_armed: bool,
}

// SAFETY: `ShardUring` is moved once onto the dedicated shard OS thread and
// used exclusively there; `ring` is dropped before its pinned buffers.
unsafe impl Send for ShardUring {}

impl ShardUring {
    pub(crate) fn try_new(
        quic_fd: RawFd,
        wake: Arc<ShardWake>,
        max_datagram_size: usize,
        udp_gro: bool,
        udp_gso: bool,
    ) -> io::Result<Self> {
        let ring = build_io_uring()?;

        let mut probe = Probe::new();
        ring.submitter().register_probe(&mut probe)?;
        for op in [
            opcode::RecvMsg::CODE,
            opcode::SendMsg::CODE,
            opcode::Send::CODE,
            opcode::PollAdd::CODE,
            opcode::AsyncCancel::CODE,
        ] {
            if !probe.is_supported(op) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("io_uring opcode {op} unavailable"),
                ));
            }
        }

        let control_len = if udp_gro {
            size_of::<ControlBuffer>()
        } else {
            0
        };
        let header_overhead = 16 + size_of::<libc::sockaddr_storage>() + control_len;
        let payload_cap = if udp_gro {
            MAX_DATAGRAM_SIZE
        } else {
            ((max_datagram_size.max(2048) + 63) & !63).min(MAX_DATAGRAM_SIZE)
        };
        let slot_stride = (header_overhead + payload_cap + 63) & !63;
        let ring_entries = if udp_gro { 64 } else { 128 };
        let recv_ring = ProvidedBufRing::new(ring_entries, slot_stride)?;

        // SAFETY: `ring_ptr` is page-aligned and stays mapped until after
        // `unregister_buf_ring` in `Drop`.
        unsafe {
            ring.submitter().register_buf_ring_with_flags(
                recv_ring.ring_ptr.as_ptr() as u64,
                ring_entries,
                QUIC_RECV_BGID,
                0,
            )?;
        }

        // SAFETY: `msghdr` template for `RecvMsgMulti` sets only `msg_namelen`
        // and `msg_controllen`; kernel leaves other pointers untouched.
        let mut recv_hdr = Box::new(unsafe { std::mem::zeroed::<libc::msghdr>() });
        recv_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
        #[cfg(target_env = "musl")]
        {
            recv_hdr.msg_controllen = control_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            recv_hdr.msg_controllen = control_len;
        }

        let mut this = Self {
            ring,
            recv_ring,
            recv_hdr,
            quic_send: QuicSendPool::new(),
            target_send: TargetSendPool::new(),
            deferred_cqes: Vec::with_capacity(64),
            cqe_scratch: Vec::with_capacity(64),
            pending_target_gso_disables: Vec::new(),
            quic_fd,
            wake,
            udp_gro,
            udp_gso,
            recv_armed: false,
            wake_armed: false,
        };

        this.arm_recv();
        this.arm_wake();
        this.ring.submit()?;

        // Check immediately for kernel rejection of `RecvMsgMulti` or multishot `PollAdd`
        // (for example `-EINVAL`/`-EOPNOTSUPP` on older 5.x kernels) so we fall back cleanly.
        let mut startup_err = None;
        let mut cq = this.ring.completion();
        for cqe in &mut cq {
            match cqe.user_data() & TAG_MASK {
                TAG_QUIC_RECV => {
                    this.recv_armed = cqueue::more(cqe.flags());
                    if cqe.result() < 0 && startup_err.is_none() {
                        startup_err = Some(io::Error::from_raw_os_error(-cqe.result()));
                    } else if cqe.result() >= 0 {
                        this.deferred_cqes.push(cqe);
                    }
                }
                TAG_WAKE_POLL => {
                    this.wake_armed = cqueue::more(cqe.flags());
                    if cqe.result() < 0 && startup_err.is_none() {
                        startup_err = Some(io::Error::from_raw_os_error(-cqe.result()));
                    } else if cqe.result() >= 0 {
                        this.deferred_cqes.push(cqe);
                    }
                }
                _ => this.deferred_cqes.push(cqe),
            }
        }
        drop(cq);
        if let Some(err) = startup_err {
            return Err(err);
        }

        Ok(this)
    }

    #[inline]
    pub(crate) fn wake(&self) -> &Arc<ShardWake> {
        &self.wake
    }

    #[inline]
    pub(crate) fn udp_gso_enabled(&self) -> bool {
        self.udp_gso
    }

    #[inline]
    pub(crate) fn has_completions(&mut self) -> bool {
        !self.deferred_cqes.is_empty() || !self.ring.completion().is_empty()
    }

    #[inline]
    pub(crate) fn has_in_flight_quic_sends(&self) -> bool {
        self.quic_send.in_flight > 0
            || self.quic_send.active.is_some()
            || !self.quic_send.pending_retries.is_empty()
    }

    pub(crate) fn ensure_armed(&mut self) {
        if !self.recv_armed {
            self.arm_recv();
        }
        if !self.wake_armed {
            self.arm_wake();
        }
    }

    pub(crate) fn submit(&mut self) -> io::Result<usize> {
        loop {
            match self.ring.submit() {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }

    pub(crate) fn submit_and_wait(&mut self, timeout: Duration) -> io::Result<()> {
        let ts = Timespec::from(timeout);
        let args = SubmitArgs::new().timespec(&ts);
        loop {
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.raw_os_error() == Some(libc::ETIME) => return Ok(()),
                Err(err) => return Err(err),
            }
        }
    }

    pub(crate) fn start_quic_group(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        if let Some(slot_id) = self.quic_send.active.take() {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
        self.quic_send.active_group_locked = false;
    }

    /// Finish any active QUIC batch slot and push it onto the SQ without entering the kernel yet.
    pub(crate) fn finish_quic_group(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        if let Some(slot_id) = self.quic_send.active.take() {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
        self.quic_send.active_group_locked = false;
    }

    /// Serialize directly into a pinned `QuicSendSlot` buffer, coalescing equal-sized
    /// segments into one GSO super-packet when enabled.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn try_write_quic_in_place(
        &mut self,
        write_cap: usize,
        send_quantum: usize,
        shared: bool,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
        write: impl FnOnce(&mut [u8]) -> Result<(usize, quiche::SendInfo), quiche::Error>,
        accept: impl FnOnce(&[u8], quiche::SendInfo) -> bool,
    ) -> Result<(usize, bool), quiche::Error> {
        let gso_limit = if self.udp_gso {
            send_quantum.min(UDP_MAX_GSO_PAYLOAD)
        } else {
            0
        };

        let existing_active = self.quic_send.active;
        let can_probe_existing = existing_active.is_some_and(|slot_id| {
            let slot = &self.quic_send.slots[slot_id as usize];
            !self.quic_send.active_group_locked
                && self.udp_gso
                && slot.shared == shared
                && slot.segment_size > 0
                && slot.segments < MAX_BATCH_PACKETS
                && slot.len.is_multiple_of(slot.segment_size)
                && slot.len < gso_limit
        });

        let (slot_id, appending) = if can_probe_existing {
            (existing_active.expect("checked above"), true)
        } else {
            let new_slot = self.acquire_quic_slot(std_socket, metrics);
            if let Some(prev) = self.quic_send.active.replace(new_slot) {
                self.enqueue_quic_slot(prev, std_socket, metrics);
            }
            self.quic_send.active_group_locked = false;
            (new_slot, false)
        };

        let start = if appending {
            self.quic_send.slots[slot_id as usize].len
        } else {
            0
        };
        let end = start + write_cap;
        self.quic_send.slots[slot_id as usize].ensure_len(end);

        let (written, info) =
            match write(&mut self.quic_send.slots[slot_id as usize].data[start..end]) {
                Ok(result) => result,
                Err(quiche::Error::Done) => {
                    if !appending {
                        let prev = self.quic_send.active.take();
                        debug_assert_eq!(prev, Some(slot_id));
                        self.quic_send.free.push(slot_id);
                    }
                    return Err(quiche::Error::Done);
                }
                Err(err) => {
                    if !appending {
                        let prev = self.quic_send.active.take();
                        debug_assert_eq!(prev, Some(slot_id));
                        self.quic_send.free.push(slot_id);
                    }
                    return Err(err);
                }
            };

        let slot = &mut self.quic_send.slots[slot_id as usize];
        let accepted = accept(&slot.data[start..start + written], info);
        if !accepted {
            if !appending {
                let prev = self.quic_send.active.take();
                debug_assert_eq!(prev, Some(slot_id));
                self.quic_send.free.push(slot_id);
            }
            return Ok((written, false));
        }

        if appending {
            if slot.can_append(written, info, gso_limit, shared) {
                slot.len = start + written;
                slot.segments += 1;
                if written < slot.segment_size || slot.segments >= MAX_BATCH_PACKETS {
                    self.quic_send.active_group_locked = true;
                }
                return Ok((written, true));
            }
            // Packet does not merge into the active super-packet: acquire the next
            // slot while `slot_id` is still active so `acquire_quic_slot` cannot
            // complete and recycle `slot_id` before the disjoint copy.
            let next_slot = self.acquire_quic_slot(std_socket, metrics);
            debug_assert_ne!(next_slot, slot_id);
            let [src, dst] = self
                .quic_send
                .slots
                .get_disjoint_mut([slot_id as usize, next_slot as usize])
                .expect("distinct active send slots");
            dst.reset(&src.data[start..start + written], info, shared);
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
            self.quic_send.active_group_locked = false;
            if self.udp_gso && written > 0 {
                self.quic_send.active = Some(next_slot);
            } else {
                self.quic_send.active = None;
                self.enqueue_quic_slot(next_slot, std_socket, metrics);
            }
            return Ok((written, true));
        }

        slot.len = written;
        slot.segment_size = written;
        slot.segments = 1;
        slot.shared = shared;
        slot.from = info.from;
        slot.to = info.to;
        if !self.udp_gso || written == 0 {
            let finished = self.quic_send.active.take().expect("just set");
            self.enqueue_quic_slot(finished, std_socket, metrics);
        }
        Ok((written, true))
    }

    /// Enqueue a packet that could not be serialized directly into a send slot
    /// (for example deferred pacing releases or stateless responses).
    pub(crate) fn push_quic_packet(
        &mut self,
        packet: &[u8],
        info: quiche::SendInfo,
        send_quantum: usize,
        shared: bool,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let gso_limit = if self.udp_gso {
            send_quantum.min(UDP_MAX_GSO_PAYLOAD)
        } else {
            0
        };
        if let Some(slot_id) = self.quic_send.active {
            let slot = &mut self.quic_send.slots[slot_id as usize];
            if !self.quic_send.active_group_locked
                && self.udp_gso
                && slot.can_append(packet.len(), info, gso_limit, shared)
            {
                let start = slot.len;
                let end = start + packet.len();
                slot.ensure_len(end);
                slot.data[start..end].copy_from_slice(packet);
                slot.len = end;
                slot.segments += 1;
                if packet.len() < slot.segment_size || slot.segments >= MAX_BATCH_PACKETS {
                    self.quic_send.active_group_locked = true;
                }
                return;
            }
            self.quic_send.active = None;
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }

        let slot_id = self.acquire_quic_slot(std_socket, metrics);
        self.quic_send.slots[slot_id as usize].reset(packet, info, shared);
        self.quic_send.active_group_locked = false;
        if self.udp_gso && !packet.is_empty() {
            self.quic_send.active = Some(slot_id);
        } else {
            self.enqueue_quic_slot(slot_id, std_socket, metrics);
        }
    }

    /// Submit a staged target-UDP batch into `io_uring`, splitting by `plan_send`
    /// so equal-sized payloads coalesce into a single `UDP_SEGMENT` `SendMsg`.
    pub(crate) fn enqueue_target_udp_batch(
        &mut self,
        socket: &Arc<std::net::UdpSocket>,
        conn_index: u64,
        stream_id: u64,
        enable_gso: bool,
        payloads: &mut Vec<Bytes>,
        std_quic_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let fd = socket.as_raw_fd();
        let mut idx = 0;
        while idx < payloads.len() {
            let end = (idx + TARGET_BATCH_SIZE).min(payloads.len());
            let slice = &payloads[idx..end];
            let use_gso = enable_gso && slice[0].len() >= UDP_MIN_GSO_SEGMENT_SIZE;
            let (groups, group_count) = target_udp::plan_send(slice, use_gso);
            for group in groups.iter().take(group_count) {
                let Some(slot_id) = self.acquire_target_slot(std_quic_socket, metrics) else {
                    // Saturated target queue: bound latency by dropping excess UDP.
                    payloads.clear();
                    return;
                };
                let slot = &mut self.target_send.slots[slot_id as usize];
                slot.socket = Some(Arc::clone(socket));
                slot.conn_index = conn_index;
                slot.stream_id = stream_id;
                slot.segments = group.segments;
                slot.segment_size = group.segment_size;

                let mut total = 0usize;
                for seg_i in 0..group.segments {
                    let bytes = std::mem::take(&mut payloads[idx + group.first + seg_i]);
                    total += bytes.len();
                    slot.payloads[seg_i] = Some(bytes);
                    let stored = slot.payloads[seg_i].as_ref().expect("stored above");
                    slot.iovecs[seg_i] = libc::iovec {
                        iov_base: stored.as_ptr().cast_mut().cast(),
                        iov_len: stored.len(),
                    };
                }
                slot.used_len = total;
                slot.in_flight = true;
                self.target_send.in_flight += 1;

                let sqe = if group.segments == 1 {
                    let bytes = slot.payloads[0].as_ref().expect("stored above");
                    opcode::Send::new(
                        types::Fd(fd),
                        bytes.as_ptr(),
                        u32::try_from(bytes.len()).unwrap_or(u32::MAX),
                    )
                    .flags(libc::MSG_DONTWAIT)
                    .build()
                    .user_data(TAG_TARGET_SEND | u64::from(slot_id))
                } else {
                    let ctrl_len = slot.control.set_udp_segment(group.segment_size as u16);
                    // SAFETY: Zero initializes private/padding fields; `iovecs` and
                    // `control` inside `slot` are pinned until `slot_id` completes.
                    slot.hdr = unsafe { std::mem::zeroed() };
                    slot.hdr.msg_iov = slot.iovecs.as_mut_ptr();
                    #[cfg(target_env = "musl")]
                    {
                        slot.hdr.msg_iovlen = group
                            .segments
                            .try_into()
                            .expect("target UDP send batch fits msg_iovlen");
                        slot.hdr.msg_controllen = ctrl_len as _;
                    }
                    #[cfg(not(target_env = "musl"))]
                    {
                        slot.hdr.msg_iovlen = group.segments;
                        slot.hdr.msg_controllen = ctrl_len;
                    }
                    slot.hdr.msg_control = slot.control.as_mut_ptr().cast();
                    opcode::SendMsg::new(types::Fd(fd), &slot.hdr)
                        .flags(libc::MSG_DONTWAIT as u32)
                        .build()
                        .user_data(TAG_TARGET_SEND | u64::from(slot_id))
                };

                self.push_sqe(sqe);
            }
            idx = end;
        }
        payloads.clear();
    }

    /// Drain ready completions, invoking callbacks for received QUIC datagram
    /// batches (bounded by `max_recv` recv CQEs) and target UDP GSO disable requests.
    ///
    /// Returns the number of logical QUIC datagrams delivered to `on_recv`.
    pub(crate) fn drain_completions(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
        max_recv: usize,
        mut on_recv: impl FnMut(UringRecvPacket<'_>),
        mut on_target_gso_error: impl FnMut(u64, u64),
    ) -> usize {
        for (conn_idx, stream_id) in self.pending_target_gso_disables.drain(..) {
            on_target_gso_error(conn_idx, stream_id);
        }

        let mut cqes = std::mem::take(&mut self.cqe_scratch);
        cqes.clear();
        cqes.append(&mut self.deferred_cqes);
        {
            let mut cq = self.ring.completion();
            cqes.extend(&mut cq);
        }

        let mut recv_cqes = 0usize;
        let mut recv_packets = 0usize;
        let mut recv_bytes = 0usize;

        for cqe in cqes.drain(..) {
            let tag = cqe.user_data() & TAG_MASK;
            match tag {
                TAG_QUIC_RECV => {
                    if recv_cqes >= max_recv {
                        self.deferred_cqes.push(cqe);
                        continue;
                    }
                    recv_cqes += 1;
                    self.recv_armed = cqueue::more(cqe.flags());
                    let res = cqe.result();
                    if let Some(bid) = cqueue::buffer_select(cqe.flags()) {
                        if res >= 0 {
                            let valid_len = (res as usize).min(self.recv_ring.slot_stride);
                            let parsed = if let Some(slot) = self.recv_ring.slot_mut(bid) {
                                let buf = &slot[..valid_len];
                                parse_recv_msg(buf, &self.recv_hdr, self.udp_gro)
                            } else {
                                None
                            };
                            if let Some((from, payload_start, payload_end, segment_size)) = parsed
                                && let Some(slot) = self.recv_ring.slot_mut(bid)
                            {
                                let payload_len = payload_end - payload_start;
                                let seg_size = match segment_size {
                                    1..=MAX_DATAGRAM_SIZE => segment_size.min(payload_len),
                                    _ => payload_len,
                                }
                                .max(1);
                                recv_packets += payload_len.div_ceil(seg_size);
                                recv_bytes += payload_len;
                                on_recv(UringRecvPacket {
                                    from,
                                    slot,
                                    payload_start,
                                    payload_end,
                                    segment_size,
                                });
                            }
                        }
                        self.recv_ring.recycle(bid);
                    } else if res < 0 && res != -libc::ENOBUFS && res != -libc::ECANCELED {
                        let err = io::Error::from_raw_os_error(-res);
                        debug!(%err, "io_uring QUIC recv error");
                    }
                }
                TAG_QUIC_SEND => {
                    let slot_id = (cqe.user_data() & !TAG_MASK) as u16;
                    self.finish_quic_send_cqe(slot_id, cqe.result(), std_socket, metrics);
                }
                TAG_TARGET_SEND => {
                    let slot_id = (cqe.user_data() & !TAG_MASK) as u16;
                    if let Some((conn_idx, stream_id)) =
                        self.finish_target_send_cqe(slot_id, cqe.result(), metrics)
                    {
                        on_target_gso_error(conn_idx, stream_id);
                    }
                }
                TAG_WAKE_POLL => {
                    self.wake_armed = cqueue::more(cqe.flags());
                    self.wake.drain();
                }
                TAG_QUIC_WRITABLE => {
                    self.quic_send.writable_armed = false;
                    self.flush_pending_quic_retries(std_socket, metrics);
                }
                TAG_CANCEL => {}
                _ => {}
            }
        }

        self.recv_ring.publish();
        if !self.recv_armed {
            self.arm_recv();
        }
        if recv_packets > 0 {
            metrics.record_receive_batch(recv_packets, recv_bytes);
        }
        self.cqe_scratch = cqes;
        recv_packets
    }

    fn drain_send_only(&mut self, std_socket: &std::net::UdpSocket, metrics: &ShardMetrics) {
        let mut pending = std::mem::take(&mut self.cqe_scratch);
        pending.clear();
        {
            let mut cq = self.ring.completion();
            pending.extend(&mut cq);
        }
        for cqe in pending.drain(..) {
            let tag = cqe.user_data() & TAG_MASK;
            match tag {
                TAG_QUIC_SEND => {
                    let slot_id = (cqe.user_data() & !TAG_MASK) as u16;
                    self.finish_quic_send_cqe(slot_id, cqe.result(), std_socket, metrics);
                }
                TAG_TARGET_SEND => {
                    let slot_id = (cqe.user_data() & !TAG_MASK) as u16;
                    if let Some(pair) = self.finish_target_send_cqe(slot_id, cqe.result(), metrics)
                    {
                        self.pending_target_gso_disables.push(pair);
                    }
                }
                TAG_QUIC_WRITABLE => {
                    self.quic_send.writable_armed = false;
                    self.flush_pending_quic_retries(std_socket, metrics);
                }
                _ => self.deferred_cqes.push(cqe),
            }
        }
        self.cqe_scratch = pending;
    }

    fn finish_quic_send_cqe(
        &mut self,
        slot_id: u16,
        res: i32,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let slot = &mut self.quic_send.slots[slot_id as usize];
        if res >= 0 {
            metrics.record_send_batch(slot.segments, slot.len);
            slot.in_flight = false;
            self.quic_send.in_flight -= 1;
            self.quic_send.free.push(slot_id);
            return;
        }

        let err = io::Error::from_raw_os_error(-res);
        if err.kind() == io::ErrorKind::WouldBlock {
            self.quic_send.pending_retries.push(slot_id);
            if !self.quic_send.writable_armed {
                let poll = opcode::PollAdd::new(types::Fd(self.quic_fd), libc::POLLOUT as u32)
                    .build()
                    .user_data(TAG_QUIC_WRITABLE);
                self.quic_send.writable_armed = true;
                self.push_sqe(poll);
            }
            return;
        }

        if self.udp_gso && (!slot.shared || slot.segments > 1) && quic::is_udp_gso_error(&err) {
            self.udp_gso = false;
            metrics.disable_udp_gso();
            warn!(%err, "UDP GSO unavailable under io_uring, falling back to individual datagrams");
            slot.send_individually(std_socket, metrics);
        } else {
            warn!(%err, "io_uring QUIC socket send error");
        }

        slot.in_flight = false;
        self.quic_send.in_flight -= 1;
        self.quic_send.free.push(slot_id);
    }

    fn finish_target_send_cqe(
        &mut self,
        slot_id: u16,
        res: i32,
        metrics: &ShardMetrics,
    ) -> Option<(u64, u64)> {
        let slot = &mut self.target_send.slots[slot_id as usize];
        let mut disable_gso_for = None;

        if res < 0 {
            let err = io::Error::from_raw_os_error(-res);
            if slot.segments > 1 && target_udp::is_udp_gso_error(&err) {
                let conn_index = slot.conn_index;
                let stream_id = slot.stream_id;
                if let Some(socket) = slot.socket.as_ref() {
                    let mut oversize = 0usize;
                    for seg in slot.payloads[..slot.segments].iter().flatten() {
                        match socket.send(seg) {
                            Ok(_) => {}
                            Err(e) if target_udp::is_message_too_large(&e) => oversize += 1,
                            Err(_) => break,
                        }
                    }
                    metrics.record_udp_target_send_oversize(oversize);
                }
                disable_gso_for = Some((conn_index, stream_id));
            } else if target_udp::is_message_too_large(&err) {
                metrics.record_udp_target_send_oversize(slot.segments.max(1));
            }
        }

        slot.release();
        self.target_send.in_flight -= 1;
        self.target_send.free.push(slot_id);
        disable_gso_for
    }

    fn flush_pending_quic_retries(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let retries = std::mem::take(&mut self.quic_send.pending_retries);
        for slot_id in retries {
            let slot = &mut self.quic_send.slots[slot_id as usize];
            if !self.udp_gso && slot.segments > 1 {
                slot.send_individually(std_socket, metrics);
                slot.in_flight = false;
                self.quic_send.in_flight -= 1;
                self.quic_send.free.push(slot_id);
                continue;
            }
            let sqe = slot.prepare_sqe(slot_id, self.quic_fd, self.udp_gso);
            self.push_sqe(sqe);
        }
    }

    fn acquire_quic_slot(
        &mut self,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) -> u16 {
        if let Some(id) = self.quic_send.free.pop() {
            return id;
        }
        self.drain_send_only(std_socket, metrics);
        while self.quic_send.free.is_empty() {
            match self.ring.submitter().submit_and_wait(1) {
                Ok(_) => {}
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {}
            }
            self.drain_send_only(std_socket, metrics);
        }
        self.quic_send.free.pop().expect("freed above")
    }

    fn acquire_target_slot(
        &mut self,
        std_quic_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) -> Option<u16> {
        if let Some(id) = self.target_send.free.pop() {
            return Some(id);
        }
        let _ = self.ring.submit();
        self.drain_send_only(std_quic_socket, metrics);
        self.target_send.free.pop()
    }

    fn enqueue_quic_slot(
        &mut self,
        slot_id: u16,
        std_socket: &std::net::UdpSocket,
        metrics: &ShardMetrics,
    ) {
        let slot = &mut self.quic_send.slots[slot_id as usize];
        debug_assert!(!slot.in_flight);
        if !self.udp_gso && slot.segments > 1 {
            slot.send_individually(std_socket, metrics);
            self.quic_send.free.push(slot_id);
            return;
        }
        slot.in_flight = true;
        self.quic_send.in_flight += 1;
        let sqe = slot.prepare_sqe(slot_id, self.quic_fd, self.udp_gso);
        self.push_sqe(sqe);
    }

    fn arm_recv(&mut self) {
        let sqe = opcode::RecvMsgMulti::new(
            types::Fd(self.quic_fd),
            &*self.recv_hdr as *const libc::msghdr,
            QUIC_RECV_BGID,
        )
        .build()
        .user_data(TAG_QUIC_RECV);
        self.push_sqe(sqe);
        self.recv_armed = true;
    }

    fn arm_wake(&mut self) {
        let sqe = opcode::PollAdd::new(types::Fd(self.wake.as_raw_fd()), libc::POLLIN as u32)
            .multi(true)
            .build()
            .user_data(TAG_WAKE_POLL);
        self.push_sqe(sqe);
        self.wake_armed = true;
    }

    fn push_sqe(&mut self, sqe: io_uring::squeue::Entry) {
        if self.ring.submission().is_full() {
            let _ = self.ring.submit();
        }
        // SAFETY: `sqe` references pinned slots/buffers whose lifetimes are
        // bound to their CQE completion inside `ShardUring`; the SQ has room
        // after flushing above.
        unsafe {
            let mut sq = self.ring.submission();
            if sq.push(&sqe).is_err() {
                drop(sq);
                let _ = self.ring.submit();
                let mut sq = self.ring.submission();
                let _ = sq.push(&sqe);
            }
        }
    }
}

impl Drop for ShardUring {
    fn drop(&mut self) {
        let deferred = std::mem::take(&mut self.deferred_cqes);
        for cqe in deferred {
            match cqe.user_data() & TAG_MASK {
                TAG_QUIC_RECV => self.recv_armed = cqueue::more(cqe.flags()),
                TAG_WAKE_POLL => self.wake_armed = cqueue::more(cqe.flags()),
                TAG_QUIC_WRITABLE => self.quic_send.writable_armed = false,
                TAG_QUIC_SEND => {
                    let id = (cqe.user_data() & !TAG_MASK) as usize;
                    if let Some(slot) = self.quic_send.slots.get_mut(id)
                        && slot.in_flight
                    {
                        slot.in_flight = false;
                        self.quic_send.in_flight -= 1;
                    }
                }
                TAG_TARGET_SEND => {
                    let id = (cqe.user_data() & !TAG_MASK) as usize;
                    if let Some(slot) = self.target_send.slots.get_mut(id)
                        && slot.in_flight
                    {
                        slot.release();
                        self.target_send.in_flight -= 1;
                    }
                }
                _ => {}
            }
        }
        for slot_id in self.quic_send.pending_retries.drain(..) {
            if let Some(slot) = self.quic_send.slots.get_mut(slot_id as usize)
                && slot.in_flight
            {
                slot.in_flight = false;
                self.quic_send.in_flight -= 1;
            }
        }

        if self.recv_armed {
            let cancel = opcode::AsyncCancel::new(TAG_QUIC_RECV)
                .build()
                .user_data(TAG_CANCEL);
            self.push_sqe(cancel);
        }
        if self.wake_armed {
            let cancel = opcode::AsyncCancel::new(TAG_WAKE_POLL)
                .build()
                .user_data(TAG_CANCEL);
            self.push_sqe(cancel);
        }
        if self.quic_send.writable_armed {
            let cancel = opcode::AsyncCancel::new(TAG_QUIC_WRITABLE)
                .build()
                .user_data(TAG_CANCEL);
            self.push_sqe(cancel);
        }
        for slot_id in 0..self.quic_send.slots.len() {
            if self.quic_send.slots[slot_id].in_flight {
                let cancel = opcode::AsyncCancel::new(TAG_QUIC_SEND | slot_id as u64)
                    .build()
                    .user_data(TAG_CANCEL);
                self.push_sqe(cancel);
            }
        }
        for slot_id in 0..self.target_send.slots.len() {
            if self.target_send.slots[slot_id].in_flight {
                let cancel = opcode::AsyncCancel::new(TAG_TARGET_SEND | slot_id as u64)
                    .build()
                    .user_data(TAG_CANCEL);
                self.push_sqe(cancel);
            }
        }

        // Wait briefly for cancelled in-flight operations to finish referencing
        // slot memory before releasing buffers and unmapping the buffer ring.
        let deadline = Instant::now() + Duration::from_millis(50);
        let ts = Timespec::from(Duration::from_millis(10));
        let args = SubmitArgs::new().timespec(&ts);
        let _ = self.ring.submit();
        loop {
            for cqe in &mut self.ring.completion() {
                match cqe.user_data() & TAG_MASK {
                    TAG_QUIC_RECV => self.recv_armed = cqueue::more(cqe.flags()),
                    TAG_WAKE_POLL => self.wake_armed = cqueue::more(cqe.flags()),
                    TAG_QUIC_WRITABLE => self.quic_send.writable_armed = false,
                    TAG_QUIC_SEND => {
                        let id = (cqe.user_data() & !TAG_MASK) as usize;
                        if let Some(slot) = self.quic_send.slots.get_mut(id)
                            && slot.in_flight
                        {
                            slot.in_flight = false;
                            self.quic_send.in_flight -= 1;
                        }
                    }
                    TAG_TARGET_SEND => {
                        let id = (cqe.user_data() & !TAG_MASK) as usize;
                        if let Some(slot) = self.target_send.slots.get_mut(id)
                            && slot.in_flight
                        {
                            slot.release();
                            self.target_send.in_flight -= 1;
                        }
                    }
                    _ => {}
                }
            }
            if !self.recv_armed
                && !self.wake_armed
                && !self.quic_send.writable_armed
                && self.quic_send.in_flight == 0
                && self.target_send.in_flight == 0
            {
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            let _ = self.ring.submitter().submit_with_args(1, &args);
        }

        let _ = self.ring.submitter().unregister_buf_ring(QUIC_RECV_BGID);
    }
}

fn build_io_uring() -> io::Result<IoUring> {
    if let Ok(ring) = IoUring::builder()
        .setup_single_issuer()
        .setup_coop_taskrun()
        .setup_defer_taskrun()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
    {
        return Ok(ring);
    }
    if let Ok(ring) = IoUring::builder()
        .setup_coop_taskrun()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
    {
        return Ok(ring);
    }
    IoUring::builder()
        .setup_cqsize(URING_CQ_ENTRIES)
        .build(URING_SQ_ENTRIES)
}

fn parse_recv_msg(
    buffer: &[u8],
    template: &libc::msghdr,
    udp_gro: bool,
) -> Option<(SocketAddr, usize, usize, usize)> {
    let msg_out = types::RecvMsgOut::parse(buffer, template).ok()?;
    if msg_out.is_payload_truncated()
        || msg_out.is_name_data_truncated()
        || (udp_gro && msg_out.is_control_data_truncated())
    {
        return None;
    }

    let name_bytes = msg_out.name_data();
    // SAFETY: Zero is valid initial storage for `sockaddr_storage`; only
    // `name_len` valid bytes are copied from `name_bytes`.
    let mut raw_addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let name_len = name_bytes.len().min(size_of::<libc::sockaddr_storage>());
    // SAFETY: `name_bytes` and `raw_addr` are non-overlapping and `name_len` is
    // bounded by both buffers' sizes.
    unsafe {
        ptr::copy_nonoverlapping(
            name_bytes.as_ptr(),
            (&mut raw_addr as *mut libc::sockaddr_storage).cast::<u8>(),
            name_len,
        );
    }
    let from = quic::raw_to_socket_addr(&raw_addr, name_len as libc::socklen_t)?;

    let payload = msg_out.payload_data();
    if payload.is_empty() {
        return None;
    }
    let payload_start = payload.as_ptr() as usize - buffer.as_ptr() as usize;
    let payload_end = payload_start + payload.len();

    let segment_size = if udp_gro && !msg_out.control_data().is_empty() {
        let control = msg_out.control_data();
        let mut cmsg_buf = ControlBuffer::default();
        let copy_len = control.len().min(size_of::<ControlBuffer>());
        // SAFETY: `control` and `cmsg_buf` do not overlap and `copy_len` fits
        // inside `ControlBuffer`.
        unsafe {
            ptr::copy_nonoverlapping(
                control.as_ptr(),
                cmsg_buf.as_mut_ptr().cast::<u8>(),
                copy_len,
            );
        }
        // SAFETY: Zero initializes unused `msghdr` fields; `msg_control` and
        // `msg_controllen` point to the initialized `cmsg_buf` prefix.
        let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
        hdr.msg_control = cmsg_buf.as_mut_ptr().cast();
        #[cfg(target_env = "musl")]
        {
            hdr.msg_controllen = copy_len as _;
        }
        #[cfg(not(target_env = "musl"))]
        {
            hdr.msg_controllen = copy_len;
        }
        quic::gro_segment_size(&hdr)
            .filter(|size| *size > 0)
            .unwrap_or(payload.len())
    } else {
        payload.len()
    };

    Some((from, payload_start, payload_end, segment_size))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::time::Instant;

    #[test]
    fn shard_wake_eventfd_notifies_when_sleeping_and_skips_when_awake() {
        let wake = ShardWake::new().expect("eventfd");
        // Awake by default: notify does not populate the eventfd counter.
        wake.notify();
        let mut buf = 0u64;
        // SAFETY: Nonblocking 8-byte read on open eventfd returns EAGAIN when empty.
        let res = unsafe {
            libc::read(
                wake.as_raw_fd(),
                (&mut buf as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
        assert_eq!(res, -1);
        assert_eq!(io::Error::last_os_error().kind(), io::ErrorKind::WouldBlock);

        wake.enter_sleep();
        wake.notify();
        // SAFETY: Reading the 8-byte counter written by `notify()`.
        let res = unsafe {
            libc::read(
                wake.as_raw_fd(),
                (&mut buf as *mut u64).cast(),
                size_of::<u64>(),
            )
        };
        assert_eq!(res, size_of::<u64>() as isize);
        assert_eq!(buf, 1);
    }

    #[test]
    fn shard_uring_loopback_recv_multi_send_and_timeout() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_nonblocking(true).unwrap();
        let client_addr = client.local_addr().unwrap();

        let wake = Arc::new(ShardWake::new().unwrap());
        let mut uring =
            match ShardUring::try_new(server.as_raw_fd(), wake.clone(), 1350, false, false) {
                Ok(uring) => uring,
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ENOSYS)
                            | Some(libc::EPERM)
                            | Some(libc::EINVAL)
                            | Some(libc::EOPNOTSUPP)
                    ) =>
                {
                    // Restricted container or older kernel without multishot recvmsg/PBUF_RING.
                    return;
                }
                Err(err) => panic!("unexpected ShardUring init failure: {err}"),
            };

        let metrics = crate::metrics::Metrics::new(false)
            .register_listener(server_addr, "http3", "none", 1, false, false)
            .pop()
            .expect("single shard metrics");
        client.send_to(b"ping-uring", server_addr).unwrap();

        let mut received = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while received.is_empty() && Instant::now() < deadline {
            uring.ensure_armed();
            uring.submit_and_wait(Duration::from_millis(50)).unwrap();
            uring.drain_completions(
                &server,
                &metrics,
                64,
                |pkt| {
                    let from = pkt.from;
                    pkt.for_each_segment_mut(|seg, peer| {
                        assert_eq!(peer, from);
                        received.push((peer, seg.to_vec()));
                    });
                },
                |_, _| {},
            );
        }
        assert_eq!(received, vec![(client_addr, b"ping-uring".to_vec())]);

        // Test QUIC send pool round-trip back to client.
        let info = quiche::SendInfo {
            from: server_addr,
            to: client_addr,
            at: Instant::now(),
        };
        uring.start_quic_group(&server, &metrics);
        uring.push_quic_packet(b"pong-uring", info, 1350, true, &server, &metrics);
        uring.finish_quic_group(&server, &metrics);
        uring.submit().unwrap();

        let mut reply_buf = [0u8; 64];
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let _ = client.set_nonblocking(false);
        let (n, peer) = client.recv_from(&mut reply_buf).unwrap();
        assert_eq!(peer, server_addr);
        assert_eq!(&reply_buf[..n], b"pong-uring");

        // Test target UDP send batching via TargetSendPool.
        let target_sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sink_addr = target_sink.local_addr().unwrap();
        let target_sender = Arc::new(UdpSocket::bind("127.0.0.1:0").unwrap());
        target_sender.connect(sink_addr).unwrap();
        target_sender.set_nonblocking(true).unwrap();

        let mut staged = vec![Bytes::from_static(b"tgt-a"), Bytes::from_static(b"tgt-b")];
        uring.enqueue_target_udp_batch(&target_sender, 1, 0, false, &mut staged, &server, &metrics);
        uring.submit().unwrap();

        target_sink
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut seen_target = Vec::new();
        for _ in 0..2 {
            let n = target_sink.recv(&mut reply_buf).unwrap();
            seen_target.push(reply_buf[..n].to_vec());
        }
        seen_target.sort();
        assert_eq!(seen_target, vec![b"tgt-a".to_vec(), b"tgt-b".to_vec()]);
    }
}
