//! Pure state machines and indexing arithmetic for the Linux `io_uring` backend.
//!
//! Contains no `unsafe` code, file descriptors, or OS syscalls so the same
//! production logic compiles directly under Kani harnesses.

pub(super) const TAG_MASK: u64 = 0xff << 56;
pub(super) const TAG_QUIC_RECV: u64 = 1 << 56;
pub(super) const TAG_QUIC_SEND: u64 = 2 << 56;
pub(super) const TAG_TARGET_SEND: u64 = 3 << 56;
pub(super) const TAG_WAKE_POLL: u64 = 4 << 56;
pub(super) const TAG_QUIC_WRITABLE: u64 = 5 << 56;
pub(super) const TAG_CANCEL: u64 = 6 << 56;
pub(super) const TAG_TARGET_RECV: u64 = 7 << 56;
pub(super) const TARGET_RECV_GEN_MASK: u32 = 0x00ff_ffff;

/// Outstanding operations tracked while draining the ring during teardown.
#[derive(Clone, Copy)]
pub(super) struct RingRequests {
    pub(super) recv_armed: bool,
    pub(super) wake_armed: bool,
    pub(super) writable_armed: bool,
    pub(super) quic_sends: usize,
    pub(super) target_sends: usize,
    pub(super) target_recvs_armed: bool,
}

impl RingRequests {
    pub(super) const fn all_retired(self) -> bool {
        !self.recv_armed
            && !self.wake_armed
            && !self.writable_armed
            && self.quic_sends == 0
            && self.target_sends == 0
            && !self.target_recvs_armed
    }

    /// File unregistration can wait on requests using the registered files.
    pub(super) const fn can_unregister_fixed_files(self, fixed_files_registered: bool) -> bool {
        fixed_files_registered && self.all_retired()
    }

    /// Original requests must be retired and both buffer groups unregistered.
    /// Cancellation acknowledgements and the drain deadline grant no ownership.
    pub(super) const fn can_reclaim_storage(
        self,
        quic_buf_ring_unregistered: bool,
        target_buf_ring_unregistered: bool,
    ) -> bool {
        self.all_retired() && quic_buf_ring_unregistered && target_buf_ring_unregistered
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TargetRecvToken {
    pub(super) slot_id: u32,
    pub(super) generation: u32,
}

#[inline]
pub(super) const fn encode_slot_user_data(tag: u64, slot_id: u16) -> u64 {
    tag | (slot_id as u64)
}

#[inline]
pub(super) const fn decode_slot_user_data(user_data: u64) -> (u64, u16) {
    (user_data & TAG_MASK, (user_data & !TAG_MASK) as u16)
}

#[inline]
pub(super) const fn encode_target_recv_user_data(token: TargetRecvToken) -> u64 {
    TAG_TARGET_RECV
        | (((token.generation & TARGET_RECV_GEN_MASK) as u64) << 32)
        | (token.slot_id as u64)
}

#[inline]
pub(super) const fn decode_target_recv_user_data(user_data: u64) -> Option<TargetRecvToken> {
    if (user_data & TAG_MASK) != TAG_TARGET_RECV {
        return None;
    }
    Some(TargetRecvToken {
        slot_id: user_data as u32,
        generation: ((user_data >> 32) as u32) & TARGET_RECV_GEN_MASK,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct BufRingLayout {
    pub(super) total_bytes: usize,
    pub(super) ring_mmap_len: usize,
}

#[inline]
pub(super) fn buf_ring_layout(
    ring_entries: u16,
    slot_stride: usize,
    page_size: usize,
    entry_size: usize,
) -> Option<BufRingLayout> {
    if !ring_entries.is_power_of_two()
        || slot_stride == 0
        || !page_size.is_power_of_two()
        || entry_size == 0
    {
        return None;
    }
    let entries = usize::from(ring_entries);
    let total_bytes = entries.checked_mul(slot_stride)?;
    let ring_bytes = entries.checked_mul(entry_size)?;
    let mask = page_size - 1;
    let ring_mmap_len = ring_bytes.checked_add(mask)? & !mask;
    Some(BufRingLayout {
        total_bytes,
        ring_mmap_len,
    })
}

#[inline]
pub(super) fn buf_ring_slot_range(
    ring_entries: u16,
    slot_stride: usize,
    bid: u16,
) -> Option<(usize, usize)> {
    if bid >= ring_entries {
        return None;
    }
    let start = usize::from(bid).checked_mul(slot_stride)?;
    let end = start.checked_add(slot_stride)?;
    Some((start, end))
}

#[inline]
pub(super) const fn buf_ring_recycle_index(ring_entries: u16, local_tail: u16) -> (usize, u16) {
    let mask = (ring_entries.saturating_sub(1)) as usize;
    ((local_tail as usize) & mask, local_tail.wrapping_add(1))
}

#[inline]
pub(super) fn quic_recv_ring_params(
    max_datagram_size: usize,
    udp_gro: bool,
    header_overhead: usize,
    max_datagram_cap: usize,
) -> (u16, usize) {
    let min_cap = 2048usize.min(max_datagram_cap).max(1);
    let payload_cap = if udp_gro {
        max_datagram_cap.max(1)
    } else {
        let clamped = max_datagram_size.clamp(min_cap, max_datagram_cap.max(min_cap));
        ((clamped.saturating_add(63)) & !63).min(max_datagram_cap.max(min_cap))
    };
    let slot_stride = (header_overhead
        .saturating_add(payload_cap)
        .saturating_add(63))
        & !63;
    let ring_entries = if udp_gro { 64 } else { 128 };
    (ring_entries, slot_stride.max(64))
}

#[inline]
pub(super) fn target_recv_slot_stride(
    max_datagram_size: usize,
    max_datagram_cap: usize,
) -> (usize, usize) {
    let cap = max_datagram_cap.max(1);
    let clamped = max_datagram_size.clamp(1, cap);
    let stride = (16usize
        .saturating_add(clamped)
        .saturating_add(1)
        .saturating_add(63))
        & !63;
    (clamped, stride.max(64))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum SendSlotState {
    Free,
    Staged,
    InFlight,
    PendingRetry,
}

struct BoundedSlotStack {
    buf: Box<[u16]>,
    len: usize,
}

impl BoundedSlotStack {
    fn new_descending(capacity: usize) -> Self {
        let mut buf = vec![0u16; capacity].into_boxed_slice();
        for i in 0..capacity {
            buf[i] = (capacity - 1 - i) as u16;
        }
        Self { buf, len: capacity }
    }

    fn new_empty(capacity: usize) -> Self {
        Self {
            buf: vec![0u16; capacity].into_boxed_slice(),
            len: 0,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.len
    }

    #[inline]
    fn push(&mut self, value: u16) {
        self.buf[self.len] = value;
        self.len += 1;
    }

    #[inline]
    fn pop(&mut self) -> Option<u16> {
        if self.len == 0 {
            return None;
        }
        self.len -= 1;
        Some(self.buf[self.len])
    }

    #[inline]
    fn clear(&mut self) {
        self.len = 0;
    }

    #[inline]
    fn as_slice(&self) -> &[u16] {
        &self.buf[..self.len]
    }
}

pub(super) struct SendPoolBookkeeping {
    states: Box<[SendSlotState]>,
    free: BoundedSlotStack,
    active: Option<u16>,
    pending_retries: BoundedSlotStack,
    in_flight: usize,
}

impl SendPoolBookkeeping {
    pub(super) fn new(capacity: usize) -> Self {
        debug_assert!(capacity <= usize::from(u16::MAX));
        let states = vec![SendSlotState::Free; capacity].into_boxed_slice();
        let free = BoundedSlotStack::new_descending(capacity);
        let pending_retries = BoundedSlotStack::new_empty(capacity);
        Self {
            states,
            free,
            active: None,
            pending_retries,
            in_flight: 0,
        }
    }

    #[cfg(any(kani, test))]
    #[inline]
    pub(super) fn free_len(&self) -> usize {
        self.free.len()
    }

    #[inline]
    pub(super) fn in_flight_count(&self) -> usize {
        self.in_flight
    }

    #[inline]
    pub(super) fn pending_retry_count(&self) -> usize {
        self.pending_retries.len()
    }

    #[cfg(any(kani, test))]
    #[inline]
    pub(super) fn kernel_in_flight_count(&self) -> usize {
        self.in_flight - self.pending_retries.len()
    }

    #[inline]
    pub(super) fn has_busy_slots(&self) -> bool {
        self.in_flight > 0 || self.active.is_some()
    }

    #[inline]
    pub(super) fn active(&self) -> Option<u16> {
        self.active
    }

    #[inline]
    pub(super) fn is_in_flight(&self, slot_id: u16) -> bool {
        self.states.get(usize::from(slot_id)) == Some(&SendSlotState::InFlight)
    }

    pub(super) fn acquire_staged(&mut self) -> Option<u16> {
        let slot_id = self.free.pop()?;
        let state = &mut self.states[usize::from(slot_id)];
        debug_assert_eq!(*state, SendSlotState::Free);
        *state = SendSlotState::Staged;
        Some(slot_id)
    }

    #[inline]
    pub(super) fn replace_active(&mut self, next: Option<u16>) -> Option<u16> {
        if let Some(id) = next {
            debug_assert_eq!(self.states[usize::from(id)], SendSlotState::Staged);
        }
        std::mem::replace(&mut self.active, next)
    }

    #[inline]
    pub(super) fn take_active(&mut self) -> Option<u16> {
        self.active.take()
    }

    pub(super) fn submit_staged(&mut self, slot_id: u16) {
        debug_assert_ne!(self.active, Some(slot_id));
        let state = &mut self.states[usize::from(slot_id)];
        debug_assert_eq!(*state, SendSlotState::Staged);
        *state = SendSlotState::InFlight;
        self.in_flight += 1;
    }

    pub(super) fn release_staged(&mut self, slot_id: u16) {
        debug_assert_ne!(self.active, Some(slot_id));
        let state = &mut self.states[usize::from(slot_id)];
        debug_assert_eq!(*state, SendSlotState::Staged);
        *state = SendSlotState::Free;
        self.free.push(slot_id);
    }

    pub(super) fn complete_in_flight(&mut self, slot_id: u16) -> bool {
        let Some(state) = self.states.get_mut(usize::from(slot_id)) else {
            return false;
        };
        if *state != SendSlotState::InFlight {
            return false;
        }
        *state = SendSlotState::Free;
        self.in_flight -= 1;
        self.free.push(slot_id);
        true
    }

    pub(super) fn defer_would_block(&mut self, slot_id: u16) -> bool {
        let Some(state) = self.states.get_mut(usize::from(slot_id)) else {
            return false;
        };
        if *state != SendSlotState::InFlight {
            return false;
        }
        *state = SendSlotState::PendingRetry;
        self.pending_retries.push(slot_id);
        true
    }

    pub(super) fn drain_pending_retries_into(&mut self, out: &mut [u16]) -> usize {
        let pending = self.pending_retries.as_slice();
        let count = pending.len().min(out.len());
        for (dst, &src) in out[..count].iter_mut().zip(&pending[..count]) {
            *dst = src;
        }
        self.pending_retries.clear();
        count
    }

    pub(super) fn resubmit_pending_retry(&mut self, slot_id: u16) {
        let state = &mut self.states[usize::from(slot_id)];
        debug_assert_eq!(*state, SendSlotState::PendingRetry);
        *state = SendSlotState::InFlight;
    }

    pub(super) fn release_pending_retry(&mut self, slot_id: u16) {
        let state = &mut self.states[usize::from(slot_id)];
        debug_assert_eq!(*state, SendSlotState::PendingRetry);
        *state = SendSlotState::Free;
        self.in_flight -= 1;
        self.free.push(slot_id);
    }

    #[cfg(any(kani, test))]
    pub(super) fn check_invariants(&self) {
        let cap = self.states.len();
        assert!(cap <= 64);
        let mut free_count = 0usize;
        let mut staged_count = 0usize;
        let mut in_flight_state_count = 0usize;
        let mut retry_count = 0usize;
        for &state in &self.states {
            match state {
                SendSlotState::Free => free_count += 1,
                SendSlotState::Staged => staged_count += 1,
                SendSlotState::InFlight => in_flight_state_count += 1,
                SendSlotState::PendingRetry => retry_count += 1,
            }
        }
        assert_eq!(self.free.len(), free_count);
        assert_eq!(self.pending_retries.len(), retry_count);
        assert_eq!(self.pending_retry_count(), retry_count);
        assert_eq!(self.kernel_in_flight_count(), in_flight_state_count);
        assert_eq!(self.in_flight, in_flight_state_count + retry_count);
        assert_eq!(free_count + staged_count + self.in_flight, cap);
        if let Some(active_id) = self.active {
            assert!(usize::from(active_id) < cap);
            assert_eq!(self.states[usize::from(active_id)], SendSlotState::Staged);
        }
        let mut seen_free = 0u64;
        let free_slice = self.free.as_slice();
        for idx in 0..cap {
            if idx < free_slice.len() {
                let id = usize::from(free_slice[idx]);
                assert!(id < cap);
                assert_eq!(self.states[id], SendSlotState::Free);
                let bit = 1u64 << id;
                assert_eq!(seen_free & bit, 0);
                seen_free |= bit;
            }
        }
        let mut seen_retry = 0u64;
        let retry_slice = self.pending_retries.as_slice();
        for idx in 0..cap {
            if idx < retry_slice.len() {
                let id = usize::from(retry_slice[idx]);
                assert!(id < cap);
                assert_eq!(self.states[id], SendSlotState::PendingRetry);
                let bit = 1u64 << id;
                assert_eq!(seen_retry & bit, 0);
                seen_retry |= bit;
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetRecvPolicy {
    Deliver,
    Defer,
    Discard,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetCqeKind {
    Normal,
    Canceled,
    FatalError,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetCancelAction {
    Ignore,
    SubmitCancel(u64),
    Released,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TargetCqeAction {
    IgnoreStale,
    Defer,
    DropClosing,
    DiscardAndCancel(u64),
    Released,
    Deliver,
    DeliverAndRearm(TargetRecvToken),
    DeliverFatalAndReleased,
    DeliverFatalAndCancel(u64),
    DeliverFatalKeepWaiting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TargetRecvSlotState {
    generation: u32,
    active: bool,
    armed: bool,
    closing: bool,
    cancel_submitted: bool,
}

impl TargetRecvSlotState {
    pub(super) const fn empty() -> Self {
        Self {
            generation: 0,
            active: false,
            armed: false,
            closing: false,
            cancel_submitted: false,
        }
    }

    pub(super) fn activate(&mut self, slot_id: u32) -> TargetRecvToken {
        debug_assert!(!self.active);
        let generation = next_generation(self.generation);
        *self = Self {
            generation,
            active: true,
            armed: true,
            closing: false,
            cancel_submitted: false,
        };
        TargetRecvToken {
            slot_id,
            generation,
        }
    }

    pub(super) fn release(&mut self) {
        self.active = false;
        self.armed = false;
        self.closing = false;
        self.cancel_submitted = false;
    }

    #[inline]
    pub(super) const fn is_active_token(&self, token_gen: u32) -> bool {
        self.active && self.generation == token_gen
    }

    #[inline]
    pub(super) const fn is_armed(&self) -> bool {
        self.active && self.armed
    }

    pub(super) fn request_cancel(&mut self, token: TargetRecvToken) -> TargetCancelAction {
        if !self.is_active_token(token.generation) {
            return TargetCancelAction::Ignore;
        }
        self.closing = true;
        if self.armed {
            if self.cancel_submitted {
                TargetCancelAction::Ignore
            } else {
                self.cancel_submitted = true;
                TargetCancelAction::SubmitCancel(encode_target_recv_user_data(token))
            }
        } else {
            self.release();
            TargetCancelAction::Released
        }
    }

    pub(super) fn on_cqe(
        &mut self,
        token: TargetRecvToken,
        more: bool,
        kind: TargetCqeKind,
        policy: TargetRecvPolicy,
    ) -> TargetCqeAction {
        if !self.is_active_token(token.generation) {
            return TargetCqeAction::IgnoreStale;
        }
        if self.closing {
            self.armed = more;
            if !more {
                self.release();
                return TargetCqeAction::Released;
            }
            return TargetCqeAction::DropClosing;
        }
        if matches!(policy, TargetRecvPolicy::Defer) && matches!(kind, TargetCqeKind::Normal) {
            return TargetCqeAction::Defer;
        }

        self.armed = more;
        if matches!(policy, TargetRecvPolicy::Discard) {
            return match kind {
                TargetCqeKind::Canceled => {
                    if !more {
                        self.release();
                        TargetCqeAction::Released
                    } else {
                        self.closing = true;
                        TargetCqeAction::DropClosing
                    }
                }
                TargetCqeKind::FatalError => {
                    self.closing = true;
                    if !more {
                        self.release();
                        TargetCqeAction::Released
                    } else if !self.cancel_submitted {
                        self.cancel_submitted = true;
                        TargetCqeAction::DiscardAndCancel(encode_target_recv_user_data(token))
                    } else {
                        TargetCqeAction::DropClosing
                    }
                }
                TargetCqeKind::Normal => TargetCqeAction::DropClosing,
            };
        }

        match kind {
            TargetCqeKind::Canceled => {
                if !more {
                    self.release();
                    TargetCqeAction::Released
                } else {
                    self.closing = true;
                    TargetCqeAction::DropClosing
                }
            }
            TargetCqeKind::FatalError => {
                self.closing = true;
                if !more {
                    self.release();
                    TargetCqeAction::DeliverFatalAndReleased
                } else if !self.cancel_submitted {
                    self.cancel_submitted = true;
                    TargetCqeAction::DeliverFatalAndCancel(encode_target_recv_user_data(token))
                } else {
                    TargetCqeAction::DeliverFatalKeepWaiting
                }
            }
            TargetCqeKind::Normal => {
                if !more {
                    TargetCqeAction::DeliverAndRearm(token)
                } else {
                    TargetCqeAction::Deliver
                }
            }
        }
    }

    pub(super) fn rollback_arm(&mut self, token: TargetRecvToken) {
        if self.is_active_token(token.generation) {
            self.armed = false;
        }
    }

    pub(super) fn rollback_cancel(&mut self, token: TargetRecvToken) {
        if self.is_active_token(token.generation) {
            self.cancel_submitted = false;
        }
    }

    pub(super) fn try_rearm(&mut self, token: TargetRecvToken) -> Option<u64> {
        if self.is_active_token(token.generation) && !self.armed && !self.closing {
            self.armed = true;
            Some(encode_target_recv_user_data(token))
        } else {
            None
        }
    }

    pub(super) fn on_drop_cqe(&mut self, token_gen: u32, more: bool) {
        if self.is_active_token(token_gen) {
            self.armed = more;
        }
    }

    #[cfg(any(kani, test))]
    pub(super) fn check_invariants(&self) {
        if self.active {
            assert!(self.generation >= 1);
            assert!(self.generation <= TARGET_RECV_GEN_MASK);
        } else {
            assert!(!self.armed);
            assert!(!self.closing);
            assert!(!self.cancel_submitted);
        }
    }
}

struct TargetRecvEntry<M> {
    state: TargetRecvSlotState,
    meta: Option<M>,
}

pub(super) struct TargetRecvTable<M> {
    entries: Vec<TargetRecvEntry<M>>,
    free: Vec<u32>,
}

#[inline]
const fn next_generation(current: u32) -> u32 {
    let next = current.wrapping_add(1) & TARGET_RECV_GEN_MASK;
    if next == 0 { 1 } else { next }
}

impl<M> TargetRecvTable<M> {
    pub(super) fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Vec::with_capacity(capacity),
            free: Vec::with_capacity(capacity),
        }
    }

    pub(super) fn allocate(&mut self, meta: M) -> TargetRecvToken {
        if let Some(slot_id) = self.free.pop() {
            let entry = &mut self.entries[slot_id as usize];
            let token = entry.state.activate(slot_id);
            entry.meta = Some(meta);
            token
        } else {
            let slot_id =
                u32::try_from(self.entries.len()).expect("target UDP recv slot index fits u32");
            let mut state = TargetRecvSlotState::empty();
            let token = state.activate(slot_id);
            self.entries.push(TargetRecvEntry {
                state,
                meta: Some(meta),
            });
            token
        }
    }

    #[inline]
    pub(super) fn get_meta(&self, token: TargetRecvToken) -> Option<&M> {
        let entry = self.entries.get(token.slot_id as usize)?;
        if entry.state.is_active_token(token.generation) {
            entry.meta.as_ref()
        } else {
            None
        }
    }

    pub(super) fn request_cancel(&mut self, token: TargetRecvToken) -> TargetCancelAction {
        let Some(entry) = self.entries.get_mut(token.slot_id as usize) else {
            return TargetCancelAction::Ignore;
        };
        let action = entry.state.request_cancel(token);
        if matches!(action, TargetCancelAction::Released) {
            entry.meta = None;
            self.free.push(token.slot_id);
        }
        action
    }

    pub(super) fn on_cqe(
        &mut self,
        user_data: u64,
        more: bool,
        kind: TargetCqeKind,
        policy: TargetRecvPolicy,
    ) -> TargetCqeAction {
        let Some(token) = decode_target_recv_user_data(user_data) else {
            return TargetCqeAction::IgnoreStale;
        };
        let Some(entry) = self.entries.get_mut(token.slot_id as usize) else {
            return TargetCqeAction::IgnoreStale;
        };
        let action = entry.state.on_cqe(token, more, kind, policy);
        if matches!(
            action,
            TargetCqeAction::Released | TargetCqeAction::DeliverFatalAndReleased
        ) {
            entry.meta = None;
            self.free.push(token.slot_id);
        }
        action
    }

    pub(super) fn rollback_arm(&mut self, token: TargetRecvToken) {
        if let Some(entry) = self.entries.get_mut(token.slot_id as usize) {
            entry.state.rollback_arm(token);
        }
    }

    pub(super) fn rollback_cancel(&mut self, token: TargetRecvToken) {
        if let Some(entry) = self.entries.get_mut(token.slot_id as usize) {
            entry.state.rollback_cancel(token);
        }
    }

    pub(super) fn request_cancel_all(&mut self, out: &mut Vec<(TargetRecvToken, u64)>) {
        out.clear();
        for slot_id in 0..self.entries.len() {
            let entry = &mut self.entries[slot_id];
            if !entry.state.active {
                continue;
            }
            let token = TargetRecvToken {
                slot_id: slot_id as u32,
                generation: entry.state.generation,
            };
            match entry.state.request_cancel(token) {
                TargetCancelAction::Ignore => {}
                TargetCancelAction::SubmitCancel(cancel_ud) => out.push((token, cancel_ud)),
                TargetCancelAction::Released => {
                    entry.meta = None;
                    self.free.push(token.slot_id);
                }
            }
        }
    }

    pub(super) fn try_rearm(&mut self, token: TargetRecvToken) -> Option<u64> {
        let entry = self.entries.get_mut(token.slot_id as usize)?;
        if entry.meta.is_some() {
            entry.state.try_rearm(token)
        } else {
            None
        }
    }

    pub(super) fn on_drop_cqe(&mut self, user_data: u64, more: bool) {
        let Some(token) = decode_target_recv_user_data(user_data) else {
            return;
        };
        if let Some(entry) = self.entries.get_mut(token.slot_id as usize) {
            entry.state.on_drop_cqe(token.generation, more);
        }
    }

    pub(super) fn armed_user_datas(&self) -> impl Iterator<Item = u64> + '_ {
        self.entries.iter().enumerate().filter_map(|(id, entry)| {
            if entry.state.is_armed() {
                Some(encode_target_recv_user_data(TargetRecvToken {
                    slot_id: id as u32,
                    generation: entry.state.generation,
                }))
            } else {
                None
            }
        })
    }

    pub(super) fn any_armed(&self) -> bool {
        self.entries.iter().any(|entry| entry.state.is_armed())
    }

    #[cfg(test)]
    pub(super) fn is_active(&self, token: TargetRecvToken) -> bool {
        self.entries
            .get(token.slot_id as usize)
            .is_some_and(|entry| entry.state.is_active_token(token.generation))
    }

    #[cfg(test)]
    pub(super) fn check_invariants(&self) {
        let len = self.entries.len();
        assert!(len <= 64);
        let mut inactive_count = 0usize;
        for entry in &self.entries {
            entry.state.check_invariants();
            if entry.state.active {
                assert!(entry.meta.is_some());
            } else {
                inactive_count += 1;
                assert!(entry.meta.is_none());
            }
        }
        assert_eq!(self.free.len(), inactive_count);
        let mut seen_free = 0u64;
        for idx in 0..len {
            if idx < self.free.len() {
                let id = self.free[idx] as usize;
                assert!(id < len);
                assert!(!self.entries[id].state.active);
                let bit = 1u64 << id;
                assert_eq!(seen_free & bit, 0);
                seen_free |= bit;
            }
        }
    }
}
