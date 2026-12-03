//! Lock-free Dekker sleep/wake coordination between producer threads and the
//! `io_uring` shard thread.

use super::atomics::{AtomicBool, Ordering, fence};

pub(super) struct WakeState {
    sleeping: AtomicBool,
}

impl WakeState {
    pub(super) fn new() -> Self {
        Self {
            sleeping: AtomicBool::new(false),
        }
    }

    /// Arm the sleeping bit before the shard re-checks cross-thread queues.
    #[inline]
    pub(super) fn enter_sleep(&self) {
        self.sleeping.store(true, Ordering::SeqCst);
        // Pair with producers' `fence(Ordering::SeqCst)` so non-`SeqCst`
        // channel loads after `enter_sleep` cannot be reordered before the store.
        fence(Ordering::SeqCst);
    }

    /// Clear the sleeping bit after waking or aborting sleep before wait.
    #[inline]
    pub(super) fn leave_sleep(&self) {
        self.sleeping.store(false, Ordering::Relaxed);
    }

    /// Consume the sleeping flag if a wakeup notification is needed.
    #[inline]
    pub(super) fn should_notify(&self) -> bool {
        fence(Ordering::SeqCst);
        self.sleeping.load(Ordering::Relaxed) && self.sleeping.swap(false, Ordering::AcqRel)
    }

    /// Unconditionally mark the shard awake for shutdown or cancellation.
    #[inline]
    pub(super) fn mark_awake(&self) {
        self.sleeping.store(false, Ordering::SeqCst);
    }
}
