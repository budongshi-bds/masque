//! Atomic fields of the single-writer, multi-reader success cache.

use super::atomics::{AtomicU64, Ordering, fence};

pub(super) struct Snapshot<const WORDS: usize> {
    seq: AtomicU64,
    expiry: AtomicU64,
    digest: [AtomicU64; WORDS],
}

pub(super) enum Read<const WORDS: usize> {
    Empty,
    Contended,
    Ready(u64, [u64; WORDS]),
}

impl<const WORDS: usize> Snapshot<WORDS> {
    pub(super) fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            expiry: AtomicU64::new(0),
            digest: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Caller holds the writer mutex. None changes only the expiry (test path).
    pub(super) fn publish(&self, expiry: u64, digest: Option<[u64; WORDS]>) {
        let seq = self.seq.load(Ordering::Relaxed);
        if seq == u64::MAX {
            return;
        }
        self.seq.store(seq + 1, Ordering::Relaxed);
        // If a reader observes any new field, this release fence synchronizes
        // with its acquire fence. Its final sequence load must see the odd
        // marker or a later generation. Writers never reuse a sequence value.
        fence(Ordering::Release);
        self.expiry.store(expiry, Ordering::Relaxed);
        if let Some(words) = digest {
            for (slot, word) in self.digest.iter().zip(words) {
                slot.store(word, Ordering::Relaxed);
            }
        }
        if let Some(even) = seq.checked_add(2) {
            self.seq.store(even, Ordering::Release);
        }
    }

    pub(super) fn read(&self) -> Read<WORDS> {
        let start = self.seq.load(Ordering::Acquire);
        if start == 0 {
            return Read::Empty;
        }
        if start & 1 != 0 {
            return Read::Contended;
        }
        let expiry = self.expiry.load(Ordering::Relaxed);
        let words = std::array::from_fn(|i| self.digest[i].load(Ordering::Relaxed));
        fence(Ordering::Acquire);
        if self.seq.load(Ordering::Relaxed) == start {
            Read::Ready(expiry, words)
        } else {
            Read::Contended
        }
    }
}
