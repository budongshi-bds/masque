//! Process-wide concurrent tunnel quota enforcement per authenticated account.
//!
//! Counts are keyed by stable account identity rather than reloadable
//! credential objects, so `SIGHUP` reloads never reset active tunnel accounting
//! for unrevoked accounts.

use std::collections::HashMap;
use std::hash::BuildHasher;

use super::rules::{quota_admit_step, quota_release_step};
use crate::AdmissionHash;
use crate::shared_sync::{Arc, Mutex, MutexGuard};

pub(crate) const ACCOUNT_BUCKETS: usize = 16;

/// Stable account identity across listeners, protocols, and `SIGHUP` reloads.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AccountKey {
    Basic {
        listener_index: usize,
        username: String,
    },
    SharedBasic {
        account_id: String,
    },
    ClientCert {
        spki: Vec<u8>,
    },
}

#[repr(align(64))]
#[derive(Default)]
struct QuotaBucket(Mutex<HashMap<AccountKey, usize>>);

struct Inner {
    bucket_hash: AdmissionHash,
    counts: [QuotaBucket; ACCOUNT_BUCKETS],
}

impl Inner {
    fn bucket(&self, key: &AccountKey) -> usize {
        self.bucket_hash.hash_one(key) as usize % ACCOUNT_BUCKETS
    }

    fn lock_bucket(&self, index: usize) -> MutexGuard<'_, HashMap<AccountKey, usize>> {
        self.counts[index].0.lock().expect("account quota poisoned")
    }
}

/// Process-wide concurrent tunnel limiter shared by HTTP/2 and HTTP/3.
#[derive(Clone)]
pub(crate) struct AccountTunnelLimiter {
    inner: Arc<Inner>,
}

impl Default for AccountTunnelLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl AccountTunnelLimiter {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                bucket_hash: AdmissionHash::new(),
                counts: std::array::from_fn(|_| QuotaBucket::default()),
            }),
        }
    }

    /// Track an active tunnel for `key`, rejecting if `max_tunnels` is already
    /// reached. Unlimited accounts (`max_tunnels == None`) are still tracked so
    /// a `SIGHUP` reload adding a cap sees existing live tunnels.
    pub(crate) fn try_acquire(
        &self,
        key: AccountKey,
        max_tunnels: Option<usize>,
    ) -> Option<AccountTunnelGuard> {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(&key));
        let current = counts.get(&key).copied().unwrap_or(0);
        let (admitted, next) = quota_admit_step(current, max_tunnels);
        if !admitted {
            return None;
        }
        counts.insert(key.clone(), next);
        Some(AccountTunnelGuard {
            key,
            inner: Arc::clone(&self.inner),
        })
    }

    #[cfg(test)]
    pub(crate) fn active_count(&self, key: &AccountKey) -> usize {
        self.inner
            .lock_bucket(self.inner.bucket(key))
            .get(key)
            .copied()
            .unwrap_or(0)
    }
}

/// RAII guard holding one concurrent tunnel slot for an authenticated account.
pub(crate) struct AccountTunnelGuard {
    key: AccountKey,
    inner: Arc<Inner>,
}

impl Drop for AccountTunnelGuard {
    fn drop(&mut self) {
        let mut counts = self.inner.lock_bucket(self.inner.bucket(&self.key));
        let Some(count) = counts.get_mut(&self.key) else {
            debug_assert!(false, "live account tunnel guard has no counter");
            return;
        };
        let next = quota_release_step(*count);
        if next == 0 {
            counts.remove(&self.key);
        } else {
            *count = next;
        }
    }
}
