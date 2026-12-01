//! Shared checked addition for atomic reservation loops.

pub(super) fn reserve(current: usize, amount: usize, limit: usize) -> Option<usize> {
    current.checked_add(amount).filter(|&next| next <= limit)
}
