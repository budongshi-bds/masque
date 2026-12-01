//! Two-key position-map contract for the bounded TimerQueue harness.
//! Each key is mapped independently. The production FxHashMap is exercised
//! by the indexed-heap versus linear-oracle test.
use std::marker::PhantomData;
pub(crate) type FxHashSet<T> = std::collections::HashSet<T>;

#[derive(Default)]
pub(crate) struct FxHashMap<K, V> {
    slots: [Option<V>; 2],
    key: PhantomData<K>,
}

impl<V> FxHashMap<u64, V> {
    pub(crate) fn get(&self, key: &u64) -> Option<&V> {
        self.slots[*key as usize].as_ref()
    }

    pub(crate) fn get_mut(&mut self, key: &u64) -> Option<&mut V> {
        self.slots[*key as usize].as_mut()
    }

    pub(crate) fn insert(&mut self, key: u64, value: V) -> Option<V> {
        self.slots[key as usize].replace(value)
    }

    pub(crate) fn remove(&mut self, key: &u64) -> Option<V> {
        self.slots[*key as usize].take()
    }
}
