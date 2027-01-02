#![forbid(unsafe_code)]

//! Wave 13 — 16-Shard 64-byte Cache-Line-Aligned `IrqRwLock` Sandbox PID Tables &
//! `Drop`-Synced Atomic-Mirrored `IrqRwLock` Container Registries.

use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

pub const SANDBOX_PID_SHARDS: usize = 16;

#[repr(align(64))]
pub(crate) struct AlignedPidShard<V>(IrqRwLock<BTreeMap<u32, V>>);

impl<V> AlignedPidShard<V> {
    pub(crate) const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
pub(crate) fn sandbox_pid_shard_index(pid: u32) -> usize {
    let mut z = (pid as u64).wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (SANDBOX_PID_SHARDS - 1)
}

#[inline]
pub fn sandbox_pid_shard_align_bytes() -> usize {
    core::mem::align_of::<AlignedPidShard<super::SandboxProcessState>>()
}

#[inline]
fn apply_len_delta(counter: &AtomicUsize, before: usize, after: usize) {
    if after > before {
        counter.fetch_add(after - before, Ordering::Release);
    } else if before > after {
        counter.fetch_sub(before - after, Ordering::Release);
    }
}

/// 16-shard 64B-aligned `IrqRwLock` PID map with `Drop`-synced `AtomicUsize` mirror.
pub(crate) struct ShardedPidMap<V> {
    shards: [AlignedPidShard<V>; SANDBOX_PID_SHARDS],
    active_entries: AtomicUsize,
    global_mirror: &'static AtomicUsize,
}

impl<V> ShardedPidMap<V> {
    pub(crate) const fn new(global_mirror: &'static AtomicUsize) -> Self {
        Self {
            shards: [
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
                AlignedPidShard::new(),
            ],
            active_entries: AtomicUsize::new(0),
            global_mirror,
        }
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn active_len(&self) -> usize {
        self.active_entries.load(Ordering::Acquire)
    }

    #[inline]
    fn record_delta(&self, before: usize, after: usize) {
        apply_len_delta(&self.active_entries, before, after);
        apply_len_delta(self.global_mirror, before, after);
    }

    #[inline]
    pub(crate) fn get_cloned(&self, pid: u32) -> Option<V>
    where
        V: Clone,
    {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.shards[sandbox_pid_shard_index(pid)]
            .0
            .read()
            .get(&pid)
            .cloned()
    }

    #[inline]
    pub(crate) fn insert(&self, pid: u32, val: V) -> Option<V> {
        let mut wg = self.shards[sandbox_pid_shard_index(pid)].0.write();
        let before = wg.len();
        let prev = wg.insert(pid, val);
        let after = wg.len();
        self.record_delta(before, after);
        prev
    }

    #[inline]
    pub(crate) fn remove(&self, pid: u32) -> Option<V> {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        let mut wg = self.shards[sandbox_pid_shard_index(pid)].0.write();
        let before = wg.len();
        let prev = wg.remove(&pid);
        let after = wg.len();
        self.record_delta(before, after);
        prev
    }

    /// Lazy compatibility proxy for callers using `.lock().get/.insert/.remove/.entry`.
    #[inline]
    pub(crate) fn lock(&self) -> ShardedPidMapGuard<'_, V> {
        ShardedPidMapGuard {
            map: self,
            read_guard: None,
            write_guard: None,
            initial_len: 0,
        }
    }
}

pub(crate) struct ShardedPidMapGuard<'a, V> {
    map: &'a ShardedPidMap<V>,
    #[allow(dead_code)]
    read_guard: Option<IrqRwReadGuard<'a, BTreeMap<u32, V>>>,
    write_guard: Option<IrqRwWriteGuard<'a, BTreeMap<u32, V>>>,
    initial_len: usize,
}

impl<'a, V> ShardedPidMapGuard<'a, V> {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn get(&mut self, pid: &u32) -> Option<&V> {
        if self.map.active_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        let rg = self.map.shards[sandbox_pid_shard_index(*pid)].0.read();
        self.read_guard = Some(rg);
        self.read_guard.as_ref()?.get(pid)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn insert(&mut self, pid: u32, val: V) -> Option<V> {
        self.map.insert(pid, val)
    }

    #[allow(dead_code)]
    #[inline]
    pub(crate) fn remove(&mut self, pid: &u32) -> Option<V> {
        self.map.remove(*pid)
    }

    #[inline]
    pub(crate) fn entry(&mut self, pid: u32) -> Entry<'_, u32, V> {
        let wg = self.map.shards[sandbox_pid_shard_index(pid)].0.write();
        self.initial_len = wg.len();
        self.write_guard = Some(wg);
        self.write_guard.as_mut().unwrap().entry(pid)
    }
}

impl<V> Drop for ShardedPidMapGuard<'_, V> {
    fn drop(&mut self) {
        if let Some(wg) = self.write_guard.take() {
            let after = wg.len();
            self.map.record_delta(self.initial_len, after);
            drop(wg);
        }
    }
}

/// `IrqRwLock<BTreeMap<K, V>>` with `Drop`-synced `AtomicUsize` count mirror.
pub(crate) struct TrackedRwMap<K, V> {
    inner: IrqRwLock<BTreeMap<K, V>>,
    active_entries: AtomicUsize,
    global_mirror: &'static AtomicUsize,
}

impl<K: Ord, V> TrackedRwMap<K, V> {
    pub(crate) const fn new(global_mirror: &'static AtomicUsize) -> Self {
        Self {
            inner: IrqRwLock::new(BTreeMap::new()),
            active_entries: AtomicUsize::new(0),
            global_mirror,
        }
    }

    #[inline]
    pub(crate) fn get_cloned(&self, key: &K) -> Option<V>
    where
        V: Clone,
    {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.inner.read().get(key).cloned()
    }

    #[inline]
    pub(crate) fn lock(&self) -> TrackedRwMapGuard<'_, K, V> {
        let wg = self.inner.write();
        let initial_len = wg.len();
        TrackedRwMapGuard {
            map: self,
            guard: Some(wg),
            initial_len,
        }
    }
}

pub(crate) struct TrackedRwMapGuard<'a, K: Ord, V> {
    map: &'a TrackedRwMap<K, V>,
    guard: Option<IrqRwWriteGuard<'a, BTreeMap<K, V>>>,
    initial_len: usize,
}

impl<K: Ord, V> TrackedRwMapGuard<'_, K, V> {
    #[inline]
    pub(crate) fn insert(&mut self, key: K, val: V) -> Option<V> {
        self.guard.as_mut().unwrap().insert(key, val)
    }
}

impl<K: Ord, V> Drop for TrackedRwMapGuard<'_, K, V> {
    fn drop(&mut self) {
        if let Some(wg) = self.guard.take() {
            let after = wg.len();
            apply_len_delta(&self.map.active_entries, self.initial_len, after);
            apply_len_delta(self.map.global_mirror, self.initial_len, after);
            drop(wg);
        }
    }
}

/// `IrqRwLock<BTreeSet<K>>` with `Drop`-synced `AtomicUsize` count mirror and 0-lock empty `.contains()`.
pub(crate) struct TrackedRwSet<K> {
    inner: IrqRwLock<BTreeSet<K>>,
    active_entries: AtomicUsize,
}

impl<K: Ord> TrackedRwSet<K> {
    pub(crate) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(BTreeSet::new()),
            active_entries: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn contains(&self, key: &K) -> bool {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return false;
        }
        self.inner.read().contains(key)
    }

    #[inline]
    pub(crate) fn insert(&self, key: K) -> bool {
        let mut wg = self.inner.write();
        let inserted = wg.insert(key);
        if inserted {
            self.active_entries.fetch_add(1, Ordering::Release);
        }
        inserted
    }

    #[inline]
    pub(crate) fn remove(&self, key: &K) -> bool {
        if self.active_entries.load(Ordering::Acquire) == 0 {
            return false;
        }
        let mut wg = self.inner.write();
        let removed = wg.remove(key);
        if removed {
            self.active_entries.fetch_sub(1, Ordering::Release);
        }
        removed
    }

    #[inline]
    pub(crate) fn read(&self) -> &Self {
        self
    }

    #[inline]
    pub(crate) fn lock(&self) -> TrackedRwSetProxy<'_, K> {
        TrackedRwSetProxy { set: self }
    }
}

pub(crate) struct TrackedRwSetProxy<'a, K: Ord> {
    set: &'a TrackedRwSet<K>,
}

impl<K: Ord> TrackedRwSetProxy<'_, K> {
    #[allow(dead_code)]
    #[inline]
    pub(crate) fn contains(&self, key: &K) -> bool {
        self.set.contains(key)
    }

    #[inline]
    pub(crate) fn insert(&mut self, key: K) -> bool {
        self.set.insert(key)
    }

    #[inline]
    pub(crate) fn remove(&mut self, key: &K) -> bool {
        self.set.remove(key)
    }
}
