#![forbid(unsafe_code)]

//! Wave 15 Track 7: Lock-Free Empty Dynamic Mount Wrappers & 16-Shard 64B-Aligned
//! `IrqRwLock` VFS Metadata Overrides / `SCM_RIGHTS` Queues.
//!
//! - `SyncedMountOption<T>` / `SyncedMountVec<T>`: `IrqRwLock`-backed mount tables
//!   with a `Drop`-synced `AtomicBool` so empty lookup/stat/open fast-paths take **0 locks**.
//! - `ShardedPathOverrideMap<V>`: `16` shards of `#[repr(align(64))] IrqRwLock<BTreeMap<String, V>>`
//!   with per-shard and global `AtomicUsize` counters updated accurately on every mutation.
//! - `ShardedScmRightsTable`: `16` shards of `#[repr(align(64))] IrqRwLock<BTreeMap<u32, VecDeque<...>>>`
//!   with global `active_bundles` / `active_queues` and per-shard `count` atomics so `recvmsg`
//!   skips locking in **0 lock acquisitions** globally when empty or for any empty shard.

use super::OpenFile;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

pub const VFS_OVERRIDE_SHARDS: usize = 16;

#[inline]
fn splitmix64(mut h: u64) -> u64 {
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^= h >> 31;
    h
}

#[inline]
pub fn vfs_override_path_shard_index(canonical_path: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in canonical_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    (splitmix64(h) as usize) & (VFS_OVERRIDE_SHARDS - 1)
}

#[inline]
pub fn vfs_scm_rights_shard_index(sid: rxnu_net::SocketId) -> usize {
    (splitmix64(sid as u64) as usize) & (VFS_OVERRIDE_SHARDS - 1)
}

#[repr(align(64))]
pub(super) struct AlignedRwShard<T> {
    lock: IrqRwLock<T>,
    count: AtomicUsize,
}

impl<T> AlignedRwShard<T> {
    #[inline]
    const fn new(val: T) -> Self {
        Self {
            lock: IrqRwLock::new(val),
            count: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> IrqRwWriteGuard<'_, T> {
        self.lock.write()
    }

    #[inline]
    fn count_lockfree(&self) -> usize {
        self.count.load(Ordering::Acquire)
    }

    #[inline]
    fn inc_count(&self, n: usize) {
        if n != 0 {
            self.count.fetch_add(n, Ordering::Release);
        }
    }

    #[inline]
    fn dec_count(&self, n: usize) {
        if n != 0 {
            self.count.fetch_sub(n, Ordering::Release);
        }
    }
}

/// Alignment (in bytes) of a single `ShardedPathOverrideMap` shard (guaranteed `>= 64`).
pub const fn vfs_override_shard_align() -> usize {
    core::mem::align_of::<AlignedRwShard<BTreeMap<String, u32>>>()
}

/// Alignment (in bytes) of a single `ShardedScmRightsTable` shard (guaranteed `>= 64`).
pub const fn scm_rights_shard_align() -> usize {
    core::mem::align_of::<AlignedRwShard<ScmRightsBucket>>()
}

// ---------------------------------------------------------------------------
// SyncedMountOption<T>
// ---------------------------------------------------------------------------

/// `IrqRwLock<Option<T>>` with a `Drop`-synced `AtomicBool` presence flag.
pub(super) struct SyncedMountOption<T> {
    inner: IrqRwLock<Option<T>>,
    has_any: AtomicBool,
}

pub(super) struct SyncedMountOptionWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, Option<T>>,
    has_any: &'a AtomicBool,
}

impl<T> Deref for SyncedMountOptionWriteGuard<'_, T> {
    type Target = Option<T>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for SyncedMountOptionWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for SyncedMountOptionWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Struct field `guard` is dropped AFTER `Drop::drop`, so `has_any` is
        // updated strictly before the `IrqRwWriteGuard` releases the lock.
        self.has_any.store(self.guard.is_some(), Ordering::Release);
    }
}

impl<T> SyncedMountOption<T> {
    #[inline]
    pub(super) const fn new_none() -> Self {
        Self {
            inner: IrqRwLock::new(None),
            has_any: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(super) fn has_any_lockfree(&self) -> bool {
        self.has_any.load(Ordering::Acquire)
    }

    #[inline]
    #[allow(dead_code)]
    pub(super) fn is_empty_lockfree(&self) -> bool {
        !self.has_any_lockfree()
    }

    #[inline]
    pub(super) fn read(&self) -> IrqRwReadGuard<'_, Option<T>> {
        self.inner.read()
    }

    #[inline]
    pub(super) fn write(&self) -> SyncedMountOptionWriteGuard<'_, T> {
        SyncedMountOptionWriteGuard {
            guard: self.inner.write(),
            has_any: &self.has_any,
        }
    }

    #[inline]
    pub(super) fn lock(&self) -> SyncedMountOptionWriteGuard<'_, T> {
        self.write()
    }
}

// ---------------------------------------------------------------------------
// SyncedMountVec<T>
// ---------------------------------------------------------------------------

/// `IrqRwLock<Vec<T>>` with a `Drop`-synced `AtomicBool` presence flag.
pub(crate) struct SyncedMountVec<T> {
    inner: IrqRwLock<Vec<T>>,
    has_any: AtomicBool,
}

pub(crate) struct SyncedMountVecWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, Vec<T>>,
    has_any: &'a AtomicBool,
}

impl<T> Deref for SyncedMountVecWriteGuard<'_, T> {
    type Target = Vec<T>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> DerefMut for SyncedMountVecWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for SyncedMountVecWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        // Updated strictly before `guard` drops and releases the write lock.
        self.has_any.store(!self.guard.is_empty(), Ordering::Release);
    }
}

impl<T> SyncedMountVec<T> {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            has_any: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(crate) fn has_any_lockfree(&self) -> bool {
        self.has_any.load(Ordering::Acquire)
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn is_empty_lockfree(&self) -> bool {
        !self.has_any_lockfree()
    }

    #[inline]
    pub(crate) fn read(&self) -> IrqRwReadGuard<'_, Vec<T>> {
        self.inner.read()
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn write(&self) -> SyncedMountVecWriteGuard<'_, T> {
        SyncedMountVecWriteGuard {
            guard: self.inner.write(),
            has_any: &self.has_any,
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> SyncedMountVecWriteGuard<'_, T> {
        self.write()
    }
}

// ---------------------------------------------------------------------------
// ShardedPathOverrideMap<V>
// ---------------------------------------------------------------------------

/// Lightweight value wrapper matching `Option<&V>::copied()` for untouched sibling callers.
pub(crate) struct CopiedOpt<V: Copy>(Option<V>);

impl<V: Copy> CopiedOpt<V> {
    #[inline]
    pub(crate) fn copied(self) -> Option<V> {
        self.0
    }

    #[inline]
    #[allow(dead_code)]
    pub(crate) fn unwrap_or(self, default: V) -> V {
        self.0.unwrap_or(default)
    }
}

/// Read-only view returned by `ShardedPathOverrideMap::read()`.
pub(crate) struct ShardedPathOverrideReadView<'a, V: Copy> {
    map: &'a ShardedPathOverrideMap<V>,
}

impl<V: Copy> ShardedPathOverrideReadView<'_, V> {
    #[inline]
    pub(crate) fn get(&self, key: &str) -> CopiedOpt<V> {
        CopiedOpt(self.map.get(key))
    }
}

/// 16-shard 64B-aligned `IrqRwLock<BTreeMap<String, V>>` with an `AtomicUsize`
/// active-entry counter for zero-lock empty fast-paths.
pub(crate) struct ShardedPathOverrideMap<V: Copy> {
    shards: [AlignedRwShard<BTreeMap<String, V>>; VFS_OVERRIDE_SHARDS],
    active_count: AtomicUsize,
}

impl<V: Copy> ShardedPathOverrideMap<V> {
    pub(super) const fn new() -> Self {
        Self {
            shards: [
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
            ],
            active_count: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn is_empty_lockfree(&self) -> bool {
        self.active_count.load(Ordering::Acquire) == 0
    }

    #[inline]
    pub(crate) fn active_count(&self) -> usize {
        self.active_count.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn shard_count(&self, idx: usize) -> usize {
        self.shards[idx & (VFS_OVERRIDE_SHARDS - 1)].count_lockfree()
    }

    #[inline]
    pub(crate) fn get(&self, key: &str) -> Option<V> {
        if self.is_empty_lockfree() {
            return None;
        }
        let idx = vfs_override_path_shard_index(key);
        if self.shards[idx].count_lockfree() == 0 {
            return None;
        }
        self.shards[idx].read().get(key).copied()
    }

    #[inline]
    pub(crate) fn read(&self) -> ShardedPathOverrideReadView<'_, V> {
        ShardedPathOverrideReadView { map: self }
    }

    pub(crate) fn insert(&self, key: String, val: V) -> Option<V> {
        let idx = vfs_override_path_shard_index(&key);
        let mut g = self.shards[idx].write();
        let prev = g.insert(key, val);
        if prev.is_none() {
            self.shards[idx].inc_count(1);
            self.active_count.fetch_add(1, Ordering::Release);
        }
        prev
    }

    pub(crate) fn remove(&self, key: &str) -> Option<V> {
        if self.is_empty_lockfree() {
            return None;
        }
        let idx = vfs_override_path_shard_index(key);
        if self.shards[idx].count_lockfree() == 0 {
            return None;
        }
        let mut g = self.shards[idx].write();
        let prev = g.remove(key);
        if prev.is_some() {
            self.shards[idx].dec_count(1);
            self.active_count.fetch_sub(1, Ordering::Release);
        }
        prev
    }

    /// Performs an atomic single-shard read-modify-write for `key`.
    pub(crate) fn update<F: FnOnce(Option<V>) -> Option<V>>(&self, key: String, f: F) -> Option<V> {
        let idx = vfs_override_path_shard_index(&key);
        let mut g = self.shards[idx].write();
        let cur = g.get(&key).copied();
        let next = f(cur);
        match (cur, next) {
            (None, Some(v)) => {
                g.insert(key, v);
                self.shards[idx].inc_count(1);
                self.active_count.fetch_add(1, Ordering::Release);
            }
            (Some(_), Some(v)) => {
                g.insert(key, v);
            }
            (Some(_), None) => {
                g.remove(&key);
                self.shards[idx].dec_count(1);
                self.active_count.fetch_sub(1, Ordering::Release);
            }
            (None, None) => {}
        }
        next
    }

    pub(crate) fn retain<F: FnMut(&String, &mut V) -> bool>(&self, mut f: F) {
        if self.is_empty_lockfree() {
            return;
        }
        let mut removed = 0usize;
        for shard in &self.shards {
            if shard.count_lockfree() == 0 {
                continue;
            }
            let mut g = shard.write();
            if g.is_empty() {
                continue;
            }
            let before = g.len();
            g.retain(&mut f);
            let delta = before - g.len();
            if delta != 0 {
                shard.dec_count(delta);
                removed += delta;
            }
        }
        if removed != 0 {
            self.active_count.fetch_sub(removed, Ordering::Release);
        }
    }

    #[allow(dead_code)]
    pub(crate) fn clear(&self) {
        if self.is_empty_lockfree() {
            return;
        }
        let mut removed = 0usize;
        for shard in &self.shards {
            if shard.count_lockfree() == 0 {
                continue;
            }
            let mut g = shard.write();
            let delta = g.len();
            g.clear();
            if delta != 0 {
                shard.dec_count(delta);
                removed += delta;
            }
        }
        if removed != 0 {
            self.active_count.fetch_sub(removed, Ordering::Release);
        }
    }

    /// Copies the value at `src_key` (if present) to `dst_key`.
    pub(crate) fn copy_entry(&self, src_key: &str, dst_key: String) {
        if let Some(val) = self.get(src_key) {
            self.insert(dst_key, val);
        }
    }

    /// Relocates `old_norm` and any descendants under `old_norm/` to `new_norm`,
    /// overwriting any pre-existing entries at `new_norm` or `new_norm/`.
    pub(crate) fn relocate_prefix(&self, old_norm: &str, new_norm: &str) {
        if self.is_empty_lockfree() || old_norm == new_norm {
            return;
        }
        let old_prefix = format!("{}/", old_norm);
        let dst_prefix = format!("{}/", new_norm);
        let mut moved: Vec<(String, V)> = Vec::new();
        let mut removed = 0usize;

        for shard in &self.shards {
            if shard.count_lockfree() == 0 {
                continue;
            }
            let mut g = shard.write();
            if g.is_empty() {
                continue;
            }
            let before = g.len();
            let old_keys: Vec<String> = g
                .keys()
                .filter(|k| k.as_str() == old_norm || k.starts_with(&old_prefix))
                .cloned()
                .collect();
            for k in old_keys {
                if let Some(val) = g.remove(&k) {
                    let dst_k = if k == old_norm {
                        String::from(new_norm)
                    } else {
                        format!("{}{}", new_norm, &k[old_norm.len()..])
                    };
                    moved.push((dst_k, val));
                }
            }
            g.retain(|k, _| k.as_str() != new_norm && !k.starts_with(&dst_prefix));
            let delta = before - g.len();
            if delta != 0 {
                shard.dec_count(delta);
                removed += delta;
            }
        }
        if removed != 0 {
            self.active_count.fetch_sub(removed, Ordering::Release);
        }
        for (dst_k, val) in moved {
            self.insert(dst_k, val);
        }
    }
}

// ---------------------------------------------------------------------------
// ShardedScmRightsTable
// ---------------------------------------------------------------------------

type ScmRightsBucket = BTreeMap<rxnu_net::SocketId, VecDeque<Vec<Arc<OpenFile>>>>;

/// 16-shard 64B-aligned `IrqRwLock` table backing `SCM_RIGHTS` FD passing queues,
/// with global `active_bundles` / `active_queues` and per-shard bundle counters so
/// `recvmsg` skips locking in **0 lock acquisitions** globally when empty or on any empty shard.
pub(super) struct ShardedScmRightsTable {
    shards: [AlignedRwShard<ScmRightsBucket>; VFS_OVERRIDE_SHARDS],
    active_queues: AtomicUsize,
    active_bundles: AtomicUsize,
}

impl ShardedScmRightsTable {
    pub(super) const fn new() -> Self {
        Self {
            shards: [
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
                AlignedRwShard::new(BTreeMap::new()),
            ],
            active_queues: AtomicUsize::new(0),
            active_bundles: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(super) fn has_any_lockfree(&self) -> bool {
        self.active_bundles.load(Ordering::Acquire) != 0
    }

    #[inline]
    pub(super) fn active_queues(&self) -> usize {
        self.active_queues.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn active_bundles(&self) -> usize {
        self.active_bundles.load(Ordering::Acquire)
    }

    #[inline]
    pub(super) fn shard_bundles(&self, idx: usize) -> usize {
        self.shards[idx & (VFS_OVERRIDE_SHARDS - 1)].count_lockfree()
    }

    #[inline]
    pub(super) fn peek_has_bundle(&self, sid: rxnu_net::SocketId) -> bool {
        if !self.has_any_lockfree() {
            return false;
        }
        let idx = vfs_scm_rights_shard_index(sid);
        if self.shards[idx].count_lockfree() == 0 {
            return false;
        }
        self.shards[idx]
            .read()
            .get(&sid)
            .is_some_and(|q| !q.is_empty())
    }

    pub(super) fn push(&self, peer_sid: rxnu_net::SocketId, files: Vec<Arc<OpenFile>>) {
        if files.is_empty() {
            return;
        }
        let idx = vfs_scm_rights_shard_index(peer_sid);
        let mut g = self.shards[idx].write();
        let inserted_new = if let Some(q) = g.get_mut(&peer_sid) {
            q.push_back(files);
            false
        } else {
            let mut q = VecDeque::new();
            q.push_back(files);
            g.insert(peer_sid, q);
            true
        };
        self.shards[idx].inc_count(1);
        self.active_bundles.fetch_add(1, Ordering::Release);
        if inserted_new {
            self.active_queues.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn pop_back(&self, peer_sid: rxnu_net::SocketId) {
        if !self.has_any_lockfree() {
            return;
        }
        let idx = vfs_scm_rights_shard_index(peer_sid);
        if self.shards[idx].count_lockfree() == 0 {
            return;
        }
        let mut g = self.shards[idx].write();
        let (popped, emptied) = if let Some(q) = g.get_mut(&peer_sid) {
            let p = q.pop_back().is_some();
            (p, q.is_empty())
        } else {
            return;
        };
        if popped {
            self.shards[idx].dec_count(1);
            self.active_bundles.fetch_sub(1, Ordering::Release);
        }
        if emptied {
            g.remove(&peer_sid);
            self.active_queues.fetch_sub(1, Ordering::Release);
        }
    }

    pub(super) fn pop_front(&self, sid: rxnu_net::SocketId) -> Option<Vec<Arc<OpenFile>>> {
        if !self.has_any_lockfree() {
            return None;
        }
        let idx = vfs_scm_rights_shard_index(sid);
        if self.shards[idx].count_lockfree() == 0 {
            return None;
        }
        let mut g = self.shards[idx].write();
        let (res, emptied) = if let Some(q) = g.get_mut(&sid) {
            let r = q.pop_front();
            (r, q.is_empty())
        } else {
            return None;
        };
        if res.is_some() {
            self.shards[idx].dec_count(1);
            self.active_bundles.fetch_sub(1, Ordering::Release);
        }
        if emptied {
            g.remove(&sid);
            self.active_queues.fetch_sub(1, Ordering::Release);
        }
        res
    }

    /// Removes and drops all pending `SCM_RIGHTS` bundles queued for `sid` (socket-close cleanup).
    pub(super) fn remove_socket(&self, sid: rxnu_net::SocketId) -> usize {
        if !self.has_any_lockfree() {
            return 0;
        }
        let idx = vfs_scm_rights_shard_index(sid);
        if self.shards[idx].count_lockfree() == 0 {
            return 0;
        }
        let mut g = self.shards[idx].write();
        let Some(q) = g.remove(&sid) else {
            return 0;
        };
        let drained = q.len();
        if drained != 0 {
            self.shards[idx].dec_count(drained);
            self.active_bundles.fetch_sub(drained, Ordering::Release);
        }
        self.active_queues.fetch_sub(1, Ordering::Release);
        drained
    }
}

impl super::RamFs {
    /// Lock-free telemetry snapshot: `(has_fat32, has_apfs_data_rw, has_apfs_dyn, has_hfs_dyn)`.
    pub fn dynamic_mount_presence_lockfree(&self) -> (bool, bool, bool, bool) {
        (
            self.fat32_mounts.has_any_lockfree(),
            self.apfs_data_rw.has_any_lockfree(),
            self.apfs_dynamic_mounts.has_any_lockfree(),
            self.hfs_dynamic_mounts.has_any_lockfree(),
        )
    }

    /// Lock-free active entry counts: `(mtime, bsd_flags, owner, dir_mode)`.
    pub fn path_override_active_counts(&self) -> (usize, usize, usize, usize) {
        (
            self.mtime_overrides.active_count(),
            self.bsd_flags.active_count(),
            self.owner_overrides.active_count(),
            self.dir_mode_overrides.active_count(),
        )
    }

    /// Lock-free count of sockets with pending `SCM_RIGHTS` FD queues.
    pub fn scm_rights_active_queues(&self) -> usize {
        self.scm_rights_queues.active_queues()
    }

    /// Lock-free count of pending `SCM_RIGHTS` FD bundles across all 16 shards.
    pub fn scm_rights_active_bundles(&self) -> usize {
        self.scm_rights_queues.active_bundles()
    }

    /// Lock-free count of pending `SCM_RIGHTS` FD bundles in shard `idx`.
    pub fn scm_rights_shard_bundles(&self, idx: usize) -> usize {
        self.scm_rights_queues.shard_bundles(idx)
    }

    /// Lock-free / shared-read check for whether `sid` has a pending `SCM_RIGHTS` bundle.
    pub fn peek_scm_rights(&self, sid: rxnu_net::SocketId) -> bool {
        self.scm_rights_queues.peek_has_bundle(sid)
    }

    /// Drops all pending `SCM_RIGHTS` bundles queued for `sid` (0 locks when empty/other shard).
    pub fn clear_scm_rights_for_socket(&self, sid: rxnu_net::SocketId) -> usize {
        self.scm_rights_queues.remove_socket(sid)
    }

    /// Lock-free per-shard count for `bsd_flags` overrides.
    pub fn bsd_flags_shard_count(&self, idx: usize) -> usize {
        self.bsd_flags.shard_count(idx)
    }

    /// Concurrent shared-read lookup for `bsd_flags` (0 locks when empty/other shard).
    pub fn get_bsd_flags_override(&self, path: &str) -> Option<u32> {
        self.bsd_flags.get(path)
    }

    /// Inserts or updates a `bsd_flags` override for `path`.
    pub fn set_bsd_flags_override(&self, path: String, flags: u32) -> Option<u32> {
        self.bsd_flags.insert(path, flags)
    }

    /// Removes a `bsd_flags` override for `path` (0 locks when empty/other shard).
    pub fn remove_bsd_flags_override(&self, path: &str) -> Option<u32> {
        self.bsd_flags.remove(path)
    }
}
