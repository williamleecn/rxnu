#![forbid(unsafe_code)]

//! Phase LX (`M296`) — Safe-Rust Darwin 25 `volfs` (`/.vol/<fsid>/<ino>[/<rel>...]`) Path
//! Resolution & `fcntl` `F_PREALLOCATE(42)` / `F_PUNCHHOLE(99)` / `F_TRIM_ACTIVE_FILE(100)`
//! Sparse Block Engine for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

#[path = "vfs_volfs_punchhole_p64.rs"]
mod vfs_volfs_punchhole_p64;
pub use vfs_volfs_punchhole_p64::*;

use crate::vfs::xattr_firmlink::DATA_VOLUME_MOUNT_POINT;
use crate::vfs::{RamFs, normalize_vfs_path};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub const F_PREALLOCATE_DARWIN: i32 = 42;
pub const F_PUNCHHOLE_DARWIN: i32 = 99;
pub const F_TRIM_ACTIVE_FILE_DARWIN: i32 = 100;

pub const F_ALLOCATECONTIG: u32 = 0x0000_0002;
pub const F_ALLOCATEALL: u32 = 0x0000_0004;
pub const F_ALLOCATEPERSIST: u32 = 0x0000_0008;

pub const F_PEOFPOSMODE: i32 = 3;
pub const F_VOLPOSMODE: i32 = 4;

pub const DARWIN_SPARSE_BLOCK_SIZE: u64 = 4096;
pub const FSTORE_WIRE_SIZE: usize = 32;
pub const FPUNCHHOLE_WIRE_SIZE: usize = 24;
pub const FTRIMACTIVEFILE_WIRE_SIZE: usize = 16;
pub const DATA_VOLUME_FSID0: u64 = 0x0100_0010;
pub const VOLFS_SPARSE_SHARDS: usize = 16;

static LIVE_VOLFS_COUNT: AtomicUsize = AtomicUsize::new(0);
static LIVE_VOLFS_RAMFS: IrqRwLock<Vec<Weak<RamFs>>> = IrqRwLock::new(Vec::new());

#[repr(align(64))]
pub struct AlignedVolfsPreallocShard(IrqRwLock<BTreeMap<String, u64>>);

impl AlignedVolfsPreallocShard {
    pub const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
pub struct AlignedVolfsHolesShard(IrqRwLock<BTreeMap<String, Vec<(u64, u64)>>>);

impl AlignedVolfsHolesShard {
    pub const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn volfs_path_shard(path: &str) -> usize {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ((h ^ (h >> 32)) as usize) & (VOLFS_SPARSE_SHARDS - 1)
}

pub(crate) fn register_volfs_ramfs(vfs: &Arc<RamFs>) {
    let mut g = LIVE_VOLFS_RAMFS.write();
    g.retain(|w| w.strong_count() > 0);
    if g.len() >= 128 {
        let drop_cnt = g.len() - 64;
        g.drain(0..drop_cnt);
    }
    g.push(Arc::downgrade(vfs));
    LIVE_VOLFS_COUNT.store(g.len(), Ordering::Release);
}

pub(crate) fn try_resolve_volfs_global(path: &str) -> Option<String> {
    let (fsid, ino, _rest) = parse_volfs_components(path)?;
    if LIVE_VOLFS_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    let (instances, has_dead): (Vec<Arc<RamFs>>, bool) = {
        let g = LIVE_VOLFS_RAMFS.read();
        let mut dead = false;
        let mut live = Vec::with_capacity(g.len());
        for w in g.iter().rev() {
            if let Some(arc) = w.upgrade() {
                live.push(arc);
            } else {
                dead = true;
            }
        }
        (live, dead)
    };
    if has_dead {
        let mut g = LIVE_VOLFS_RAMFS.write();
        g.retain(|w| w.strong_count() > 0);
        LIVE_VOLFS_COUNT.store(g.len(), Ordering::Release);
    }
    if ino == 2 && (fsid == DATA_VOLUME_FSID0 || (fsid & 0xFFFF_FFFF) == DATA_VOLUME_FSID0) {
        for vfs in &instances {
            if vfs.has_data_volume_firmlinks() {
                if let Some(res) = vfs.try_resolve_volfs_path(path) {
                    if vfs.stat_path_ex(&res, false).is_ok() {
                        return Some(res);
                    }
                }
            }
        }
        for vfs in &instances {
            if vfs.has_data_volume_firmlinks() {
                if let Some(res) = vfs.try_resolve_volfs_path(path) {
                    return Some(res);
                }
            }
        }
    }
    for vfs in &instances {
        if let Some(res) = vfs.try_resolve_volfs_path(path) {
            if vfs.stat_path_ex(&res, false).is_ok() {
                return Some(res);
            }
        }
    }
    for vfs in &instances {
        if let Some(res) = vfs.try_resolve_volfs_path(path) {
            return Some(res);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolfsPunchholeStatsSnapshot {
    pub volfs_resolutions: u64,
    pub preallocate_calls: u64,
    pub preallocated_bytes_total: u64,
    pub punchhole_calls: u64,
    pub punchhole_bytes_zeroed: u64,
    pub trim_active_calls: u64,
    pub trim_active_bytes_total: u64,
}

pub struct VolfsSparseEngine {
    volfs_resolutions: AtomicU64,
    preallocate_calls: AtomicU64,
    preallocated_bytes_total: AtomicU64,
    punchhole_calls: AtomicU64,
    punchhole_bytes_zeroed: AtomicU64,
    trim_active_calls: AtomicU64,
    trim_active_bytes_total: AtomicU64,
    prealloc_entry_count: AtomicUsize,
    hole_entry_count: AtomicUsize,
    prealloc_shards: [AlignedVolfsPreallocShard; VOLFS_SPARSE_SHARDS],
    hole_shards: [AlignedVolfsHolesShard; VOLFS_SPARSE_SHARDS],
}

impl Default for VolfsSparseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl VolfsSparseEngine {
    pub const fn new() -> Self {
        Self {
            volfs_resolutions: AtomicU64::new(0),
            preallocate_calls: AtomicU64::new(0),
            preallocated_bytes_total: AtomicU64::new(0),
            punchhole_calls: AtomicU64::new(0),
            punchhole_bytes_zeroed: AtomicU64::new(0),
            trim_active_calls: AtomicU64::new(0),
            trim_active_bytes_total: AtomicU64::new(0),
            prealloc_entry_count: AtomicUsize::new(0),
            hole_entry_count: AtomicUsize::new(0),
            prealloc_shards: [const { AlignedVolfsPreallocShard::new() }; VOLFS_SPARSE_SHARDS],
            hole_shards: [const { AlignedVolfsHolesShard::new() }; VOLFS_SPARSE_SHARDS],
        }
    }

    pub fn snapshot(&self) -> VolfsPunchholeStatsSnapshot {
        VolfsPunchholeStatsSnapshot {
            volfs_resolutions: self.volfs_resolutions.load(Ordering::Acquire),
            preallocate_calls: self.preallocate_calls.load(Ordering::Acquire),
            preallocated_bytes_total: self.preallocated_bytes_total.load(Ordering::Acquire),
            punchhole_calls: self.punchhole_calls.load(Ordering::Acquire),
            punchhole_bytes_zeroed: self.punchhole_bytes_zeroed.load(Ordering::Acquire),
            trim_active_calls: self.trim_active_calls.load(Ordering::Acquire),
            trim_active_bytes_total: self.trim_active_bytes_total.load(Ordering::Acquire),
        }
    }

    #[inline]
    pub fn hole_entry_count(&self) -> usize {
        self.hole_entry_count.load(Ordering::Acquire)
    }

    #[inline]
    pub fn prealloc_entry_count(&self) -> usize {
        self.prealloc_entry_count.load(Ordering::Acquire)
    }

    pub fn shard_addrs(&self) -> ([usize; VOLFS_SPARSE_SHARDS], [usize; VOLFS_SPARSE_SHARDS]) {
        let mut p = [0usize; VOLFS_SPARSE_SHARDS];
        let mut h = [0usize; VOLFS_SPARSE_SHARDS];
        let mut i = 0;
        while i < VOLFS_SPARSE_SHARDS {
            p[i] = (&self.prealloc_shards[i] as *const AlignedVolfsPreallocShard) as usize;
            h[i] = (&self.hole_shards[i] as *const AlignedVolfsHolesShard) as usize;
            i += 1;
        }
        (p, h)
    }

    pub(super) fn record_preallocate(&self, path: &str, bytes_alloc: u64) {
        self.preallocate_calls.fetch_add(1, Ordering::AcqRel);
        self.preallocated_bytes_total.fetch_add(bytes_alloc, Ordering::AcqRel);
        let idx = volfs_path_shard(path);
        let mut g = self.prealloc_shards[idx].0.write();
        if let Some(entry) = g.get_mut(path) {
            *entry = (*entry).max(bytes_alloc);
        } else {
            g.insert(String::from(path), bytes_alloc);
            self.prealloc_entry_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn record_punchhole(&self, path: &str, offset: u64, length: u64, zeroed: u64) {
        self.punchhole_calls.fetch_add(1, Ordering::AcqRel);
        self.punchhole_bytes_zeroed.fetch_add(zeroed, Ordering::AcqRel);
        let idx = volfs_path_shard(path);
        let mut g = self.hole_shards[idx].0.write();
        let list = g.entry(String::from(path)).or_default();
        if list.len() < 256 {
            list.push((offset, length));
            self.hole_entry_count.fetch_add(1, Ordering::Release);
        }
    }

    pub(super) fn record_trim(&self, length: u64) {
        self.trim_active_calls.fetch_add(1, Ordering::AcqRel);
        self.trim_active_bytes_total.fetch_add(length, Ordering::AcqRel);
    }
}

#[inline]
fn parse_volfs_fsid(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if s.starts_with('-') {
        if s.len() <= 1 || !s[1..].bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<i32>().ok().map(|v| (v as u32) as u64)
    } else if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

#[inline]
fn parse_volfs_components(path: &str) -> Option<(u64, u64, &str)> {
    if path.contains('\0') {
        return None;
    }
    let tail = path.strip_prefix("/.vol/")?.trim_start_matches('/');
    if tail.is_empty() {
        return None;
    }
    let (fsid_str, after_fsid) = tail.split_once('/')?;
    let after_fsid = after_fsid.trim_start_matches('/');
    if after_fsid.is_empty() {
        return None;
    }
    let (ino_str, rest) = match after_fsid.split_once('/') {
        Some((i, r)) => (i, r.trim_matches('/')),
        None => (after_fsid, ""),
    };
    if ino_str.is_empty() || !ino_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let fsid = parse_volfs_fsid(fsid_str)?;
    let ino = ino_str.parse::<u64>().ok()?;
    if ino == 0 {
        return None;
    }
    Some((fsid, ino, rest))
}

impl RamFs {
    /// Resolves Darwin 25 `volfs` paths (`/.vol/<dev_or_fsid>/<ino>[/<rel>...]`) into canonical VFS paths.
    pub fn try_resolve_volfs_path(&self, path: &str) -> Option<String> {
        let (fsid, ino, rest) = parse_volfs_components(path)?;
        let base = if ino == 2 {
            if (fsid == DATA_VOLUME_FSID0 || (fsid & 0xFFFF_FFFF) == DATA_VOLUME_FSID0)
                && self.has_data_volume_firmlinks()
            {
                String::from(DATA_VOLUME_MOUNT_POINT)
            } else {
                String::from("/")
            }
        } else {
            self.resolve_fsgetpath(ino)
                .ok()
                .or_else(|| self.find_special_entry_ino_path(ino))?
        };
        let resolved = if rest.is_empty() {
            base
        } else {
            let joined = if base == "/" {
                format!("/{}", rest)
            } else {
                format!("{}/{}", base.trim_end_matches('/'), rest)
            };
            normalize_vfs_path(&joined).ok()?
        };
        self.volfs_sparse.volfs_resolutions.fetch_add(1, Ordering::Relaxed);
        Some(resolved)
    }

    pub fn volfs_punchhole_stats(&self) -> VolfsPunchholeStatsSnapshot {
        self.volfs_sparse.snapshot()
    }

    pub fn preallocated_bytes_for_path(&self, path: &str) -> u64 {
        if self.volfs_sparse.prealloc_entry_count.load(Ordering::Acquire) == 0 {
            return 0;
        }
        self.volfs_sparse.prealloc_shards[volfs_path_shard(path)]
            .0
            .read()
            .get(path)
            .copied()
            .unwrap_or(0)
    }

    pub fn punched_hole_ranges_for_path(&self, path: &str) -> Vec<(u64, u64)> {
        if self.volfs_sparse.hole_entry_count.load(Ordering::Acquire) == 0 {
            return Vec::new();
        }
        self.volfs_sparse.hole_shards[volfs_path_shard(path)]
            .0
            .read()
            .get(path)
            .cloned()
            .unwrap_or_default()
    }

    #[inline]
    pub fn volfs_hole_entry_count(&self) -> usize {
        self.volfs_sparse.hole_entry_count()
    }

    pub fn volfs_sparse_shard_addrs(
        &self,
    ) -> ([usize; VOLFS_SPARSE_SHARDS], [usize; VOLFS_SPARSE_SHARDS]) {
        self.volfs_sparse.shard_addrs()
    }
}
