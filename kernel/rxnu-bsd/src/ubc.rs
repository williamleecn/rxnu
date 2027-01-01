//! `rxnu-bsd::ubc` — 100% `#![forbid(unsafe_code)]` 4KiB Page-Granular Unified Buffer Cache (`UBC`)
//! unifying VFS regular-file `read`/`write` and `mmap` coherence!

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqRwLock;

pub const UBC_SHARDS: usize = 16;

#[repr(align(64))]
struct AlignedUbcShard(IrqRwLock<BTreeMap<(String, u64), [u8; PAGE_SIZE]>>);

impl AlignedUbcShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn ubc_shard_index(norm_path: &str, page_idx: u64) -> usize {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in norm_path.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    let mut z = h
        .wrapping_add(page_idx.wrapping_mul(0x517C_C1B7_2722_0A95))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    ((z ^ (z >> 31)) as usize) & (UBC_SHARDS - 1)
}

pub struct UnifiedBufferCache {
    shards: [AlignedUbcShard; UBC_SHARDS],
    active_pages: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    invalidations: AtomicU64,
}

impl UnifiedBufferCache {
    pub const fn new() -> Self {
        Self {
            shards: [
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
                AlignedUbcShard::new(),
            ],
            active_pages: AtomicUsize::new(0),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn shard_align_bytes() -> usize {
        core::mem::align_of::<AlignedUbcShard>()
    }

    #[inline]
    pub fn active_pages(&self) -> usize {
        self.active_pages.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Acquire),
            self.misses.load(Ordering::Acquire),
            self.invalidations.load(Ordering::Acquire),
        )
    }

    /// Reads `[offset .. offset + dst.len()]` from `backing` via 4KiB UBC cache lines!
    pub fn cached_read(&self, norm_path: &str, backing: &[u8], offset: usize, dst: &mut [u8]) -> usize {
        if offset >= backing.len() || dst.is_empty() {
            return 0;
        }
        let total = (backing.len() - offset).min(dst.len());
        let mut copied = 0usize;

        while copied < total {
            let cur_pos = offset + copied;
            let page_idx = (cur_pos / PAGE_SIZE) as u64;
            let page_off = cur_pos % PAGE_SIZE;
            let take = (total - copied).min(PAGE_SIZE - page_off);

            let key = (String::from(norm_path), page_idx);
            let shard = &self.shards[ubc_shard_index(norm_path, page_idx)].0;
            if self.active_pages.load(Ordering::Acquire) > 0 {
                let map = shard.read();
                if let Some(page_buf) = map.get(&key) {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                    dst[copied..copied + take].copy_from_slice(&page_buf[page_off..page_off + take]);
                    copied += take;
                    continue;
                }
            }

            let mut filled = [0u8; PAGE_SIZE];
            let p_start = (page_idx as usize) * PAGE_SIZE;
            let p_end = (p_start + PAGE_SIZE).min(backing.len());
            filled[..p_end - p_start].copy_from_slice(&backing[p_start..p_end]);
            dst[copied..copied + take].copy_from_slice(&filled[page_off..page_off + take]);

            let mut map = shard.write();
            if map.insert(key, filled).is_none() {
                self.active_pages.fetch_add(1, Ordering::Release);
            }
            self.misses.fetch_add(1, Ordering::Relaxed);
            copied += take;
        }
        total
    }

    /// Invalidates cached 4KiB pages for `norm_path` when the file is mutated, truncated, or unlinked!
    pub fn invalidate_file(&self, norm_path: &str) {
        if self.active_pages.load(Ordering::Acquire) == 0 {
            return;
        }
        for shard in &self.shards {
            let mut map = shard.0.write();
            let keys: alloc::vec::Vec<(String, u64)> = map
                .keys()
                .filter(|(p, _)| p == norm_path)
                .cloned()
                .collect();
            if !keys.is_empty() {
                let removed = keys.len();
                for k in keys {
                    map.remove(&k);
                }
                self.active_pages.fetch_sub(removed, Ordering::Release);
                self.invalidations
                    .fetch_add(removed as u64, Ordering::Relaxed);
            }
        }
    }
}

impl Default for UnifiedBufferCache {
    fn default() -> Self {
        Self::new()
    }
}
