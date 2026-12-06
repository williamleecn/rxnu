//! `rxnu-bsd::ubc` — 100% `#![forbid(unsafe_code)]` 4KiB Page-Granular Unified Buffer Cache (`UBC`)
//! unifying VFS regular-file `read`/`write` and `mmap` coherence!

use alloc::collections::BTreeMap;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;

pub struct UnifiedBufferCache {
    pages: IrqSpinLock<BTreeMap<(String, u64), [u8; PAGE_SIZE]>>,
    hits: AtomicU64,
    misses: AtomicU64,
    invalidations: AtomicU64,
}

impl UnifiedBufferCache {
    pub const fn new() -> Self {
        Self {
            pages: IrqSpinLock::new(BTreeMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
        }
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
            let mut map = self.pages.lock();
            if let Some(page_buf) = map.get(&key) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                dst[copied..copied + take].copy_from_slice(&page_buf[page_off..page_off + take]);
            } else {
                self.misses.fetch_add(1, Ordering::Relaxed);
                let mut filled = [0u8; PAGE_SIZE];
                let p_start = (page_idx as usize) * PAGE_SIZE;
                let p_end = (p_start + PAGE_SIZE).min(backing.len());
                filled[..p_end - p_start].copy_from_slice(&backing[p_start..p_end]);
                dst[copied..copied + take].copy_from_slice(&filled[page_off..page_off + take]);
                map.insert(key, filled);
            }
            copied += take;
        }
        total
    }

    /// Invalidates cached 4KiB pages for `norm_path` when the file is mutated, truncated, or unlinked!
    pub fn invalidate_file(&self, norm_path: &str) {
        let mut map = self.pages.lock();
        let keys: alloc::vec::Vec<(String, u64)> = map
            .keys()
            .filter(|(p, _)| p == norm_path)
            .cloned()
            .collect();
        if !keys.is_empty() {
            self.invalidations
                .fetch_add(keys.len() as u64, Ordering::Relaxed);
            for k in keys {
                map.remove(&k);
            }
        }
    }
}

impl Default for UnifiedBufferCache {
    fn default() -> Self {
        Self::new()
    }
}
