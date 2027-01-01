#![forbid(unsafe_code)]

//! Stage M108 (`v20.3.0`) — Darwin `#75 madvise`, `#78 mincore` (`MINCORE_*` Byte Vector),
//! `#203 mlock`, and `#204 munlock` Fine-Grained VMA Page Residency Engine +
//! `sysctl kern.vm_madvise_mincore_summary` (`[1, 189]`) Subsystem.

pub use crate::vm_madvise_mincore_consts::*;

#[path = "vm_madvise_mincore_p62.rs"]
mod vm_madvise_mincore_p62;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// BSD syscall register frame alias matching `rxnu_hal::arch::SyscallFrame`.
pub type TrapFrame = SyscallFrame;

/// Fine-grained per-`(pid, page_va)` Darwin VM residency, wiring, and `madvise` metadata.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmPageAdvState {
    pub locked: bool,
    pub reusable: bool,
    pub paged_out: bool,
    pub zero_wired: bool,
    pub last_advice: i32,
}

impl VmPageAdvState {
    /// Returns a clean default `VmPageAdvState` (`MADV_NORMAL`, unlocked, resident-eligible).
    #[inline]
    pub const fn new() -> Self {
        Self {
            locked: false,
            reusable: false,
            paged_out: false,
            zero_wired: false,
            last_advice: MADV_NORMAL,
        }
    }

    /// Returns `true` when all residency flags are cleared and `last_advice == MADV_NORMAL`.
    #[inline]
    pub const fn is_default(&self) -> bool {
        !self.locked
            && !self.reusable
            && !self.paged_out
            && !self.zero_wired
            && self.last_advice == MADV_NORMAL
    }
}

/// Kernel-wide Darwin `#75 madvise`, `#78 mincore`, `#203 mlock`, and `#204 munlock`
/// fine-grained VMA page residency engine backed by per-process sparse `BTreeMap` tables
/// and lock-free atomic `sysctl [1, 189]` telemetry counters.
struct TrackedPagesMap {
    lock: IrqRwLock<BTreeMap<u32, BTreeMap<u64, VmPageAdvState>>>,
    active_pids: AtomicUsize,
}

struct TrackedPagesWriteGuard<'a> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, BTreeMap<u64, VmPageAdvState>>>,
    active_pids: &'a AtomicUsize,
}

impl Deref for TrackedPagesWriteGuard<'_> {
    type Target = BTreeMap<u32, BTreeMap<u64, VmPageAdvState>>;
    #[inline]
    fn deref(&self) -> &BTreeMap<u32, BTreeMap<u64, VmPageAdvState>> {
        &self.guard
    }
}

impl DerefMut for TrackedPagesWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeMap<u32, BTreeMap<u64, VmPageAdvState>> {
        &mut self.guard
    }
}

impl Drop for TrackedPagesWriteGuard<'_> {
    fn drop(&mut self) {
        self.active_pids.store(self.guard.len(), Ordering::Release);
    }
}

impl TrackedPagesMap {
    const fn new() -> Self {
        Self {
            lock: IrqRwLock::new(BTreeMap::new()),
            active_pids: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_count(&self) -> usize {
        self.active_pids.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, BTreeMap<u64, VmPageAdvState>>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> TrackedPagesWriteGuard<'_> {
        TrackedPagesWriteGuard {
            guard: self.lock.write(),
            active_pids: &self.active_pids,
        }
    }
}

/// Kernel-wide Darwin `#75 madvise`, `#78 mincore`, `#203 mlock`, and `#204 munlock`
/// fine-grained VMA page residency engine backed by per-process sparse `BTreeMap` tables
/// and lock-free atomic `sysctl [1, 189]` telemetry counters.
pub struct VmMadviseMincoreSubsystem {
    pages: TrackedPagesMap,
    madvise_calls: AtomicU64,
    reusable_pages: AtomicU64,
    mincore_calls: AtomicU64,
    mlock_calls: AtomicU64,
    munlock_calls: AtomicU64,
    range_locked_pages: AtomicU64,
}

impl Default for VmMadviseMincoreSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VmMadviseMincoreSubsystem {
    /// Constructs an empty `VmMadviseMincoreSubsystem` with all gauges and call counters at `0`.
    pub const fn new() -> Self {
        Self {
            pages: TrackedPagesMap::new(),
            madvise_calls: AtomicU64::new(0),
            reusable_pages: AtomicU64::new(0),
            mincore_calls: AtomicU64::new(0),
            mlock_calls: AtomicU64::new(0),
            munlock_calls: AtomicU64::new(0),
            range_locked_pages: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `num` is one of `#75 madvise`, `#78 mincore`, `#203 mlock`, or `#204 munlock`.
    #[inline]
    pub const fn is_vm_madvise_mincore_syscall(num: u32) -> bool {
        matches!(num, SYS_MADVISE | SYS_MINCORE | SYS_MLOCK | SYS_MUNLOCK)
    }

    /// Validates 4 KiB page alignment of `addr`, `len > 0`, canonical user VA bounds
    /// (`end <= VM_ADV_USER_VA_LIMIT`), and optional `VM_MINCORE_MAX_PAGES` page ceiling.
    fn validate_aligned_range(
        addr: u64,
        len: u64,
        enforce_max_pages: bool,
    ) -> BsdResult<(u64, u64)> {
        if (addr & VM_ADV_PAGE_MASK) != 0 || len == 0 || addr >= VM_ADV_USER_VA_LIMIT {
            return Err(Errno::Einval);
        }
        let aligned_len = len
            .checked_add(VM_ADV_PAGE_MASK)
            .ok_or(Errno::Einval)?
            & !VM_ADV_PAGE_MASK;
        let end_va = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        if end_va > VM_ADV_USER_VA_LIMIT {
            return Err(Errno::Einval);
        }
        let pages = aligned_len / VM_ADV_PAGE_SIZE;
        if enforce_max_pages && pages > (VM_MINCORE_MAX_PAGES as u64) {
            return Err(Errno::Enomem);
        }
        Ok((end_va, pages))
    }

    #[inline]
    fn sub_atomic(counter: &AtomicU64, delta: u64) {
        let _ = counter.try_update(Ordering::Release, Ordering::Acquire, |cur| {
            Some(cur.saturating_sub(delta))
        });
    }

    /// Applies Darwin `#75 madvise(addr, len, advice)` across `[addr, addr + page_round(len))` for `pid`.
    pub fn madvise_raw(&self, pid: u32, addr: u64, len: u64, advice: i32) -> BsdResult<u64> {
        if (addr & VM_ADV_PAGE_MASK) != 0
            || addr >= VM_ADV_USER_VA_LIMIT
            || !(MADV_NORMAL..=MADV_ZERO).contains(&advice)
        {
            return Err(Errno::Einval);
        }
        if len == 0 {
            self.madvise_calls.fetch_add(1, Ordering::Relaxed);
            return Ok(0);
        }

        let (end_va, pages) = Self::validate_aligned_range(addr, len, true)?;

        {
            let mut table = self.pages.write();
            if advice == MADV_NORMAL {
                if let Some(pmap) = table.get_mut(&pid) {
                    let mut to_prune = Vec::new();
                    for (&va, state) in pmap.range_mut(addr..end_va) {
                        state.last_advice = MADV_NORMAL;
                        if state.is_default() {
                            to_prune.push(va);
                        }
                    }
                    for va in to_prune {
                        pmap.remove(&va);
                    }
                    if pmap.is_empty() {
                        table.remove(&pid);
                    }
                }
            } else {
                let cur_len = table.get(&pid).map_or(0, BTreeMap::len);
                if cur_len.saturating_add(pages as usize) > VM_ADV_MAX_TRACKED_PAGES_PER_PROC {
                    let existing_in_range = table
                        .get(&pid)
                        .map_or(0, |pmap| pmap.range(addr..end_va).count());
                    let needed_new = (pages as usize).saturating_sub(existing_in_range);
                    if cur_len.saturating_add(needed_new) > VM_ADV_MAX_TRACKED_PAGES_PER_PROC {
                        return Err(Errno::Enomem);
                    }
                }

                let pmap = table.entry(pid).or_default();
                let mut reusable_added = 0u64;
                let mut reusable_removed = 0u64;
                let mut va = addr;
                while va < end_va {
                    let state = pmap.entry(va).or_default();
                    match advice {
                        MADV_FREE | MADV_FREE_REUSABLE => {
                            if !state.reusable {
                                state.reusable = true;
                                reusable_added += 1;
                            }
                        }
                        MADV_FREE_REUSE | MADV_WILLNEED => {
                            if state.reusable {
                                state.reusable = false;
                                reusable_removed += 1;
                            }
                            state.paged_out = false;
                        }
                        MADV_PAGEOUT | MADV_DONTNEED => {
                            if !state.locked {
                                state.paged_out = true;
                            }
                        }
                        MADV_ZERO_WIRED_PAGES => {
                            state.zero_wired = true;
                        }
                        _ => {}
                    }
                    state.last_advice = advice;
                    va += VM_ADV_PAGE_SIZE;
                }

                if reusable_added > reusable_removed {
                    self.reusable_pages
                        .fetch_add(reusable_added - reusable_removed, Ordering::Release);
                } else if reusable_removed > reusable_added {
                    Self::sub_atomic(&self.reusable_pages, reusable_removed - reusable_added);
                }
            }
        }

        self.madvise_calls.fetch_add(1, Ordering::Relaxed);
        Ok(pages)
    }

    /// Wires `[addr, addr + page_round(len))` for `pid` under Darwin `#203 mlock`, enforcing
    /// `max_lockable_pages` (`Errno::Eagain` on `RLIMIT_MEMLOCK` overflow).
    pub fn mlock_raw(
        &self,
        pid: u32,
        addr: u64,
        len: u64,
        max_lockable_pages: u64,
    ) -> BsdResult<u64> {
        let (end_va, pages) = Self::validate_aligned_range(addr, len, false)?;

        let newly_locked = {
            let mut table = self.pages.write();
            let (pid_total_locked, already_locked_in_range, existing_in_range, cur_len) =
                match table.get(&pid) {
                    Some(pmap) => {
                        let total = pmap.values().filter(|s| s.locked).count() as u64;
                        let mut in_range_locked = 0u64;
                        let mut in_range_total = 0usize;
                        for (_, s) in pmap.range(addr..end_va) {
                            in_range_total += 1;
                            if s.locked {
                                in_range_locked += 1;
                            }
                        }
                        (total, in_range_locked, in_range_total, pmap.len())
                    }
                    None => (0, 0, 0, 0),
                };

            let new_locks = pages.saturating_sub(already_locked_in_range);
            if pid_total_locked
                .checked_add(new_locks)
                .map_or(true, |sum| sum > max_lockable_pages)
            {
                return Err(Errno::Eagain);
            }

            let needed_new = (pages as usize).saturating_sub(existing_in_range);
            if cur_len.saturating_add(needed_new) > VM_ADV_MAX_TRACKED_PAGES_PER_PROC {
                return Err(Errno::Enomem);
            }

            let pmap = table.entry(pid).or_default();
            let mut va = addr;
            while va < end_va {
                let state = pmap.entry(va).or_default();
                state.locked = true;
                state.paged_out = false;
                va += VM_ADV_PAGE_SIZE;
            }

            if new_locks > 0 {
                self.range_locked_pages
                    .fetch_add(new_locks, Ordering::Release);
            }
            new_locks
        };

        self.mlock_calls.fetch_add(1, Ordering::Relaxed);
        Ok(newly_locked)
    }

    /// Unwires `[addr, addr + page_round(len))` for `pid` under Darwin `#204 munlock`,
    /// returning the count of previously locked pages that were unlocked.
    pub fn munlock_raw(&self, pid: u32, addr: u64, len: u64) -> BsdResult<u64> {
        let (end_va, _pages) = Self::validate_aligned_range(addr, len, false)?;

        let unlocked_pages = {
            let mut table = self.pages.write();
            let mut unlocked = 0u64;
            if let Some(pmap) = table.get_mut(&pid) {
                let mut to_prune = Vec::new();
                for (&va, state) in pmap.range_mut(addr..end_va) {
                    if state.locked {
                        state.locked = false;
                        unlocked += 1;
                    }
                    if state.is_default() {
                        to_prune.push(va);
                    }
                }
                for va in to_prune {
                    pmap.remove(&va);
                }
                if pmap.is_empty() {
                    table.remove(&pid);
                }
            }
            if unlocked > 0 {
                Self::sub_atomic(&self.range_locked_pages, unlocked);
            }
            unlocked
        };

        self.munlock_calls.fetch_add(1, Ordering::Relaxed);
        Ok(unlocked_pages)
    }
}
