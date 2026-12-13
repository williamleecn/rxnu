#![forbid(unsafe_code)]

//! Stage M108 (`v20.3.0`) — Darwin `#75 madvise`, `#78 mincore` (`MINCORE_*` Byte Vector),
//! `#203 mlock`, and `#204 munlock` Fine-Grained VMA Page Residency Engine +
//! `sysctl kern.vm_madvise_mincore_summary` (`[1, 189]`) Subsystem.

pub use crate::vm_madvise_mincore_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::rlimit_ledger_consts::{RLIMIT_MEMLOCK, RLIM_INFINITY};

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
pub struct VmMadviseMincoreSubsystem {
    pages: IrqRwLock<BTreeMap<u32, BTreeMap<u64, VmPageAdvState>>>,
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
            pages: IrqRwLock::new(BTreeMap::new()),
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

    /// Computes the Darwin `#78 mincore` `MINCORE_*` byte vector across `[addr, addr + page_round(len))`
    /// by combining `is_resident_anon_fn(page_va) -> (hw_resident, is_anonymous)` with tracked `VmPageAdvState`.
    pub fn mincore_raw<F>(
        &self,
        pid: u32,
        addr: u64,
        len: u64,
        is_resident_anon_fn: F,
    ) -> BsdResult<Vec<u8>>
    where
        F: Fn(u64) -> (bool, bool),
    {
        let (end_va, pages) = Self::validate_aligned_range(addr, len, true)?;

        let tracked: Vec<(u64, VmPageAdvState)> = {
            let table = self.pages.read();
            match table.get(&pid) {
                Some(pmap) => pmap.range(addr..end_va).map(|(&k, &v)| (k, v)).collect(),
                None => Vec::new(),
            }
        };

        let mut out = Vec::with_capacity(pages as usize);
        let mut idx = 0usize;
        let mut va = addr;
        while va < end_va {
            let state = if idx < tracked.len() && tracked[idx].0 == va {
                let s = tracked[idx].1;
                idx += 1;
                s
            } else {
                VmPageAdvState::new()
            };

            let (hw_res, is_anon) = is_resident_anon_fn(va);
            let mut flags = 0u8;
            if state.locked || (hw_res && !state.paged_out) {
                flags |= MINCORE_INCORE | MINCORE_REFERENCED;
                if is_anon {
                    flags |= MINCORE_ANONYMOUS;
                }
                if !state.reusable && state.locked {
                    flags |= MINCORE_MODIFIED;
                }
            }
            if state.paged_out && !state.locked {
                flags |= MINCORE_PAGED_OUT;
            }
            out.push(flags);
            va += VM_ADV_PAGE_SIZE;
        }

        self.mincore_calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    /// Returns `true` when `page_va` is currently wired via `#203 mlock` in `pid`.
    #[inline]
    pub fn is_page_locked(&self, pid: u32, page_va: u64) -> bool {
        let aligned_va = page_va & !VM_ADV_PAGE_MASK;
        self.pages
            .read()
            .get(&pid)
            .and_then(|pmap| pmap.get(&aligned_va))
            .is_some_and(|s| s.locked)
    }

    /// Returns `true` when `page_va` is currently marked reusable (`MADV_FREE` / `MADV_FREE_REUSABLE`) in `pid`.
    #[inline]
    pub fn is_page_reusable(&self, pid: u32, page_va: u64) -> bool {
        let aligned_va = page_va & !VM_ADV_PAGE_MASK;
        self.pages
            .read()
            .get(&pid)
            .and_then(|pmap| pmap.get(&aligned_va))
            .is_some_and(|s| s.reusable)
    }

    /// Returns a snapshot of the tracked `VmPageAdvState` for `(pid, page_va)`, if any.
    #[inline]
    pub fn lookup_page_state(&self, pid: u32, page_va: u64) -> Option<VmPageAdvState> {
        let aligned_va = page_va & !VM_ADV_PAGE_MASK;
        self.pages
            .read()
            .get(&pid)
            .and_then(|pmap| pmap.get(&aligned_va))
            .copied()
    }

    /// Releases all tracked per-page residency, `mlock`, and reusable state for exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        let mut table = self.pages.write();
        if let Some(pmap) = table.remove(&pid) {
            let mut locked_released = 0u64;
            let mut reusable_released = 0u64;
            for state in pmap.values() {
                if state.locked {
                    locked_released += 1;
                }
                if state.reusable {
                    reusable_released += 1;
                }
            }
            if locked_released > 0 {
                Self::sub_atomic(&self.range_locked_pages, locked_released);
            }
            if reusable_released > 0 {
                Self::sub_atomic(&self.reusable_pages, reusable_released);
            }
        }
    }

    /// Handles Darwin BSD syscall `#75 madvise(void *addr, size_t len, int advice)`,
    /// additionally zero-filling mapped writable pages when `advice == MADV_ZERO`.
    pub fn handle_sys_madvise(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let addr = frame.arg0_rdi;
        let len = frame.arg1_rsi;
        let advice = frame.arg2_rdx as i32;
        let pages = self.madvise_raw(proc.pid, addr, len, advice)?;
        if advice == MADV_ZERO && pages > 0 {
            let zero_page = [0u8; VM_ADV_PAGE_BYTES];
            let mut vm = proc.task.vm.lock();
            let mut i = 0u64;
            while i < pages {
                let va = addr + i * VM_ADV_PAGE_SIZE;
                let _ = vm.write_user_bytes(va, &zero_page);
                i += 1;
            }
        }
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#203 mlock(const void *addr, size_t len)` against `proc`'s
    /// `RLIMIT_MEMLOCK` ceiling (`DEFAULT_RANGE_MLOCK_MAX_PAGES` when infinite).
    pub fn handle_sys_mlock(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let max_lockable_pages = match proc
            .vfs
            .rlimit_ledger
            .get_rlimit_pair(proc.pid, RLIMIT_MEMLOCK as u32)
        {
            Ok(pair) if pair.cur < RLIM_INFINITY => pair.cur / VM_ADV_PAGE_SIZE,
            _ => DEFAULT_RANGE_MLOCK_MAX_PAGES,
        };
        let _ = self.mlock_raw(proc.pid, frame.arg0_rdi, frame.arg1_rsi, max_lockable_pages)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#204 munlock(const void *addr, size_t len)`.
    pub fn handle_sys_munlock(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let _ = self.munlock_raw(proc.pid, frame.arg0_rdi, frame.arg1_rsi)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#78 mincore(const void *addr, size_t len, char *vec)`,
    /// probing per-page residency via `proc.task.vm` without holding the VM lock across copy-out.
    pub fn handle_sys_mincore(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let addr = frame.arg0_rdi;
        let len = frame.arg1_rsi;
        let vec_va = frame.arg2_rdx;
        if vec_va == 0 || vec_va >= VM_ADV_USER_VA_LIMIT {
            return Err(Errno::Efault);
        }

        let vec_bytes = self.mincore_raw(proc.pid, addr, len, |page_va| {
            let is_res = proc
                .task
                .vm
                .lock()
                .read_user_bytes(page_va, VM_ADV_PROBE_BYTES)
                .is_ok();
            (is_res, is_res)
        })?;

        if vec_va
            .checked_add(vec_bytes.len() as u64)
            .map_or(true, |end| end > VM_ADV_USER_VA_LIMIT)
        {
            return Err(Errno::Efault);
        }

        proc.task
            .vm
            .lock()
            .write_user_bytes(vec_va, &vec_bytes)
            .map_err(Errno::from_kern_return)?;
        Ok(0)
    }

    /// Formats `sysctl kern.vm_madvise_mincore_summary` (`[1, 189]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "madvise_calls={} reusable_pages={} mincore_calls={} mlock_calls={} munlock_calls={} range_locked_pages={}",
            self.madvise_calls_count(),
            self.reusable_pages_count(),
            self.mincore_calls_count(),
            self.mlock_calls_count(),
            self.munlock_calls_count(),
            self.range_locked_pages_count(),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub` / `Phase21Hub` / `Phase22Hub` conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    pub fn madvise_calls_count(&self) -> u64 {
        self.madvise_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn reusable_pages_count(&self) -> u64 {
        self.reusable_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn mincore_calls_count(&self) -> u64 {
        self.mincore_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mlock_calls_count(&self) -> u64 {
        self.mlock_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn munlock_calls_count(&self) -> u64 {
        self.munlock_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn range_locked_pages_count(&self) -> u64 {
        self.range_locked_pages.load(Ordering::Acquire)
    }
}
