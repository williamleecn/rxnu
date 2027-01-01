#![forbid(unsafe_code)]

//! Stage M108 (`v20.3.0`) `mincore` Byte-Vector Engine, BSD Syscall Handlers (`#75 madvise`,
//! `#78 mincore`, `#203 mlock`, `#204 munlock`), Process Exit Cleanup, & `sysctl [1, 189]` Summary.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::rlimit_ledger_consts::{RLIMIT_MEMLOCK, RLIM_INFINITY};
use crate::vm_madvise_mincore_consts::*;

use super::{VmMadviseMincoreSubsystem, VmPageAdvState};

impl VmMadviseMincoreSubsystem {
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
        if self.pages.active_count() == 0 {
            return false;
        }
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
        if self.pages.active_count() == 0 {
            return false;
        }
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
        if self.pages.active_count() == 0 {
            return None;
        }
        let aligned_va = page_va & !VM_ADV_PAGE_MASK;
        self.pages
            .read()
            .get(&pid)
            .and_then(|pmap| pmap.get(&aligned_va))
            .copied()
    }

    /// Releases all tracked per-page residency, `mlock`, and reusable state for exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.pages.active_count() == 0 {
            return;
        }
        if !self.pages.read().contains_key(&pid) {
            return;
        }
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
    /// reclaiming physical frames of `AnonymousZero` pages on `MADV_FREE` / `MADV_FREE_REUSABLE`
    /// / `MADV_ZERO` and zero-filling any non-anonymous writable pages on `MADV_ZERO`.
    pub fn handle_sys_madvise(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let addr = frame.arg0_rdi;
        let len = frame.arg1_rsi;
        let advice = frame.arg2_rdx as i32;
        if advice == MADV_PAGEOUT && proc.task.is_single_user_null_bootstrap() {
            return Err(Errno::Enotsup);
        }
        let pages = match self.madvise_raw(proc.pid, addr, len, advice) {
            Ok(p) => p,
            Err(Errno::Enomem)
                if matches!(advice, MADV_FREE | MADV_FREE_REUSABLE | MADV_ZERO) =>
            {
                let (_, p) = Self::validate_aligned_range(addr, len, true)?;
                p
            }
            Err(e) => return Err(e),
        };
        if pages == 0 {
            return Ok(0);
        }
        // Only discard FULL 4 KiB pages strictly contained within `[addr, addr + len)`.
        // Rounding `len` up on `MADV_FREE`/`MADV_FREE_REUSABLE` would discard live heap data
        // sitting in a partial tail page (matching XNU `vm_map_behavior_set` truncation!).
        let full_pages = len / VM_ADV_PAGE_SIZE;
        let full_bytes = (full_pages as usize).saturating_mul(VM_ADV_PAGE_BYTES);
        match advice {
            MADV_FREE | MADV_FREE_REUSABLE => {
                if full_pages == 0 {
                    return Ok(0);
                }
                if self.range_locked_pages_count() == 0 {
                    let mut vm = proc.task.vm.lock();
                    if vm.uses_hardware_pmap() {
                        let _ = vm.reclaim_anonymous_range(addr, full_bytes);
                    }
                } else {
                    // Only reclaim unlocked pages when any `mlock` range is active.
                    let mut unlocked_run_start: Option<u64> = None;
                    let mut unlocked_run_pages = 0usize;
                    let mut vm = proc.task.vm.lock();
                    if vm.uses_hardware_pmap() {
                        for i in 0..full_pages {
                            let page_va = addr + i * VM_ADV_PAGE_SIZE;
                            let is_locked = self
                                .lookup_page_state(proc.pid, page_va)
                                .map_or(false, |st| st.locked);
                            if !is_locked {
                                if unlocked_run_start.is_none() {
                                    unlocked_run_start = Some(page_va);
                                }
                                unlocked_run_pages += 1;
                            } else if let Some(run_va) = unlocked_run_start.take() {
                                let _ = vm.reclaim_anonymous_range(
                                    run_va,
                                    unlocked_run_pages * VM_ADV_PAGE_BYTES,
                                );
                                unlocked_run_pages = 0;
                            }
                        }
                        if let Some(run_va) = unlocked_run_start {
                            let _ = vm.reclaim_anonymous_range(
                                run_va,
                                unlocked_run_pages * VM_ADV_PAGE_BYTES,
                            );
                        }
                    }
                }
            }
            MADV_ZERO => {
                let mut vm = proc.task.vm.lock();
                if vm.uses_hardware_pmap() {
                    if full_pages > 0 {
                        let _ = vm.reclaim_anonymous_range(addr, full_bytes);
                        if vm.has_non_anonymous_vma_in_range(addr, full_bytes) {
                            for i in 0..full_pages {
                                let va = addr + i * VM_ADV_PAGE_SIZE;
                                if vm.has_non_anonymous_vma_in_range(va, VM_ADV_PAGE_BYTES) {
                                    let _ = vm.zero_resident_page_if_present(va);
                                }
                            }
                        }
                    }
                    let tail_rem = (len % VM_ADV_PAGE_SIZE) as usize;
                    if tail_rem > 0 {
                        let tail_va = addr + full_pages * VM_ADV_PAGE_SIZE;
                        let zero_page = [0u8; VM_ADV_PAGE_BYTES];
                        if vm.probe_page_residency(tail_va).map_or(false, |f| (f & MINCORE_INCORE) != 0) {
                            let _ = vm.write_user_bytes(tail_va, &zero_page[..tail_rem]);
                        }
                    }
                } else {
                    for i in 0..pages {
                        let va = addr + i * VM_ADV_PAGE_SIZE;
                        let _ = vm.zero_resident_page_if_present(va);
                    }
                }
            }
            _ => {}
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

        let vec_bytes = {
            let mut out = Vec::new();
            let (end_va, _pages) = Self::validate_aligned_range(addr, len, true)?;
            out.reserve(((end_va - addr) / VM_ADV_PAGE_SIZE) as usize);
            let tracked: Vec<(u64, VmPageAdvState)> = {
                let table = self.pages.read();
                match table.get(&proc.pid) {
                    Some(pmap) => pmap.range(addr..end_va).map(|(&k, &v)| (k, v)).collect(),
                    None => Vec::new(),
                }
            };
            let mut idx = 0usize;
            let vm = proc.task.vm.lock();
            let mut va = addr;
            while va < end_va {
                let mut flags = vm.probe_page_residency(va).unwrap_or(0);
                if idx < tracked.len() && tracked[idx].0 == va {
                    let st = tracked[idx].1;
                    idx += 1;
                    if st.locked && (flags & MINCORE_INCORE) == 0 {
                        flags |= MINCORE_INCORE | MINCORE_REFERENCED | MINCORE_MODIFIED;
                    }
                    if st.paged_out && !st.locked {
                        flags |= MINCORE_PAGED_OUT;
                    }
                }
                out.push(flags);
                va += VM_ADV_PAGE_SIZE;
            }
            self.mincore_calls.fetch_add(1, Ordering::Relaxed);
            out
        };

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
