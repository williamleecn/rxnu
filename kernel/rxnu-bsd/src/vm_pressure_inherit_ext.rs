#![forbid(unsafe_code)]

//! Stage M103 (`v19.3.0`) — `#324/#325 mlockall/munlockall`, `#296 vm_pressure_monitor`,
//! `#250 minherit` Syscall Entrypoints, Process Exit Reclamation, and `sysctl [1, 184]` Telemetry.

use alloc::format;
use alloc::string::String;
use core::sync::atomic::Ordering;

use rxnu_hal::time::monotonic_ns;

use super::{
    MlockProcEntry, ReclaimEvent, TrapFrame, VmInheritPolicy, VmPressureInheritSubsystem,
};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::rlimit_ledger_consts::{RLIMIT_MEMLOCK, RLIM_INFINITY};
use crate::vm_pressure_inherit_consts::*;

impl VmPressureInheritSubsystem {
    /// Wires `resident_pages` for `pid` under `#324 mlockall(flags)`, enforcing non-zero `MCL_VALID_MASK`
    /// flags (`Errno::Einval`) and `resident_pages <= max_lockable_pages` (`Errno::Eagain`).
    pub fn mlockall_raw(
        &self,
        pid: u32,
        flags: i32,
        resident_pages: u64,
        max_lockable_pages: u64,
    ) -> Result<u64, Errno> {
        if flags == 0 || (flags & !MCL_VALID_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if resident_pages > max_lockable_pages {
            return Err(Errno::Eagain);
        }

        let mut table = self.mlock_table.write();
        let (prev_flags, prev_pages) = table
            .get(&pid)
            .map(|entry| (entry.flags, entry.wired_pages))
            .unwrap_or((0, 0));
        table.insert(
            pid,
            MlockProcEntry {
                flags: prev_flags | flags,
                wired_pages: resident_pages,
            },
        );
        if resident_pages >= prev_pages {
            self.wired_pages
                .fetch_add(resident_pages - prev_pages, Ordering::Release);
        } else {
            self.wired_pages
                .fetch_sub(prev_pages - resident_pages, Ordering::Release);
        }
        Ok(resident_pages)
    }

    /// Unwires all `#324 mlockall` pages held by `pid` and returns the released page count.
    pub fn munlockall_raw(&self, pid: u32) -> Result<u64, Errno> {
        if self.mlock_table.active_count() == 0 {
            return Ok(0);
        }
        if !self.mlock_table.read().contains_key(&pid) {
            return Ok(0);
        }
        let mut table = self.mlock_table.write();
        let released = table
            .remove(&pid)
            .map(|entry| entry.wired_pages)
            .unwrap_or(0);
        if released > 0 {
            self.wired_pages.fetch_sub(released, Ordering::Release);
        }
        Ok(released)
    }

    /// Cleans up per-process `InheritRegion` entries and releases any wired `mlockall` pages on exit.
    pub fn on_process_exit(&self, pid: u32) {
        if self.regions.active_count() > 0 && self.regions.read().contains_key(&pid) {
            let mut map = self.regions.write();
            if let Some(removed) = map.remove(&pid) {
                let removed_none = removed
                    .iter()
                    .filter(|r| r.policy == VmInheritPolicy::None)
                    .count() as u64;
                self.adjust_none_region_counter(removed_none, 0);
            }
        }
        let _ = self.munlockall_raw(pid);
    }

    /// Records a physical page-reclamation event from `vfs_purge`, Jetsam, or `VirtIO-Balloon`
    /// into the bounded 64-slot ring and updates the active system pressure level.
    pub fn record_reclaim_event(
        &self,
        timestamp_sec: u64,
        pages_reclaimed: u32,
        pressure_level: u32,
    ) {
        self.pressure_ring.write().push(ReclaimEvent {
            timestamp_sec,
            pages_reclaimed,
            pressure_level,
        });
        self.pressure_level.store(pressure_level, Ordering::Release);
        self.total_reclaimed_pages
            .fetch_add(pages_reclaimed as u64, Ordering::Relaxed);
    }

    /// Evaluates `#296 vm_pressure_monitor`, summing `pages_reclaimed` across the 64-slot ring
    /// within `[now_sec.saturating_sub(nsecs_monitored as u64), now_sec]` and returning
    /// `(active_pressure_mask, window_reclaimed_pages)`.
    pub fn vm_pressure_monitor_raw(
        &self,
        wait_for_pressure: bool,
        nsecs_monitored: u32,
        now_sec: u64,
    ) -> Result<(u32, u32), Errno> {
        if wait_for_pressure {
            self.wait_monitor_calls.fetch_add(1, Ordering::Relaxed);
        }
        let min_sec = now_sec.saturating_sub(nsecs_monitored as u64);
        let window_reclaimed = self
            .pressure_ring
            .read()
            .sum_reclaimed_in_window(min_sec, now_sec);
        let active_pressure_mask = self.pressure_level.load(Ordering::Acquire);
        self.monitor_calls.fetch_add(1, Ordering::Relaxed);
        Ok((active_pressure_mask, window_reclaimed))
    }

    /// Handles Darwin BSD syscall `#250 minherit(void *addr, size_t len, int inherit)`.
    pub fn handle_sys_minherit(&self, proc: &BsdProcess, frame: &TrapFrame) -> BsdResult<i64> {
        let addr = frame.arg0_rdi;
        let len = frame.arg1_rsi;
        let inherit = frame.arg2_rdx as i32;
        self.minherit_raw(proc.pid, addr, len, inherit)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#324 mlockall(int flags)` against `proc`'s resident VM pages
    /// and `RLIMIT_MEMLOCK` ceiling (`DEFAULT_RLIMIT_MEMLOCK_PAGES` when infinite).
    pub fn handle_sys_mlockall(&self, proc: &BsdProcess, frame: &TrapFrame) -> BsdResult<i64> {
        if proc.task.is_single_user_null_bootstrap() {
            return Err(Errno::Enosys);
        }
        let flags = frame.arg0_rdi as i32;
        let resident_pages = (proc.task.vm.lock().resident_page_count() as u64)
            .max(VM_MIN_MLOCKALL_RESIDENT_PAGES);
        let max_lockable_pages = match proc
            .vfs
            .rlimit_ledger
            .get_rlimit_pair(proc.pid, RLIMIT_MEMLOCK as u32)
        {
            Ok(pair) if pair.cur < RLIM_INFINITY => pair.cur / VM_PAGE_SIZE,
            _ => DEFAULT_RLIMIT_MEMLOCK_PAGES,
        };
        let _ = self.mlockall_raw(proc.pid, flags, resident_pages, max_lockable_pages)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#325 munlockall(void)`.
    pub fn handle_sys_munlockall(&self, proc: &BsdProcess, _frame: &TrapFrame) -> BsdResult<i64> {
        if proc.task.is_single_user_null_bootstrap() {
            return Err(Errno::Enosys);
        }
        let _ = self.munlockall_raw(proc.pid)?;
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#296 vm_pressure_monitor(int wait_for_pressure, int nsecs_monitored, uint32_t *pages_reclaimed)`.
    /// Writes `u32` `window_reclaimed_pages` to `frame.arg2_rdx` when non-null and returns `active_pressure_mask as i64`.
    pub fn handle_sys_vm_pressure_monitor(
        &self,
        proc: &BsdProcess,
        frame: &TrapFrame,
    ) -> BsdResult<i64> {
        let wait_for_pressure = (frame.arg0_rdi as i32) != 0;
        let raw_nsecs = frame.arg1_rsi as i32;
        if raw_nsecs < 0 {
            return Err(Errno::Einval);
        }
        let pages_reclaimed_va = frame.arg2_rdx;
        if pages_reclaimed_va != 0
            && (pages_reclaimed_va >= USER_VA_LIMIT
                || pages_reclaimed_va.saturating_add(VM_PRESSURE_U32_WIRE_LEN as u64)
                    > USER_VA_LIMIT)
        {
            return Err(Errno::Efault);
        }

        let now_sec = monotonic_ns() / VM_PRESSURE_NS_PER_SEC;
        let (active_mask, window_reclaimed) =
            self.vm_pressure_monitor_raw(wait_for_pressure, raw_nsecs as u32, now_sec)?;

        if pages_reclaimed_va != 0 {
            proc.task
                .vm
                .lock()
                .write_user_bytes(pages_reclaimed_va, &window_reclaimed.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
        }
        Ok(active_mask as i64)
    }

    /// Formats `sysctl kern.vm_pressure_inherit_summary` (`[1, 184]`) telemetry string.
    pub fn format_summary(&self) -> String {
        format!(
            "pressure_level={} reclaimed_pages={} monitor_calls={} minherit_calls={} inherit_none_regions={} mlockall_procs={} wired_pages={}",
            self.pressure_level.load(Ordering::Acquire),
            self.total_reclaimed_pages.load(Ordering::Relaxed),
            self.monitor_calls.load(Ordering::Relaxed),
            self.minherit_calls.load(Ordering::Relaxed),
            self.inherit_none_regions.load(Ordering::Acquire),
            self.mlock_table.active_count(),
            self.wired_pages.load(Ordering::Acquire),
        )
    }

    /// Alias for `format_summary()` matching `Phase20Hub` / `Phase21Hub` `sysctl` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }

    #[inline]
    pub fn active_pressure_level(&self) -> u32 {
        self.pressure_level.load(Ordering::Acquire)
    }

    #[inline]
    pub fn total_reclaimed_pages_count(&self) -> u64 {
        self.total_reclaimed_pages.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn monitor_calls_count(&self) -> u64 {
        self.monitor_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn wait_monitor_calls_count(&self) -> u64 {
        self.wait_monitor_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn minherit_calls_count(&self) -> u64 {
        self.minherit_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn inherit_none_regions_count(&self) -> u64 {
        self.inherit_none_regions.load(Ordering::Acquire)
    }

    #[inline]
    pub fn fork_inherit_applies_count(&self) -> u64 {
        self.fork_inherit_applies.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn mlockall_procs_count(&self) -> usize {
        self.mlock_table.active_count()
    }

    #[inline]
    pub fn wired_pages_count(&self) -> u64 {
        self.wired_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn lookup_mlockall_entry(&self, pid: u32) -> Option<MlockProcEntry> {
        if self.mlock_table.active_count() == 0 {
            return None;
        }
        self.mlock_table.read().get(&pid).copied()
    }
}
