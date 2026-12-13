#![forbid(unsafe_code)]

//! Stage M103 (`v19.3.0`) — Darwin `#296 vm_pressure_monitor`, `#250 minherit`
//! (`VM_INHERIT_SHARE/COPY/NONE/DONATE_COPY`), and `#324/#325 mlockall/munlockall`
//! Virtual Memory Residency & Fork-Inheritance Governance + `sysctl [1, 184]` Subsystem.

pub use crate::vm_pressure_inherit_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::rlimit_ledger_consts::{RLIMIT_MEMLOCK, RLIM_INFINITY};

/// BSD syscall register frame alias matching `rxnu_hal::arch::SyscallFrame`.
pub type TrapFrame = SyscallFrame;

/// Darwin Mach/BSD per-region fork address-space inheritance policy (`xnu/bsd/sys/mman.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmInheritPolicy {
    Share,
    Copy,
    None,
    DonateCopy,
}

impl VmInheritPolicy {
    /// Converts a raw `VM_INHERIT_*` (`0..=3`) integer selector into a typed `VmInheritPolicy`.
    #[inline]
    pub const fn from_raw(inherit: i32) -> Option<Self> {
        match inherit {
            VM_INHERIT_SHARE => Some(Self::Share),
            VM_INHERIT_COPY => Some(Self::Copy),
            VM_INHERIT_NONE => Some(Self::None),
            VM_INHERIT_DONATE_COPY => Some(Self::DonateCopy),
            _ => None,
        }
    }

    /// Returns the raw Darwin `VM_INHERIT_*` (`0..=3`) selector value.
    #[inline]
    pub const fn as_raw(self) -> i32 {
        match self {
            Self::Share => VM_INHERIT_SHARE,
            Self::Copy => VM_INHERIT_COPY,
            Self::None => VM_INHERIT_NONE,
            Self::DonateCopy => VM_INHERIT_DONATE_COPY,
        }
    }
}

/// Page-aligned virtual address interval governed by an explicit `#250 minherit` policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InheritRegion {
    pub start_va: u64,
    pub len: u64,
    pub policy: VmInheritPolicy,
}

impl InheritRegion {
    /// Exclusive upper virtual address bound (`start_va + len`) of this region.
    #[inline]
    pub const fn end_va(&self) -> u64 {
        self.start_va.saturating_add(self.len)
    }
}

/// Computed `fork()` address-space inheritance plan for a newly forked child process.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForkInheritancePlan {
    pub shared_regions: Vec<(u64, u64)>,
    pub stripped_none_regions: Vec<(u64, u64)>,
    pub copy_regions: Vec<(u64, u64)>,
}

/// Per-process `#324 mlockall` residency wiring record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlockProcEntry {
    pub flags: i32,
    pub wired_pages: u64,
}

/// Single page-reclamation sample recorded from `vfs_purge`, Jetsam, or `VirtIO-Balloon`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimEvent {
    pub timestamp_sec: u64,
    pub pages_reclaimed: u32,
    pub pressure_level: u32,
}

impl ReclaimEvent {
    const ZERO: Self = Self {
        timestamp_sec: 0,
        pages_reclaimed: 0,
        pressure_level: VM_PRESSURE_LEVEL_NORMAL,
    };
}

struct PressureRing {
    slots: [ReclaimEvent; PRESSURE_RING_CAPACITY],
    head: usize,
    len: usize,
}

impl PressureRing {
    const fn new() -> Self {
        Self {
            slots: [ReclaimEvent::ZERO; PRESSURE_RING_CAPACITY],
            head: 0,
            len: 0,
        }
    }

    fn push(&mut self, event: ReclaimEvent) {
        if self.len < PRESSURE_RING_CAPACITY {
            let idx = (self.head + self.len) % PRESSURE_RING_CAPACITY;
            self.slots[idx] = event;
            self.len += 1;
        } else {
            self.slots[self.head] = event;
            self.head = (self.head + 1) % PRESSURE_RING_CAPACITY;
        }
    }

    fn sum_reclaimed_in_window(&self, min_sec: u64, now_sec: u64) -> u32 {
        let mut sum = 0u32;
        let mut i = 0usize;
        while i < self.len {
            let idx = (self.head + i) % PRESSURE_RING_CAPACITY;
            let ev = self.slots[idx];
            if ev.timestamp_sec >= min_sec && ev.timestamp_sec <= now_sec {
                sum = sum.saturating_add(ev.pages_reclaimed);
            }
            i += 1;
        }
        sum
    }
}

/// Kernel-wide Darwin `#296 vm_pressure_monitor`, `#250 minherit`, and `#324/#325 mlockall/munlockall`
/// subsystem backed by `IrqRwLock` tables and lock-free atomic telemetry counters.
pub struct VmPressureInheritSubsystem {
    regions: IrqRwLock<BTreeMap<u32, Vec<InheritRegion>>>,
    mlock_table: IrqRwLock<BTreeMap<u32, MlockProcEntry>>,
    pressure_ring: IrqRwLock<PressureRing>,
    pressure_level: AtomicU32,
    total_reclaimed_pages: AtomicU64,
    monitor_calls: AtomicU64,
    wait_monitor_calls: AtomicU64,
    minherit_calls: AtomicU64,
    inherit_none_regions: AtomicU64,
    fork_inherit_applies: AtomicU64,
    wired_pages: AtomicU64,
}

impl Default for VmPressureInheritSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VmPressureInheritSubsystem {
    /// Creates an empty `VmPressureInheritSubsystem` at `VM_PRESSURE_LEVEL_NORMAL` (`0`).
    pub const fn new() -> Self {
        Self {
            regions: IrqRwLock::new(BTreeMap::new()),
            mlock_table: IrqRwLock::new(BTreeMap::new()),
            pressure_ring: IrqRwLock::new(PressureRing::new()),
            pressure_level: AtomicU32::new(VM_PRESSURE_LEVEL_NORMAL),
            total_reclaimed_pages: AtomicU64::new(0),
            monitor_calls: AtomicU64::new(0),
            wait_monitor_calls: AtomicU64::new(0),
            minherit_calls: AtomicU64::new(0),
            inherit_none_regions: AtomicU64::new(0),
            fork_inherit_applies: AtomicU64::new(0),
            wired_pages: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `num` is one of `#250 minherit`, `#296 vm_pressure_monitor`,
    /// `#324 mlockall`, or `#325 munlockall`.
    #[inline]
    pub const fn is_vm_pressure_inherit_syscall(num: u32) -> bool {
        matches!(
            num,
            SYS_MINHERIT | SYS_VM_PRESSURE_MONITOR | SYS_MLOCKALL | SYS_MUNLOCKALL
        )
    }

    /// Applies Darwin `#250 minherit` policy to `[addr, addr + page_round(len))` for `pid`.
    /// Validates 4 KiB page alignment of `addr`, `len > 0`, `addr + aligned_len <= USER_VA_LIMIT`,
    /// and `inherit` in `0..=3`, splitting/updating overlapping `InheritRegion`s and tracking
    /// `VM_INHERIT_NONE` regions (`arc4random` zero-on-fork safety).
    pub fn minherit_raw(&self, pid: u32, addr: u64, len: u64, inherit: i32) -> Result<(), Errno> {
        if (addr & VM_PAGE_MASK) != 0 || len == 0 || addr >= USER_VA_LIMIT {
            return Err(Errno::Einval);
        }
        let aligned_len = len
            .checked_add(VM_PAGE_MASK)
            .ok_or(Errno::Einval)?
            & !VM_PAGE_MASK;
        let end_va = addr.checked_add(aligned_len).ok_or(Errno::Einval)?;
        if end_va > USER_VA_LIMIT {
            return Err(Errno::Einval);
        }
        let policy = VmInheritPolicy::from_raw(inherit).ok_or(Errno::Einval)?;

        {
            let mut map = self.regions.write();
            let list = map.entry(pid).or_default();
            let old_none = list
                .iter()
                .filter(|r| r.policy == VmInheritPolicy::None)
                .count() as u64;

            let mut next = Vec::with_capacity(list.len() + 2);
            for &r in list.iter() {
                let r_end = r.end_va();
                if r_end <= addr || r.start_va >= end_va {
                    next.push(r);
                } else {
                    if r.start_va < addr {
                        next.push(InheritRegion {
                            start_va: r.start_va,
                            len: addr - r.start_va,
                            policy: r.policy,
                        });
                    }
                    if r_end > end_va {
                        next.push(InheritRegion {
                            start_va: end_va,
                            len: r_end - end_va,
                            policy: r.policy,
                        });
                    }
                }
            }
            next.push(InheritRegion {
                start_va: addr,
                len: aligned_len,
                policy,
            });
            next.sort_unstable_by_key(|r| r.start_va);

            let new_none = next
                .iter()
                .filter(|r| r.policy == VmInheritPolicy::None)
                .count() as u64;
            *list = next;
            self.adjust_none_region_counter(old_none, new_none);
        }

        self.minherit_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Queries the effective `VmInheritPolicy` governing `addr` in `pid` (defaults to `Copy`).
    pub fn query_region_policy(&self, pid: u32, addr: u64) -> VmInheritPolicy {
        let map = self.regions.read();
        let Some(list) = map.get(&pid) else {
            return VmInheritPolicy::Copy;
        };
        for r in list.iter() {
            if addr >= r.start_va && addr < r.end_va() {
                return r.policy;
            }
        }
        VmInheritPolicy::Copy
    }

    /// Returns a cloned snapshot of all explicit `InheritRegion`s registered for `pid`.
    pub fn regions_for_pid(&self, pid: u32) -> Vec<InheritRegion> {
        self.regions.read().get(&pid).cloned().unwrap_or_default()
    }

    /// Propagates `parent_pid` fork-inheritance rules to `child_pid`:
    /// - `Share` -> cloned as `Share` into `child_pid` and recorded in `shared_regions`
    /// - `Copy` / `DonateCopy` -> cloned as `Copy` into `child_pid` and recorded in `copy_regions`
    /// - `None` -> stripped from `child_pid` and returned in `stripped_none_regions` for child unmap/zeroing.
    pub fn apply_fork_inheritance(&self, parent_pid: u32, child_pid: u32) -> ForkInheritancePlan {
        let mut plan = ForkInheritancePlan::default();
        {
            let mut map = self.regions.write();
            let parent_list = map.get(&parent_pid).cloned().unwrap_or_default();
            let mut child_list = Vec::with_capacity(parent_list.len());

            for r in parent_list {
                match r.policy {
                    VmInheritPolicy::Share => {
                        plan.shared_regions.push((r.start_va, r.len));
                        child_list.push(InheritRegion {
                            start_va: r.start_va,
                            len: r.len,
                            policy: VmInheritPolicy::Share,
                        });
                    }
                    VmInheritPolicy::Copy | VmInheritPolicy::DonateCopy => {
                        plan.copy_regions.push((r.start_va, r.len));
                        child_list.push(InheritRegion {
                            start_va: r.start_va,
                            len: r.len,
                            policy: VmInheritPolicy::Copy,
                        });
                    }
                    VmInheritPolicy::None => {
                        plan.stripped_none_regions.push((r.start_va, r.len));
                    }
                }
            }

            let old_child_none = map
                .get(&child_pid)
                .map(|l| {
                    l.iter()
                        .filter(|r| r.policy == VmInheritPolicy::None)
                        .count() as u64
                })
                .unwrap_or(0);

            if child_list.is_empty() {
                map.remove(&child_pid);
            } else {
                map.insert(child_pid, child_list);
            }
            self.adjust_none_region_counter(old_child_none, 0);
        }

        self.fork_inherit_applies.fetch_add(1, Ordering::Relaxed);
        plan
    }

    /// Applies `apply_fork_inheritance` and unmaps every `VM_INHERIT_NONE` range from `child`'s VM space.
    pub fn apply_fork_inheritance_to_child_vm(
        &self,
        parent_pid: u32,
        child: &BsdProcess,
    ) -> ForkInheritancePlan {
        let plan = self.apply_fork_inheritance(parent_pid, child.pid);
        if !plan.stripped_none_regions.is_empty() {
            let mut vm = child.task.vm.lock();
            for &(start_va, len) in &plan.stripped_none_regions {
                let _ = vm.unmap_range(start_va, len as usize);
            }
        }
        plan
    }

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
        {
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
    pub fn record_reclaim_event(&self, timestamp_sec: u64, pages_reclaimed: u32, pressure_level: u32) {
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
            self.mlock_table.read().len(),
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
        self.mlock_table.read().len()
    }

    #[inline]
    pub fn wired_pages_count(&self) -> u64 {
        self.wired_pages.load(Ordering::Acquire)
    }

    #[inline]
    pub fn lookup_mlockall_entry(&self, pid: u32) -> Option<MlockProcEntry> {
        self.mlock_table.read().get(&pid).copied()
    }

    #[inline]
    fn adjust_none_region_counter(&self, old_none: u64, new_none: u64) {
        if new_none >= old_none {
            let delta = new_none - old_none;
            if delta > 0 {
                self.inherit_none_regions.fetch_add(delta, Ordering::Release);
            }
        } else {
            self.inherit_none_regions
                .fetch_sub(old_none - new_none, Ordering::Release);
        }
    }
}
