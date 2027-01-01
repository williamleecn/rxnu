#![forbid(unsafe_code)]

//! Stage M103 (`v19.3.0`) — Darwin `#296 vm_pressure_monitor`, `#250 minherit`
//! (`VM_INHERIT_SHARE/COPY/NONE/DONATE_COPY`), and `#324/#325 mlockall/munlockall`
//! Virtual Memory Residency & Fork-Inheritance Governance + `sysctl [1, 184]` Subsystem.

#[path = "vm_pressure_inherit_ext.rs"]
mod vm_pressure_inherit_ext;

pub use crate::vm_pressure_inherit_consts::*;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::Errno;
use crate::proc::BsdProcess;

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
struct TrackedPidMap<V> {
    lock: IrqRwLock<BTreeMap<u32, V>>,
    active_pids: AtomicUsize,
}

struct TrackedPidMapWriteGuard<'a, V> {
    guard: IrqRwWriteGuard<'a, BTreeMap<u32, V>>,
    active_pids: &'a AtomicUsize,
}

impl<V> Deref for TrackedPidMapWriteGuard<'_, V> {
    type Target = BTreeMap<u32, V>;
    #[inline]
    fn deref(&self) -> &BTreeMap<u32, V> {
        &self.guard
    }
}

impl<V> DerefMut for TrackedPidMapWriteGuard<'_, V> {
    #[inline]
    fn deref_mut(&mut self) -> &mut BTreeMap<u32, V> {
        &mut self.guard
    }
}

impl<V> Drop for TrackedPidMapWriteGuard<'_, V> {
    fn drop(&mut self) {
        self.active_pids.store(self.guard.len(), Ordering::Release);
    }
}

impl<V> TrackedPidMap<V> {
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
    fn read(&self) -> IrqRwReadGuard<'_, BTreeMap<u32, V>> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> TrackedPidMapWriteGuard<'_, V> {
        TrackedPidMapWriteGuard {
            guard: self.lock.write(),
            active_pids: &self.active_pids,
        }
    }
}

/// Kernel-wide Darwin `#296 vm_pressure_monitor`, `#250 minherit`, and `#324/#325 mlockall/munlockall`
/// subsystem backed by `IrqRwLock` tables and lock-free atomic telemetry counters.
pub struct VmPressureInheritSubsystem {
    regions: TrackedPidMap<Vec<InheritRegion>>,
    mlock_table: TrackedPidMap<MlockProcEntry>,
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
            regions: TrackedPidMap::new(),
            mlock_table: TrackedPidMap::new(),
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
        if self.regions.active_count() == 0 {
            return VmInheritPolicy::Copy;
        }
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
        if self.regions.active_count() == 0 {
            return Vec::new();
        }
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
