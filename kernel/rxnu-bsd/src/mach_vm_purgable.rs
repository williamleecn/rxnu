#![forbid(unsafe_code)]

//! Stage M121 (`v23.1.0`) — Darwin XNU Mach VM `4800` Extended Subsystem (`MIG 4803..4820`) &
//! Stateful 4-State `Trap #11` (`_kernelrpc_mach_vm_purgable_control_trap` / `MIG 4818`)
//! Purgeable Memory Engine + `sysctl kern.mach_vm_mig_summary` (`[1, 202]`).

#[path = "mach_vm_purgable_p63.rs"]
mod mach_vm_purgable_p63;

pub use crate::mach_vm_purgable_consts::*;

use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

/// Tracked per-`(pid, page_va)` Darwin purgeable VM object record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurgableRegionEntry {
    /// Full `vm_purgable_t` state word (base state `0..=3` + volatile group `0..=7` + ordering flags).
    pub state: i32,
    /// Size of the tracked purgeable region in 4 KiB pages (`>= 1`).
    pub pages: u64,
}

impl PurgableRegionEntry {
    /// Returns the 2-bit base purgeable state (`VM_PURGABLE_NONVOLATILE/VOLATILE/EMPTY/DENY`).
    #[inline]
    pub const fn base_state(&self) -> i32 {
        self.state & VM_PURGABLE_STATE_MASK
    }

    /// Returns the 3-bit volatile priority group index (`0..=7`).
    #[inline]
    pub const fn volatile_group(&self) -> usize {
        (((self.state & VM_VOLATILE_GROUP_MASK) >> VM_VOLATILE_GROUP_SHIFT) as usize) & 7
    }

    /// Returns `true` when queued with `VM_PURGABLE_ORDERING_OBSOLETE` (FIFO) ordering.
    #[inline]
    pub const fn is_fifo(&self) -> bool {
        (self.state & VM_PURGABLE_ORDERING_OBSOLETE) != 0
    }
}

/// Kernel-wide Darwin Mach VM `4800` Extended Subsystem & Stateful 4-State `Trap #11`
/// (`_kernelrpc_mach_vm_purgable_control_trap` / `MIG 4818 mach_vm_purgable_control`)
/// Purgeable Memory Engine backed by `IrqRwLock` region tables and atomic `sysctl [1, 202]` counters.
struct CountedWriteGuard<'a, T> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active: &'a AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for CountedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &*self.guard
    }
}

impl<T> core::ops::DerefMut for CountedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut *self.guard
    }
}

impl<T> Drop for CountedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active.store((self.len_fn)(&*self.guard), Ordering::Release);
    }
}

struct CountedRwLock<T> {
    inner: IrqRwLock<T>,
    active: AtomicUsize,
    len_fn: fn(&T) -> usize,
}

impl<T> CountedRwLock<T> {
    const fn new(val: T, len_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(val),
            active: AtomicUsize::new(0),
            len_fn,
        }
    }

    #[inline]
    fn active(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> CountedWriteGuard<'_, T> {
        CountedWriteGuard {
            guard: self.inner.write(),
            active: &self.active,
            len_fn: self.len_fn,
        }
    }
}

fn regions_len(m: &BTreeMap<(u32, u64), PurgableRegionEntry>) -> usize { m.len() }

pub struct MachVmPurgableSubsystem {
    regions: CountedRwLock<BTreeMap<(u32, u64), PurgableRegionEntry>>,
    purgable_calls: AtomicU64,
    purge_all_ops: AtomicU64,
    purged_pages_total: AtomicU64,
    purgeable_pages_live: AtomicU64,
    volatile_pages_live: AtomicU64,
    vm_mig_ops: AtomicU64,
}

impl Default for MachVmPurgableSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl MachVmPurgableSubsystem {
    /// Constructs an empty `MachVmPurgableSubsystem` with all gauges and atomic counters at `0`.
    pub const fn new() -> Self {
        Self {
            regions: CountedRwLock::new(BTreeMap::new(), regions_len),
            purgable_calls: AtomicU64::new(0),
            purge_all_ops: AtomicU64::new(0),
            purged_pages_total: AtomicU64::new(0),
            purgeable_pages_live: AtomicU64::new(0),
            volatile_pages_live: AtomicU64::new(0),
            vm_mig_ops: AtomicU64::new(0),
        }
    }

    /// Returns `true` when `msgh_id` belongs to the Darwin `mach_vm` (`4800..=4820`) MIG subsystem.
    #[inline]
    pub const fn is_mach_vm_mig_routine(msgh_id: u32) -> bool {
        msgh_id >= MIG_MACH_VM_ALLOCATE && msgh_id <= MIG_MACH_VM_PAGE_RANGE_QUERY
    }

    /// Increments the `vm_mig_ops` telemetry counter for a `MIG 4800` Mach VM routine dispatch.
    #[inline]
    pub fn record_vm_mig_op(&self) {
        self.vm_mig_ops.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn live_purgeable_pages(&self) -> u64 {
        self.purgeable_pages_live.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn live_volatile_pages(&self) -> u64 {
        self.volatile_pages_live.load(Ordering::Relaxed)
    }

    #[inline]
    fn atomic_sat_sub(a: &AtomicU64, delta: u64) {
        let mut cur = a.load(Ordering::Relaxed);
        while let Err(actual) = a.compare_exchange_weak(
            cur,
            cur.saturating_sub(delta),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = actual;
        }
    }

    fn adjust_live_page_gauges(&self, old_entry: Option<PurgableRegionEntry>, new_entry: Option<PurgableRegionEntry>) {
        if let Some(old) = old_entry {
            Self::atomic_sat_sub(&self.purgeable_pages_live, old.pages);
            if old.base_state() == VM_PURGABLE_VOLATILE {
                Self::atomic_sat_sub(&self.volatile_pages_live, old.pages);
            }
        }
        if let Some(cur) = new_entry {
            self.purgeable_pages_live.fetch_add(cur.pages, Ordering::Relaxed);
            if cur.base_state() == VM_PURGABLE_VOLATILE {
                self.volatile_pages_live.fetch_add(cur.pages, Ordering::Relaxed);
            }
        }
    }

    /// Queries the stored full `vm_purgable_t` state for `(pid, address)` without incrementing
    /// syscall counters (`VM_PURGABLE_NONVOLATILE` if not yet tracked).
    pub fn lookup_region_state(&self, pid: u32, address: u64) -> i32 {
        if self.regions.active() == 0 {
            return VM_PURGABLE_NONVOLATILE;
        }
        let page_va = address & !MACH_VM_PAGE_MASK;
        self.regions
            .read()
            .get(&(pid, page_va))
            .map_or(VM_PURGABLE_NONVOLATILE, |entry| entry.state)
    }

    /// Executes the authentic XNU `osfmk/vm/vm_purgeable.c` (`vm_object_purgable_control`)
    /// 4-state purgeable memory state machine for `(pid, address)`.
    pub fn purgable_control_raw(
        &self,
        caller_euid: u32,
        pid: u32,
        address: u64,
        control: i32,
        in_out_state: i32,
        region_pages: u64,
    ) -> Result<i32, KernReturn> {
        let page_va = address & !MACH_VM_PAGE_MASK;

        match control {
            VM_PURGABLE_GET_STATE => {
                if page_va == 0 {
                    return Err(KernReturn::InvalidAddress);
                }
                let cur_state = if self.regions.active() == 0 {
                    VM_PURGABLE_NONVOLATILE
                } else {
                    self.regions
                        .read()
                        .get(&(pid, page_va))
                        .map_or(VM_PURGABLE_NONVOLATILE, |entry| entry.state)
                };
                self.purgable_calls.fetch_add(1, Ordering::Relaxed);
                Ok(cur_state)
            }
            VM_PURGABLE_SET_STATE | VM_PURGABLE_SET_STATE_FROM_KERNEL => {
                if page_va == 0 {
                    return Err(KernReturn::InvalidAddress);
                }
                let target_base = in_out_state & VM_PURGABLE_STATE_MASK;
                let group =
                    (((in_out_state & VM_VOLATILE_GROUP_MASK) >> VM_VOLATILE_GROUP_SHIFT) as usize)
                        & 7;
                let is_fifo = (in_out_state & VM_PURGABLE_ORDERING_OBSOLETE) != 0;

                let mut table = self.regions.write();
                let (old_state, pages) = match table.get(&(pid, page_va)).copied() {
                    Some(prev) => (
                        prev.state,
                        if region_pages > 0 {
                            region_pages
                        } else {
                            prev.pages.max(1)
                        },
                    ),
                    None => (VM_PURGABLE_NONVOLATILE, region_pages.max(1)),
                };
                let old_base = old_state & VM_PURGABLE_STATE_MASK;

                if old_base == VM_PURGABLE_DENY && target_base != VM_PURGABLE_DENY {
                    return Err(KernReturn::InvalidArgument);
                }

                let new_state = if old_base == VM_PURGABLE_EMPTY {
                    match target_base {
                        VM_PURGABLE_VOLATILE => VM_PURGABLE_EMPTY,
                        VM_PURGABLE_NONVOLATILE => VM_PURGABLE_NONVOLATILE,
                        VM_PURGABLE_DENY => VM_PURGABLE_DENY,
                        _ => VM_PURGABLE_EMPTY,
                    }
                } else if target_base == VM_PURGABLE_VOLATILE {
                    let group_bits =
                        ((group as i32) << VM_VOLATILE_GROUP_SHIFT) & VM_VOLATILE_GROUP_MASK;
                    let order_bits = if is_fifo {
                        VM_PURGABLE_ORDERING_OBSOLETE
                    } else {
                        VM_PURGABLE_ORDERING_NORMAL
                    };
                    let extra_bits = in_out_state
                        & (VM_PURGABLE_BEHAVIOR_MASK
                            | VM_PURGABLE_DEBUG_MASK
                            | VM_PURGABLE_NO_AGING_MASK);
                    VM_PURGABLE_VOLATILE | group_bits | order_bits | extra_bits
                } else {
                    target_base
                };

                let next_entry = PurgableRegionEntry {
                    state: new_state,
                    pages,
                };
                let prev_entry = table.insert((pid, page_va), next_entry);
                self.adjust_live_page_gauges(prev_entry, Some(next_entry));
                drop(table);

                self.purgable_calls.fetch_add(1, Ordering::Relaxed);
                Ok(old_state)
            }
            VM_PURGABLE_PURGE_ALL => {
                if caller_euid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                let mut purged_pages = 0u64;
                if self.regions.active() > 0 {
                    let mut table = self.regions.write();
                    for entry in table.values_mut() {
                        if entry.base_state() == VM_PURGABLE_VOLATILE {
                            purged_pages = purged_pages.saturating_add(entry.pages);
                            entry.state = VM_PURGABLE_EMPTY;
                        }
                    }
                }
                if purged_pages > 0 {
                    self.purged_pages_total
                        .fetch_add(purged_pages, Ordering::Relaxed);
                }
                self.purge_all_ops.fetch_add(1, Ordering::Relaxed);
                self.purgable_calls.fetch_add(1, Ordering::Relaxed);
                Ok(0)
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    /// Computes the 8-group (`VM_VOLATILE_GROUP_0..7`) FIFO/LIFO volatile page ledger for `pid`.
    pub fn group_ledger_for_pid(&self, pid: u32) -> PurgableGroupLedger {
        let mut ledger = PurgableGroupLedger::new();
        if self.regions.active() == 0 {
            return ledger;
        }
        let table = self.regions.read();
        for (&(entry_pid, _), entry) in table.range((pid, 0)..=(pid, u64::MAX)) {
            if entry_pid == pid && entry.base_state() == VM_PURGABLE_VOLATILE {
                let grp = entry.volatile_group();
                if entry.is_fifo() {
                    ledger.fifo_pages[grp] = ledger.fifo_pages[grp].saturating_add(entry.pages);
                } else {
                    ledger.lifo_pages[grp] = ledger.lifo_pages[grp].saturating_add(entry.pages);
                }
            }
        }
        ledger
    }

    /// Computes the global 8-group (`VM_VOLATILE_GROUP_0..7`) FIFO/LIFO volatile page ledger
    /// summed across all active processes.
    pub fn global_group_ledger(&self) -> PurgableGroupLedger {
        let mut ledger = PurgableGroupLedger::new();
        if self.regions.active() == 0 {
            return ledger;
        }
        let table = self.regions.read();
        for entry in table.values() {
            if entry.base_state() == VM_PURGABLE_VOLATILE {
                let grp = entry.volatile_group();
                if entry.is_fifo() {
                    ledger.fifo_pages[grp] = ledger.fifo_pages[grp].saturating_add(entry.pages);
                } else {
                    ledger.lifo_pages[grp] = ledger.lifo_pages[grp].saturating_add(entry.pages);
                }
            }
        }
        ledger
    }
}
