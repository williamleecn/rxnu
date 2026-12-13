#![forbid(unsafe_code)]

//! Stage M121 (`v23.1.0`) — Darwin XNU Mach VM `4800` Extended Subsystem (`MIG 4803..4820`) &
//! Stateful 4-State `Trap #11` (`_kernelrpc_mach_vm_purgable_control_trap` / `MIG 4818`)
//! Purgeable Memory Engine + `sysctl kern.mach_vm_mig_summary` (`[1, 202]`).

pub use crate::mach_vm_purgable_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KernReturn;

use crate::proc::BsdProcess;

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
pub struct MachVmPurgableSubsystem {
    regions: IrqRwLock<BTreeMap<(u32, u64), PurgableRegionEntry>>,
    purgable_calls: AtomicU64,
    purge_all_ops: AtomicU64,
    purged_pages_total: AtomicU64,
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
            regions: IrqRwLock::new(BTreeMap::new()),
            purgable_calls: AtomicU64::new(0),
            purge_all_ops: AtomicU64::new(0),
            purged_pages_total: AtomicU64::new(0),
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

    /// Queries the stored full `vm_purgable_t` state for `(pid, address)` without incrementing
    /// syscall counters (`VM_PURGABLE_NONVOLATILE` if not yet tracked).
    pub fn lookup_region_state(&self, pid: u32, address: u64) -> i32 {
        let page_va = address & !MACH_VM_PAGE_MASK;
        self.regions
            .read()
            .get(&(pid, page_va))
            .map_or(VM_PURGABLE_NONVOLATILE, |entry| entry.state)
    }

    /// Executes the authentic XNU `osfmk/vm/vm_purgeable.c` (`vm_object_purgable_control`)
    /// 4-state purgeable memory state machine for `(pid, address)`:
    /// - `VM_PURGABLE_GET_STATE (1)`: returns stored full state (`VM_PURGABLE_NONVOLATILE` default).
    /// - `VM_PURGABLE_SET_STATE (0)` | `VM_PURGABLE_SET_STATE_FROM_KERNEL (3)`:
    ///   enforces `VM_PURGABLE_DENY` permanence (`InvalidArgument` if leaving `DENY`), preserves
    ///   `VM_PURGABLE_EMPTY` on `EMPTY -> VOLATILE`, transitions `EMPTY -> NONVOLATILE` while
    ///   returning `old_state` (`VM_PURGABLE_EMPTY`) so userland regenerates purged cache data,
    ///   updates the `(pid, page_va)` volatile group ledger, and returns `Ok(old_state)`.
    /// - `VM_PURGABLE_PURGE_ALL (2)`: requires `caller_euid == 0` (`NoAccess` otherwise),
    ///   transitions every `VM_PURGABLE_VOLATILE` region across the ledger to `VM_PURGABLE_EMPTY`,
    ///   accumulates purged pages into `purged_pages_total`, and returns `Ok(0)`.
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
                let cur_state = self
                    .regions
                    .read()
                    .get(&(pid, page_va))
                    .map_or(VM_PURGABLE_NONVOLATILE, |entry| entry.state);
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
                    let group_bits = ((group as i32) << VM_VOLATILE_GROUP_SHIFT) & VM_VOLATILE_GROUP_MASK;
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

                table.insert(
                    (pid, page_va),
                    PurgableRegionEntry {
                        state: new_state,
                        pages,
                    },
                );
                drop(table);

                self.purgable_calls.fetch_add(1, Ordering::Relaxed);
                Ok(old_state)
            }
            VM_PURGABLE_PURGE_ALL => {
                if caller_euid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                let mut purged_pages = 0u64;
                {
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

    /// Implements `MIG 4807 mach_vm_copy` within `proc.task.vm`, validating `size <= 16 MiB`,
    /// copying `size` bytes from `src_va` to `dst_va`, and incrementing `vm_mig_ops`.
    pub fn mach_vm_copy_for_proc(
        &self,
        proc: &BsdProcess,
        src_va: u64,
        size: usize,
        dst_va: u64,
    ) -> Result<(), KernReturn> {
        if size > MACH_VM_COPY_MAX_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if src_va == 0 || dst_va == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        if size > 0 {
            let mut vm = proc.task.vm.lock();
            let buf = vm.read_user_bytes(src_va, size)?;
            vm.write_user_bytes(dst_va, &buf)?;
        }
        self.vm_mig_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Implements `MIG 4808 mach_vm_read_overwrite` within `proc.task.vm`, copying `size` bytes
    /// from `src_va` to `dst_va`, writing `size` into `*out_size`, and incrementing `vm_mig_ops`.
    pub fn mach_vm_read_overwrite_for_proc(
        &self,
        proc: &BsdProcess,
        src_va: u64,
        size: usize,
        dst_va: u64,
        out_size: &mut u64,
    ) -> Result<(), KernReturn> {
        self.mach_vm_copy_for_proc(proc, src_va, size, dst_va)?;
        *out_size = size as u64;
        Ok(())
    }

    /// Implements `MIG 4814 mach_vm_page_query` for a single 4 KiB page containing `addr`
    /// in `proc.task.vm`, incrementing `vm_mig_ops` and returning its `VM_PAGE_QUERY_*` disposition.
    pub fn mach_vm_page_query_for_proc(&self, proc: &BsdProcess, addr: u64) -> u32 {
        let page_va = addr & !MACH_VM_PAGE_MASK;
        let is_present = {
            let vm = proc.task.vm.lock();
            match vm.query_vm_region(page_va) {
                Some((vma_start, vma_size, prot)) => {
                    page_va >= vma_start
                        && page_va < vma_start.saturating_add(vma_size)
                        && !prot.is_none()
                }
                None => false,
            }
        };
        self.vm_mig_ops.fetch_add(1, Ordering::Relaxed);
        if is_present {
            VM_PAGE_QUERY_PAGE_PRESENT
        } else {
            0
        }
    }

    /// Implements `MIG 4820 mach_vm_page_range_query` across `addr..addr + size` (clamped to
    /// `*disp_count_in_out`), writing little-endian `u32` `VM_PAGE_QUERY_PAGE_PRESENT` dispositions
    /// to `disp_va` in `proc.task.vm`, updating `*disp_count_in_out`, and incrementing `vm_mig_ops`.
    pub fn mach_vm_page_range_query_for_proc(
        &self,
        proc: &BsdProcess,
        addr: u64,
        size: u64,
        disp_va: u64,
        disp_count_in_out: &mut u64,
    ) -> Result<(), KernReturn> {
        if size == 0 || *disp_count_in_out == 0 {
            *disp_count_in_out = 0;
            self.vm_mig_ops.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        if disp_va == 0 {
            return Err(KernReturn::InvalidArgument);
        }

        let start_page = addr & !MACH_VM_PAGE_MASK;
        let end_addr = addr.checked_add(size).ok_or(KernReturn::InvalidAddress)?;
        let end_page = end_addr
            .checked_add(MACH_VM_PAGE_MASK)
            .ok_or(KernReturn::InvalidAddress)?
            & !MACH_VM_PAGE_MASK;
        let span_pages = (end_page - start_page) / MACH_VM_PAGE_SIZE;
        let count = span_pages
            .min(*disp_count_in_out)
            .min(MACH_VM_RANGE_QUERY_MAX_PAGES);

        let mut out_bytes = Vec::with_capacity((count as usize) * MACH_VM_DISP_WORD_BYTES);
        {
            let mut vm = proc.task.vm.lock();
            let mut idx = 0u64;
            while idx < count {
                let page_va = start_page + idx * MACH_VM_PAGE_SIZE;
                let is_present = match vm.query_vm_region(page_va) {
                    Some((vma_start, vma_size, prot)) => {
                        page_va >= vma_start
                            && page_va < vma_start.saturating_add(vma_size)
                            && !prot.is_none()
                    }
                    None => false,
                };
                let disp = if is_present {
                    VM_PAGE_QUERY_PAGE_PRESENT
                } else {
                    0
                };
                out_bytes.extend_from_slice(&disp.to_le_bytes());
                idx += 1;
            }
            if !out_bytes.is_empty() {
                vm.write_user_bytes(disp_va, &out_bytes)?;
            }
        }

        *disp_count_in_out = count;
        self.vm_mig_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Handles Darwin Mach `Trap -11` (`0x0100_000B` `_kernelrpc_mach_vm_purgable_control_trap`):
    /// `(target_port = rdi as u32, address = rsi, control = rdx as i32, state_uptr = r10)`.
    pub fn handle_trap_vm_purgable_control(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target_port = frame.arg0_rdi as u32;
        let address = frame.arg1_rsi;
        let control = frame.arg2_rdx as i32;
        let state_uptr = frame.arg3_r10;

        if target_port == 0 || state_uptr == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }

        let (in_state, region_pages) = {
            let mut vm = proc.task.vm.lock();
            let raw = match vm.read_user_bytes(state_uptr, MACH_VM_STATE_WORD_BYTES) {
                Ok(b) => b,
                Err(kr) => return kr.code() as i64,
            };
            let st = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let page_va = address & !MACH_VM_PAGE_MASK;
            let pages = if page_va != 0 {
                match vm.query_vm_region(page_va) {
                    Some((vma_start, vma_size, _))
                        if page_va >= vma_start
                            && page_va < vma_start.saturating_add(vma_size) =>
                    {
                        ((vma_start + vma_size - page_va) / MACH_VM_PAGE_SIZE).max(1)
                    }
                    _ => 1,
                }
            } else {
                1
            };
            (st, pages)
        };

        let caller_euid = proc.euid.load(Ordering::Acquire);
        let out_state = match self.purgable_control_raw(
            caller_euid,
            proc.pid,
            address,
            control,
            in_state,
            region_pages,
        ) {
            Ok(s) => s,
            Err(kr) => return kr.code() as i64,
        };

        if let Err(kr) = proc
            .task
            .vm
            .lock()
            .write_user_bytes(state_uptr, &out_state.to_le_bytes())
        {
            return kr.code() as i64;
        }

        KernReturn::Success.code() as i64
    }

    /// Releases all tracked purgeable memory regions belonging to exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        let mut table = self.regions.write();
        let keys: Vec<(u32, u64)> = table
            .range((pid, 0)..=(pid, u64::MAX))
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            table.remove(&key);
        }
    }

    /// Returns the total number of actively tracked purgeable VM regions across all processes.
    #[inline]
    pub fn tracked_regions_count(&self) -> usize {
        self.regions.read().len()
    }

    /// Returns the live count of 4 KiB pages currently in `VM_PURGABLE_VOLATILE` state.
    pub fn volatile_pages_count(&self) -> u64 {
        let table = self.regions.read();
        let mut pages = 0u64;
        for entry in table.values() {
            if entry.base_state() == VM_PURGABLE_VOLATILE {
                pages = pages.saturating_add(entry.pages);
            }
        }
        pages
    }

    /// Returns the live count of tracked regions currently in `VM_PURGABLE_EMPTY` (purged) state.
    pub fn empty_regions_count(&self) -> usize {
        self.regions
            .read()
            .values()
            .filter(|entry| entry.base_state() == VM_PURGABLE_EMPTY)
            .count()
    }

    /// Returns the cumulative count of successful `purgable_control` operations.
    #[inline]
    pub fn purgable_calls_count(&self) -> u64 {
        self.purgable_calls.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of privileged `VM_PURGABLE_PURGE_ALL` sweeps executed.
    #[inline]
    pub fn purge_all_ops_count(&self) -> u64 {
        self.purge_all_ops.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of volatile 4 KiB pages reclaimed by `VM_PURGABLE_PURGE_ALL`.
    #[inline]
    pub fn purged_pages_total(&self) -> u64 {
        self.purged_pages_total.load(Ordering::Relaxed)
    }

    /// Returns the cumulative count of `MIG 4800` extended Mach VM operations dispatched.
    #[inline]
    pub fn vm_mig_ops_count(&self) -> u64 {
        self.vm_mig_ops.load(Ordering::Relaxed)
    }

    /// Formats the `sysctl kern.mach_vm_mig_summary` (`[1, 202]`) telemetry line.
    pub fn format_summary(&self) -> String {
        let (tracked_regions, volatile_pages, empty_regions) = {
            let table = self.regions.read();
            let mut vol_pages = 0u64;
            let mut empty_cnt = 0usize;
            for entry in table.values() {
                match entry.base_state() {
                    VM_PURGABLE_VOLATILE => {
                        vol_pages = vol_pages.saturating_add(entry.pages);
                    }
                    VM_PURGABLE_EMPTY => {
                        empty_cnt += 1;
                    }
                    _ => {}
                }
            }
            (table.len(), vol_pages, empty_cnt)
        };
        format!(
            "tracked_regions={} volatile_pages={} empty_regions={} purgable_calls={} purge_ops={} purged_pages={} vm_mig_ops={}",
            tracked_regions,
            volatile_pages,
            empty_regions,
            self.purgable_calls_count(),
            self.purge_all_ops_count(),
            self.purged_pages_total(),
            self.vm_mig_ops_count(),
        )
    }

    /// Alias for `format_summary()` matching RXNU `Phase20Hub..Phase25Hub` aggregator conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_summary()
    }
}
