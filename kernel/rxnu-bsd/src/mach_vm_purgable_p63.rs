#![forbid(unsafe_code)]

//! Darwin `MIG 4800` Process VM Operations (`mach_vm_copy`, `mach_vm_read_overwrite`,
//! `mach_vm_page_query`, `mach_vm_page_range_query`), `Trap #11` Handler, Process-Exit Cleanup,
//! and `sysctl kern.mach_vm_mig_summary` (`[1, 202]`) Telemetry
//! (extracted from `mach_vm_purgable.rs`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::arch::SyscallFrame;
use rxnu_mach::KernReturn;

use super::MachVmPurgableSubsystem;
use crate::mach_vm_purgable_consts::*;
use crate::proc::BsdProcess;

impl MachVmPurgableSubsystem {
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

    /// Handles Darwin Mach `Trap -11` (`0x0100_000B` `_kernelrpc_mach_vm_purgable_control_trap`).
    pub fn handle_trap_vm_purgable_control(&self, proc: &BsdProcess, frame: &SyscallFrame) -> i64 {
        let target_port = frame.arg0_rdi as u32;
        let address = frame.arg1_rsi;
        let control = frame.arg2_rdx as i32;
        let state_uptr = frame.arg3_r10;

        if target_port == 0 || state_uptr == 0 {
            return KernReturn::InvalidArgument.code() as i64;
        }

        let (in_state, region_pages, exact_anon_size, uses_hw) = {
            let mut vm = proc.task.vm.lock();
            let raw = match vm.read_user_bytes(state_uptr, MACH_VM_STATE_WORD_BYTES) {
                Ok(b) => b,
                Err(kr) => return kr.code() as i64,
            };
            let st = i32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let page_va = address & !MACH_VM_PAGE_MASK;
            let exact_anon = if page_va != 0 {
                vm.query_anonymous_vma_exact(page_va)
            } else {
                None
            };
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
            (st, pages, exact_anon, vm.uses_hardware_pmap())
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

        let page_va = address & !MACH_VM_PAGE_MASK;
        if control == VM_PURGABLE_SET_STATE || control == VM_PURGABLE_SET_STATE_FROM_KERNEL {
            if let Some(anon_bytes) = exact_anon_size {
                let target_base = in_state & VM_PURGABLE_STATE_MASK;
                if target_base == VM_PURGABLE_EMPTY {
                    let reclaimed = proc
                        .task
                        .vm
                        .lock()
                        .reclaim_anonymous_range(page_va, anon_bytes as usize);
                    if reclaimed > 0 {
                        self.purged_pages_total
                            .fetch_add(reclaimed as u64, Ordering::Relaxed);
                    }
                } else if target_base == VM_PURGABLE_VOLATILE && uses_hw {
                    // Only reclaim newly-volatile buffers when physical free RAM is genuinely
                    // low so QuartzCore / CoreImage / IconServices caches stay hot under normal
                    // headroom instead of thrashing MRU surfaces on every frame.
                    const CRITICAL_FREE_FRAMES_WATERMARK: usize = 65_536; // 256 MiB
                    const LOW_FREE_FRAMES_WATERMARK: usize = 131_072; // 512 MiB
                    const LARGE_VOLATILE_REGION_PAGES: u64 = 16; // 64 KiB
                    let free_frames = rxnu_hal::mm::total_managed_frame_count()
                        .saturating_sub(rxnu_hal::mm::allocated_frame_count());
                    let should_purge = free_frames < CRITICAL_FREE_FRAMES_WATERMARK
                        || (region_pages >= LARGE_VOLATILE_REGION_PAGES
                            && free_frames < LOW_FREE_FRAMES_WATERMARK);
                    if should_purge {
                        let reclaimed = proc
                            .task
                            .vm
                            .lock()
                            .reclaim_anonymous_range(page_va, anon_bytes as usize);
                        let mut table = self.regions.write();
                        if let Some(ent) = table.get_mut(&(proc.pid, page_va)) {
                            if ent.base_state() == VM_PURGABLE_VOLATILE {
                                ent.state = VM_PURGABLE_EMPTY;
                            }
                        }
                        drop(table);
                        if reclaimed > 0 {
                            self.purged_pages_total
                                .fetch_add(reclaimed as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
        } else if control == VM_PURGABLE_PURGE_ALL {
            let empty_vas: Vec<u64> = {
                let table = self.regions.read();
                table
                    .range((proc.pid, 0)..=(proc.pid, u64::MAX))
                    .filter(|(_, e)| e.base_state() == VM_PURGABLE_EMPTY)
                    .map(|(&(_, va), _)| va)
                    .collect()
            };
            if !empty_vas.is_empty() {
                let mut vm = proc.task.vm.lock();
                for va in empty_vas {
                    if let Some(anon_bytes) = vm.query_anonymous_vma_exact(va) {
                        let _ = vm.reclaim_anonymous_range(va, anon_bytes as usize);
                    }
                }
            }
        }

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

    /// Removes tracked purgeable entries overlapping `[start_va, end_va)` when unmapped/deallocated.
    pub fn on_range_unmapped(&self, pid: u32, start_va: u64, end_va: u64) {
        if end_va <= start_va || self.regions.active() == 0 {
            return;
        }
        // Fast read-only check: 99%+ of `munmap` calls target anonymous non-purgeable surfaces
        // (e.g. `CA::Render::aligned_free` in `WindowServer`); avoid taking the global write lock
        // and heap-allocating `keys` when no purgeable region overlaps `[start_va, end_va)`.
        {
            let table = self.regions.read();
            if table.range((pid, start_va)..(pid, end_va)).next().is_none() {
                return;
            }
        }
        let mut table = self.regions.write();
        let keys: Vec<(u32, u64)> = table
            .range((pid, start_va)..(pid, end_va))
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            if let Some(old) = table.remove(&key) {
                self.adjust_live_page_gauges(Some(old), None);
            }
        }
    }

    /// Releases all tracked purgeable memory regions belonging to exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if self.regions.active() == 0 {
            return;
        }
        if self
            .regions
            .read()
            .range((pid, 0)..=(pid, u64::MAX))
            .next()
            .is_none()
        {
            return;
        }
        let mut table = self.regions.write();
        let keys: Vec<(u32, u64)> = table
            .range((pid, 0)..=(pid, u64::MAX))
            .map(|(&k, _)| k)
            .collect();
        for key in keys {
            if let Some(old) = table.remove(&key) {
                self.adjust_live_page_gauges(Some(old), None);
            }
        }
    }

    #[inline]
    pub fn tracked_regions_count(&self) -> usize {
        self.regions.active()
    }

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

    pub fn empty_regions_count(&self) -> usize {
        self.regions
            .read()
            .values()
            .filter(|entry| entry.base_state() == VM_PURGABLE_EMPTY)
            .count()
    }

    #[inline]
    pub fn purgable_calls_count(&self) -> u64 {
        self.purgable_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn purge_all_ops_count(&self) -> u64 {
        self.purge_all_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn purged_pages_total(&self) -> u64 {
        self.purged_pages_total.load(Ordering::Relaxed)
    }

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
