#![forbid(unsafe_code)]

//! Stage M198 (`v38.3.0`) of Bicentennial Phase XL — Darwin 24.2 IOKit `IOMemoryMap` /
//! `IOConnectMapMemory64` (`MIG 2872`) Cross-Task Shared Mapping Table, `EBUSY` Active-Retainer
//! Teardown Interlock & `kIOMapReadOnly` W^X Auditor (`/dev/iomemmap`):
//! - Bounded 32-backing (`IOMMAP_MAX_BACKINGS = 32`) cross-task shared `IOMemoryMap` table with
//!   deterministic 16 MiB-strided synthetic user VAs (`0x0000_0002_4000_0000 + backing_id * 0x0100_0000`)
//! - Strict W^X auditor rejecting `KIOMAP_ILLEGAL_WX_EXEC` on creation and task mapping (`Eperm` +
//!   `guard_denials`), root-only `KIOMAP_INHIBIT_CACHE` gating (`caller_euid == 0`), and
//!   `kIOMapReadOnly` (`KIOMAP_READ_ONLY`) writable task-mapping elevation protection
//! - `EBUSY` active-retainer teardown interlock (`retainer_count > 0` increments
//!   `ebusy_teardown_interlocks` and returns `Errno::Ebusy`), crash-safe `on_process_exit(pid)`
//!   cross-task retainer & backing cleanup, and `sysctl [1, 279]`
//!   (`kern.iokit_connect_memmap_summary`).

#[path = "iokit_connect_memmap_ext.rs"]
mod iokit_connect_memmap_ext;

pub use crate::iokit_connect_memmap_consts::*;

use alloc::vec::Vec;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/iomemmap` IOKit cross-task shared mapping table for kernel, VFS, and sysctl callers.
pub static GLOBAL_IOKIT_CONNECT_MEMMAP: IoKitConnectMemMapSubsystem =
    IoKitConnectMemMapSubsystem::new();

/// Read-only snapshot of an active `IOMemoryMap` / `IOConnectMapMemory64` shared backing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoMemoryMapBackingSnapshot {
    pub backing_id: u32,
    pub owner_pid: u32,
    pub map_options: u32,
    pub byte_len: u64,
    pub mapped_uaddr: u64,
    pub retainer_count: u32,
}

/// Complete lock-consistent telemetry snapshot of `IoKitConnectMemMapSubsystem`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoConnectMemMapStateSnapshot {
    pub active_backings: usize,
    pub active_retainers_total: u64,
    pub total_backing_bytes: u64,
    pub mappings_established: u64,
    pub unmaps_completed: u64,
    pub ebusy_teardown_interlocks: u64,
    pub guard_denials: u64,
}

#[derive(Clone, Debug)]
struct IoMemoryMapBackingEntry {
    backing_id: u32,
    owner_pid: u32,
    map_options: u32,
    byte_len: u64,
    mapped_uaddr: u64,
    retainer_count: u32,
    retainer_pids: Vec<u32>,
}

impl IoMemoryMapBackingEntry {
    #[inline]
    fn to_snapshot(&self) -> IoMemoryMapBackingSnapshot {
        IoMemoryMapBackingSnapshot {
            backing_id: self.backing_id,
            owner_pid: self.owner_pid,
            map_options: self.map_options,
            byte_len: self.byte_len,
            mapped_uaddr: self.mapped_uaddr,
            retainer_count: self.retainer_count,
        }
    }
}

struct IoKitConnectMemMapState {
    next_backing_id: u32,
    mappings_established: u64,
    unmaps_completed: u64,
    ebusy_teardown_interlocks: u64,
    guard_denials: u64,
    backings: Vec<IoMemoryMapBackingEntry>,
}

impl IoKitConnectMemMapState {
    const fn new() -> Self {
        Self {
            next_backing_id: 1,
            mappings_established: 0,
            unmaps_completed: 0,
            ebusy_teardown_interlocks: 0,
            guard_denials: 0,
            backings: Vec::new(),
        }
    }

    fn alloc_backing_id(&mut self) -> BsdResult<u32> {
        let start = if self.next_backing_id == 0 {
            1
        } else {
            self.next_backing_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.backings.iter().any(|b| b.backing_id == candidate) {
                self.next_backing_id = if candidate == u32::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u32::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }

    #[inline]
    fn saturating_u32(val: u64) -> u32 {
        if val > (u32::MAX as u64) {
            u32::MAX
        } else {
            val as u32
        }
    }

    #[inline]
    fn total_active_retainers(&self) -> u64 {
        self.backings
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.retainer_count as u64))
    }

    #[inline]
    fn total_backing_bytes(&self) -> u64 {
        self.backings
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.byte_len))
    }

    #[inline]
    fn to_snapshot(&self) -> IoConnectMemMapStateSnapshot {
        IoConnectMemMapStateSnapshot {
            active_backings: self.backings.len(),
            active_retainers_total: self.total_active_retainers(),
            total_backing_bytes: self.total_backing_bytes(),
            mappings_established: self.mappings_established,
            unmaps_completed: self.unmaps_completed,
            ebusy_teardown_interlocks: self.ebusy_teardown_interlocks,
            guard_denials: self.guard_denials,
        }
    }
}

/// Kernel-wide Stage M198 (`v38.3.0`) Darwin 24.2 IOKit `IOMemoryMap` / `IOConnectMapMemory64`
/// (`MIG 2872`) Cross-Task Shared Mapping Table, `EBUSY` Active-Retainer Teardown Interlock &
/// `kIOMapReadOnly` W^X Auditor (`/dev/iomemmap`).
pub struct IoKitConnectMemMapSubsystem {
    state: IrqRwLock<IoKitConnectMemMapState>,
}

impl Default for IoKitConnectMemMapSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IoKitConnectMemMapSubsystem {
    /// Const-constructible `IoKitConnectMemMapSubsystem` with an empty 32-backing mapping table.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(IoKitConnectMemMapState::new()),
        }
    }

    /// Dispatches `/dev/iomemmap` buffer-oriented `ioctl` commands:
    /// - `IOMMAP_IOC_MAP_UNMAP` (`0xC030_4D01`, `48` bytes): create shared backing, map into target
    ///   task (`MIG 2872`), unmap task retainer, or destroy backing with `EBUSY` retainer interlock.
    /// - `IOMMAP_IOC_QUERY_BACKING` (`0x4028_4D02`, `40` bytes): query active backing metadata,
    ///   retainer count, synthetic user VA, and `EBUSY` / W^X guard telemetry counters.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            IOMMAP_IOC_MAP_UNMAP => {
                let mut req = IoConnectMapMemoryWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match req.op {
                    IOMMAP_OP_CREATE_BACKING => {
                        self.handle_create_backing(caller_pid, caller_euid, &mut req)?;
                    }
                    IOMMAP_OP_MAP_INTO_TASK => {
                        self.handle_map_into_task(caller_pid, &mut req)?;
                    }
                    IOMMAP_OP_UNMAP_TASK => {
                        self.handle_unmap_task(caller_pid, &mut req)?;
                    }
                    IOMMAP_OP_DESTROY_BACKING => {
                        self.handle_destroy_backing(caller_pid, caller_euid, &mut req)?;
                    }
                    _ => return Err(Errno::Einval),
                }
                arg_buf[..IOCONNECT_MEMMAP_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(IOCONNECT_MEMMAP_WIRE_LEN)
            }
            IOMMAP_IOC_QUERY_BACKING => self.handle_query_backing(arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_create_backing(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if caller_pid == 0
            || !is_valid_map_options(req.map_options)
            || !is_valid_backing_byte_len(req.byte_len)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        if has_illegal_wx_exec(req.map_options)
            || (has_inhibit_cache(req.map_options) && caller_euid != 0)
        {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if st.backings.len() >= IOMMAP_MAX_BACKINGS {
            return Err(Errno::Enomem);
        }

        let backing_id = st.alloc_backing_id()?;
        let base_uaddr = synthesize_backing_uaddr(backing_id);
        st.backings.push(IoMemoryMapBackingEntry {
            backing_id,
            owner_pid: caller_pid,
            map_options: req.map_options,
            byte_len: req.byte_len,
            mapped_uaddr: base_uaddr,
            retainer_count: 0,
            retainer_pids: Vec::new(),
        });

        req.out_mapped_uaddr = base_uaddr;
        req.out_backing_id = backing_id;
        req.out_retainer_count = 0;
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_map_into_task(
        &self,
        caller_pid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if req.backing_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .backings
            .iter()
            .position(|b| b.backing_id == req.backing_id_in)
            .ok_or(Errno::Enoent)?;

        if !is_valid_map_options(req.map_options) {
            return Err(Errno::Einval);
        }

        let backing_opts = st.backings[idx].map_options;
        if has_illegal_wx_exec(req.map_options)
            || violates_ro_backing_guard(backing_opts, req.map_options)
        {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        let new_retainers = st.backings[idx]
            .retainer_count
            .checked_add(1)
            .ok_or(Errno::Enomem)?;
        let effective_pid = if req.target_pid != 0 {
            req.target_pid
        } else {
            caller_pid
        };
        st.backings[idx].retainer_count = new_retainers;
        st.backings[idx].retainer_pids.push(effective_pid);
        st.mappings_established = st.mappings_established.saturating_add(1);

        req.out_mapped_uaddr = st.backings[idx].mapped_uaddr;
        req.out_backing_id = st.backings[idx].backing_id;
        req.out_retainer_count = new_retainers;
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_unmap_task(
        &self,
        caller_pid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if req.backing_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .backings
            .iter()
            .position(|b| b.backing_id == req.backing_id_in)
            .ok_or(Errno::Enoent)?;

        if st.backings[idx].retainer_count == 0 {
            return Err(Errno::Einval);
        }

        let prefer_pid = if req.target_pid != 0 {
            req.target_pid
        } else {
            caller_pid
        };
        if let Some(pos) = st.backings[idx]
            .retainer_pids
            .iter()
            .rposition(|&p| p == prefer_pid)
        {
            st.backings[idx].retainer_pids.remove(pos);
        } else {
            st.backings[idx].retainer_pids.pop();
        }
        st.backings[idx].retainer_count -= 1;
        st.unmaps_completed = st.unmaps_completed.saturating_add(1);

        req.out_mapped_uaddr = st.backings[idx].mapped_uaddr;
        req.out_backing_id = st.backings[idx].backing_id;
        req.out_retainer_count = st.backings[idx].retainer_count;
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_destroy_backing(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut IoConnectMapMemoryWire,
    ) -> BsdResult<()> {
        if req.backing_id_in == 0 {
            return Err(Errno::Enoent);
        }

        let mut st = self.state.write();
        let idx = st
            .backings
            .iter()
            .position(|b| b.backing_id == req.backing_id_in)
            .ok_or(Errno::Enoent)?;

        if st.backings[idx].owner_pid != caller_pid && caller_euid != 0 {
            st.guard_denials = st.guard_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if st.backings[idx].retainer_count > 0 {
            st.ebusy_teardown_interlocks = st.ebusy_teardown_interlocks.saturating_add(1);
            return Err(Errno::Ebusy);
        }

        let removed = st.backings.remove(idx);
        req.out_mapped_uaddr = removed.mapped_uaddr;
        req.out_backing_id = removed.backing_id;
        req.out_retainer_count = 0;
        req.reserved_out = 0;
        Ok(())
    }

    fn handle_query_backing(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = IoMemoryMapQueryWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.backing_id == 0 {
            return Err(Errno::Enoent);
        }

        let st = self.state.read();
        let backing = st
            .backings
            .iter()
            .find(|b| b.backing_id == req.backing_id)
            .ok_or(Errno::Enoent)?;

        req.out_retainer_count = backing.retainer_count;
        req.out_map_options = backing.map_options;
        req.out_owner_pid = backing.owner_pid;
        req.out_byte_len = backing.byte_len;
        req.out_mapped_uaddr = backing.mapped_uaddr;
        req.out_ebusy_interlocks =
            IoKitConnectMemMapState::saturating_u32(st.ebusy_teardown_interlocks);
        req.out_guard_denials = IoKitConnectMemMapState::saturating_u32(st.guard_denials);
        drop(st);

        arg_buf[..IOMEMMAP_QUERY_WIRE_LEN].copy_from_slice(&req.encode());
        Ok(IOMEMMAP_QUERY_WIRE_LEN)
    }
}
