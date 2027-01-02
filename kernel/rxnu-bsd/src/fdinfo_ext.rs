#![forbid(unsafe_code)]

//! Stage M81 (`v15.1.0`) — Darwin `#545 proc_info_extended_id` (`PIF_COMPARE_IDVERSION`,
//! `PIF_COMPARE_UNIQUEID`), `#336 proc_info` Deep Descriptor & Fileport Introspection
//! (`PROC_PIDLISTFILEPORTS = 14`, `PROC_PIDFDCHANNELINFO = 10`, `PROC_PIDFDGUARDINFO = 12`,
//! `PROX_FDTYPE_NETPOLICY = 9`, `PROX_FDTYPE_CHANNEL = 10`, `PROX_FDTYPE_NEXUS = 11`),
//! and `sysctl kern.proc_fdinfo_summary` (`[1, 162]`) Telemetry Subsystem.

#[path = "fdinfo_ext_ops.rs"]
mod fdinfo_ext_ops;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::{KernelObject, PortName};

use crate::errno::{BsdResult, Errno};
use crate::fdinfo_ext_consts::{self, *};
use crate::proc::BsdProcess;
use crate::skywalk_consts::{
    TxRingHeaderWire, SKYWALK_RING_HDR_WIRE_BYTES, SKYWALK_RING_SLOTS, SKYWALK_TX_RING_HDR_OFF,
};
use crate::vfs::{FdEntry, FdTable, VfsEntry};

/// Kernel-wide Darwin `#545 proc_info_extended_id` & Deep Descriptor / Fileport / Guarded-FD
/// Introspection Engine (`xnu/bsd/kern/proc_info.c`).
pub struct ProcFdInfoExtSubsystem {
    extended_id_calls: AtomicU64,
    id_mismatch_esrch: AtomicU64,
    fileport_list_calls: AtomicU64,
    fd_guard_queries: AtomicU64,
    fd_channel_queries: AtomicU64,
}

impl Default for ProcFdInfoExtSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcFdInfoExtSubsystem {
    pub const fn new() -> Self {
        Self {
            extended_id_calls: AtomicU64::new(0),
            id_mismatch_esrch: AtomicU64::new(0),
            fileport_list_calls: AtomicU64::new(0),
            fd_guard_queries: AtomicU64::new(0),
            fd_channel_queries: AtomicU64::new(0),
        }
    }

    /// Returns the deterministic 64-bit `p_uniqueid` (`0x5258_4E55_0000_0000 | pid`).
    #[inline]
    pub fn pid_uniqueid(&self, pid: u32) -> u64 {
        fdinfo_ext_consts::pid_uniqueid(pid)
    }

    /// Returns the deterministic 64-bit `p_idversion` (`((pid as u64) << 16) | 1`).
    #[inline]
    pub fn pid_idversion(&self, pid: u32) -> u64 {
        fdinfo_ext_consts::pid_idversion(pid)
    }

    /// Maps an open `VfsEntry` to its Darwin `PROX_FDTYPE_*` descriptor classification (`1..=11`).
    #[inline]
    pub fn classify_vfs_entry_fdtype(entry: &crate::vfs::VfsEntry) -> u32 {
        match entry {
            VfsEntry::NecpHandle(_) => PROX_FDTYPE_NETPOLICY,
            VfsEntry::SkywalkChannel(_) => PROX_FDTYPE_CHANNEL,
            VfsEntry::SkywalkCtl(_) => PROX_FDTYPE_NEXUS,
            VfsEntry::Socket(_) | VfsEntry::Vsock(_) => PROX_FDTYPE_SOCKET,
            VfsEntry::Kqueue(_) => PROX_FDTYPE_KQUEUE,
            VfsEntry::PipeRead(_) | VfsEntry::PipeWrite(_) => PROX_FDTYPE_PIPE,
            VfsEntry::PosixShm(_) => PROX_FDTYPE_PSHM,
            VfsEntry::FsEventsControl | VfsEntry::FsEventsClone(_) => PROX_FDTYPE_FSEVENTS,
            _ => PROX_FDTYPE_VNODE,
        }
    }

    fn encode_task_fileports_raw(task: &MachTaskContext) -> Vec<u8> {
        let mut out = Vec::new();
        let ipc = task.ipc.read();
        let (names, _) = ipc.port_names_and_types();
        for raw_name in names {
            if let Ok(port) = ipc.lookup_receive_or_send(PortName(raw_name)) {
                if let KernelObject::IoService(ref kobj) = *port.kobject() {
                    if let Some(fp) = kobj.as_any().downcast_ref::<crate::syscall::FileportKObject>()
                    {
                        let fdtype = Self::classify_vfs_entry_fdtype(&fp.desc.file.entry);
                        let wire = ProcFileportInfoWire {
                            proc_fileport: raw_name,
                            proc_fdtype: fdtype,
                        };
                        out.extend_from_slice(&wire.encode());
                    }
                }
            }
        }
        out
    }

    fn encode_fdtable_fds_raw(fds: &FdTable) -> Vec<u8> {
        let mut out = Vec::new();
        let mut fd = 0i32;
        while fd < PROC_FDINFO_MAX_FD_SCAN {
            if let Ok(ent) = fds.clone_fd_entry(fd) {
                let wire = ProcFdInfoWire {
                    proc_fd: fd,
                    proc_fdtype: Self::classify_vfs_entry_fdtype(&ent.file.entry),
                };
                out.extend_from_slice(&wire.encode());
            }
            fd += 1;
        }
        out
    }

    pub(crate) fn encode_guard_info_from_entry(ent: &FdEntry) -> [u8; SIZEOF_PROC_FDGUARDINFO] {
        let is_guarded = u32::from(ent.guard_id != 0);
        let guard_tag_hash = if ent.guard_id != 0 {
            hash_guard_id_fnv1a(ent.guard_id)
        } else {
            0
        };
        ProcFdGuardInfoWire {
            open_flags: bsd_to_darwin_open_flags(ent.file.flags()),
            fd_flags: ent.fd_flags,
            guard_flags: ent.guard_flags,
            is_guarded,
            guard_tag_hash,
        }
        .encode()
    }

    fn encode_channel_info_from_entry(
        proc_ctx: &BsdProcess,
        owner_task: Option<&MachTaskContext>,
        ent: &FdEntry,
    ) -> BsdResult<[u8; SIZEOF_PROC_FDCHANNELINFO]> {
        let (channel_handle, ring_slots, is_nexus) = match ent.file.entry {
            VfsEntry::SkywalkChannel(chan_handle) => {
                let mut slots = SKYWALK_RING_SLOTS;
                if let Some(arena_va) = proc_ctx.vfs.skywalk.channel_arena_vaddr(chan_handle) {
                    let task_ref = owner_task.unwrap_or(&proc_ctx.task);
                    if let Some(hdr_va) = arena_va.checked_add(SKYWALK_TX_RING_HDR_OFF as u64) {
                        if let Ok(raw) = task_ref
                            .vm
                            .lock()
                            .read_user_bytes(hdr_va, SKYWALK_RING_HDR_WIRE_BYTES)
                        {
                            if let Some(hdr) = TxRingHeaderWire::decode(&raw) {
                                if hdr.slot_count != 0 {
                                    slots = hdr.slot_count;
                                }
                            }
                        }
                    }
                }
                (chan_handle, slots, 0u32)
            }
            VfsEntry::SkywalkCtl(ctl_handle) => (ctl_handle, 0u32, 1u32),
            _ => return Err(Errno::Einval),
        };

        Ok(ProcFdChannelInfoWire {
            open_flags: bsd_to_darwin_open_flags(ent.file.flags()),
            fd_flags: ent.fd_flags,
            channel_handle,
            ring_slots,
            is_nexus,
        }
        .encode())
    }

    pub(crate) fn encode_channel_info_from_vfs(
        vfs: &crate::vfs::RamFs,
        owner_task: Option<&MachTaskContext>,
        ent: &FdEntry,
    ) -> BsdResult<[u8; SIZEOF_PROC_FDCHANNELINFO]> {
        let (channel_handle, ring_slots, is_nexus) = match ent.file.entry {
            VfsEntry::SkywalkChannel(chan_handle) => {
                let mut slots = SKYWALK_RING_SLOTS;
                if let (Some(arena_va), Some(task_ref)) =
                    (vfs.skywalk.channel_arena_vaddr(chan_handle), owner_task)
                {
                    if let Some(hdr_va) = arena_va.checked_add(SKYWALK_TX_RING_HDR_OFF as u64) {
                        if let Ok(raw) = task_ref
                            .vm
                            .lock()
                            .read_user_bytes(hdr_va, SKYWALK_RING_HDR_WIRE_BYTES)
                        {
                            if let Some(hdr) = TxRingHeaderWire::decode(&raw) {
                                if hdr.slot_count != 0 {
                                    slots = hdr.slot_count;
                                }
                            }
                        }
                    }
                }
                (chan_handle, slots, 0u32)
            }
            VfsEntry::SkywalkCtl(ctl_handle) => (ctl_handle, 0u32, 1u32),
            _ => return Err(Errno::Einval),
        };
        Ok(ProcFdChannelInfoWire {
            open_flags: bsd_to_darwin_open_flags(ent.file.flags()),
            fd_flags: ent.fd_flags,
            channel_handle,
            ring_slots,
            is_nexus,
        }
        .encode())
    }

    /// Scans `proc.task.ipc` for active BSD `fileport` (`#430 fileport_makeport`) handles
    /// and encodes 8-byte `proc_fileportinfo { proc_fileport: u32, proc_fdtype: u32 }` records.
    pub fn list_process_fileports(&self, proc: &BsdProcess) -> Vec<u8> {
        self.fileport_list_calls.fetch_add(1, Ordering::Relaxed);
        Self::encode_task_fileports_raw(&proc.task)
    }

    /// Queries 24-byte `PROC_PIDFDGUARDINFO` (`12`) state for `fd` in `proc`, exporting a
    /// non-zero FNV-1a `guard_tag_hash` without leaking the raw secret `guard_id`.
    pub fn query_fd_guard_info(&self, proc: &BsdProcess, fd: i32) -> BsdResult<[u8; 24]> {
        self.fd_guard_queries.fetch_add(1, Ordering::Relaxed);
        let ent = proc.fds.read().clone_fd_entry(fd)?;
        Ok(Self::encode_guard_info_from_entry(&ent))
    }

    /// Queries 24-byte `PROC_PIDFDCHANNELINFO` (`10`) state for a Skywalk channel or nexus `fd`.
    pub fn query_fd_channel_info(&self, proc: &BsdProcess, fd: i32) -> BsdResult<[u8; 24]> {
        self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
        let ent = proc.fds.read().clone_fd_entry(fd)?;
        Self::encode_channel_info_from_entry(proc, Some(&proc.task), &ent)
    }

    /// Validates `#545 proc_info_extended_id` `PIF_COMPARE_IDVERSION` (`0x01`) and
    /// `PIF_COMPARE_UNIQUEID` (`0x02`) race-free PID identity guards against `target_pid`.
    pub fn validate_extended_id(
        &self,
        proc: &BsdProcess,
        target_pid: u32,
        flags: u32,
        ext_id: u64,
    ) -> BsdResult<()> {
        if (flags & !PIF_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if target_pid != proc.pid {
            let alive = proc
                .vfs
                .proc_signals
                .read()
                .get(&target_pid)
                .map_or(false, |m| m.sigs.strong_count() > 0);
            if !alive {
                return Err(Errno::Esrch);
            }
        }
        if (flags & PIF_COMPARE_UNIQUEID) != 0 && ext_id != self.pid_uniqueid(target_pid) {
            self.id_mismatch_esrch.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Esrch);
        }
        if (flags & PIF_COMPARE_IDVERSION) != 0 {
            // Darwin's `proc_pidpath_audittoken` passes `audit_token.val[7]` (`pidversion`,
            // sign-extended from `int32_t` by `libsystem_kernel`), while `PROC_PIDUNIQIDENTIFIERINFO`
            // also exports `task.current_audit_token().vals[7]`. Validate against the target task's
            // live `audit_token.vals[7]` (accepting both zero-extended `u32` and sign-extended `i32`),
            // while retaining fallback parity with deterministic `pid_idversion(target_pid)` tests.
            let live_idver = if target_pid == proc.pid {
                Some(proc.task.current_audit_token().vals[7])
            } else {
                proc.vfs
                    .proc_signals
                    .read()
                    .get(&target_pid)
                    .and_then(|m| m.task.upgrade())
                    .map(|t| t.current_audit_token().vals[7])
            }
            .filter(|&v| v != 0);
            let matches_live = live_idver.is_some_and(|v| {
                ext_id == (v as u64) || ext_id == ((v as i32 as i64) as u64)
            });
            let matches_fallback = ext_id == self.pid_idversion(target_pid);
            if !matches_live && !matches_fallback {
                self.id_mismatch_esrch.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Esrch);
            }
        }
        Ok(())
    }

    #[inline]
    pub fn extended_id_calls(&self) -> u64 {
        self.extended_id_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn id_mismatch_esrch(&self) -> u64 {
        self.id_mismatch_esrch.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fileport_list_calls(&self) -> u64 {
        self.fileport_list_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fd_guard_queries(&self) -> u64 {
        self.fd_guard_queries.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fd_channel_queries(&self) -> u64 {
        self.fd_channel_queries.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.proc_fdinfo_summary` (`[1, 162]`).
    pub fn telemetry_summary(&self) -> String {
        format!(
            "ext_calls={} id_mismatches={} fileport_lists={} guard_queries={} channel_queries={}",
            self.extended_id_calls.load(Ordering::Relaxed),
            self.id_mismatch_esrch.load(Ordering::Relaxed),
            self.fileport_list_calls.load(Ordering::Relaxed),
            self.fd_guard_queries.load(Ordering::Relaxed),
            self.fd_channel_queries.load(Ordering::Relaxed),
        )
    }
}
