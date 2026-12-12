//! Stage M81 (`v15.1.0`) — Darwin `#545 proc_info_extended_id` (`PIF_COMPARE_IDVERSION`,
//! `PIF_COMPARE_UNIQUEID`), `#336 proc_info` Deep Descriptor & Fileport Introspection
//! (`PROC_PIDLISTFILEPORTS = 14`, `PROC_PIDFDCHANNELINFO = 10`, `PROC_PIDFDGUARDINFO = 12`,
//! `PROX_FDTYPE_NETPOLICY = 9`, `PROX_FDTYPE_CHANNEL = 10`, `PROX_FDTYPE_NEXUS = 11`),
//! and `sysctl kern.proc_fdinfo_summary` (`[1, 162]`) Telemetry Subsystem.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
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
        let ipc = task.ipc.lock();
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

    fn encode_guard_info_from_entry(ent: &FdEntry) -> [u8; SIZEOF_PROC_FDGUARDINFO] {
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
        let ent = proc.fds.lock().clone_fd_entry(fd)?;
        Ok(Self::encode_guard_info_from_entry(&ent))
    }

    /// Queries 24-byte `PROC_PIDFDCHANNELINFO` (`10`) state for a Skywalk channel or nexus `fd`.
    pub fn query_fd_channel_info(&self, proc: &BsdProcess, fd: i32) -> BsdResult<[u8; 24]> {
        self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
        let ent = proc.fds.lock().clone_fd_entry(fd)?;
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
                .lock()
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
        if (flags & PIF_COMPARE_IDVERSION) != 0 && ext_id != self.pid_idversion(target_pid) {
            self.id_mismatch_esrch.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Esrch);
        }
        Ok(())
    }

    fn resolve_target_fd_entry(
        proc: &BsdProcess,
        target_pid: u32,
        fd: i32,
    ) -> BsdResult<(FdEntry, Option<Arc<MachTaskContext>>)> {
        if target_pid == proc.pid {
            let ent = proc.fds.lock().clone_fd_entry(fd)?;
            return Ok((ent, None));
        }
        let (fds_arc, task_opt) = {
            let g = proc.vfs.proc_signals.lock();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            (meta.fds.upgrade().ok_or(Errno::Ebadf)?, meta.task.upgrade())
        };
        let ent = fds_arc.lock().clone_fd_entry(fd)?;
        Ok((ent, task_opt))
    }

    fn resolve_target_fileport_entry(
        proc: &BsdProcess,
        target_pid: u32,
        port_raw: u32,
    ) -> BsdResult<(FdEntry, Option<Arc<MachTaskContext>>)> {
        let task_opt = if target_pid == proc.pid {
            None
        } else {
            let g = proc.vfs.proc_signals.lock();
            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
            Some(meta.task.upgrade().ok_or(Errno::Esrch)?)
        };
        let task_ref = task_opt.as_deref().unwrap_or(&proc.task);
        let port = task_ref
            .ipc
            .lock()
            .lookup_receive_or_send(PortName(port_raw))
            .map_err(|_| Errno::Ebadf)?;
        let KernelObject::IoService(ref kobj) = *port.kobject() else {
            return Err(Errno::Einval);
        };
        let fp = kobj
            .as_any()
            .downcast_ref::<crate::syscall::FileportKObject>()
            .ok_or(Errno::Einval)?;
        Ok((fp.desc.clone(), task_opt))
    }

    fn read_stack_buffer_args(proc: &BsdProcess, frame: &SyscallFrame) -> (u64, u64) {
        if frame.user_rsp < PROC_INFO_EXT_MIN_USER_STACK_VA {
            return (0, 0);
        }
        let Some(stack_va) = frame
            .user_rsp
            .checked_add(PROC_INFO_EXT_STACK_ARGS_RSP_OFFSET)
        else {
            return (0, 0);
        };
        match proc
            .task
            .vm
            .lock()
            .read_user_bytes(stack_va, PROC_INFO_EXT_STACK_ARGS_WIRE_BYTES)
        {
            Ok(sb) => (
                u64::from_le_bytes([sb[0], sb[1], sb[2], sb[3], sb[4], sb[5], sb[6], sb[7]]),
                u64::from_le_bytes([
                    sb[8], sb[9], sb[10], sb[11], sb[12], sb[13], sb[14], sb[15],
                ]),
            ),
            Err(_) => (0, 0),
        }
    }

    fn write_user_bytes(proc: &BsdProcess, uptr: u64, bytes: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, bytes)
            .map_err(Errno::from_kern_return)
    }

    /// Handles 8-argument Darwin BSD `#545 proc_info_extended_id(int32_t callnum, int32_t pid,
    /// uint32_t flavor, uint32_t flags, uint64_t ext_id, uint64_t arg, user_addr_t buffer, int32_t buffersize)`.
    pub fn handle_sys_proc_info_extended_id(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        self.extended_id_calls.fetch_add(1, Ordering::Relaxed);

        let callnum = frame.arg0_rdi as i32;
        let raw_pid = frame.arg1_rsi as i32;
        let flavor = frame.arg2_rdx as u32;
        let flags = frame.arg3_r10 as u32;
        let ext_id = frame.arg4_r8;
        let arg = frame.arg5_r9;
        let (buffer_va, raw_buffersize) = Self::read_stack_buffer_args(proc, frame);

        if (flags & !PIF_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if buffer_va != 0 && (raw_buffersize as i32) < 0 {
            return Err(Errno::Einval);
        }
        let eff_bufsize = if buffer_va == 0 {
            0usize
        } else {
            (raw_buffersize as u32 as usize).min(PROC_FDINFO_MAX_BUFFER_BYTES)
        };

        if callnum == PROC_INFO_CALL_LISTPIDS {
            if flags != 0 {
                if raw_pid <= 0 {
                    return Err(Errno::Esrch);
                }
                self.validate_extended_id(proc, raw_pid as u32, flags, ext_id)?;
            }
            let (bytes, ret) =
                proc.vfs
                    .query_proc_info_with_arg(callnum, raw_pid, flavor as i32, arg, eff_bufsize)?;
            if buffer_va != 0 && !bytes.is_empty() {
                Self::write_user_bytes(proc, buffer_va, &bytes)?;
            }
            return Ok(ret);
        }

        if raw_pid <= 0 {
            return Err(Errno::Esrch);
        }
        let target_pid = raw_pid as u32;
        self.validate_extended_id(proc, target_pid, flags, ext_id)?;

        match callnum {
            PROC_INFO_CALL_PIDINFO => match flavor {
                PROC_PIDLISTFDS => {
                    let raw = if target_pid == proc.pid {
                        Self::encode_fdtable_fds_raw(&proc.fds.lock())
                    } else {
                        let fds_arc = {
                            let g = proc.vfs.proc_signals.lock();
                            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
                            meta.fds.upgrade()
                        };
                        match fds_arc {
                            Some(fa) => Self::encode_fdtable_fds_raw(&fa.lock()),
                            None => Vec::new(),
                        }
                    };
                    if buffer_va == 0 {
                        return Ok(raw.len() as i64);
                    }
                    let take = (eff_bufsize / SIZEOF_PROC_FDINFO) * SIZEOF_PROC_FDINFO;
                    let n = raw.len().min(take);
                    if n > 0 {
                        Self::write_user_bytes(proc, buffer_va, &raw[..n])?;
                    }
                    Ok(n as i64)
                }

                PROC_PIDLISTFILEPORTS => {
                    let raw = if target_pid == proc.pid {
                        self.list_process_fileports(proc)
                    } else {
                        self.fileport_list_calls.fetch_add(1, Ordering::Relaxed);
                        let task_arc = {
                            let g = proc.vfs.proc_signals.lock();
                            let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
                            meta.task.upgrade()
                        };
                        match task_arc {
                            Some(ta) => Self::encode_task_fileports_raw(&ta),
                            None => Vec::new(),
                        }
                    };
                    if buffer_va == 0 {
                        return Ok(raw.len() as i64);
                    }
                    let take = (eff_bufsize / SIZEOF_PROC_FILEPORTINFO) * SIZEOF_PROC_FILEPORTINFO;
                    let n = raw.len().min(take);
                    if n > 0 {
                        Self::write_user_bytes(proc, buffer_va, &raw[..n])?;
                    }
                    Ok(n as i64)
                }

                PROC_PIDTASKALLINFO_FLAVOR
                | PROC_PIDTBSDINFO_FLAVOR
                | PROC_PIDTASKINFO_FLAVOR
                | PROC_PIDTHREADINFO_FLAVOR
                | PROC_PIDLISTTHREADS_FLAVOR
                | PROC_PIDREGIONINFO_FLAVOR
                | PROC_PIDREGIONPATHINFO_FLAVOR
                | PROC_PIDVNODEPATHINFO_FLAVOR
                | PROC_PIDPATHINFO_FLAVOR
                | PROC_PIDWORKQUEUEINFO_FLAVOR
                | PROC_PIDT_SHORTBSDINFO_FLAVOR
                | PROC_PIDARCHINFO_FLAVOR
                | PROC_PIDREGIONPATHINFO2_FLAVOR
                | PROC_PIDREGIONPATHINFO3_FLAVOR => {
                    let (bytes, ret) = proc.vfs.query_proc_info_with_arg(
                        callnum,
                        raw_pid,
                        flavor as i32,
                        arg,
                        eff_bufsize,
                    )?;
                    if buffer_va != 0 && !bytes.is_empty() {
                        Self::write_user_bytes(proc, buffer_va, &bytes)?;
                    }
                    Ok(ret)
                }

                _ => Err(Errno::Einval),
            },

            PROC_INFO_CALL_PIDFDINFO => {
                let fd = arg as i32;
                match flavor {
                    PROC_PIDFDCHANNELINFO => {
                        let wire = if target_pid == proc.pid {
                            self.query_fd_channel_info(proc, fd)?
                        } else {
                            self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
                            let (ent, task_opt) =
                                Self::resolve_target_fd_entry(proc, target_pid, fd)?;
                            Self::encode_channel_info_from_entry(proc, task_opt.as_deref(), &ent)?
                        };
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDCHANNELINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDCHANNELINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDCHANNELINFO as i64)
                    }

                    PROC_PIDFDGUARDINFO => {
                        let wire = if target_pid == proc.pid {
                            self.query_fd_guard_info(proc, fd)?
                        } else {
                            self.fd_guard_queries.fetch_add(1, Ordering::Relaxed);
                            let (ent, _) = Self::resolve_target_fd_entry(proc, target_pid, fd)?;
                            Self::encode_guard_info_from_entry(&ent)
                        };
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDGUARDINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDGUARDINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDGUARDINFO as i64)
                    }

                    PROC_PIDFDVNODEINFO_FLAVOR
                    | PROC_PIDFDVNODEPATHINFO_FLAVOR
                    | PROC_PIDFDSOCKETINFO_FLAVOR
                    | PROC_PIDFDPSEMINFO_FLAVOR
                    | PROC_PIDFDPSHMINFO_FLAVOR
                    | PROC_PIDFDPIPEINFO_FLAVOR
                    | PROC_PIDFDKQUEUEINFO_FLAVOR => {
                        let (bytes, ret) = proc.vfs.query_proc_info_with_arg(
                            callnum,
                            raw_pid,
                            flavor as i32,
                            arg,
                            eff_bufsize,
                        )?;
                        if buffer_va != 0 && !bytes.is_empty() {
                            Self::write_user_bytes(proc, buffer_va, &bytes)?;
                        }
                        Ok(ret)
                    }

                    _ => Err(Errno::Einval),
                }
            }

            PROC_INFO_CALL_PIDFILEPORTINFO => {
                let port_raw = arg as u32;
                let (ent, task_opt) =
                    Self::resolve_target_fileport_entry(proc, target_pid, port_raw)?;
                match flavor {
                    PROC_PIDFDCHANNELINFO => {
                        self.fd_channel_queries.fetch_add(1, Ordering::Relaxed);
                        let wire =
                            Self::encode_channel_info_from_entry(proc, task_opt.as_deref(), &ent)?;
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDCHANNELINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDCHANNELINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDCHANNELINFO as i64)
                    }
                    PROC_PIDFDGUARDINFO => {
                        self.fd_guard_queries.fetch_add(1, Ordering::Relaxed);
                        let wire = Self::encode_guard_info_from_entry(&ent);
                        if buffer_va == 0 {
                            return Ok(SIZEOF_PROC_FDGUARDINFO as i64);
                        }
                        if eff_bufsize < SIZEOF_PROC_FDGUARDINFO {
                            return Err(Errno::Einval);
                        }
                        Self::write_user_bytes(proc, buffer_va, &wire)?;
                        Ok(SIZEOF_PROC_FDGUARDINFO as i64)
                    }
                    _ => Err(Errno::Einval),
                }
            }

            _ => Err(Errno::Einval),
        }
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
