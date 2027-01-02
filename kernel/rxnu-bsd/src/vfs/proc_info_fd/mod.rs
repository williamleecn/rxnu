#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`), Phase LVI (`M279`), Phase LXI (`M302`), Phase LXII (`M307`),
//! Phase LXIII (`M312`), Phase LXIV (`M317`), & Phase LXV (`M322`) — `#336 proc_info`
//! Process, Thread, Exit-Reason, IPC, Dyld, Coalition, FG-HW, UDATA, Workqueue,
//! `PROC_PIDLISTUPTRS(26)`, & FD Introspection Engine.

use super::*;
pub use crate::syscall::proc_info_consts::PROC_INFO_CALL_SET_DYLD_ALL_IMAGE_INFO;
use crate::syscall::proc_info_consts::*;

mod ipc_dyld_coal_udata;
mod region_path_info;
mod socket_coalition_info;
mod thread_exitreason_info;
mod uptrs_arch_p64;
pub(crate) use uptrs_arch_p64::purge_kqueue_uptr_shadow_uid;
mod uptrs_dirty_p65;
mod wq_fdext_p65;

pub use self::wq_fdext_p65::count_live_tasks_and_threads;

const SIZEOF_PSEM_FDINFO: usize = 1184;

fn fdtype_for_entry(entry: &VfsEntry) -> u32 {
    crate::fdinfo_ext::ProcFdInfoExtSubsystem::classify_vfs_entry_fdtype(entry)
}

fn encode_proc_fileinfo(entry: &FdEntry, fdtype: u32) -> [u8; SIZEOF_PROC_FILEINFO] {
    let mut b = [0u8; SIZEOF_PROC_FILEINFO];
    let raw_fl = entry.file.flags();
    let fflags = ((raw_fl & !0x3) as u32) | (((raw_fl & 0x3) + 1) as u32);
    let mut status = 0u32;
    if Arc::strong_count(&entry.file) > 1 { status |= PROC_FP_SHARED; }
    if entry.is_cloexec() { status |= PROC_FP_CLEXEC; }
    if entry.guard_flags != 0 { status |= PROC_FP_GUARDED; }
    b[0..4].copy_from_slice(&fflags.to_le_bytes());
    b[4..8].copy_from_slice(&status.to_le_bytes());
    b[8..16].copy_from_slice(&(entry.file.offset() as i64).to_le_bytes());
    b[16..20].copy_from_slice(&(fdtype as i32).to_le_bytes());
    b[20..24].copy_from_slice(&entry.guard_flags.to_le_bytes());
    b
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_vinfo_stat(
    dev: u32, mode: u16, ino: u64, uid: u32, gid: u32, size: u64, rdev: u32, mtime_sec: i64,
) -> [u8; SIZEOF_VINFO_STAT] {
    let mut s = [0u8; SIZEOF_VINFO_STAT];
    s[0..4].copy_from_slice(&dev.to_le_bytes());
    s[4..6].copy_from_slice(&mode.to_le_bytes());
    s[6..8].copy_from_slice(&1u16.to_le_bytes());
    s[8..16].copy_from_slice(&ino.to_le_bytes());
    s[16..20].copy_from_slice(&uid.to_le_bytes());
    s[20..24].copy_from_slice(&gid.to_le_bytes());
    for off in [24usize, 40, 56, 72] {
        s[off..off + 8].copy_from_slice(&mtime_sec.to_le_bytes());
    }
    s[88..96].copy_from_slice(&(size as i64).to_le_bytes());
    s[96..104].copy_from_slice(&(((size + 511) / 512) as i64).to_le_bytes());
    s[104..108].copy_from_slice(&4096i32.to_le_bytes());
    s[116..120].copy_from_slice(&rdev.to_le_bytes());
    s
}

pub(super) fn vtype_from_mode(mode: u16) -> i32 {
    match mode & 0o170000 {
        0o010000 => VFIFO_DARWIN,
        0o040000 => VDIR_DARWIN,
        0o060000 => VBLK_DARWIN,
        0o020000 => VCHR_DARWIN,
        0o120000 => VLNK_DARWIN,
        0o140000 => VSOCK_DARWIN,
        _ => VREG_DARWIN,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_vnode_info_path(
    vfs: &RamFs, path: &str, mode: u16, ino: u64, uid: u32, gid: u32, size: u64, rdev: u32,
) -> [u8; SIZEOF_VNODE_INFO_PATH] {
    let mut out = [0u8; SIZEOF_VNODE_INFO_PATH];
    let fsid0 = vfs.fast_fsid0_for_path(path);
    let vst = encode_vinfo_stat(fsid0 as u32, mode, ino, uid, gid, size, rdev, 1_733_529_600);
    out[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
    out[136..140].copy_from_slice(&vtype_from_mode(mode).to_le_bytes());
    out[144..148].copy_from_slice(&fsid0.to_le_bytes());
    let pb = path.as_bytes();
    let take = pb.len().min(1023);
    out[152..152 + take].copy_from_slice(&pb[..take]);
    out
}

impl RamFs {
    pub(crate) fn query_proc_pidinfo_extended(
        &self, pid: u32, meta: &RegisteredProcMeta, flavor: i32, arg: u64, buffersize: usize,
    ) -> Option<BsdResult<(Vec<u8>, i64)>> {
        match flavor {
            PROC_PIDLISTFDS => {
                let items: Vec<(i32, u32)> = if let Some(fds_arc) = meta.fds.upgrade() {
                    fds_arc.read().table.iter().map(|(&fd, ent)| (fd, fdtype_for_entry(&ent.file.entry))).collect()
                } else {
                    Vec::new()
                };
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), ((items.len() + 4) * SIZEOF_PROC_FDINFO) as i64)));
                }
                let max_items = buffersize / SIZEOF_PROC_FDINFO;
                let mut out = Vec::with_capacity(items.len().min(max_items) * SIZEOF_PROC_FDINFO);
                for (fd, fdt) in items.into_iter().take(max_items) {
                    out.extend_from_slice(&fd.to_le_bytes());
                    out.extend_from_slice(&fdt.to_le_bytes());
                }
                let ret = out.len() as i64;
                Some(Ok((out, ret)))
            }
            PROC_PIDVNODEPATHINFO => {
                if buffersize == 0 {
                    return Some(Ok((Vec::new(), SIZEOF_PROC_VNODEPATHINFO as i64)));
                }
                let cwd = meta.cwd.upgrade().map(|c| c.read().clone()).unwrap_or_else(|| String::from("/"));
                let cwd_ino = self.stat_path_ex(&cwd, true).map(|s| s.ino).unwrap_or(2);
                let mut out = vec![0u8; SIZEOF_PROC_VNODEPATHINFO];
                let cdir = encode_vnode_info_path(self, &cwd, 0o040755, cwd_ino, 0, 0, 0, 0);
                let rdir = encode_vnode_info_path(self, "/", 0o040755, 2, 0, 0, 0, 0);
                out[0..SIZEOF_VNODE_INFO_PATH].copy_from_slice(&cdir);
                out[SIZEOF_VNODE_INFO_PATH..SIZEOF_PROC_VNODEPATHINFO].copy_from_slice(&rdir);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Some(Ok((out, take as i64)))
            }
            PROC_PIDREGIONINFO | PROC_PIDREGIONPATHINFO | PROC_PIDREGIONPATHINFO2 | PROC_PIDREGIONPATHINFO3 => {
                self.query_proc_region_or_path_info(meta, flavor, arg, buffersize)
            }
            PROC_PIDUNIQIDENTIFIERINFO | PROC_PIDCOALITIONINFO | PROC_PIDNOTEEXIT | PROC_PIDORIGINATORINFO => {
                self.query_proc_identity_or_coalition_info(pid, meta, flavor, buffersize)
            }
            PROC_PIDT_BSDINFOWITHUNIQID => {
                if buffersize == 0 { return Some(Ok((Vec::new(), 192))); }
                let (bsd, _) = self.query_proc_info_with_arg(PROC_INFO_CALL_PIDINFO, pid as i32, PROC_PIDTBSDINFO, 0, 136).ok()?;
                let (uid_b, _) = self.query_proc_identity_or_coalition_info(pid, meta, PROC_PIDUNIQIDENTIFIERINFO, 56)?.ok()?;
                let mut out = vec![0u8; 192];
                out[..bsd.len().min(136)].copy_from_slice(&bsd[..bsd.len().min(136)]);
                out[136..136 + uid_b.len().min(56)].copy_from_slice(&uid_b[..uid_b.len().min(56)]);
                let take = 192.min(buffersize);
                out.truncate(take);
                Some(Ok((out, take as i64)))
            }
            PROC_PIDT_SHORTBSDINFO => {
                Some(Ok(wq_fdext_p65::query_proc_bsdshortinfo(pid, meta, buffersize)))
            }
            PROC_PIDLISTDYNKQUEUES => {
                Some(Ok(wq_fdext_p65::query_proc_listdynkqueues(self, pid, meta, buffersize)))
            }
            PROC_PIDIPCTABLEINFO | PROC_PIDDYLDINFO => {
                self.query_proc_ipc_or_dyld_info(meta, flavor, buffersize)
            }
            PROC_PIDARCHINFO | PROC_PIDPLATFORMINFO | PROC_PIDLISTUPTRS => {
                self.query_proc_arch_platform_or_uptrs(pid, meta, flavor, buffersize)
            }
            PROC_PIDLISTTHREADS
            | PROC_PIDLISTTHREADIDS
            | PROC_PIDTHREADINFO
            | PROC_PIDTHREADID64INFO
            | PROC_PIDTHREADPATHINFO
            | PROC_PIDTHREADSCHEDINFO
            | PROC_PIDTHREADCOUNTS
            | PROC_PIDEXITREASONINFO
            | PROC_PIDEXITREASONBASICINFO => {
                self.query_proc_thread_or_exitreason_info(pid, meta, flavor, arg, buffersize)
            }
            PROC_PIDWORKQUEUEINFO => {
                Some(Ok(wq_fdext_p65::query_proc_workqueue_info(self, pid, meta, buffersize)))
            }
            PROC_PID_RUSAGE => {
                Some(self.rlimit_ledger.encode_proc_pid_rusage(self, pid, arg as i32, buffersize))
            }
            PROC_PIDLISTFILEPORTS => {
                if arg != 0 {
                    self.query_proc_thread_or_exitreason_info(pid, meta, PROC_PIDTHREADID64INFO, arg, buffersize)
                } else {
                    Some(Ok((Vec::new(), 0)))
                }
            }
            _ => None,
        }
    }

    pub(crate) fn query_proc_pidfdinfo(
        &self, meta: &RegisteredProcMeta, fd: i32, flavor: i32, buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        if matches!(flavor, PROC_PIDFDCHANNELINFO | PROC_PIDFDGUARDINFO) {
            return wq_fdext_p65::query_proc_pidfd_guard_or_channel_info(self, meta, fd, flavor, buffersize);
        }
        let uid = meta.uid.load(Ordering::Acquire);
        let gid = meta.gid.load(Ordering::Acquire);
        let fds_arc = meta.fds.upgrade().ok_or(Errno::Ebadf)?;
        let (pfi, vfs_entry, st_info, path_str, rdev) = {
            let fg = fds_arc.read();
            let ent = fg.table.get(&fd).ok_or(Errno::Ebadf)?;
            let fdt = fdtype_for_entry(&ent.file.entry);
            let pfi = encode_proc_fileinfo(ent, fdt);
            let ve = ent.file.entry.clone();
            let st = fg.stat_fd_ex(fd)?;
            let p = fg.get_fd_path(fd).unwrap_or_else(|_| match &ve {
                VfsEntry::OsLog { stream: false } => String::from("/dev/oslog"),
                VfsEntry::OsLog { stream: true } => String::from("/dev/oslog_stream"),
                VfsEntry::DiskDevice(d) => d.dev_path.clone(),
                _ => String::new(),
            });
            let rdev = match &ve {
                VfsEntry::DiskDevice(d) => d.rdev(),
                VfsEntry::CharConsole => 1,
                VfsEntry::CharNull => (3 << 24) | 2,
                VfsEntry::CharZero => (3 << 24) | 3,
                VfsEntry::CharRandom => (14 << 24) | 1,
                VfsEntry::OsLog { stream: false } => 42 << 24,
                VfsEntry::OsLog { stream: true } => (42 << 24) | 1,
                _ => crate::macos_cli_top_ps::darwin_rdev_for_dev_path(&p, st.ino, st.mode),
            };
            (pfi, ve, st, p, rdev)
        };

        match flavor {
            PROC_PIDFDVNODEINFO | PROC_PIDFDVNODEPATHINFO => {
                if fdtype_for_entry(&vfs_entry) != PROX_FDTYPE_VNODE { return Err(Errno::Einval); }
                let want_sz = if flavor == PROC_PIDFDVNODEINFO { SIZEOF_VNODE_FDINFO } else { SIZEOF_VNODE_FDINFOWITHPATH };
                if buffersize == 0 { return Ok((Vec::new(), want_sz as i64)); }
                let vip = encode_vnode_info_path(self, &path_str, st_info.mode, st_info.ino, uid, gid, st_info.size, rdev);
                let mut out = vec![0u8; want_sz];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                out[SIZEOF_PROC_FILEINFO..want_sz].copy_from_slice(&vip[..want_sz - SIZEOF_PROC_FILEINFO]);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            PROC_PIDFDPIPEINFO => {
                let pipe = match &vfs_entry {
                    VfsEntry::PipeRead(p) | VfsEntry::PipeWrite(p) => Arc::clone(p),
                    _ => return Err(Errno::Einval),
                };
                if buffersize == 0 { return Ok((Vec::new(), SIZEOF_PIPE_FDINFO as i64)); }
                let mut out = vec![0u8; SIZEOF_PIPE_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let h = pipe.kernel_handle_id();
                let vst = encode_vinfo_stat(0, 0o010600, h, uid, gid, pipe.readable_bytes() as u64, 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                out[160..168].copy_from_slice(&h.to_le_bytes());
                out[168..176].copy_from_slice(&(h ^ 1).to_le_bytes());
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            PROC_PIDFDKQUEUEINFO => {
                if !matches!(vfs_entry, VfsEntry::Kqueue(_)) { return Err(Errno::Einval); }
                if buffersize == 0 { return Ok((Vec::new(), SIZEOF_KQUEUE_FDINFO as i64)); }
                let mut out = vec![0u8; SIZEOF_KQUEUE_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(0, 0o020600, 0x4B51_0000 + (fd as u64), uid, gid, 0, 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                out[160..164].copy_from_slice(&0x30u32.to_le_bytes());
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            PROC_PIDFDPSEMINFO => {
                if fdtype_for_entry(&vfs_entry) != PROX_FDTYPE_PSEM && !path_str.starts_with("/sem.") { return Err(Errno::Einval); }
                if buffersize == 0 { return Ok((Vec::new(), SIZEOF_PSEM_FDINFO as i64)); }
                let mut out = vec![0u8; SIZEOF_PSEM_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(0, st_info.mode, st_info.ino, uid, gid, st_info.size, 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                let nb = path_str.as_bytes();
                let ntake = nb.len().min(1023);
                out[160..160 + ntake].copy_from_slice(&nb[..ntake]);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            PROC_PIDFDPSHMINFO => {
                let shm = match &vfs_entry { VfsEntry::PosixShm(s) => Arc::clone(s), _ => return Err(Errno::Einval) };
                if buffersize == 0 { return Ok((Vec::new(), SIZEOF_PSHM_FDINFO as i64)); }
                let mut out = vec![0u8; SIZEOF_PSHM_FDINFO];
                out[0..SIZEOF_PROC_FILEINFO].copy_from_slice(&pfi);
                let vst = encode_vinfo_stat(0, shm.mode(), shm.ino(), uid, gid, shm.size_bytes(), 0, 1_733_529_600);
                out[24..160].copy_from_slice(&vst);
                let take = out.len().min(buffersize);
                out.truncate(take);
                Ok((out, take as i64))
            }
            PROC_PIDFDSOCKETINFO => {
                self.encode_proc_pidfdsocketinfo(&pfi, &vfs_entry, uid, gid, buffersize)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub(super) fn resolve_audittoken_pid(&self, raw_tok: &[u8]) -> BsdResult<u32> {
        if raw_tok.len() < SIZEOF_AUDIT_TOKEN_T { return Err(Errno::Einval); }
        let target_pid = u32::from_le_bytes([raw_tok[20], raw_tok[21], raw_tok[22], raw_tok[23]]);
        if target_pid == 0 { return Err(Errno::Esrch); }
        let tok_idver = u32::from_le_bytes([raw_tok[28], raw_tok[29], raw_tok[30], raw_tok[31]]);
        let g = self.proc_signals.read();
        let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if meta.sigs.strong_count() == 0 { return Err(Errno::Esrch); }
        if tok_idver != 0 {
            if let Some(t) = meta.task.upgrade() {
                let cur_idver = t.current_audit_token().vals[7];
                if cur_idver != 0 && cur_idver != tok_idver { return Err(Errno::Esrch); }
            }
        }
        Ok(target_pid)
    }

    pub(super) fn check_cansignal_target(&self, caller: &crate::proc::BsdProcess, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.read();
        let meta = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if meta.sigs.strong_count() == 0 { return Err(Errno::Esrch); }
        let target_uid = meta.uid.load(Ordering::Acquire);
        let dirty = meta.dirty_state.load(Ordering::Acquire);
        drop(g);
        let caller_euid = caller.euid.load(Ordering::Acquire);
        let caller_ruid = caller.ruid.load(Ordering::Acquire);
        if caller_euid != 0 && caller_euid != target_uid && caller_ruid != target_uid { return Err(Errno::Eperm); }
        Ok(dirty)
    }

    pub(super) fn proc_terminate_target(&self, caller: &crate::proc::BsdProcess, target_pid: u32) -> BsdResult<i64> {
        if target_pid == 0 { return Err(Errno::Einval); }
        if target_pid == caller.pid || target_pid == 1 { return Err(Errno::Eperm); }
        let dirty = self.check_cansignal_target(caller, target_pid)?;
        // XNU `memorystatus_on_terminate`: mark `P_DIRTY_TERMINATED` before signaling so a
        // currently-dirty daemon is immediately `SIGKILL`ed as soon as it transitions to clean.
        if let Some(meta) = self.proc_signals.read().get(&target_pid) {
            meta.dirty_state
                .fetch_or(uptrs_dirty_p65::P_DIRTY_TERMINATED_BIT, Ordering::AcqRel);
        }
        let sig = if (dirty & PROC_DIRTY_TRACKED) != 0 && (dirty & PROC_DIRTY_IS_DIRTY) == 0 {
            crate::signal::SIGKILL
        } else {
            crate::signal::SIGTERM
        };
        self.signal_pid(target_pid, sig)?;
        Ok(sig as i64)
    }

    pub fn handle_sys_proc_info(
        &self, proc: &crate::proc::BsdProcess, frame: &rxnu_hal::arch::SyscallFrame,
    ) -> BsdResult<i64> {
        let (callnum, raw_pid, flavor) = (frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx as i32);
        let (arg, buf_va, raw_bufsize) = (frame.arg3_r10, frame.arg4_r8, frame.arg5_r9 as usize);
        if callnum == PROC_INFO_CALL_SETCONTROL {
            return self.handle_proc_setcontrol(proc, raw_pid, flavor, arg, buf_va, raw_bufsize);
        }
        if callnum == crate::fdinfo_ext_consts::PROC_INFO_CALL_PIDFILEPORTINFO {
            return self.fdinfo_ext.handle_pidfileportinfo_bsd(
                proc, raw_pid, flavor as u32, arg, buf_va, frame.arg5_r9,
            );
        }
        if callnum == PROC_INFO_CALL_PIDDYNKQUEUEINFO {
            if buf_va == 0 && frame.arg5_r9 != 0 { return Err(Errno::Efault); }
            let pid = if raw_pid == 0 { proc.pid } else if raw_pid > 0 { raw_pid as u32 } else { return Err(Errno::Einval); };
            let meta_snap = self.proc_signals.read().get(&pid).ok_or(Errno::Esrch)?.clone_snapshot();
            let bufsize = if buf_va == 0 { 0 } else { raw_bufsize.min(131072) };
            let (bytes, ret) = wq_fdext_p65::query_proc_dynkqueueinfo(self, pid, &meta_snap, arg, flavor, bufsize)?;
            if buf_va != 0 && !bytes.is_empty() {
                proc.task.vm.lock().write_user_bytes(buf_va, &bytes).map_err(Errno::from_kern_return)?;
            }
            return Ok(ret);
        }
        if let Some(res) = self.try_handle_proc_coal_fghw_udata(proc, callnum, raw_pid, flavor, arg, buf_va, raw_bufsize, frame.arg5_r9) {
            return res;
        }
        if let Some(res) = self.try_handle_proc_info_ctl(proc, callnum, raw_pid, flavor, arg, buf_va, raw_bufsize, frame.arg5_r9) {
            return res;
        }
        if buf_va == 0 && frame.arg5_r9 != 0 { return Err(Errno::Efault); }
        let allow_self_zero = matches!(
            flavor,
            PROC_PIDIPCTABLEINFO | PROC_PIDUNIQIDENTIFIERINFO | PROC_PIDT_BSDINFOWITHUNIQID | PROC_PIDARCHINFO
                | PROC_PIDCOALITIONINFO | PROC_PIDNOTEEXIT | PROC_PIDORIGINATORINFO | PROC_PIDLISTUPTRS
                | PROC_PIDLISTDYNKQUEUES | PROC_PIDDYLDINFO | PROC_PIDPLATFORMINFO | PROC_PIDWORKQUEUEINFO
                | PROC_PIDT_SHORTBSDINFO | PROC_PIDLISTTHREADS | PROC_PIDLISTTHREADIDS | PROC_PIDTHREADINFO
                | PROC_PIDTHREADID64INFO | PROC_PIDTHREADPATHINFO | PROC_PIDTHREADSCHEDINFO | PROC_PIDTHREADCOUNTS
                | PROC_PIDEXITREASONINFO | PROC_PIDEXITREASONBASICINFO | PROC_PID_RUSAGE
        ) || (flavor == PROC_PIDLISTFILEPORTS && arg != 0);
        let pid = if callnum == PROC_INFO_CALL_PIDINFO && raw_pid == 0 && allow_self_zero {
            proc.pid as i32
        } else {
            raw_pid
        };
        if callnum == PROC_INFO_CALL_PIDINFO && pid <= 0 {
            return Err(Errno::Einval);
        }
        if callnum == PROC_INFO_CALL_PIDINFO && pid == (proc.pid as i32) {
            self.sync_proc_threads_from_bsd(proc);
        }
        if callnum == PROC_INFO_CALL_PIDINFO && matches!(flavor, PROC_PIDEXITREASONINFO | PROC_PIDEXITREASONBASICINFO) {
            return self.handle_sys_proc_exitreason(proc, pid, flavor, buf_va, raw_bufsize);
        }
        if callnum == PROC_INFO_CALL_PIDINFO && flavor == PROC_PIDCOALITIONINFO && pid > 0 {
            self.maybe_sync_caller_coalition_cache(proc, pid as u32, buf_va, raw_bufsize);
        }
        if callnum == PROC_INFO_CALL_PIDINFO && flavor == PROC_PIDLISTUPTRS && buf_va != 0 && raw_bufsize < SIZEOF_PROC_UPTR {
            let _ = self.query_proc_info_with_arg(callnum, pid, PROC_PIDPLATFORMINFO, 0, 0)?;
            return Ok(0);
        }
        let bufsize = if buf_va == 0 { 0 } else if callnum == PROC_INFO_CALL_PIDRUSAGE { 512 } else { raw_bufsize.min(131072) };
        let (bytes, ret) = self.query_proc_info_with_arg(callnum, pid, flavor, arg, bufsize)?;
        if buf_va != 0 && !bytes.is_empty() {
            proc.task.vm.lock().write_user_bytes(buf_va, &bytes).map_err(Errno::from_kern_return)?;
        }
        Ok(ret)
    }
}
