#![forbid(unsafe_code)]

//! Wave 1 Track A3 — Darwin 24.2 / 25 (`macOS 15.2` & `macOS 26` `x86_64` LP64) Binary Introspection
//! Serializers for Unmodified Native macOS `/usr/bin/top` (`libtop` + `ncurses`) and `/bin/ps`.

pub use crate::macos_cli_top_ps_consts::*;

mod sysctl_host_vm;
pub use sysctl_host_vm::*;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
use crate::syscall::proc_info_consts::{
    PROC_INFO_CALL_LISTPIDS, PROC_INFO_CALL_PIDINFO, PROC_PIDPATHINFO, PROC_PIDTASKALLINFO,
    PROC_PIDTASKINFO, PROC_PIDTBSDINFO, PROC_PIDT_SHORTBSDINFO,
};
use crate::vfs::{RamFs, RegisteredProcMeta};

#[inline]
pub(super) fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub(super) fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub(super) fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline]
pub(super) fn put_i64(buf: &mut [u8], off: usize, v: i64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

/// Normalized snapshot of a live RXNU process derived from `RamFs::proc_signals` & `MachTaskContext`.
#[derive(Debug, Clone)]
pub struct LiveProcIntrospectionRow {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub sid: u32,
    pub uid: u32,
    pub gid: u32,
    pub ruid: u32,
    pub rgid: u32,
    pub comm_short: String,
    pub exec_path: String,
    pub argv: Vec<String>,
    pub start_sec: i64,
    pub start_usec: i32,
    pub open_files: u32,
    pub tdev: u32,
    pub tpgid: u32,
    pub has_ctty: bool,
    pub is_session_leader: bool,
    pub is_suspended: bool,
    pub extra_p_flags: u32,
    pub virtual_bytes: u64,
    pub resident_bytes: u64,
    pub resident_pages: u32,
    pub vma_regions: u32,
    pub user_time_ns: u64,
    pub system_time_ns: u64,
    pub faults: u32,
    pub pageins: u32,
    pub cow_faults: u32,
}

fn inspect_proc_fds(meta: &RegisteredProcMeta, pgid: u32) -> (u32, u32, u32, bool) {
    let Some(fds_arc) = meta.fds.upgrade() else {
        return (3, DARWIN_NODEV, 0, false);
    };
    let fg = fds_arc.lock();
    let mut open_cnt = (0..64i32).filter(|&fd| fg.get_fd_flags(fd).is_ok()).count() as u32;
    if fg.get_fd_flags(255).is_ok() {
        open_cnt += 1;
    }
    for fd in [0i32, 1, 2, 255] {
        let is_console = fg.is_char_console_fd(fd);
        if let Ok(Some(pty)) = fg.get_tty_pty(fd) {
            let tdev = if is_console {
                DARWIN_DEV_CONSOLE
            } else {
                darwin_pts_dev_t(pty.tty_index())
            };
            let tpg = pty.foreground_pgid();
            return (open_cnt.max(1), tdev, if tpg != 0 { tpg } else { pgid }, true);
        }
    }
    (open_cnt, DARWIN_NODEV, 0, false)
}

/// Captures a live `LiveProcIntrospectionRow` for `(pid, meta)` from RXNU process & Mach VM state.
pub fn snapshot_live_proc_row(
    vfs: &RamFs,
    pid: u32,
    meta: &RegisteredProcMeta,
) -> LiveProcIntrospectionRow {
    let uid = meta.uid.load(Ordering::Acquire);
    let gid = meta.gid.load(Ordering::Acquire);
    let ppid = meta.ppid.load(Ordering::Acquire);
    let pgid = meta.pgid.load(Ordering::Acquire);
    let sid = meta.sid.load(Ordering::Acquire);
    let raw_comm = meta.comm.lock().clone();
    let exec_raw = meta.exec_path.lock().clone();
    let argv = meta.argv.lock().clone();

    let exec_path = if !exec_raw.is_empty() {
        exec_raw
    } else if raw_comm.starts_with('/') {
        raw_comm.clone()
    } else if let Some(first) = argv.first().filter(|a| a.starts_with('/')) {
        first.clone()
    } else if pid == 1 {
        String::from("/sbin/launchd")
    } else {
        raw_comm.clone()
    };

    let base_src = if !raw_comm.is_empty() { raw_comm.as_str() } else { exec_path.as_str() };
    let short_slice = base_src.rsplit('/').next().unwrap_or(base_src);
    let comm_short = if short_slice.is_empty() {
        String::from("rxnu_task")
    } else {
        String::from(short_slice)
    };

    let (open_files, tdev, tpgid, has_ctty) = inspect_proc_fds(meta, pgid);
    let is_session_leader = sid != 0 && sid == pid;
    let extra_p_flags = vfs.mach_exc.proc_p_flags(pid);

    let (vma_regions, resident_pages, dfaults, cfaults, ffaults, is_suspended) =
        if let Some(task_arc) = meta.task.upgrade() {
            let vm = task_arc.vm.lock();
            (
                (vm.vma_count() as u32).max(1),
                (vm.resident_page_count() as u32).max(1),
                vm.demand_faults_resolved as u32,
                vm.cow_faults_resolved as u32,
                vm.file_faults_resolved as u32,
                task_arc.is_suspended(),
            )
        } else {
            (4, 512, 16, 2, 8, false)
        };

    let resident_bytes = (resident_pages as u64) * 4096;
    let virtual_bytes = ((vma_regions as u64) * 65_536)
        .max(resident_bytes)
        .max(16 * 1024 * 1024);
    let faults = dfaults.saturating_add(cfaults).max(1);
    let user_time_ns = 1_500_000u64.saturating_add((faults as u64) * 25_000);
    let system_time_ns = 750_000u64.saturating_add((open_files as u64) * 50_000);

    LiveProcIntrospectionRow {
        pid,
        ppid,
        pgid,
        sid,
        uid,
        gid,
        ruid: uid,
        rgid: gid,
        comm_short,
        exec_path,
        argv,
        start_sec: meta.start_sec,
        start_usec: meta.start_usec,
        open_files,
        tdev,
        tpgid,
        has_ctty,
        is_session_leader,
        is_suspended,
        extra_p_flags,
        virtual_bytes,
        resident_bytes,
        resident_pages,
        vma_regions,
        user_time_ns,
        system_time_ns,
        faults,
        pageins: ffaults,
        cow_faults: cfaults,
    }
}

/// Snapshots all live non-reaped processes in PID order from `RamFs`.
pub fn snapshot_all_live_procs(vfs: &RamFs) -> Vec<LiveProcIntrospectionRow> {
    let snaps: Vec<(u32, RegisteredProcMeta)> = {
        let mut g = vfs.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        g.iter().map(|(&pid, m)| (pid, m.clone_snapshot())).collect()
    };
    snaps
        .iter()
        .map(|(pid, m)| snapshot_live_proc_row(vfs, *pid, m))
        .collect()
}

pub(super) const P_ZOMBIE_ROW_FLAG: u32 = 1 << 31;

/// Snapshots a single live process `pid` from `RamFs` (`Err(Errno::Esrch)` if absent).
pub fn snapshot_single_live_proc(vfs: &RamFs, pid: u32) -> BsdResult<LiveProcIntrospectionRow> {
    let live_meta = {
        let mut g = vfs.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        g.get(&pid).map(|m| m.clone_snapshot())
    };
    if let Some(m) = live_meta {
        return Ok(snapshot_live_proc_row(vfs, pid, &m));
    }
    let z = vfs.exited_children.lock().get(&pid).copied().ok_or(Errno::Esrch)?;
    let (_, gid, raw_comm) = vfs
        .exited_dirty
        .lock()
        .get(&pid)
        .cloned()
        .unwrap_or((0, 0, String::from("zombie")));
    let short_s = raw_comm.rsplit('/').next().unwrap_or(raw_comm.as_str());
    let comm_short = if short_s.is_empty() { String::from("zombie") } else { String::from(short_s) };
    Ok(LiveProcIntrospectionRow {
        pid: z.pid,
        ppid: z.ppid,
        pgid: z.pgid,
        sid: z.pgid,
        uid: z.uid,
        gid,
        ruid: z.uid,
        rgid: gid,
        comm_short,
        exec_path: raw_comm,
        argv: Vec::new(),
        start_sec: 1,
        start_usec: 0,
        open_files: 0,
        tdev: DARWIN_NODEV,
        tpgid: 0,
        has_ctty: false,
        is_session_leader: false,
        is_suspended: false,
        extra_p_flags: P_ZOMBIE_ROW_FLAG,
        virtual_bytes: 0,
        resident_bytes: 0,
        resident_pages: 0,
        vma_regions: 0,
        user_time_ns: 1_000_000,
        system_time_ns: 500_000,
        faults: 1,
        pageins: 0,
        cow_faults: 0,
    })
}

// 1. BSD `#336 proc_info` Serializers (`proc_bsdinfo`, `proc_taskinfo`, `proc_taskallinfo`)

/// Encodes `PROC_INFO_CALL_LISTPIDS` (`callnum = 1`) honoring Darwin `PROC_*_ONLY` filters.
pub fn encode_proc_listpids(
    vfs: &RamFs,
    list_type: u32,
    typeinfo: u32,
    buffersize: usize,
) -> (Vec<u8>, i64) {
    let filtered: Vec<u32> = snapshot_all_live_procs(vfs)
        .into_iter()
        .filter(|r| match list_type {
            PROC_PGRP_ONLY => r.pgid == typeinfo,
            PROC_TTY_ONLY => r.tdev == typeinfo,
            PROC_UID_ONLY => r.uid == typeinfo,
            PROC_RUID_ONLY => r.ruid == typeinfo,
            PROC_PPID_ONLY => r.ppid == typeinfo,
            _ => true,
        })
        .map(|r| r.pid)
        .collect();

    if buffersize == 0 {
        return (Vec::new(), ((filtered.len().saturating_add(4)) * 4) as i64);
    }
    let max_pids = buffersize / 4;
    let mut out = Vec::with_capacity(filtered.len().min(max_pids) * 4);
    for pid in filtered.into_iter().take(max_pids) {
        out.extend_from_slice(&pid.to_le_bytes());
    }
    let ret = out.len() as i64;
    (out, ret)
}

/// Serializes exact `136`-byte Darwin `x86_64` `struct proc_bsdinfo` (`PROC_PIDTBSDINFO = 3`).
pub fn encode_proc_bsdinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_BSDINFO] {
    let mut b = [0u8; SIZEOF_PROC_BSDINFO];
    let mut pbi_flags = PROC_FLAG_LP64;
    if row.is_session_leader {
        pbi_flags |= PROC_FLAG_SLEADER;
    }
    if row.has_ctty {
        pbi_flags |= PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
    }
    if (row.extra_p_flags & P_TRACED) != 0 {
        pbi_flags |= PROC_FLAG_TRACED;
    }
    let status = if (row.extra_p_flags & P_ZOMBIE_ROW_FLAG) != 0 {
        BSD_SZOMB
    } else if row.is_suspended {
        BSD_SSTOP
    } else {
        BSD_SRUN
    };

    put_u32(&mut b, PBI_OFF_FLAGS, pbi_flags);
    put_u32(&mut b, PBI_OFF_STATUS, status);
    put_u32(&mut b, PBI_OFF_PID, row.pid);
    put_u32(&mut b, PBI_OFF_PPID, row.ppid);
    put_u32(&mut b, PBI_OFF_UID, row.uid);
    put_u32(&mut b, PBI_OFF_GID, row.gid);
    put_u32(&mut b, PBI_OFF_RUID, row.ruid);
    put_u32(&mut b, PBI_OFF_RGID, row.rgid);
    put_u32(&mut b, PBI_OFF_SVUID, row.uid);
    put_u32(&mut b, PBI_OFF_SVGID, row.gid);

    let cb = row.comm_short.as_bytes();
    let cl1 = cb.len().min(15);
    b[PBI_OFF_COMM..PBI_OFF_COMM + cl1].copy_from_slice(&cb[..cl1]);
    let cl2 = cb.len().min(31);
    b[PBI_OFF_NAME..PBI_OFF_NAME + cl2].copy_from_slice(&cb[..cl2]);

    put_u32(&mut b, PBI_OFF_NFILES, row.open_files);
    put_u32(&mut b, PBI_OFF_PGID, row.pgid);
    put_u32(&mut b, PBI_OFF_PJOBC, 1);
    put_u32(&mut b, PBI_OFF_E_TDEV, row.tdev);
    put_u32(&mut b, PBI_OFF_E_TPGID, row.tpgid);
    put_i32(&mut b, PBI_OFF_NICE, 0);
    put_u64(&mut b, PBI_OFF_START_TVSEC, row.start_sec.max(0) as u64);
    put_u64(&mut b, PBI_OFF_START_TVUSEC, row.start_usec.max(0) as u64);
    b
}

/// Serializes exact `96`-byte Darwin `x86_64` `struct proc_taskinfo` (`PROC_PIDTASKINFO = 4`).
pub fn encode_proc_taskinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_TASKINFO] {
    let mut t = [0u8; SIZEOF_PROC_TASKINFO];
    put_u64(&mut t, PTI_OFF_VIRTUAL_SIZE, row.virtual_bytes);
    put_u64(&mut t, PTI_OFF_RESIDENT_SIZE, row.resident_bytes);
    put_u64(&mut t, PTI_OFF_TOTAL_USER, row.user_time_ns);
    put_u64(&mut t, PTI_OFF_TOTAL_SYSTEM, row.system_time_ns);
    put_u64(&mut t, PTI_OFF_THREADS_USER, row.user_time_ns);
    put_u64(&mut t, PTI_OFF_THREADS_SYSTEM, row.system_time_ns);
    put_i32(&mut t, PTI_OFF_POLICY, POLICY_TIMESHARE_DARWIN);
    put_i32(&mut t, PTI_OFF_FAULTS, row.faults as i32);
    put_i32(&mut t, PTI_OFF_PAGEINS, row.pageins as i32);
    put_i32(&mut t, PTI_OFF_COW_FAULTS, row.cow_faults as i32);
    put_i32(&mut t, PTI_OFF_MESSAGES_SENT, 8);
    put_i32(&mut t, PTI_OFF_MESSAGES_RECEIVED, 8);
    put_i32(&mut t, PTI_OFF_SYSCALLS_MACH, 16);
    put_i32(&mut t, PTI_OFF_SYSCALLS_UNIX, 32);
    put_i32(&mut t, PTI_OFF_CSW, 8);
    put_i32(&mut t, PTI_OFF_THREADNUM, 1);
    put_i32(&mut t, PTI_OFF_NUMRUNNING, if row.is_suspended { 0 } else { 1 });
    put_i32(&mut t, PTI_OFF_PRIORITY, 31);
    t
}

/// Serializes exact `232`-byte Darwin `x86_64` `struct proc_taskallinfo` (`PROC_PIDTASKALLINFO = 2`).
pub fn encode_proc_taskallinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_TASKALLINFO] {
    let mut all = [0u8; SIZEOF_PROC_TASKALLINFO];
    all[..SIZEOF_PROC_BSDINFO].copy_from_slice(&encode_proc_bsdinfo_from_row(row));
    all[SIZEOF_PROC_BSDINFO..].copy_from_slice(&encode_proc_taskinfo_from_row(row));
    all
}

/// Serializes exact `64`-byte Darwin `x86_64` `struct proc_bsdshortinfo` (`PROC_PIDT_SHORTBSDINFO = 13`).
pub fn encode_proc_shortbsdinfo_from_row(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_PROC_BSDSHORTINFO] {
    let mut sb = [0u8; SIZEOF_PROC_BSDSHORTINFO];
    let status = if (row.extra_p_flags & P_ZOMBIE_ROW_FLAG) != 0 {
        BSD_SZOMB
    } else if row.is_suspended {
        BSD_SSTOP
    } else {
        BSD_SRUN
    };
    let mut pbsf = PROC_FLAG_LP64;
    if row.is_session_leader {
        pbsf |= PROC_FLAG_SLEADER;
    }
    if row.has_ctty {
        pbsf |= PROC_FLAG_CTTY | PROC_FLAG_CONTROLT;
    }
    put_u32(&mut sb, 0, row.pid);
    put_u32(&mut sb, 4, row.ppid);
    put_u32(&mut sb, 8, row.pgid);
    put_u32(&mut sb, 12, status);
    let cb = row.comm_short.as_bytes();
    let cl = cb.len().min(15);
    sb[16..16 + cl].copy_from_slice(&cb[..cl]);
    put_u32(&mut sb, 32, pbsf);
    put_u32(&mut sb, 36, row.uid);
    put_u32(&mut sb, 40, row.gid);
    put_u32(&mut sb, 44, row.ruid);
    put_u32(&mut sb, 48, row.rgid);
    put_u32(&mut sb, 52, row.uid);
    put_u32(&mut sb, 56, row.gid);
    sb
}

/// Serializes `PROC_PIDPATHINFO` (`flavor = 11`, NUL-terminated executable path, returning `strlen`).
pub fn encode_proc_pidpathinfo_from_row(
    row: &LiveProcIntrospectionRow,
    buffersize: usize,
) -> BsdResult<(Vec<u8>, i64)> {
    if buffersize == 0 || buffersize > PROC_PIDPATHINFO_MAXSIZE {
        return Err(Errno::Einval);
    }
    let pb = row.exec_path.as_bytes();
    if pb.len() + 1 > buffersize {
        return Err(Errno::Enomem);
    }
    let mut buf = vec![0u8; pb.len() + 1];
    buf[..pb.len()].copy_from_slice(pb);
    Ok((buf, pb.len() as i64))
}

#[inline]
fn slice_or_probe(bytes: &[u8], buffersize: usize) -> BsdResult<(Vec<u8>, i64)> {
    if buffersize == 0 {
        Ok((Vec::new(), bytes.len() as i64))
    } else {
        let n = bytes.len().min(buffersize);
        Ok((bytes[..n].to_vec(), n as i64))
    }
}

/// Drop-in 1-line `#336 proc_info` dispatcher for `RamFs::query_proc_info_with_arg` covering
/// `PROC_LISTPIDS` (`1`) and `PROC_PIDINFO` (`2`: flavors `2`, `3`, `4`, `11`, `13`).
pub fn try_query_top_ps_proc_info(
    vfs: &RamFs,
    callnum: i32,
    pid_or_type: i32,
    flavor_or_typeinfo: i32,
    buffersize: usize,
) -> Option<BsdResult<(Vec<u8>, i64)>> {
    match callnum {
        PROC_INFO_CALL_LISTPIDS => Some(Ok(encode_proc_listpids(
            vfs,
            pid_or_type as u32,
            flavor_or_typeinfo as u32,
            buffersize,
        ))),
        PROC_INFO_CALL_PIDINFO => {
            if !matches!(
                flavor_or_typeinfo,
                PROC_PIDTASKALLINFO
                    | PROC_PIDTBSDINFO
                    | PROC_PIDTASKINFO
                    | PROC_PIDPATHINFO
                    | PROC_PIDT_SHORTBSDINFO
            ) {
                return None;
            }
            let row = match snapshot_single_live_proc(vfs, pid_or_type as u32) {
                Ok(r) => r,
                Err(e) => return Some(Err(e)),
            };
            let res = match flavor_or_typeinfo {
                PROC_PIDTBSDINFO => slice_or_probe(&encode_proc_bsdinfo_from_row(&row), buffersize),
                PROC_PIDTASKINFO => slice_or_probe(&encode_proc_taskinfo_from_row(&row), buffersize),
                PROC_PIDTASKALLINFO => {
                    slice_or_probe(&encode_proc_taskallinfo_from_row(&row), buffersize)
                }
                PROC_PIDPATHINFO => encode_proc_pidpathinfo_from_row(&row, buffersize),
                PROC_PIDT_SHORTBSDINFO => {
                    slice_or_probe(&encode_proc_shortbsdinfo_from_row(&row), buffersize)
                }
                _ => unreachable!(),
            };
            Some(res)
        }
        _ => None,
    }
}
