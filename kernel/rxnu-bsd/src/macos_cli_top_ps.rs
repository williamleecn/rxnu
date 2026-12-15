#![forbid(unsafe_code)]

//! Wave 1 Track A3 — Darwin 24.2 (`macOS 15.2` `x86_64` LP64) Binary Introspection
//! Serializers for Unmodified Native macOS `/usr/bin/top` (`libtop` + `ncurses`) and `/bin/ps`.

pub use crate::macos_cli_top_ps_consts::*;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_mach::vm::MachTaskContext;

use crate::errno::{BsdResult, Errno};
use crate::syscall::proc_info_consts::{
    PROC_INFO_CALL_LISTPIDS, PROC_INFO_CALL_PIDINFO, PROC_PIDPATHINFO, PROC_PIDTASKALLINFO,
    PROC_PIDTASKINFO, PROC_PIDTBSDINFO, PROC_PIDT_SHORTBSDINFO,
};
use crate::vfs::{RamFs, RegisteredProcMeta};

#[inline]
fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
#[inline]
fn put_i64(buf: &mut [u8], off: usize, v: i64) {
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

/// Snapshots a single live process `pid` from `RamFs` (`Err(Errno::Esrch)` if absent).
const P_ZOMBIE_ROW_FLAG: u32 = 1 << 31;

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

// 2. BSD `sysctl` Serializers (`648B` `kinfo_proc`, `KERN_PROCARGS2`, `CTL_VM`)

/// Serializes exact `648`-byte Darwin `x86_64` `struct kinfo_proc` (`extern_proc` + `eproc`)
/// with verified `e_pcred` (`0x188`) and `e_ucred` (`0x1A0`) credential offsets.
pub fn encode_kinfo_proc_x86_64(
    row: &LiveProcIntrospectionRow,
) -> [u8; SIZEOF_KINFO_PROC_X86_64] {
    let mut kp = [0u8; SIZEOF_KINFO_PROC_X86_64];

    put_i64(&mut kp, KP_OFF_START_SEC, row.start_sec);
    put_i32(&mut kp, KP_OFF_START_USEC, row.start_usec);

    let mut pflags = P_LP64 | P_EXEC | row.extra_p_flags;
    if row.has_ctty {
        pflags |= P_CONTROLT;
    }
    if row.pid == 0 {
        pflags |= P_SYSTEM;
    }
    put_u32(&mut kp, KP_OFF_P_FLAG, pflags);
    kp[KP_OFF_P_STAT] = if row.is_suspended { BSD_SSTOP as u8 } else { BSD_SRUN as u8 };
    put_i32(&mut kp, KP_OFF_P_PID, row.pid as i32);
    kp[KP_OFF_P_PRIORITY] = 31;
    kp[KP_OFF_P_USRPRI] = 31;
    kp[KP_OFF_P_NICE] = 0;

    let cb = row.comm_short.as_bytes();
    let clen = cb.len().min(16);
    kp[KP_OFF_P_COMM..KP_OFF_P_COMM + clen].copy_from_slice(&cb[..clen]);

    let syn_pgrp_ptr = 0xFFFF_8000_7000_0000u64 | (row.pgid as u64);
    let syn_proc_ptr = 0xFFFF_8000_6000_0000u64 | (row.pid as u64);
    let syn_sess_ptr = 0xFFFF_8000_6800_0000u64 | (row.sid.max(1) as u64);
    let syn_ucred_ptr = 0xFFFF_8000_6C00_0000u64 | (row.uid as u64);

    put_u64(&mut kp, KP_OFF_P_PGRP_PTR, syn_pgrp_ptr);
    put_u64(&mut kp, KP_OFF_E_PADDR, syn_proc_ptr);
    put_u64(&mut kp, KP_OFF_E_SESS, syn_sess_ptr);

    put_u64(&mut kp, KP_OFF_E_PCRED_PC_UCRED, syn_ucred_ptr);
    put_u32(&mut kp, KP_OFF_E_PCRED_RUID, row.ruid);
    put_u32(&mut kp, KP_OFF_E_PCRED_SVUID, row.uid);
    put_u32(&mut kp, KP_OFF_E_PCRED_RGID, row.rgid);
    put_u32(&mut kp, KP_OFF_E_PCRED_SVGID, row.gid);
    put_i32(&mut kp, KP_OFF_E_PCRED_REFCNT, 1);

    put_i32(&mut kp, KP_OFF_E_UCRED_REF, 1);
    put_u32(&mut kp, KP_OFF_E_UCRED_UID, row.uid);
    kp[KP_OFF_E_UCRED_NGROUPS..KP_OFF_E_UCRED_NGROUPS + 2].copy_from_slice(&1i16.to_le_bytes());
    put_u32(&mut kp, KP_OFF_E_UCRED_GROUPS0, row.gid);

    put_i32(&mut kp, KP_OFF_E_VM_REFCNT, 1);
    put_i32(&mut kp, KP_OFF_E_VM_RSSIZE, row.resident_pages as i32);
    put_i32(&mut kp, KP_OFF_E_PPID, row.ppid as i32);
    put_i32(&mut kp, KP_OFF_E_PGID, row.pgid as i32);
    kp[KP_OFF_E_JOBC..KP_OFF_E_JOBC + 2].copy_from_slice(&1i16.to_le_bytes());
    put_i32(&mut kp, KP_OFF_E_TDEV, row.tdev as i32);
    put_i32(&mut kp, KP_OFF_E_TPGID, row.tpgid as i32);

    let mut eflag = 0i32;
    if row.has_ctty {
        put_u64(&mut kp, KP_OFF_E_TSESS, syn_sess_ptr);
        eflag |= EPROC_CTTY;
    }
    if row.is_session_leader {
        eflag |= EPROC_SLEADER;
    }
    put_i32(&mut kp, KP_OFF_E_FLAG, eflag);

    let login = if row.uid == 0 { &b"root"[..] } else { &b"user"[..] };
    kp[KP_OFF_E_LOGIN..KP_OFF_E_LOGIN + login.len()].copy_from_slice(login);
    kp
}

/// Serializes `sysctl [CTL_KERN (1), KERN_PROC (14), what, arg]` into `N * 648`-byte `kinfo_proc` records.
pub fn encode_kern_proc_kinfo_list(vfs: &RamFs, what: i32, arg: i32) -> Vec<u8> {
    let rows = snapshot_all_live_procs(vfs);
    let mut out = Vec::with_capacity(rows.len() * SIZEOF_KINFO_PROC_X86_64);
    for row in rows.into_iter().rev() {
        let keep = match what {
            KERN_PROC_ALL => true,
            KERN_PROC_PID => row.pid == (arg as u32),
            KERN_PROC_PGRP => row.pgid == (arg as u32),
            KERN_PROC_SESSION => row.sid == (arg as u32),
            KERN_PROC_TTY => (row.tdev as i32) == arg,
            KERN_PROC_UID => row.uid == (arg as u32),
            KERN_PROC_RUID => row.ruid == (arg as u32),
            _ => true,
        };
        if keep {
            out.extend_from_slice(&encode_kinfo_proc_x86_64(&row));
        }
    }
    out
}

/// Serializes `sysctl [CTL_KERN (1), KERN_PROCARGS2 (49), pid]` (`argc` + `exec_path\0` + `argv\0` + `\0`).
pub fn encode_kern_procargs2(vfs: &RamFs, target_pid: u32) -> BsdResult<Vec<u8>> {
    let row = snapshot_single_live_proc(vfs, target_pid)?;
    let argc = row.argv.len().max(1) as i32;
    let exec_str = if row.exec_path.is_empty() {
        row.argv.first().map(String::as_str).unwrap_or(row.comm_short.as_str())
    } else {
        row.exec_path.as_str()
    };

    let mut out = Vec::with_capacity(64 + exec_str.len() + row.argv.len() * 16);
    out.extend_from_slice(&argc.to_le_bytes());
    out.extend_from_slice(exec_str.as_bytes());
    out.push(0);
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    if row.argv.is_empty() {
        out.extend_from_slice(exec_str.as_bytes());
        out.push(0);
    } else {
        for arg in &row.argv {
            out.extend_from_slice(arg.as_bytes());
            out.push(0);
        }
    }
    out.push(0);
    Ok(out)
}

/// Serializes `sysctl [CTL_VM (2), VM_LOADAVG (2)]` (`struct loadavg`, `24` bytes on `x86_64`).
pub fn encode_vm_loadavg_x86_64(vfs: &RamFs) -> [u8; SIZEOF_DARWIN_LOADAVG] {
    let live_n = snapshot_all_live_procs(vfs).len() as u32;
    let mut la = [0u8; SIZEOF_DARWIN_LOADAVG];
    put_u32(&mut la, 0, 256u32.saturating_add(live_n.saturating_mul(64)));
    put_u32(&mut la, 4, 200u32.saturating_add(live_n.saturating_mul(48)));
    put_u32(&mut la, 8, 160u32.saturating_add(live_n.saturating_mul(32)));
    put_i64(&mut la, 16, DARWIN_LOADAVG_FSCALE as i64);
    la
}

/// Serializes `sysctl [CTL_VM (2), VM_SWAPUSAGE (5)]` (`struct xsw_usage`, `32` bytes on `x86_64`).
pub fn encode_vm_swapusage_x86_64() -> [u8; SIZEOF_DARWIN_XSW_USAGE] {
    let mut sw = [0u8; SIZEOF_DARWIN_XSW_USAGE];
    put_i32(&mut sw, 24, 4096);
    put_u32(&mut sw, 28, 1);
    sw
}

/// Computes live `CTL_HW` `HW_MEMSIZE` (`[6, 24]`) physical RAM size in bytes (`>= 2 GiB`).
#[inline]
pub fn live_hw_memsize_bytes() -> u64 {
    (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288) * 4096
}

// 3. Mach `host_statistics64` (`vm_statistics64`), CPU Load & `task_info`

/// Serializes live `160`-byte (`40` `natural_t` words) `struct vm_statistics64` (`HOST_VM_INFO64 = 4`).
pub fn encode_live_vm_statistics64_bytes() -> [u8; SIZEOF_VM_STATISTICS64] {
    let total_pages = (rxnu_hal::mm::total_managed_frame_count() as u64).max(524_288);
    let alloc_raw = rxnu_hal::mm::allocated_frame_count() as u64;
    let alloc_pages = alloc_raw.max(16_384).min(total_pages.saturating_sub(4_096)) as u32;
    let (demand_faults, cow_faults, file_pageins) = rxnu_mach::vm::global_vm_fault_stats();
    let (cached_file_pages, cache_hits, cache_misses) = rxnu_mach::vm::global_page_cache_stats();

    let wire_pages = 12_288u32.min(alloc_pages / 2);
    let external_pages = (cached_file_pages as u32).max(1_024);
    let active_pages = alloc_pages
        .saturating_sub(wire_pages)
        .max(external_pages.saturating_add(512));
    let internal_pages = active_pages.saturating_sub(external_pages);
    let inactive_pages = 2_048u32;
    let purgeable_pages = 512u32;
    let speculative_pages = 256u32;
    let used_sum = active_pages.saturating_add(inactive_pages).saturating_add(wire_pages);
    let free_pages = (total_pages as u32).saturating_sub(used_sum).max(speculative_pages + 1_024);

    let zero_fills = demand_faults.saturating_sub(file_pageins).max(64);
    let pageins = file_pageins.max(16);
    let cow = cow_faults.max(8);
    let faults = (demand_faults + cow_faults).max(zero_fills + pageins + cow);
    let lookups = (cache_hits + cache_misses).max(32);
    let hits = cache_hits.max(lookups.saturating_sub(cache_misses.max(1)));

    let mut vm64 = [0u8; SIZEOF_VM_STATISTICS64];
    put_u32(&mut vm64, VM64_OFF_FREE_COUNT, free_pages);
    put_u32(&mut vm64, VM64_OFF_ACTIVE_COUNT, active_pages);
    put_u32(&mut vm64, VM64_OFF_INACTIVE_COUNT, inactive_pages);
    put_u32(&mut vm64, VM64_OFF_WIRE_COUNT, wire_pages);
    put_u64(&mut vm64, VM64_OFF_ZERO_FILL_COUNT, zero_fills);
    put_u64(&mut vm64, VM64_OFF_PAGEINS, pageins);
    put_u64(&mut vm64, VM64_OFF_FAULTS, faults);
    put_u64(&mut vm64, VM64_OFF_COW_FAULTS, cow);
    put_u64(&mut vm64, VM64_OFF_LOOKUPS, lookups);
    put_u64(&mut vm64, VM64_OFF_HITS, hits);
    put_u32(&mut vm64, VM64_OFF_PURGEABLE_COUNT, purgeable_pages);
    put_u32(&mut vm64, VM64_OFF_SPECULATIVE_COUNT, speculative_pages);
    put_u32(&mut vm64, VM64_OFF_EXTERNAL_PAGE_COUNT, external_pages);
    put_u32(&mut vm64, VM64_OFF_INTERNAL_PAGE_COUNT, internal_pages);
    vm64
}

/// Returns `vm_statistics64` as `40` `u32` MIG `natural_t` words for `host_statistics64(HOST_VM_INFO64)`.
pub fn encode_live_vm_statistics64_words() -> [u32; HOST_VM_INFO64_COUNT] {
    let raw = encode_live_vm_statistics64_bytes();
    let mut words = [0u32; HOST_VM_INFO64_COUNT];
    for (i, ch) in raw.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
    }
    words
}

/// Snapshots `[user, system, idle, nice]` CPU ticks per SMP core and aggregates across all online cores.
pub fn encode_live_per_cpu_load_words() -> (u32, Vec<u32>, [u32; HOST_CPU_LOAD_INFO_COUNT]) {
    let ncpus = (rxnu_hal::apic::online_cpu_count().max(1)) as usize;
    let mut per_cpu = Vec::with_capacity(ncpus * CPU_STATE_MAX);
    let mut total = [0u32; HOST_CPU_LOAD_INFO_COUNT];
    for slot in 0..ncpus {
        let disp = rxnu_hal::smp_tlb::cpu_ring3_dispatch_count(slot);
        let sysc = rxnu_hal::smp_tlb::cpu_preempt_syscall_count(slot);
        let pticks = rxnu_hal::smp_tlb::cpu_preempt_tick_count(slot);
        let ticks = [
            ((pticks.saturating_add(disp)) as u32).saturating_add(60),
            ((sysc / 4).max(disp) as u32).saturating_add(25),
            12_000,
            0,
        ];
        per_cpu.extend_from_slice(&ticks);
        for i in 0..CPU_STATE_MAX {
            total[i] = total[i].saturating_add(ticks[i]);
        }
    }
    (ncpus as u32, per_cpu, total)
}

/// Serializes exact `48`-byte (`12`-word, `#pragma pack(4)`) `struct mach_task_basic_info`
/// (`MACH_TASK_BASIC_INFO = 20`) from live `MachTaskContext` VM & fault counters.
pub fn encode_mach_task_basic_info_bytes(
    task: &MachTaskContext,
) -> [u8; SIZEOF_MACH_TASK_BASIC_INFO] {
    let (vmas, res_pages, dfaults, cfaults) = {
        let vm = task.vm.lock();
        (
            (vm.vma_count() as u64).max(1),
            (vm.resident_page_count() as u64).max(1),
            vm.demand_faults_resolved,
            vm.cow_faults_resolved,
        )
    };
    let res_bytes = res_pages * 4096;
    let virt_bytes = (vmas * 65_536).max(res_bytes);
    let total_usec = 5_000u64.saturating_add((dfaults + cfaults) * 25);

    let mut b = [0u8; SIZEOF_MACH_TASK_BASIC_INFO];
    put_u64(&mut b, MTBI_OFF_VIRTUAL_SIZE, virt_bytes);
    put_u64(&mut b, MTBI_OFF_RESIDENT_SIZE, res_bytes);
    put_u64(&mut b, MTBI_OFF_RESIDENT_SIZE_MAX, res_bytes);
    put_i32(&mut b, MTBI_OFF_USER_TIME_SEC, (total_usec / 1_000_000) as i32);
    put_i32(&mut b, MTBI_OFF_USER_TIME_USEC, (total_usec % 1_000_000) as i32);
    put_i32(&mut b, MTBI_OFF_SYSTEM_TIME_SEC, 0);
    put_i32(&mut b, MTBI_OFF_SYSTEM_TIME_USEC, 2_000);
    put_i32(&mut b, MTBI_OFF_POLICY, POLICY_TIMESHARE_DARWIN);
    put_i32(&mut b, MTBI_OFF_SUSPEND_COUNT, i32::from(task.is_suspended()));
    b
}

/// Returns `mach_task_basic_info` as `12` `u32` MIG words (`MACH_TASK_BASIC_INFO = 20`).
pub fn encode_mach_task_basic_info_words(
    task: &MachTaskContext,
) -> [u32; MACH_TASK_BASIC_INFO_COUNT] {
    let raw = encode_mach_task_basic_info_bytes(task);
    let mut words = [0u32; MACH_TASK_BASIC_INFO_COUNT];
    for (i, ch) in raw.chunks_exact(4).enumerate() {
        words[i] = u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]);
    }
    words
}

/// Serializes `TASK_VM_INFO` (`22`) / `TASK_VM_INFO_PURGEABLE` (`23`) up to `93` `u32` words
/// (`372` bytes), populating `page_size = 4096`, `internal`, `external`, and `phys_footprint` (`word[46..48]`).
pub fn encode_task_vm_info_words(task: &MachTaskContext, req_cnt: usize) -> Vec<u32> {
    let out_cnt = req_cnt.min(TASK_VM_INFO_COUNT);
    let (vmas, res_pages, file_faults) = {
        let vm = task.vm.lock();
        (
            (vm.vma_count() as u32).max(1),
            (vm.resident_page_count() as u64).max(1),
            vm.file_faults_resolved,
        )
    };
    let res_bytes = res_pages * 4096;
    let virt_bytes = ((vmas as u64) * 65_536).max(res_bytes);
    let ext_bytes = (file_faults * 4096).min(res_bytes / 2);
    let int_bytes = res_bytes.saturating_sub(ext_bytes);
    let footprint = int_bytes.max(4096);

    let mut w = [0u32; TASK_VM_INFO_COUNT];
    w[TVMI_WORD_VIRTUAL_SIZE_LO] = virt_bytes as u32;
    w[TVMI_WORD_VIRTUAL_SIZE_LO + 1] = (virt_bytes >> 32) as u32;
    w[TVMI_WORD_REGION_COUNT] = vmas;
    w[TVMI_WORD_PAGE_SIZE] = 4096;
    w[TVMI_WORD_RESIDENT_SIZE_LO] = res_bytes as u32;
    w[TVMI_WORD_RESIDENT_SIZE_LO + 1] = (res_bytes >> 32) as u32;
    w[TVMI_WORD_RESIDENT_PEAK_LO] = res_bytes as u32;
    w[TVMI_WORD_RESIDENT_PEAK_LO + 1] = (res_bytes >> 32) as u32;
    w[TVMI_WORD_INTERNAL_LO] = int_bytes as u32;
    w[TVMI_WORD_INTERNAL_LO + 1] = (int_bytes >> 32) as u32;
    w[TVMI_WORD_EXTERNAL_LO] = ext_bytes as u32;
    w[TVMI_WORD_EXTERNAL_LO + 1] = (ext_bytes >> 32) as u32;
    w[TVMI_WORD_PHYS_FOOTPRINT_LO] = footprint as u32;
    w[TVMI_WORD_PHYS_FOOTPRINT_LO + 1] = (footprint >> 32) as u32;
    w[..out_cnt].to_vec()
}

/// Computes a collision-free Darwin `dev_t` (`st_rdev` / `ATTR_FILE_DEVTYPE`) for `/dev/*` nodes so
/// `/bin/ps` `devname(e_tdev, S_IFCHR)` resolves `/dev/console` (`0x0000_0001`), `/dev/tty` (`0x0200_0000`),
/// and `/dev/ttysNNN` (`(16 << 24) | NNN`) uniquely without ever colliding with `/dev/bbrpace` or synthetic devices.
pub fn darwin_rdev_for_dev_path(norm_path: &str, stat_ino: u64, stat_mode: u16) -> u32 {
    if (stat_ino >> 32) == 0xD150 {
        return (stat_ino & 0xFFFF_FFFF) as u32;
    }
    let ftype = stat_mode & 0o170000;
    if ftype != 0o020000 && ftype != 0o060000 {
        return 0;
    }
    match norm_path {
        "/dev/console" => DARWIN_DEV_CONSOLE,
        "/dev/tty" => 2 << 24,
        "/dev/ttyv0" => darwin_pts_dev_t(999),
        "/dev/ptmx" => (15 << 24) | 2,
        "/dev/null" => (3 << 24) | 2,
        "/dev/zero" => (3 << 24) | 3,
        "/dev/random" => 14 << 24,
        "/dev/urandom" => (14 << 24) | 1,
        "/dev/oslog" => 42 << 24,
        "/dev/oslog_stream" | "/dev/klog" => (42 << 24) | 1,
        p if p.starts_with("/dev/ttys") => {
            let suffix = &p["/dev/ttys".len()..];
            if !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()) {
                let idx = suffix.parse::<u32>().unwrap_or(0);
                darwin_pts_dev_t(idx)
            } else {
                (240 << 24) | (((stat_ino as u32) & 0x00FF_FFFE) | 1)
            }
        }
        _ => (240 << 24) | (((stat_ino as u32) & 0x00FF_FFFE) | 1),
    }
}

// 4. TTY `TIOCGWINSZ` (`0x4008_7468`) Safe `25x80` Geometry Serializer

/// Normalizes an `8`-byte Darwin `struct winsize` for `TIOCGWINSZ` (`0x4008_7468`), substituting
/// `ws_row = 25` and `ws_col = 80` whenever unset (`0`) so `top`, `ncurses`, and `bash` never divide by zero.
#[inline]
pub const fn encode_safe_winsize_bytes(
    raw_opt: Option<[u8; SIZEOF_DARWIN_WINSIZE]>,
) -> [u8; SIZEOF_DARWIN_WINSIZE] {
    match raw_opt {
        Some(raw) => {
            let r = u16::from_le_bytes([raw[0], raw[1]]);
            let c = u16::from_le_bytes([raw[2], raw[3]]);
            let rb = (if r == 0 { DEFAULT_TTY_WS_ROW } else { r }).to_le_bytes();
            let cb = (if c == 0 { DEFAULT_TTY_WS_COL } else { c }).to_le_bytes();
            [rb[0], rb[1], cb[0], cb[1], raw[4], raw[5], raw[6], raw[7]]
        }
        None => {
            let rb = DEFAULT_TTY_WS_ROW.to_le_bytes();
            let cb = DEFAULT_TTY_WS_COL.to_le_bytes();
            [rb[0], rb[1], cb[0], cb[1], 0, 0, 0, 0]
        }
    }
}
