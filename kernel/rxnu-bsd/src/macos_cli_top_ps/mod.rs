#![forbid(unsafe_code)]

//! Wave 1 Track A3 — Darwin 24.2 / 25 (`macOS 15.2` & `macOS 26` `x86_64` LP64) Binary Introspection
//! Serializers for Unmodified Native macOS `/usr/bin/top` (`libtop` + `ncurses`) and `/bin/ps`.

pub use crate::macos_cli_top_ps_consts::*;

mod sysctl_host_vm;
pub use sysctl_host_vm::*;

mod p64_ext;
pub use p64_ext::*;

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::errno::{BsdResult, Errno};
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
    let fg = fds_arc.read();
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
    let raw_comm = meta.comm.read().clone();
    let exec_raw = meta.exec_path.read().clone();
    let argv = meta.argv.read().clone();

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
            let (df, cf, ff) = task_arc.fault_counters_lockfree();
            (
                (task_arc.vma_count_lockfree() as u32).max(1),
                (task_arc.resident_page_count_lockfree() as u32).max(1),
                df as u32,
                cf as u32,
                ff as u32,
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
        let g = vfs.proc_signals.read();
        let has_dead = g.values().any(|m| m.sigs.strong_count() == 0);
        if !has_dead {
            g.iter().map(|(&pid, m)| (pid, m.clone_snapshot())).collect()
        } else {
            drop(g);
            let mut gw = vfs.proc_signals.write();
            gw.retain(|_, m| m.sigs.strong_count() > 0);
            gw.iter().map(|(&pid, m)| (pid, m.clone_snapshot())).collect()
        }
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
        let g = vfs.proc_signals.read();
        let has_dead = g.values().any(|m| m.sigs.strong_count() == 0);
        if !has_dead {
            g.get(&pid).map(|m| m.clone_snapshot())
        } else {
            drop(g);
            let mut gw = vfs.proc_signals.write();
            gw.retain(|_, m| m.sigs.strong_count() > 0);
            gw.get(&pid).map(|m| m.clone_snapshot())
        }
    };
    if let Some(m) = live_meta {
        return Ok(snapshot_live_proc_row(vfs, pid, &m));
    }
    let z = vfs.exited_children.get_copied(pid).ok_or(Errno::Esrch)?;
    let (_, gid, raw_comm) = vfs
        .exited_dirty
        .get_cloned(pid)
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
