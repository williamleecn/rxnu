#![forbid(unsafe_code)]

//! Phase LXV (`M322`, `v64.0.0` GA — macOS 26.7.3 Tahoe `25G342` / Darwin `25.6.0`):
//! Live `PROC_PIDWORKQUEUEINFO(12)` (16B classic / 32B Darwin 25 extended telemetry),
//! `PROC_PIDFDGUARDINFO(12)` (24B), `PROC_PIDFDCHANNELINFO(10)` (24B), and
//! `count_live_tasks_and_threads(vfs)` helper for `kern.num_tasks` / `kern.num_threads`.

use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::apic::online_cpu_count;

use crate::errno::{BsdResult, Errno};
use crate::fdinfo_ext::ProcFdInfoExtSubsystem;
use crate::syscall::proc_info_consts::*;
use crate::vfs::{RamFs, RegisteredProcMeta, VfsEntry};

/// Encodes live `struct proc_workqueueinfo` (16B classic or 32B Darwin 25 extended).
///
/// Layout (little-endian):
/// - `0x00..0x04`: `pwq_nthreads` (live thread count, clamped `>= 1`)
/// - `0x04..0x08`: `pwq_runthreads` (running threads, at least `1`, capped by `pwq_nthreads`)
/// - `0x08..0x0C`: `pwq_blockedthreads` (`pwq_nthreads - pwq_runthreads`)
/// - `0x0C..0x10`: `pwq_state` (`WQ_FLAGS_AVAILABLE` | limit flags)
/// - `0x10..0x14`: `pwq_workloop_count` (extended)
/// - `0x14..0x18`: `pwq_workq_kqueue_active` (extended)
/// - `0x18..0x1C`: `pwq_max_constrained_threads` (extended)
/// - `0x1C..0x20`: `pwq_reserved` (extended)
pub(in crate::vfs::proc_info_fd) fn query_proc_workqueue_info(
    vfs: &RamFs,
    pid: u32,
    meta: &RegisteredProcMeta,
    buffersize: usize,
) -> (Vec<u8>, i64) {
    if buffersize == 0 {
        return (Vec::new(), SIZEOF_PROC_WORKQUEUEINFO_EXT_DARWIN25 as i64);
    }

    let nthreads = (meta.live_thread_ids(pid).len().max(1)) as u32;
    let workloop_count = vfs.live_workloop_count_for_meta(pid, meta);
    let wq_active = u32::from(vfs.workq_kqueue_active_for_meta(meta));
    let ncpus = online_cpu_count().max(1) as u32;

    // At least the main thread is runnable; remaining threads reflect active workqueue pool.
    let runthreads = 1u32.max(nthreads.min(ncpus));
    let blockedthreads = nthreads.saturating_sub(runthreads);

    let mut state = WQ_FLAGS_AVAILABLE;
    if nthreads > 64 {
        state |= WQ_EXCEEDED_CONSTRAINED_THREAD_LIMIT;
    }
    if nthreads > 512 {
        state |= WQ_EXCEEDED_TOTAL_THREAD_LIMIT;
    }

    let mut buf = [0u8; SIZEOF_PROC_WORKQUEUEINFO_EXT_DARWIN25];
    buf[0x00..0x04].copy_from_slice(&nthreads.to_le_bytes());
    buf[0x04..0x08].copy_from_slice(&runthreads.to_le_bytes());
    buf[0x08..0x0C].copy_from_slice(&blockedthreads.to_le_bytes());
    buf[0x0C..0x10].copy_from_slice(&state.to_le_bytes());
    buf[0x10..0x14].copy_from_slice(&workloop_count.to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&wq_active.to_le_bytes());
    buf[0x18..0x1C].copy_from_slice(&ncpus.to_le_bytes());
    buf[0x1C..0x20].copy_from_slice(&0u32.to_le_bytes());

    let take = buf.len().min(buffersize);
    (buf[..take].to_vec(), take as i64)
}

/// Handles `PROC_INFO_CALL_PIDFDINFO` flavors `PROC_PIDFDGUARDINFO (12)` and
/// `PROC_PIDFDCHANNELINFO (10)` using the existing 24-byte `fdinfo_ext` wire encoders.
pub(in crate::vfs::proc_info_fd) fn query_proc_pidfd_guard_or_channel_info(
    vfs: &RamFs,
    meta: &RegisteredProcMeta,
    fd: i32,
    flavor: i32,
    buffersize: usize,
) -> BsdResult<(Vec<u8>, i64)> {
    let fds_arc = meta.fds.upgrade().ok_or(Errno::Ebadf)?;
    let ent = fds_arc.lock().clone_fd_entry(fd)?;

    match flavor {
        PROC_PIDFDGUARDINFO => {
            if buffersize == 0 {
                return Ok((Vec::new(), SIZEOF_PROC_FDGUARDINFO as i64));
            }
            let wire = ProcFdInfoExtSubsystem::encode_guard_info_from_entry(&ent);
            let take = wire.len().min(buffersize);
            Ok((wire[..take].to_vec(), take as i64))
        }
        PROC_PIDFDCHANNELINFO => {
            let is_channel_or_nexus = matches!(
                ent.file.entry,
                VfsEntry::SkywalkChannel(_) | VfsEntry::SkywalkCtl(_)
            );
            if !is_channel_or_nexus {
                return Err(Errno::Einval);
            }
            if buffersize == 0 {
                return Ok((Vec::new(), SIZEOF_PROC_FDCHANNELINFO as i64));
            }
            let owner_task = meta.task.upgrade();
            let wire = ProcFdInfoExtSubsystem::encode_channel_info_from_vfs(
                vfs,
                owner_task.as_deref(),
                &ent,
            )?;
            let take = wire.len().min(buffersize);
            Ok((wire[..take].to_vec(), take as i64))
        }
        _ => Err(Errno::Einval),
    }
}

/// Returns `(live_tasks, live_threads)` across all live processes registered in `vfs`.
///
/// Drops `vfs.proc_signals` before inspecting per-process thread tables to avoid lock nesting.
pub fn count_live_tasks_and_threads(vfs: &RamFs) -> (i32, i32) {
    let snapshot: Vec<(u32, RegisteredProcMeta)> = {
        let g = vfs.proc_signals.read();
        g.iter()
            .filter(|(_, m)| m.sigs.strong_count() > 0)
            .map(|(&pid, m)| (pid, m.clone_snapshot()))
            .collect()
    };

    let task_count = snapshot.len();
    let mut thread_count: usize = 0;
    for (pid, meta) in snapshot {
        let _ = meta.uid.load(Ordering::Acquire);
        thread_count = thread_count.saturating_add(meta.live_thread_ids(pid).len().max(1));
    }

    let tasks_i32 = task_count.min(i32::MAX as usize) as i32;
    let threads_i32 = thread_count.max(task_count).min(i32::MAX as usize) as i32;
    (tasks_i32, threads_i32)
}

/// Encodes exact 64-byte Darwin `x86_64` `struct proc_bsdshortinfo` (`PROC_PIDT_SHORTBSDINFO = 13`).
///
/// Field offsets verified against `xnu-12377.121.6/bsd/sys/proc_info.h`:
/// - `0x00..0x04`: `pbsi_pid`
/// - `0x04..0x08`: `pbsi_ppid`
/// - `0x08..0x0C`: `pbsi_pgid`
/// - `0x0C..0x10`: `pbsi_status` (`SRUN = 2`)
/// - `0x10..0x20`: `pbsi_comm[16]` (max 15 bytes + NUL)
/// - `0x20..0x24`: `pbsi_flags` (`PROC_FLAG_LP64 = 0x10`, optional `PROC_FLAG_SLEADER = 0x20`)
/// - `0x24..0x28`: `pbsi_uid`
/// - `0x28..0x2C`: `pbsi_gid`
/// - `0x2C..0x30`: `pbsi_ruid`
/// - `0x30..0x34`: `pbsi_rgid`
/// - `0x34..0x38`: `pbsi_svuid`
/// - `0x38..0x3C`: `pbsi_svgid`
/// - `0x3C..0x40`: `pbsi_rfu`
pub(in crate::vfs::proc_info_fd) fn query_proc_bsdshortinfo(
    pid: u32,
    meta: &RegisteredProcMeta,
    buffersize: usize,
) -> (Vec<u8>, i64) {
    if buffersize == 0 {
        return (Vec::new(), SIZEOF_PROC_BSDSHORTINFO as i64);
    }
    let ppid = meta.ppid.load(Ordering::Acquire);
    let pgid = meta.pgid.load(Ordering::Acquire);
    let sid = meta.sid.load(Ordering::Acquire);
    let uid = meta.uid.load(Ordering::Acquire);
    let gid = meta.gid.load(Ordering::Acquire);
    let comm = meta.comm.read().clone();
    let mut flags = PROC_FLAG_LP64_PROCINFO;
    if sid == pid {
        flags |= PROC_FLAG_SLEADER_PROCINFO;
    }
    let pcontrol = crate::posix_spawn_abi::lookup_spawn_pcontrol(pid);
    flags |= pcontrol_to_proc_flag_pc(pcontrol);

    let mut sb = [0u8; SIZEOF_PROC_BSDSHORTINFO];
    sb[0x00..0x04].copy_from_slice(&pid.to_le_bytes());
    sb[0x04..0x08].copy_from_slice(&ppid.to_le_bytes());
    sb[0x08..0x0C].copy_from_slice(&pgid.to_le_bytes());
    sb[0x0C..0x10].copy_from_slice(&BSD_SRUN_PROCINFO.to_le_bytes());
    let cb = comm.as_bytes();
    let cl = cb.len().min(15);
    sb[0x10..0x10 + cl].copy_from_slice(&cb[..cl]);
    sb[0x20..0x24].copy_from_slice(&flags.to_le_bytes());
    sb[0x24..0x28].copy_from_slice(&uid.to_le_bytes());
    sb[0x28..0x2C].copy_from_slice(&gid.to_le_bytes());
    sb[0x2C..0x30].copy_from_slice(&uid.to_le_bytes());
    sb[0x30..0x34].copy_from_slice(&gid.to_le_bytes());
    sb[0x34..0x38].copy_from_slice(&uid.to_le_bytes());
    sb[0x38..0x3C].copy_from_slice(&gid.to_le_bytes());

    let take = sb.len().min(buffersize);
    (sb[..take].to_vec(), take as i64)
}

fn collect_live_workloop_ids(vfs: &RamFs, pid: u32, meta: &RegisteredProcMeta) -> Vec<u64> {
    let key = meta.proc_instance_key();
    let wl_weaks: Vec<(u64, alloc::sync::Weak<crate::kqueue::KqueueInstance>)> =
        super::uptrs_arch_p64::PROC_EXTRA_KQUEUES_MAP
            .read()
            .get(&key)
            .map(|ex| ex.workloops.iter().map(|(&id, w)| (id, w.clone())).collect())
            .unwrap_or_default();
    let mut ids: Vec<u64> = wl_weaks
        .into_iter()
        .filter_map(|(wl_id, w)| {
            if w.upgrade().is_some() || vfs.phase26.kqueue_gcd_v25.has_workloop(pid, wl_id) {
                Some(wl_id)
            } else {
                None
            }
        })
        .collect();
    ids.sort_unstable();
    ids
}

/// Enumerates live dynamic workloop kqueue IDs (`PROC_PIDLISTDYNKQUEUES = 27`).
pub(in crate::vfs::proc_info_fd) fn query_proc_listdynkqueues(
    vfs: &RamFs,
    pid: u32,
    meta: &RegisteredProcMeta,
    buffersize: usize,
) -> (Vec<u8>, i64) {
    let ids = collect_live_workloop_ids(vfs, pid, meta);
    if buffersize == 0 {
        return (Vec::new(), (ids.len() * SIZEOF_KQUEUE_ID) as i64);
    }
    let max_items = buffersize / SIZEOF_KQUEUE_ID;
    let take_items = ids.len().min(max_items);
    let mut out = Vec::with_capacity(take_items * SIZEOF_KQUEUE_ID);
    for id in ids.into_iter().take(take_items) {
        out.extend_from_slice(&id.to_le_bytes());
    }
    let ret = out.len() as i64;
    (out, ret)
}

/// Handles `PROC_INFO_CALL_PIDDYNKQUEUEINFO (13)` returning exact 208-byte `struct kqueue_dyninfo`.
pub(in crate::vfs::proc_info_fd) fn query_proc_dynkqueueinfo(
    vfs: &RamFs,
    pid: u32,
    meta: &RegisteredProcMeta,
    kq_id: u64,
    flavor: i32,
    buffersize: usize,
) -> BsdResult<(Vec<u8>, i64)> {
    let ids = collect_live_workloop_ids(vfs, pid, meta);
    if !ids.contains(&kq_id) && !vfs.phase26.kqueue_gcd_v25.has_workloop(pid, kq_id) {
        return Err(Errno::Esrch);
    }
    match flavor {
        PROC_PIDDYNKQUEUE_INFO => {
            if buffersize == 0 {
                return Ok((Vec::new(), SIZEOF_KQUEUE_DYNINFO as i64));
            }
            let uid = meta.uid.load(Ordering::Acquire);
            let gid = meta.gid.load(Ordering::Acquire);
            let mut out = alloc::vec![0u8; SIZEOF_KQUEUE_DYNINFO];
            let vst = super::encode_vinfo_stat(0, 0o020600, kq_id, uid, gid, 0, 0, 1_733_529_600);
            out[0..SIZEOF_VINFO_STAT].copy_from_slice(&vst);
            let kq_state = PROC_KQUEUE_64 | PROC_KQUEUE_QOS;
            out[SIZEOF_VINFO_STAT..SIZEOF_VINFO_STAT + 4].copy_from_slice(&kq_state.to_le_bytes());
            let take = out.len().min(buffersize);
            out.truncate(take);
            Ok((out, take as i64))
        }
        PROC_PIDDYNKQUEUE_EXTINFO => Ok((Vec::new(), 0)),
        _ => Err(Errno::Einval),
    }
}
