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
        let g = vfs.proc_signals.lock();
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
