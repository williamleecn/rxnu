#![forbid(unsafe_code)]

//! `CTL_KERN` (`1`) / `KERN_KDEBUG` (`24`) `sysctl` dispatcher (`KERN_KDSETUP`, `KERN_KDENABLE`,
//! `KERN_KDREADTR`, `KERN_KDTHRMAP`, `KERN_KDSET_TYPEFILTER`, `KERN_KDCPUMAP_EXT`) for `KdebugSubsystem`.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rxnu_hal::apic::online_cpu_count;
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::kdebug_consts::*;
use crate::proc::BsdProcess;

/// `CTL_KERN` (`1`) / `KERN_KDEBUG` (`24`) `sysctl` handler (`xnu/bsd/kern/kdebug.c:2850..3020`).
pub fn handle_kern_kdebug_sysctl(
    proc: &BsdProcess,
    mib: &[i32],
    oldp: u64,
    oldlenp: u64,
    newp: u64,
    newlen: usize,
) -> BsdResult<i64> {
    if mib.len() < 3 {
        return Err(Errno::Einval);
    }
    let op = mib[2];
    let val = mib.get(3).copied().unwrap_or(0);
    let kd = &proc.vfs.kdebug;

    match op {
        KERN_KDEFLAGS => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            g.flags |= val as u32;
            Ok(0)
        }
        KERN_KDDFLAGS => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            g.flags &= !(val as u32);
            Ok(0)
        }
        KERN_KDSETBUF => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            if val <= 0 {
                return Err(Errno::Einval);
            }
            g.nkdbufs = (val as usize).clamp(64, MAX_NKDBUFS);
            Ok(0)
        }
        KERN_KDSETUP => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            g.ring.clear();
            g.initialized = true;
            g.owning_pid = proc.pid as i32;
            g.flags |= KDBG_INIT;
            Ok(0)
        }
        KERN_KDREMOVE => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            g.enabled = false;
            kd.enabled.store(false, Ordering::Release);
            g.initialized = false;
            g.owning_pid = -1;
            g.flags = 0;
            g.ring.clear();
            g.typefilter.fill(0xFF);
            Ok(0)
        }
        KERN_KDENABLE => {
            let mut g = kd.inner.write();
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            let on = val != 0;
            if on && !g.initialized {
                g.initialized = true;
                g.owning_pid = proc.pid as i32;
                g.flags |= KDBG_INIT;
            }
            g.enabled = on;
            kd.enabled.store(on, Ordering::Release);
            Ok(0)
        }
        KERN_KDGETBUF => {
            let (nkdbufs, nolog, flags, owning_pid) = {
                kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
                let g = kd.inner.read();
                (
                    g.nkdbufs as i32,
                    i32::from(!g.enabled),
                    g.flags | KDBG_LP64,
                    g.owning_pid,
                )
            };
            let nthreads = proc.vfs.proc_signals.len_lockfree().max(1) as i32;
            let mut info = [0u8; KBUFINFO_SIZE];
            info[0..4].copy_from_slice(&nkdbufs.to_le_bytes());
            info[4..8].copy_from_slice(&nolog.to_le_bytes());
            info[8..12].copy_from_slice(&flags.to_le_bytes());
            info[12..16].copy_from_slice(&nthreads.to_le_bytes());
            info[16..20].copy_from_slice(&owning_pid.to_le_bytes());
            copyout_sysctl_blob(proc, oldp, oldlenp, &info)
        }
        KERN_KDREADTR => {
            if oldlenp == 0 {
                return Err(Errno::Einval);
            }
            let cap_bytes = {
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(oldlenp, 8)
                    .map_err(Errno::from_kern_return)?;
                u64::from_le_bytes(raw.try_into().unwrap()) as usize
            };
            if oldp == 0 {
                let queued_bytes = {
                    kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
                    kd.inner.read().ring.len() * KD_BUF_SIZE
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(oldlenp, &(queued_bytes as u64).to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
                return Ok(0);
            }
            let max_events = cap_bytes / KD_BUF_SIZE;
            let mut out = Vec::new();
            let mut count = 0usize;
            {
                let mut g = kd.inner.write();
                kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
                while count < max_events {
                    let Some(ev) = g.ring.pop_front() else {
                        break;
                    };
                    out.extend_from_slice(&ev.encode_lp64());
                    count += 1;
                }
                g.events_read += count as u64;
            }
            let mut vm = proc.task.vm.lock();
            if !out.is_empty() {
                vm.write_user_bytes(oldp, &out)
                    .map_err(Errno::from_kern_return)?;
            }
            // Per `xnu/bsd/kern/kdebug.c:2973`, `*sizep = events_written`!
            vm.write_user_bytes(oldlenp, &(count as u64).to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        KERN_KDTHRMAP | KERN_KDREADCURTHRMAP => {
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            let procs: Vec<(u32, String)> = proc
                .vfs
                .proc_signals
                .read()
                .iter()
                .map(|(&pid, m)| (pid, m.comm.read().clone()))
                .collect();
            let mut blob = Vec::with_capacity(procs.len().max(1) * KD_THREADMAP_SIZE);
            if procs.is_empty() {
                let mut ent = [0u8; KD_THREADMAP_SIZE];
                ent[0..8].copy_from_slice(&proc.main_tid().to_le_bytes());
                ent[8..12].copy_from_slice(&(proc.pid as i32).to_le_bytes());
                let c = proc.comm.read();
                let clen = c.len().min(19);
                ent[12..12 + clen].copy_from_slice(&c.as_bytes()[..clen]);
                blob.extend_from_slice(&ent);
            } else {
                for (pid, comm) in procs {
                    let mut ent = [0u8; KD_THREADMAP_SIZE];
                    let tid = ((pid as u64) << 16) | 1;
                    ent[0..8].copy_from_slice(&tid.to_le_bytes());
                    ent[8..12].copy_from_slice(&(pid as i32).to_le_bytes());
                    let clen = comm.len().min(19);
                    ent[12..12 + clen].copy_from_slice(&comm.as_bytes()[..clen]);
                    blob.extend_from_slice(&ent);
                }
            }
            copyout_sysctl_blob(proc, oldp, oldlenp, &blob)
        }
        KERN_KDSET_TYPEFILTER => {
            let src_va = if newp != 0 { newp } else { oldp };
            let src_len = if newlen != 0 {
                newlen
            } else {
                KDBG_TYPEFILTER_BITMAP_SIZE
            };
            if src_va == 0 || src_len < KDBG_TYPEFILTER_BITMAP_SIZE {
                return Err(Errno::Einval);
            }
            let bmp = proc
                .task
                .vm
                .lock()
                .read_user_bytes(src_va, KDBG_TYPEFILTER_BITMAP_SIZE)
                .map_err(Errno::from_kern_return)?;
            let mapped_va = {
                let mut g = kd.inner.write();
                kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
                g.typefilter.copy_from_slice(&bmp);
                g.flags |= KDBG_TYPEFILTER_CHECK;
                g.mapped_typefilters.get(&proc.pid).copied()
            };
            if let Some(va) = mapped_va {
                let mut vm = proc.task.vm.lock();
                let _ = vm.mprotect_region(va, KDBG_TYPEFILTER_BITMAP_SIZE, VmProt::RW);
                let _ = vm.write_user_bytes(va, &bmp);
                let _ = vm.mprotect_region(va, KDBG_TYPEFILTER_BITMAP_SIZE, VmProt::RO);
            }
            Ok(0)
        }
        KERN_KDCPUMAP | KERN_KDCPUMAP_EXT => {
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            let ncpus = online_cpu_count().max(1);
            let mut blob =
                Vec::with_capacity(KD_CPUMAP_HEADER_SIZE + (ncpus as usize) * KD_CPUMAP_EXT_SIZE);
            blob.extend_from_slice(&1u32.to_le_bytes());
            blob.extend_from_slice(&ncpus.to_le_bytes());
            for cid in 0..ncpus {
                let mut ent = [0u8; KD_CPUMAP_EXT_SIZE];
                ent[0..4].copy_from_slice(&cid.to_le_bytes());
                let name = format!("cpu{}", cid);
                let nlen = name.len().min(31);
                ent[8..8 + nlen].copy_from_slice(&name.as_bytes()[..nlen]);
                blob.extend_from_slice(&ent);
            }
            copyout_sysctl_blob(proc, oldp, oldlenp, &blob)
        }
        KERN_KDSETREG | KERN_KDGETREG | KERN_KDPIDTR | KERN_KDPIDEX | KERN_KDSET_EDM
        | KERN_KDGET_EDM => {
            kd.sysctl_ops.fetch_add(1, Ordering::Relaxed);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}

fn copyout_sysctl_blob(
    proc: &BsdProcess,
    oldp: u64,
    oldlenp: u64,
    val_bytes: &[u8],
) -> BsdResult<i64> {
    if oldp == 0 && oldlenp == 0 {
        return Ok(0);
    }
    let mut vm = proc.task.vm.lock();
    let caller_cap = if oldlenp != 0 {
        let b = vm
            .read_user_bytes(oldlenp, 8)
            .map_err(Errno::from_kern_return)?;
        Some(u64::from_le_bytes(b.try_into().unwrap()) as usize)
    } else {
        None
    };
    if oldp != 0 {
        let copy_len = caller_cap
            .map(|c| val_bytes.len().min(c))
            .unwrap_or(val_bytes.len());
        if copy_len > 0 {
            vm.write_user_bytes(oldp, &val_bytes[..copy_len])
                .map_err(Errno::from_kern_return)?;
        }
    }
    if oldlenp != 0 {
        vm.write_user_bytes(oldlenp, &(val_bytes.len() as u64).to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    if oldp != 0 {
        if let Some(cap) = caller_cap {
            if cap < val_bytes.len() {
                return Err(Errno::Enomem);
            }
        }
    }
    Ok(0)
}
