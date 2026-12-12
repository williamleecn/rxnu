//! Stage M59 (`v10.4.0`) — Darwin `kdebug` Kernel Trace & Signpost Engine
//! (`#177 kdebug_typefilter`, `#178 kdebug_trace_string`, `#179 kdebug_trace64`, `#180 kdebug_trace`,
//! & `CTL_KERN` `KERN_KDEBUG` `[1, 24]` 64-byte LP64 `kd_buf` Ring Buffer).

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::apic::online_cpu_count;
use rxnu_hal::smp_tlb::current_cpu_slot;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::kdebug_consts::*;
use crate::proc::BsdProcess;

/// 64-byte LP64 `kd_buf` event (`xnu/bsd/sys/kdebug_private.h` lines 261..274).
#[derive(Debug, Clone, Copy)]
pub struct KdBufEvent {
    pub timestamp: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5_tid: u64,
    pub debugid: u32,
    pub cpuid: u32,
}

impl KdBufEvent {
    pub fn encode_lp64(&self) -> [u8; KD_BUF_SIZE] {
        let mut b = [0u8; KD_BUF_SIZE];
        b[0..8].copy_from_slice(&self.timestamp.to_le_bytes());
        b[8..16].copy_from_slice(&self.arg1.to_le_bytes());
        b[16..24].copy_from_slice(&self.arg2.to_le_bytes());
        b[24..32].copy_from_slice(&self.arg3.to_le_bytes());
        b[32..40].copy_from_slice(&self.arg4.to_le_bytes());
        b[40..48].copy_from_slice(&self.arg5_tid.to_le_bytes());
        b[48..52].copy_from_slice(&self.debugid.to_le_bytes());
        b[52..56].copy_from_slice(&self.cpuid.to_le_bytes());
        b
    }
}

struct KdebugInner {
    enabled: bool,
    initialized: bool,
    nkdbufs: usize,
    owning_pid: i32,
    flags: u32,
    ring: VecDeque<KdBufEvent>,
    typefilter: Vec<u8>,
    next_str_id: u64,
    strings: BTreeMap<u64, String>,
    mapped_typefilters: BTreeMap<u32, u64>,
    events_recorded: u64,
    events_read: u64,
    events_dropped: u64,
    strings_recorded: u64,
    typefilter_maps: u64,
    sysctl_ops: u64,
}

pub struct KdebugSubsystem {
    enabled_fast: AtomicBool,
    inner: IrqSpinLock<KdebugInner>,
}

impl Default for KdebugSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl KdebugSubsystem {
    pub fn new() -> Self {
        Self {
            enabled_fast: AtomicBool::new(false),
            inner: IrqSpinLock::new(KdebugInner {
                enabled: false,
                initialized: false,
                nkdbufs: DEFAULT_NKDBUFS,
                owning_pid: -1,
                flags: 0,
                ring: VecDeque::new(),
                typefilter: vec![0xFFu8; KDBG_TYPEFILTER_BITMAP_SIZE],
                next_str_id: 1,
                strings: BTreeMap::new(),
                mapped_typefilters: BTreeMap::new(),
                events_recorded: 0,
                events_read: 0,
                events_dropped: 0,
                strings_recorded: 0,
                typefilter_maps: 0,
                sysctl_ops: 0,
            }),
        }
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled_fast.load(Ordering::Relaxed)
    }

    #[inline]
    fn csc_allowed(typefilter: &[u8], debugid: u32) -> bool {
        let csc = ((debugid >> 16) & 0xFFFF) as usize;
        let byte_idx = csc >> 3;
        let bit_idx = csc & 7;
        byte_idx < typefilter.len() && ((typefilter[byte_idx] >> bit_idx) & 1) != 0
    }

    fn push_event_locked(g: &mut KdebugInner, ev: KdBufEvent) {
        if !g.enabled || !Self::csc_allowed(&g.typefilter, ev.debugid) {
            return;
        }
        let cap = g.nkdbufs.clamp(64, MAX_NKDBUFS);
        if g.ring.len() >= cap {
            let _ = g.ring.pop_front();
            g.events_dropped += 1;
        }
        g.ring.push_back(ev);
        g.events_recorded += 1;
    }

    /// Fast-path kernel tracepoint hook (`DBG_MACH` / `DBG_BSD` syscalls, VM, IPC).
    #[inline]
    pub fn record_kernel_tracepoint(
        &self,
        tid: u64,
        debugid: u32,
        arg1: u64,
        arg2: u64,
        arg3: u64,
        arg4: u64,
    ) {
        if !self.is_enabled() {
            return;
        }
        let ev = KdBufEvent {
            timestamp: monotonic_ns(),
            arg1,
            arg2,
            arg3,
            arg4,
            arg5_tid: tid,
            debugid,
            cpuid: current_cpu_slot() as u32,
        };
        let mut g = self.inner.lock();
        Self::push_event_locked(&mut g, ev);
    }

    pub fn format_summary(&self) -> String {
        let g = self.inner.lock();
        format!(
            "enabled={} nkdbufs={} queued={} recorded={} read={} dropped={} strings={} typefilter_maps={} sysctl_ops={}",
            u8::from(g.enabled),
            g.nkdbufs,
            g.ring.len(),
            g.events_recorded,
            g.events_read,
            g.events_dropped,
            g.strings_recorded,
            g.typefilter_maps,
            g.sysctl_ops,
        )
    }
}

/// `#177 SYS_KDEBUG_TYPEFILTER(void **addr, size_t *size)` (`xnu/bsd/kern/kdebug.c:1163`).
pub fn handle_sys_kdebug_typefilter(
    proc: &BsdProcess,
    addr_uptr: u64,
    size_uptr: u64,
) -> BsdResult<i64> {
    if addr_uptr == 0 || size_uptr == 0 {
        return Err(Errno::Einval);
    }
    let (cached_va, bitmap) = {
        let g = proc.vfs.kdebug.inner.lock();
        (
            g.mapped_typefilters.get(&proc.pid).copied(),
            g.typefilter.clone(),
        )
    };
    let mapped_va = if let Some(va) = cached_va {
        va
    } else {
        let mut vm = proc.task.vm.lock();
        let va = vm
            .map_mach_vm_anonymous_lazy(
                0,
                true,
                false,
                KDBG_TYPEFILTER_BITMAP_SIZE,
                0xFFF,
                VmProt::RW,
            )
            .map_err(Errno::from_kern_return)?;
        vm.write_user_bytes(va, &bitmap)
            .map_err(Errno::from_kern_return)?;
        let _ = vm.mprotect_region(va, KDBG_TYPEFILTER_BITMAP_SIZE, VmProt::RO);
        drop(vm);
        let mut g = proc.vfs.kdebug.inner.lock();
        g.mapped_typefilters.insert(proc.pid, va);
        g.typefilter_maps += 1;
        va
    };

    let mut vm = proc.task.vm.lock();
    vm.write_user_bytes(addr_uptr, &mapped_va.to_le_bytes())
        .map_err(Errno::from_kern_return)?;
    vm.write_user_bytes(size_uptr, &(KDBG_TYPEFILTER_BITMAP_SIZE as u64).to_le_bytes())
        .map_err(Errno::from_kern_return)?;
    Ok(0)
}

/// `#178 SYS_KDEBUG_TRACE_STRING(uint32_t debugid, uint64_t str_id, const char *str) -> uint64_t`.
pub fn handle_sys_kdebug_trace_string(
    proc: &BsdProcess,
    tid: u64,
    debugid: u32,
    in_str_id: u64,
    str_uptr: u64,
) -> BsdResult<i64> {
    if str_uptr == 0 {
        if in_str_id == 0 {
            return Err(Errno::Einval);
        }
        let mut g = proc.vfs.kdebug.inner.lock();
        g.strings.remove(&in_str_id);
        return Ok(0);
    }
    let text = proc
        .task
        .vm
        .lock()
        .read_user_cstring(str_uptr, 256)
        .map_err(Errno::from_kern_return)?;
    let now_ns = monotonic_ns();
    let cpu = current_cpu_slot() as u32;
    let mut g = proc.vfs.kdebug.inner.lock();
    let sid = if in_str_id != 0 {
        in_str_id
    } else {
        let s = g.next_str_id;
        g.next_str_id += 1;
        s
    };
    if g.strings.len() < 1024 {
        g.strings.insert(sid, text.clone());
    }
    g.strings_recorded += 1;

    if g.enabled {
        let bytes = text.as_bytes();
        let mut packed = [0u64; 3];
        for (idx, chunk) in bytes.chunks(8).take(3).enumerate() {
            let mut tmp = [0u8; 8];
            tmp[..chunk.len()].copy_from_slice(chunk);
            packed[idx] = u64::from_le_bytes(tmp);
        }
        let ev = KdBufEvent {
            timestamp: now_ns,
            arg1: sid,
            arg2: packed[0],
            arg3: packed[1],
            arg4: packed[2],
            arg5_tid: tid,
            debugid: (debugid & KDBG_EVENTID_MASK) | (DBG_FUNC_START | DBG_FUNC_END),
            cpuid: cpu,
        };
        KdebugSubsystem::push_event_locked(&mut g, ev);
    }
    Ok(sid as i64)
}

/// `#179 SYS_KDEBUG_TRACE64` & `#180 SYS_KDEBUG_TRACE`.
pub fn handle_sys_kdebug_trace64(
    proc: &BsdProcess,
    tid: u64,
    code: u32,
    arg1: u64,
    arg2: u64,
    arg3: u64,
    arg4: u64,
) -> BsdResult<i64> {
    if !proc.vfs.kdebug.is_enabled() {
        return Ok(0);
    }
    proc.vfs
        .kdebug
        .record_kernel_tracepoint(tid, code, arg1, arg2, arg3, arg4);
    Ok(0)
}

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
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            g.flags |= val as u32;
            Ok(0)
        }
        KERN_KDDFLAGS => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            g.flags &= !(val as u32);
            Ok(0)
        }
        KERN_KDSETBUF => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            if val <= 0 {
                return Err(Errno::Einval);
            }
            g.nkdbufs = (val as usize).clamp(64, MAX_NKDBUFS);
            Ok(0)
        }
        KERN_KDSETUP => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            g.ring.clear();
            g.initialized = true;
            g.owning_pid = proc.pid as i32;
            g.flags |= KDBG_INIT;
            Ok(0)
        }
        KERN_KDREMOVE => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            g.enabled = false;
            kd.enabled_fast.store(false, Ordering::Release);
            g.initialized = false;
            g.owning_pid = -1;
            g.flags = 0;
            g.ring.clear();
            g.typefilter.fill(0xFF);
            Ok(0)
        }
        KERN_KDENABLE => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
            let on = val != 0;
            if on && !g.initialized {
                g.initialized = true;
                g.owning_pid = proc.pid as i32;
                g.flags |= KDBG_INIT;
            }
            g.enabled = on;
            kd.enabled_fast.store(on, Ordering::Release);
            Ok(0)
        }
        KERN_KDGETBUF => {
            let (nkdbufs, nolog, flags, owning_pid) = {
                let mut g = kd.inner.lock();
                g.sysctl_ops += 1;
                (
                    g.nkdbufs as i32,
                    i32::from(!g.enabled),
                    g.flags | KDBG_LP64,
                    g.owning_pid,
                )
            };
            let nthreads = proc.vfs.proc_signals.lock().len().max(1) as i32;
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
                    let mut g = kd.inner.lock();
                    g.sysctl_ops += 1;
                    g.ring.len() * KD_BUF_SIZE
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
                let mut g = kd.inner.lock();
                g.sysctl_ops += 1;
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
            {
                let mut g = kd.inner.lock();
                g.sysctl_ops += 1;
            }
            let procs: Vec<(u32, String)> = proc
                .vfs
                .proc_signals
                .lock()
                .iter()
                .map(|(&pid, m)| (pid, m.comm.lock().clone()))
                .collect();
            let mut blob = Vec::with_capacity(procs.len().max(1) * KD_THREADMAP_SIZE);
            if procs.is_empty() {
                let mut ent = [0u8; KD_THREADMAP_SIZE];
                ent[0..8].copy_from_slice(&proc.main_tid().to_le_bytes());
                ent[8..12].copy_from_slice(&(proc.pid as i32).to_le_bytes());
                let c = proc.comm.lock();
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
                let mut g = kd.inner.lock();
                g.sysctl_ops += 1;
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
            {
                let mut g = kd.inner.lock();
                g.sysctl_ops += 1;
            }
            let ncpus = online_cpu_count().max(1);
            let mut blob = Vec::with_capacity(KD_CPUMAP_HEADER_SIZE + (ncpus as usize) * KD_CPUMAP_EXT_SIZE);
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
        KERN_KDSETREG | KERN_KDGETREG | KERN_KDPIDTR | KERN_KDPIDEX | KERN_KDSET_EDM | KERN_KDGET_EDM => {
            let mut g = kd.inner.lock();
            g.sysctl_ops += 1;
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
        let copy_len = caller_cap.map(|c| val_bytes.len().min(c)).unwrap_or(val_bytes.len());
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
