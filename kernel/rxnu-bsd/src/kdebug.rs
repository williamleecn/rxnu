#![forbid(unsafe_code)]

//! Stage M59 (`v10.4.0`) — Darwin `kdebug` Kernel Trace & Signpost Engine
//! (`#177 kdebug_typefilter`, `#178 kdebug_trace_string`, `#179 kdebug_trace64`, `#180 kdebug_trace`,
//! & `CTL_KERN` `KERN_KDEBUG` `[1, 24]` 64-byte LP64 `kd_buf` Ring Buffer).

#[path = "kdebug_ext.rs"]
mod kdebug_ext;
pub use self::kdebug_ext::*;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rxnu_hal::smp_tlb::current_cpu_slot;
use rxnu_hal::sync::IrqRwLock;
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
    enabled: AtomicBool,
    sysctl_ops: AtomicU64,
    inner: IrqRwLock<KdebugInner>,
}

impl Default for KdebugSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl KdebugSubsystem {
    pub fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            sysctl_ops: AtomicU64::new(0),
            inner: IrqRwLock::new(KdebugInner {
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
        self.enabled.load(Ordering::Acquire)
    }

    /// Lock-free read-shared check whether `debugid` passes the active `typefilter` bitmap.
    #[inline]
    pub fn is_typefilter_allowed(&self, debugid: u32) -> bool {
        let g = self.inner.read();
        Self::csc_allowed(&g.typefilter, debugid)
    }

    #[inline]
    pub fn events_recorded(&self) -> u64 {
        self.inner.read().events_recorded
    }

    #[inline]
    pub fn ring_len(&self) -> usize {
        self.inner.read().ring.len()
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
        let mut g = self.inner.write();
        Self::push_event_locked(&mut g, ev);
    }

    pub fn format_summary(&self) -> String {
        let g = self.inner.read();
        let sysctl_ops = self.sysctl_ops.load(Ordering::Acquire) + g.sysctl_ops;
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
            sysctl_ops,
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
        let g = proc.vfs.kdebug.inner.read();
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
        let mut g = proc.vfs.kdebug.inner.write();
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
    if str_uptr == 0 && in_str_id == 0 {
        return Err(Errno::Einval);
    }
    if !proc.vfs.kdebug.is_enabled() {
        return Ok(0);
    }
    if str_uptr == 0 {
        let mut g = proc.vfs.kdebug.inner.write();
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
    let mut g = proc.vfs.kdebug.inner.write();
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
