#![forbid(unsafe_code)]

//! Live Multi-Thread Introspection & Remote Thread Injection MIG Hooks (`rxnu-mig-iokit`).
//!
//! Powers both native debugging (`rxnu-bt`, `lldb`, `sample`) and Frida Darwin x86_64
//! injection (`frida-server` / `frida-core` / `frida-gum`):
//! - `MIG 3402` (`task_threads`): enumerates ALL live non-exited threads of target task.
//! - `MIG 3411` (`thread_create`): creates a suspended thread in target task.
//! - `MIG 3412` (`thread_create_running`): creates a runnable thread with caller's `x86_thread_state64_t`.
//! - `MIG 3603` / `MIG 3604` (`thread_get_state` / `thread_set_state`): full 16-GPR + RIP/RFLAGS read/write.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{encode_mig_error_reply, MachMsgHeaderWire};
use rxnu_mach::{IpcPort, KernReturn, KernelObject, PortName};

use crate::{IokitMigServer, WireReader};

pub const X86_THREAD_STATE64_FLAVOR: u32 = 4;
pub const X86_THREAD_STATE_FLAVOR: u32 = 7;
pub const X86_THREAD_STATE64_WORDS: usize = 42;
pub const X86_THREAD_STATE_WORDS: usize = 44;

/// Exact Darwin `x86_thread_state64_t` register payload (21 `u64`s = 42 `u32` words).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LiveThreadState64 {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rbp: u64,
    pub rsp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
    pub cs: u64,
    pub fs: u64,
    pub gs: u64,
}

impl LiveThreadState64 {
    pub fn to_words42(&self) -> [u32; X86_THREAD_STATE64_WORDS] {
        let regs = [
            self.rax, self.rbx, self.rcx, self.rdx, self.rdi, self.rsi, self.rbp, self.rsp,
            self.r8, self.r9, self.r10, self.r11, self.r12, self.r13, self.r14, self.r15,
            self.rip, self.rflags, self.cs, self.fs, self.gs,
        ];
        let mut out = [0u32; X86_THREAD_STATE64_WORDS];
        for (i, &val) in regs.iter().enumerate() {
            out[i * 2] = val as u32;
            out[i * 2 + 1] = (val >> 32) as u32;
        }
        out
    }

    pub fn from_bytes(raw: &[u8]) -> Option<Self> {
        if raw.len() < X86_THREAD_STATE64_WORDS * 4 {
            return None;
        }
        let rd = |idx: usize| -> u64 {
            let off = idx * 8;
            u64::from_le_bytes(raw[off..off + 8].try_into().ok().unwrap_or([0; 8]))
        };
        Some(Self {
            rax: rd(0),
            rbx: rd(1),
            rcx: rd(2),
            rdx: rd(3),
            rdi: rd(4),
            rsi: rd(5),
            rbp: rd(6),
            rsp: rd(7),
            r8: rd(8),
            r9: rd(9),
            r10: rd(10),
            r11: rd(11),
            r12: rd(12),
            r13: rd(13),
            r14: rd(14),
            r15: rd(15),
            rip: rd(16),
            rflags: rd(17),
            cs: rd(18),
            fs: rd(19),
            gs: rd(20),
        })
    }
}

type ListTaskThreadsFn = fn(u32) -> Vec<u64>;
type GetFullThreadStateFn = fn(u32, u64) -> Option<LiveThreadState64>;
type SetFullThreadStateFn = fn(u32, u64, &LiveThreadState64) -> bool;
type RemoteThreadCreateFn = fn(u32, Option<&LiveThreadState64>, bool) -> Option<u64>;
type RemoteThreadTerminateFn = fn(u32, u64) -> bool;
type RemoteThreadResumeFn = fn(u32, u64);

static LIVE_TASK_THREADS_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static LIVE_TASK_THREADS_HOOK: IrqRwLock<Option<ListTaskThreadsFn>> = IrqRwLock::new(None);
static LIVE_FULL_STATE_GET_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static LIVE_FULL_STATE_GET_HOOK: IrqRwLock<Option<GetFullThreadStateFn>> = IrqRwLock::new(None);
static LIVE_FULL_STATE_SET_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static LIVE_FULL_STATE_SET_HOOK: IrqRwLock<Option<SetFullThreadStateFn>> = IrqRwLock::new(None);
static REMOTE_THREAD_CREATE_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static REMOTE_THREAD_CREATE_HOOK: IrqRwLock<Option<RemoteThreadCreateFn>> = IrqRwLock::new(None);
static REMOTE_THREAD_TERMINATE_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static REMOTE_THREAD_TERMINATE_HOOK: IrqRwLock<Option<RemoteThreadTerminateFn>> =
    IrqRwLock::new(None);
static REMOTE_THREAD_RESUME_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static REMOTE_THREAD_RESUME_HOOK: IrqRwLock<Option<RemoteThreadResumeFn>> = IrqRwLock::new(None);

#[inline]
fn load_remote_thread_create_hook() -> Option<RemoteThreadCreateFn> {
    if !REMOTE_THREAD_CREATE_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    *REMOTE_THREAD_CREATE_HOOK.read()
}

pub(crate) fn query_live_task_threads(pid: u32) -> Vec<u64> {
    if LIVE_TASK_THREADS_HOOK_PRESENT.load(Ordering::Acquire) {
        let hook_opt = *LIVE_TASK_THREADS_HOOK.read();
        if let Some(hook) = hook_opt {
            let tids = hook(pid);
            if !tids.is_empty() {
                return tids;
            }
        }
    }
    alloc::vec![((pid as u64) << 16) | 1]
}

pub(crate) fn query_live_full_thread_state(pid: u32, tid: u64) -> Option<LiveThreadState64> {
    if !LIVE_FULL_STATE_GET_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    let hook = (*LIVE_FULL_STATE_GET_HOOK.read())?;
    hook(pid, tid)
}

pub(crate) fn apply_live_full_thread_state(pid: u32, tid: u64, st: &LiveThreadState64) -> bool {
    if !LIVE_FULL_STATE_SET_HOOK_PRESENT.load(Ordering::Acquire) {
        return false;
    }
    let hook_opt = *LIVE_FULL_STATE_SET_HOOK.read();
    if let Some(hook) = hook_opt {
        return hook(pid, tid, st);
    }
    false
}

pub(crate) fn notify_remote_thread_terminate(pid: u32, tid: u64) -> bool {
    if !REMOTE_THREAD_TERMINATE_HOOK_PRESENT.load(Ordering::Acquire) {
        return false;
    }
    let hook_opt = *REMOTE_THREAD_TERMINATE_HOOK.read();
    if let Some(hook) = hook_opt {
        return hook(pid, tid);
    }
    false
}

pub(crate) fn notify_remote_thread_resume(pid: u32, tid: u64) {
    if !REMOTE_THREAD_RESUME_HOOK_PRESENT.load(Ordering::Acquire) {
        return;
    }
    let hook_opt = *REMOTE_THREAD_RESUME_HOOK.read();
    if let Some(hook) = hook_opt {
        hook(pid, tid);
    }
}

pub(crate) fn decode_state64_from_mig_body(body: &[u8]) -> Option<LiveThreadState64> {
    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
    r.skip_ndr().ok()?;
    let flavor = r.read_u32().ok()?;
    let cnt = r.read_u32().ok()? as usize;
    let skip_words = if flavor == X86_THREAD_STATE64_FLAVOR && cnt >= X86_THREAD_STATE64_WORDS {
        0usize
    } else if (flavor == X86_THREAD_STATE_FLAVOR || flavor == 1) && cnt >= X86_THREAD_STATE_WORDS {
        2usize
    } else {
        return None;
    };
    let needed = (skip_words + X86_THREAD_STATE64_WORDS) * 4;
    if r.remaining() < needed {
        return None;
    }
    let raw = r.read_bytes(needed).ok()?;
    LiveThreadState64::from_bytes(&raw[skip_words * 4..])
}

impl IokitMigServer {
    pub fn register_live_task_threads_hook(hook: ListTaskThreadsFn) {
        *LIVE_TASK_THREADS_HOOK.write() = Some(hook);
        LIVE_TASK_THREADS_HOOK_PRESENT.store(true, Ordering::Release);
    }

    pub fn register_live_full_thread_state_hooks(
        get_hook: GetFullThreadStateFn,
        set_hook: SetFullThreadStateFn,
    ) {
        *LIVE_FULL_STATE_GET_HOOK.write() = Some(get_hook);
        LIVE_FULL_STATE_GET_HOOK_PRESENT.store(true, Ordering::Release);
        *LIVE_FULL_STATE_SET_HOOK.write() = Some(set_hook);
        LIVE_FULL_STATE_SET_HOOK_PRESENT.store(true, Ordering::Release);
    }

    pub fn register_remote_thread_create_hook(hook: RemoteThreadCreateFn) {
        *REMOTE_THREAD_CREATE_HOOK.write() = Some(hook);
        REMOTE_THREAD_CREATE_HOOK_PRESENT.store(true, Ordering::Release);
    }

    pub fn register_remote_thread_lifecycle_hooks(
        terminate_hook: RemoteThreadTerminateFn,
        resume_hook: RemoteThreadResumeFn,
    ) {
        *REMOTE_THREAD_TERMINATE_HOOK.write() = Some(terminate_hook);
        REMOTE_THREAD_TERMINATE_HOOK_PRESENT.store(true, Ordering::Release);
        *REMOTE_THREAD_RESUME_HOOK.write() = Some(resume_hook);
        REMOTE_THREAD_RESUME_HOOK_PRESENT.store(true, Ordering::Release);
    }

    /// `MIG 3402` (`task_threads`): returns send rights to ALL live threads of `target`.
    pub(super) fn srv_3402_task_threads(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let tids = query_live_task_threads(target.pid);
        let mut ports = Vec::with_capacity(tids.len());
        for tid in tids {
            ports.push(Some(IpcPort::new_kobject(KernelObject::Thread {
                tid,
                pid: target.pid,
            })));
        }
        Self::encode_ool_ports_reply(caller, req_hdr, &ports)
    }

    /// `MIG 3411` (`thread_create`) & `MIG 3412` (`thread_create_running`).
    pub(super) fn srv_3411_3412_thread_create(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
        start_running: bool,
    ) -> Result<Vec<u8>, KernReturn> {
        let state_opt = if start_running {
            decode_state64_from_mig_body(body)
        } else {
            None
        };
        if start_running && state_opt.is_none() {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::InvalidArgument));
        }
        let Some(create_hook) = load_remote_thread_create_hook() else {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::NotSupported));
        };
        let Some(new_tid) = create_hook(target.pid, state_opt.as_ref(), start_running) else {
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::Failure));
        };
        let th_port = IpcPort::new_kobject(KernelObject::Thread {
            tid: new_tid,
            pid: target.pid,
        });
        let name = caller
            .ipc
            .lock()
            .insert_send_right(th_port)
            .unwrap_or(PortName::NULL);
        Ok(Self::encode_single_port_complex_reply(req_hdr, name, None))
    }

    /// `MIG 3628` (`thread_convert_thread_state`): on x86_64 (non-PAC), identity-copies `in_state`
    /// words into `out_state` up to `out_stateCnt`.
    pub(super) fn srv_3628_thread_convert_thread_state(
        &self,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let _direction = r.read_u32()?;
        let _flavor = r.read_u32()?;
        let in_cnt = r.read_u32()? as usize;
        if in_cnt > 0x510 {
            return Err(KernReturn::InvalidArgument);
        }
        let mut words = Vec::with_capacity(in_cnt);
        for _ in 0..in_cnt {
            words.push(r.read_u32()?);
        }
        let max_out = r.read_u32().unwrap_or(in_cnt as u32) as usize;
        if words.len() > max_out {
            words.truncate(max_out);
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }
}
