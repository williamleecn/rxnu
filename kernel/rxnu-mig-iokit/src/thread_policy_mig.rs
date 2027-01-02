//! Stage M64 (`v11.4.0`) — Mach `thread_policy` (`MIG 3616`, `3617`, `3618`, `3624`) Wire Server
//! (`xnu/osfmk/mach/thread_act.defs` & `xnu/osfmk/mach/thread_policy.h`).

use super::*;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub type ThreadPolicySetHookFn = fn(u64 /* tid */, u32 /* flavor */, &[i32]) -> Result<(), KernReturn>;
pub type ThreadPolicyGetHookFn =
    fn(u64 /* tid */, u32 /* flavor */, usize /* req_cnt */, bool /* get_default */) -> Result<Vec<i32>, KernReturn>;

static THREAD_POLICY_SET_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static THREAD_POLICY_GET_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static THREAD_POLICY_HOOKS: IrqRwLock<(Option<ThreadPolicySetHookFn>, Option<ThreadPolicyGetHookFn>)> =
    IrqRwLock::new((None, None));
static MIG_THREAD_POLICY_OPS: AtomicU64 = AtomicU64::new(0);

#[inline]
fn load_thread_policy_set_hook() -> Option<ThreadPolicySetHookFn> {
    if !THREAD_POLICY_SET_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    THREAD_POLICY_HOOKS.read().0
}

#[inline]
fn load_thread_policy_get_hook() -> Option<ThreadPolicyGetHookFn> {
    if !THREAD_POLICY_GET_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    THREAD_POLICY_HOOKS.read().1
}

pub fn register_thread_policy_hooks(
    set_hook: Option<ThreadPolicySetHookFn>,
    get_hook: Option<ThreadPolicyGetHookFn>,
) {
    *THREAD_POLICY_HOOKS.write() = (set_hook, get_hook);
    THREAD_POLICY_SET_HOOK_PRESENT.store(set_hook.is_some(), Ordering::Release);
    THREAD_POLICY_GET_HOOK_PRESENT.store(get_hook.is_some(), Ordering::Release);
}

#[inline]
pub fn mig_thread_policy_ops_count() -> u64 {
    MIG_THREAD_POLICY_OPS.load(Ordering::Relaxed)
}

fn resolve_remote_thread_tid(caller: &MachTaskContext, remote_port: PortName) -> Result<u64, KernReturn> {
    let port = caller.ipc.read().lookup_receive_or_send(remote_port)?;
    match *port.kobject() {
        KernelObject::Thread { tid, .. } => Ok(tid),
        _ => Err(KernReturn::InvalidArgument),
    }
}

impl IokitMigServer {
    fn resolve_remote_thread_target(
        &self,
        caller: &Arc<MachTaskContext>,
        remote_port: PortName,
    ) -> Result<(Arc<MachTaskContext>, u64), KernReturn> {
        let port = caller.ipc.read().lookup_receive_or_send(remote_port)?;
        match *port.kobject() {
            KernelObject::Thread { pid, tid } => {
                let task = if pid == caller.pid {
                    Arc::clone(caller)
                } else {
                    self.lookup_task_by_pid(pid).ok_or(KernReturn::Failure)?
                };
                Ok((task, tid))
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    /// `MIG 3600, 3605..=3608`: `thread_terminate`, `thread_suspend`, `thread_resume`,
    /// `thread_abort`, and `thread_abort_safely` (`xnu/osfmk/mach/thread_act.defs`).
    pub(crate) fn srv_thread_act_lifecycle(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
        let (task, tid) = self.resolve_remote_thread_target(caller, req_hdr.msgh_remote_port)?;
        match req_hdr.msgh_id {
            MIG_THREAD_TERMINATE => {
                if task.pid > 1 {
                    task.suspend_thread(tid);
                    let _ = crate::thread_debug_hooks::notify_remote_thread_terminate(task.pid, tid);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_THREAD_SUSPEND => {
                if task.pid > 1 {
                    task.suspend_thread(tid);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_THREAD_RESUME => {
                task.resume_thread(tid);
                crate::thread_debug_hooks::notify_remote_thread_resume(task.pid, tid);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_THREAD_ABORT | MIG_THREAD_ABORT_SAFELY => {
                let _ = (task, tid);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            _ => Err(KernReturn::MigBadId),
        }
    }

    /// `MIG 3616`: `thread_policy(thr_act, policy: POLICY_TIMESHARE/RR/FIFO, base, baseCnt, set_limit)`.
    pub(crate) fn srv_3616_thread_policy(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        MIG_THREAD_POLICY_OPS.fetch_add(1, Ordering::Relaxed);
        let tid = resolve_remote_thread_tid(caller, req_hdr.msgh_remote_port)
            .unwrap_or(((caller.pid as u64) << 16) | 1);
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let policy = r.read_u32()?;
        let cnt = (r.read_u32().unwrap_or(0) as usize).min(16);
        let first_prio = if cnt > 0 { r.read_u32().unwrap_or(31) as i32 } else { 31 };
        if matches!(policy, 1 | 2 | 4) {
            if let Some(hook) = load_thread_policy_set_hook() {
                let prec = if matches!(policy, 2 | 4) { 16 } else { (first_prio - 31).clamp(-16, 16) };
                let _ = hook(tid, 3, &[prec]);
            }
            Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
        } else {
            Err(KernReturn::InvalidArgument)
        }
    }

    /// `MIG 3624`: `thread_set_policy(thr_act, pset: port_descriptor, policy, base, limit)`.
    pub(crate) fn srv_3624_thread_set_policy(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        MIG_THREAD_POLICY_OPS.fetch_add(1, Ordering::Relaxed);
        let tid = resolve_remote_thread_tid(caller, req_hdr.msgh_remote_port)
            .unwrap_or(((caller.pid as u64) << 16) | 1);
        let start_off = if (req_hdr.msgh_bits & MACH_MSGH_BITS_COMPLEX) != 0 {
            MachMsgHeaderWire::SIZE + 16
        } else {
            MachMsgHeaderWire::SIZE
        };
        let mut r = WireReader::new(body, start_off);
        r.skip_ndr()?;
        let policy = r.read_u32()?;
        if matches!(policy, 1 | 2 | 4) {
            if let Some(hook) = load_thread_policy_set_hook() {
                let prec = if matches!(policy, 2 | 4) { 16 } else { 0 };
                let _ = hook(tid, 3, &[prec]);
            }
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `MIG 3617` (`thread_policy_set`).
    pub(crate) fn srv_3617_thread_policy_set(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        MIG_THREAD_POLICY_OPS.fetch_add(1, Ordering::Relaxed);
        let tid = resolve_remote_thread_tid(caller, req_hdr.msgh_remote_port)
            .unwrap_or(((caller.pid as u64) << 16) | 1);

        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let cnt = (r.read_u32()? as usize).min(16);
        let mut info = Vec::with_capacity(cnt);
        for _ in 0..cnt {
            info.push(r.read_u32()? as i32);
        }

        if let Some(hook) = load_thread_policy_set_hook() {
            hook(tid, flavor, &info)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `MIG 3618`: `thread_policy_get(thread, flavor, out policy_info, CountInOut, inout get_default)`.
    /// Reply layout: `Header(24) + NDR(8) + RetCode(0, 4B) + cnt(4B) + policy_info[cnt * 4B] + get_default(4B)`.
    pub(crate) fn srv_3618_thread_policy_get(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        MIG_THREAD_POLICY_OPS.fetch_add(1, Ordering::Relaxed);
        let tid = resolve_remote_thread_tid(caller, req_hdr.msgh_remote_port)
            .unwrap_or(((caller.pid as u64) << 16) | 1);

        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32()?;
        let req_cnt = (r.read_u32().unwrap_or(2) as usize).clamp(1, 16);
        let get_default = r.read_u32().unwrap_or(0) != 0;

        let words: Vec<i32> = if let Some(hook) = load_thread_policy_get_hook() {
            hook(tid, flavor, req_cnt, get_default)?
        } else {
            alloc::vec![0i32; req_cnt]
        };
        if words.len() > req_cnt {
            return Err(KernReturn::InvalidValue);
        }

        let mut out = Vec::with_capacity(44 + words.len() * 4);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(words.len() as u32).to_le_bytes());
        for &w in &words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out.extend_from_slice(&u32::from(get_default).to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
