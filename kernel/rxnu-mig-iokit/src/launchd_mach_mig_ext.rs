//! Target-Thread x86_64 Ring-3 Register State (`MIG 3603`/`3604`/`3612`) & `dyld` Notification
//! Port Keepalive Ring (`MIG 3456`) for `IokitMigServer`.

use alloc::sync::Arc;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::kmsg::{copyin_port_right, InFlightPortRight};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    encode_mig_error_reply, MachMsgHeaderWire, MachPortDescriptorWire, MACH_MSG_TYPE_COPY_SEND,
    MACH_MSG_TYPE_MAKE_SEND,
};
use rxnu_mach::{KernReturn, PortName};

use crate::consts::MIG_THREAD_GET_STATE;
use crate::wire_helpers::WireReader;
use crate::IokitMigServer;

const X86_THREAD_STATE: u32 = 1;
const X86_THREAD_STATE64: u32 = 4;
const X86_THREAD_STATE64_COUNT: usize = 42;
const X86_THREAD_STATE_COUNT: usize = 44;
const USER_CANONICAL_TOP: u64 = 0x0000_7FFF_FFFF_F000;
const DYLD_NOTIFY_RING_CAP: usize = 16;

type LiveThreadRegsHookFn = fn(u32, u64) -> Option<(u64, u64, u64)>;

static DYLD_NOTIFY_KEEPALIVE_RING: IrqSpinLock<(
    usize,
    [Option<InFlightPortRight>; DYLD_NOTIFY_RING_CAP],
)> = IrqSpinLock::new((
    0,
    [
        None, None, None, None, None, None, None, None,
        None, None, None, None, None, None, None, None,
    ],
));
static LIVE_THREAD_REGS_HOOK: IrqSpinLock<Option<LiveThreadRegsHookFn>> = IrqSpinLock::new(None);
static SAVED_LIVE_THREAD_REGS: IrqSpinLock<Vec<(u32, u64, u64, u64, u64)>> =
    IrqSpinLock::new(Vec::new());

fn retain_dyld_notify_right(right: InFlightPortRight) {
    let mut ring = DYLD_NOTIFY_KEEPALIVE_RING.lock();
    if let Some(empty_idx) = ring.1.iter().position(Option::is_none) {
        ring.1[empty_idx] = Some(right);
        return;
    }
    let idx = ring.0 % DYLD_NOTIFY_RING_CAP;
    ring.1[idx] = Some(right);
    ring.0 = (idx + 1) % DYLD_NOTIFY_RING_CAP;
}

fn copyin_dyld_notify_send_right(
    ipc: &mut rxnu_mach::IpcSpace,
    name: PortName,
    disp: u8,
) -> Option<InFlightPortRight> {
    if name == PortName::NULL || name == PortName::DEAD {
        return None;
    }
    copyin_port_right(ipc, name, disp)
        .ok()
        .flatten()
        .or_else(|| copyin_port_right(ipc, name, MACH_MSG_TYPE_COPY_SEND).ok().flatten())
        .or_else(|| copyin_port_right(ipc, name, MACH_MSG_TYPE_MAKE_SEND).ok().flatten())
}

#[inline]
fn is_valid_live_user_rip_rsp(rip: u64, rsp: u64) -> bool {
    (0x1000..USER_CANONICAL_TOP).contains(&rip) && (0x1000..USER_CANONICAL_TOP).contains(&rsp)
}

fn derive_target_canonical_rip_rsp_rbp(task: &MachTaskContext) -> (u64, u64, u64) {
    let vm = task.vm.lock();
    let rip = vm
        .query_vm_region(0x0000_0001_0000_0000)
        .filter(|&(s, _, p)| !p.is_none() && s < 0x0000_7FF8_0000_0000)
        .or_else(|| {
            vm.query_vm_region(0x1000)
                .filter(|&(s, _, p)| !p.is_none() && s < 0x0000_7FFF_FFFF_0000)
        })
        .map(|(s, sz, _)| (s + 0x1000.min(sz / 2)) & !0xFu64)
        .unwrap_or(0x0000_0001_0001_1000);
    let (rsp, rbp) = vm
        .query_vm_region(0x0000_7FFF_0000_0000)
        .filter(|&(s, sz, p)| !p.is_none() && sz >= 0x200 && s < USER_CANONICAL_TOP)
        .map(|(s, sz, _)| {
            let top = s.saturating_add(sz);
            let sp = top.saturating_sub(0x100) & !0xFu64;
            (sp, (sp + 0x20).min(top.saturating_sub(16)) & !0xFu64)
        })
        .unwrap_or((0x0000_7FFF_5FBF_FF00, 0x0000_7FFF_5FBF_FF20));
    (rip, rsp, rbp)
}

fn resolve_target_thread_rip_rsp_rbp(task: &MachTaskContext, tid: u64) -> (u64, u64, u64) {
    let hook_opt = *LIVE_THREAD_REGS_HOOK.lock();
    if let Some(hook) = hook_opt {
        if let Some((rip, rsp, rbp)) = hook(task.pid, tid) {
            if is_valid_live_user_rip_rsp(rip, rsp) {
                return (rip, rsp, rbp);
            }
        }
    }
    {
        let saved = SAVED_LIVE_THREAD_REGS.lock();
        if let Some(&(_, _, rip, rsp, rbp)) = saved
            .iter()
            .find(|&&(p, t, rip, rsp, _)| {
                p == task.pid && t == tid && is_valid_live_user_rip_rsp(rip, rsp)
            })
            .or_else(|| {
                saved
                    .iter()
                    .find(|&&(p, _, rip, rsp, _)| p == task.pid && is_valid_live_user_rip_rsp(rip, rsp))
            })
        {
            return (rip, rsp, rbp);
        }
    }
    derive_target_canonical_rip_rsp_rbp(task)
}

fn fill_x86_thread_state64_words(dst42: &mut [u32], rip: u64, rsp: u64, rbp: u64) {
    if dst42.len() >= X86_THREAD_STATE64_COUNT {
        (dst42[12], dst42[13]) = (rbp as u32, (rbp >> 32) as u32);
        (dst42[14], dst42[15]) = (rsp as u32, (rsp >> 32) as u32);
        (dst42[32], dst42[33]) = (rip as u32, (rip >> 32) as u32);
        (dst42[34], dst42[35], dst42[36], dst42[37]) = (0x0202, 0, 0x2B, 0);
    }
}

impl IokitMigServer {
    /// Registers an optional scheduler callback returning saved live Ring-3 `(rip, rsp, rbp)` for `(pid, tid)`.
    pub fn register_live_thread_state_hook(hook: fn(u32, u64) -> Option<(u64, u64, u64)>) {
        *LIVE_THREAD_REGS_HOOK.lock() = Some(hook);
    }

    /// Records or updates a thread's saved live Ring-3 `(rip, rsp, rbp)` for `MIG 3603` (`thread_get_state`).
    pub fn record_live_thread_rip_rsp_rbp(pid: u32, tid: u64, rip: u64, rsp: u64, rbp: u64) {
        if !is_valid_live_user_rip_rsp(rip, rsp) {
            return;
        }
        let mut g = SAVED_LIVE_THREAD_REGS.lock();
        if let Some(slot) = g.iter_mut().find(|(p, t, ..)| *p == pid && *t == tid) {
            *slot = (pid, tid, rip, rsp, rbp);
            return;
        }
        if g.len() >= 64 {
            g.remove(0);
        }
        g.push((pid, tid, rip, rsp, rbp));
    }

    /// Evicts saved live Ring-3 thread registers when `pid` exits.
    pub fn clear_live_thread_rip_rsp_rbp_for_pid(pid: u32) {
        SAVED_LIVE_THREAD_REGS.lock().retain(|&(p, ..)| p != pid);
    }

    pub(super) fn srv_3456_dyld_notify_register(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 {
            let desc_cnt = u32::from_le_bytes(body[24..28].try_into().unwrap()) as usize;
            let mut pos = MachMsgHeaderWire::SIZE + 4;
            for _ in 0..desc_cnt.min(DYLD_NOTIFY_RING_CAP) {
                if pos + 12 > body.len() {
                    break;
                }
                match body[pos + 11] {
                    0 => {
                        if let Ok(pd) = MachPortDescriptorWire::decode(&body[pos..pos + 12]) {
                            let right_opt = {
                                let mut ipc = caller.ipc.lock();
                                copyin_dyld_notify_send_right(&mut ipc, pd.name, pd.disposition)
                            };
                            if let Some(r) = right_opt {
                                retain_dyld_notify_right(r);
                            }
                        }
                        pos += 12;
                    }
                    1..=4 if pos + 16 <= body.len() => pos += 16,
                    _ => break,
                }
            }
        } else if !req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 12 {
            let pn = PortName(u32::from_le_bytes(body[32..36].try_into().unwrap()));
            let right_opt = {
                let mut ipc = caller.ipc.lock();
                copyin_dyld_notify_send_right(&mut ipc, pn, MACH_MSG_TYPE_COPY_SEND)
            };
            if let Some(r) = right_opt {
                retain_dyld_notify_right(r);
            }
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(super) fn srv_3604_thread_set_state(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (th_task, tid) = self.resolve_target_thread_context(caller, req_hdr.msgh_remote_port);
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        if r.skip_ndr().is_ok() {
            let flavor = r.read_u32().unwrap_or(0);
            let cnt = r.read_u32().unwrap_or(0) as usize;
            let base_words = if flavor == X86_THREAD_STATE64 && cnt >= X86_THREAD_STATE64_COUNT {
                Some(0usize)
            } else if flavor == X86_THREAD_STATE && cnt >= X86_THREAD_STATE_COUNT {
                Some(2usize)
            } else {
                None
            };
            if let Some(skip) = base_words {
                let needed = (skip + X86_THREAD_STATE64_COUNT) * 4;
                if r.remaining() >= needed {
                    if let Ok(raw) = r.read_bytes(needed) {
                        let b = &raw[skip * 4..];
                        let rbp = u64::from_le_bytes(b[12 * 4..14 * 4].try_into().unwrap());
                        let rsp = u64::from_le_bytes(b[14 * 4..16 * 4].try_into().unwrap());
                        let rip = u64::from_le_bytes(b[32 * 4..34 * 4].try_into().unwrap());
                        Self::record_live_thread_rip_rsp_rbp(th_task.pid, tid, rip, rsp, rbp);
                    }
                }
            }
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    pub(super) fn srv_target_thread_info_or_state(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (th_task, tid) = self.resolve_target_thread_context(caller, req_hdr.msgh_remote_port);
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let flavor = r.read_u32().unwrap_or(0);
        let cnt = (r.read_u32().unwrap_or(32) as usize).min(144);
        let is_x86_state = req_hdr.msgh_id == MIG_THREAD_GET_STATE && cnt >= X86_THREAD_STATE64_COUNT;

        if !is_x86_state && th_task.pid == caller.pid {
            return self.srv_3612_thread_info_or_state(caller, req_hdr, body);
        }

        let mut words = alloc::vec![0u32; cnt];
        if is_x86_state {
            if flavor == X86_THREAD_STATE64 && cnt >= X86_THREAD_STATE64_COUNT {
                let (rip, rsp, rbp) = resolve_target_thread_rip_rsp_rbp(&th_task, tid);
                words.truncate(X86_THREAD_STATE64_COUNT);
                fill_x86_thread_state64_words(&mut words, rip, rsp, rbp);
            } else if flavor == X86_THREAD_STATE && cnt >= X86_THREAD_STATE_COUNT {
                let (rip, rsp, rbp) = resolve_target_thread_rip_rsp_rbp(&th_task, tid);
                words.truncate(X86_THREAD_STATE_COUNT);
                (words[0], words[1]) = (X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT as u32);
                fill_x86_thread_state64_words(&mut words[2..X86_THREAD_STATE_COUNT], rip, rsp, rbp);
            }
            return Ok(Self::encode_simple_word_array_reply(req_hdr, &words));
        }

        match flavor {
            3 if cnt >= 10 => {
                let susp_cnt = th_task.thread_suspend_count(tid) + u32::from(th_task.is_suspended());
                (words[1], words[3], words[4], words[5]) = (5_000, 2_000, 15, 1);
                (words[6], words[8]) = (if susp_cnt > 0 { 5 } else { 1 }, susp_cnt);
                words.truncate(10);
            }
            4 if cnt >= 16 => {
                let out_cnt = cnt.min(28);
                (words[0], words[2], words[4], words[5], words[6]) = (5_000_000, 2_000_000, 15, 1, 1);
                (words[9], words[10], words[11]) = (31, 31, 63);
                words.truncate(out_cnt);
            }
            4 if cnt >= 6 => {
                (words[0], words[1], words[2], words[3]) = (tid as u32, (tid >> 32) as u32, tid as u32, (tid >> 32) as u32);
                words.truncate(6);
            }
            5 if cnt >= 28 => {
                (words[0], words[2], words[4], words[5], words[6]) = (5_000_000, 2_000_000, 15, 1, 1);
                (words[9], words[10], words[11]) = (31, 31, 63);
                words.truncate(28);
            }
            _ => {}
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }
}
