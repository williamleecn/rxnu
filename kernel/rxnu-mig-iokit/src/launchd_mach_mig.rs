#![forbid(unsafe_code)]

//! Stage M34 (`v5.4.0`) .. Phase LVII (`M282b`, `v56.0.0`) — Target-Task & Target-Thread-Bound
//! Mach & `launchd` MIG Subsystems (`host_priv 400`, `task 3400`, `thread_act 3600`,
//! `mach_vm 4800`, `memory_entry 4900`, `dirhelper 47212..=47220`).

use super::*;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use rxnu_mach::kmsg::{copyin_port_right, InFlightPortRight};
use rxnu_mach::wire::{MACH_MSG_OOL_PORTS_DESCRIPTOR, MACH_MSG_TYPE_MAKE_SEND};

const X86_THREAD_STATE: u32 = 1;
const X86_THREAD_STATE64: u32 = 4;
const X86_THREAD_STATE64_COUNT: usize = 42;
const X86_THREAD_STATE_COUNT: usize = 44;
const USER_CANONICAL_TOP: u64 = 0x0000_7FFF_FFFF_F000;
const DYLD_NOTIFY_RING_CAP: usize = 16;

type LiveThreadRegsHookFn = fn(u32, u64) -> Option<(u64, u64, u64)>;

static DYLD_NOTIFY_KEEPALIVE_RING: IrqSpinLock<(usize, [Option<InFlightPortRight>; DYLD_NOTIFY_RING_CAP])> =
    IrqSpinLock::new((
        0,
        [
            None, None, None, None, None, None, None, None,
            None, None, None, None, None, None, None, None,
        ],
    ));
static LIVE_THREAD_REGS_HOOK: IrqSpinLock<Option<LiveThreadRegsHookFn>> = IrqSpinLock::new(None);
static SAVED_LIVE_THREAD_REGS: IrqSpinLock<Vec<(u32, u64, u64, u64, u64)>> = IrqSpinLock::new(Vec::new());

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
        .or_else(|| vm.query_vm_region(0x1000).filter(|&(s, _, p)| !p.is_none() && s < 0x0000_7FFF_FFFF_0000))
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
            .find(|&&(p, t, rip, rsp, _)| p == task.pid && t == tid && is_valid_live_user_rip_rsp(rip, rsp))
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

    #[inline]
    fn mig_server_tag(&self) -> usize {
        let raw = (core::ptr::from_ref(self) as usize) ^ (Arc::as_ptr(&self.bootstrap) as usize).rotate_left(13);
        (raw & (usize::MAX >> 1)) | 1
    }

    pub fn register_task(&self, task: &Arc<MachTaskContext>) {
        let tag = self.mig_server_tag();
        if task.is_mig_registered_for_server(tag) {
            return;
        }
        let mut g = self.tasks_by_pid.lock();
        let is_live_same = g.get(&task.pid).is_some_and(|w| w.strong_count() > 0 && core::ptr::eq(w.as_ptr(), Arc::as_ptr(task)));
        if !is_live_same {
            if g.get(&task.pid).map_or(true, |w| w.strong_count() == 0) {
                g.retain(|_, w| w.strong_count() > 0);
            }
            g.insert(task.pid, Arc::downgrade(task));
        }
        drop(g);
        task.mark_mig_registered_for_server(tag);
    }

    pub fn lookup_task_by_pid(&self, pid: u32) -> Option<Arc<MachTaskContext>> {
        self.tasks_by_pid.lock().get(&pid).and_then(Weak::upgrade)
    }

    pub(super) fn resolve_target_task(&self, caller: &Arc<MachTaskContext>, remote_port: PortName) -> Arc<MachTaskContext> {
        let target_pid_opt = caller.ipc.lock().lookup_receive_or_send(remote_port).ok().and_then(|p| match *p.kobject() {
            KernelObject::Task { pid, .. } | KernelObject::Thread { pid, .. } => Some(pid),
            _ => None,
        });
        if let Some(tpid) = target_pid_opt {
            if tpid == caller.pid {
                return Arc::clone(caller);
            }
            if let Some(found) = self.lookup_task_by_pid(tpid) {
                return found;
            }
        }
        Arc::clone(caller)
    }

    fn resolve_target_thread_context(&self, caller: &Arc<MachTaskContext>, remote_port: PortName) -> (Arc<MachTaskContext>, u64) {
        let found = caller.ipc.lock().lookup_receive_or_send(remote_port).ok().and_then(|p| match *p.kobject() {
            KernelObject::Thread { tid, pid } => Some((pid, tid)),
            KernelObject::Task { pid, .. } => Some((pid, ((pid as u64) << 16) | 1)),
            _ => None,
        });
        if let Some((pid, tid)) = found {
            if pid == caller.pid {
                return (Arc::clone(caller), tid);
            }
            if let Some(t) = self.lookup_task_by_pid(pid) {
                return (t, tid);
            }
        }
        (Arc::clone(caller), ((caller.pid as u64) << 16) | 1)
    }

    fn srv_3456_dyld_notify_register(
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

    fn srv_3604_thread_set_state(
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

    fn srv_target_thread_info_or_state(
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

    pub(super) fn encode_exception_ports_reply(
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        entries: &[(u32, Arc<IpcPort>, i32, i32)],
    ) -> Vec<u8> {
        let cnt = entries.len().min(32);
        let mut port_names = Vec::with_capacity(cnt);
        {
            let mut ipc = caller.ipc.lock();
            for (_, p, _, _) in entries.iter().take(cnt) {
                port_names.push(ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL));
            }
        }
        let mut out = Vec::with_capacity(424 + cnt * 12);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&32u32.to_le_bytes());
        for i in 0..32 {
            let pn = port_names.get(i).copied().unwrap_or(PortName::NULL);
            MachPortDescriptorWire { name: pn, disposition: MACH_MSG_TYPE_MOVE_SEND }.encode(&mut out);
        }
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&(cnt as u32).to_le_bytes());
        for &(m, _, _, _) in entries.iter().take(cnt) { out.extend_from_slice(&m.to_le_bytes()); }
        for &(_, _, b, _) in entries.iter().take(cnt) { out.extend_from_slice(&b.to_le_bytes()); }
        for &(_, _, _, fl) in entries.iter().take(cnt) { out.extend_from_slice(&fl.to_le_bytes()); }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(super) fn encode_exception_ports_info_reply(
        req_hdr: &MachMsgHeaderWire,
        entries: &[(u32, Arc<IpcPort>, i32, i32)],
    ) -> Vec<u8> {
        let cnt = entries.len().min(32);
        let mut out = Vec::with_capacity(40 + cnt * 20);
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
        out.extend_from_slice(&(cnt as u32).to_le_bytes());
        for &(mask, _, _, _) in entries.iter().take(cnt) { out.extend_from_slice(&mask.to_le_bytes()); }
        for (_, port, _, _) in entries.iter().take(cnt) {
            let iip_port_obj = ((port.kuid() as u32).wrapping_mul(0x9E37_79B1)) | 1;
            let iip_receiver_obj = match *port.kobject() {
                KernelObject::Task { pid, .. } | KernelObject::Thread { pid, .. } => pid,
                _ => 0,
            };
            out.extend_from_slice(&iip_port_obj.to_le_bytes());
            out.extend_from_slice(&iip_receiver_obj.to_le_bytes());
        }
        for &(_, _, beh, _) in entries.iter().take(cnt) { out.extend_from_slice(&beh.to_le_bytes()); }
        for &(_, _, _, flv) in entries.iter().take(cnt) { out.extend_from_slice(&flv.to_le_bytes()); }
        finalize_mach_msg_size(&mut out);
        out
    }

    pub(super) fn encode_ool_ports_reply(
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        ports: &[Option<Arc<IpcPort>>],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut raw = Vec::with_capacity(ports.len() * 4);
        {
            let mut ipc = caller.ipc.lock();
            for p_opt in ports {
                let pn = match p_opt {
                    Some(p) if p.is_active() => ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL),
                    _ => PortName::NULL,
                };
                raw.extend_from_slice(&pn.raw().to_le_bytes());
            }
        }
        let va = if raw.is_empty() { 0 } else { caller.vm.lock().map_ool_copy_rw(Arc::new(raw))? };
        let cnt = ports.len() as u32;
        let mut out = Vec::with_capacity(56);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&va.to_le_bytes());
        out.extend_from_slice(&[0, MACH_MSG_VIRTUAL_COPY, MACH_MSG_TYPE_MOVE_SEND, MACH_MSG_OOL_PORTS_DESCRIPTOR]);
        out.extend_from_slice(&cnt.to_le_bytes());
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    pub(super) fn dispatch_core_and_launchd_mig(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
        packet: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if let Some(xpc_res) = self.try_handle_xpc_pipe_dirhelper_lookup(caller, req_hdr, body) {
            return xpc_res;
        }
        let target = self.resolve_target_task(caller, req_hdr.msgh_remote_port);
        if let Some(mp_res) = self.try_dispatch_mach_port_space_mig(caller, &target, req_hdr, body, packet) {
            return mp_res;
        }

        match req_hdr.msgh_id {
            MIG_HOST_INFO | MIG_HOST_STATISTICS | MIG_HOST_STATISTICS64 => self.srv_m43_host_info_and_stats(req_hdr, body),
            MIG_HOST_PROCESSOR_INFO => self.srv_204_host_processor_info(caller, req_hdr, body),
            MIG_HOST_PROCESSORS => self.srv_407_host_processors(caller, req_hdr),
            MIG_HOST_PROCESSOR_SETS => self.srv_419_host_processor_sets(caller, req_hdr),
            MIG_PROCESSOR_SET_STATISTICS => self.srv_4000_processor_set_statistics(req_hdr, body),
            4004 | MIG_PROCESSOR_SET_TASKS | 4008 | MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR => {
                self.srv_4005_processor_set_tasks(caller, req_hdr, body)
            }
            MIG_PROCESSOR_SET_THREADS => self.srv_4006_processor_set_threads(caller, req_hdr),
            MIG_PROCESSOR_SET_INFO => self.srv_4009_processor_set_info(caller, req_hdr, body),
            MIG_HOST_KERNEL_VERSION => self.srv_201_host_kernel_version(req_hdr),
            MIG_HOST_PAGE_SIZE => self.srv_202_host_page_size(req_hdr),
            MIG_HOST_GET_CLOCK_SERVICE | MIG_HOST_GET_IO_MAIN | MIG_HOST_GET_CLOCK_CONTROL
            | MIG_HOST_PROCESSOR_SET_PRIV | MIG_PROCESSOR_SET_DEFAULT => caller
                .ipc
                .lock()
                .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .map(|pname| Self::encode_single_port_complex_reply(req_hdr, pname, None)),

            MIG_SEMAPHORE_CREATE => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let _ = r.skip_ndr();
                let _policy = r.read_u32().unwrap_or(0) as i32;
                let init_val = (r.read_u32().unwrap_or(0) as i32).max(0);
                let sem = rxnu_mach::MachSemaphore::new(init_val);
                caller
                    .ipc
                    .lock()
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Semaphore(sem)))
                    .map(|pname| Self::encode_single_port_complex_reply(req_hdr, pname, None))
            }

            MIG_HOST_GET_SPECIAL_PORT => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                r.skip_ndr()?;
                let _node = r.read_u32().unwrap_or(0);
                let which = r.read_u32().unwrap_or(0) as i32;
                if let Some(port) = self.host_special_ports.lock().get(&which).filter(|p| p.is_active()).cloned() {
                    let pn = caller.ipc.lock().insert_send_right(port)?;
                    return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
                }
                if which == 1 || which == 2 {
                    let pn = caller.ipc.lock().insert_send_right(IpcPort::new_kobject(KernelObject::Host))?;
                    return Ok(Self::encode_single_port_complex_reply(req_hdr, pn, None));
                }
                Ok(Self::encode_single_port_complex_reply(req_hdr, PortName::NULL, None))
            }

            413 => {
                if caller.uid != 0 {
                    return Err(KernReturn::NoAccess);
                }
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 28 {
                    let pd = MachPortDescriptorWire::decode(&body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16])?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let which = r.read_u32()? as i32;
                    let port_opt = if pd.name.raw() == 0 {
                        None
                    } else {
                        caller.ipc.lock().lookup_receive_or_send(pd.name).ok()
                    };
                    let mut g = self.host_special_ports.lock();
                    if let Some(p) = port_opt { g.insert(which, p); } else { g.remove(&which); }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }

            414..=416 => self.srv_host_exception_ports(caller, req_hdr, body),
            zone_memory_mig::MIG_HOST_KEXT_REQUEST => self.srv_425_kext_request(caller, req_hdr, body),

            MIG_TASK_GET_MACH_VOUCHER | MIG_TASK_SWAP_MACH_VOUCHER | MIG_THREAD_GET_SPECIAL_PORT
            | MIG_THREAD_GET_MACH_VOUCHER | MIG_THREAD_SWAP_MACH_VOUCHER => {
                Ok(Self::encode_single_port_complex_reply(req_hdr, PortName::NULL, None))
            }

            MIG_CLOCK_GET_TIME => self.srv_1000_clock_get_time(req_hdr),
            MIG_CLOCK_GET_ATTRIBUTES => self.srv_1001_clock_get_attributes(req_hdr),

            MIG_TASK_THREADS => {
                let th_port = IpcPort::new_kobject(KernelObject::Thread {
                    tid: ((target.pid as u64) << 16) | 1,
                    pid: target.pid,
                });
                Self::encode_ool_ports_reply(caller, req_hdr, &[Some(th_port)])
            }
            3403 => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 {
                    let desc_cnt = u32::from_le_bytes(body[MachMsgHeaderWire::SIZE..MachMsgHeaderWire::SIZE + 4].try_into().unwrap()) as usize;
                    if desc_cnt == 1 && body.len() >= MachMsgHeaderWire::SIZE + 20 && body[MachMsgHeaderWire::SIZE + 15] == MACH_MSG_OOL_PORTS_DESCRIPTOR {
                        let addr = u64::from_le_bytes(body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 12].try_into().unwrap());
                        let cnt = u32::from_le_bytes(body[MachMsgHeaderWire::SIZE + 16..MachMsgHeaderWire::SIZE + 20].try_into().unwrap()) as usize;
                        let take = cnt.min(16);
                        let mut vec_ports = Vec::with_capacity(take);
                        if addr != 0 && take > 0 {
                            if let Ok(raw) = caller.vm.lock().read_user_bytes(addr, take * 4) {
                                let ipc = caller.ipc.lock();
                                for ch in raw.chunks_exact(4) {
                                    let pn = PortName(u32::from_le_bytes([ch[0], ch[1], ch[2], ch[3]]));
                                    vec_ports.push(ipc.lookup_receive_or_send(pn).ok());
                                }
                            }
                        }
                        target.set_registered_ports(vec_ports);
                    } else {
                        let take = desc_cnt.min(16);
                        let mut vec_ports = Vec::with_capacity(take);
                        let mut ipc = caller.ipc.lock();
                        for idx in 0..take {
                            let off = MachMsgHeaderWire::SIZE + 4 + idx * 12;
                            if off + 12 > body.len() { break; }
                            if let Ok(pd) = MachPortDescriptorWire::decode(&body[off..off + 12]) {
                                if pd.name.raw() == 0 {
                                    vec_ports.push(None);
                                } else if let Ok(Some(ir)) = copyin_port_right(&mut ipc, pd.name, pd.disposition) {
                                    vec_ports.push(Some(ir.consume().0));
                                } else {
                                    vec_ports.push(ipc.lookup_receive_or_send(pd.name).ok());
                                }
                            } else {
                                vec_ports.push(None);
                            }
                        }
                        target.set_registered_ports(vec_ports);
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3404 => {
                let reg = target.get_registered_ports();
                let mut pnames = [PortName::NULL; 3];
                {
                    let mut ipc = caller.ipc.lock();
                    for (i, slot) in pnames.iter_mut().enumerate() {
                        if let Some(Some(p)) = reg.get(i) {
                            if p.is_active() {
                                *slot = ipc.insert_send_right(Arc::clone(p)).unwrap_or(PortName::NULL);
                            }
                        }
                    }
                }
                let mut out = Vec::with_capacity(64);
                MachMsgHeaderWire {
                    msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                    msgh_size: 0,
                    msgh_remote_port: req_hdr.msgh_local_port,
                    msgh_local_port: PortName::NULL,
                    msgh_voucher_port: 0,
                    msgh_id: req_hdr.msgh_id.wrapping_add(100),
                }
                .encode(&mut out);
                out.extend_from_slice(&3u32.to_le_bytes());
                for pn in pnames {
                    MachPortDescriptorWire { name: pn, disposition: MACH_MSG_TYPE_MOVE_SEND }.encode(&mut out);
                }
                finalize_mach_msg_size(&mut out);
                Ok(out)
            }
            3407 => {
                if target.pid > 1 { target.set_suspended(true); }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3408 | 3437 => {
                target.set_suspended(false);
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3436 | 3457 | 3458 => {
                if req_hdr.msgh_id == 3436 && target.pid > 1 { target.set_suspended(true); }
                let tok = caller
                    .ipc
                    .lock()
                    .insert_send_right(IpcPort::new_kobject(KernelObject::Task { pid: target.pid, uid: target.uid }))
                    .unwrap_or(PortName::NULL);
                let disp = if req_hdr.msgh_id == 3436 { MACH_MSG_TYPE_MOVE_SEND_ONCE } else { MACH_MSG_TYPE_MOVE_SEND };
                Ok(Self::encode_single_port_complex_reply_with_disp(req_hdr, tok, disp, None))
            }
            MIG_TASK_INFO | MIG_TASK_POLICY_GET => self.srv_3405_task_info(&target, caller, req_hdr, body),
            MIG_TASK_GET_SPECIAL_PORT => self.srv_3409_task_get_special_port_for(&target, caller, req_hdr, body),
            MIG_TASK_SET_SPECIAL_PORT => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 28 {
                    let pd = MachPortDescriptorWire::decode(&body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16])?;
                    let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 16);
                    r.skip_ndr()?;
                    let which = r.read_u32()? as i32;
                    let port_opt = if pd.name.raw() == 0 { None } else { caller.ipc.lock().lookup_receive_or_send(pd.name).ok() };
                    target.set_special_port(which, port_opt.clone());
                    if target.pid == 1 && which == TASK_BOOTSTRAP_PORT {
                        if let Some(p) = port_opt {
                            self.host_special_ports.lock().insert(TASK_BOOTSTRAP_PORT, p);
                        }
                    }
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3413..=3415 | 3613..=3615 => self.srv_task_or_thread_exception_ports(&target, caller, req_hdr, body),
            3460 | 3630 => {
                let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
                let mask = if r.skip_ndr().is_ok() { r.read_u32().unwrap_or(0xFFFF_FFFF) } else { 0xFFFF_FFFF };
                let entries = if req_hdr.msgh_id == 3460 && mask != 0 { target.get_exception_ports(mask) } else { Vec::new() };
                Ok(Self::encode_exception_ports_info_reply(req_hdr, &entries))
            }
            MIG_SEMAPHORE_DESTROY => {
                if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
                    let pname = PortName(u32::from_le_bytes([body[28], body[29], body[30], body[31]]));
                    if let Ok(port) = target.ipc.lock().lookup_receive_or_send(pname) {
                        if let KernelObject::Semaphore(ref sem) = *port.kobject() { sem.destroy(); }
                    }
                    let _ = target.ipc.lock().deallocate_port(pname);
                }
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            3435 => Ok(Self::encode_single_u32_reply(req_hdr, 0)),
            MIG_TASK_IS_SELF => Ok(Self::encode_single_u32_reply(req_hdr, u32::from(target.pid == caller.pid))),
            zone_memory_mig::MIG_MACH_MEMORY_INFO => self.srv_227_mach_memory_info(caller, req_hdr),
            3442 | 3450 => Err(KernReturn::NotSupported),
            voucher_mig::MIG_MACH_VOUCHER_DEBUG_INFO => voucher_mig::srv_5404_mach_voucher_debug_info(&target, req_hdr, body),
            MIG_TASK_DYLD_INFO_NOTIFY_REGISTER => self.srv_3456_dyld_notify_register(caller, req_hdr, body),
            47212..=47220 => self.srv_dirhelper_create_mig(caller, req_hdr, body),
            225 | MIG_HOST_REQUEST_NOTIFICATION | MIG_TASK_SET_INFO | MIG_TASK_POLICY_SET | 3423 | 3432
            | MIG_TASK_SET_MACH_VOUCHER | 3445 | 3447..=3449 | 3453
            | 3459 | 8000 | 8001 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_TASK_REGISTER_DYLD_IMAGE_INFOS => self.srv_3439_register_dyld_image_infos(&target, req_hdr, body),
            MIG_THREAD_GET_STATE | MIG_THREAD_INFO => self.srv_target_thread_info_or_state(caller, req_hdr, body),
            3604 => self.srv_3604_thread_set_state(caller, req_hdr, body),
            MIG_THREAD_POLICY_GET => self.srv_3618_thread_policy_get(caller, req_hdr, body),
            MIG_THREAD_POLICY => self.srv_3616_thread_policy(caller, req_hdr, body),
            MIG_THREAD_POLICY_SET => self.srv_3617_thread_policy_set(caller, req_hdr, body),
            MIG_THREAD_SET_POLICY => self.srv_3624_thread_set_policy(caller, req_hdr, body),
            MIG_THREAD_TERMINATE | MIG_THREAD_SUSPEND | MIG_THREAD_RESUME | MIG_THREAD_ABORT | MIG_THREAD_ABORT_SAFELY => {
                self.srv_thread_act_lifecycle(caller, req_hdr)
            }
            3609 | MIG_THREAD_SET_SPECIAL_PORT | MIG_THREAD_SET_MACH_VOUCHER => {
                Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
            }
            MIG_MACH_VM_ALLOCATE => self.srv_4800_mach_vm_allocate(&target, req_hdr, body),
            MIG_MACH_VM_DEALLOCATE => self.srv_4801_mach_vm_deallocate(&target, req_hdr, body),
            MIG_MACH_VM_PROTECT => self.srv_4802_mach_vm_protect(&target, req_hdr, body),
            4804 => self.srv_4804_mach_vm_read(&target, caller, req_hdr, body),
            4807 => self.srv_4807_mach_vm_copy(&target, req_hdr, body),
            4808 => self.srv_4808_mach_vm_read_overwrite(&target, caller, req_hdr, body),
            4803 | 4809 | 4810 | 4812 => Ok(encode_mig_error_reply(req_hdr, KernReturn::Success)),
            MIG_MACH_VM_MAP => self.srv_4811_mach_vm_map(&target, caller, req_hdr, body),
            4813 | 4821 => self.srv_4813_mach_vm_remap(&target, caller, req_hdr, body),
            4814 => self.srv_4814_mach_vm_page_query(&target, req_hdr, body),
            MIG_MACH_VM_REGION_RECURSE => self.srv_4815_mach_vm_region_recurse(&target, req_hdr, body),
            MIG_MACH_VM_REGION => self.srv_4816_mach_vm_region(&target, req_hdr, body),
            203 | 215 | 4817 => self.srv_4817_mach_make_memory_entry(&target, caller, req_hdr, body),
            MIG_MACH_VM_PURGABLE_CONTROL => Ok(Self::encode_single_u32_reply(req_hdr, 0)),
            4820 => self.srv_4820_mach_vm_page_range_query(&target, caller, req_hdr, body),
            4822..=4825 => Err(KernReturn::NotSupported),
            4900 => self.srv_4900_memory_entry_purgable_control(caller, req_hdr, body),
            4901 => self.srv_4901_memory_entry_access_tracking(caller, req_hdr, body),
            4902 => self.srv_4902_memory_entry_ownership(caller, req_hdr, body),
            4903 => self.srv_4903_memory_entry_get_page_counts(caller, req_hdr, body),
            MIG_BOOTSTRAP_REGISTER => self.srv_404_bootstrap_register(caller, req_hdr, body),
            MIG_BOOTSTRAP_LOOK_UP | MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP => {
                self.srv_bootstrap_look_up_with_fallback(caller, req_hdr, body)
            }
            _ => Err(KernReturn::MigBadId),
        }
    }
}
