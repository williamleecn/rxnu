//! Darwin `MIG 3436` (`task_suspend2`), `MIG 3437` (`task_resume2`), and `MIG 3403`/`3404`
//! (`mach_ports_register` / `mach_ports_lookup`) handlers with RAII `TaskSuspensionTokenKObj`
//! send-once lifecycle (`XNU task_suspension_notify` auto-resume parity).

use super::*;
use alloc::collections::BTreeMap;
use core::any::Any;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::KObjectOps;

const SUSPEND_TOKEN_SHARDS: usize = 16;
const MAX_TRACKED_SUSPEND_TOKENS_PER_SHARD: usize = 16;

struct SuspendTokenEntry {
    caller_pid: u32,
    port_name: PortName,
    target_pid: u32,
    resumed: Arc<AtomicBool>,
    target: Weak<MachTaskContext>,
}

#[repr(align(64))]
struct SuspendTokenShard(IrqRwLock<BTreeMap<u64, SuspendTokenEntry>>);

impl SuspendTokenShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

static ACTIVE_SUSPEND_TOKEN_COUNT: AtomicUsize = AtomicUsize::new(0);
static SUSPEND_TOKENS: [SuspendTokenShard; SUSPEND_TOKEN_SHARDS] = [
    SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(),
    SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(),
    SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(),
    SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(), SuspendTokenShard::new(),
];

#[inline]
fn suspend_token_shard_idx(port_kuid: u64) -> usize {
    let h = port_kuid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    ((h ^ (h >> 32)) as usize) & (SUSPEND_TOKEN_SHARDS - 1)
}

fn prune_resumed_in_shard(map: &mut BTreeMap<u64, SuspendTokenEntry>) {
    let before = map.len();
    map.retain(|_, e| !e.resumed.load(Ordering::Acquire));
    let removed = before - map.len();
    if removed > 0 {
        ACTIVE_SUSPEND_TOKEN_COUNT.fetch_sub(removed, Ordering::AcqRel);
    }
}

/// Kernel object backing a Darwin `task_suspension_token_t` (`IKOT_TASK_RESUME` send-once right).
/// Resumes `target` when consumed by `MIG 3437` (`task_resume2`) or when the last send-once
/// holder deallocates the port right (`Trap -18` / `MIG 3205`) or exits (`IpcSpace::Drop`).
pub(super) struct TaskSuspensionTokenKObj {
    target: Weak<MachTaskContext>,
    target_pid: u32,
    resumed: Arc<AtomicBool>,
}

impl TaskSuspensionTokenKObj {
    pub(super) fn resume_now(&self) -> bool {
        if self.resumed.swap(true, Ordering::AcqRel) {
            return false;
        }
        if self.target_pid > 1 && !has_active_token_for_pid(self.target_pid) {
            if let Some(t) = self.target.upgrade() {
                t.set_suspended(false);
            }
        }
        true
    }
}

impl KObjectOps for TaskSuspensionTokenKObj {
    fn type_name(&self) -> &'static str {
        "TaskSuspensionToken"
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn on_no_senders(&self) {
        let _ = self.resume_now();
    }
}

impl Drop for TaskSuspensionTokenKObj {
    fn drop(&mut self) {
        let _ = self.resume_now();
    }
}

fn has_active_token_for_pid(pid: u32) -> bool {
    if ACTIVE_SUSPEND_TOKEN_COUNT.load(Ordering::Acquire) == 0 {
        return false;
    }
    for shard in &SUSPEND_TOKENS {
        if shard
            .0
            .read()
            .values()
            .any(|e| e.target_pid == pid && !e.resumed.load(Ordering::Acquire))
        {
            return true;
        }
    }
    false
}

pub(super) fn mark_all_tokens_resumed_for_pid(pid: u32) {
    if ACTIVE_SUSPEND_TOKEN_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    for shard in &SUSPEND_TOKENS {
        let has_pid = shard.0.read().values().any(|e| e.target_pid == pid);
        if !has_pid {
            continue;
        }
        let mut g = shard.0.write();
        for e in g.values() {
            if e.target_pid == pid {
                e.resumed.store(true, Ordering::Release);
            }
        }
        prune_resumed_in_shard(&mut g);
    }
}

fn take_tracked_token_by_caller_port(
    caller_pid: u32,
    pname: PortName,
) -> Option<(u32, Arc<AtomicBool>, Weak<MachTaskContext>)> {
    if ACTIVE_SUSPEND_TOKEN_COUNT.load(Ordering::Acquire) == 0 {
        return None;
    }
    for shard in &SUSPEND_TOKENS {
        let found_kuid = shard
            .0
            .read()
            .iter()
            .find(|(_, e)| {
                e.caller_pid == caller_pid
                    && e.port_name == pname
                    && !e.resumed.load(Ordering::Acquire)
            })
            .map(|(&kuid, _)| kuid);
        if let Some(kuid) = found_kuid {
            let mut g = shard.0.write();
            let removed = g.remove(&kuid);
            if removed.is_some() {
                ACTIVE_SUSPEND_TOKEN_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
            prune_resumed_in_shard(&mut g);
            if let Some(entry) = removed {
                return Some((entry.target_pid, entry.resumed, entry.target));
            }
        }
    }
    None
}

fn remove_tracked_token_by_kuid(port_kuid: u64) {
    if ACTIVE_SUSPEND_TOKEN_COUNT.load(Ordering::Acquire) == 0 {
        return;
    }
    let shard = &SUSPEND_TOKENS[suspend_token_shard_idx(port_kuid)];
    if !shard.0.read().contains_key(&port_kuid) {
        return;
    }
    let mut g = shard.0.write();
    if g.remove(&port_kuid).is_some() {
        ACTIVE_SUSPEND_TOKEN_COUNT.fetch_sub(1, Ordering::AcqRel);
    }
    prune_resumed_in_shard(&mut g);
}

impl IokitMigServer {
    pub(crate) fn resolve_suspension_token_target(
        &self,
        port: &IpcPort,
    ) -> Option<Arc<MachTaskContext>> {
        let KernelObject::IoMemoryEntry(ref ko) = *port.kobject() else {
            return None;
        };
        let tok = ko.as_any().downcast_ref::<TaskSuspensionTokenKObj>()?;
        tok.target
            .upgrade()
            .or_else(|| self.lookup_task_by_pid(tok.target_pid))
    }

    /// `MIG 3436` (`task_suspend2(target_task, out suspend_token)`):
    /// Suspends `target` (preserving PID 1 `/sbin/launchd` immunity), mints a send-once
    /// `TaskSuspensionTokenKObj` port right in `caller.ipc`, and encodes the 40-byte (`0x28`)
    /// `MACH_MSG_TYPE_MOVE_SEND_ONCE` complex reply expected by `libsystem_kernel.dylib`.
    pub(super) fn srv_3436_task_suspend2(
        &self,
        target: &Arc<MachTaskContext>,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
    ) -> Vec<u8> {
        if target.pid > 1 {
            target.set_suspended(true);
        }
        let resumed_flag = Arc::new(AtomicBool::new(target.pid <= 1));
        let tok_obj = Arc::new(TaskSuspensionTokenKObj {
            target: Arc::downgrade(target),
            target_pid: target.pid,
            resumed: Arc::clone(&resumed_flag),
        });
        let port = IpcPort::new_kobject(KernelObject::IoMemoryEntry(tok_obj));
        let port_kuid = port.kuid();
        let tok_name = caller.ipc.lock().adopt_inflight_send_once(port);
        if target.pid > 1 {
            let mut g = SUSPEND_TOKENS[suspend_token_shard_idx(port_kuid)].0.write();
            prune_resumed_in_shard(&mut g);
            if g.len() >= MAX_TRACKED_SUSPEND_TOKENS_PER_SHARD && g.pop_first().is_some() {
                ACTIVE_SUSPEND_TOKEN_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
            if g.insert(
                port_kuid,
                SuspendTokenEntry {
                    caller_pid: caller.pid,
                    port_name: tok_name,
                    target_pid: target.pid,
                    resumed: resumed_flag,
                    target: Arc::downgrade(target),
                },
            )
            .is_none()
            {
                ACTIVE_SUSPEND_TOKEN_COUNT.fetch_add(1, Ordering::Release);
            }
        }
        Self::encode_single_port_complex_reply_with_disp(
            req_hdr,
            tok_name,
            MACH_MSG_TYPE_MOVE_SEND_ONCE,
            None,
        )
    }

    /// `MIG 3437` (`task_resume2(suspend_token)`):
    /// Resolves `suspend_token` (passed via `msgh_remote_port` per `task.defs`, or via complex
    /// port descriptor / inline `PortName`), resumes the suspended target task once no active
    /// suspension tokens remain, consumes the send-once token right, and returns the 36-byte
    /// (`0x24`) `mig_reply_error_t` (`KERN_SUCCESS = 0`) reply verified by `_task_resume2`.
    pub(super) fn srv_3437_task_resume2(
        &self,
        caller: &Arc<MachTaskContext>,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let cand = if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 16 {
            let pd = MachPortDescriptorWire::decode(
                &body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 16],
            )?;
            if pd.name != PortName::NULL {
                pd.name
            } else {
                req_hdr.msgh_remote_port
            }
        } else if !req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 12 {
            let raw = u32::from_le_bytes([body[32], body[33], body[34], body[35]]);
            if raw != 0 {
                PortName(raw)
            } else {
                req_hdr.msgh_remote_port
            }
        } else {
            req_hdr.msgh_remote_port
        };

        if cand == PortName::NULL || cand == PortName::DEAD {
            return Err(KernReturn::InvalidArgument);
        }

        let port_opt = caller.ipc.lock().lookup_receive_or_send(cand).ok();
        if let Some(port) = port_opt {
            if let KernelObject::IoMemoryEntry(ref ko) = *port.kobject() {
                if let Some(tok) = ko.as_any().downcast_ref::<TaskSuspensionTokenKObj>() {
                    let tpid = tok.target_pid;
                    remove_tracked_token_by_kuid(port.kuid());
                    let did_transition = tok.resume_now();
                    if did_transition && tpid > 1 && !has_active_token_for_pid(tpid) {
                        if let Some(live_t) = self.lookup_task_by_pid(tpid) {
                            live_t.set_suspended(false);
                        }
                    }
                    drop(port);
                    let _ = caller.ipc.lock().deallocate_port(cand);
                    return Ok(encode_mig_error_reply(req_hdr, KernReturn::Success));
                }
            }
            if let KernelObject::Task { pid, .. } | KernelObject::Thread { pid, .. } =
                *port.kobject()
            {
                drop(port);
                let task_arc = if pid == caller.pid {
                    Arc::clone(caller)
                } else {
                    self.lookup_task_by_pid(pid)
                        .ok_or(KernReturn::InvalidArgument)?
                };
                mark_all_tokens_resumed_for_pid(pid);
                task_arc.set_suspended(false);
                if (req_hdr.msgh_bits & 0x1F) == u32::from(MACH_MSG_TYPE_MOVE_SEND_ONCE) {
                    let _ = caller.ipc.lock().deallocate_port(cand);
                }
                return Ok(encode_mig_error_reply(req_hdr, KernReturn::Success));
            }
            return Err(KernReturn::InvalidArgument);
        }

        if let Some((tpid, resumed_flag, weak_target)) =
            take_tracked_token_by_caller_port(caller.pid, cand)
        {
            let was_resumed = resumed_flag.swap(true, Ordering::AcqRel);
            if !was_resumed && tpid > 1 && !has_active_token_for_pid(tpid) {
                if let Some(t) = weak_target
                    .upgrade()
                    .or_else(|| self.lookup_task_by_pid(tpid))
                {
                    t.set_suspended(false);
                }
            }
            return Ok(encode_mig_error_reply(req_hdr, KernReturn::Success));
        }

        Err(KernReturn::InvalidArgument)
    }

    pub(super) fn srv_3403_mach_ports_register(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if req_hdr.is_complex() && body.len() >= MachMsgHeaderWire::SIZE + 4 {
            let desc_cnt = u32::from_le_bytes(
                body[MachMsgHeaderWire::SIZE..MachMsgHeaderWire::SIZE + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            if desc_cnt == 1
                && body.len() >= MachMsgHeaderWire::SIZE + 20
                && body[MachMsgHeaderWire::SIZE + 15] == MACH_MSG_OOL_PORTS_DESCRIPTOR
            {
                let addr = u64::from_le_bytes(
                    body[MachMsgHeaderWire::SIZE + 4..MachMsgHeaderWire::SIZE + 12]
                        .try_into()
                        .unwrap(),
                );
                let cnt = u32::from_le_bytes(
                    body[MachMsgHeaderWire::SIZE + 16..MachMsgHeaderWire::SIZE + 20]
                        .try_into()
                        .unwrap(),
                ) as usize;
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
                    if off + 12 > body.len() {
                        break;
                    }
                    if let Ok(pd) = MachPortDescriptorWire::decode(&body[off..off + 12]) {
                        if pd.name.raw() == 0 {
                            vec_ports.push(None);
                        } else if let Ok(Some(ir)) =
                            copyin_port_right(&mut ipc, pd.name, pd.disposition)
                        {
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

    pub(super) fn srv_3404_mach_ports_lookup(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
    ) -> Result<Vec<u8>, KernReturn> {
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
            MachPortDescriptorWire {
                name: pn,
                disposition: MACH_MSG_TYPE_MOVE_SEND,
            }
            .encode(&mut out);
        }
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
