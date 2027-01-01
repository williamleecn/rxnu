//! Target-Thread x86_64 Ring-3 Register State (`MIG 3603`/`3604`/`3612`) & `dyld` Notification
//! Port Keepalive Ring (`MIG 3456`) for `IokitMigServer`.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;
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

const X86_THREAD_STATE_COMPAT: u32 = 1;
const X86_THREAD_STATE64: u32 = 4;
const X86_THREAD_STATE: u32 = 7;
const X86_THREAD_STATE64_COUNT: usize = 42;
const X86_THREAD_STATE_COUNT: usize = 44;
const USER_CANONICAL_TOP: u64 = 0x0000_7FFF_FFFF_F000;
const DYLD_NOTIFY_RING_CAP: usize = 16;
const SAVED_REGS_SHARDS: usize = 16;
const MAX_SAVED_REGS_PER_SHARD: usize = 64;

type LiveThreadRegsHookFn = fn(u32, u64) -> Option<(u64, u64, u64)>;

#[repr(align(64))]
struct SavedRegsShard(IrqRwLock<BTreeMap<(u32, u64), (u64, u64, u64)>>);

impl SavedRegsShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct DyldNotifyShard(IrqRwLock<Option<InFlightPortRight>>);

impl DyldNotifyShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(None))
    }
}

static DYLD_NOTIFY_CURSOR: AtomicUsize = AtomicUsize::new(0);
static DYLD_NOTIFY_ACTIVE_COUNT: AtomicUsize = AtomicUsize::new(0);
static DYLD_NOTIFY_KEEPALIVE_SHARDS: [DyldNotifyShard; DYLD_NOTIFY_RING_CAP] = [
    DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(),
    DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(),
    DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(),
    DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(), DyldNotifyShard::new(),
];
static LIVE_THREAD_REGS_HOOK_PRESENT: AtomicBool = AtomicBool::new(false);
static LIVE_THREAD_REGS_HOOK: IrqRwLock<Option<LiveThreadRegsHookFn>> = IrqRwLock::new(None);
static SAVED_REGS_COUNT: AtomicUsize = AtomicUsize::new(0);
static SAVED_LIVE_THREAD_REGS: [SavedRegsShard; SAVED_REGS_SHARDS] = [
    SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(),
    SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(),
    SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(),
    SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(), SavedRegsShard::new(),
];

#[inline]
fn saved_regs_shard_idx(pid: u32, tid: u64) -> usize {
    let h = (pid as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ tid.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    ((h ^ (h >> 32)) as usize) & (SAVED_REGS_SHARDS - 1)
}

#[inline]
fn load_live_thread_regs_hook() -> Option<LiveThreadRegsHookFn> {
    if !LIVE_THREAD_REGS_HOOK_PRESENT.load(Ordering::Acquire) {
        return None;
    }
    *LIVE_THREAD_REGS_HOOK.read()
}

fn retain_dyld_notify_right(right: InFlightPortRight) {
    if DYLD_NOTIFY_ACTIVE_COUNT.load(Ordering::Acquire) < DYLD_NOTIFY_RING_CAP {
        let start = DYLD_NOTIFY_CURSOR.load(Ordering::Relaxed) & (DYLD_NOTIFY_RING_CAP - 1);
        for offset in 0..DYLD_NOTIFY_RING_CAP {
            let idx = (start + offset) & (DYLD_NOTIFY_RING_CAP - 1);
            if DYLD_NOTIFY_KEEPALIVE_SHARDS[idx].0.read().is_none() {
                let mut slot = DYLD_NOTIFY_KEEPALIVE_SHARDS[idx].0.write();
                if slot.is_none() {
                    *slot = Some(right);
                    DYLD_NOTIFY_ACTIVE_COUNT.fetch_add(1, Ordering::Release);
                    DYLD_NOTIFY_CURSOR.store((idx + 1) & (DYLD_NOTIFY_RING_CAP - 1), Ordering::Relaxed);
                    return;
                }
            }
        }
    }
    let idx = DYLD_NOTIFY_CURSOR.fetch_add(1, Ordering::AcqRel) & (DYLD_NOTIFY_RING_CAP - 1);
    let mut slot = DYLD_NOTIFY_KEEPALIVE_SHARDS[idx].0.write();
    if slot.replace(right).is_none() {
        DYLD_NOTIFY_ACTIVE_COUNT.fetch_add(1, Ordering::Release);
    }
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
    if let Some(hook) = load_live_thread_regs_hook() {
        if let Some((rip, rsp, rbp)) = hook(task.pid, tid) {
            if is_valid_live_user_rip_rsp(rip, rsp) {
                return (rip, rsp, rbp);
            }
        }
    }
    if SAVED_REGS_COUNT.load(Ordering::Acquire) > 0 {
        let idx = saved_regs_shard_idx(task.pid, tid);
        if let Some(&(rip, rsp, rbp)) = SAVED_LIVE_THREAD_REGS[idx]
            .0
            .read()
            .get(&(task.pid, tid))
            .filter(|&&(rip, rsp, _)| is_valid_live_user_rip_rsp(rip, rsp))
        {
            return (rip, rsp, rbp);
        }
        for shard in &SAVED_LIVE_THREAD_REGS {
            let g = shard.0.read();
            if let Some((_, &(rip, rsp, rbp))) = g
                .range((task.pid, 0)..=(task.pid, u64::MAX))
                .find(|&(_, &(rip, rsp, _))| is_valid_live_user_rip_rsp(rip, rsp))
            {
                return (rip, rsp, rbp);
            }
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
        *LIVE_THREAD_REGS_HOOK.write() = Some(hook);
        LIVE_THREAD_REGS_HOOK_PRESENT.store(true, Ordering::Release);
    }

    /// Records or updates a thread's saved live Ring-3 `(rip, rsp, rbp)` for `MIG 3603` (`thread_get_state`).
    pub fn record_live_thread_rip_rsp_rbp(pid: u32, tid: u64, rip: u64, rsp: u64, rbp: u64) {
        if !is_valid_live_user_rip_rsp(rip, rsp) {
            return;
        }
        let idx = saved_regs_shard_idx(pid, tid);
        let mut g = SAVED_LIVE_THREAD_REGS[idx].0.write();
        if let Some(slot) = g.get_mut(&(pid, tid)) {
            *slot = (rip, rsp, rbp);
            return;
        }
        if g.len() >= MAX_SAVED_REGS_PER_SHARD && g.pop_first().is_some() {
            SAVED_REGS_COUNT.fetch_sub(1, Ordering::AcqRel);
        }
        if g.insert((pid, tid), (rip, rsp, rbp)).is_none() {
            SAVED_REGS_COUNT.fetch_add(1, Ordering::Release);
        }
    }

    /// Evicts saved live Ring-3 thread registers when `pid` exits.
    pub fn clear_live_thread_rip_rsp_rbp_for_pid(pid: u32) {
        if SAVED_REGS_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        for shard in &SAVED_LIVE_THREAD_REGS {
            let has_pid = shard
                .0
                .read()
                .range((pid, 0)..=(pid, u64::MAX))
                .next()
                .is_some();
            if !has_pid {
                continue;
            }
            let mut g = shard.0.write();
            let before = g.len();
            g.retain(|&(p, _), _| p != pid);
            let removed = before - g.len();
            if removed > 0 {
                SAVED_REGS_COUNT.fetch_sub(removed, Ordering::AcqRel);
            }
        }
    }

    /// Returns whether a live Ring-3 register snapshot exists for `(pid, tid)` (0-lock when empty).
    #[inline]
    pub fn has_live_thread_rip_rsp_rbp(pid: u32, tid: u64) -> bool {
        if SAVED_REGS_COUNT.load(Ordering::Acquire) == 0 {
            return false;
        }
        let idx = saved_regs_shard_idx(pid, tid);
        SAVED_LIVE_THREAD_REGS[idx].0.read().contains_key(&(pid, tid))
    }

    /// Returns the number of active entries in the 16-shard `SAVED_LIVE_THREAD_REGS` table.
    #[inline]
    pub fn live_thread_regs_count() -> usize {
        SAVED_REGS_COUNT.load(Ordering::Acquire)
    }

    /// Returns whether the optional live thread register hook is registered (0-lock).
    #[inline]
    pub fn live_thread_regs_hook_present() -> bool {
        LIVE_THREAD_REGS_HOOK_PRESENT.load(Ordering::Acquire)
    }

    /// Returns the number of retained `dyld` notification send rights in the 16-shard keepalive table.
    #[inline]
    pub fn dyld_notify_keepalive_count() -> usize {
        DYLD_NOTIFY_ACTIVE_COUNT.load(Ordering::Acquire)
    }

    /// Evicts all retained `dyld` notification send rights (0-lock when already empty).
    pub fn clear_dyld_notify_keepalive_ring() {
        if DYLD_NOTIFY_ACTIVE_COUNT.load(Ordering::Acquire) == 0 {
            return;
        }
        for shard in &DYLD_NOTIFY_KEEPALIVE_SHARDS {
            if shard.0.read().is_none() {
                continue;
            }
            if shard.0.write().take().is_some() {
                DYLD_NOTIFY_ACTIVE_COUNT.fetch_sub(1, Ordering::AcqRel);
            }
        }
    }

    /// Returns the memory addresses of all 16 `SAVED_LIVE_THREAD_REGS` 64B-aligned shards.
    pub fn live_thread_regs_shard_addrs() -> [usize; SAVED_REGS_SHARDS] {
        core::array::from_fn(|i| &SAVED_LIVE_THREAD_REGS[i] as *const SavedRegsShard as usize)
    }

    /// Returns the memory addresses of all 16 `DYLD_NOTIFY_KEEPALIVE_SHARDS` 64B-aligned shards.
    pub fn dyld_notify_shard_addrs() -> [usize; DYLD_NOTIFY_RING_CAP] {
        core::array::from_fn(|i| &DYLD_NOTIFY_KEEPALIVE_SHARDS[i] as *const DyldNotifyShard as usize)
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
        if let Some(st) = crate::thread_debug_hooks::decode_state64_from_mig_body(body) {
            let _ = crate::thread_debug_hooks::apply_live_full_thread_state(th_task.pid, tid, &st);
            Self::record_live_thread_rip_rsp_rbp(th_task.pid, tid, st.rip, st.rsp, st.rbp);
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
            let full_opt = crate::thread_debug_hooks::query_live_full_thread_state(th_task.pid, tid);
            if flavor == X86_THREAD_STATE64 && cnt >= X86_THREAD_STATE64_COUNT {
                words.truncate(X86_THREAD_STATE64_COUNT);
                if let Some(st) = full_opt {
                    words.copy_from_slice(&st.to_words42());
                } else {
                    let (rip, rsp, rbp) = resolve_target_thread_rip_rsp_rbp(&th_task, tid);
                    fill_x86_thread_state64_words(&mut words, rip, rsp, rbp);
                }
            } else if (flavor == X86_THREAD_STATE || flavor == X86_THREAD_STATE_COMPAT)
                && cnt >= X86_THREAD_STATE_COUNT
            {
                words.truncate(X86_THREAD_STATE_COUNT);
                (words[0], words[1]) = (X86_THREAD_STATE64, X86_THREAD_STATE64_COUNT as u32);
                if let Some(st) = full_opt {
                    words[2..X86_THREAD_STATE_COUNT].copy_from_slice(&st.to_words42());
                } else {
                    let (rip, rsp, rbp) = resolve_target_thread_rip_rsp_rbp(&th_task, tid);
                    fill_x86_thread_state64_words(
                        &mut words[2..X86_THREAD_STATE_COUNT],
                        rip,
                        rsp,
                        rbp,
                    );
                }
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
            10 if cnt >= 5 => {
                // THREAD_SCHED_TIMESHARE_INFO: max_pri, base_pri, cur_pri, depressed, depress_pri
                words[..5].copy_from_slice(&[63, 31, 31, 0, 0]);
                words.truncate(5);
            }
            11 if cnt >= 5 => {
                // THREAD_SCHED_RR_INFO: max_pri, base_pri, quantum, depressed, depress_pri
                words[..5].copy_from_slice(&[63, 31, 10, 0, 0]);
                words.truncate(5);
            }
            12 if cnt >= 3 => {
                // THREAD_SCHED_FIFO_INFO: max_pri, base_pri, depressed
                words[..3].copy_from_slice(&[63, 31, 0]);
                words.truncate(3);
            }
            _ => {}
        }
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words))
    }
}
