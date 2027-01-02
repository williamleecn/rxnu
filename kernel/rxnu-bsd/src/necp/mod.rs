#![forbid(unsafe_code)]

//! Stage M71 (`v13.1.0`) — Darwin `necp` (`xnu/bsd/net/necp.h`) Network Extension Control Policy
//! Engine (`#460 necp_match_policy`, `#501 necp_open`, `#502 necp_client_action`,
//! `#522 necp_session_open`, `#523 necp_session_action`) & Lock-Shared SMP Socket Route Evaluator.
//!
//! Wave 8 Track 5: 16-shard 64B-cache-aligned `IrqRwLock` client/session/pid-fd tables +
//! `IrqRwLock` policy table with `AtomicUsize` zero-policy O(1) lock-free fast path.

mod actions;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::necp_consts::*;
pub use crate::necp_consts::{
    NecpAggregateResult, NecpKernelPolicy, NecpMatchQuery, NecpPolicyCondition,
};
use crate::proc::BsdProcess;

pub const NECP_SHARD_COUNT: usize = 16;
pub const NECP_SHARD_MASK: usize = NECP_SHARD_COUNT - 1;

#[inline]
pub fn necp_handle_shard_index(handle_id: u64) -> usize {
    (handle_id.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60) as usize & NECP_SHARD_MASK
}

#[inline]
pub fn necp_pid_fd_shard_index(pid: u32, fd: i32) -> usize {
    let key = ((pid as u64) << 32) | (fd as u32 as u64);
    (key.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 60) as usize & NECP_SHARD_MASK
}

#[derive(Debug, Clone)]
struct NecpClientRecord {
    client_id: [u8; NECP_UUID_BYTES],
    raw_parameters: Vec<u8>,
    query: NecpMatchQuery,
    cached_result: NecpAggregateResult,
    result_dirty: bool,
    flows: BTreeSet<[u8; NECP_UUID_BYTES]>,
    rx_packets: u64,
    rx_bytes: u64,
    tx_packets: u64,
    tx_bytes: u64,
}

#[derive(Debug, Clone)]
struct NecpClientFdState {
    owner_pid: u32,
    flags: u32,
    clients: BTreeMap<[u8; NECP_UUID_BYTES], NecpClientRecord>,
}

#[derive(Debug, Clone)]
struct NecpSessionFdState {
    session_id: u64,
    owner_pid: u32,
    priority: u32,
    locked_to_pid: Option<u32>,
    staged_policies: BTreeMap<u32, NecpKernelPolicy>,
}

#[repr(align(64))]
pub struct NecpClientShard {
    handles: IrqRwLock<BTreeMap<u64, NecpClientFdState>>,
}

impl NecpClientShard {
    const fn new() -> Self {
        Self { handles: IrqRwLock::new(BTreeMap::new()) }
    }
}

#[repr(align(64))]
pub struct NecpSessionShard {
    handles: IrqRwLock<BTreeMap<u64, NecpSessionFdState>>,
}

impl NecpSessionShard {
    const fn new() -> Self {
        Self { handles: IrqRwLock::new(BTreeMap::new()) }
    }
}

#[repr(align(64))]
pub struct NecpPidFdShard {
    handles: IrqRwLock<BTreeMap<(u32, i32), u64>>,
}

impl NecpPidFdShard {
    const fn new() -> Self {
        Self { handles: IrqRwLock::new(BTreeMap::new()) }
    }
}

pub const fn necp_client_shard_align() -> usize {
    core::mem::align_of::<NecpClientShard>()
}

pub const fn necp_session_shard_align() -> usize {
    core::mem::align_of::<NecpSessionShard>()
}

pub const fn necp_pid_fd_shard_align() -> usize {
    core::mem::align_of::<NecpPidFdShard>()
}

/// Darwin `necp` Network Extension Control Policy Engine (`xnu/bsd/net/necp.c`).
pub struct NecpSubsystem {
    next_handle_id: AtomicU64,
    next_policy_id: AtomicU32,
    next_uuid_seq: AtomicU64,
    policy_count: AtomicUsize,
    kernel_policies: IrqRwLock<BTreeMap<u32, NecpKernelPolicy>>,
    client_shards: [NecpClientShard; NECP_SHARD_COUNT],
    session_shards: [NecpSessionShard; NECP_SHARD_COUNT],
    pid_fd_shards: [NecpPidFdShard; NECP_SHARD_COUNT],
    policy_evals: AtomicU64,
    rw_fast_matches: AtomicU64,
    pass_matches: AtomicU64,
    drop_matches: AtomicU64,
    en1_scoped_matches: AtomicU64,
    applied_policies: AtomicU64,
    clients_registered: AtomicU64,
    active_flows: AtomicU64,
}

impl Default for NecpSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl NecpSubsystem {
    pub fn new() -> Self {
        Self {
            next_handle_id: AtomicU64::new(1),
            next_policy_id: AtomicU32::new(1),
            next_uuid_seq: AtomicU64::new(1),
            policy_count: AtomicUsize::new(0),
            kernel_policies: IrqRwLock::new(BTreeMap::new()),
            client_shards: [const { NecpClientShard::new() }; NECP_SHARD_COUNT],
            session_shards: [const { NecpSessionShard::new() }; NECP_SHARD_COUNT],
            pid_fd_shards: [const { NecpPidFdShard::new() }; NECP_SHARD_COUNT],
            policy_evals: AtomicU64::new(0),
            rw_fast_matches: AtomicU64::new(0),
            pass_matches: AtomicU64::new(0),
            drop_matches: AtomicU64::new(0),
            en1_scoped_matches: AtomicU64::new(0),
            applied_policies: AtomicU64::new(0),
            clients_registered: AtomicU64::new(0),
            active_flows: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn zero_policy_fast_path_active(&self) -> bool {
        self.policy_count.load(Ordering::Acquire) == 0
    }

    #[inline]
    fn client_shard(&self, handle_id: u64) -> &NecpClientShard {
        &self.client_shards[necp_handle_shard_index(handle_id)]
    }

    #[inline]
    fn session_shard(&self, handle_id: u64) -> &NecpSessionShard {
        &self.session_shards[necp_handle_shard_index(handle_id)]
    }

    #[inline]
    fn pid_fd_shard(&self, pid: u32, fd: i32) -> &NecpPidFdShard {
        &self.pid_fd_shards[necp_pid_fd_shard_index(pid, fd)]
    }

    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task.vm.lock().read_user_bytes(uptr, len).map_err(Errno::from_kern_return)
    }

    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task.vm.lock().write_user_bytes(uptr, data).map_err(Errno::from_kern_return)
    }

    fn read_uuid(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<[u8; NECP_UUID_BYTES]> {
        if uptr == 0 || len != NECP_UUID_BYTES {
            return Err(Errno::Einval);
        }
        let b = Self::read_user(proc, uptr, NECP_UUID_BYTES)?;
        let mut uuid = [0u8; NECP_UUID_BYTES];
        uuid.copy_from_slice(&b);
        Ok(uuid)
    }

    fn mint_uuid(&self, handle_id: u64, pid: u32) -> [u8; NECP_UUID_BYTES] {
        let seq = self.next_uuid_seq.fetch_add(1, Ordering::Relaxed);
        let mut uuid = [0u8; NECP_UUID_BYTES];
        uuid[0..4].copy_from_slice(&pid.to_be_bytes());
        uuid[4..8].copy_from_slice(&(handle_id as u32).to_be_bytes());
        uuid[8..16].copy_from_slice(&seq.to_be_bytes());
        uuid[6] = (uuid[6] & 0x0F) | 0x40;
        uuid[8] = (uuid[8] & 0x3F) | 0x80;
        uuid
    }

    fn subtract_flows(&self, count: u64) {
        if count == 0 {
            return;
        }
        let mut cur = self.active_flows.load(Ordering::Relaxed);
        while let Err(actual) = self.active_flows.compare_exchange_weak(
            cur,
            cur.saturating_sub(count),
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            cur = actual;
        }
    }

    pub fn allocate_handle(&self, pid: u32, is_session: bool, flags: u32) -> u64 {
        let hid = self.next_handle_id.fetch_add(1, Ordering::Relaxed);
        if is_session {
            self.session_shard(hid).handles.write().insert(
                hid,
                NecpSessionFdState {
                    session_id: hid,
                    owner_pid: pid,
                    priority: NECP_SESSION_PRIORITY_DEFAULT,
                    locked_to_pid: None,
                    staged_policies: BTreeMap::new(),
                },
            );
        } else {
            self.client_shard(hid).handles.write().insert(
                hid,
                NecpClientFdState { owner_pid: pid, flags, clients: BTreeMap::new() },
            );
        }
        hid
    }

    /// `#501 necp_open(int flags)` -> allocates an NECP client handle ID for `VfsEntry::NecpHandle(u64)`.
    pub fn open_client_handle(&self, pid: u32, flags: i32) -> BsdResult<u64> {
        if flags < 0 || (flags & !NECP_OPEN_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        Ok(self.allocate_handle(pid, false, flags as u32))
    }

    /// `#522 necp_session_open(int flags)` -> allocates a root-privileged NECP policy session handle ID.
    pub fn open_session_handle(&self, pid: u32, euid: u32, flags: i32) -> BsdResult<u64> {
        if euid != 0 {
            return Err(Errno::Eperm);
        }
        if flags != 0 {
            return Err(Errno::Einval);
        }
        Ok(self.allocate_handle(pid, true, 0))
    }

    pub fn is_session_handle(&self, handle_id: u64) -> Option<bool> {
        if self.session_shard(handle_id).handles.read().contains_key(&handle_id) {
            Some(true)
        } else if self.client_shard(handle_id).handles.read().contains_key(&handle_id) {
            Some(false)
        } else {
            None
        }
    }

    pub fn bind_pid_fd(&self, pid: u32, fd: i32, handle_id: u64) {
        self.pid_fd_shard(pid, fd).handles.write().insert((pid, fd), handle_id);
    }

    pub fn lookup_pid_fd(&self, pid: u32, fd: i32) -> Option<u64> {
        self.pid_fd_shard(pid, fd).handles.read().get(&(pid, fd)).copied()
    }

    pub fn unbind_pid_fd(&self, pid: u32, fd: i32) -> Option<u64> {
        self.pid_fd_shard(pid, fd).handles.write().remove(&(pid, fd))
    }

    pub fn close_handle(&self, handle_id: u64) {
        for shard in &self.pid_fd_shards {
            shard.handles.write().retain(|_, hid| *hid != handle_id);
        }
        if let Some(cfd) = self.client_shard(handle_id).handles.write().remove(&handle_id) {
            let flow_cnt: u64 = cfd.clients.values().map(|c| c.flows.len() as u64).sum();
            self.subtract_flows(flow_cnt);
        }
        self.session_shard(handle_id).handles.write().remove(&handle_id);
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        for shard in &self.pid_fd_shards {
            if !shard.handles.read().keys().any(|(p, _)| *p == pid) {
                continue;
            }
            shard.handles.write().retain(|(p, _), _| *p != pid);
        }
        let mut dropped_flows = 0u64;
        for shard in &self.client_shards {
            if !shard.handles.read().values().any(|cfd| cfd.owner_pid == pid) {
                continue;
            }
            shard.handles.write().retain(|_, cfd| {
                if cfd.owner_pid == pid {
                    dropped_flows += cfd.clients.values().map(|c| c.flows.len() as u64).sum::<u64>();
                    false
                } else {
                    true
                }
            });
        }
        self.subtract_flows(dropped_flows);
        for shard in &self.session_shards {
            if !shard.handles.read().values().any(|sfd| sfd.owner_pid == pid) {
                continue;
            }
            shard.handles.write().retain(|_, sfd| sfd.owner_pid != pid);
        }
    }

    fn evaluate_query_ref(&self, q: &NecpMatchQueryRef<'_>) -> NecpAggregateResult {
        self.policy_evals.fetch_add(1, Ordering::Relaxed);
        let fallback_if = default_ifindex_for_query(q.bound_interface, q.remote_addr);

        let agg = if self.policy_count.load(Ordering::Acquire) == 0 {
            // Lock-free O(1) default-allow fast path when no active kernel policies are installed.
            self.rw_fast_matches.fetch_add(1, Ordering::Relaxed);
            NecpAggregateResult {
                policy_result: NECP_KERNEL_POLICY_RESULT_PASS,
                policy_result_parameter: 0,
                routed_ifindex: fallback_if,
                matched_policy_id: 0,
                filter_control_unit: 0,
                flow_divert_unit: 0,
            }
        } else {
            let policies = if let Some(guard) = self.kernel_policies.try_read() {
                self.rw_fast_matches.fetch_add(1, Ordering::Relaxed);
                guard
            } else {
                self.kernel_policies.read()
            };

            let best = policies
                .values()
                .filter(|p| p.matches_ref(q))
                .min_by_key(|p| (p.session_priority, p.order, p.policy_id));

            if let Some(pol) = best {
                let routed_ifindex = if pol.result == NECP_KERNEL_POLICY_RESULT_DROP {
                    NECP_IFINDEX_NONE
                } else if pol.routed_ifindex != NECP_IFINDEX_NONE {
                    pol.routed_ifindex
                } else {
                    fallback_if
                };
                let param = if pol.result == NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED {
                    routed_ifindex
                } else {
                    pol.result_parameter
                };
                NecpAggregateResult {
                    policy_result: pol.result,
                    policy_result_parameter: param,
                    routed_ifindex,
                    matched_policy_id: pol.policy_id,
                    filter_control_unit: if pol.result == NECP_KERNEL_POLICY_RESULT_FILTER { pol.result_parameter } else { 0 },
                    flow_divert_unit: if pol.result == NECP_KERNEL_POLICY_RESULT_FLOW_DIVERT { pol.result_parameter } else { 0 },
                }
            } else {
                NecpAggregateResult {
                    policy_result: NECP_KERNEL_POLICY_RESULT_PASS,
                    policy_result_parameter: 0,
                    routed_ifindex: fallback_if,
                    matched_policy_id: 0,
                    filter_control_unit: 0,
                    flow_divert_unit: 0,
                }
            }
        };

        match agg.policy_result {
            NECP_KERNEL_POLICY_RESULT_PASS => {
                self.pass_matches.fetch_add(1, Ordering::Relaxed);
            }
            NECP_KERNEL_POLICY_RESULT_DROP => {
                self.drop_matches.fetch_add(1, Ordering::Relaxed);
            }
            NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED if agg.routed_ifindex == NECP_IFINDEX_EN1 => {
                self.en1_scoped_matches.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        agg
    }

    pub fn evaluate_query(&self, query: &NecpMatchQuery) -> NecpAggregateResult {
        self.evaluate_query_ref(&query.as_ref())
    }

    /// Lock-shared SMP socket route & policy evaluator returning `(result, routed_ifindex, matched_policy_id)`.
    pub fn evaluate_socket_route(
        &self,
        pid: u32,
        uid: u32,
        proto: u16,
        domain: Option<&str>,
        bound_if: Option<&str>,
        dst_ipv4: Option<[u8; 4]>,
    ) -> (u32, u32, u32) {
        let q = NecpMatchQueryRef {
            app_uuid: None,
            domain,
            account: None,
            pid,
            uid,
            bound_interface: bound_if,
            traffic_class: None,
            ip_protocol: if proto != 0 { Some(proto) } else { None },
            local_addr: None,
            remote_addr: dst_ipv4.as_ref().map(|ip| ip.as_slice()),
        };
        let res = self.evaluate_query_ref(&q);
        (res.policy_result, res.routed_ifindex, res.matched_policy_id)
    }

    /// `#460 necp_match_policy(uint8_t *parameters, size_t parameters_size, necp_aggregate_result *returned_result)`
    pub fn handle_match_policy(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let (params_uptr, params_size, out_uptr) = (frame.arg0_rdi, frame.arg1_rsi as usize, frame.arg2_rdx);
        if params_uptr == 0 || out_uptr == 0 || params_size == 0 || params_size > NECP_MAX_BUFFER_SIZE {
            return Err(Errno::Einval);
        }
        let param_bytes = Self::read_user(proc, params_uptr, params_size)?;
        let query = NecpMatchQuery::from_tlvs(proc.pid, proc.euid.load(Ordering::Relaxed), &param_bytes)?;
        let agg = self.evaluate_query(&query);
        Self::write_user(proc, out_uptr, &agg.to_bytes())?;
        Ok(0)
    }
}
