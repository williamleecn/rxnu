#![forbid(unsafe_code)]

//! Stage M186 (`v36.1.0`, Phase XXXVIII) — Darwin 24.2 Mach `TH_OPT_IPC_HANDOFF`
//! Cycle-Safe Synchronous IPC Chain & `thread_handoff_try` Direct Context Handoff
//! (`/dev/machsynclink`, `sysctl [1, 267]` `kern.mach_sync_ipc_link_summary`):
//! - Bounded `MSYNC_MAX_EDGES` (`32`) synchronous wait-edge dependency graph with `O(depth)`
//!   cycle prevention (`Err(Errno::Edeadlk)` + `cycle_deadlocks_prevented`) and bounded
//!   `MSYNC_MAX_CHAIN_DEPTH` (`8`) validation (`Err(Errno::Einval)`)
//! - Keyed `SipHash-2-4` single-use `SEND_ONCE` capability token issuance, Turnstile QoS boost
//!   with privileged (`euid == 0`) `MSYNC_FLAG_FORCE_RT_FLOOR` (`47`) floor, and a bounded
//!   64-entry consumed-token tombstone ring blocking reply replays (`Err(Errno::Eperm)`)
//! - `MSYNC_IOC_DIRECT_HANDOFF` (`0xC028_5302`, `40B`) `thread_handoff_try` zero-runqueue
//!   direct context & quantum donation (`1..=50_000` us) when `server_waiting == 1`.

pub use crate::mach_sync_ipc_link_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/machsynclink` Darwin 24.2 Mach `TH_OPT_IPC_HANDOFF` Cycle-Safe
/// Synchronous IPC Chain & `thread_handoff_try` Direct Context Handoff instance.
pub static GLOBAL_MACH_SYNC_IPC_LINK: MachSyncIpcLinkSubsystem =
    MachSyncIpcLinkSubsystem::new();

/// Read-only diagnostic snapshot of an active synchronous Mach IPC wait edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncWaitEdgeSnapshot {
    pub owner_pid: u32,
    pub client_tid: u32,
    pub server_tid: u32,
    pub client_qos: u32,
    pub server_base_qos: u32,
    pub effective_server_qos: u32,
    pub flags: u32,
    pub send_once_token: u64,
}

#[derive(Clone, Copy)]
struct SyncWaitEdge {
    owner_pid: u32,
    client_tid: u32,
    server_tid: u32,
    client_qos: u32,
    server_base_qos: u32,
    effective_server_qos: u32,
    flags: u32,
    send_once_token: u64,
}

impl SyncWaitEdge {
    #[inline]
    const fn to_snapshot(self) -> SyncWaitEdgeSnapshot {
        SyncWaitEdgeSnapshot {
            owner_pid: self.owner_pid,
            client_tid: self.client_tid,
            server_tid: self.server_tid,
            client_qos: self.client_qos,
            server_base_qos: self.server_base_qos,
            effective_server_qos: self.effective_server_qos,
            flags: self.flags,
            send_once_token: self.send_once_token,
        }
    }
}

struct MachSyncIpcLinkState {
    boot_k0: u64,
    boot_k1: u64,
    next_epoch: u64,
    edges: BTreeMap<u32, SyncWaitEdge>,
    consumed_tombstones: Vec<u64>,
    direct_handoffs: u64,
    cycle_deadlocks_prevented: u64,
    send_once_redeemed: u64,
    perm_denials: u64,
    reply_replays_blocked: u64,
}

impl MachSyncIpcLinkState {
    const fn new() -> Self {
        Self {
            boot_k0: MSYNC_DEFAULT_BOOT_K0,
            boot_k1: MSYNC_DEFAULT_BOOT_K1,
            next_epoch: 0,
            edges: BTreeMap::new(),
            consumed_tombstones: Vec::new(),
            direct_handoffs: 0,
            cycle_deadlocks_prevented: 0,
            send_once_redeemed: 0,
            perm_denials: 0,
            reply_replays_blocked: 0,
        }
    }

    /// Walks outgoing wait edges starting at `server_tid` (ignoring any previous outgoing edge
    /// from `client_tid`), returning `Err(Errno::Edeadlk)` if `client_tid` is reached, or
    /// `Ok(resulting_chain_depth)` combining max upstream incoming depth into `client_tid`,
    /// the new edge `client_tid -> server_tid` (`1`), and downstream depth from `server_tid`.
    fn audit_cycle_and_chain_depth(&self, client_tid: u32, server_tid: u32) -> BsdResult<usize> {
        if client_tid == server_tid {
            return Err(Errno::Edeadlk);
        }

        let mut downstream_depth = 0usize;
        let mut cur = server_tid;
        let mut steps = 0usize;
        while let Some(edge) = self.edges.get(&cur) {
            if edge.client_tid == client_tid {
                return Err(Errno::Edeadlk);
            }
            if edge.server_tid == client_tid {
                return Err(Errno::Edeadlk);
            }
            downstream_depth = downstream_depth.saturating_add(1);
            cur = edge.server_tid;
            steps = steps.saturating_add(1);
            if steps > MSYNC_MAX_EDGES {
                return Err(Errno::Edeadlk);
            }
        }

        let mut max_upstream_depth = 0usize;
        for &start_tid in self.edges.keys() {
            if start_tid == client_tid {
                continue;
            }
            let mut walk = start_tid;
            let mut hops = 0usize;
            while walk != client_tid {
                let Some(edge) = self.edges.get(&walk) else {
                    break;
                };
                if edge.client_tid == client_tid {
                    break;
                }
                hops = hops.saturating_add(1);
                walk = edge.server_tid;
                if walk == client_tid {
                    if hops > max_upstream_depth {
                        max_upstream_depth = hops;
                    }
                    break;
                }
                if hops > MSYNC_MAX_EDGES {
                    break;
                }
            }
        }

        Ok(max_upstream_depth
            .saturating_add(1)
            .saturating_add(downstream_depth))
    }

    fn mint_unique_send_once_token(
        &mut self,
        owner_pid: u32,
        client_tid: u32,
        server_tid: u32,
        flags: u32,
    ) -> u64 {
        loop {
            self.next_epoch = self.next_epoch.wrapping_add(1).max(1);
            let candidate = siphash24_send_once_token(
                self.boot_k0,
                self.boot_k1,
                owner_pid,
                client_tid,
                server_tid,
                flags,
                self.next_epoch,
            );
            let active_collision = self
                .edges
                .values()
                .any(|e| e.client_tid != client_tid && e.send_once_token == candidate);
            let tombstone_collision = self.consumed_tombstones.contains(&candidate);
            if !active_collision && !tombstone_collision {
                return candidate;
            }
        }
    }

    fn record_consumed_tombstone(&mut self, token: u64) {
        if self.consumed_tombstones.len() >= MSYNC_TOMBSTONE_RING_CAP {
            self.consumed_tombstones.remove(0);
        }
        self.consumed_tombstones.push(token);
    }

    fn restored_server_qos(&self, server_tid: u32, fallback_base_qos: u32) -> u32 {
        self.edges
            .values()
            .filter(|e| e.server_tid == server_tid)
            .map(|e| e.effective_server_qos)
            .max()
            .unwrap_or(fallback_base_qos)
    }
}

/// Kernel-wide Stage M186 (`v36.1.0`) Darwin 24.2 Mach `TH_OPT_IPC_HANDOFF` Cycle-Safe
/// Synchronous IPC Chain & `thread_handoff_try` Direct Context Handoff (`/dev/machsynclink`).
pub struct MachSyncIpcLinkSubsystem {
    state: IrqRwLock<MachSyncIpcLinkState>,
}

impl Default for MachSyncIpcLinkSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl MachSyncIpcLinkSubsystem {
    /// Const-constructible `MachSyncIpcLinkSubsystem` initialized with an empty wait-edge graph,
    /// empty 64-entry `SEND_ONCE` tombstone ring, and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            state: IrqRwLock::new(MachSyncIpcLinkState::new()),
        }
    }

    /// Executes `/dev/machsynclink` buffer-slice `ioctl` commands:
    /// - `MSYNC_IOC_CHAIN_CONTROL` (`0xC030_5301`, `48` bytes): `MSYNC_OP_BIND_WAIT_EDGE` (`1`),
    ///   `MSYNC_OP_COMPLETE_REPLY_ONCE` (`2`), and `MSYNC_OP_UNLINK_EDGE` (`3`).
    /// - `MSYNC_IOC_DIRECT_HANDOFF` (`0xC028_5302`, `40` bytes): `thread_handoff_try` direct
    ///   context and quantum handoff.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MSYNC_IOC_CHAIN_CONTROL => {
                self.handle_ioc_chain_control(caller_pid, caller_euid, arg_buf)
            }
            MSYNC_IOC_DIRECT_HANDOFF => self.handle_ioc_direct_handoff(arg_buf),
            _ => Err(Errno::Enotty),
        }
    }

    fn handle_ioc_chain_control(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        let mut req = MachSyncHandoffChainWire::decode(arg_buf).ok_or(Errno::Einval)?;
        match req.op {
            MSYNC_OP_BIND_WAIT_EDGE => {
                if caller_pid == 0
                    || req.client_tid == 0
                    || req.server_tid == 0
                    || !is_valid_msync_qos(req.client_qos)
                    || !is_valid_msync_qos(req.server_base_qos)
                    || !is_valid_msync_flags(req.flags)
                {
                    return Err(Errno::Einval);
                }

                let mut st = self.state.write();
                if (req.flags & MSYNC_FLAG_FORCE_RT_FLOOR) != 0 && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }

                let chain_depth = match st.audit_cycle_and_chain_depth(req.client_tid, req.server_tid)
                {
                    Ok(depth) => depth,
                    Err(Errno::Edeadlk) => {
                        st.cycle_deadlocks_prevented =
                            st.cycle_deadlocks_prevented.saturating_add(1);
                        req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                        req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                        drop(st);
                        req.encode_into(arg_buf);
                        return Err(Errno::Edeadlk);
                    }
                    Err(err) => return Err(err),
                };

                if chain_depth > MSYNC_MAX_CHAIN_DEPTH {
                    return Err(Errno::Einval);
                }

                if let Some(existing) = st.edges.get(&req.client_tid) {
                    if existing.owner_pid != caller_pid && caller_euid != 0 {
                        st.perm_denials = st.perm_denials.saturating_add(1);
                        return Err(Errno::Eperm);
                    }
                } else if st.edges.len() >= MSYNC_MAX_EDGES {
                    return Err(Errno::Enomem);
                }

                let eff_qos = if (req.flags & MSYNC_FLAG_FORCE_RT_FLOOR) != 0 {
                    req.client_qos
                        .max(req.server_base_qos)
                        .max(MSYNC_RT_FLOOR_QOS)
                } else {
                    req.client_qos.max(req.server_base_qos)
                };

                let token = st.mint_unique_send_once_token(
                    caller_pid,
                    req.client_tid,
                    req.server_tid,
                    req.flags,
                );

                st.edges.insert(
                    req.client_tid,
                    SyncWaitEdge {
                        owner_pid: caller_pid,
                        client_tid: req.client_tid,
                        server_tid: req.server_tid,
                        client_qos: req.client_qos,
                        server_base_qos: req.server_base_qos,
                        effective_server_qos: eff_qos,
                        flags: req.flags,
                        send_once_token: token,
                    },
                );

                req.send_once_token = token;
                req.out_chain_depth = chain_depth as u32;
                req.out_effective_server_qos = eff_qos;
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            MSYNC_OP_COMPLETE_REPLY_ONCE => {
                let mut st = self.state.write();
                if req.send_once_token != 0
                    && st
                        .consumed_tombstones
                        .iter()
                        .any(|&t| constant_time_token_eq(t, req.send_once_token))
                {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    st.reply_replays_blocked = st.reply_replays_blocked.saturating_add(1);
                    req.out_chain_depth = 0;
                    req.out_effective_server_qos = 0;
                    req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                    req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                    drop(st);
                    req.encode_into(arg_buf);
                    return Err(Errno::Eperm);
                }

                let matched_client_tid = st
                    .edges
                    .iter()
                    .find(|(_, e)| constant_time_token_eq(e.send_once_token, req.send_once_token))
                    .map(|(&ctid, _)| ctid)
                    .ok_or(Errno::Enoent)?;

                let removed = st
                    .edges
                    .remove(&matched_client_tid)
                    .ok_or(Errno::Enoent)?;
                st.record_consumed_tombstone(removed.send_once_token);
                st.send_once_redeemed = st.send_once_redeemed.saturating_add(1);

                req.out_chain_depth = 0;
                req.out_effective_server_qos =
                    st.restored_server_qos(removed.server_tid, removed.server_base_qos);
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            MSYNC_OP_UNLINK_EDGE => {
                let mut st = self.state.write();
                let edge = *st.edges.get(&req.client_tid).ok_or(Errno::Enoent)?;
                if edge.owner_pid != caller_pid && caller_euid != 0 {
                    st.perm_denials = st.perm_denials.saturating_add(1);
                    return Err(Errno::Eperm);
                }
                st.edges.remove(&req.client_tid);

                req.out_chain_depth = 0;
                req.out_effective_server_qos =
                    st.restored_server_qos(edge.server_tid, edge.server_base_qos);
                req.out_deadlocks_prevented = st.cycle_deadlocks_prevented as u32;
                req.out_reply_replays_blocked = st.reply_replays_blocked as u32;
                drop(st);

                req.encode_into(arg_buf);
                Ok(MACH_SYNC_CHAIN_WIRE_LEN)
            }
            _ => Err(Errno::Einval),
        }
    }

    fn handle_ioc_direct_handoff(&self, arg_buf: &mut [u8]) -> BsdResult<usize> {
        let mut req = MachSyncDirectHandoffWire::decode(arg_buf).ok_or(Errno::Einval)?;
        if req.client_tid == 0
            || req.server_tid == 0
            || !is_valid_donated_quantum_us(req.donated_quantum_us)
            || !is_valid_server_waiting_flag(req.server_waiting)
        {
            return Err(Errno::Einval);
        }

        let mut st = self.state.write();
        let edge = match st.edges.get(&req.client_tid).copied() {
            Some(e) if e.server_tid == req.server_tid => e,
            _ => return Err(Errno::Enoent),
        };

        if !constant_time_token_eq(edge.send_once_token, req.send_once_token) {
            st.perm_denials = st.perm_denials.saturating_add(1);
            return Err(Errno::Eperm);
        }

        if req.server_waiting == 1 {
            st.direct_handoffs = st.direct_handoffs.saturating_add(1);
            req.out_direct_handoff_ok = 1;
            req.out_granted_quantum_us = req.donated_quantum_us;
        } else {
            req.out_direct_handoff_ok = 0;
            req.out_granted_quantum_us = 0;
        }
        req.out_effective_qos = edge.effective_server_qos;
        req.out_direct_handoffs_total = st.direct_handoffs as u32;
        drop(st);

        req.encode_into(arg_buf);
        Ok(MACH_SYNC_DIRECT_WIRE_LEN)
    }

    /// Services Darwin `/dev/machsynclink` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_machsynclink(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MSYNC_IOC_CHAIN_CONTROL => MACH_SYNC_CHAIN_WIRE_LEN,
            MSYNC_IOC_DIRECT_HANDOFF => MACH_SYNC_DIRECT_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut buf = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut buf) {
            Ok(written) => {
                Self::write_user(proc, ptr, &buf[..written])?;
                Ok(0)
            }
            Err(err @ (Errno::Eperm | Errno::Edeadlk)) if cmd == MSYNC_IOC_CHAIN_CONTROL => {
                Self::write_user(proc, ptr, &buf[..wire_len])?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a human-readable `/dev/machsynclink` status snapshot for VFS `read`/`pread`.
    pub fn read_at(&self, offset: usize, dst: &mut [u8]) -> BsdResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        let status = self.format_status();
        let bytes = status.as_bytes();
        if offset >= bytes.len() {
            return Ok(0);
        }
        let avail = &bytes[offset..];
        let take = dst.len().min(avail.len());
        dst[..take].copy_from_slice(&avail[..take]);
        Ok(take)
    }

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/machsynclink`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats the human-readable `/dev/machsynclink` character device status snapshot.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} sysctl_oid={} {}\n",
            DEV_MACHSYNCLINK_PATH,
            KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID,
            self.format_sysctl_summary(),
        )
    }

    /// Formats `sysctl kern.mach_sync_ipc_link_summary` (`[1, 267]`) telemetry summary string.
    pub fn format_sysctl_summary(&self) -> String {
        let st = self.state.read();
        format!(
            "active_edges={} direct_handoffs={} cycle_deadlocks_prevented={} send_once_redeemed={} perm_denials={}",
            st.edges.len(),
            st.direct_handoffs,
            st.cycle_deadlocks_prevented,
            st.send_once_redeemed,
            st.perm_denials,
        )
    }

    /// Alias for `format_sysctl_summary()` matching RXNU `sysctl` & phase hub conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching RXNU phase hub telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active synchronous wait edges owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        self.state.write().edges.retain(|_, edge| edge.owner_pid != pid);
    }

    /// Atomically clears all active wait edges, consumed `SEND_ONCE` tombstones, epoch state,
    /// and telemetry counters.
    pub fn reset_for_test(&self) {
        *self.state.write() = MachSyncIpcLinkState::new();
    }

    /// Returns the number of currently active synchronous Mach IPC wait edges.
    #[inline]
    pub fn active_edges_count(&self) -> usize {
        self.state.read().edges.len()
    }

    /// Returns the cumulative count of zero-runqueue `thread_handoff_try` direct handoffs.
    #[inline]
    pub fn direct_handoffs_count(&self) -> u64 {
        self.state.read().direct_handoffs
    }

    /// Returns the cumulative count of synchronous cycle deadlocks prevented (`Edeadlk`).
    #[inline]
    pub fn cycle_deadlocks_prevented_count(&self) -> u64 {
        self.state.read().cycle_deadlocks_prevented
    }

    /// Returns the cumulative count of single-use `SEND_ONCE` reply tokens redeemed.
    #[inline]
    pub fn send_once_redeemed_count(&self) -> u64 {
        self.state.read().send_once_redeemed
    }

    /// Returns the cumulative count of `Eperm` privilege, token-forgery, and replay denials.
    #[inline]
    pub fn perm_denials_count(&self) -> u64 {
        self.state.read().perm_denials
    }

    /// Returns the cumulative count of replayed `SEND_ONCE` tokens blocked by the tombstone ring.
    #[inline]
    pub fn reply_replays_blocked_count(&self) -> u64 {
        self.state.read().reply_replays_blocked
    }

    /// Returns the current occupancy of the bounded 64-entry consumed-token tombstone ring.
    #[inline]
    pub fn tombstone_count(&self) -> usize {
        self.state.read().consumed_tombstones.len()
    }

    /// Returns a diagnostic snapshot of the active wait edge for `client_tid`, if present.
    #[inline]
    pub fn edge_snapshot(&self, client_tid: u32) -> Option<SyncWaitEdgeSnapshot> {
        self.state
            .read()
            .edges
            .get(&client_tid)
            .copied()
            .map(SyncWaitEdge::to_snapshot)
    }

    #[inline]
    const fn require_uptr(arg_va: u64) -> BsdResult<u64> {
        if arg_va == 0 {
            Err(Errno::Efault)
        } else {
            Ok(arg_va)
        }
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> BsdResult<Vec<u8>> {
        proc.task
            .vm
            .lock()
            .read_user_bytes(uptr, len)
            .map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> BsdResult<()> {
        proc.task
            .vm
            .lock()
            .write_user_bytes(uptr, data)
            .map_err(Errno::from_kern_return)
    }
}
