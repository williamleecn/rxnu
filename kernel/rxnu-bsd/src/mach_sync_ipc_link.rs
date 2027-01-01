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

#[path = "mach_sync_ipc_link_p65.rs"]
mod mach_sync_ipc_link_p65;

pub use crate::mach_sync_ipc_link_consts::*;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;
use crate::errno::{BsdResult, Errno};

#[path = "mach_sync_ipc_link_ext.rs"]
mod mach_sync_ipc_link_ext;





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
    state: ActivePidRwLock<MachSyncIpcLinkState>,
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
            state: ActivePidRwLock::new(MachSyncIpcLinkState::new()),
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
}

trait PidItemCount {
    fn active_pid_item_count(&self) -> usize;
}

struct ActivePidRwLock<T: PidItemCount> {
    lock: IrqRwLock<T>,
    active_pid_items: core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> ActivePidRwLock<T> {
    const fn new(inner: T) -> Self {
        Self {
            lock: IrqRwLock::new(inner),
            active_pid_items: core::sync::atomic::AtomicUsize::new(0),
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(core::sync::atomic::Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.lock.read()
    }

    #[inline]
    fn write(&self) -> ActivePidWriteGuard<'_, T> {
        ActivePidWriteGuard {
            guard: self.lock.write(),
            active_pid_items: &self.active_pid_items,
        }
    }
}

struct ActivePidWriteGuard<'a, T: PidItemCount> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a core::sync::atomic::AtomicUsize,
}

impl<T: PidItemCount> core::ops::Deref for ActivePidWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T: PidItemCount> core::ops::DerefMut for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T: PidItemCount> Drop for ActivePidWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        let count = self.guard.active_pid_item_count();
        self.active_pid_items
            .store(count, core::sync::atomic::Ordering::Release);
    }
}

impl PidItemCount for MachSyncIpcLinkState {
    #[inline]
    fn active_pid_item_count(&self) -> usize {
        self.edges.values().filter(|e| e.owner_pid != 0).count()
    }
}
