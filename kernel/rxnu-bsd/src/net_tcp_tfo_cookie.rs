#![forbid(unsafe_code)]

//! Stage M202 (`v39.2.0`, Phase XLI) — Darwin 24.2 / IETF RFC 7413 `TCP Fast Open`
//! (`SipHash-2-4` Dual-Epoch Rolling `SYN` Cookie Issuer, `0-RTT` Idempotent Replay
//! Filter & Amplification Guard `/dev/tcptfo`, `sysctl [1, 283]`
//! `kern.net_tcp_tfo_cookie_summary`).

#[path = "net_tcp_tfo_cookie_ext.rs"]
mod net_tcp_tfo_cookie_ext;

#[path = "net_tcp_tfo_cookie_p64.rs"]
mod net_tcp_tfo_cookie_p64;

pub use crate::net_tcp_tfo_cookie_consts::*;

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/tcptfo` Darwin 24.2 / IETF RFC 7413 `TCP Fast Open` subsystem.
pub static GLOBAL_NET_TCP_TFO_COOKIE: NetTcpTfoCookieSubsystem = NetTcpTfoCookieSubsystem::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TfoReplayTuple {
    valid: bool,
    cookie64: u64,
    syn_isn: u32,
    ts_val: u32,
}

impl TfoReplayTuple {
    const fn empty() -> Self {
        Self {
            valid: false,
            cookie64: 0,
            syn_isn: 0,
            ts_val: 0,
        }
    }

    #[inline]
    const fn matches_constant_time(&self, cookie64: u64, syn_isn: u32, ts_val: u32) -> bool {
        self.valid
            && (constant_time_u64_eq(self.cookie64, cookie64)
                & constant_time_u32_eq(self.syn_isn, syn_isn)
                & constant_time_u32_eq(self.ts_val, ts_val))
    }
}

/// Read-only diagnostic snapshot of an active `TCP Fast Open` listener slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpTfoListenerSnapshot {
    pub listener_id: u32,
    pub owner_pid: u32,
    pub server_port: u16,
    pub active_epoch: u32,
    pub has_prev_key: bool,
    pub prev_epoch: u32,
    pub key_rotations: u32,
    pub zero_rtt_accepted: u32,
    pub replay_drops: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TcpTfoListenerSlot {
    active: bool,
    listener_id: u32,
    owner_pid: u32,
    server_port: u16,
    active_epoch: u32,
    active_key_lo: u64,
    active_key_hi: u64,
    has_prev_key: bool,
    prev_epoch: u32,
    prev_key_lo: u64,
    prev_key_hi: u64,
    key_rotations: u32,
    zero_rtt_accepted: u32,
    replay_drops: u32,
    replay_head: usize,
    replay_ring: [TfoReplayTuple; TFO_REPLAY_RING_CAPACITY],
}

impl TcpTfoListenerSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            listener_id: 0,
            owner_pid: 0,
            server_port: 0,
            active_epoch: 0,
            active_key_lo: 0,
            active_key_hi: 0,
            has_prev_key: false,
            prev_epoch: 0,
            prev_key_lo: 0,
            prev_key_hi: 0,
            key_rotations: 0,
            zero_rtt_accepted: 0,
            replay_drops: 0,
            replay_head: 0,
            replay_ring: [TfoReplayTuple::empty(); TFO_REPLAY_RING_CAPACITY],
        }
    }

    const fn to_snapshot(&self) -> TcpTfoListenerSnapshot {
        TcpTfoListenerSnapshot {
            listener_id: self.listener_id,
            owner_pid: self.owner_pid,
            server_port: self.server_port,
            active_epoch: self.active_epoch,
            has_prev_key: self.has_prev_key,
            prev_epoch: self.prev_epoch,
            key_rotations: self.key_rotations,
            zero_rtt_accepted: self.zero_rtt_accepted,
            replay_drops: self.replay_drops,
        }
    }

    fn contains_replay(&self, cookie64: u64, syn_isn: u32, ts_val: u32) -> bool {
        let mut hit = false;
        for entry in &self.replay_ring {
            hit |= entry.matches_constant_time(cookie64, syn_isn, ts_val);
        }
        hit
    }

    fn record_replay(&mut self, cookie64: u64, syn_isn: u32, ts_val: u32) {
        let idx = self.replay_head % TFO_REPLAY_RING_CAPACITY;
        self.replay_ring[idx] = TfoReplayTuple {
            valid: true,
            cookie64,
            syn_isn,
            ts_val,
        };
        self.replay_head = (idx + 1) % TFO_REPLAY_RING_CAPACITY;
    }
}

struct TcpTfoListenerTable {
    slots: [TcpTfoListenerSlot; TFO_MAX_LISTENERS],
}

impl TcpTfoListenerTable {
    const fn new() -> Self {
        Self {
            slots: [TcpTfoListenerSlot::empty(); TFO_MAX_LISTENERS],
        }
    }

    #[inline]
    fn active_listeners_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, listener_id: u32) -> Option<&TcpTfoListenerSlot> {
        (listener_id != 0)
            .then(|| self.slots.iter().find(|s| s.active && s.listener_id == listener_id))
            .flatten()
    }

    #[inline]
    fn find_slot_mut(&mut self, listener_id: u32) -> Option<&mut TcpTfoListenerSlot> {
        (listener_id != 0)
            .then(|| self.slots.iter_mut().find(|s| s.active && s.listener_id == listener_id))
            .flatten()
    }
}

#[inline]
const fn sat_u64_to_u32(val: u64) -> u32 {
    if val > (u32::MAX as u64) {
        u32::MAX
    } else {
        val as u32
    }
}

/// Kernel-wide Stage M202 (`v39.2.0`, Phase XLI) Darwin 24.2 / IETF RFC 7413 `TCP Fast Open`
/// Dual-Epoch Rolling `SipHash-2-4` `SYN` Cookie Issuer, `0-RTT` Idempotent Sliding Anti-Replay
/// Filter & Amplification Budget Guard subsystem.

struct ActiveTrackedLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: IrqRwWriteGuard<'a, T>,
    active_pid_items: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        self.active_pid_items
            .store((self.count_fn)(&self.guard), Ordering::Release);
    }
}

impl<T> ActiveTrackedLock<T> {
    #[inline]
    const fn new(inner: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(inner),
            active_pid_items: AtomicUsize::new(0),
            count_fn,
        }
    }

    #[inline]
    fn active_pid_items(&self) -> usize {
        self.active_pid_items.load(Ordering::Acquire)
    }

    #[inline]
    fn read(&self) -> IrqRwReadGuard<'_, T> {
        self.inner.read()
    }

    #[inline]
    fn write(&self) -> ActiveTrackedWriteGuard<'_, T> {
        ActiveTrackedWriteGuard {
            guard: self.inner.write(),
            active_pid_items: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

#[inline]
fn count_active_pid_items(tbl: &TcpTfoListenerTable) -> usize {
    tbl.active_listeners_count()
}

pub struct NetTcpTfoCookieSubsystem {
    state: ActiveTrackedLock<TcpTfoListenerTable>,
    global_strict: AtomicBool,
    zero_rtt_accepted: AtomicU64,
    key_rotations: AtomicU64,
    zero_rtt_replay_drops: AtomicU64,
    invalid_cookie_fallbacks: AtomicU64,
    unpriv_denials: AtomicU64,
    amp_budget_drops: AtomicU64,
}

impl Default for NetTcpTfoCookieSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetTcpTfoCookieSubsystem {
    /// Const-constructible Darwin 24.2 / RFC 7413 `TCP Fast Open` subsystem.
    pub const fn new() -> Self {
        Self {
            state: ActiveTrackedLock::new(TcpTfoListenerTable::new(), count_active_pid_items),
            global_strict: AtomicBool::new(false),
            zero_rtt_accepted: AtomicU64::new(0),
            key_rotations: AtomicU64::new(0),
            zero_rtt_replay_drops: AtomicU64::new(0),
            invalid_cookie_fallbacks: AtomicU64::new(0),
            unpriv_denials: AtomicU64::new(0),
            amp_budget_drops: AtomicU64::new(0),
        }
    }

    /// Binds or updates a `TCP Fast Open` listener (`listener_id != 0`) and issues a deterministic
    /// non-zero 64-bit `SipHash-2-4` cookie for `(client_net_hash, server_port, active_epoch)`.
    pub fn issue_cookie(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        listener_id: u32,
        server_port: u16,
        client_net_hash: u64,
        key_material_xor: u64,
    ) -> BsdResult<(TcpTfoListenerSnapshot, u64)> {
        if listener_id == 0 {
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let idx = if let Some(i) = tbl.slots.iter().position(|s| s.active && s.listener_id == listener_id) {
            let owner = tbl.slots[i].owner_pid;
            if owner != 0 && owner != caller_pid && caller_euid != 0 {
                drop(tbl);
                self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            }
            if owner == 0 && caller_pid != 0 {
                tbl.slots[i].owner_pid = caller_pid;
            }
            tbl.slots[i].server_port = server_port;
            i
        } else {
            let free = tbl.slots.iter().position(|s| !s.active).ok_or(Errno::Enomem)?;
            let (key_lo, key_hi) = derive_initial_tfo_key(listener_id, key_material_xor);
            tbl.slots[free] = TcpTfoListenerSlot {
                active: true,
                listener_id,
                owner_pid: caller_pid,
                server_port,
                active_epoch: TFO_INITIAL_EPOCH,
                active_key_lo: key_lo,
                active_key_hi: key_hi,
                ..TcpTfoListenerSlot::empty()
            };
            free
        };

        let slot = &tbl.slots[idx];
        let cookie64 = compute_tfo_cookie64(
            slot.active_key_lo,
            slot.active_key_hi,
            client_net_hash,
            server_port,
            slot.active_epoch,
        );
        Ok((slot.to_snapshot(), cookie64))
    }

    /// Rotates `prev_key = active_key` and installs a new epoch key (`active_epoch += 1`) derived
    /// from `key_material_xor` (requires listener owner `caller_pid` or `caller_euid == 0`).
    pub fn rotate_epoch_key(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        listener_id: u32,
        server_port: u16,
        client_net_hash: u64,
        key_material_xor: u64,
    ) -> BsdResult<(TcpTfoListenerSnapshot, u64, u32)> {
        if listener_id == 0 {
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let slot = tbl.find_slot_mut(listener_id).ok_or(Errno::Enoent)?;
        if slot.owner_pid != caller_pid && caller_euid != 0 {
            drop(tbl);
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        slot.prev_key_lo = slot.active_key_lo;
        slot.prev_key_hi = slot.active_key_hi;
        slot.prev_epoch = slot.active_epoch;
        slot.has_prev_key = true;

        let next_epoch = slot.active_epoch.wrapping_add(1).max(1);
        let (next_lo, next_hi) = derive_rotated_tfo_key(
            slot.prev_key_lo,
            slot.prev_key_hi,
            next_epoch,
            key_material_xor,
        );
        slot.active_epoch = next_epoch;
        slot.active_key_lo = next_lo;
        slot.active_key_hi = next_hi;
        slot.server_port = server_port;
        slot.key_rotations = slot.key_rotations.saturating_add(1);

        let cookie64 = compute_tfo_cookie64(next_lo, next_hi, client_net_hash, server_port, next_epoch);
        let snap = slot.to_snapshot();
        drop(tbl);

        let total_rot = self.key_rotations.fetch_add(1, Ordering::Relaxed) + 1;
        Ok((snap, cookie64, sat_u64_to_u32(total_rot)))
    }
}
