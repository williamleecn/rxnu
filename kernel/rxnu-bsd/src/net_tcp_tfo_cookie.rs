#![forbid(unsafe_code)]

//! Stage M202 (`v39.2.0`, Phase XLI) — Darwin 24.2 / IETF RFC 7413 `TCP Fast Open`
//! (`SipHash-2-4` Dual-Epoch Rolling `SYN` Cookie Issuer, `0-RTT` Idempotent Replay
//! Filter & Amplification Guard `/dev/tcptfo`, `sysctl [1, 283]`
//! `kern.net_tcp_tfo_cookie_summary`).

pub use crate::net_tcp_tfo_cookie_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
pub struct NetTcpTfoCookieSubsystem {
    state: IrqRwLock<TcpTfoListenerTable>,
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
            state: IrqRwLock::new(TcpTfoListenerTable::new()),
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

    /// Configures kernel-wide `TCP Fast Open` global strict policy (`caller_euid == 0` required).
    pub fn set_global_strict(&self, caller_euid: u32, enabled: bool) -> BsdResult<bool> {
        if caller_euid != 0 {
            self.unpriv_denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        self.global_strict.store(enabled, Ordering::Relaxed);
        Ok(enabled)
    }

    /// Returns `true` when kernel-wide `TCP Fast Open` strict mode is enabled.
    #[inline]
    pub fn is_global_strict(&self) -> bool {
        self.global_strict.load(Ordering::Relaxed)
    }

    /// Executes a `TCPTFO_IOC_ISSUE_ROTATE` (`TcpTfoCookieIssueWire`, `48` bytes) request in-place.
    pub fn issue_rotate_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut TcpTfoCookieIssueWire,
    ) -> BsdResult<()> {
        match req.op {
            TCPTFO_OP_ISSUE_COOKIE => {
                let (snap, cookie64) = self.issue_cookie(
                    caller_pid,
                    caller_euid,
                    req.listener_id,
                    req.server_port,
                    req.client_net_hash,
                    req.key_material_xor,
                )?;
                req.out_cookie64 = cookie64;
                req.out_active_epoch = snap.active_epoch;
                req.out_key_rotations = sat_u64_to_u32(self.key_rotations_count());
                Ok(())
            }
            TCPTFO_OP_ROTATE_EPOCH_KEY => {
                let (snap, cookie64, total_rot) = self.rotate_epoch_key(
                    caller_pid,
                    caller_euid,
                    req.listener_id,
                    req.server_port,
                    req.client_net_hash,
                    req.key_material_xor,
                )?;
                req.out_cookie64 = cookie64;
                req.out_active_epoch = snap.active_epoch;
                req.out_key_rotations = total_rot;
                Ok(())
            }
            TCPTFO_OP_SET_GLOBAL_STRICT => {
                let enable = req.flags != 0 || req.listener_id != 0 || req.key_material_xor != 0;
                self.set_global_strict(caller_euid, enable)?;
                req.out_cookie64 = 0;
                req.out_active_epoch = 0;
                req.out_key_rotations = sat_u64_to_u32(self.key_rotations_count());
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Verifies an inbound RFC 7413 `0-RTT` `SYN` against the amplification budget, dual-epoch
    /// `SipHash-2-4` keys, and the `(cookie64, syn_isn, ts_val)` sliding anti-replay ring.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_zero_rtt(
        &self,
        listener_id: u32,
        syn_isn: u32,
        ts_val: u32,
        server_port: u16,
        payload_len: u16,
        client_net_hash: u64,
        cookie64: u64,
    ) -> BsdResult<u32> {
        if listener_id == 0 {
            return Err(Errno::Einval);
        }
        if payload_len > TFO_MAX_ZERO_RTT_PAYLOAD {
            self.amp_budget_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Einval);
        }

        let mut tbl = self.state.write();
        let slot = tbl.find_slot_mut(listener_id).ok_or(Errno::Enoent)?;

        let expected_cur = compute_tfo_cookie64(
            slot.active_key_lo,
            slot.active_key_hi,
            client_net_hash,
            server_port,
            slot.active_epoch,
        );
        let cur_ok = (cookie64 != 0) & constant_time_u64_eq(cookie64, expected_cur);

        let prev_ok = if slot.has_prev_key {
            let expected_prev = compute_tfo_cookie64(
                slot.prev_key_lo,
                slot.prev_key_hi,
                client_net_hash,
                server_port,
                slot.prev_epoch,
            );
            (cookie64 != 0) & constant_time_u64_eq(cookie64, expected_prev)
        } else {
            false
        };

        let verdict = if cur_ok {
            TFO_VERDICT_0RTT_CURRENT_KEY
        } else if prev_ok {
            TFO_VERDICT_0RTT_PREV_KEY_REFRESH
        } else {
            drop(tbl);
            self.invalid_cookie_fallbacks.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        };

        if slot.contains_replay(cookie64, syn_isn, ts_val) {
            slot.replay_drops = slot.replay_drops.saturating_add(1);
            drop(tbl);
            self.zero_rtt_replay_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        slot.record_replay(cookie64, syn_isn, ts_val);
        slot.zero_rtt_accepted = slot.zero_rtt_accepted.saturating_add(1);
        drop(tbl);

        self.zero_rtt_accepted.fetch_add(1, Ordering::Relaxed);
        Ok(verdict)
    }

    /// Evaluates a `TCPTFO_IOC_VERIFY_0RTT` (`TcpTfoZeroRttVerifyWire`, `40` bytes) request in-place.
    pub fn verify_zero_rtt_wire(&self, req: &mut TcpTfoZeroRttVerifyWire) -> BsdResult<()> {
        match self.verify_zero_rtt(
            req.listener_id,
            req.syn_isn,
            req.ts_val,
            req.server_port,
            req.payload_len,
            req.client_net_hash,
            req.cookie64,
        ) {
            Ok(verdict) => {
                req.out_verdict = verdict;
                req.out_replay_drops = sat_u64_to_u32(self.zero_rtt_replay_drops_count());
                Ok(())
            }
            Err(err @ (Errno::Eperm | Errno::Einval)) => {
                req.out_verdict = 0;
                req.out_replay_drops = sat_u64_to_u32(self.zero_rtt_replay_drops_count());
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Queries a read-only snapshot of `listener_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_listener(&self, listener_id: u32) -> BsdResult<TcpTfoListenerSnapshot> {
        self.state
            .read()
            .find_slot(listener_id)
            .map(TcpTfoListenerSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active `TCP Fast Open` listeners.
    pub fn snapshot_listeners(&self) -> Vec<TcpTfoListenerSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .map(TcpTfoListenerSlot::to_snapshot)
            .collect()
    }

    /// Buffer-oriented `/dev/tcptfo` `ioctl` dispatcher.
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TCPTFO_IOC_ISSUE_ROTATE => {
                let mut req = TcpTfoCookieIssueWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.issue_rotate_wire(caller_pid, caller_euid, &mut req)?;
                req.encode_into(arg_buf);
                Ok(TCPTFO_ISSUE_WIRE_LEN)
            }
            TCPTFO_IOC_VERIFY_0RTT => {
                let mut req = TcpTfoZeroRttVerifyWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.verify_zero_rtt_wire(&mut req) {
                    Ok(()) => {
                        req.encode_into(arg_buf);
                        Ok(TCPTFO_VERIFY_WIRE_LEN)
                    }
                    Err(err @ (Errno::Eperm | Errno::Einval)) => {
                        req.encode_into(arg_buf);
                        Err(err)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/tcptfo` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_tcptfo(&self, cmd: u64, arg_uptr: u64, proc: &BsdProcess) -> BsdResult<i64> {
        let wire_len = match cmd {
            TCPTFO_IOC_ISSUE_ROTATE => TCPTFO_ISSUE_WIRE_LEN,
            TCPTFO_IOC_VERIFY_0RTT => TCPTFO_VERIFY_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_uptr)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(err @ (Errno::Eperm | Errno::Einval)) if cmd == TCPTFO_IOC_VERIFY_0RTT => {
                Self::write_user(proc, ptr, &raw)?;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/tcptfo` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/tcptfo`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/tcptfo` character device status line.
    pub fn format_status(&self) -> String {
        format!(
            "net_tcp_tfo_cookie {} amp_budget_drops={}\n",
            self.format_sysctl_summary(),
            self.amp_budget_drops_count(),
        )
    }

    /// Formats `sysctl kern.net_tcp_tfo_cookie_summary` (`[1, 283]`) telemetry summary string:
    /// `active_listeners=<N> zero_rtt_accepted=<N> key_rotations=<N> zero_rtt_replay_drops=<N> invalid_cookie_fallbacks=<N> unpriv_denials=<N>`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_listeners={} zero_rtt_accepted={} key_rotations={} zero_rtt_replay_drops={} invalid_cookie_fallbacks={} unpriv_denials={}",
            self.active_listeners_count(),
            self.zero_rtt_accepted_count(),
            self.key_rotations_count(),
            self.zero_rtt_replay_drops_count(),
            self.invalid_cookie_fallbacks_count(),
            self.unpriv_denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase41Hub` and `sysctl [1, 283]` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `TCP Fast Open` listener entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = TcpTfoListenerSlot::empty();
            }
        }
    }

    /// Resets all active `TCP Fast Open` listeners, strict policy, and telemetry counters.
    pub fn reset_for_test(&self) {
        self.state.write().slots = [TcpTfoListenerSlot::empty(); TFO_MAX_LISTENERS];
        self.global_strict.store(false, Ordering::Relaxed);
        self.zero_rtt_accepted.store(0, Ordering::Relaxed);
        self.key_rotations.store(0, Ordering::Relaxed);
        self.zero_rtt_replay_drops.store(0, Ordering::Relaxed);
        self.invalid_cookie_fallbacks.store(0, Ordering::Relaxed);
        self.unpriv_denials.store(0, Ordering::Relaxed);
        self.amp_budget_drops.store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn active_listeners_count(&self) -> usize {
        self.state.read().active_listeners_count()
    }

    #[inline]
    pub fn zero_rtt_accepted_count(&self) -> u64 {
        self.zero_rtt_accepted.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn key_rotations_count(&self) -> u64 {
        self.key_rotations.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn zero_rtt_replay_drops_count(&self) -> u64 {
        self.zero_rtt_replay_drops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn invalid_cookie_fallbacks_count(&self) -> u64 {
        self.invalid_cookie_fallbacks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn unpriv_denials_count(&self) -> u64 {
        self.unpriv_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn amp_budget_drops_count(&self) -> u64 {
        self.amp_budget_drops.load(Ordering::Relaxed)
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
