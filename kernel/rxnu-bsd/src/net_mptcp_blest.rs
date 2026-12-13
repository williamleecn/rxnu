#![forbid(unsafe_code)]

//! Stage M182 (`v35.2.0`, Phase XXXVII) — Darwin 24.2 `AF_MULTIPATH` `MPTCP` RFC 8684 `BLEST` /
//! `minRTT` HoL-Blocking-Aware Subflow Scheduler & `ADD_ADDR` / `MP_PRIO` `HMAC-SHA256` Failover
//! Engine (`/dev/mptcpsched` and `sysctl [1, 263]` `kern.net_mptcp_blest_summary`).

pub use crate::net_mptcp_blest_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/mptcpsched` Darwin 24.2 `AF_MULTIPATH` `MPTCP` `BLEST` & failover subsystem.
pub static GLOBAL_NET_MPTCP_BLEST: NetMptcpBlestSubsystem = NetMptcpBlestSubsystem::new();

/// Read-only snapshot of an active `AF_MULTIPATH` `MPTCP` session `ADD_ADDR` / `MP_PRIO` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MptcpSessionSnapshot {
    pub session_id: u32,
    pub owner_pid: u32,
    pub addr_id: u32,
    pub addr_v6_hash: u64,
    pub hmac_tag: u64,
    pub active_subflow: u32,
    pub failovers: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MptcpSessionSlot {
    active: bool,
    session_id: u32,
    owner_pid: u32,
    addr_id: u32,
    addr_v6_hash: u64,
    hmac_tag: u64,
    active_subflow: u32,
    failovers: u32,
}

impl MptcpSessionSlot {
    const fn empty() -> Self {
        Self {
            active: false,
            session_id: 0,
            owner_pid: 0,
            addr_id: 0,
            addr_v6_hash: 0,
            hmac_tag: 0,
            active_subflow: 0,
            failovers: 0,
        }
    }

    const fn to_snapshot(self) -> MptcpSessionSnapshot {
        MptcpSessionSnapshot {
            session_id: self.session_id,
            owner_pid: self.owner_pid,
            addr_id: self.addr_id,
            addr_v6_hash: self.addr_v6_hash,
            hmac_tag: self.hmac_tag,
            active_subflow: self.active_subflow,
            failovers: self.failovers,
        }
    }
}

struct MptcpSessionTable {
    slots: [MptcpSessionSlot; MPSCHED_MAX_SESSIONS],
}

impl MptcpSessionTable {
    const fn new() -> Self {
        Self {
            slots: [MptcpSessionSlot::empty(); MPSCHED_MAX_SESSIONS],
        }
    }

    #[inline]
    fn active_sessions_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }

    #[inline]
    fn find_slot(&self, session_id: u32) -> Option<&MptcpSessionSlot> {
        if session_id == 0 {
            return None;
        }
        self.slots
            .iter()
            .find(|s| s.active && s.session_id == session_id)
    }

    #[inline]
    fn find_slot_mut(&mut self, session_id: u32) -> Option<&mut MptcpSessionSlot> {
        if session_id == 0 {
            return None;
        }
        self.slots
            .iter_mut()
            .find(|s| s.active && s.session_id == session_id)
    }
}

/// Kernel-wide Stage M182 (`v35.2.0`, Phase XXXVII) Darwin 24.2 `AF_MULTIPATH` `MPTCP` RFC 8684
/// `BLEST` / `minRTT` HoL-Blocking-Aware Subflow Scheduler & `ADD_ADDR` / `MP_PRIO` Failover Engine.
pub struct NetMptcpBlestSubsystem {
    state: IrqRwLock<MptcpSessionTable>,
    secret_k0: u64,
    secret_k1: u64,
    default_policy: AtomicU32,
    sched_decisions: AtomicU64,
    blest_hol_avoided: AtomicU64,
    backup_failovers: AtomicU64,
    hmac_spoof_drops: AtomicU64,
}

impl Default for NetMptcpBlestSubsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl NetMptcpBlestSubsystem {
    /// Const-constructible Darwin 24.2 `AF_MULTIPATH` `MPTCP` `BLEST` & failover subsystem.
    pub const fn new() -> Self {
        Self::with_boot_secret(MPTCP_BOOT_SECRET_K0, MPTCP_BOOT_SECRET_K1)
    }

    /// Const-constructible subsystem with an explicit 128-bit `(secret_k0, secret_k1)` boot secret.
    pub const fn with_boot_secret(secret_k0: u64, secret_k1: u64) -> Self {
        Self {
            state: IrqRwLock::new(MptcpSessionTable::new()),
            secret_k0,
            secret_k1,
            default_policy: AtomicU32::new(MPTCP_SCHED_BLEST),
            sched_decisions: AtomicU64::new(0),
            blest_hol_avoided: AtomicU64::new(0),
            backup_failovers: AtomicU64::new(0),
            hmac_spoof_drops: AtomicU64::new(0),
        }
    }

    /// Evaluates an `MPSCHED_IOC_SELECT_SEND` (`MptcpSubflowScheduleWire`, `48` bytes) request:
    /// - Validates `policy` in `1..=3` and `payload_bytes` in `1..=65535` (`Err(Errno::Einval)`).
    /// - Validates at least one of `SUBFLOW_FLAG_FAST_UP | SUBFLOW_FLAG_SLOW_UP` is set
    ///   (`Err(Errno::Enetunreach)` otherwise).
    /// - Selects `BOTH_REDUNDANT` (`4`), `FAST` (`1`), `SLOW` (`2`), or `WAIT_FAST_BLEST` (`3`)
    ///   when `payload_bytes * max(slow_rtt / max(fast_rtt, 1), 1) > send_window_free_bytes`, or
    ///   returns `Err(Errno::Eagain)` when no available subflow has sufficient cwnd headroom.
    pub fn select_send_subflow(&self, req: &mut MptcpSubflowScheduleWire) -> BsdResult<()> {
        if !is_valid_mptcp_policy(req.policy) {
            return Err(Errno::Einval);
        }
        if req.payload_bytes == 0 || req.payload_bytes > MPTCP_MAX_PAYLOAD_BYTES {
            return Err(Errno::Einval);
        }

        let fast_up = (req.subflow_flags & SUBFLOW_FLAG_FAST_UP) != 0;
        let slow_up = (req.subflow_flags & SUBFLOW_FLAG_SLOW_UP) != 0;
        if !fast_up && !slow_up {
            return Err(Errno::Enetunreach);
        }

        let mut hol_avoided = 0u32;
        let (chosen_subflow, est_delivery_us) =
            if req.policy == MPTCP_SCHED_REDUNDANT && fast_up && slow_up {
                (
                    CHOSEN_SUBFLOW_BOTH_REDUNDANT,
                    req.fast_rtt_us.min(req.slow_rtt_us),
                )
            } else if fast_up && req.fast_cwnd_free_bytes >= req.payload_bytes {
                (CHOSEN_SUBFLOW_FAST, req.fast_rtt_us)
            } else if fast_up && slow_up && req.slow_cwnd_free_bytes >= req.payload_bytes {
                if req.policy == MPTCP_SCHED_BLEST {
                    let r = (req.slow_rtt_us / req.fast_rtt_us.max(1)).max(1);
                    if req.payload_bytes.saturating_mul(r) > req.send_window_free_bytes {
                        hol_avoided = 1;
                        self.blest_hol_avoided.fetch_add(1, Ordering::Relaxed);
                        (CHOSEN_SUBFLOW_WAIT_FAST_BLEST, req.fast_rtt_us)
                    } else {
                        (CHOSEN_SUBFLOW_SLOW, req.slow_rtt_us)
                    }
                } else {
                    (CHOSEN_SUBFLOW_SLOW, req.slow_rtt_us)
                }
            } else if !fast_up && slow_up && req.slow_cwnd_free_bytes >= req.payload_bytes {
                (CHOSEN_SUBFLOW_SLOW, req.slow_rtt_us)
            } else {
                return Err(Errno::Eagain);
            };

        req.out_chosen_subflow = chosen_subflow;
        req.out_hol_avoided = hol_avoided;
        req.out_est_delivery_us = est_delivery_us;
        req.out_ect1_preserved = u32::from((req.subflow_flags & SUBFLOW_FLAG_L4S_ECT1) != 0);
        self.sched_decisions.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Creates or updates a bounded (`<= 32`) `MPTCP` session and issues a non-zero 64-bit keyed
    /// `SipHash-2-4` / `HMAC-64` tag over `(boot_secret, session_id, addr_id, addr_v6_hash)`.
    pub fn issue_add_addr_hmac(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        session_id: u32,
        addr_id: u32,
        addr_v6_hash: u64,
    ) -> BsdResult<MptcpSessionSnapshot> {
        if caller_pid == 0 || session_id == 0 {
            return Err(Errno::Einval);
        }

        let tag = compute_add_addr_hmac64(
            self.secret_k0,
            self.secret_k1,
            session_id,
            addr_id,
            addr_v6_hash,
        );

        let mut tbl = self.state.write();
        if let Some(existing) = tbl.find_slot_mut(session_id) {
            if existing.owner_pid != caller_pid && caller_euid != 0 {
                return Err(Errno::Eperm);
            }
            existing.owner_pid = caller_pid;
            existing.addr_id = addr_id;
            existing.addr_v6_hash = addr_v6_hash;
            existing.hmac_tag = tag;
            return Ok(existing.to_snapshot());
        }

        let Some(free_idx) = tbl.slots.iter().position(|s| !s.active) else {
            return Err(Errno::Enomem);
        };
        let slot = MptcpSessionSlot {
            active: true,
            session_id,
            owner_pid: caller_pid,
            addr_id,
            addr_v6_hash,
            hmac_tag: tag,
            active_subflow: CHOSEN_SUBFLOW_FAST,
            failovers: 0,
        };
        tbl.slots[free_idx] = slot;
        Ok(slot.to_snapshot())
    }

    /// Verifies `hmac_tag` against `(session_id, addr_id, addr_v6_hash)` for an active session
    /// (incrementing `hmac_spoof_drops` and returning `Err(Errno::Eperm)` on unknown session or tag
    /// mismatch) and processes `MP_PRIO` failover when `backup_prio == 1`.
    pub fn verify_and_prio(
        &self,
        session_id: u32,
        addr_id: u32,
        backup_prio: u32,
        addr_v6_hash: u64,
        hmac_tag: u64,
    ) -> BsdResult<MptcpSessionSnapshot> {
        let expected_tag = compute_add_addr_hmac64(
            self.secret_k0,
            self.secret_k1,
            session_id,
            addr_id,
            addr_v6_hash,
        );

        let mut tbl = self.state.write();
        let Some(slot) = tbl.find_slot_mut(session_id) else {
            drop(tbl);
            self.hmac_spoof_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        };

        if hmac_tag == 0 || hmac_tag != expected_tag {
            drop(tbl);
            self.hmac_spoof_drops.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }

        match backup_prio {
            MPTCP_BACKUP_PRIO_PRIMARY => {
                slot.active_subflow = CHOSEN_SUBFLOW_FAST;
            }
            MPTCP_BACKUP_PRIO_DEMOTED => {
                slot.active_subflow = CHOSEN_SUBFLOW_SLOW;
                slot.failovers = slot.failovers.saturating_add(1);
                self.backup_failovers.fetch_add(1, Ordering::Relaxed);
            }
            _ => return Err(Errno::Einval),
        }

        slot.addr_id = addr_id;
        slot.addr_v6_hash = addr_v6_hash;
        slot.hmac_tag = expected_tag;
        Ok(slot.to_snapshot())
    }

    /// Updates the kernel-wide default `MPTCP` scheduler policy (`MPSCHED_OP_SET_GLOBAL_POLICY`).
    /// Requires `caller_euid == 0` (`Err(Errno::Eperm)`) and `new_policy` in `1..=3` (`Einval`).
    pub fn set_global_policy(&self, caller_euid: u32, new_policy: u32) -> BsdResult<u32> {
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        if !is_valid_mptcp_policy(new_policy) {
            return Err(Errno::Einval);
        }
        self.default_policy.store(new_policy, Ordering::Relaxed);
        Ok(new_policy)
    }

    /// Returns the currently configured kernel-wide default `MPTCP` scheduler policy (`1..=3`).
    #[inline]
    pub fn default_policy(&self) -> u32 {
        self.default_policy.load(Ordering::Relaxed)
    }

    /// Executes an `MPSCHED_IOC_ADDR_PRIO` (`MptcpAddrHmacSwitchWire`, `40` bytes) request in-place.
    pub fn addr_prio_wire(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        req: &mut MptcpAddrHmacSwitchWire,
    ) -> BsdResult<()> {
        match req.op {
            MPSCHED_OP_ISSUE_ADD_ADDR_HMAC => {
                let snap = self.issue_add_addr_hmac(
                    caller_pid,
                    caller_euid,
                    req.session_id,
                    req.addr_id,
                    req.addr_v6_hash,
                )?;
                req.hmac_tag = snap.hmac_tag;
                req.out_active_subflow = snap.active_subflow;
                req.out_failovers = snap.failovers;
                Ok(())
            }
            MPSCHED_OP_VERIFY_AND_PRIO => {
                let snap = self.verify_and_prio(
                    req.session_id,
                    req.addr_id,
                    req.backup_prio,
                    req.addr_v6_hash,
                    req.hmac_tag,
                )?;
                req.out_active_subflow = snap.active_subflow;
                req.out_failovers = snap.failovers;
                Ok(())
            }
            MPSCHED_OP_SET_GLOBAL_POLICY => {
                self.set_global_policy(caller_euid, req.backup_prio)?;
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Queries a read-only snapshot of `session_id` (`Err(Errno::Enoent)` if not active).
    pub fn get_session(&self, session_id: u32) -> BsdResult<MptcpSessionSnapshot> {
        self.state
            .read()
            .find_slot(session_id)
            .copied()
            .map(MptcpSessionSlot::to_snapshot)
            .ok_or(Errno::Enoent)
    }

    /// Returns a snapshot vector of all currently active `MPTCP` session entries.
    pub fn snapshot_sessions(&self) -> Vec<MptcpSessionSnapshot> {
        self.state
            .read()
            .slots
            .iter()
            .filter(|s| s.active)
            .copied()
            .map(MptcpSessionSlot::to_snapshot)
            .collect()
    }

    /// Buffer-oriented `/dev/mptcpsched` `ioctl` dispatcher supporting:
    /// - `MPSCHED_IOC_SELECT_SEND` (`0xC030_4D01`, `48` bytes)
    /// - `MPSCHED_IOC_ADDR_PRIO` (`0xC028_4D02`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            MPSCHED_IOC_SELECT_SEND => {
                let mut req = MptcpSubflowScheduleWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.select_send_subflow(&mut req)?;
                arg_buf[..MPTCP_SUBFLOW_SCHED_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MPTCP_SUBFLOW_SCHED_WIRE_LEN)
            }
            MPSCHED_IOC_ADDR_PRIO => {
                let mut req = MptcpAddrHmacSwitchWire::decode(arg_buf).ok_or(Errno::Einval)?;
                self.addr_prio_wire(caller_pid, caller_euid, &mut req)?;
                arg_buf[..MPTCP_ADDR_HMAC_WIRE_LEN].copy_from_slice(&req.encode());
                Ok(MPTCP_ADDR_HMAC_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Process-VM-backed `/dev/mptcpsched` character device `ioctl` entry point for `tty_dev_ioctl`.
    pub fn ioctl_dev_mptcpsched(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            MPSCHED_IOC_SELECT_SEND => MPTCP_SUBFLOW_SCHED_WIRE_LEN,
            MPSCHED_IOC_ADDR_PRIO => MPTCP_ADDR_HMAC_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/mptcpsched` status snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/mptcpsched`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Human-readable `/dev/mptcpsched` character device status line.
    pub fn format_status(&self) -> String {
        format!("net_mptcp_blest {}\n", self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.net_mptcp_blest_summary` (`[1, 263]`) telemetry summary string:
    /// `active_sessions={} sched_decisions={} blest_hol_avoided={} backup_failovers={} hmac_spoof_drops={}`
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "active_sessions={} sched_decisions={} blest_hol_avoided={} backup_failovers={} hmac_spoof_drops={}",
            self.active_sessions_count(),
            self.sched_decisions_count(),
            self.blest_hol_avoided_count(),
            self.backup_failovers_count(),
            self.hmac_spoof_drops_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase36Hub` / `Phase37Hub` conventions.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching hub telemetry summary conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `MPTCP` session entries owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.state.write();
        for slot in &mut tbl.slots {
            if slot.active && slot.owner_pid == pid {
                *slot = MptcpSessionSlot::empty();
            }
        }
    }

    /// Resets all active `MPTCP` sessions, default policy, and telemetry counters for testing.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.state.write();
            tbl.slots = [MptcpSessionSlot::empty(); MPSCHED_MAX_SESSIONS];
        }
        self.default_policy
            .store(MPTCP_SCHED_BLEST, Ordering::Relaxed);
        self.sched_decisions.store(0, Ordering::Relaxed);
        self.blest_hol_avoided.store(0, Ordering::Relaxed);
        self.backup_failovers.store(0, Ordering::Relaxed);
        self.hmac_spoof_drops.store(0, Ordering::Relaxed);
    }

    /// Count of currently active `MPTCP` sessions.
    #[inline]
    pub fn active_sessions_count(&self) -> usize {
        self.state.read().active_sessions_count()
    }

    /// Cumulative `MPSCHED_IOC_SELECT_SEND` subflow scheduling decisions executed.
    #[inline]
    pub fn sched_decisions_count(&self) -> u64 {
        self.sched_decisions.load(Ordering::Relaxed)
    }

    /// Cumulative `BLEST` decisions that waited for the fast subflow to prevent HoL window blocking.
    #[inline]
    pub fn blest_hol_avoided_count(&self) -> u64 {
        self.blest_hol_avoided.load(Ordering::Relaxed)
    }

    /// Cumulative authenticated `MP_PRIO` (`backup_prio == 1`) failovers to the slow/backup subflow.
    #[inline]
    pub fn backup_failovers_count(&self) -> u64 {
        self.backup_failovers.load(Ordering::Relaxed)
    }

    /// Cumulative `VERIFY_AND_PRIO` requests dropped due to unknown session or `ADD_ADDR` HMAC mismatch.
    #[inline]
    pub fn hmac_spoof_drops_count(&self) -> u64 {
        self.hmac_spoof_drops.load(Ordering::Relaxed)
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
