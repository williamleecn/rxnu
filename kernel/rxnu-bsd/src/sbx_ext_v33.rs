#![forbid(unsafe_code)]

//! Stage M170 (`v33.0.0` 170-Milestone & 34-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `Sandbox Extension` Keyed-HMAC Capability Delegation Tokens &
//! `MACF` Multi-Policy Unanimous Veto Arbiter (`/dev/sbxext`):
//! - Bounded `SBX_EXT_MAX_LEASES` (`64`) Non-Storage Capability Delegation Lease Table
//!   (`SBX_EXT_CLASS_MACH_BOOTSTRAP`, `SBX_EXT_CLASS_IOKIT_CLIENT`,
//!   `SBX_EXT_CLASS_POSIX_SHM_SEM`, `SBX_EXT_CLASS_NET_BIND`)
//! - RFC 2104 `HMAC-SHA256-64` Keyed Capability Authentication Tag Generation & Constant-Time
//!   Tag Verification (`(slot.hmac_tag ^ in_hmac_tag) == 0`), Anti-Spoofing `PID_BOUND`
//!   (`caller_pid == slot.target_pid`) & `ONE_SHOT` (`consumed_count == 0`) Enforcement
//! - `MACF` 4-Policy (`Seatbelt` + `AMFI/LWCR` + `EndpointSecurity` + `RunningBoard`)
//!   Unanimous-Allow / Any-Deny-Wins Arbiter (`SBXEXT_IOC_MACF_EVAL`)
//! - Character Device `/dev/sbxext` (`ioctl`, `ioctl_dev_sbxext`, `read_at`), `on_process_exit`,
//!   and `sysctl [1, 251]` (`kern.sbx_ext_v33_summary`).

pub use crate::sbx_ext_v33_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_crypto::hmac_sha256;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/sbxext` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_SBX_EXT_V33: SbxExtV33Subsystem = SbxExtV33Subsystem::new();

/// Read-only snapshot of an active Darwin `Sandbox Extension` capability delegation lease.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SbxExtLeaseSnapshot {
    pub token_id: u64,
    pub issuer_pid: u32,
    pub target_pid: u32,
    pub ext_class: u8,
    pub flags: u32,
    pub resource_hash: u64,
    pub hmac_tag: u64,
    pub consumed_count: u32,
    pub consumer_pid: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SbxExtLeaseEntry {
    token_id: u64,
    issuer_pid: u32,
    target_pid: u32,
    ext_class: u8,
    flags: u32,
    resource_hash: u64,
    hmac_tag: u64,
    consumed_count: u32,
    consumer_pid: Option<u32>,
}

struct SbxExtTable {
    secret_key: [u8; 32],
    next_token_id: u64,
    leases: Vec<SbxExtLeaseEntry>,
}

impl SbxExtTable {
    const fn new() -> Self {
        Self {
            secret_key: SBX_EXT_DEFAULT_HMAC_KEY,
            next_token_id: 1,
            leases: Vec::new(),
        }
    }

    fn alloc_token_id(&mut self) -> BsdResult<u64> {
        let start = if self.next_token_id == 0 {
            1
        } else {
            self.next_token_id
        };
        let mut candidate = start;
        loop {
            if candidate != 0 && !self.leases.iter().any(|s| s.token_id == candidate) {
                self.next_token_id = if candidate == u64::MAX {
                    1
                } else {
                    candidate + 1
                };
                return Ok(candidate);
            }
            candidate = if candidate == u64::MAX {
                1
            } else {
                candidate + 1
            };
            if candidate == start {
                return Err(Errno::Enomem);
            }
        }
    }
}

#[inline]
fn compute_keyed_hmac_tag(
    secret_key: &[u8; 32],
    token_id: u64,
    ext_class: u8,
    target_pid: u32,
    flags: u32,
    resource_hash: u64,
) -> u64 {
    let mut msg = [0u8; 25];
    msg[0..8].copy_from_slice(&token_id.to_le_bytes());
    msg[8] = ext_class;
    msg[9..13].copy_from_slice(&target_pid.to_le_bytes());
    msg[13..17].copy_from_slice(&flags.to_le_bytes());
    msg[17..25].copy_from_slice(&resource_hash.to_le_bytes());

    let digest = hmac_sha256(secret_key, &msg);
    let tag = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    if tag == 0 {
        1
    } else {
        tag
    }
}

#[inline]
const fn constant_time_tag_eq(expected: u64, provided: u64) -> bool {
    (expected ^ provided) == 0
}

/// Kernel-wide Stage M170 (`v33.0.0` Major GA) Darwin 24.2 `Sandbox Extension` Keyed-HMAC
/// Capability Delegation & `MACF` Multi-Policy Unanimous Veto Arbiter (`/dev/sbxext`).
pub struct SbxExtV33Subsystem {
    table: IrqRwLock<SbxExtTable>,
    tokens_issued: AtomicU64,
    tokens_consumed: AtomicU64,
    macf_allows: AtomicU64,
    denials: AtomicU64,
}

impl Default for SbxExtV33Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl SbxExtV33Subsystem {
    /// Const-constructible `SbxExtV33Subsystem` with empty capability lease table and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(SbxExtTable::new()),
            tokens_issued: AtomicU64::new(0),
            tokens_consumed: AtomicU64::new(0),
            macf_allows: AtomicU64::new(0),
            denials: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/sbxext` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `SBXEXT_IOC_ISSUE_CONSUME` (`0xC028_5801`, `40` bytes)
    /// - `SBXEXT_IOC_MACF_EVAL` (`0xC018_5802`, `24` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            SBXEXT_IOC_ISSUE_CONSUME => {
                let mut wire = SbxExtTokenWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match wire.op {
                    SBX_OP_ISSUE_TOKEN => {
                        let (token_id, hmac_tag, active_leases) = self.issue_token_raw(
                            caller_pid,
                            caller_euid,
                            wire.ext_class,
                            wire.target_pid,
                            wire.flags,
                            wire.resource_hash_or_token_id,
                        )?;
                        wire.resource_hash_or_token_id = token_id;
                        wire.hmac_tag = hmac_tag;
                        wire.out_active_leases = active_leases;
                        wire.out_consumed_ok = 0;
                        wire.encode_into(arg_buf);
                        Ok(SBX_EXT_TOKEN_WIRE_LEN)
                    }
                    SBX_OP_CONSUME_TOKEN => {
                        let active_leases = self.consume_token_raw(
                            caller_pid,
                            wire.resource_hash_or_token_id,
                            wire.hmac_tag,
                        )?;
                        wire.out_active_leases = active_leases;
                        wire.out_consumed_ok = 1;
                        wire.encode_into(arg_buf);
                        Ok(SBX_EXT_TOKEN_WIRE_LEN)
                    }
                    SBX_OP_REVOKE_TOKEN => {
                        let active_leases = self.revoke_token_raw(
                            caller_pid,
                            caller_euid,
                            wire.resource_hash_or_token_id,
                        )?;
                        wire.out_active_leases = active_leases;
                        wire.out_consumed_ok = 0;
                        wire.encode_into(arg_buf);
                        Ok(SBX_EXT_TOKEN_WIRE_LEN)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            SBXEXT_IOC_MACF_EVAL => {
                let mut wire = MacfMultiplexEvalWire::decode(arg_buf).ok_or(Errno::Einval)?;
                if wire.active_policies_mask == 0
                    || (wire.active_policies_mask & !MACF_POL_ALL_MASK) != 0
                    || wire.hook_op_id == 0
                {
                    return Err(Errno::Einval);
                }

                let blocking = (wire.explicit_veto_mask & wire.active_policies_mask)
                    | (wire.active_policies_mask & !wire.allow_votes_mask);
                if blocking == 0 {
                    self.macf_allows.fetch_add(1, Ordering::Relaxed);
                    wire.out_winning_veto_pol = 0;
                    wire.out_unanimous_allow = 1;
                    wire.encode_into(arg_buf);
                    Ok(MACF_MULTIPLEX_WIRE_LEN)
                } else {
                    let winning_veto = 1u32 << blocking.trailing_zeros();
                    wire.out_winning_veto_pol = winning_veto;
                    wire.out_unanimous_allow = 0;
                    wire.encode_into(arg_buf);
                    self.denials.fetch_add(1, Ordering::Relaxed);
                    Err(Errno::Eperm)
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Issues a new keyed-HMAC capability delegation token lease:
    /// - Requires `caller_euid == 0` (else increments `denials` and returns `Err(Errno::Eperm)`).
    /// - Validates `ext_class` in `1..=4`, `(flags & !SBX_TOKEN_FLAGS_ALL_MASK) == 0`,
    ///   `resource_hash != 0`, and `target_pid != 0` when `SBX_TOKEN_FLAG_PID_BOUND` is set.
    /// - Enforces `SBX_EXT_MAX_LEASES` (`64`) table capacity (`Err(Errno::Enomem)` when full).
    /// - Returns `Ok((token_id, hmac_tag, active_leases))`.
    pub fn issue_token_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        ext_class: u8,
        target_pid: u32,
        flags: u32,
        resource_hash: u64,
    ) -> BsdResult<(u64, u64, u32)> {
        if caller_euid != 0 {
            self.denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        if !is_valid_sbx_ext_class(ext_class)
            || (flags & !SBX_TOKEN_FLAGS_ALL_MASK) != 0
            || resource_hash == 0
            || ((flags & SBX_TOKEN_FLAG_PID_BOUND) != 0 && target_pid == 0)
        {
            return Err(Errno::Einval);
        }

        let (token_id, hmac_tag, active_leases) = {
            let mut tbl = self.table.write();
            if tbl.leases.len() >= SBX_EXT_MAX_LEASES {
                return Err(Errno::Enomem);
            }
            let id = tbl.alloc_token_id()?;
            let tag = compute_keyed_hmac_tag(
                &tbl.secret_key,
                id,
                ext_class,
                target_pid,
                flags,
                resource_hash,
            );
            tbl.leases.push(SbxExtLeaseEntry {
                token_id: id,
                issuer_pid: caller_pid,
                target_pid,
                ext_class,
                flags,
                resource_hash,
                hmac_tag: tag,
                consumed_count: 0,
                consumer_pid: None,
            });
            let count = tbl.leases.len() as u32;
            (id, tag, count)
        };

        self.tokens_issued.fetch_add(1, Ordering::Relaxed);
        Ok((token_id, hmac_tag, active_leases))
    }

    /// Authenticates and consumes an active capability delegation token lease for `caller_pid`:
    /// - Missing `token_id`, mismatched `in_hmac_tag`, `PID_BOUND` mismatch (`caller_pid != slot.target_pid`),
    ///   or `ONE_SHOT` replay (`slot.consumed_count > 0`) increments `denials` and returns `Err(Errno::Eperm)`.
    /// - On success increments `slot.consumed_count`, records `slot.consumer_pid = Some(caller_pid)`,
    ///   increments `tokens_consumed`, and returns `Ok(active_leases)`.
    pub fn consume_token_raw(
        &self,
        caller_pid: u32,
        token_id: u64,
        in_hmac_tag: u64,
    ) -> BsdResult<u32> {
        let active_leases = {
            let mut tbl = self.table.write();
            let Some(idx) = tbl.leases.iter().position(|s| s.token_id == token_id) else {
                drop(tbl);
                self.denials.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            };
            let slot = &tbl.leases[idx];
            if !constant_time_tag_eq(slot.hmac_tag, in_hmac_tag)
                || ((slot.flags & SBX_TOKEN_FLAG_PID_BOUND) != 0 && caller_pid != slot.target_pid)
                || ((slot.flags & SBX_TOKEN_FLAG_ONE_SHOT) != 0 && slot.consumed_count > 0)
            {
                drop(tbl);
                self.denials.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            }
            tbl.leases[idx].consumed_count = tbl.leases[idx].consumed_count.saturating_add(1);
            tbl.leases[idx].consumer_pid = Some(caller_pid);
            tbl.leases.len() as u32
        };

        self.tokens_consumed.fetch_add(1, Ordering::Relaxed);
        Ok(active_leases)
    }

    /// Revokes an active capability delegation token lease:
    /// - Returns `Err(Errno::Enoent)` if `token_id` does not exist.
    /// - Requires `caller_euid == 0 || caller_pid == slot.issuer_pid || Some(caller_pid) == slot.consumer_pid`
    ///   (else increments `denials` and returns `Err(Errno::Eperm)`).
    /// - Removes the lease slot and returns `Ok(active_leases)`.
    pub fn revoke_token_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        token_id: u64,
    ) -> BsdResult<u32> {
        let mut tbl = self.table.write();
        let idx = tbl
            .leases
            .iter()
            .position(|s| s.token_id == token_id)
            .ok_or(Errno::Enoent)?;
        let slot = &tbl.leases[idx];
        let authorized = caller_euid == 0
            || caller_pid == slot.issuer_pid
            || Some(caller_pid) == slot.consumer_pid;
        if !authorized {
            drop(tbl);
            self.denials.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        tbl.leases.remove(idx);
        Ok(tbl.leases.len() as u32)
    }

    /// Services VFS `/dev/sbxext` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_sbxext(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            SBXEXT_IOC_ISSUE_CONSUME => SBX_EXT_TOKEN_WIRE_LEN,
            SBXEXT_IOC_MACF_EVAL => MACF_MULTIPLEX_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        match self.ioctl(proc.pid, caller_euid, cmd, &mut raw) {
            Ok(_) => {
                Self::write_user(proc, ptr, &raw)?;
                Ok(0)
            }
            Err(Errno::Eperm) if cmd == SBXEXT_IOC_MACF_EVAL => {
                let _ = Self::write_user(proc, ptr, &raw);
                Err(Errno::Eperm)
            }
            Err(e) => Err(e),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/sbxext` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/sbxext`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/sbxext` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!("dev={} {}\n", DEV_SBXEXT_PATH, self.format_sysctl_summary())
    }

    /// Formats `sysctl kern.sbx_ext_v33_summary` (`[1, 251]`) exact `v33.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_leases={} tokens_issued={} tokens_consumed={} macf_allows={} denials={}",
            RXNU_V33_RELEASE_TAG,
            RXNU_V33_MILESTONE_COUNT,
            RXNU_V33_VTD_DOMAINS,
            RXNU_V33_XNU_BSD_SYSCALLS,
            RXNU_V33_XNU_BSD_SYSCALLS,
            self.active_leases_count(),
            self.tokens_issued_count(),
            self.tokens_consumed_count(),
            self.macf_allows_count(),
            self.denials_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase34Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active `Sandbox Extension` leases where `pid` is the issuer, target, or consumer.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.leases.retain(|slot| {
            slot.issuer_pid != pid
                && slot.target_pid != pid
                && slot.consumer_pid != Some(pid)
        });
    }

    /// Resets all active capability leases, token ID allocator, HMAC secret key, and telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.secret_key = SBX_EXT_DEFAULT_HMAC_KEY;
            tbl.next_token_id = 1;
            tbl.leases.clear();
        }
        self.tokens_issued.store(0, Ordering::Relaxed);
        self.tokens_consumed.store(0, Ordering::Relaxed);
        self.macf_allows.store(0, Ordering::Relaxed);
        self.denials.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently active `Sandbox Extension` capability delegation leases.
    pub fn snapshot_leases(&self) -> Vec<SbxExtLeaseSnapshot> {
        self.table
            .read()
            .leases
            .iter()
            .map(|s| SbxExtLeaseSnapshot {
                token_id: s.token_id,
                issuer_pid: s.issuer_pid,
                target_pid: s.target_pid,
                ext_class: s.ext_class,
                flags: s.flags,
                resource_hash: s.resource_hash,
                hmac_tag: s.hmac_tag,
                consumed_count: s.consumed_count,
                consumer_pid: s.consumer_pid,
            })
            .collect()
    }

    #[inline]
    pub fn active_leases_count(&self) -> usize {
        self.table.read().leases.len()
    }

    #[inline]
    pub fn tokens_issued_count(&self) -> u64 {
        self.tokens_issued.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn tokens_consumed_count(&self) -> u64 {
        self.tokens_consumed.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn macf_allows_count(&self) -> u64 {
        self.macf_allows.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn denials_count(&self) -> u64 {
        self.denials.load(Ordering::Relaxed)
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
