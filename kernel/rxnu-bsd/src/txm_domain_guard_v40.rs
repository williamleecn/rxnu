#![forbid(unsafe_code)]

//! Quadragesimal Phase XLI Stage M205 (`v40.0.0` 40th-Major-Release, 205-Milestone
//! & 41-VT-d-Domain Major Architecture GA!) — Darwin 24.2 `TXM / SPTM` Trusted
//! Execution Monitor & Cross-Domain Physical Frame / IOMMU Ownership Exclusivity
//! Guard (`/dev/txmguard`):
//! - Bounded `TXM_MAX_ACTIVE_FRAMES` (`64`) SPTM Physical Frame Ownership Table
//!   enforcing 4 KiB physical page alignment, physical frame & `frame_id`
//!   exclusivity, root-only (`caller_euid == 0`) `KERNEL_RO_PTABLE` binding, and
//!   VT-d domain `1..=41` DMA pin accounting (`TXM_IOC_BIND_RETYPE`)
//! - Strict SPTM Cross-Domain Retype State Machine blocking direct `Typed -> Typed`
//!   transitions (e.g. `IOMMU_DMA_PINNED -> USER_EXEC_CODE` DMA-to-Code attacks),
//!   retypes while `pin_count > 0`, and forged `SipHash-2-4` ownership tokens
//!   (`Errno::Eperm` + `txm_retype_traps`), permitting only authenticated unpinned
//!   `Typed -> SPTM_FRAME_FREE_UNTYPED` scrubbing (`valid_retypes`)
//! - Cross-Domain Invariant Attestation (`TXM_IOC_AUDIT_INVARIANT`) verifying
//!   `milestones == 205`, `vtd_domains == 41`, `bsd_syscalls == 455`, and live
//!   frame ownership token integrity
//! - Character Device `/dev/txmguard` (`ioctl`, `ioctl_dev_txmguard`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 286]`
//!   (`kern.txm_domain_guard_v40_summary`).

#[path = "txm_domain_guard_v40_ext.rs"]
mod txm_domain_guard_v40_ext;
#[path = "txm_domain_guard_v40_p64.rs"]
mod txm_domain_guard_v40_p64;

pub use crate::txm_domain_guard_v40_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Compatibility alias for `BsdProcess`.
pub type Process = BsdProcess;

/// Global static `/dev/txmguard` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_TXM_DOMAIN_GUARD_V40: TxmDomainGuardV40Subsystem =
    TxmDomainGuardV40Subsystem::new();

/// Read-only diagnostic snapshot of an active typed SPTM physical frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SptmFrameSnapshot {
    pub owner_pid: u32,
    pub frame_id: u32,
    pub frame_type: u8,
    pub pin_count: u8,
    pub vtd_domain: u16,
    pub flags: u32,
    pub phys_addr: u64,
    pub bind_seq: u64,
    pub ownership_token64: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SptmFrameRecord {
    owner_pid: u32,
    frame_id: u32,
    frame_type: u8,
    pin_count: u8,
    vtd_domain: u16,
    flags: u32,
    phys_addr: u64,
    bind_seq: u64,
    ownership_token64: u64,
}

impl SptmFrameRecord {
    #[inline]
    const fn to_snapshot(self) -> SptmFrameSnapshot {
        SptmFrameSnapshot {
            owner_pid: self.owner_pid,
            frame_id: self.frame_id,
            frame_type: self.frame_type,
            pin_count: self.pin_count,
            vtd_domain: self.vtd_domain,
            flags: self.flags,
            phys_addr: self.phys_addr,
            bind_seq: self.bind_seq,
            ownership_token64: self.ownership_token64,
        }
    }
}

struct TxmDomainGuardTable {
    boot_k0: u64,
    boot_k1: u64,
    next_seq: u64,
    active_frames: Vec<SptmFrameRecord>,
}

impl TxmDomainGuardTable {
    const fn new() -> Self {
        Self {
            boot_k0: TXM_DEFAULT_BOOT_K0,
            boot_k1: TXM_DEFAULT_BOOT_K1,
            next_seq: 0,
            active_frames: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M205 (`v40.0.0` Quadragesimal Major GA) Darwin 24.2
/// `TXM / SPTM` Trusted Execution Monitor & Cross-Domain Physical Frame / IOMMU
/// Ownership Exclusivity Guard (`/dev/txmguard`).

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
fn count_active_pid_items(tbl: &TxmDomainGuardTable) -> usize {
    tbl.active_frames.len()
}

pub struct TxmDomainGuardV40Subsystem {
    table: ActiveTrackedLock<TxmDomainGuardTable>,
    frames_bound: AtomicU64,
    valid_retypes: AtomicU64,
    txm_retype_traps: AtomicU64,
}

impl Default for TxmDomainGuardV40Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl TxmDomainGuardV40Subsystem {
    /// Const-constructible `TxmDomainGuardV40Subsystem` with per-boot SipHash-2-4 secret keys,
    /// empty SPTM active frame table, and zeroed counters.
    pub const fn new() -> Self {
        Self {
            table: ActiveTrackedLock::new(TxmDomainGuardTable::new(), count_active_pid_items),
            frames_bound: AtomicU64::new(0),
            valid_retypes: AtomicU64::new(0),
            txm_retype_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/txmguard` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `TXM_IOC_BIND_RETYPE` (`0xC030_5801`, `48` bytes)
    /// - `TXM_IOC_AUDIT_INVARIANT` (`0xC028_5802`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            TXM_IOC_BIND_RETYPE => {
                let mut wire = TxmFrameTypeBindWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.bind_retype_raw(
                    caller_pid,
                    caller_euid,
                    wire.op,
                    wire.frame_id,
                    wire.target_type,
                    wire.pin_count,
                    wire.vtd_domain,
                    wire.flags,
                    wire.phys_addr,
                    wire.in_ownership_token64,
                ) {
                    Ok((out_tok, active_cnt, traps)) => {
                        wire.out_ownership_token64 = out_tok;
                        wire.out_active_frames = active_cnt;
                        wire.out_retype_traps = traps;
                        wire.encode_into(arg_buf);
                        Ok(TXM_FRAME_TYPE_BIND_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_ownership_token64 = 0;
                        wire.out_active_frames = self.active_frames_count() as u32;
                        wire.out_retype_traps = self.txm_retype_traps_count() as u32;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            TXM_IOC_AUDIT_INVARIANT => {
                let mut wire = TxmCrossDomainAuditWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (digest, verified, traps) = self.audit_invariant_raw(
                    wire.expected_milestones,
                    wire.expected_vtd_domains,
                    wire.expected_bsd_syscalls,
                    wire.probe_frame_id,
                    wire.audit_nonce,
                )?;
                wire.out_attest_digest64 = digest;
                wire.out_verified_invariants = verified;
                wire.out_retype_traps = traps;
                wire.encode_into(arg_buf);
                Ok(TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN)
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Executes `TXM_IOC_AUDIT_INVARIANT`:
    /// - Validates `expected_milestones == 205`, `expected_vtd_domains == 41`, and
    ///   `expected_bsd_syscalls == 455` (`Err(Errno::Einval)` on any mismatch).
    /// - Audits every active SPTM frame's 4 KiB physical page alignment, VT-d domain bounds,
    ///   and constant-time `SipHash-2-4` `ownership_token64` integrity (`Err(Errno::Eperm)` +
    ///   `txm_retype_traps += 1` if in-kernel token corruption is detected).
    /// - Returns `(out_attest_digest64, 41, current_retype_traps)`.
    pub fn audit_invariant_raw(
        &self,
        expected_milestones: u32,
        expected_vtd_domains: u32,
        expected_bsd_syscalls: u32,
        probe_frame_id: u32,
        audit_nonce: u64,
    ) -> BsdResult<(u64, u32, u32)> {
        if expected_milestones != RXNU_V40_MILESTONE_COUNT
            || expected_vtd_domains != RXNU_V40_VTD_DOMAIN_COUNT
            || expected_bsd_syscalls != RXNU_V40_XNU_BSD_SYSCALL_COUNT
        {
            return Err(Errno::Einval);
        }

        let digest_opt = {
            let tbl = self.table.read();
            let mut chain_acc = 0x5458_4D34_3053_5054_u64;
            let mut probed_tok = 0u64;
            let mut all_intact = true;

            for rec in &tbl.active_frames {
                let expected_tok = siphash24_txm_ownership_token(
                    tbl.boot_k0,
                    tbl.boot_k1,
                    rec.owner_pid,
                    rec.frame_id,
                    rec.phys_addr,
                    rec.frame_type,
                    rec.vtd_domain,
                    rec.bind_seq,
                );
                if !constant_time_u64_eq(rec.ownership_token64, expected_tok)
                    || !is_page_aligned_nonzero_pa(rec.phys_addr)
                    || rec.vtd_domain > TXM_MAX_VTD_DOMAIN
                {
                    all_intact = false;
                    break;
                }
                if probe_frame_id != 0 && rec.frame_id == probe_frame_id {
                    probed_tok = rec.ownership_token64;
                }
                chain_acc = chain_acc.rotate_left(11)
                    ^ rec.ownership_token64
                    ^ rec.phys_addr
                    ^ ((rec.frame_type as u64) << 48)
                    ^ ((rec.vtd_domain as u64) << 32)
                    ^ (rec.pin_count as u64);
            }

            if all_intact {
                Some(siphash24_txm_audit_digest(
                    tbl.boot_k0,
                    tbl.boot_k1,
                    expected_milestones,
                    expected_vtd_domains,
                    expected_bsd_syscalls,
                    probe_frame_id,
                    audit_nonce,
                    tbl.active_frames.len() as u32,
                    probed_tok,
                    chain_acc,
                ))
            } else {
                None
            }
        };

        match digest_opt {
            Some(digest) => Ok((
                digest,
                TXM_VERIFIED_INVARIANT_COUNT,
                self.txm_retype_traps_count() as u32,
            )),
            None => {
                self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                Err(Errno::Eperm)
            }
        }
    }
}
