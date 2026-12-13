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

pub use crate::txm_domain_guard_v40_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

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
pub struct TxmDomainGuardV40Subsystem {
    table: IrqRwLock<TxmDomainGuardTable>,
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
            table: IrqRwLock::new(TxmDomainGuardTable::new()),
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

    /// Executes `TXM_IOC_BIND_RETYPE` (`BIND_FRAME = 1`, `RETYPE_FRAME = 2`, `UNPIN_DMA = 3`):
    /// - `TXM_OP_BIND_FRAME (1)`: validates `caller_pid != 0`, `frame_id != 0`, `target_type` in `1..=4`,
    ///   4 KiB-aligned non-zero `phys_addr`, `vtd_domain <= 41` (and for `IOMMU_DMA_PINNED`,
    ///   `vtd_domain` in `1..=41` & `pin_count >= 1`) (`Einval`); enforces `caller_euid == 0` for
    ///   `KERNEL_RO_PTABLE` and physical frame / `frame_id` exclusivity (`Eperm` + `txm_retype_traps`);
    ///   enforces `TXM_MAX_ACTIVE_FRAMES` (`64`, `Enomem`); returns `(token64, active_frames, traps)`.
    /// - `TXM_OP_RETYPE_FRAME (2)`: validates `caller_pid != 0`, `frame_id != 0`, `target_type <= 4`,
    ///   4 KiB-aligned `phys_addr` (`Einval`); traps (`Eperm` + `txm_retype_traps`) on unknown frame,
    ///   non-owner (unless root), mismatched `phys_addr`, forged `in_ownership_token64`, `pin_count > 0`,
    ///   or direct cross-domain `Typed -> Typed` (`target_type != SPTM_FRAME_FREE_UNTYPED`); on valid
    ///   `Typed (pin_count == 0) -> FREE_UNTYPED (0)`, frees slot and increments `valid_retypes`.
    /// - `TXM_OP_UNPIN_DMA (3)`: clears `pin_count = 0` on an owned `IOMMU_DMA_PINNED` frame given valid
    ///   `in_ownership_token64`; traps (`Eperm` + `txm_retype_traps`) on forged token, non-owner, or non-DMA frame.
    #[allow(clippy::too_many_arguments)]
    pub fn bind_retype_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        op: u32,
        frame_id: u32,
        target_type: u8,
        pin_count: u8,
        vtd_domain: u16,
        flags: u32,
        phys_addr: u64,
        in_ownership_token64: u64,
    ) -> BsdResult<(u64, u32, u32)> {
        if caller_pid == 0 || frame_id == 0 || !is_valid_txm_op(op) {
            return Err(Errno::Einval);
        }

        match op {
            TXM_OP_BIND_FRAME => {
                if !is_valid_typed_sptm_frame(target_type)
                    || !is_page_aligned_nonzero_pa(phys_addr)
                    || vtd_domain > TXM_MAX_VTD_DOMAIN
                {
                    return Err(Errno::Einval);
                }
                if target_type == SPTM_FRAME_IOMMU_DMA_PINNED
                    && (vtd_domain == 0 || pin_count == 0)
                {
                    return Err(Errno::Einval);
                }
                if target_type == SPTM_FRAME_KERNEL_RO_PTABLE && caller_euid != 0 {
                    let traps = self.txm_retype_traps.fetch_add(1, Ordering::Relaxed) + 1;
                    let _ = traps;
                    return Err(Errno::Eperm);
                }

                let (tok, active_cnt) = {
                    let mut tbl = self.table.write();
                    if tbl
                        .active_frames
                        .iter()
                        .any(|r| r.frame_id == frame_id || r.phys_addr == phys_addr)
                    {
                        drop(tbl);
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        return Err(Errno::Eperm);
                    }
                    if tbl.active_frames.len() >= TXM_MAX_ACTIVE_FRAMES {
                        return Err(Errno::Enomem);
                    }
                    tbl.next_seq = tbl.next_seq.wrapping_add(1).max(1);
                    let seq = tbl.next_seq;
                    let token = siphash24_txm_ownership_token(
                        tbl.boot_k0,
                        tbl.boot_k1,
                        caller_pid,
                        frame_id,
                        phys_addr,
                        target_type,
                        vtd_domain,
                        seq,
                    );
                    tbl.active_frames.push(SptmFrameRecord {
                        owner_pid: caller_pid,
                        frame_id,
                        frame_type: target_type,
                        pin_count,
                        vtd_domain,
                        flags,
                        phys_addr,
                        bind_seq: seq,
                        ownership_token64: token,
                    });
                    (token, tbl.active_frames.len() as u32)
                };

                self.frames_bound.fetch_add(1, Ordering::Relaxed);
                Ok((tok, active_cnt, self.txm_retype_traps_count() as u32))
            }
            TXM_OP_RETYPE_FRAME => {
                if !is_valid_sptm_frame_type(target_type)
                    || !is_page_aligned_pa(phys_addr)
                    || vtd_domain > TXM_MAX_VTD_DOMAIN
                {
                    return Err(Errno::Einval);
                }

                let active_after = {
                    let mut tbl = self.table.write();
                    if let Some(idx) = tbl
                        .active_frames
                        .iter()
                        .position(|r| r.frame_id == frame_id)
                    {
                        let rec = tbl.active_frames[idx];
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
                        let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
                        let pa_ok =
                            phys_addr == 0 || constant_time_u64_eq(phys_addr, rec.phys_addr);
                        let tok_ok = constant_time_ownership_token_match(
                            rec.ownership_token64,
                            in_ownership_token64,
                            expected_tok,
                        );
                        let unpinned_ok = rec.pin_count == 0;
                        let target_free_ok = target_type == SPTM_FRAME_FREE_UNTYPED;

                        if owner_ok && pa_ok && tok_ok && unpinned_ok && target_free_ok {
                            tbl.active_frames.remove(idx);
                            Some(tbl.active_frames.len() as u32)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                match active_after {
                    Some(cnt) => {
                        self.valid_retypes.fetch_add(1, Ordering::Relaxed);
                        Ok((0, cnt, self.txm_retype_traps_count() as u32))
                    }
                    None => {
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        Err(Errno::Eperm)
                    }
                }
            }
            TXM_OP_UNPIN_DMA => {
                if !is_page_aligned_pa(phys_addr) {
                    return Err(Errno::Einval);
                }

                let unpin_res = {
                    let mut tbl = self.table.write();
                    if let Some(idx) = tbl
                        .active_frames
                        .iter()
                        .position(|r| r.frame_id == frame_id)
                    {
                        let rec = tbl.active_frames[idx];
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
                        let owner_ok = rec.owner_pid == caller_pid || caller_euid == 0;
                        let pa_ok =
                            phys_addr == 0 || constant_time_u64_eq(phys_addr, rec.phys_addr);
                        let tok_ok = constant_time_ownership_token_match(
                            rec.ownership_token64,
                            in_ownership_token64,
                            expected_tok,
                        );
                        let dma_type_ok = rec.frame_type == SPTM_FRAME_IOMMU_DMA_PINNED;

                        if owner_ok && pa_ok && tok_ok && dma_type_ok {
                            tbl.active_frames[idx].pin_count = 0;
                            Some((rec.ownership_token64, tbl.active_frames.len() as u32))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                };

                match unpin_res {
                    Some((tok, cnt)) => Ok((tok, cnt, self.txm_retype_traps_count() as u32)),
                    None => {
                        self.txm_retype_traps.fetch_add(1, Ordering::Relaxed);
                        Err(Errno::Eperm)
                    }
                }
            }
            _ => Err(Errno::Einval),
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

    /// Simulates an in-kernel `ownership_token64` corruption on an active SPTM frame for
    /// deterministic SipHash-2-4 tamper auditing; returns `true` if found and updated.
    pub fn corrupt_live_ownership_token_for_audit(&self, frame_id: u32, forged_tok: u64) -> bool {
        let mut tbl = self.table.write();
        if let Some(slot) = tbl
            .active_frames
            .iter_mut()
            .find(|r| r.frame_id == frame_id)
        {
            slot.ownership_token64 = forged_tok;
            true
        } else {
            false
        }
    }

    /// Services VFS `/dev/txmguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_txmguard(
        &self,
        cmd: u64,
        arg_uptr: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            TXM_IOC_BIND_RETYPE => TXM_FRAME_TYPE_BIND_WIRE_LEN,
            TXM_IOC_AUDIT_INVARIANT => TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == TXM_IOC_BIND_RETYPE => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/txmguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/txmguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/txmguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_TXMGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.txm_domain_guard_v40_summary` (`[1, 286]`) exact `v40.0.0` Quadragesimal GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_frames={} frames_bound={} valid_retypes={} txm_retype_traps={}",
            RXNU_V40_RELEASE_VERSION,
            RXNU_V40_MILESTONE_COUNT,
            RXNU_V40_VTD_DOMAIN_COUNT,
            RXNU_V40_XNU_BSD_SYSCALL_COUNT,
            RXNU_V40_XNU_BSD_SYSCALL_COUNT,
            self.active_frames_count(),
            self.frames_bound_count(),
            self.valid_retypes_count(),
            self.txm_retype_traps_count(),
        )
    }

    /// Canonical summary formatter invoked by `sysctl [1, 286]` (`kern.txm_domain_guard_v40_summary`).
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase41Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active SPTM typed physical frames owned by `pid` upon process exit.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.active_frames.retain(|rec| rec.owner_pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, sequence counter, SPTM active frame table, and counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = TXM_DEFAULT_BOOT_K0;
            tbl.boot_k1 = TXM_DEFAULT_BOOT_K1;
            tbl.next_seq = 0;
            tbl.active_frames.clear();
        }
        self.frames_bound.store(0, Ordering::Relaxed);
        self.valid_retypes.store(0, Ordering::Relaxed);
        self.txm_retype_traps.store(0, Ordering::Relaxed);
    }

    /// Returns read-only snapshots of all currently active typed SPTM physical frames.
    pub fn snapshot_active_frames(&self) -> Vec<SptmFrameSnapshot> {
        self.table
            .read()
            .active_frames
            .iter()
            .copied()
            .map(SptmFrameRecord::to_snapshot)
            .collect()
    }

    #[inline]
    pub fn active_frames_count(&self) -> usize {
        self.table.read().active_frames.len()
    }

    #[inline]
    pub fn frames_bound_count(&self) -> u64 {
        self.frames_bound.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn valid_retypes_count(&self) -> u64 {
        self.valid_retypes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn txm_retype_traps_count(&self) -> u64 {
        self.txm_retype_traps.load(Ordering::Relaxed)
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
