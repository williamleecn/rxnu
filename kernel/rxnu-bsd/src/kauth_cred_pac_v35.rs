#![forbid(unsafe_code)]

//! Stage M180 (`v35.0.0` 180-Milestone & 36-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 Read-Only `ucred` Integrity Seal & Anti-Privilege-Escalation
//! `uid=0` Mutation Trap (`/dev/credguard`):
//! - Bounded `CRED_MAX_ANCHORED_PROCS` (`64`) Read-Only `kauth_cred` PAC/SipHash-2-4
//!   Integrity Anchor Table (`CGUARD_IOC_SEAL_ANCHOR`) supporting process credential
//!   anchoring (`CRED_SEAL_OP_ANCHOR_PROC`), strict monotone privilege drop
//!   (`CRED_SEAL_OP_MONOTONE_DROP`) trapping `uid=0` / downward `euid` escalation attempts
//!   with `EPERM` + `escalation_traps`, and root-only unanchoring (`CRED_SEAL_OP_UNANCHOR`)
//! - Constant-Time `ucred` Mutation Audit & Anti-Privilege-Escalation Trap
//!   (`CGUARD_IOC_VERIFY_MUTATION`) catching direct kernel memory `ucred` overwrites
//!   (`observed_euid = 0`) and forged PAC tags with `(out_integrity_ok = 0, out_escalation_trapped = 1)`
//! - Character Device `/dev/credguard` (`ioctl`, `ioctl_dev_credguard`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 261]` (`kern.kauth_cred_pac_v35_summary`).

#[path = "kauth_cred_pac_v35_ext.rs"]
mod kauth_cred_pac_v35_ext;

pub use crate::kauth_cred_pac_v35_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};

/// Global static `/dev/credguard` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_KAUTH_CRED_PAC_V35: KauthCredPacV35Subsystem = KauthCredPacV35Subsystem::new();

/// Read-only snapshot of an anchored process `ucred` integrity seal in `/dev/credguard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CredAnchorSnapshot {
    pub pid: u32,
    pub euid: u32,
    pub ruid: u32,
    pub svuid: u32,
    pub mac_label_slot: u32,
    pub generation: u32,
    pub pac_tag: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CredAnchorEntry {
    pid: u32,
    euid: u32,
    ruid: u32,
    svuid: u32,
    mac_label_slot: u32,
    generation: u32,
    pac_tag: u64,
}

struct CredAnchorTable {
    cred_k0: u64,
    cred_k1: u64,
    anchors: Vec<CredAnchorEntry>,
}

impl CredAnchorTable {
    const fn new() -> Self {
        Self {
            cred_k0: CRED_PAC_DEFAULT_BOOT_K0,
            cred_k1: CRED_PAC_DEFAULT_BOOT_K1,
            anchors: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M180 (`v35.0.0` Major GA) Darwin 24.2 Read-Only `ucred`
/// Integrity Seal & Anti-Privilege-Escalation `uid=0` Mutation Trap (`/dev/credguard`).
pub struct KauthCredPacV35Subsystem {
    table: ActivePidRwLock<CredAnchorTable>,
    seals_issued: AtomicU64,
    integrity_audits: AtomicU64,
    escalation_traps: AtomicU64,
}

impl Default for KauthCredPacV35Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl KauthCredPacV35Subsystem {
    /// Const-constructible `KauthCredPacV35Subsystem` with per-boot SipHash-2-4 `ucred` keys,
    /// empty read-only `ucred` anchor table, and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            table: ActivePidRwLock::new(CredAnchorTable::new()),
            seals_issued: AtomicU64::new(0),
            integrity_audits: AtomicU64::new(0),
            escalation_traps: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/credguard` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `CGUARD_IOC_SEAL_ANCHOR` (`0xC028_4B01`, `40` bytes)
    /// - `CGUARD_IOC_VERIFY_MUTATION` (`0xC020_4B02`, `32` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            CGUARD_IOC_SEAL_ANCHOR => {
                let mut wire = CredAnchorSealWire::decode(arg_buf).ok_or(Errno::Einval)?;
                if wire.target_pid == 0 {
                    return Err(Errno::Einval);
                }
                match wire.op {
                    CRED_SEAL_OP_ANCHOR_PROC => {
                        let (pac_tag, generation, anchored_procs) = self.anchor_proc_raw(
                            caller_pid,
                            caller_euid,
                            wire.target_pid,
                            wire.euid,
                            wire.ruid,
                            wire.svuid,
                            wire.mac_label_slot,
                        )?;
                        wire.out_cred_pac_tag = pac_tag;
                        wire.out_generation = generation;
                        wire.out_anchored_procs = anchored_procs;
                        wire.encode_into(arg_buf);
                        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
                    }
                    CRED_SEAL_OP_MONOTONE_DROP => {
                        let (pac_tag, generation, anchored_procs) = self.monotone_drop_raw(
                            caller_pid,
                            caller_euid,
                            wire.target_pid,
                            wire.euid,
                            wire.ruid,
                            wire.svuid,
                            wire.mac_label_slot,
                        )?;
                        wire.out_cred_pac_tag = pac_tag;
                        wire.out_generation = generation;
                        wire.out_anchored_procs = anchored_procs;
                        wire.encode_into(arg_buf);
                        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
                    }
                    CRED_SEAL_OP_UNANCHOR => {
                        let anchored_procs =
                            self.unanchor_proc_raw(caller_euid, wire.target_pid)?;
                        wire.out_cred_pac_tag = 0;
                        wire.out_generation = 0;
                        wire.out_anchored_procs = anchored_procs;
                        wire.encode_into(arg_buf);
                        Ok(CRED_ANCHOR_SEAL_WIRE_LEN)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            CGUARD_IOC_VERIFY_MUTATION => {
                let mut wire = CredIntegrityVerifyWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match self.verify_mutation_raw(
                    wire.target_pid,
                    wire.observed_euid,
                    wire.observed_ruid,
                    wire.observed_svuid,
                    wire.observed_pac_tag,
                ) {
                    Ok(()) => {
                        wire.out_integrity_ok = 1;
                        wire.out_escalation_trapped = 0;
                        wire.encode_into(arg_buf);
                        Ok(CRED_INTEGRITY_VERIFY_WIRE_LEN)
                    }
                    Err(Errno::Eperm) => {
                        wire.out_integrity_ok = 0;
                        wire.out_escalation_trapped = 1;
                        wire.encode_into(arg_buf);
                        Err(Errno::Eperm)
                    }
                    Err(err) => Err(err),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Seals and stores a read-only `ucred` integrity anchor for `target_pid` (`CRED_SEAL_OP_ANCHOR_PROC`).
    pub fn anchor_proc_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        target_pid: u32,
        euid: u32,
        ruid: u32,
        svuid: u32,
        mac_label_slot: u32,
    ) -> BsdResult<(u64, u32, u32)> {
        if target_pid == 0 {
            return Err(Errno::Einval);
        }
        let authorized = caller_euid == 0
            || (target_pid == caller_pid && euid == caller_euid && euid != 0);
        if !authorized {
            return Err(Errno::Eperm);
        }

        let (pac_tag, generation, anchored_procs) = {
            let mut tbl = self.table.write();
            let existing_idx = tbl.anchors.iter().position(|a| a.pid == target_pid);
            if existing_idx.is_none() && tbl.anchors.len() >= CRED_MAX_ANCHORED_PROCS {
                return Err(Errno::Enomem);
            }
            let next_gen = match existing_idx {
                Some(idx) => tbl.anchors[idx].generation.wrapping_add(1).max(1),
                None => 1,
            };
            let tag = siphash24_ucred_pac(
                tbl.cred_k0,
                tbl.cred_k1,
                target_pid,
                euid,
                ruid,
                svuid,
                mac_label_slot,
                next_gen,
            );
            let entry = CredAnchorEntry {
                pid: target_pid,
                euid,
                ruid,
                svuid,
                mac_label_slot,
                generation: next_gen,
                pac_tag: tag,
            };
            if let Some(idx) = existing_idx {
                tbl.anchors[idx] = entry;
            } else {
                tbl.anchors.push(entry);
            }
            (tag, next_gen, tbl.anchors.len() as u32)
        };

        self.seals_issued.fetch_add(1, Ordering::Relaxed);
        Ok((pac_tag, generation, anchored_procs))
    }

    /// Performs a strict monotone privilege drop on an existing `ucred` anchor (`CRED_SEAL_OP_MONOTONE_DROP`).
    pub fn monotone_drop_raw(
        &self,
        caller_pid: u32,
        caller_euid: u32,
        target_pid: u32,
        euid: u32,
        ruid: u32,
        svuid: u32,
        mac_label_slot: u32,
    ) -> BsdResult<(u64, u32, u32)> {
        if target_pid == 0 {
            return Err(Errno::Einval);
        }

        let (pac_tag, generation, anchored_procs) = {
            let mut tbl = self.table.write();
            let Some(idx) = tbl.anchors.iter().position(|a| a.pid == target_pid) else {
                return Err(Errno::Enoent);
            };
            if !(caller_pid == target_pid || caller_euid == 0) {
                return Err(Errno::Eperm);
            }
            let anchor = tbl.anchors[idx];
            if anchor.euid != 0
                && (euid == 0 || ruid == 0 || svuid == 0 || euid < anchor.euid)
            {
                drop(tbl);
                self.escalation_traps.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            }
            let next_gen = anchor.generation.wrapping_add(1).max(1);
            let tag = siphash24_ucred_pac(
                tbl.cred_k0,
                tbl.cred_k1,
                target_pid,
                euid,
                ruid,
                svuid,
                mac_label_slot,
                next_gen,
            );
            tbl.anchors[idx] = CredAnchorEntry {
                pid: target_pid,
                euid,
                ruid,
                svuid,
                mac_label_slot,
                generation: next_gen,
                pac_tag: tag,
            };
            (tag, next_gen, tbl.anchors.len() as u32)
        };

        self.seals_issued.fetch_add(1, Ordering::Relaxed);
        Ok((pac_tag, generation, anchored_procs))
    }

    /// Removes a `ucred` integrity anchor (`CRED_SEAL_OP_UNANCHOR`), restricted strictly to root (`caller_euid == 0`).
    pub fn unanchor_proc_raw(&self, caller_euid: u32, target_pid: u32) -> BsdResult<u32> {
        if target_pid == 0 {
            return Err(Errno::Einval);
        }
        if caller_euid != 0 {
            return Err(Errno::Eperm);
        }
        let mut tbl = self.table.write();
        let Some(idx) = tbl.anchors.iter().position(|a| a.pid == target_pid) else {
            return Err(Errno::Enoent);
        };
        tbl.anchors.remove(idx);
        Ok(tbl.anchors.len() as u32)
    }

    /// Audits an anchored process's observed credentials against its read-only `ucred` seal
    /// (`CGUARD_IOC_VERIFY_MUTATION`).
    pub fn verify_mutation_raw(
        &self,
        target_pid: u32,
        observed_euid: u32,
        observed_ruid: u32,
        observed_svuid: u32,
        observed_pac_tag: u64,
    ) -> BsdResult<()> {
        if target_pid == 0 {
            return Err(Errno::Einval);
        }
        let anchor = {
            let tbl = self.table.read();
            tbl.anchors
                .iter()
                .copied()
                .find(|a| a.pid == target_pid)
                .ok_or(Errno::Enoent)?
        };

        self.integrity_audits.fetch_add(1, Ordering::Relaxed);

        let integrity_ok = constant_time_ucred_match(
            anchor.pac_tag,
            observed_pac_tag,
            anchor.euid,
            observed_euid,
            anchor.ruid,
            observed_ruid,
            anchor.svuid,
            observed_svuid,
        );
        if !integrity_ok {
            self.escalation_traps.fetch_add(1, Ordering::Relaxed);
            return Err(Errno::Eperm);
        }
        Ok(())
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

impl PidItemCount for CredAnchorTable {
    #[inline]
    fn active_pid_item_count(&self) -> usize {
        self.anchors.iter().filter(|s| s.pid != 0).count()
    }
}
