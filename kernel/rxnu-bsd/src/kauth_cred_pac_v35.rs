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

pub use crate::kauth_cred_pac_v35_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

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
    table: IrqRwLock<CredAnchorTable>,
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
            table: IrqRwLock::new(CredAnchorTable::new()),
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

    /// Seals and stores a read-only `ucred` integrity anchor for `target_pid` (`CRED_SEAL_OP_ANCHOR_PROC`):
    /// - Validates `target_pid != 0` (`Err(Errno::Einval)` otherwise).
    /// - Enforces `caller_euid == 0 || (target_pid == caller_pid && euid == caller_euid && euid != 0)`
    ///   (`Err(Errno::Eperm)` otherwise).
    /// - Enforces `CRED_MAX_ANCHORED_PROCS` (`64`) capacity (`Err(Errno::Enomem)` when full).
    /// - Increments `generation` (`>= 1`), computes non-zero 64-bit SipHash-2-4 `pac_tag`,
    ///   stores read-only anchor slot, increments `seals_issued`, and returns
    ///   `Ok((out_cred_pac_tag, out_generation, out_anchored_procs))`.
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

    /// Performs a strict monotone privilege drop on an existing `ucred` anchor (`CRED_SEAL_OP_MONOTONE_DROP`):
    /// - Validates `target_pid != 0` (`Err(Errno::Einval)` otherwise).
    /// - Looks up existing anchor for `target_pid` (`Err(Errno::Enoent)` if missing).
    /// - Requires `caller_pid == target_pid || caller_euid == 0` (`Err(Errno::Eperm)` otherwise).
    /// - Enforces strict non-escalation: if `anchor.euid != 0 && (euid == 0 || ruid == 0 || svuid == 0 || euid < anchor.euid)`
    ///   increments `escalation_traps` and returns `Err(Errno::Eperm)`.
    /// - Otherwise rotates `generation += 1`, recomputes `pac_tag`, increments `seals_issued`,
    ///   and returns `Ok((out_cred_pac_tag, out_generation, out_anchored_procs))`.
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
    /// (`CGUARD_IOC_VERIFY_MUTATION`):
    /// - Validates `target_pid != 0` (`Err(Errno::Einval)` otherwise).
    /// - Looks up `target_pid` (`Err(Errno::Enoent)` if missing) and increments `integrity_audits`.
    /// - Verifies constant-time `(anchor.pac_tag ^ observed_pac_tag) == 0 && anchor.euid == observed_euid
    ///   && anchor.ruid == observed_ruid && anchor.svuid == observed_svuid`.
    /// - On mismatch, increments `escalation_traps` and returns `Err(Errno::Eperm)`.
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

    /// Services VFS `/dev/credguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_credguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            CGUARD_IOC_SEAL_ANCHOR => CRED_ANCHOR_SEAL_WIRE_LEN,
            CGUARD_IOC_VERIFY_MUTATION => CRED_INTEGRITY_VERIFY_WIRE_LEN,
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
            Err(Errno::Eperm) if cmd == CGUARD_IOC_VERIFY_MUTATION => {
                Self::write_user(proc, ptr, &raw)?;
                Err(Errno::Eperm)
            }
            Err(err) => Err(err),
        }
    }

    /// Serves a newline-terminated human-readable `/dev/credguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/credguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/credguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_CREDGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.kauth_cred_pac_v35_summary` (`[1, 261]`) exact `v35.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} anchored_procs={} seals_issued={} integrity_audits={} escalation_traps={}",
            RXNU_V35_RELEASE_TAG,
            RXNU_V35_MILESTONE_COUNT,
            RXNU_V35_VTD_DOMAINS,
            RXNU_V35_XNU_BSD_SYSCALLS,
            RXNU_V35_XNU_BSD_SYSCALLS,
            self.anchored_procs_count(),
            self.seals_issued_count(),
            self.integrity_audits_count(),
            self.escalation_traps_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase36Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps any read-only `ucred` integrity anchor belonging to exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.anchors.retain(|slot| slot.pid != pid);
    }

    /// Resets per-boot SipHash-2-4 `ucred` keys, clears all anchored processes, and zeroes telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.cred_k0 = CRED_PAC_DEFAULT_BOOT_K0;
            tbl.cred_k1 = CRED_PAC_DEFAULT_BOOT_K1;
            tbl.anchors.clear();
        }
        self.seals_issued.store(0, Ordering::Relaxed);
        self.integrity_audits.store(0, Ordering::Relaxed);
        self.escalation_traps.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently anchored process `ucred` seals.
    pub fn snapshot_anchors(&self) -> Vec<CredAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .map(|a| CredAnchorSnapshot {
                pid: a.pid,
                euid: a.euid,
                ruid: a.ruid,
                svuid: a.svuid,
                mac_label_slot: a.mac_label_slot,
                generation: a.generation,
                pac_tag: a.pac_tag,
            })
            .collect()
    }

    /// Returns the read-only `ucred` anchor snapshot for `pid` if currently anchored.
    pub fn snapshot_anchor_for_pid(&self, pid: u32) -> Option<CredAnchorSnapshot> {
        self.table
            .read()
            .anchors
            .iter()
            .find(|a| a.pid == pid)
            .map(|a| CredAnchorSnapshot {
                pid: a.pid,
                euid: a.euid,
                ruid: a.ruid,
                svuid: a.svuid,
                mac_label_slot: a.mac_label_slot,
                generation: a.generation,
                pac_tag: a.pac_tag,
            })
    }

    #[inline]
    pub fn anchored_procs_count(&self) -> usize {
        self.table.read().anchors.len()
    }

    #[inline]
    pub fn seals_issued_count(&self) -> u64 {
        self.seals_issued.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn integrity_audits_count(&self) -> u64 {
        self.integrity_audits.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn escalation_traps_count(&self) -> u64 {
        self.escalation_traps.load(Ordering::Relaxed)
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
