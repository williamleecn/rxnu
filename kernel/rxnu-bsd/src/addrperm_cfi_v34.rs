#![forbid(unsafe_code)]

//! Stage M175 (`v34.0.0` 175-Milestone & 35-VT-d-Domain Major Architecture GA!)
//! — Darwin 24.2 `vm_kernel_addrperm_ext` SipHash-2-4 Kernel Pointer Anti-Leak
//! Obfuscation & Control-Flow Frame Return Signature Guard (`/dev/krngguard`):
//! - Domain-Separated `SipHash-2-4` Kernel Pointer Obfuscation (`KGUARD_IOC_ADDRPERM`,
//!   `ADDRPERM_DOMAIN_VNODE_ID`..`ADDRPERM_DOMAIN_VM_OBJECT`) enforcing XNU's
//!   `VM_KERNEL_ADDRPERM(NULL) == NULL` zero-preservation invariant and rejecting
//!   user-space pointer probing (`< 0xFFFF_8000_0000_0000`) with `EINVAL`
//! - Bounded `CFI_MAX_ACTIVE_FRAMES` (`64`) Return-Frame PAC/SipHash-2-4 Guard
//!   (`KGUARD_IOC_CFI_AUTH`) keyed by `(caller_pid, tid, sp_anchor)` with constant-time
//!   tag + return-PC verification, compromised-slot eviction, and `EPERM` violation telemetry
//! - Character Device `/dev/krngguard` (`ioctl`, `ioctl_dev_krngguard`, `read_at`,
//!   `poll_readiness`), `on_process_exit`, and `sysctl [1, 256]` (`kern.addrperm_cfi_v34_summary`).

pub use crate::addrperm_cfi_v34_consts::*;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Global static `/dev/krngguard` subsystem instance for callers without an owned `RamFs` handle.
pub static GLOBAL_ADDRPERM_CFI_V34: AddrpermCfiV34Subsystem = AddrpermCfiV34Subsystem::new();

/// Read-only snapshot of an active signed control-flow frame slot in `/dev/krngguard`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CfiActiveFrameSnapshot {
    pub pid: u32,
    pub tid: u32,
    pub sp_anchor: u64,
    pub return_pc: u64,
    pub pac_signature: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CfiFrameEntry {
    pid: u32,
    tid: u32,
    sp_anchor: u64,
    return_pc: u64,
    pac_signature: u64,
}

struct AddrpermCfiTable {
    boot_k0: u64,
    boot_k1: u64,
    cfi_k0: u64,
    cfi_k1: u64,
    frames: Vec<CfiFrameEntry>,
}

impl AddrpermCfiTable {
    const fn new() -> Self {
        Self {
            boot_k0: ADDRPERM_DEFAULT_BOOT_K0,
            boot_k1: ADDRPERM_DEFAULT_BOOT_K1,
            cfi_k0: CFI_DEFAULT_BOOT_K0,
            cfi_k1: CFI_DEFAULT_BOOT_K1,
            frames: Vec::new(),
        }
    }
}

/// Kernel-wide Stage M175 (`v34.0.0` Major GA) Darwin 24.2 `vm_kernel_addrperm_ext`
/// SipHash-2-4 Kernel Pointer Anti-Leak Obfuscation & CFI Return-Frame Guard (`/dev/krngguard`).
pub struct AddrpermCfiV34Subsystem {
    table: IrqRwLock<AddrpermCfiTable>,
    addrperm_ops: AtomicU64,
    cfi_signs: AtomicU64,
    cfi_auths: AtomicU64,
    cfi_violations: AtomicU64,
}

impl Default for AddrpermCfiV34Subsystem {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl AddrpermCfiV34Subsystem {
    /// Const-constructible `AddrpermCfiV34Subsystem` with per-boot SipHash-2-4 keys,
    /// empty CFI active frame table, and zeroed telemetry counters.
    pub const fn new() -> Self {
        Self {
            table: IrqRwLock::new(AddrpermCfiTable::new()),
            addrperm_ops: AtomicU64::new(0),
            cfi_signs: AtomicU64::new(0),
            cfi_auths: AtomicU64::new(0),
            cfi_violations: AtomicU64::new(0),
        }
    }

    /// Dispatches `/dev/krngguard` in-memory wire `ioctl` commands on behalf of `(caller_pid, caller_euid)`:
    /// - `KGUARD_IOC_ADDRPERM` (`0xC020_4B01`, `32` bytes)
    /// - `KGUARD_IOC_CFI_AUTH` (`0xC028_4B02`, `40` bytes)
    pub fn ioctl(
        &self,
        caller_pid: u32,
        _caller_euid: u32,
        cmd: u64,
        arg_buf: &mut [u8],
    ) -> BsdResult<usize> {
        match cmd {
            KGUARD_IOC_ADDRPERM => {
                let mut wire = KernelAddrpermWire::decode(arg_buf).ok_or(Errno::Einval)?;
                let (obfuscated_id, zero_preserved) =
                    self.addrperm_raw(wire.domain, wire.flags, wire.raw_kernel_ptr)?;
                wire.out_obfuscated_id = obfuscated_id;
                wire.out_zero_preserved = zero_preserved;
                wire.encode_into(arg_buf);
                Ok(KERNEL_ADDRPERM_WIRE_LEN)
            }
            KGUARD_IOC_CFI_AUTH => {
                let mut wire = CfiFrameAuthWire::decode(arg_buf).ok_or(Errno::Einval)?;
                match wire.op {
                    CFI_OP_SIGN_FRAME => {
                        let (sig, active_frames) = self.sign_frame_raw(
                            caller_pid,
                            wire.tid,
                            wire.sp_anchor,
                            wire.return_pc,
                        )?;
                        wire.pac_signature = sig;
                        wire.out_auth_ok = 0;
                        wire.out_active_frames = active_frames;
                        wire.encode_into(arg_buf);
                        Ok(CFI_FRAME_AUTH_WIRE_LEN)
                    }
                    CFI_OP_AUTH_FRAME => {
                        let active_frames = self.auth_frame_raw(
                            caller_pid,
                            wire.tid,
                            wire.sp_anchor,
                            wire.return_pc,
                            wire.pac_signature,
                        )?;
                        wire.out_auth_ok = 1;
                        wire.out_active_frames = active_frames;
                        wire.encode_into(arg_buf);
                        Ok(CFI_FRAME_AUTH_WIRE_LEN)
                    }
                    _ => Err(Errno::Einval),
                }
            }
            _ => Err(Errno::Enotty),
        }
    }

    /// Executes `vm_kernel_addrperm_ext` SipHash-2-4 obfuscation:
    /// - Validates `domain` in `1..=4` and `flags == 0` (`Err(Errno::Einval)` otherwise).
    /// - Preserves `NULL` (`raw_kernel_ptr == 0` -> `(0, 1)`).
    /// - Rejects non-canonical / user-space pointer probing (`raw_kernel_ptr < KERNEL_HIGH_HALF_MIN_VA`)
    ///   with `Err(Errno::Einval)`.
    /// - Otherwise computes 64-bit SipHash-2-4 keyed permutation over `(boot_k0, boot_k1, domain, raw_kernel_ptr)`,
    ///   increments `addrperm_ops`, and returns `Ok((out_obfuscated_id, out_zero_preserved))`.
    pub fn addrperm_raw(
        &self,
        domain: u32,
        flags: u32,
        raw_kernel_ptr: u64,
    ) -> BsdResult<(u64, u32)> {
        if !is_valid_addrperm_domain(domain) || flags != 0 {
            return Err(Errno::Einval);
        }

        let (out_obfuscated_id, out_zero_preserved) = if raw_kernel_ptr == 0 {
            (0, 1)
        } else if raw_kernel_ptr < KERNEL_HIGH_HALF_MIN_VA {
            return Err(Errno::Einval);
        } else {
            let (k0, k1) = {
                let tbl = self.table.read();
                (tbl.boot_k0, tbl.boot_k1)
            };
            let obf = siphash24_addrperm(k0, k1, domain, raw_kernel_ptr);
            (obf, 0)
        };

        self.addrperm_ops.fetch_add(1, Ordering::Relaxed);
        Ok((out_obfuscated_id, out_zero_preserved))
    }

    /// Signs and records an active control-flow return frame keyed by `(caller_pid, tid, sp_anchor)`:
    /// - Validates `caller_pid != 0`, `tid != 0`, 8-byte aligned user canonical `sp_anchor`,
    ///   and user canonical `return_pc` (`Err(Errno::Einval)` otherwise).
    /// - Enforces `CFI_MAX_ACTIVE_FRAMES` (`64`) capacity (`Err(Errno::Enomem)` when full).
    /// - Computes non-zero SipHash-2-4 frame MAC tag, increments `cfi_signs`, and returns
    ///   `Ok((pac_signature, out_active_frames))`.
    pub fn sign_frame_raw(
        &self,
        caller_pid: u32,
        tid: u32,
        sp_anchor: u64,
        return_pc: u64,
    ) -> BsdResult<(u64, u32)> {
        if caller_pid == 0
            || tid == 0
            || !is_valid_cfi_sp_anchor(sp_anchor)
            || !is_valid_cfi_return_pc(return_pc)
        {
            return Err(Errno::Einval);
        }

        let (sig, active_frames) = {
            let mut tbl = self.table.write();
            let existing_idx = tbl.frames.iter().position(|f| {
                f.pid == caller_pid && f.tid == tid && f.sp_anchor == sp_anchor
            });
            if existing_idx.is_none() && tbl.frames.len() >= CFI_MAX_ACTIVE_FRAMES {
                return Err(Errno::Enomem);
            }
            let tag = siphash24_cfi_frame_mac(
                tbl.cfi_k0,
                tbl.cfi_k1,
                caller_pid,
                tid,
                sp_anchor,
                return_pc,
            );
            let entry = CfiFrameEntry {
                pid: caller_pid,
                tid,
                sp_anchor,
                return_pc,
                pac_signature: tag,
            };
            if let Some(idx) = existing_idx {
                tbl.frames[idx] = entry;
            } else {
                tbl.frames.push(entry);
            }
            (tag, tbl.frames.len() as u32)
        };

        self.cfi_signs.fetch_add(1, Ordering::Relaxed);
        Ok((sig, active_frames))
    }

    /// Authenticates and consumes/pops an active signed control-flow return frame:
    /// - Validates `caller_pid != 0`, `tid != 0`, 8-byte aligned user canonical `sp_anchor`,
    ///   and user canonical `return_pc` (`Err(Errno::Einval)` otherwise).
    /// - If `(caller_pid, tid, sp_anchor)` is missing, increments `cfi_violations` and returns `Err(Errno::Eperm)`.
    /// - Verifies constant-time `(expected ^ in_pac_signature) == 0 && (slot.return_pc ^ return_pc) == 0`;
    ///   on mismatch, evicts the compromised frame slot, increments `cfi_violations`, and returns `Err(Errno::Eperm)`.
    /// - On match, pops the frame slot, increments `cfi_auths`, and returns remaining `Ok(out_active_frames)`.
    pub fn auth_frame_raw(
        &self,
        caller_pid: u32,
        tid: u32,
        sp_anchor: u64,
        return_pc: u64,
        in_pac_signature: u64,
    ) -> BsdResult<u32> {
        if caller_pid == 0
            || tid == 0
            || !is_valid_cfi_sp_anchor(sp_anchor)
            || !is_valid_cfi_return_pc(return_pc)
        {
            return Err(Errno::Einval);
        }

        let remaining_frames = {
            let mut tbl = self.table.write();
            let Some(idx) = tbl.frames.iter().position(|f| {
                f.pid == caller_pid && f.tid == tid && f.sp_anchor == sp_anchor
            }) else {
                drop(tbl);
                self.cfi_violations.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            };

            let expected = siphash24_cfi_frame_mac(
                tbl.cfi_k0,
                tbl.cfi_k1,
                caller_pid,
                tid,
                sp_anchor,
                return_pc,
            );
            let slot_return_pc = tbl.frames[idx].return_pc;
            let tag_ok = constant_time_u64_eq(expected, in_pac_signature);
            let pc_ok = constant_time_u64_eq(slot_return_pc, return_pc);
            tbl.frames.remove(idx);

            if !(tag_ok && pc_ok) {
                drop(tbl);
                self.cfi_violations.fetch_add(1, Ordering::Relaxed);
                return Err(Errno::Eperm);
            }
            tbl.frames.len() as u32
        };

        self.cfi_auths.fetch_add(1, Ordering::Relaxed);
        Ok(remaining_frames)
    }

    /// Services VFS `/dev/krngguard` character device `ioctl` calls from user virtual memory.
    pub fn ioctl_dev_krngguard(
        &self,
        cmd: u64,
        arg_va: u64,
        proc: &BsdProcess,
    ) -> BsdResult<i64> {
        let wire_len = match cmd {
            KGUARD_IOC_ADDRPERM => KERNEL_ADDRPERM_WIRE_LEN,
            KGUARD_IOC_CFI_AUTH => CFI_FRAME_AUTH_WIRE_LEN,
            _ => return Err(Errno::Enotty),
        };
        let ptr = Self::require_uptr(arg_va)?;
        let mut raw = Self::read_user(proc, ptr, wire_len)?;
        let caller_euid = proc.euid.load(Ordering::Relaxed);
        self.ioctl(proc.pid, caller_euid, cmd, &mut raw)?;
        Self::write_user(proc, ptr, &raw)?;
        Ok(0)
    }

    /// Serves a newline-terminated human-readable `/dev/krngguard` telemetry snapshot for VFS `read`.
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

    /// Readiness tuple `(readable_bytes, writable)` for `kqueue`, `poll`, and `select` on `/dev/krngguard`.
    #[inline]
    pub fn poll_readiness(&self) -> (usize, bool) {
        (self.format_status().len(), true)
    }

    /// Formats `/dev/krngguard` character device human-readable status line.
    pub fn format_status(&self) -> String {
        format!(
            "dev={} {}\n",
            DEV_KRNGGUARD_PATH,
            self.format_sysctl_summary()
        )
    }

    /// Formats `sysctl kern.addrperm_cfi_v34_summary` (`[1, 256]`) exact `v34.0.0` GA summary string.
    pub fn format_sysctl_summary(&self) -> String {
        format!(
            "release={} milestones={} vtd_domains={} xnu_bsd_syscalls={}/{} active_frames={} addrperm_ops={} cfi_signs={} cfi_auths={} cfi_violations={}",
            RXNU_V34_RELEASE_TAG,
            RXNU_V34_MILESTONE_COUNT,
            RXNU_V34_VTD_DOMAINS,
            RXNU_V34_XNU_BSD_SYSCALLS,
            RXNU_V34_XNU_BSD_SYSCALLS,
            self.active_frames_count(),
            self.addrperm_ops_count(),
            self.cfi_signs_count(),
            self.cfi_auths_count(),
            self.cfi_violations_count(),
        )
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` sysctl helpers.
    #[inline]
    pub fn format_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Alias for `format_sysctl_summary()` matching `Phase20Hub`..`Phase35Hub` telemetry conventions.
    #[inline]
    pub fn telemetry_summary(&self) -> String {
        self.format_sysctl_summary()
    }

    /// Reaps all active signed control-flow frames owned by exiting process `pid`.
    pub fn on_process_exit(&self, pid: u32) {
        if pid == 0 {
            return;
        }
        let mut tbl = self.table.write();
        tbl.frames.retain(|slot| slot.pid != pid);
    }

    /// Resets per-boot SipHash-2-4 keys, clears all active CFI frames, and zeroes telemetry counters.
    pub fn reset_for_test(&self) {
        {
            let mut tbl = self.table.write();
            tbl.boot_k0 = ADDRPERM_DEFAULT_BOOT_K0;
            tbl.boot_k1 = ADDRPERM_DEFAULT_BOOT_K1;
            tbl.cfi_k0 = CFI_DEFAULT_BOOT_K0;
            tbl.cfi_k1 = CFI_DEFAULT_BOOT_K1;
            tbl.frames.clear();
        }
        self.addrperm_ops.store(0, Ordering::Relaxed);
        self.cfi_signs.store(0, Ordering::Relaxed);
        self.cfi_auths.store(0, Ordering::Relaxed);
        self.cfi_violations.store(0, Ordering::Relaxed);
    }

    /// Returns a snapshot of all currently active signed control-flow return frames.
    pub fn snapshot_frames(&self) -> Vec<CfiActiveFrameSnapshot> {
        self.table
            .read()
            .frames
            .iter()
            .map(|f| CfiActiveFrameSnapshot {
                pid: f.pid,
                tid: f.tid,
                sp_anchor: f.sp_anchor,
                return_pc: f.return_pc,
                pac_signature: f.pac_signature,
            })
            .collect()
    }

    #[inline]
    pub fn active_frames_count(&self) -> usize {
        self.table.read().frames.len()
    }

    #[inline]
    pub fn addrperm_ops_count(&self) -> u64 {
        self.addrperm_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_signs_count(&self) -> u64 {
        self.cfi_signs.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_auths_count(&self) -> u64 {
        self.cfi_auths.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cfi_violations_count(&self) -> u64 {
        self.cfi_violations.load(Ordering::Relaxed)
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
