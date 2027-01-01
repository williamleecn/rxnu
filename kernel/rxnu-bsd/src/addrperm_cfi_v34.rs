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

#[path = "addrperm_cfi_v34_p64.rs"]
mod addrperm_cfi_v34_p64;

pub use crate::addrperm_cfi_v34_consts::*;

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use rxnu_hal::sync::{IrqRwLock, IrqRwReadGuard, IrqRwWriteGuard};

use crate::errno::{BsdResult, Errno};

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

struct ActiveTrackedRwLock<T> {
    inner: IrqRwLock<T>,
    active_pid_items: AtomicUsize,
    count_fn: fn(&T) -> usize,
}

struct ActiveTrackedWriteGuard<'a, T> {
    guard: Option<IrqRwWriteGuard<'a, T>>,
    active: &'a AtomicUsize,
    count_fn: fn(&T) -> usize,
}

impl<T> core::ops::Deref for ActiveTrackedWriteGuard<'_, T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        self.guard.as_ref().expect("write guard dropped")
    }
}

impl<T> core::ops::DerefMut for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_mut().expect("write guard dropped")
    }
}

impl<T> Drop for ActiveTrackedWriteGuard<'_, T> {
    #[inline]
    fn drop(&mut self) {
        if let Some(guard) = self.guard.take() {
            let count = (self.count_fn)(&*guard);
            self.active.store(count, Ordering::Release);
            drop(guard);
        }
    }
}

impl<T> ActiveTrackedRwLock<T> {
    #[inline]
    const fn new(data: T, count_fn: fn(&T) -> usize) -> Self {
        Self {
            inner: IrqRwLock::new(data),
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
            guard: Some(self.inner.write()),
            active: &self.active_pid_items,
            count_fn: self.count_fn,
        }
    }
}

pub struct AddrpermCfiV34Subsystem {
    table: ActiveTrackedRwLock<AddrpermCfiTable>,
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
            table: ActiveTrackedRwLock::new(AddrpermCfiTable::new(), |tbl| tbl.frames.len()),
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
}
