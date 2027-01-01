#![forbid(unsafe_code)]

//! Stage M90 (`v17.0.0` GA) & Wave 13 (`Phase XLIX`, `M242`) — Darwin `#483 csrctl`
//! (`xnu/bsd/sys/csr.h` System Integrity Protection `CSR_ALLOW_*` State Machine, Op 2 Pending
//! Config & NVRAM `csr-active-config` Bidirectional Sync), `#550 map_with_linking_np`
//! (Zero-Fault Page-In Chained-Fixup Batch Region Mapper), & `#556 sys_coalition_policy_set` /
//! `#557 sys_coalition_policy_get` Coalition QoS Suppression Engine + `sysctl` (`[1, 171]`).

#[path = "csr_maplink_p65.rs"]
mod csr_maplink_p65;

pub use crate::csr_maplink_consts::*;
use alloc::collections::BTreeMap;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Kernel-wide Darwin System Integrity Protection (`#483 csrctl`), Zero-Fault Batch Chained-Fixup
/// Region Mapper (`#550 map_with_linking_np`), and Coalition QoS Suppression Policy Engine
/// (`#556` / `#557`) backed by `AtomicU32`, `AtomicUsize`, and writer-preferring `IrqRwLock`.
pub struct CsrMaplinkSubsystem {
    active_csr_config: AtomicU32,
    active_csr_capabilities: AtomicU32,
    coalition_policies: IrqRwLock<BTreeMap<(u64, u32), u32>>,
    active_coalition_policies: AtomicUsize,
    active_maplinks: AtomicUsize,
    csr_checks: AtomicU64,
    csr_denials: AtomicU64,
    maplink_calls: AtomicU64,
    linked_regions: AtomicU64,
    fixups_applied: AtomicU64,
    coal_pol_sets: AtomicU64,
    coal_pol_gets: AtomicU64,
}

impl Default for CsrMaplinkSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl CsrMaplinkSubsystem {
    /// Creates a `CsrMaplinkSubsystem` initialized with `CSR_DEFAULT_BASESYSTEM_CONFIG` (`0x066F`)
    /// and `CSR_DEFAULT_CAPABILITIES` (`CSR_CAPABILITY_UNLIMITED | CSR_CAPABILITY_CONFIG`).
    pub const fn new() -> Self {
        Self {
            active_csr_config: AtomicU32::new(CSR_DEFAULT_BASESYSTEM_CONFIG),
            active_csr_capabilities: AtomicU32::new(CSR_DEFAULT_CAPABILITIES),
            coalition_policies: IrqRwLock::new(BTreeMap::new()),
            active_coalition_policies: AtomicUsize::new(0),
            active_maplinks: AtomicUsize::new(0),
            csr_checks: AtomicU64::new(0),
            csr_denials: AtomicU64::new(0),
            maplink_calls: AtomicU64::new(0),
            linked_regions: AtomicU64::new(0),
            fixups_applied: AtomicU64::new(0),
            coal_pol_sets: AtomicU64::new(0),
            coal_pol_gets: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn active_coalition_policies_count(&self) -> usize {
        self.active_coalition_policies.load(Ordering::Acquire)
    }

    #[inline]
    pub fn active_maplinks_count(&self) -> usize {
        self.active_maplinks.load(Ordering::Acquire)
    }

    /// Returns the currently active 32-bit SIP `CSR_ALLOW_*` bitmask.
    #[inline]
    pub fn active_csr_config(&self) -> u32 {
        self.active_csr_config.load(Ordering::Acquire)
    }

    /// Returns the effective 32-bit SIP config per `kern_csr.c` (`CSR_ALLOW_KERNEL_DEBUGGER` is
    /// implied when `CSR_ALLOW_UNTRUSTED_KEXTS` or `CSR_ALLOW_APPLE_INTERNAL` is set).
    #[inline]
    pub fn effective_csr_config(&self) -> u32 {
        let mut cfg = self.active_csr_config.load(Ordering::Acquire) & CSR_VALID_FLAGS_MASK;
        if (cfg & (CSR_ALLOW_UNTRUSTED_KEXTS | CSR_ALLOW_APPLE_INTERNAL)) != 0 {
            cfg |= CSR_ALLOW_KERNEL_DEBUGGER;
        }
        cfg
    }

    /// Returns the currently active 32-bit `CSR_CAPABILITY_*` bitmask (lock-free).
    #[inline]
    pub fn active_csr_capabilities(&self) -> u32 {
        self.active_csr_capabilities.load(Ordering::Acquire) & CSR_VALID_CAPABILITIES
    }

    /// Updates the active 32-bit `CSR_CAPABILITY_*` bitmask, masking to `CSR_VALID_CAPABILITIES`.
    #[inline]
    pub fn set_csr_capabilities(&self, caps: u32) -> u32 {
        let sanitized = caps & CSR_VALID_CAPABILITIES;
        self.active_csr_capabilities
            .store(sanitized, Ordering::Release);
        sanitized
    }

    /// Checks whether all requested `CSR_CAPABILITY_*` bits are granted (lock-free).
    #[inline]
    pub fn csr_check_capability(&self, cap_mask: u32) -> BsdResult<()> {
        if (cap_mask & !CSR_VALID_CAPABILITIES) != 0 {
            return Err(Errno::Einval);
        }
        if (self.active_csr_capabilities() & cap_mask) == cap_mask {
            Ok(())
        } else {
            Err(Errno::Eperm)
        }
    }

    /// Returns the pending 32-bit SIP `CSR_ALLOW_*` bitmask stored in `IODTNVRAM` (`csr-active-config`),
    /// returning `0` if explicitly cleared (`csrutil clear`), or falling back to `active_csr_config()`.
    #[inline]
    pub fn pending_csr_config(&self) -> u32 {
        if let Some(raw) = crate::nvram::get_kernel_nvram_u32_le(CSR_NVRAM_ACTIVE_CONFIG_KEY) {
            raw & CSR_VALID_FLAGS_MASK
        } else if crate::nvram::is_nvram_csr_config_cleared() {
            0
        } else {
            self.active_csr_config()
        }
    }

    /// Promotes the current pending `IODTNVRAM` `csr-active-config` value into `active_csr_config`.
    #[inline]
    pub fn sync_active_from_nvram(&self) -> u32 {
        let cfg = self.pending_csr_config();
        self.active_csr_config.store(cfg, Ordering::Release);
        cfg
    }

    /// Synchronizes `active_csr_config` and `IODTNVRAM` from a 4-byte little-endian `csr-active-config` blob.
    #[inline]
    pub fn sync_nvram_csr_active_config(&self, nvram_le_bytes: &[u8]) -> Option<u32> {
        if nvram_le_bytes.len() < CSR_CONFIG_WIRE_LEN {
            return None;
        }
        let cfg = u32::from_le_bytes([
            nvram_le_bytes[0],
            nvram_le_bytes[1],
            nvram_le_bytes[2],
            nvram_le_bytes[3],
        ]) & CSR_VALID_FLAGS_MASK;
        self.active_csr_config.store(cfg, Ordering::Release);
        crate::nvram::set_kernel_nvram_data(CSR_NVRAM_ACTIVE_CONFIG_KEY, &cfg.to_le_bytes());
        Some(cfg)
    }

    /// Encodes `active_csr_config` as a 4-byte little-endian `IODTNVRAM` `csr-active-config` payload.
    #[inline]
    pub fn encode_nvram_csr_active_config(&self) -> [u8; CSR_CONFIG_WIRE_LEN] {
        self.active_csr_config().to_le_bytes()
    }

    /// Evaluates an in-kernel `csr_check(mask)` predicate, updating `csr_checks` and `csr_denials`.
    #[inline]
    pub fn csr_check_mask(&self, mask: u32) -> BsdResult<()> {
        self.csr_checks.fetch_add(1, Ordering::Relaxed);
        if (self.effective_csr_config() & mask) == mask {
            Ok(())
        } else {
            self.csr_denials.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        }
    }

    /// Looks up the active policy value for `(cid, flavor)`, returning `0` when unset.
    #[inline]
    pub fn lookup_coalition_policy(&self, cid: u64, flavor: u32) -> u32 {
        if self.active_coalition_policies.load(Ordering::Acquire) == 0 {
            return COALITION_POLICY_SUPPRESS_NONE;
        }
        self.coalition_policies
            .read()
            .get(&(cid, flavor))
            .copied()
            .unwrap_or(COALITION_POLICY_SUPPRESS_NONE)
    }

    #[inline]
    pub fn csr_checks_count(&self) -> u64 {
        self.csr_checks.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn csr_denials_count(&self) -> u64 {
        self.csr_denials.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn maplink_calls_count(&self) -> u64 {
        self.maplink_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn linked_regions_count(&self) -> u64 {
        self.linked_regions.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fixups_applied_count(&self) -> u64 {
        self.fixups_applied.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn coal_pol_sets_count(&self) -> u64 {
        self.coal_pol_sets.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn coal_pol_gets_count(&self) -> u64 {
        self.coal_pol_gets.load(Ordering::Relaxed)
    }

    /// Handles Darwin BSD syscall `#483 csrctl(uint32_t op, void *useraddr, size_t usersize)`.
    pub fn handle_sys_csrctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        let op = frame.arg0_rdi as u32;
        let uaddr = frame.arg1_rsi;
        let usz = frame.arg2_rdx as usize;

        match op {
            CSR_SYSCALL_GET_ACTIVE_CONFIG => {
                if uaddr == 0 || usz < CSR_CONFIG_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let cfg_bytes = self.active_csr_config().to_le_bytes();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(uaddr, &cfg_bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CSR_SYSCALL_GET_PENDING_CONFIG => {
                if uaddr == 0 || usz != CSR_CONFIG_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let cfg_bytes = self.pending_csr_config().to_le_bytes();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(uaddr, &cfg_bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CSR_SYSCALL_GET_CAPABILITIES_RXNU => {
                if uaddr == 0 || usz < CSR_CONFIG_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let caps_bytes = self.active_csr_capabilities().to_le_bytes();
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(uaddr, &caps_bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            CSR_SYSCALL_CHECK => {
                self.csr_checks.fetch_add(1, Ordering::Relaxed);
                if uaddr == 0 || usz < CSR_CONFIG_WIRE_LEN {
                    return if self.active_csr_config() != 0 {
                        Ok(0)
                    } else {
                        Err(Errno::Eperm)
                    };
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(uaddr, CSR_CONFIG_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let mask = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if (self.effective_csr_config() & mask) == mask {
                    Ok(0)
                } else {
                    self.csr_denials.fetch_add(1, Ordering::Relaxed);
                    Err(Errno::Eperm)
                }
            }
            CSR_SYSCALL_SET_ACTIVE_CONFIG_RXNU => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                if uaddr == 0 || usz < CSR_CONFIG_WIRE_LEN {
                    return Err(Errno::Einval);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(uaddr, CSR_CONFIG_WIRE_LEN)
                    .map_err(Errno::from_kern_return)?;
                let new_cfg = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
                if (new_cfg & !CSR_VALID_FLAGS_MASK) != 0 {
                    return Err(Errno::Einval);
                }
                self.active_csr_config.store(new_cfg, Ordering::Release);
                crate::nvram::set_kernel_nvram_data(
                    CSR_NVRAM_ACTIVE_CONFIG_KEY,
                    &new_cfg.to_le_bytes(),
                );
                Ok(0)
            }
            _ => Err(Errno::Einval),
        }
    }
}
