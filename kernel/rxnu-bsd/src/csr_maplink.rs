#![forbid(unsafe_code)]

//! Stage M90 (`v17.0.0` GA) & Wave 13 (`Phase XLIX`, `M242`) — Darwin `#483 csrctl`
//! (`xnu/bsd/sys/csr.h` System Integrity Protection `CSR_ALLOW_*` State Machine, Op 2 Pending
//! Config & NVRAM `csr-active-config` Bidirectional Sync), `#550 map_with_linking_np`
//! (Zero-Fault Page-In Chained-Fixup Batch Region Mapper), & `#556 sys_coalition_policy_set` /
//! `#557 sys_coalition_policy_get` Coalition QoS Suppression Engine + `sysctl` (`[1, 171]`).

pub use crate::csr_maplink_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;
use rxnu_mach::vm::VmProt;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

/// Kernel-wide Darwin System Integrity Protection (`#483 csrctl`), Zero-Fault Batch Chained-Fixup
/// Region Mapper (`#550 map_with_linking_np`), and Coalition QoS Suppression Policy Engine
/// (`#556` / `#557`) backed by `AtomicU32` and writer-preferring `IrqRwLock`.
pub struct CsrMaplinkSubsystem {
    active_csr_config: AtomicU32,
    coalition_policies: IrqRwLock<BTreeMap<(u64, u32), u32>>,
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
    /// Creates a `CsrMaplinkSubsystem` initialized with `CSR_DEFAULT_BASESYSTEM_CONFIG` (`0x066F`).
    pub const fn new() -> Self {
        Self {
            active_csr_config: AtomicU32::new(CSR_DEFAULT_BASESYSTEM_CONFIG),
            coalition_policies: IrqRwLock::new(BTreeMap::new()),
            csr_checks: AtomicU64::new(0),
            csr_denials: AtomicU64::new(0),
            maplink_calls: AtomicU64::new(0),
            linked_regions: AtomicU64::new(0),
            fixups_applied: AtomicU64::new(0),
            coal_pol_sets: AtomicU64::new(0),
            coal_pol_gets: AtomicU64::new(0),
        }
    }

    /// Returns the currently active 32-bit SIP `CSR_ALLOW_*` bitmask.
    #[inline]
    pub fn active_csr_config(&self) -> u32 {
        self.active_csr_config.load(Ordering::Acquire)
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
        if (self.active_csr_config() & mask) == mask {
            Ok(())
        } else {
            self.csr_denials.fetch_add(1, Ordering::Relaxed);
            Err(Errno::Eperm)
        }
    }

    /// Looks up the active policy value for `(cid, flavor)`, returning `0` when unset.
    #[inline]
    pub fn lookup_coalition_policy(&self, cid: u64, flavor: u32) -> u32 {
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
                if (self.active_csr_config() & mask) == mask {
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

    /// Handles Darwin BSD syscall `#550 map_with_linking_np(regions, region_count, link_info, link_info_size)`.
    pub fn handle_sys_map_with_linking_np(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let regions_va = frame.arg0_rdi;
        let region_count = frame.arg1_rsi as usize;
        let link_info_va = frame.arg2_rdx;
        let link_info_size = frame.arg3_r10 as usize;

        if regions_va == 0
            || region_count == 0
            || region_count > MAPLINK_MAX_REGIONS
            || (link_info_size % MAPLINK_FIXUP_WIRE_LEN) != 0
        {
            return Err(Errno::Einval);
        }
        let fixup_count = link_info_size / MAPLINK_FIXUP_WIRE_LEN;
        if fixup_count > MAPLINK_MAX_FIXUPS || (link_info_size > 0 && link_info_va == 0) {
            return Err(Errno::Einval);
        }

        let (raw_regions, raw_fixups) = {
            let mut vm = proc.task.vm.lock();
            let rr = vm
                .read_user_bytes(regions_va, region_count * MAPLINK_REGION_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let rf = if link_info_size > 0 {
                vm.read_user_bytes(link_info_va, link_info_size)
                    .map_err(Errno::from_kern_return)?
            } else {
                Vec::new()
            };
            (rr, rf)
        };

        let mut regions: Vec<(MapLinkRegionWire, VmProt)> = Vec::with_capacity(region_count);
        for chunk in raw_regions.chunks_exact(MAPLINK_REGION_WIRE_LEN) {
            let reg = MapLinkRegionWire::decode(chunk).ok_or(Errno::Einval)?;
            if !reg.is_valid_geometry() || (reg.prot & !MAPLINK_PROT_VALID_MASK) != 0 {
                return Err(Errno::Einval);
            }
            let final_prot =
                VmProt::from_mach_prot(reg.prot as i32).map_err(Errno::from_kern_return)?;
            regions.push((reg, final_prot));
        }

        let mut fixups: Vec<MapLinkFixupWire> = Vec::with_capacity(fixup_count);
        for chunk in raw_fixups.chunks_exact(MAPLINK_FIXUP_WIRE_LEN) {
            let fix = MapLinkFixupWire::decode(chunk).ok_or(Errno::Einval)?;
            if !regions
                .iter()
                .any(|(reg, _)| reg.contains_fixup_slot(fix.target_va))
            {
                return Err(Errno::Einval);
            }
            fixups.push(fix);
        }

        {
            let mut vm = proc.task.vm.lock();
            for &(reg, _) in &regions {
                if reg.size <= MAPLINK_EAGER_PREFAULT_MAX_BYTES {
                    vm.map_fixed_overwrite_range(reg.addr, reg.size as usize, &[], VmProt::RW)
                        .map_err(Errno::from_kern_return)?;
                } else {
                    vm.map_mmap_anonymous_lazy(reg.addr, true, reg.size as usize, VmProt::RW)
                        .map_err(Errno::from_kern_return)?;
                }
            }
            for fix in &fixups {
                vm.write_user_bytes(fix.target_va, &fix.resolved_value.to_le_bytes())
                    .map_err(Errno::from_kern_return)?;
            }
            for &(reg, final_prot) in &regions {
                if final_prot != VmProt::RW {
                    vm.mprotect_region(reg.addr, reg.size as usize, final_prot)
                        .map_err(Errno::from_kern_return)?;
                }
            }
        }

        self.maplink_calls.fetch_add(1, Ordering::Relaxed);
        self.linked_regions
            .fetch_add(region_count as u64, Ordering::Relaxed);
        self.fixups_applied
            .fetch_add(fixup_count as u64, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#556 coalition_policy_set(uint64_t cid, uint32_t flavor, uint32_t value)`.
    pub fn handle_sys_coalition_policy_set(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let cid = frame.arg0_rdi;
        let flavor = frame.arg1_rsi as u32;
        let value = frame.arg2_rdx as u32;

        if cid == 0
            || !is_valid_coalition_policy_flavor(flavor)
            || value > COALITION_POLICY_MAX_VALUE
        {
            return Err(Errno::Einval);
        }

        self.coalition_policies.write().insert((cid, flavor), value);
        self.coal_pol_sets.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#557 coalition_policy_get(uint64_t cid, uint32_t flavor)`.
    pub fn handle_sys_coalition_policy_get(
        &self,
        _proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let cid = frame.arg0_rdi;
        let flavor = frame.arg1_rsi as u32;

        if cid == 0 || !is_valid_coalition_policy_flavor(flavor) {
            return Err(Errno::Einval);
        }

        let val = self
            .coalition_policies
            .read()
            .get(&(cid, flavor))
            .copied()
            .unwrap_or(COALITION_POLICY_SUPPRESS_NONE);
        self.coal_pol_gets.fetch_add(1, Ordering::Relaxed);
        Ok(val as i64)
    }

    /// Formats `sysctl kern.csr_maplink_summary` (`[1, 171]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "csr_cfg=0x{:x} csr_checks={} csr_denials={} maplink_calls={} linked_regions={} fixups_applied={} coal_pol_sets={} coal_pol_gets={}",
            self.active_csr_config(),
            self.csr_checks.load(Ordering::Relaxed),
            self.csr_denials.load(Ordering::Relaxed),
            self.maplink_calls.load(Ordering::Relaxed),
            self.linked_regions.load(Ordering::Relaxed),
            self.fixups_applied.load(Ordering::Relaxed),
            self.coal_pol_sets.load(Ordering::Relaxed),
            self.coal_pol_gets.load(Ordering::Relaxed),
        )
    }
}
