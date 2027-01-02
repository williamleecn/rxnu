#![forbid(unsafe_code)]

//! Phase LXV (`M325`, `v64.0.0` GA) modular split of `csr_maplink.rs`.

#[path = "csr_maplink_dyld_v7.rs"]
mod csr_maplink_dyld_v7;

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use rxnu_mach::vm::VmProt;

impl CsrMaplinkSubsystem {
    /// Handles Darwin BSD syscall `#550 map_with_linking_np(regions, region_count, link_info, link_info_size)`.
    pub fn handle_sys_map_with_linking_np(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        if proc.shared_region.read().disallow_map_with_linking {
            return Err(Errno::Einval);
        }
        let regions_va = frame.arg0_rdi;
        let region_count = frame.arg1_rsi as usize;
        let link_info_va = frame.arg2_rdx;
        let link_info_size = frame.arg3_r10 as usize;

        if regions_va == 0
            || region_count == 0
            || region_count > MAPLINK_MAX_REGIONS
            || link_info_size >= 64 * 1024 * 1024
            || (link_info_size > 0 && link_info_va == 0)
        {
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

        // Authentic Darwin `struct mwl_info_hdr` (`version == 7`, `page_size == 0x1000`, `sizeof == 40`)
        // + `struct mwl_region` (`sizeof == 32`: `fd@0`, `prot@4`, `file_offset@8`, `addr@16`, `size@24`).
        if raw_fixups.len() >= 40
            && u32::from_le_bytes(raw_fixups[0..4].try_into().unwrap()) == 7
            && u16::from_le_bytes([raw_fixups[4], raw_fixups[5]]) == 0x1000
        {
            return csr_maplink_dyld_v7::handle_mwl_v7(self, proc, &raw_regions, raw_fixups);
        }

        if (link_info_size % MAPLINK_FIXUP_WIRE_LEN) != 0 {
            return Err(Errno::Einval);
        }
        let fixup_count = link_info_size / MAPLINK_FIXUP_WIRE_LEN;
        if fixup_count > MAPLINK_MAX_FIXUPS {
            return Err(Errno::Einval);
        }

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
        self.active_maplinks.fetch_add(1, Ordering::AcqRel);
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

        if self
            .coalition_policies
            .write()
            .insert((cid, flavor), value)
            .is_none()
        {
            self.active_coalition_policies.fetch_add(1, Ordering::AcqRel);
        }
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

        let val = if self.active_coalition_policies.load(Ordering::Acquire) == 0 {
            COALITION_POLICY_SUPPRESS_NONE
        } else {
            self.coalition_policies
                .read()
                .get(&(cid, flavor))
                .copied()
                .unwrap_or(COALITION_POLICY_SUPPRESS_NONE)
        };
        self.coal_pol_gets.fetch_add(1, Ordering::Relaxed);
        Ok(val as i64)
    }

    /// Formats `sysctl kern.csr_maplink_summary` (`[1, 171]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> String {
        format!(
            "csr_cfg=0x{:x} csr_caps=0x{:x} csr_checks={} csr_denials={} maplink_calls={} linked_regions={} fixups_applied={} coal_pol_sets={} coal_pol_gets={}",
            self.active_csr_config(),
            self.active_csr_capabilities(),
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
