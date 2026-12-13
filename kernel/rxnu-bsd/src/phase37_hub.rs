#![forbid(unsafe_code)]

//! Stage M181..M185 (`v35.1.0`..`v36.0.0` 185-Milestone &
//! 37 Intel VT-d IOMMU Domains Full 4-Root-Port 5-Bus Major Architecture GA!)
//! — `Phase37Hub` Subsystem Aggregator consolidating all 5 Phase XXXVII
//! MachVoucherRecipe/NetMptcpBlest/IoKitClpcPerf/PciVirtioPmem/ZallocTypeGuardV36
//! subsystems into a single `RamFs::phase37` field:
//! 1. `mach_voucher_recipe` (`MachVoucherRecipeSubsystem`, Stage M181)
//! 2. `net_mptcp_blest` (`NetMptcpBlestSubsystem`, Stage M182)
//! 3. `iokit_clpc_perf` (`IoKitClpcPerfSubsystem`, Stage M183)
//! 4. `pci_virtio_pmem` (`PciVirtioPmemSubsystem`, Stage M184)
//! 5. `zalloc_type_guard_v36` (`ZallocTypeGuardV36Subsystem`, Stage M185)

/// Single-field `RamFs` aggregator housing all Phase XXXVII (`M181..M185`) kernel subsystems.
pub struct Phase37Hub {
    pub mach_voucher_recipe: crate::mach_voucher_recipe::MachVoucherRecipeSubsystem,
    pub net_mptcp_blest: crate::net_mptcp_blest::NetMptcpBlestSubsystem,
    pub iokit_clpc_perf: crate::iokit_clpc_perf::IoKitClpcPerfSubsystem,
    pub pci_virtio_pmem: crate::pci_virtio_pmem::PciVirtioPmemSubsystem,
    pub zalloc_type_guard_v36: crate::zalloc_type_guard_v36::ZallocTypeGuardV36Subsystem,
}

impl Default for Phase37Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase37Hub {
    /// Constructs a `Phase37Hub` initializing all 5 Phase XXXVII (`M181..M185`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_voucher_recipe: crate::mach_voucher_recipe::MachVoucherRecipeSubsystem::new(),
            net_mptcp_blest: crate::net_mptcp_blest::NetMptcpBlestSubsystem::new(),
            iokit_clpc_perf: crate::iokit_clpc_perf::IoKitClpcPerfSubsystem::new(),
            pci_virtio_pmem: crate::pci_virtio_pmem::PciVirtioPmemSubsystem::new(),
            zalloc_type_guard_v36:
                crate::zalloc_type_guard_v36::ZallocTypeGuardV36Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXVII stateful subsystems
    /// (`mach_voucher_recipe`, `net_mptcp_blest`, `iokit_clpc_perf`, and `zalloc_type_guard_v36`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_voucher_recipe.on_process_exit(pid);
        self.net_mptcp_blest.on_process_exit(pid);
        self.iokit_clpc_perf.on_process_exit(pid);
        self.zalloc_type_guard_v36.on_process_exit(pid);
    }
}
