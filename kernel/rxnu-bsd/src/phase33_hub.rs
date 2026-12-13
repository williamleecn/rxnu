#![forbid(unsafe_code)]

//! Stage M161..M165 (`v31.1.0`..`v32.0.0` 165-Milestone &
//! 33 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase33Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXIII MachServiceLabel/L4sKevNet/VmDeferredReclaim/PciRocker/RunningBoardV32
//! subsystems into a single `RamFs::phase33` field:
//! 1. `mach_service_label` (`MachServiceLabelSubsystem`, Stage M161)
//! 2. `l4s_kev_net` (`L4sKevNetSubsystem`, Stage M162)
//! 3. `vm_deferred_reclaim` (`VmDeferredReclaimSubsystem`, Stage M163)
//! 4. `pci_rocker` (`PciRockerSubsystem`, Stage M164)
//! 5. `runningboard_v32` (`RunningBoardV32Subsystem`, Stage M165)

/// Single-field `RamFs` aggregator housing all Phase XXXIII (`M161..M165`) kernel subsystems.
pub struct Phase33Hub {
    pub mach_service_label: crate::mach_service_label::MachServiceLabelSubsystem,
    pub l4s_kev_net: crate::l4s_kev_net::L4sKevNetSubsystem,
    pub vm_deferred_reclaim: crate::vm_deferred_reclaim::VmDeferredReclaimSubsystem,
    pub pci_rocker: crate::pci_rocker::PciRockerSubsystem,
    pub runningboard_v32: crate::runningboard_v32::RunningBoardV32Subsystem,
}

impl Default for Phase33Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase33Hub {
    /// Constructs a `Phase33Hub` initializing all 5 Phase XXXIII (`M161..M165`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_service_label: crate::mach_service_label::MachServiceLabelSubsystem::new(),
            l4s_kev_net: crate::l4s_kev_net::L4sKevNetSubsystem::new(),
            vm_deferred_reclaim: crate::vm_deferred_reclaim::VmDeferredReclaimSubsystem::new(),
            pci_rocker: crate::pci_rocker::PciRockerSubsystem::new(),
            runningboard_v32: crate::runningboard_v32::RunningBoardV32Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXIII subsystems
    /// (`mach_service_label`, `l4s_kev_net`, `vm_deferred_reclaim`, and `runningboard_v32`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_service_label.on_process_exit(pid);
        self.l4s_kev_net.on_process_exit(pid);
        self.vm_deferred_reclaim.on_process_exit(pid);
        self.runningboard_v32.on_process_exit(pid);
    }
}
