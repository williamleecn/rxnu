#![forbid(unsafe_code)]

//! Stage M156..M160 (`v30.1.0`..`v31.0.0` 160-Milestone &
//! 32 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase32Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXII MachReplySync/PktapMcast/VmCompressorWkdm/PciLsi53c895a/LaunchConstraintsV31
//! subsystems into a single `RamFs::phase32` field:
//! 1. `mach_reply_sync` (`MachReplySyncSubsystem`, Stage M156)
//! 2. `pktap_mcast` (`PktapMcastSubsystem`, Stage M157)
//! 3. `vm_compressor_wkdm` (`VmCompressorWkdmSubsystem`, Stage M158)
//! 4. `pci_lsi53c895a` (`PciLsi53c895aSubsystem`, Stage M159)
//! 5. `launch_constraints_v31` (`LaunchConstraintsV31Subsystem`, Stage M160)

/// Single-field `RamFs` aggregator housing all Phase XXXII (`M156..M160`) kernel subsystems.
pub struct Phase32Hub {
    pub mach_reply_sync: crate::mach_reply_sync::MachReplySyncSubsystem,
    pub pktap_mcast: crate::pktap_mcast::PktapMcastSubsystem,
    pub vm_compressor_wkdm: crate::vm_compressor_wkdm::VmCompressorWkdmSubsystem,
    pub pci_lsi53c895a: crate::pci_lsi53c895a::PciLsi53c895aSubsystem,
    pub launch_constraints_v31: crate::launch_constraints_v31::LaunchConstraintsV31Subsystem,
}

impl Default for Phase32Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase32Hub {
    /// Constructs a `Phase32Hub` initializing all 5 Phase XXXII (`M156..M160`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_reply_sync: crate::mach_reply_sync::MachReplySyncSubsystem::new(),
            pktap_mcast: crate::pktap_mcast::PktapMcastSubsystem::new(),
            vm_compressor_wkdm: crate::vm_compressor_wkdm::VmCompressorWkdmSubsystem::new(),
            pci_lsi53c895a: crate::pci_lsi53c895a::PciLsi53c895aSubsystem::new(),
            launch_constraints_v31:
                crate::launch_constraints_v31::LaunchConstraintsV31Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXII subsystems
    /// (`mach_reply_sync`, `pktap_mcast`, `vm_compressor_wkdm`, and `launch_constraints_v31`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_reply_sync.on_process_exit(pid);
        self.pktap_mcast.on_process_exit(pid);
        self.vm_compressor_wkdm.on_process_exit(pid);
        self.launch_constraints_v31.on_process_exit(pid);
    }
}
