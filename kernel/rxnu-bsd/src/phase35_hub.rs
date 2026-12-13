#![forbid(unsafe_code)]

//! Stage M171..M175 (`v33.1.0`..`v34.0.0` 175-Milestone &
//! 35 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase35Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXV MachPortSet/NetAgentEyeballs/VmFootprintJetsam/PciCxlType3/AddrpermCfiV34
//! subsystems into a single `RamFs::phase35` field:
//! 1. `mach_port_set` (`MachPortSetSubsystem`, Stage M171)
//! 2. `net_agent_eyeballs` (`NetAgentEyeballsSubsystem`, Stage M172)
//! 3. `vm_footprint_jetsam` (`VmFootprintJetsamSubsystem`, Stage M173)
//! 4. `pci_cxl_type3` (`PciCxlType3Subsystem`, Stage M174)
//! 5. `addrperm_cfi_v34` (`AddrpermCfiV34Subsystem`, Stage M175)

/// Single-field `RamFs` aggregator housing all Phase XXXV (`M171..M175`) kernel subsystems.
pub struct Phase35Hub {
    pub mach_port_set: crate::mach_port_set::MachPortSetSubsystem,
    pub net_agent_eyeballs: crate::net_agent_eyeballs::NetAgentEyeballsSubsystem,
    pub vm_footprint_jetsam: crate::vm_footprint_jetsam::VmFootprintJetsamSubsystem,
    pub pci_cxl_type3: crate::pci_cxl_type3::PciCxlType3Subsystem,
    pub addrperm_cfi_v34: crate::addrperm_cfi_v34::AddrpermCfiV34Subsystem,
}

impl Default for Phase35Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase35Hub {
    /// Constructs a `Phase35Hub` initializing all 5 Phase XXXV (`M171..M175`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_port_set: crate::mach_port_set::MachPortSetSubsystem::new(),
            net_agent_eyeballs: crate::net_agent_eyeballs::NetAgentEyeballsSubsystem::new(),
            vm_footprint_jetsam: crate::vm_footprint_jetsam::VmFootprintJetsamSubsystem::new(),
            pci_cxl_type3: crate::pci_cxl_type3::PciCxlType3Subsystem::new(),
            addrperm_cfi_v34: crate::addrperm_cfi_v34::AddrpermCfiV34Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXV subsystems
    /// (`mach_port_set`, `net_agent_eyeballs`, `vm_footprint_jetsam`, and `addrperm_cfi_v34`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_port_set.on_process_exit(pid);
        self.net_agent_eyeballs.on_process_exit(pid);
        self.vm_footprint_jetsam.on_process_exit(pid);
        self.addrperm_cfi_v34.on_process_exit(pid);
    }
}
