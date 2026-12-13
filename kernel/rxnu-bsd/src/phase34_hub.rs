#![forbid(unsafe_code)]

//! Stage M166..M170 (`v32.1.0`..`v33.0.0` 170-Milestone &
//! 34 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase34Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXIV MachPortNotify/NetClat46Nat64/IoKitReporter/PciPvscsi/SbxExtV33
//! subsystems into a single `RamFs::phase34` field:
//! 1. `mach_port_notify` (`MachPortNotifySubsystem`, Stage M166)
//! 2. `net_clat46_nat64` (`NetClat46Nat64Subsystem`, Stage M167)
//! 3. `iokit_reporter` (`IoKitReporterSubsystem`, Stage M168)
//! 4. `pci_pvscsi` (`PciPvscsiSubsystem`, Stage M169)
//! 5. `sbx_ext_v33` (`SbxExtV33Subsystem`, Stage M170)

/// Single-field `RamFs` aggregator housing all Phase XXXIV (`M166..M170`) kernel subsystems.
pub struct Phase34Hub {
    pub mach_port_notify: crate::mach_port_notify::MachPortNotifySubsystem,
    pub net_clat46_nat64: crate::net_clat46_nat64::NetClat46Nat64Subsystem,
    pub iokit_reporter: crate::iokit_reporter::IoKitReporterSubsystem,
    pub pci_pvscsi: crate::pci_pvscsi::PciPvscsiSubsystem,
    pub sbx_ext_v33: crate::sbx_ext_v33::SbxExtV33Subsystem,
}

impl Default for Phase34Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase34Hub {
    /// Constructs a `Phase34Hub` initializing all 5 Phase XXXIV (`M166..M170`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_port_notify: crate::mach_port_notify::MachPortNotifySubsystem::new(),
            net_clat46_nat64: crate::net_clat46_nat64::NetClat46Nat64Subsystem::new(),
            iokit_reporter: crate::iokit_reporter::IoKitReporterSubsystem::new(),
            pci_pvscsi: crate::pci_pvscsi::PciPvscsiSubsystem::new(),
            sbx_ext_v33: crate::sbx_ext_v33::SbxExtV33Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXIV subsystems
    /// (`mach_port_notify`, `net_clat46_nat64`, `iokit_reporter`, and `sbx_ext_v33`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_port_notify.on_process_exit(pid);
        self.net_clat46_nat64.on_process_exit(pid);
        self.iokit_reporter.on_process_exit(pid);
        self.sbx_ext_v33.on_process_exit(pid);
    }
}
