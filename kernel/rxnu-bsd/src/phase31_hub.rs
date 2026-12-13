#![forbid(unsafe_code)]

//! Stage M151..M155 (`v29.1.0`..`v30.0.0` Tricennial 155-Milestone &
//! 31 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase31Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXI MachAuditOol/DummynetFqCodel/IoAccelVblank/PciMegasas/TccLwcrV30
//! subsystems into a single `RamFs::phase31` field:
//! 1. `mach_audit_ool` (`MachAuditOolSubsystem`, Stage M151)
//! 2. `dummynet_fqcodel` (`DummynetFqCodelSubsystem`, Stage M152)
//! 3. `ioaccel_vblank` (`IoAccelVblankSubsystem`, Stage M153)
//! 4. `pci_megasas` (`PciMegasasSubsystem`, Stage M154)
//! 5. `tcc_lwcr_v30` (`TccLwcrV30Subsystem`, Stage M155)

/// Single-field `RamFs` aggregator housing all Phase XXXI (`M151..M155`) kernel subsystems.
pub struct Phase31Hub {
    pub mach_audit_ool: crate::mach_audit_ool::MachAuditOolSubsystem,
    pub dummynet_fqcodel: crate::dummynet_fqcodel::DummynetFqCodelSubsystem,
    pub ioaccel_vblank: crate::ioaccel_vblank::IoAccelVblankSubsystem,
    pub pci_megasas: crate::pci_megasas::PciMegasasSubsystem,
    pub tcc_lwcr_v30: crate::tcc_lwcr_v30::TccLwcrV30Subsystem,
}

impl Default for Phase31Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase31Hub {
    /// Constructs a `Phase31Hub` initializing all 5 Phase XXXI (`M151..M155`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_audit_ool: crate::mach_audit_ool::MachAuditOolSubsystem::new(),
            dummynet_fqcodel: crate::dummynet_fqcodel::DummynetFqCodelSubsystem::new(),
            ioaccel_vblank: crate::ioaccel_vblank::IoAccelVblankSubsystem::new(),
            pci_megasas: crate::pci_megasas::PciMegasasSubsystem::new(),
            tcc_lwcr_v30: crate::tcc_lwcr_v30::TccLwcrV30Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXI subsystems
    /// (`mach_audit_ool`, `dummynet_fqcodel`, `ioaccel_vblank`, and `tcc_lwcr_v30`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_audit_ool.on_process_exit(pid);
        self.dummynet_fqcodel.on_process_exit(pid);
        self.ioaccel_vblank.on_process_exit(pid);
        self.tcc_lwcr_v30.on_process_exit(pid);
    }
}
