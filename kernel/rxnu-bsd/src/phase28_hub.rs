#![forbid(unsafe_code)]

//! Stage M136..M140 (`v26.1.0`..`v27.0.0` Major Architecture GA — 140th Milestone &
//! 28 Intel VT-d IOMMU Domains!) — `Phase28Hub` Subsystem Aggregator consolidating all 5
//! Phase XXVIII Timer-Semaphore/NStat-MPTCP/Dyld-NamedEntry/RTL8139/DriverKit subsystems into
//! a single `RamFs::phase28` field:
//! 1. `mk_timer_sem` (`MkTimerSemSubsystem`, Stage M136)
//! 2. `nstat_mptcp` (`NstatMptcpSubsystem`, Stage M137)
//! 3. `dyld_named_entry` (`DyldNamedEntrySubsystem`, Stage M138)
//! 4. `pci_rtl8139` (`PciRtl8139Subsystem`, Stage M139)
//! 5. `driverkit_dext` (`DriverKitDextSubsystem`, Stage M140)

/// Single-field `RamFs` aggregator housing all Phase XXVIII (`M136..M140`) kernel subsystems.
pub struct Phase28Hub {
    pub mk_timer_sem: crate::mk_timer_sem::MkTimerSemSubsystem,
    pub nstat_mptcp: crate::nstat_mptcp::NstatMptcpSubsystem,
    pub dyld_named_entry: crate::dyld_named_entry::DyldNamedEntrySubsystem,
    pub pci_rtl8139: crate::pci_rtl8139::PciRtl8139Subsystem,
    pub driverkit_dext: crate::driverkit_dext::DriverKitDextSubsystem,
}

impl Default for Phase28Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase28Hub {
    /// Constructs a `Phase28Hub` initializing all 5 Phase XXVIII (`M136..M140`) subsystems.
    pub fn new() -> Self {
        Self {
            mk_timer_sem: crate::mk_timer_sem::MkTimerSemSubsystem::new(),
            nstat_mptcp: crate::nstat_mptcp::NstatMptcpSubsystem::new(),
            dyld_named_entry: crate::dyld_named_entry::DyldNamedEntrySubsystem::new(),
            pci_rtl8139: crate::pci_rtl8139::PciRtl8139Subsystem::new(),
            driverkit_dext: crate::driverkit_dext::DriverKitDextSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXVIII subsystems
    /// (`mk_timer_sem`, `nstat_mptcp`, `dyld_named_entry`, and `driverkit_dext`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mk_timer_sem.on_process_exit(pid);
        self.nstat_mptcp.on_process_exit(pid);
        self.dyld_named_entry.on_process_exit(pid);
        self.driverkit_dext.on_process_exit(pid);
    }
}
