#![forbid(unsafe_code)]

//! Stage M141..M145 (`v27.1.0`..`v28.0.0` Major Architecture GA — 145th Milestone &
//! 29 Intel VT-d IOMMU Domains!) — `Phase29Hub` Subsystem Aggregator consolidating all 5
//! Phase XXIX MachClockRpc/BondIpsecEsp/IopmSmc/PciTulip/ContentFilterCfil subsystems into
//! a single `RamFs::phase29` field:
//! 1. `mach_clock_rpc` (`MachClockRpcSubsystem`, Stage M141)
//! 2. `bond_ipsec_esp` (`BondIpsecEspSubsystem`, Stage M142)
//! 3. `iopm_smc` (`IopmSmcSubsystem`, Stage M143)
//! 4. `pci_tulip` (`PciTulipSubsystem`, Stage M144)
//! 5. `content_filter_cfil` (`ContentFilterCfilSubsystem`, Stage M145)

/// Single-field `RamFs` aggregator housing all Phase XXIX (`M141..M145`) kernel subsystems.
pub struct Phase29Hub {
    pub mach_clock_rpc: crate::mach_clock_rpc::MachClockRpcSubsystem,
    pub bond_ipsec_esp: crate::bond_ipsec_esp::BondIpsecEspSubsystem,
    pub iopm_smc: crate::iopm_smc::IopmSmcSubsystem,
    pub pci_tulip: crate::pci_tulip::PciTulipSubsystem,
    pub content_filter_cfil: crate::content_filter_cfil::ContentFilterCfilSubsystem,
}

impl Default for Phase29Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase29Hub {
    /// Constructs a `Phase29Hub` initializing all 5 Phase XXIX (`M141..M145`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_clock_rpc: crate::mach_clock_rpc::MachClockRpcSubsystem::new(),
            bond_ipsec_esp: crate::bond_ipsec_esp::BondIpsecEspSubsystem::new(),
            iopm_smc: crate::iopm_smc::IopmSmcSubsystem::new(),
            pci_tulip: crate::pci_tulip::PciTulipSubsystem::new(),
            content_filter_cfil: crate::content_filter_cfil::ContentFilterCfilSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXIX subsystems
    /// (`mach_clock_rpc`, `bond_ipsec_esp`, `iopm_smc`, and `content_filter_cfil`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_clock_rpc.on_process_exit(pid);
        self.bond_ipsec_esp.on_process_exit(pid);
        self.iopm_smc.on_process_exit(pid);
        self.content_filter_cfil.on_process_exit(pid);
    }
}
