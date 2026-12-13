#![forbid(unsafe_code)]

//! Stage M131..M135 (`v25.1.0`..`v26.0.0` Major Architecture GA — 135th Milestone &
//! 27 Intel VT-d IOMMU Domains!) — `Phase27Hub` Subsystem Aggregator consolidating all 5
//! Phase XXVII Corpse/Bridge-VLAN/ATM-Voucher/VMXNET3/Hypervisor subsystems into a single
//! `RamFs::phase27` field:
//! 1. `mach_corpse_kcdata` (`MachCorpseKcdataSubsystem`, Stage M131)
//! 2. `dlil_bridge_vlan` (`DlilBridgeVlanSubsystem`, Stage M132)
//! 3. `atm_bank_voucher` (`AtmBankVoucherSubsystem`, Stage M133)
//! 4. `pci_vmxnet3` (`PciVmxnet3Subsystem`, Stage M134)
//! 5. `hypervisor_hv` (`HypervisorHvSubsystem`, Stage M135)

/// Single-field `RamFs` aggregator housing all Phase XXVII (`M131..M135`) kernel subsystems.
pub struct Phase27Hub {
    pub mach_corpse_kcdata: crate::mach_corpse_kcdata::MachCorpseKcdataSubsystem,
    pub dlil_bridge_vlan: crate::dlil_bridge_vlan::DlilBridgeVlanSubsystem,
    pub atm_bank_voucher: crate::atm_bank_voucher::AtmBankVoucherSubsystem,
    pub pci_vmxnet3: crate::pci_vmxnet3::PciVmxnet3Subsystem,
    pub hypervisor_hv: crate::hypervisor_hv::HypervisorHvSubsystem,
}

impl Default for Phase27Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase27Hub {
    /// Constructs a `Phase27Hub` initializing all 5 Phase XXVII (`M131..M135`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_corpse_kcdata: crate::mach_corpse_kcdata::MachCorpseKcdataSubsystem::new(),
            dlil_bridge_vlan: crate::dlil_bridge_vlan::DlilBridgeVlanSubsystem::new(),
            atm_bank_voucher: crate::atm_bank_voucher::AtmBankVoucherSubsystem::new(),
            pci_vmxnet3: crate::pci_vmxnet3::PciVmxnet3Subsystem::new(),
            hypervisor_hv: crate::hypervisor_hv::HypervisorHvSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXVII subsystems
    /// (`mach_corpse_kcdata`, `dlil_bridge_vlan`, `atm_bank_voucher`, and `hypervisor_hv`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_corpse_kcdata.on_process_exit(pid);
        self.dlil_bridge_vlan.on_process_exit(pid);
        self.atm_bank_voucher.on_process_exit(pid);
        self.hypervisor_hv.on_process_exit(pid);
    }
}
