#![forbid(unsafe_code)]

//! Stage M121..M125 (`v23.1.0`..`v24.0.0` Major Architecture GA — 125th Milestone &
//! 25 Intel VT-d IOMMU Domains!) — `Phase25Hub` Subsystem Aggregator consolidating all 5
//! Phase XXV Mach/Darwin/Network/PCIe subsystems into a single `RamFs::phase25` field:
//! 1. `mach_vm_purgable` (`MachVmPurgableSubsystem`, Stage M121)
//! 2. `mach_policy_pset` (`MachPolicyPsetSubsystem`, Stage M122)
//! 3. `kctl_utun` (`KctlUtunSubsystem`, Stage M123)
//! 4. `pci_ohci` (`PciOhciSubsystem`, Stage M124)
//! 5. `darwin24_parity` (`Darwin24ParitySubsystem`, Stage M125)

/// Single-field `RamFs` aggregator housing all Phase XXV (`M121..M125`) kernel subsystems.
pub struct Phase25Hub {
    pub mach_vm_purgable: crate::mach_vm_purgable::MachVmPurgableSubsystem,
    pub mach_policy_pset: crate::mach_policy_pset::MachPolicyPsetSubsystem,
    pub kctl_utun: crate::kctl_utun::KctlUtunSubsystem,
    pub pci_ohci: crate::pci_ohci::PciOhciSubsystem,
    pub darwin24_parity: crate::darwin24_parity::Darwin24ParitySubsystem,
}

impl Default for Phase25Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase25Hub {
    /// Constructs a `Phase25Hub` initializing all 5 Phase XXV (`M121..M125`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_vm_purgable: crate::mach_vm_purgable::MachVmPurgableSubsystem::new(),
            mach_policy_pset: crate::mach_policy_pset::MachPolicyPsetSubsystem::new(),
            kctl_utun: crate::kctl_utun::KctlUtunSubsystem::new(),
            pci_ohci: crate::pci_ohci::PciOhciSubsystem::new(),
            darwin24_parity: crate::darwin24_parity::Darwin24ParitySubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXV subsystems
    /// (`mach_vm_purgable`, `mach_policy_pset`, `kctl_utun`, and `darwin24_parity`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_vm_purgable.on_process_exit(pid);
        self.mach_policy_pset.on_process_exit(pid);
        self.kctl_utun.on_process_exit(pid);
        self.darwin24_parity.on_process_exit(pid);
    }
}
