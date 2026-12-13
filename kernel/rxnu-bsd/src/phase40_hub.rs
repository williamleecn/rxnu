#![forbid(unsafe_code)]

//! Bicentennial Phase XL Stage M196..M200 (`v38.1.0`..`v39.0.0` Bicentennial
//! 200-Milestone & 40 Intel VT-d IOMMU Domains Full 7-Root-Port 8-Bus `Bus 0..=7`
//! Major Architecture GA!) — `Phase40Hub` Subsystem Aggregator consolidating all 5
//! Phase XL MachKmsgSigGuard/NetTcpAoPaws/IoKitConnectMemMap/PciE100082545em/KtrrLockdownV39
//! subsystems into a single `RamFs::phase40` field:
//! 1. `mach_kmsg_sig_guard` (`MachKmsgSigGuardSubsystem`, Stage M196)
//! 2. `net_tcp_ao_paws` (`NetTcpAoPawsSubsystem`, Stage M197)
//! 3. `iokit_connect_memmap` (`IoKitConnectMemMapSubsystem`, Stage M198)
//! 4. `pci_e1000_82545em` (`PciE100082545emSubsystem`, Stage M199)
//! 5. `ktrr_lockdown_v39` (`KtrrLockdownV39Subsystem`, Stage M200)

/// Single-field `RamFs` aggregator housing all Phase XL (`M196..M200`) kernel subsystems.
pub struct Phase40Hub {
    pub mach_kmsg_sig_guard: crate::mach_kmsg_sig_guard::MachKmsgSigGuardSubsystem,
    pub net_tcp_ao_paws: crate::net_tcp_ao_paws::NetTcpAoPawsSubsystem,
    pub iokit_connect_memmap: crate::iokit_connect_memmap::IoKitConnectMemMapSubsystem,
    pub pci_e1000_82545em: crate::pci_e1000_82545em::PciE100082545emSubsystem,
    pub ktrr_lockdown_v39: crate::ktrr_lockdown_v39::KtrrLockdownV39Subsystem,
}

impl Default for Phase40Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase40Hub {
    /// Constructs a `Phase40Hub` initializing all 5 Phase XL (`M196..M200`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_kmsg_sig_guard: crate::mach_kmsg_sig_guard::MachKmsgSigGuardSubsystem::new(),
            net_tcp_ao_paws: crate::net_tcp_ao_paws::NetTcpAoPawsSubsystem::new(),
            iokit_connect_memmap: crate::iokit_connect_memmap::IoKitConnectMemMapSubsystem::new(),
            pci_e1000_82545em: crate::pci_e1000_82545em::PciE100082545emSubsystem::new(),
            ktrr_lockdown_v39: crate::ktrr_lockdown_v39::KtrrLockdownV39Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XL stateful subsystems
    /// (`mach_kmsg_sig_guard`, `net_tcp_ao_paws`, `iokit_connect_memmap`, and `ktrr_lockdown_v39`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_kmsg_sig_guard.on_process_exit(pid);
        self.net_tcp_ao_paws.on_process_exit(pid);
        self.iokit_connect_memmap.on_process_exit(pid);
        self.ktrr_lockdown_v39.on_process_exit(pid);
    }
}
