#![forbid(unsafe_code)]

//! Stage M191..M195 (`v37.1.0`..`v38.0.0` 195-Milestone &
//! 39 Intel VT-d IOMMU Domains Full 6-Root-Port 7-Bus Major Architecture GA!)
//! — `Phase39Hub` Subsystem Aggregator consolidating all 5 Phase XXXIX
//! MachKqueuePortFilt/NetTcpBbrV3/IoKitWorkLoopGate/PciMptsas/VmMapSealV38
//! subsystems into a single `RamFs::phase39` field:
//! 1. `mach_kqueue_port_filt` (`MachKqueuePortFiltSubsystem`, Stage M191)
//! 2. `net_tcp_bbr_v3` (`NetTcpBbrV3Subsystem`, Stage M192)
//! 3. `iokit_workloop_gate` (`IoKitWorkLoopGateSubsystem`, Stage M193)
//! 4. `pci_mptsas` (`PciMptsasSubsystem`, Stage M194)
//! 5. `vm_map_seal_v38` (`VmMapSealV38Subsystem`, Stage M195)

/// Single-field `RamFs` aggregator housing all Phase XXXIX (`M191..M195`) kernel subsystems.
pub struct Phase39Hub {
    pub mach_kqueue_port_filt: crate::mach_kqueue_port_filt::MachKqueuePortFiltSubsystem,
    pub net_tcp_bbr_v3: crate::net_tcp_bbr_v3::NetTcpBbrV3Subsystem,
    pub iokit_workloop_gate: crate::iokit_workloop_gate::IoKitWorkLoopGateSubsystem,
    pub pci_mptsas: crate::pci_mptsas::PciMptsasSubsystem,
    pub vm_map_seal_v38: crate::vm_map_seal_v38::VmMapSealV38Subsystem,
}

impl Default for Phase39Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase39Hub {
    /// Constructs a `Phase39Hub` initializing all 5 Phase XXXIX (`M191..M195`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_kqueue_port_filt:
                crate::mach_kqueue_port_filt::MachKqueuePortFiltSubsystem::new(),
            net_tcp_bbr_v3: crate::net_tcp_bbr_v3::NetTcpBbrV3Subsystem::new(),
            iokit_workloop_gate: crate::iokit_workloop_gate::IoKitWorkLoopGateSubsystem::new(),
            pci_mptsas: crate::pci_mptsas::PciMptsasSubsystem::new(),
            vm_map_seal_v38: crate::vm_map_seal_v38::VmMapSealV38Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXIX stateful subsystems
    /// (`mach_kqueue_port_filt`, `net_tcp_bbr_v3`, `iokit_workloop_gate`, and `vm_map_seal_v38`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_kqueue_port_filt.on_process_exit(pid);
        self.net_tcp_bbr_v3.on_process_exit(pid);
        self.iokit_workloop_gate.on_process_exit(pid);
        self.vm_map_seal_v38.on_process_exit(pid);
    }
}
