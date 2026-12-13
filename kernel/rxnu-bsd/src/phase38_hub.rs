#![forbid(unsafe_code)]

//! Stage M186..M190 (`v36.1.0`..`v37.0.0` 190-Milestone &
//! 38 Intel VT-d IOMMU Domains Full 5-Root-Port 6-Bus Major Architecture GA!)
//! — `Phase38Hub` Subsystem Aggregator consolidating all 5 Phase XXXVIII
//! MachSyncIpcLink/NetTcpRackTlp/IoKitIoMemPool/PciI82559c/PacThreadStateV37
//! subsystems into a single `RamFs::phase38` field:
//! 1. `mach_sync_ipc_link` (`MachSyncIpcLinkSubsystem`, Stage M186)
//! 2. `net_tcp_rack_tlp` (`NetTcpRackTlpSubsystem`, Stage M187)
//! 3. `iokit_iomem_pool` (`IoKitIoMemPoolSubsystem`, Stage M188)
//! 4. `pci_i82559c` (`PciI82559cSubsystem`, Stage M189)
//! 5. `pac_thread_state_v37` (`PacThreadStateV37Subsystem`, Stage M190)

/// Single-field `RamFs` aggregator housing all Phase XXXVIII (`M186..M190`) kernel subsystems.
pub struct Phase38Hub {
    pub mach_sync_ipc_link: crate::mach_sync_ipc_link::MachSyncIpcLinkSubsystem,
    pub net_tcp_rack_tlp: crate::net_tcp_rack_tlp::NetTcpRackTlpSubsystem,
    pub iokit_iomem_pool: crate::iokit_iomem_pool::IoKitIoMemPoolSubsystem,
    pub pci_i82559c: crate::pci_i82559c::PciI82559cSubsystem,
    pub pac_thread_state_v37: crate::pac_thread_state_v37::PacThreadStateV37Subsystem,
}

impl Default for Phase38Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase38Hub {
    /// Constructs a `Phase38Hub` initializing all 5 Phase XXXVIII (`M186..M190`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_sync_ipc_link: crate::mach_sync_ipc_link::MachSyncIpcLinkSubsystem::new(),
            net_tcp_rack_tlp: crate::net_tcp_rack_tlp::NetTcpRackTlpSubsystem::new(),
            iokit_iomem_pool: crate::iokit_iomem_pool::IoKitIoMemPoolSubsystem::new(),
            pci_i82559c: crate::pci_i82559c::PciI82559cSubsystem::new(),
            pac_thread_state_v37:
                crate::pac_thread_state_v37::PacThreadStateV37Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXVIII stateful subsystems
    /// (`mach_sync_ipc_link`, `net_tcp_rack_tlp`, `iokit_iomem_pool`, and `pac_thread_state_v37`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_sync_ipc_link.on_process_exit(pid);
        self.net_tcp_rack_tlp.on_process_exit(pid);
        self.iokit_iomem_pool.on_process_exit(pid);
        self.pac_thread_state_v37.on_process_exit(pid);
    }
}
