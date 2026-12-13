#![forbid(unsafe_code)]

//! Quadragesimal Phase XLI Stage M201..M205 (`v39.1.0`..`v40.0.0` Quadragesimal
//! 40th-Major-Release, 205-Milestone & 41 Intel VT-d IOMMU Domains Major
//! Architecture GA!) — `Phase41Hub` Subsystem Aggregator consolidating all 5
//! Phase XLI MachPortBackpressure/NetTcpTfoCookie/IoKitDmaSgMapper/PciVirtio9p/TxmDomainGuardV40
//! subsystems into a single `RamFs::phase41` field:
//! 1. `mach_port_backpressure` (`MachPortBackpressureSubsystem`, Stage M201)
//! 2. `net_tcp_tfo_cookie` (`NetTcpTfoCookieSubsystem`, Stage M202)
//! 3. `iokit_dma_sg_mapper` (`IoKitDmaSgMapperSubsystem`, Stage M203)
//! 4. `pci_virtio_9p` (`PciVirtio9pSubsystem`, Stage M204)
//! 5. `txm_domain_guard_v40` (`TxmDomainGuardV40Subsystem`, Stage M205)

/// Single-field `RamFs` aggregator housing all Phase XLI (`M201..M205`) kernel subsystems.
pub struct Phase41Hub {
    pub mach_port_backpressure: crate::mach_port_backpressure::MachPortBackpressureSubsystem,
    pub net_tcp_tfo_cookie: crate::net_tcp_tfo_cookie::NetTcpTfoCookieSubsystem,
    pub iokit_dma_sg_mapper: crate::iokit_dma_sg_mapper::IoKitDmaSgMapperSubsystem,
    pub pci_virtio_9p: crate::pci_virtio_9p::PciVirtio9pSubsystem,
    pub txm_domain_guard_v40: crate::txm_domain_guard_v40::TxmDomainGuardV40Subsystem,
}

impl Default for Phase41Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase41Hub {
    /// Constructs a `Phase41Hub` initializing all 5 Phase XLI (`M201..M205`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_port_backpressure:
                crate::mach_port_backpressure::MachPortBackpressureSubsystem::new(),
            net_tcp_tfo_cookie: crate::net_tcp_tfo_cookie::NetTcpTfoCookieSubsystem::new(),
            iokit_dma_sg_mapper: crate::iokit_dma_sg_mapper::IoKitDmaSgMapperSubsystem::new(),
            pci_virtio_9p: crate::pci_virtio_9p::PciVirtio9pSubsystem::new(),
            txm_domain_guard_v40: crate::txm_domain_guard_v40::TxmDomainGuardV40Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XLI stateful subsystems
    /// (`mach_port_backpressure`, `net_tcp_tfo_cookie`, `iokit_dma_sg_mapper`, and `txm_domain_guard_v40`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_port_backpressure.on_process_exit(pid);
        self.net_tcp_tfo_cookie.on_process_exit(pid);
        self.iokit_dma_sg_mapper.on_process_exit(pid);
        self.txm_domain_guard_v40.on_process_exit(pid);
    }
}
