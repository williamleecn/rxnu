#![forbid(unsafe_code)]

//! Stage M146..M150 (`v28.1.0`..`v29.0.0` Sesquicentennial 150-Milestone &
//! 30 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase30Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXX IohidEventSys/PfRouteNdp/KperfX86State/PciEhci2/TrustCacheExecPol
//! subsystems into a single `RamFs::phase30` field:
//! 1. `iohid_event_sys` (`IohidEventSysSubsystem`, Stage M146)
//! 2. `pf_route_ndp` (`PfRouteNdpSubsystem`, Stage M147)
//! 3. `kperf_x86_state` (`KperfX86StateSubsystem`, Stage M148)
//! 4. `pci_ehci2` (`PciEhci2Subsystem`, Stage M149)
//! 5. `trustcache_execpol` (`TrustCacheExecPolSubsystem`, Stage M150)

/// Single-field `RamFs` aggregator housing all Phase XXX (`M146..M150`) kernel subsystems.
pub struct Phase30Hub {
    pub iohid_event_sys: crate::iohid_event_sys::IohidEventSysSubsystem,
    pub pf_route_ndp: crate::pf_route_ndp::PfRouteNdpSubsystem,
    pub kperf_x86_state: crate::kperf_x86_state::KperfX86StateSubsystem,
    pub pci_ehci2: crate::pci_ehci2::PciEhci2Subsystem,
    pub trustcache_execpol: crate::trustcache_execpol::TrustCacheExecPolSubsystem,
}

impl Default for Phase30Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase30Hub {
    /// Constructs a `Phase30Hub` initializing all 5 Phase XXX (`M146..M150`) subsystems.
    pub fn new() -> Self {
        Self {
            iohid_event_sys: crate::iohid_event_sys::IohidEventSysSubsystem::new(),
            pf_route_ndp: crate::pf_route_ndp::PfRouteNdpSubsystem::new(),
            kperf_x86_state: crate::kperf_x86_state::KperfX86StateSubsystem::new(),
            pci_ehci2: crate::pci_ehci2::PciEhci2Subsystem::new(),
            trustcache_execpol: crate::trustcache_execpol::TrustCacheExecPolSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXX subsystems
    /// (`iohid_event_sys`, `pf_route_ndp`, `kperf_x86_state`, and `trustcache_execpol`).
    pub fn on_process_exit(&self, pid: u32) {
        self.iohid_event_sys.on_process_exit(pid);
        self.pf_route_ndp.on_process_exit(pid);
        self.kperf_x86_state.on_process_exit(pid);
        self.trustcache_execpol.on_process_exit(pid);
    }
}
