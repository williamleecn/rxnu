#![forbid(unsafe_code)]

//! Stage M126..M130 (`v24.1.0`..`v25.0.0` Quarter-Bicentennial Milestone GA — 130th Milestone &
//! 26 Intel VT-d IOMMU Domains!) — `Phase26Hub` Subsystem Aggregator consolidating all 5
//! Phase XXVI Graphics/BPF/Workgroup/USB2/GCD subsystems into a single `RamFs::phase26` field:
//! 1. `iosurface_mig` (`IosurfaceMigSubsystem`, Stage M126)
//! 2. `bpf_filter` (`BpfFilterSubsystem`, Stage M127)
//! 3. `thread_rt_workgroup` (`ThreadRtWorkgroupSubsystem`, Stage M128)
//! 4. `pci_ehci` (`PciEhciSubsystem`, Stage M129)
//! 5. `kqueue_gcd_v25` (`KqueueGcdV25Subsystem`, Stage M130)

/// Single-field `RamFs` aggregator housing all Phase XXVI (`M126..M130`) kernel subsystems.
pub struct Phase26Hub {
    pub iosurface_mig: crate::iosurface_mig::IosurfaceMigSubsystem,
    pub bpf_filter: crate::bpf_filter::BpfFilterSubsystem,
    pub thread_rt_workgroup: crate::thread_rt_workgroup::ThreadRtWorkgroupSubsystem,
    pub pci_ehci: crate::pci_ehci::PciEhciSubsystem,
    pub kqueue_gcd_v25: crate::kqueue_gcd_v25::KqueueGcdV25Subsystem,
}

impl Default for Phase26Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase26Hub {
    /// Constructs a `Phase26Hub` initializing all 5 Phase XXVI (`M126..M130`) subsystems.
    pub fn new() -> Self {
        Self {
            iosurface_mig: crate::iosurface_mig::IosurfaceMigSubsystem::new(),
            bpf_filter: crate::bpf_filter::BpfFilterSubsystem::new(),
            thread_rt_workgroup: crate::thread_rt_workgroup::ThreadRtWorkgroupSubsystem::new(),
            pci_ehci: crate::pci_ehci::PciEhciSubsystem::new(),
            kqueue_gcd_v25: crate::kqueue_gcd_v25::KqueueGcdV25Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXVI subsystems
    /// (`iosurface_mig`, `bpf_filter`, `thread_rt_workgroup`, and `kqueue_gcd_v25`).
    pub fn on_process_exit(&self, pid: u32) {
        self.iosurface_mig.on_process_exit(pid);
        self.bpf_filter.on_process_exit(pid);
        self.thread_rt_workgroup.on_process_exit(pid);
        self.kqueue_gcd_v25.on_process_exit(pid);
    }
}
