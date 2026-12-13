#![forbid(unsafe_code)]

//! Stage M176..M180 (`v34.1.0`..`v35.0.0` 180-Milestone &
//! 36 Intel VT-d IOMMU Domains Major Architecture GA!) — `Phase36Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXXVI MachWorkgroupInterval/NetQuicGsoPacing/IoKitDarkWake/PciVirtioMem/KauthCredPacV35
//! subsystems into a single `RamFs::phase36` field:
//! 1. `mach_workgroup_interval` (`MachWorkgroupIntervalSubsystem`, Stage M176)
//! 2. `net_quic_gso_pacing` (`NetQuicGsoPacingSubsystem`, Stage M177)
//! 3. `iokit_darkwake` (`IoKitDarkWakeSubsystem`, Stage M178)
//! 4. `pci_virtio_mem` (`PciVirtioMemSubsystem`, Stage M179)
//! 5. `kauth_cred_pac_v35` (`KauthCredPacV35Subsystem`, Stage M180)

/// Single-field `RamFs` aggregator housing all Phase XXXVI (`M176..M180`) kernel subsystems.
pub struct Phase36Hub {
    pub mach_workgroup_interval: crate::mach_workgroup_interval::MachWorkgroupIntervalSubsystem,
    pub net_quic_gso_pacing: crate::net_quic_gso_pacing::NetQuicGsoPacingSubsystem,
    pub iokit_darkwake: crate::iokit_darkwake::IoKitDarkWakeSubsystem,
    pub pci_virtio_mem: crate::pci_virtio_mem::PciVirtioMemSubsystem,
    pub kauth_cred_pac_v35: crate::kauth_cred_pac_v35::KauthCredPacV35Subsystem,
}

impl Default for Phase36Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase36Hub {
    /// Constructs a `Phase36Hub` initializing all 5 Phase XXXVI (`M176..M180`) subsystems.
    pub fn new() -> Self {
        Self {
            mach_workgroup_interval:
                crate::mach_workgroup_interval::MachWorkgroupIntervalSubsystem::new(),
            net_quic_gso_pacing: crate::net_quic_gso_pacing::NetQuicGsoPacingSubsystem::new(),
            iokit_darkwake: crate::iokit_darkwake::IoKitDarkWakeSubsystem::new(),
            pci_virtio_mem: crate::pci_virtio_mem::PciVirtioMemSubsystem::new(),
            kauth_cred_pac_v35: crate::kauth_cred_pac_v35::KauthCredPacV35Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXXVI subsystems
    /// (`mach_workgroup_interval`, `net_quic_gso_pacing`, `iokit_darkwake`, and `kauth_cred_pac_v35`).
    pub fn on_process_exit(&self, pid: u32) {
        self.mach_workgroup_interval.on_process_exit(pid);
        self.net_quic_gso_pacing.on_process_exit(pid);
        self.iokit_darkwake.on_process_exit(pid);
        self.kauth_cred_pac_v35.on_process_exit(pid);
    }
}
