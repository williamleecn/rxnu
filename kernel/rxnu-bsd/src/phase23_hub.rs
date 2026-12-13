#![forbid(unsafe_code)]

//! Stage M111..M115 (`v21.1.0`..`v22.0.0` Major Milestone GA) — `Phase23Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXIII BSD/Darwin/Hardware subsystems into a single `RamFs::phase23` field:
//! 1. `adjtime_sigsuspend` (`AdjtimeSigsuspendSubsystem`, Stage M111)
//! 2. `vfs_quota` (`VfsQuotaSubsystem`, Stage M112)
//! 3. `iopolicysys` (`IoPolicySysSubsystem`, Stage M113)
//! 4. `sdhci_mmc` (`SdhciMmcSubsystem`, Stage M114)
//! 5. `mount_privexec` (`MountPrivexecSubsystem`, Stage M115)

/// Single-field `RamFs` aggregator housing all Phase XXIII (`M111..M115`) kernel subsystems.
pub struct Phase23Hub {
    pub adjtime_sigsuspend: crate::adjtime_sigsuspend::AdjtimeSigsuspendSubsystem,
    pub vfs_quota: crate::vfs_quota::VfsQuotaSubsystem,
    pub iopolicysys: crate::iopolicysys::IoPolicySysSubsystem,
    pub sdhci_mmc: crate::sdhci_mmc::SdhciMmcSubsystem,
    pub mount_privexec: crate::mount_privexec::MountPrivexecSubsystem,
}

impl Default for Phase23Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase23Hub {
    /// Constructs a `Phase23Hub` initializing all 5 Phase XXIII (`M111..M115`) subsystems.
    pub fn new() -> Self {
        Self {
            adjtime_sigsuspend: crate::adjtime_sigsuspend::AdjtimeSigsuspendSubsystem::new(),
            vfs_quota: crate::vfs_quota::VfsQuotaSubsystem::new(),
            iopolicysys: crate::iopolicysys::IoPolicySysSubsystem::new(),
            sdhci_mmc: crate::sdhci_mmc::SdhciMmcSubsystem::new(),
            mount_privexec: crate::mount_privexec::MountPrivexecSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXIII subsystems
    /// (`adjtime_sigsuspend`, `iopolicysys`, and `mount_privexec`).
    pub fn on_process_exit(&self, pid: u32) {
        self.adjtime_sigsuspend.on_process_exit(pid);
        self.iopolicysys.on_process_exit(pid);
        self.mount_privexec.on_process_exit(pid);
    }
}
