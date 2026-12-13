#![forbid(unsafe_code)]

//! Stage M106..M110 (`v20.1.0`..`v21.0.0` Major Milestone GA) — `Phase22Hub` Subsystem Aggregator
//! consolidating all 5 Phase XXII BSD/Darwin/Virtio subsystems into a single `RamFs::phase22` field:
//! 1. `acct_coproc` (`AcctCoprocSubsystem`, Stage M106)
//! 2. `vfs_snapshot` (`VfsSnapshotSubsystem`, Stage M107)
//! 3. `vm_madvise_mincore` (`VmMadviseMincoreSubsystem`, Stage M108)
//! 4. `ivshmem` (`IvshmemSubsystem`, Stage M109)
//! 5. `fh_mac_mount` (`FhMacMountSubsystem`, Stage M110)

/// Single-field `RamFs` aggregator housing all Phase XXII (`M106..M110`) kernel subsystems.
pub struct Phase22Hub {
    pub acct_coproc: crate::acct_coproc::AcctCoprocSubsystem,
    pub vfs_snapshot: crate::vfs_snapshot::VfsSnapshotSubsystem,
    pub vm_madvise_mincore: crate::vm_madvise_mincore::VmMadviseMincoreSubsystem,
    pub ivshmem: crate::ivshmem::IvshmemSubsystem,
    pub fh_mac_mount: crate::fh_mac_mount::FhMacMountSubsystem,
}

impl Default for Phase22Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase22Hub {
    /// Constructs a `Phase22Hub` initializing all 5 Phase XXII (`M106..M110`) subsystems.
    pub fn new() -> Self {
        Self {
            acct_coproc: crate::acct_coproc::AcctCoprocSubsystem::new(),
            vfs_snapshot: crate::vfs_snapshot::VfsSnapshotSubsystem::new(),
            vm_madvise_mincore: crate::vm_madvise_mincore::VmMadviseMincoreSubsystem::new(),
            ivshmem: crate::ivshmem::IvshmemSubsystem::new(),
            fh_mac_mount: crate::fh_mac_mount::FhMacMountSubsystem::new(),
        }
    }

    /// Propagates process exit accounting and VM metadata cleanup across Phase XXII subsystems
    /// (`acct_coproc` and `vm_madvise_mincore`).
    pub fn on_process_exit(
        &self,
        vfs: &crate::vfs::RamFs,
        pid: u32,
        uid: u32,
        exit_wstatus: i32,
    ) {
        self.acct_coproc
            .on_process_exit(vfs, pid, uid, exit_wstatus);
        self.vm_madvise_mincore.on_process_exit(pid);
    }
}
