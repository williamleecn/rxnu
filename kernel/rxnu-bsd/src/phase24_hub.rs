#![forbid(unsafe_code)]

//! Stage M116..M120 (`v22.1.0`..`v23.0.0` Major Milestone GA — 100% `455 / 455` Non-`nosys`
//! XNU BSD Syscall Coverage!) — `Phase24Hub` Subsystem Aggregator consolidating all 5
//! Phase XXIV BSD/Darwin/PCIe subsystems into a single `RamFs::phase24` field:
//! 1. `fileport_mknod` (`FileportMknodSubsystem`, Stage M116)
//! 2. `thread_cred_ugid` (`ThreadCredUgidSubsystem`, Stage M117)
//! 3. `pthread_cwd_cancel` (`PthreadCwdCancelSubsystem`, Stage M118)
//! 4. `pci_edu` (`PciEduSubsystem`, Stage M119)
//! 5. `mac_exec_v23` (`MacExecV23Subsystem`, Stage M120)

/// Single-field `RamFs` aggregator housing all Phase XXIV (`M116..M120`) kernel subsystems.
pub struct Phase24Hub {
    pub fileport_mknod: crate::fileport_mknod::FileportMknodSubsystem,
    pub thread_cred_ugid: crate::thread_cred_ugid::ThreadCredUgidSubsystem,
    pub pthread_cwd_cancel: crate::pthread_cwd_cancel::PthreadCwdCancelSubsystem,
    pub pci_edu: crate::pci_edu::PciEduSubsystem,
    pub mac_exec_v23: crate::mac_exec_v23::MacExecV23Subsystem,
}

impl Default for Phase24Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase24Hub {
    /// Constructs a `Phase24Hub` initializing all 5 Phase XXIV (`M116..M120`) subsystems.
    pub fn new() -> Self {
        Self {
            fileport_mknod: crate::fileport_mknod::FileportMknodSubsystem::new(),
            thread_cred_ugid: crate::thread_cred_ugid::ThreadCredUgidSubsystem::new(),
            pthread_cwd_cancel: crate::pthread_cwd_cancel::PthreadCwdCancelSubsystem::new(),
            pci_edu: crate::pci_edu::PciEduSubsystem::new(),
            mac_exec_v23: crate::mac_exec_v23::MacExecV23Subsystem::new(),
        }
    }

    /// Propagates process exit cleanup across Phase XXIV subsystems
    /// (`fileport_mknod`, `thread_cred_ugid`, `pthread_cwd_cancel`, and `mac_exec_v23`).
    pub fn on_process_exit(&self, pid: u32) {
        self.fileport_mknod.on_process_exit(pid);
        self.thread_cred_ugid.on_process_exit(pid);
        self.pthread_cwd_cancel.on_process_exit(pid);
        self.mac_exec_v23.on_process_exit(pid);
    }
}
