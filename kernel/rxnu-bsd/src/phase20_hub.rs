#![forbid(unsafe_code)]

//! Stage M96..M100 (`v18.1.0`..`v19.0.0` Centennial GA) — `Phase20Hub` Subsystem Aggregator
//! consolidating all 5 Phase 20 BSD/Darwin subsystems into a single `RamFs::phase20` field:
//! 1. `posix_aio` (`PosixAioSubsystem`, Stage M96)
//! 2. `sysv_msg_sendfile` (`SysvMsgSendfileSubsystem`, Stage M97)
//! 3. `vfs_clone_usrctl` (`VfsCloneUsrctlSubsystem`, Stage M98)
//! 4. `hw_watchdog` (`HwWatchdogSubsystem`, Stage M99)
//! 5. `centennial` (`RxnuCentennialSubsystem`, Stage M100)

/// Single-field `RamFs` aggregator housing all Phase 20 (`M96..M100`) kernel subsystems.
pub struct Phase20Hub {
    pub posix_aio: crate::posix_aio::PosixAioSubsystem,
    pub sysv_msg_sendfile: crate::sysv_msg_sendfile::SysvMsgSendfileSubsystem,
    pub vfs_clone_usrctl: crate::vfs_clone_usrctl::VfsCloneUsrctlSubsystem,
    pub hw_watchdog: crate::hw_watchdog::HwWatchdogSubsystem,
    pub centennial: crate::rxnu_centennial::RxnuCentennialSubsystem,
}

impl Default for Phase20Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase20Hub {
    /// Constructs a `Phase20Hub` initializing all 5 Phase 20 (`M96..M100`) subsystems.
    pub fn new() -> Self {
        Self {
            posix_aio: crate::posix_aio::PosixAioSubsystem::new(),
            sysv_msg_sendfile: crate::sysv_msg_sendfile::SysvMsgSendfileSubsystem::new(),
            vfs_clone_usrctl: crate::vfs_clone_usrctl::VfsCloneUsrctlSubsystem::new(),
            hw_watchdog: crate::hw_watchdog::HwWatchdogSubsystem::new(),
            centennial: crate::rxnu_centennial::RxnuCentennialSubsystem::new(),
        }
    }
}
