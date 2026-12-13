#![forbid(unsafe_code)]

//! Stage M101..M105 (`v19.1.0`..`v20.0.0` Major Milestone GA) — `Phase21Hub` Subsystem Aggregator
//! consolidating all 5 Phase 21 BSD/Darwin/Virtio subsystems into a single `RamFs::phase21` field:
//! 1. `sysv_sem` (`SysvSemSubsystem`, Stage M101)
//! 2. `kauth_acl_ext` (`KauthAclExtSubsystem`, Stage M102)
//! 3. `vm_pressure_inherit` (`VmPressureInheritSubsystem`, Stage M103)
//! 4. `pvpanic` (`PvPanicSubsystem`, Stage M104)
//! 5. `pid_freeze_uexc` (`PidFreezeUexcSubsystem`, Stage M105)

/// Single-field `RamFs` aggregator housing all Phase 21 (`M101..M105`) kernel subsystems.
pub struct Phase21Hub {
    pub sysv_sem: crate::sysv_sem::SysvSemSubsystem,
    pub kauth_acl_ext: crate::kauth_acl_ext::KauthAclExtSubsystem,
    pub vm_pressure_inherit: crate::vm_pressure_inherit::VmPressureInheritSubsystem,
    pub pvpanic: crate::pvpanic::PvPanicSubsystem,
    pub pid_freeze_uexc: crate::pid_freeze_uexc::PidFreezeUexcSubsystem,
}

impl Default for Phase21Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Phase21Hub {
    /// Constructs a `Phase21Hub` initializing all 5 Phase 21 (`M101..M105`) subsystems.
    pub fn new() -> Self {
        Self {
            sysv_sem: crate::sysv_sem::SysvSemSubsystem::new(),
            kauth_acl_ext: crate::kauth_acl_ext::KauthAclExtSubsystem::new(),
            vm_pressure_inherit: crate::vm_pressure_inherit::VmPressureInheritSubsystem::new(),
            pvpanic: crate::pvpanic::PvPanicSubsystem::new(),
            pid_freeze_uexc: crate::pid_freeze_uexc::PidFreezeUexcSubsystem::new(),
        }
    }

    /// Propagates process exit cleanup across stateful Phase 21 per-process subsystems
    /// (`sysv_sem`, `vm_pressure_inherit`, and `pid_freeze_uexc`).
    pub fn on_process_exit(&self, pid: u32) {
        self.sysv_sem.on_process_exit(pid);
        self.vm_pressure_inherit.on_process_exit(pid);
        self.pid_freeze_uexc.on_process_exit(pid);
    }
}
