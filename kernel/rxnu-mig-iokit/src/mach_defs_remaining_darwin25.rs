#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) remaining 11 `osfmk/mach/*.defs` MIG subsystem bases,
//! routine IDs, `+100` reply IDs, `simpleroutine` metadata, and fixed-size `no_std` wire codecs.
//!
//! Verified directly against `/working_dir/.../xnu-12377.121.6/osfmk/mach/`:
//! - `mach_eventlink.defs` (`716200`, `KernelServer`)
//! - `memory_entry.defs` (`4900`, `KernelServer`)
//! - `restartable.defs` (`8000`, `KernelServer`)
//! - `semaphore.defs` (`617200`, `KernelServer`)
//! - `task_access.defs` (`27000`, `KernelUser`)
//! - `upl.defs` (`2050`, `KernelServer` / `KernelUser`)
//! - `ledger.defs` (`5000`, `KernelServer` / `KernelUser`, empty subsystem)
//! - `host_security.defs` (`600`, `KernelServer`, obsolete interfaces)
//! - `clock_priv.defs` (`1200`, `KernelServer`, obsolete interfaces)
//! - `resource_notify.defs` (`827800`, `KernelUser`, all `SimpleRoutine`)
//! - `vfs_nspace.defs` (`867800`, `KernelUser`)

/// Standard MIG reply ID offset (`reply_id = request_id + 100`).
pub const MIG_REPLY_ID_OFFSET: i32 = 100;

/// Maximum number of `task_restartable_range_t` entries per `task_restartable_ranges_register`.
pub const TASK_RESTARTABLE_MAX_RANGES: usize = 64;

/// Wire size of a single `task_restartable_range_t` (`array[2] of uint64_t`).
pub const TASK_RESTARTABLE_RANGE_WIRE_LEN: usize = 16;

// ---------------------------------------------------------------------------
// 1. mach_eventlink.defs (subsystem 716200, KernelServer)
// ---------------------------------------------------------------------------

pub const MIG_MACH_EVENTLINK_SUBSYSTEM_BASE: i32 = 716_200;
pub const MIG_MACH_EVENTLINK_CREATE_ID: i32 = 716_200;
pub const MIG_MACH_EVENTLINK_DESTROY_ID: i32 = 716_201;
pub const MIG_MACH_EVENTLINK_ASSOCIATE_ID: i32 = 716_202;
pub const MIG_MACH_EVENTLINK_DISASSOCIATE_ID: i32 = 716_203;

pub const MIG_MACH_EVENTLINK_CREATE_REPLY_ID: i32 = MIG_MACH_EVENTLINK_CREATE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_EVENTLINK_DESTROY_REPLY_ID: i32 = MIG_MACH_EVENTLINK_DESTROY_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_EVENTLINK_ASSOCIATE_REPLY_ID: i32 = MIG_MACH_EVENTLINK_ASSOCIATE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_EVENTLINK_DISASSOCIATE_REPLY_ID: i32 = MIG_MACH_EVENTLINK_DISASSOCIATE_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 2. memory_entry.defs (subsystem 4900, KernelServer)
// ---------------------------------------------------------------------------

pub const MIG_MEMORY_ENTRY_SUBSYSTEM_BASE: i32 = 4_900;
pub const MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_ID: i32 = 4_900;
pub const MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_ID: i32 = 4_901;
/// `mach_memory_entry_ownership_from_user` under `KERNEL_SERVER && !SANDBOX_COMPILER`;
/// `mach_memory_entry_ownership` otherwise.
pub const MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_ID: i32 = 4_902;
pub const MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_ID: i32 = 4_903;

pub const MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_REPLY_ID: i32 =
    MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_REPLY_ID: i32 =
    MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_REPLY_ID: i32 =
    MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_REPLY_ID: i32 =
    MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 3. restartable.defs (subsystem task_restartable 8000, KernelServer)
// ---------------------------------------------------------------------------

pub const MIG_TASK_RESTARTABLE_SUBSYSTEM_BASE: i32 = 8_000;
pub const MIG_TASK_RESTARTABLE_RANGES_REGISTER_ID: i32 = 8_000;
pub const MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_ID: i32 = 8_001;

pub const MIG_TASK_RESTARTABLE_RANGES_REGISTER_REPLY_ID: i32 =
    MIG_TASK_RESTARTABLE_RANGES_REGISTER_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_REPLY_ID: i32 =
    MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 4. semaphore.defs (subsystem 617200, KernelServer)
// ---------------------------------------------------------------------------

pub const MIG_SEMAPHORE_SUBSYSTEM_BASE: i32 = 617_200;
pub const MIG_SEMAPHORE_SIGNAL_ID: i32 = 617_200;
pub const MIG_SEMAPHORE_SIGNAL_ALL_ID: i32 = 617_201;
pub const MIG_SEMAPHORE_WAIT_ID: i32 = 617_202;
pub const MIG_SEMAPHORE_SIGNAL_THREAD_ID: i32 = 617_203;
pub const MIG_SEMAPHORE_TIMEDWAIT_ID: i32 = 617_204;
pub const MIG_SEMAPHORE_WAIT_SIGNAL_ID: i32 = 617_205;
pub const MIG_SEMAPHORE_TIMEDWAIT_SIGNAL_ID: i32 = 617_206;

pub const MIG_SEMAPHORE_SIGNAL_REPLY_ID: i32 = MIG_SEMAPHORE_SIGNAL_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_SIGNAL_ALL_REPLY_ID: i32 = MIG_SEMAPHORE_SIGNAL_ALL_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_WAIT_REPLY_ID: i32 = MIG_SEMAPHORE_WAIT_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_SIGNAL_THREAD_REPLY_ID: i32 =
    MIG_SEMAPHORE_SIGNAL_THREAD_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_TIMEDWAIT_REPLY_ID: i32 = MIG_SEMAPHORE_TIMEDWAIT_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_WAIT_SIGNAL_REPLY_ID: i32 =
    MIG_SEMAPHORE_WAIT_SIGNAL_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_SEMAPHORE_TIMEDWAIT_SIGNAL_REPLY_ID: i32 =
    MIG_SEMAPHORE_TIMEDWAIT_SIGNAL_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 5. task_access.defs (subsystem 27000, KernelUser)
// ---------------------------------------------------------------------------

pub const MIG_TASK_ACCESS_SUBSYSTEM_BASE: i32 = 27_000;
pub const MIG_CHECK_TASK_ACCESS_ID: i32 = 27_000;
pub const MIG_FIND_CODE_SIGNATURE_ID: i32 = 27_001;
pub const MIG_CHECK_TASK_ACCESS_WITH_FLAVOR_ID: i32 = 27_002;

pub const MIG_CHECK_TASK_ACCESS_REPLY_ID: i32 = MIG_CHECK_TASK_ACCESS_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_FIND_CODE_SIGNATURE_REPLY_ID: i32 = MIG_FIND_CODE_SIGNATURE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_CHECK_TASK_ACCESS_WITH_FLAVOR_REPLY_ID: i32 =
    MIG_CHECK_TASK_ACCESS_WITH_FLAVOR_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 6. upl.defs (subsystem 2050, KernelServer / KernelUser)
// ---------------------------------------------------------------------------

pub const MIG_UPL_SUBSYSTEM_BASE: i32 = 2_050;
pub const MIG_UPL_ABORT_ID: i32 = 2_050;
pub const MIG_UPL_ABORT_RANGE_ID: i32 = 2_051;
pub const MIG_UPL_COMMIT_ID: i32 = 2_052;
pub const MIG_UPL_COMMIT_RANGE_ID: i32 = 2_053;

pub const MIG_UPL_ABORT_REPLY_ID: i32 = MIG_UPL_ABORT_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_UPL_ABORT_RANGE_REPLY_ID: i32 = MIG_UPL_ABORT_RANGE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_UPL_COMMIT_REPLY_ID: i32 = MIG_UPL_COMMIT_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_UPL_COMMIT_RANGE_REPLY_ID: i32 = MIG_UPL_COMMIT_RANGE_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 7. ledger.defs (subsystem 5000, KernelServer / KernelUser, 0 routines)
// ---------------------------------------------------------------------------

pub const MIG_LEDGER_SUBSYSTEM_BASE: i32 = 5_000;
pub const MIG_LEDGER_ROUTINE_COUNT: usize = 0;

// ---------------------------------------------------------------------------
// 8. host_security.defs (subsystem 600, KernelServer, obsolete)
// ---------------------------------------------------------------------------

pub const MIG_HOST_SECURITY_SUBSYSTEM_BASE: i32 = 600;
pub const MIG_HOST_SECURITY_CREATE_TASK_TOKEN_ID: i32 = 600;
pub const MIG_HOST_SECURITY_SET_TASK_TOKEN_ID: i32 = 601;

pub const MIG_HOST_SECURITY_CREATE_TASK_TOKEN_REPLY_ID: i32 =
    MIG_HOST_SECURITY_CREATE_TASK_TOKEN_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_HOST_SECURITY_SET_TASK_TOKEN_REPLY_ID: i32 =
    MIG_HOST_SECURITY_SET_TASK_TOKEN_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 9. clock_priv.defs (subsystem 1200, KernelServer, obsolete)
// ---------------------------------------------------------------------------

pub const MIG_CLOCK_PRIV_SUBSYSTEM_BASE: i32 = 1_200;
pub const MIG_CLOCK_PRIV_SET_TIME_ID: i32 = 1_200;
pub const MIG_CLOCK_PRIV_SET_ATTRIBUTES_ID: i32 = 1_201;

pub const MIG_CLOCK_PRIV_SET_TIME_REPLY_ID: i32 = MIG_CLOCK_PRIV_SET_TIME_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_CLOCK_PRIV_SET_ATTRIBUTES_REPLY_ID: i32 =
    MIG_CLOCK_PRIV_SET_ATTRIBUTES_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// 10. resource_notify.defs (subsystem 827800, KernelUser, all SimpleRoutine)
// ---------------------------------------------------------------------------

pub const MIG_RESOURCE_NOTIFY_SUBSYSTEM_BASE: i32 = 827_800;
pub const MIG_RESOURCE_NOTIFY_CPU_USAGE_VIOLATION_ID: i32 = 827_800;
pub const MIG_RESOURCE_NOTIFY_CPU_WAKES_VIOLATION_ID: i32 = 827_801;
pub const MIG_RESOURCE_NOTIFY_DISK_WRITES_VIOLATION_ID: i32 = 827_802;
pub const MIG_RESOURCE_NOTIFY_PORT_SPACE_VIOLATION_ID: i32 = 827_803;
pub const MIG_RESOURCE_NOTIFY_FILE_DESCRIPTORS_VIOLATION_ID: i32 = 827_804;
/// Present under `KERNEL_USER || KQWORKLOOPS_VIOLATION_SUPPORTED`; `skip;` otherwise.
pub const MIG_RESOURCE_NOTIFY_KQWORKLOOPS_VIOLATION_ID: i32 = 827_805;

// ---------------------------------------------------------------------------
// 11. vfs_nspace.defs (subsystem 867800, KernelUser)
// ---------------------------------------------------------------------------

pub const MIG_VFS_NSPACE_SUBSYSTEM_BASE: i32 = 867_800;
pub const MIG_NSPACE_HANDLE_ID: i32 = 867_800;
pub const MIG_NSPACE_RESOLVE_CANCEL_ID: i32 = 867_801;
pub const MIG_NSPACE_RESOLVE_PATH_ID: i32 = 867_802;
pub const MIG_VFS_RESOLVE_FILE_ID: i32 = 867_803;
pub const MIG_VFS_RESOLVE_DIR_ID: i32 = 867_804;
pub const MIG_VFS_RESOLVE_FILE_WITH_AUDIT_TOKEN_ID: i32 = 867_805;
pub const MIG_VFS_RESOLVE_DIR_WITH_AUDIT_TOKEN_ID: i32 = 867_806;
pub const MIG_VFS_RESOLVE_REPARENT_WITH_AUDIT_TOKEN_ID: i32 = 867_807;

pub const MIG_NSPACE_HANDLE_REPLY_ID: i32 = MIG_NSPACE_HANDLE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_NSPACE_RESOLVE_CANCEL_REPLY_ID: i32 =
    MIG_NSPACE_RESOLVE_CANCEL_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_NSPACE_RESOLVE_PATH_REPLY_ID: i32 = MIG_NSPACE_RESOLVE_PATH_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_VFS_RESOLVE_FILE_REPLY_ID: i32 = MIG_VFS_RESOLVE_FILE_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_VFS_RESOLVE_DIR_REPLY_ID: i32 = MIG_VFS_RESOLVE_DIR_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_VFS_RESOLVE_FILE_WITH_AUDIT_TOKEN_REPLY_ID: i32 =
    MIG_VFS_RESOLVE_FILE_WITH_AUDIT_TOKEN_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_VFS_RESOLVE_DIR_WITH_AUDIT_TOKEN_REPLY_ID: i32 =
    MIG_VFS_RESOLVE_DIR_WITH_AUDIT_TOKEN_ID + MIG_REPLY_ID_OFFSET;
pub const MIG_VFS_RESOLVE_REPARENT_WITH_AUDIT_TOKEN_REPLY_ID: i32 =
    MIG_VFS_RESOLVE_REPARENT_WITH_AUDIT_TOKEN_ID + MIG_REPLY_ID_OFFSET;

// ---------------------------------------------------------------------------
// Classification & reply helpers
// ---------------------------------------------------------------------------

/// Classifies a MIG request `msgh_id` across the 11 remaining Darwin 25 `osfmk/mach/*.defs` files.
///
/// Returns `Some((subsystem_name, routine_name, is_simpleroutine))` for every non-`skip` routine ID.
#[inline]
pub const fn classify_remaining_mach_mig_routine(
    msgh_id: i32,
) -> Option<(&'static str, &'static str, bool)> {
    let entry = match msgh_id {
        // mach_eventlink.defs (716200)
        MIG_MACH_EVENTLINK_CREATE_ID => ("mach_eventlink", "mach_eventlink_create", false),
        MIG_MACH_EVENTLINK_DESTROY_ID => ("mach_eventlink", "mach_eventlink_destroy", false),
        MIG_MACH_EVENTLINK_ASSOCIATE_ID => ("mach_eventlink", "mach_eventlink_associate", false),
        MIG_MACH_EVENTLINK_DISASSOCIATE_ID => {
            ("mach_eventlink", "mach_eventlink_disassociate", false)
        }
        // memory_entry.defs (4900)
        MIG_MACH_MEMORY_ENTRY_PURGABLE_CONTROL_ID => {
            ("memory_entry", "mach_memory_entry_purgable_control", false)
        }
        MIG_MACH_MEMORY_ENTRY_ACCESS_TRACKING_ID => {
            ("memory_entry", "mach_memory_entry_access_tracking", false)
        }
        MIG_MACH_MEMORY_ENTRY_OWNERSHIP_FROM_USER_ID => (
            "memory_entry",
            "mach_memory_entry_ownership_from_user",
            false,
        ),
        MIG_MACH_MEMORY_ENTRY_GET_PAGE_COUNTS_ID => {
            ("memory_entry", "mach_memory_entry_get_page_counts", false)
        }
        // restartable.defs (task_restartable 8000)
        MIG_TASK_RESTARTABLE_RANGES_REGISTER_ID => (
            "task_restartable",
            "task_restartable_ranges_register",
            false,
        ),
        MIG_TASK_RESTARTABLE_RANGES_SYNCHRONIZE_ID => (
            "task_restartable",
            "task_restartable_ranges_synchronize",
            false,
        ),
        // semaphore.defs (617200)
        MIG_SEMAPHORE_SIGNAL_ID => ("semaphore", "semaphore_signal", false),
        MIG_SEMAPHORE_SIGNAL_ALL_ID => ("semaphore", "semaphore_signal_all", false),
        MIG_SEMAPHORE_WAIT_ID => ("semaphore", "semaphore_wait", false),
        MIG_SEMAPHORE_SIGNAL_THREAD_ID => ("semaphore", "semaphore_signal_thread", false),
        MIG_SEMAPHORE_TIMEDWAIT_ID => ("semaphore", "semaphore_timedwait", false),
        MIG_SEMAPHORE_WAIT_SIGNAL_ID => ("semaphore", "semaphore_wait_signal", false),
        MIG_SEMAPHORE_TIMEDWAIT_SIGNAL_ID => ("semaphore", "semaphore_timedwait_signal", false),
        // task_access.defs (27000)
        MIG_CHECK_TASK_ACCESS_ID => ("task_access", "check_task_access", false),
        MIG_FIND_CODE_SIGNATURE_ID => ("task_access", "find_code_signature", false),
        MIG_CHECK_TASK_ACCESS_WITH_FLAVOR_ID => {
            ("task_access", "check_task_access_with_flavor", false)
        }
        // upl.defs (2050)
        MIG_UPL_ABORT_ID => ("upl", "upl_abort", false),
        MIG_UPL_ABORT_RANGE_ID => ("upl", "upl_abort_range", false),
        MIG_UPL_COMMIT_ID => ("upl", "upl_commit", false),
        MIG_UPL_COMMIT_RANGE_ID => ("upl", "upl_commit_range", false),
        // host_security.defs (600, obsolete)
        MIG_HOST_SECURITY_CREATE_TASK_TOKEN_ID => {
            ("host_security", "host_security_create_task_token", false)
        }
        MIG_HOST_SECURITY_SET_TASK_TOKEN_ID => {
            ("host_security", "host_security_set_task_token", false)
        }
        // clock_priv.defs (1200, obsolete)
        MIG_CLOCK_PRIV_SET_TIME_ID => ("clock_priv", "clock_set_time", false),
        MIG_CLOCK_PRIV_SET_ATTRIBUTES_ID => ("clock_priv", "clock_set_attributes", false),
        // resource_notify.defs (827800, all SimpleRoutine)
        MIG_RESOURCE_NOTIFY_CPU_USAGE_VIOLATION_ID => {
            ("resource_notify", "cpu_usage_violation", true)
        }
        MIG_RESOURCE_NOTIFY_CPU_WAKES_VIOLATION_ID => {
            ("resource_notify", "cpu_wakes_violation", true)
        }
        MIG_RESOURCE_NOTIFY_DISK_WRITES_VIOLATION_ID => {
            ("resource_notify", "disk_writes_violation", true)
        }
        MIG_RESOURCE_NOTIFY_PORT_SPACE_VIOLATION_ID => {
            ("resource_notify", "port_space_violation", true)
        }
        MIG_RESOURCE_NOTIFY_FILE_DESCRIPTORS_VIOLATION_ID => {
            ("resource_notify", "file_descriptors_violation", true)
        }
        MIG_RESOURCE_NOTIFY_KQWORKLOOPS_VIOLATION_ID => {
            ("resource_notify", "kqworkloops_violation", true)
        }
        // vfs_nspace.defs (867800)
        MIG_NSPACE_HANDLE_ID => ("vfs_nspace", "nspace_handle", false),
        MIG_NSPACE_RESOLVE_CANCEL_ID => ("vfs_nspace", "nspace_resolve_cancel", false),
        MIG_NSPACE_RESOLVE_PATH_ID => ("vfs_nspace", "nspace_resolve_path", false),
        MIG_VFS_RESOLVE_FILE_ID => ("vfs_nspace", "vfs_resolve_file", false),
        MIG_VFS_RESOLVE_DIR_ID => ("vfs_nspace", "vfs_resolve_dir", false),
        MIG_VFS_RESOLVE_FILE_WITH_AUDIT_TOKEN_ID => {
            ("vfs_nspace", "vfs_resolve_file_with_audit_token", false)
        }
        MIG_VFS_RESOLVE_DIR_WITH_AUDIT_TOKEN_ID => {
            ("vfs_nspace", "vfs_resolve_dir_with_audit_token", false)
        }
        MIG_VFS_RESOLVE_REPARENT_WITH_AUDIT_TOKEN_ID => {
            ("vfs_nspace", "vfs_resolve_reparent_with_audit_token", false)
        }
        _ => return None,
    };
    Some(entry)
}

/// Returns the MIG reply message ID (`msgh_id + 100`) for request-reply routines in the
/// 11 remaining Darwin 25 `osfmk/mach/*.defs` files, or `None` for `simpleroutine` / unknown IDs.
#[inline]
pub const fn mig_reply_id_for_remaining(msgh_id: i32) -> Option<i32> {
    match classify_remaining_mach_mig_routine(msgh_id) {
        Some((_, _, false)) => Some(msgh_id + MIG_REPLY_ID_OFFSET),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Fixed-size `no_std` wire codec structs
// ---------------------------------------------------------------------------

/// Error returned when decoding or encoding a fixed-size MIG request wire struct.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemainingMigWireError {
    /// Provided slice is shorter than the fixed wire layout.
    BufferTooShort,
    /// `task_restartable_ranges_register` exceeded `array[*:64]` limit.
    RangeCountExceeded,
}

/// MIG request body for `mach_eventlink_create` (`msgh_id = 716200`) following `MachMsgHeaderWire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MachEventlinkCreateReqWire {
    pub ndr: [u8; 8],
    pub option: u32,
}

impl MachEventlinkCreateReqWire {
    pub const WIRE_LEN: usize = 12;

    /// Encodes the wire body into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, RemainingMigWireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        dst[0..8].copy_from_slice(&self.ndr);
        dst[8..12].copy_from_slice(&self.option.to_le_bytes());
        Ok(Self::WIRE_LEN)
    }

    /// Decodes the wire body from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, RemainingMigWireError> {
        if src.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&src[0..8]);
        let option = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        Ok(Self { ndr, option })
    }
}

/// MIG request body header for `task_restartable_ranges_register` (`msgh_id = 8000`)
/// following `MachMsgHeaderWire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskRestartableRangesRegisterHdrWire {
    pub ndr: [u8; 8],
    pub ranges_cnt: u32,
}

impl TaskRestartableRangesRegisterHdrWire {
    pub const WIRE_LEN: usize = 12;

    /// Encodes the wire header into `dst`, rejecting counts above `TASK_RESTARTABLE_MAX_RANGES`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, RemainingMigWireError> {
        if (self.ranges_cnt as usize) > TASK_RESTARTABLE_MAX_RANGES {
            return Err(RemainingMigWireError::RangeCountExceeded);
        }
        if dst.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        dst[0..8].copy_from_slice(&self.ndr);
        dst[8..12].copy_from_slice(&self.ranges_cnt.to_le_bytes());
        Ok(Self::WIRE_LEN)
    }

    /// Decodes the wire header from `src`, validating `ranges_cnt <= 64`.
    pub fn decode(src: &[u8]) -> Result<Self, RemainingMigWireError> {
        if src.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&src[0..8]);
        let ranges_cnt = u32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        if (ranges_cnt as usize) > TASK_RESTARTABLE_MAX_RANGES {
            return Err(RemainingMigWireError::RangeCountExceeded);
        }
        Ok(Self { ndr, ranges_cnt })
    }

    /// Expected total request body length (header + inline `task_restartable_range_t` array).
    #[inline]
    pub const fn expected_body_len(&self) -> Option<usize> {
        let count = self.ranges_cnt as usize;
        if count > TASK_RESTARTABLE_MAX_RANGES {
            return None;
        }
        Some(Self::WIRE_LEN + count * TASK_RESTARTABLE_RANGE_WIRE_LEN)
    }
}

/// MIG request body for `mach_memory_entry_access_tracking` (`msgh_id = 4901`)
/// following `MachMsgHeaderWire`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryEntryAccessReqWire {
    pub ndr: [u8; 8],
    pub access_tracking: i32,
}

impl MemoryEntryAccessReqWire {
    pub const WIRE_LEN: usize = 12;

    /// Encodes the wire body into `dst`.
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize, RemainingMigWireError> {
        if dst.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        dst[0..8].copy_from_slice(&self.ndr);
        dst[8..12].copy_from_slice(&self.access_tracking.to_le_bytes());
        Ok(Self::WIRE_LEN)
    }

    /// Decodes the wire body from `src`.
    pub fn decode(src: &[u8]) -> Result<Self, RemainingMigWireError> {
        if src.len() < Self::WIRE_LEN {
            return Err(RemainingMigWireError::BufferTooShort);
        }
        let mut ndr = [0u8; 8];
        ndr.copy_from_slice(&src[0..8]);
        let access_tracking = i32::from_le_bytes([src[8], src[9], src[10], src[11]]);
        Ok(Self {
            ndr,
            access_tracking,
        })
    }
}
