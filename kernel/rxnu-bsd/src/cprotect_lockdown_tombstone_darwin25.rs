#![forbid(unsafe_code)]
//! Darwin 25 (`xnu-12377.121.6`) parity module covering:
//! - `bsd/sys/content_protection.h` & `bsd/sys/cprotect.h`
//! - `bsd/sys/doc_tombstone.h`
//! - `bsd/sys/lockdown_mode.h` & `bsd/sys/trusted_execution_monitor.h`
//! - `bsd/sys/process_policy.h` & `bsd/sys/proc_ro.h`
//!
//! Verified absences in `xnu-12377.121.6` headers:
//! - `CP_EFFECTIVE_CLASSMASK` and `CPX_*` flag macros are not defined in
//!   `content_protection.h` or `cprotect.h`.
//! - Keystore action constants are named `CP_ACTION_*` (not `KEY_STORE_ACTION_*`).
//! - `trusted_execution_monitor.h` references external `<TrustedExecutionMonitor/API.h>`
//!   types not present in `bsd/sys/`.

use alloc::string::String;
use alloc::vec::Vec;

/// POSIX `EPERM` error code.
pub const EPERM: i32 = 1;
/// POSIX `EINVAL` error code.
pub const EINVAL: i32 = 22;

// ---------------------------------------------------------------------------
// bsd/sys/content_protection.h
// ---------------------------------------------------------------------------

pub const PROTECTION_CLASS_DIR_NONE: u32 = 0;
pub const PROTECTION_CLASS_A: u32 = 1;
pub const PROTECTION_CLASS_B: u32 = 2;
pub const PROTECTION_CLASS_C: u32 = 3;
pub const PROTECTION_CLASS_D: u32 = 4;
pub const PROTECTION_CLASS_E: u32 = 5;
pub const PROTECTION_CLASS_F: u32 = 6;
pub const PROTECTION_CLASS_CX: u32 = 7;

pub const PROTECTION_CLASS_MIN: u32 = PROTECTION_CLASS_A;
pub const PROTECTION_CLASS_MAX: u32 = PROTECTION_CLASS_CX;
pub const PROTECTION_CLASS_DEFAULT: i32 = -1;

// ---------------------------------------------------------------------------
// bsd/sys/cprotect.h
// ---------------------------------------------------------------------------

pub const CP_MAX_WRAPPEDKEYSIZE: usize = 128;
pub const VFS_CP_MAX_CACHEBUFLEN: usize = 64;

/// Keystore action constants (`CP_ACTION_*`; note XNU does not use `KEY_STORE_ACTION_*`).
pub const CP_ACTION_LOCKED: u32 = 0;
pub const CP_ACTION_UNLOCKED: u32 = 1;
pub const CP_ACTION_EP_INVALIDATED: u32 = 2;
pub const CP_ACTION_CX_EXPIRED: u32 = 3;

/// Device / keybag lock states.
pub const CP_LOCKED_STATE: u32 = 0;
pub const CP_UNLOCKED_STATE: u32 = 1;
pub const CP_EP_INVALIDATED: u32 = 0;
pub const CP_CX_EXPIRED: u32 = 0;

/// Raw key flag.
pub const CP_RAW_KEY_WRAPPEDKEY: u32 = 0x0000_0001;

/// High-level device keybag lock state used for content-protection I/O checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKeybagState {
    BeforeFirstUnlock,
    Locked,
    Unlocked,
}

impl DeviceKeybagState {
    /// Returns the raw `CP_LOCKED_STATE` / `CP_UNLOCKED_STATE` value.
    pub const fn to_cp_state(self) -> u32 {
        match self {
            Self::BeforeFirstUnlock | Self::Locked => CP_LOCKED_STATE,
            Self::Unlocked => CP_UNLOCKED_STATE,
        }
    }
}

/// Applies a `CP_ACTION_*` transition to the current [`DeviceKeybagState`].
pub fn apply_cp_action(action: u32, current: DeviceKeybagState) -> Result<DeviceKeybagState, i32> {
    match action {
        CP_ACTION_LOCKED => Ok(match current {
            DeviceKeybagState::BeforeFirstUnlock => DeviceKeybagState::BeforeFirstUnlock,
            DeviceKeybagState::Locked | DeviceKeybagState::Unlocked => DeviceKeybagState::Locked,
        }),
        CP_ACTION_UNLOCKED => Ok(DeviceKeybagState::Unlocked),
        CP_ACTION_EP_INVALIDATED | CP_ACTION_CX_EXPIRED => Ok(DeviceKeybagState::Locked),
        _ => Err(EINVAL),
    }
}

/// Checks whether a read or write operation against `prot_class` is permitted
/// in the given [`DeviceKeybagState`].
///
/// - Class `DIR_NONE` (0), `D` (4), `F` (6): always permitted.
/// - Class `A` (1): R/W permitted only when `Unlocked`; otherwise `Err(EPERM)`.
/// - Class `B` (2): read requires `Unlocked`; write allowed when `Locked` or
///   `Unlocked` (blocked in `BeforeFirstUnlock` with `Err(EPERM)`).
/// - Class `C` (3): blocked in `BeforeFirstUnlock`; allowed in `Locked` and `Unlocked`.
/// - Class `E` (5), `CX` (7): conservative — permitted only when `Unlocked`.
/// - Unknown class (`> PROTECTION_CLASS_CX`): `Err(EINVAL)`.
pub fn check_cprotect_io_permitted(
    prot_class: u32,
    is_write: bool,
    device_state: DeviceKeybagState,
) -> Result<(), i32> {
    match prot_class {
        PROTECTION_CLASS_DIR_NONE | PROTECTION_CLASS_D | PROTECTION_CLASS_F => Ok(()),
        PROTECTION_CLASS_A | PROTECTION_CLASS_E | PROTECTION_CLASS_CX => {
            if device_state == DeviceKeybagState::Unlocked {
                Ok(())
            } else {
                Err(EPERM)
            }
        }
        PROTECTION_CLASS_B => match device_state {
            DeviceKeybagState::Unlocked => Ok(()),
            DeviceKeybagState::Locked if is_write => Ok(()),
            DeviceKeybagState::BeforeFirstUnlock | DeviceKeybagState::Locked => Err(EPERM),
        },
        PROTECTION_CLASS_C => match device_state {
            DeviceKeybagState::BeforeFirstUnlock => Err(EPERM),
            DeviceKeybagState::Locked | DeviceKeybagState::Unlocked => Ok(()),
        },
        _ => Err(EINVAL),
    }
}

// ---------------------------------------------------------------------------
// bsd/sys/doc_tombstone.h
// ---------------------------------------------------------------------------

/// Mirrors `struct doc_tombstone` fields relevant to safe-save `document_id`
/// preservation across `unlink(orig)` + `rename(tmp -> orig)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocTombstoneEntry {
    pub parent_dir_ino: u64,
    pub parent_vid: u32,
    pub name: String,
    pub document_id: u64,
    pub tombstone_vnode_id: u64,
}

/// Returns `true` if `name` should be ignored by document tombstone tracking
/// (mirrors `doc_tombstone_should_ignore_name` baseline filtering).
pub fn doc_tombstone_should_ignore_name(name: &str) -> bool {
    name.is_empty() || name == "." || name == ".."
}

/// Tracks unlinked document tombstones so a subsequent safe-save rename into
/// the same `(parent_dir_ino, name)` preserves the original `document_id`.
#[derive(Debug, Default, Clone)]
pub struct DocTombstoneTracker {
    entries: Vec<DocTombstoneEntry>,
}

impl DocTombstoneTracker {
    pub const fn new() -> Self {
        Self { entries: Vec::new() }
    }

    /// Saves or updates a tombstone for an unlinked file carrying a `document_id`.
    pub fn record_unlink(
        &mut self,
        parent_dir_ino: u64,
        parent_vid: u32,
        name: &str,
        document_id: u64,
        tombstone_vnode_id: u64,
    ) {
        if doc_tombstone_should_ignore_name(name) || document_id == 0 {
            return;
        }
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.parent_dir_ino == parent_dir_ino && e.name == name)
        {
            existing.parent_vid = parent_vid;
            existing.document_id = document_id;
            existing.tombstone_vnode_id = tombstone_vnode_id;
        } else {
            self.entries.push(DocTombstoneEntry {
                parent_dir_ino,
                parent_vid,
                name: String::from(name),
                document_id,
                tombstone_vnode_id,
            });
        }
    }

    /// Consumes and returns the preserved `document_id` if a tombstone exists
    /// for `(parent_dir_ino, name)` (e.g. during `rename(tmp -> orig)`).
    pub fn consume_on_rename(&mut self, parent_dir_ino: u64, name: &str) -> Option<u64> {
        let pos = self
            .entries
            .iter()
            .position(|e| e.parent_dir_ino == parent_dir_ino && e.name == name)?;
        Some(self.entries.remove(pos).document_id)
    }

    /// Looks up a tombstone without consuming it.
    pub fn peek(&self, parent_dir_ino: u64, name: &str) -> Option<&DocTombstoneEntry> {
        self.entries
            .iter()
            .find(|e| e.parent_dir_ino == parent_dir_ino && e.name == name)
    }

    /// Clears a tombstone entry for `(parent_dir_ino, name)`.
    pub fn clear(&mut self, parent_dir_ino: u64, name: &str) -> bool {
        if let Some(pos) = self
            .entries
            .iter()
            .position(|e| e.parent_dir_ino == parent_dir_ino && e.name == name)
        {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---------------------------------------------------------------------------
// bsd/sys/lockdown_mode.h & bsd/sys/trusted_execution_monitor.h
// ---------------------------------------------------------------------------

/// NVRAM variable name referenced by `lockdown_mode.h`.
pub const LOCKDOWN_MODE_NVRAM_VAR: &str = "ldm";

/// `kTXMImage4APIVersion` from `trusted_execution_monitor.h` (line 36).
pub const TXM_IMAGE4_API_VERSION: u32 = 0;

/// Operations evaluated by [`LockdownPolicyState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockdownOperation {
    UntrustedJit,
    UnsignedFont,
    RestrictedUsb,
    ThirdPartyKext,
    StandardApp,
}

/// Models `lockdown_mode_state` and Lockdown Mode operation gating.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LockdownPolicyState {
    enabled: bool,
}

impl LockdownPolicyState {
    pub const fn new() -> Self {
        Self { enabled: false }
    }

    pub const fn with_enabled(enabled: bool) -> Self {
        Self { enabled }
    }

    pub const fn get_lockdown_mode_state(&self) -> i32 {
        if self.enabled { 1 } else { 0 }
    }

    pub const fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn enable_lockdown_mode(&mut self) {
        self.enabled = true;
    }

    pub fn disable_lockdown_mode(&mut self) {
        self.enabled = false;
    }

    /// Returns `Err(EPERM)` when Lockdown Mode is enabled and `op` is restricted.
    pub const fn check_operation_permitted(&self, op: LockdownOperation) -> Result<(), i32> {
        if !self.enabled {
            return Ok(());
        }
        match op {
            LockdownOperation::UntrustedJit
            | LockdownOperation::UnsignedFont
            | LockdownOperation::RestrictedUsb
            | LockdownOperation::ThirdPartyKext => Err(EPERM),
            LockdownOperation::StandardApp => Ok(()),
        }
    }
}

// ---------------------------------------------------------------------------
// bsd/sys/process_policy.h
// ---------------------------------------------------------------------------

// Policy scopes
pub const PROC_POLICY_SCOPE_PROCESS: u32 = 1;
pub const PROC_POLICY_SCOPE_THREAD: u32 = 2;

// Policy actions
pub const PROC_POLICY_ACTION_APPLY: u32 = 1;
pub const PROC_POLICY_ACTION_RESTORE: u32 = 2;
pub const PROC_POLICY_ACTION_DENYINHERIT: u32 = 3;
pub const PROC_POLICY_ACTION_DENYSELFSET: u32 = 4;
pub const PROC_POLICY_ACTION_ENABLE: u32 = 5;
pub const PROC_POLICY_ACTION_DISABLE: u32 = 6;
pub const PROC_POLICY_ACTION_SET: u32 = 10;
pub const PROC_POLICY_ACTION_GET: u32 = 11;
pub const PROC_POLICY_ACTION_ADD: u32 = 12;
pub const PROC_POLICY_ACTION_REMOVE: u32 = 13;
pub const PROC_POLICY_ACTION_HOLD: u32 = 14;
pub const PROC_POLICY_ACTION_DROP: u32 = 15;

// Policy types
pub const PROC_POLICY_NONE: u32 = 0;
pub const PROC_POLICY_BACKGROUND: u32 = 1;
pub const PROC_POLICY_HARDWARE_ACCESS: u32 = 2;
pub const PROC_POLICY_RESOURCE_STARVATION: u32 = 3;
pub const PROC_POLICY_RESOURCE_USAGE: u32 = 4;
pub const PROC_POLICY_APP_LIFECYCLE: u32 = 5;
pub const PROC_POLICY_APPTYPE: u32 = 6;
pub const PROC_POLICY_BOOST: u32 = 7;
pub const PROC_POLICY_NO_SMT: u32 = 8;
pub const PROC_POLICY_TECS: u32 = 9;

// Background sub-policies
pub const PROC_POLICY_BG_NONE: u32 = 0;
pub const PROC_POLICY_BG_LOWCPUPRI: u32 = 1;
pub const PROC_POLICY_BG_DISKTHROTTLE: u32 = 2;
pub const PROC_POLICY_BG_NETTHROTTLE: u32 = 4;
pub const PROC_POLICY_BG_GPUDENY: u32 = 8;
pub const PROC_POLICY_BG_ALL_OSX: u32 = 0x07;
pub const PROC_POLICY_BG_ALL_IOS: u32 = 0x0F;

// Hardware access sub-policies
pub const PROC_POLICY_HWACCESS_NONE: u32 = 0;
pub const PROC_POLICY_HWACCESS_DISK: u32 = 1;
pub const PROC_POLICY_HWACCESS_GPU: u32 = 2;
pub const PROC_POLICY_HWACCESS_NETWORK: u32 = 3;
pub const PROC_POLICY_HWACCESS_CPU: u32 = 4;

// Disk access attributes
pub const PROC_POLICY_DISKACC_NONE: u32 = 0;
pub const PROC_POLICY_DISKACC_NORMAL: u32 = 1;
pub const PROC_POLICY_DISKACC_FULLACCESS: u32 = 1;
pub const PROC_POLICY_DISKACC_PASSIVE: u32 = 2;
pub const PROC_POLICY_DISKACC_THROTTLE: u32 = 3;

// GPU / Network / CPU access attributes
pub const PROC_POLICY_GPUACC_FULLACCESS: u32 = 0;
pub const PROC_POLICY_GPUACC_DENYACCESS: u32 = 1;
pub const PROC_POLICY_NETACC_FULLACCESS: u32 = 0;
pub const PROC_POLICY_NETACC_THROTTLE: u32 = 1;
pub const PROC_POLICY_CPUACC_FULLACCESS: u32 = 0;
pub const PROC_POLICY_CPUACC_ONE: u32 = 1;
pub const PROC_POLICY_CPUACC_LLCACHE: u32 = 2;

// Resource starvation sub-policies
pub const PROC_POLICY_RS_NONE: u32 = 0;
pub const PROC_POLICY_RS_VIRTUALMEM: u32 = 1;

// Resource usage sub-policies
pub const PROC_POLICY_RUSAGE_NONE: u32 = 0;
pub const PROC_POLICY_RUSAGE_WIREDMEM: u32 = 1;
pub const PROC_POLICY_RUSAGE_VIRTMEM: u32 = 2;
pub const PROC_POLICY_RUSAGE_CPU: u32 = 3;
pub const PROC_POLICY_RUSAGE_DISK: u32 = 4;
pub const PROC_POLICY_RUSAGE_NETWORK: u32 = 5;
pub const PROC_POLICY_RUSAGE_POWER: u32 = 6;

// Resource usage actions
pub const PROC_POLICY_RSRCACT_NONE: u32 = 0;
pub const PROC_POLICY_RSRCACT_THROTTLE: u32 = 1;
pub const PROC_POLICY_RSRCACT_SUSPEND: u32 = 2;
pub const PROC_POLICY_RSRCACT_TERMINATE: u32 = 3;
pub const PROC_POLICY_RSRCACT_NOTIFY_KQ: u32 = 4;
pub const PROC_POLICY_RSRCACT_NOTIFY_EXC: u32 = 5;

// CPU monitor sentinels
pub const PROC_POLICY_CPUMON_DISABLE: u32 = 0xFF;
pub const PROC_POLICY_CPUMON_DEFAULTS: u32 = 0xFE;

// Importance boost sub-policies
pub const PROC_POLICY_IMP_IMPORTANT: u32 = 1;
pub const PROC_POLICY_IMP_STANDARD: u32 = 2;
pub const PROC_POLICY_IMP_DONATION: u32 = 3;

// Apptype sub-policies
pub const PROC_POLICY_APPTYPE_NONE: u32 = 0;
pub const PROC_POLICY_APPTYPE_MODIFY: u32 = 1;
pub const PROC_POLICY_APPTYPE_THREADTHR: u32 = 2;
pub const PROC_POLICY_OSX_APPTYPE_TAL: u32 = 1;
pub const PROC_POLICY_OSX_APPTYPE_DASHCLIENT: u32 = 2;
pub const PROC_POLICY_IOS_DONATEIMP: u32 = 6;
pub const PROC_POLICY_IOS_HOLDIMP: u32 = 7;
pub const PROC_POLICY_IOS_DROPIMP: u32 = 8;

// ---------------------------------------------------------------------------
// bsd/sys/proc_ro.h
// ---------------------------------------------------------------------------

/// Mirrors `struct proc_platform_ro_data` in `bsd/sys/proc_ro.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcPlatformRoData {
    pub p_platform: u32,
    pub p_min_sdk: u32,
    pub p_sdk: u32,
}

/// Immutable read-only process/task snapshot mirroring `struct proc_ro`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcRoSnapshot {
    pub p_pid: i32,
    pub p_uniqueid: u64,
    pub p_idversion: i32,
    pub p_orig_ppid: i32,
    pub p_orig_ppidversion: i32,
    pub p_csflags: u32,
    pub t_flags_ro: u32,
    pub ucred_uid: u32,
    pub ucred_gid: u32,
    pub platform_binary: bool,
    pub p_platform_data: ProcPlatformRoData,
}

/// Violations detected when comparing a candidate snapshot against an immutable
/// `proc_ro` baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcRoViolation {
    PidChanged,
    UniqueIdChanged,
    IdVersionChanged,
    CsFlagsTampered,
    TaskFlagsRoTampered,
    UcredEscalation,
    PlatformBinaryChanged,
    PlatformDataChanged,
}

/// Verifies that no immutable `proc_ro` field has been mutated between
/// `baseline` and `candidate`.
pub fn verify_proc_ro_invariants(
    baseline: &ProcRoSnapshot,
    candidate: &ProcRoSnapshot,
) -> Result<(), Vec<ProcRoViolation>> {
    let mut violations = Vec::new();
    if candidate.p_pid != baseline.p_pid {
        violations.push(ProcRoViolation::PidChanged);
    }
    if candidate.p_uniqueid != baseline.p_uniqueid {
        violations.push(ProcRoViolation::UniqueIdChanged);
    }
    if candidate.p_idversion != baseline.p_idversion {
        violations.push(ProcRoViolation::IdVersionChanged);
    }
    if candidate.p_csflags != baseline.p_csflags {
        violations.push(ProcRoViolation::CsFlagsTampered);
    }
    if candidate.t_flags_ro != baseline.t_flags_ro {
        violations.push(ProcRoViolation::TaskFlagsRoTampered);
    }
    if candidate.ucred_uid != baseline.ucred_uid || candidate.ucred_gid != baseline.ucred_gid {
        violations.push(ProcRoViolation::UcredEscalation);
    }
    if candidate.platform_binary != baseline.platform_binary {
        violations.push(ProcRoViolation::PlatformBinaryChanged);
    }
    if candidate.p_platform_data != baseline.p_platform_data {
        violations.push(ProcRoViolation::PlatformDataChanged);
    }
    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}
