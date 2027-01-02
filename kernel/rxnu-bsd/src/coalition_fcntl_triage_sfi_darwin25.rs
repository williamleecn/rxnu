#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - `bsd/sys/coalition.h`, `bsd/sys/coalition_private.h`, `osfmk/mach/coalition.h`
//! - `bsd/sys/fcntl.h`, `bsd/sys/fcntl_private.h`
//! - `bsd/sys/kdebug_triage.h`
//! - `bsd/sys/kern_debug.h`
//! - `bsd/sys/sfi.h`, `osfmk/mach/sfi_class.h`

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

// 1. Coalitions (`coalition.h`, `coalition_private.h`, `mach/coalition.h`)

pub const COALITION_SPAWN_ENTITLEMENT: &str = "com.apple.private.coalition-spawn";
pub const COALITION_POLICY_ENTITLEMENT: &str = "com.apple.private.coalition-policy";
pub const COALITION_CREATE_FLAGS_MASK: u32 = 0xFF3;
pub const COALITION_CREATE_FLAGS_PRIVILEGED: u32 = 0x01;
pub const COALITION_CREATE_FLAGS_EFFICIENT: u32 = 0x02;
pub const COALITION_CREATE_FLAGS_TYPE_MASK: u32 = 0xF0;
pub const COALITION_CREATE_FLAGS_TYPE_SHIFT: u32 = 4;
pub const COALITION_CREATE_FLAGS_ROLE_MASK: u32 = 0xF00;
pub const COALITION_CREATE_FLAGS_ROLE_SHIFT: u32 = 8;
pub const COALITION_ROLE_UNDEF: u32 = 0;
pub const COALITION_ROLE_SYSTEM: u32 = 1;
pub const COALITION_ROLE_BACKGROUND: u32 = 2;
pub const COALITION_ROLE_ADAPTIVE: u32 = 3;
pub const COALITION_ROLE_INTERACTIVE: u32 = 4;
pub const COALITION_NUM_ROLES: u32 = 5;
pub const COALITION_TYPE_RESOURCE: u32 = 0;
pub const COALITION_TYPE_JETSAM: u32 = 1;
pub const COALITION_TYPE_MAX: u32 = 1;
pub const COALITION_NUM_TYPES: u32 = COALITION_TYPE_MAX + 1;
pub const COALITION_TASKROLE_NONE: i32 = -1;
pub const COALITION_TASKROLE_UNDEF: i32 = 0;
pub const COALITION_TASKROLE_LEADER: i32 = 1;
pub const COALITION_TASKROLE_XPC: i32 = 2;
pub const COALITION_TASKROLE_EXT: i32 = 3;
pub const COALITION_NUM_TASKROLES: usize = 4;
pub const COALITION_NUM_THREAD_QOS_TYPES: usize = 7;
pub const COALITION_ID_KERNEL: u64 = 1;
pub const COALITION_OP_CREATE: u32 = 1;
pub const COALITION_OP_TERMINATE: u32 = 2;
pub const COALITION_OP_REAP: u32 = 3;
pub const COALITION_INFO_RESOURCE_USAGE: u32 = 1;
pub const COALITION_INFO_SET_NAME: u32 = 2;
pub const COALITION_INFO_SET_EFFICIENCY: u32 = 3;
pub const COALITION_INFO_GET_DEBUG_INFO: u32 = 4;
pub const COALITION_INFO_PID_LIST: u32 = 5;
pub const COALITION_INFO_PID_LIST_MAX_PIDS: usize = 512;
pub const COALITION_POLICY_SUPPRESS: u32 = 1;
pub const COALITION_POLICY_SUPPRESS_NONE: u32 = 0;
pub const COALITION_POLICY_SUPPRESS_DARWIN_BG: u32 = 1;
pub const COALITION_LEDGER_SET_LOGICAL_WRITES_LIMIT: u32 = 1;
pub const COALITION_FLAGS_EFFICIENT: u32 = 0x1;

#[inline]
pub const fn coalition_create_flags_get_type(flags: u32) -> u32 { (flags & COALITION_CREATE_FLAGS_TYPE_MASK) >> COALITION_CREATE_FLAGS_TYPE_SHIFT }

#[inline]
pub const fn coalition_create_flags_set_type(flags: u32, ctype: u32) -> u32 {
    (flags & !COALITION_CREATE_FLAGS_TYPE_MASK)
        | ((ctype << COALITION_CREATE_FLAGS_TYPE_SHIFT) & COALITION_CREATE_FLAGS_TYPE_MASK)
}

#[inline]
pub const fn coalition_create_flags_get_role(flags: u32) -> u32 { (flags & COALITION_CREATE_FLAGS_ROLE_MASK) >> COALITION_CREATE_FLAGS_ROLE_SHIFT }

#[inline]
pub const fn coalition_create_flags_set_role(flags: u32, role: u32) -> u32 {
    (flags & !COALITION_CREATE_FLAGS_ROLE_MASK)
        | ((role << COALITION_CREATE_FLAGS_ROLE_SHIFT) & COALITION_CREATE_FLAGS_ROLE_MASK)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoalitionState {
    Active,
    Terminated,
    Reaped,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoalitionError {
    InvalidFlags,
    InvalidType,
    InvalidRole,
    NotFound,
    AlreadyTerminated,
    NotTerminated,
    HasActiveTasks,
    KernelCoalitionImmutable,
    InvalidLimit,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CoalitionResourceUsage {
    pub tasks_started: u64,
    pub tasks_exited: u64,
    pub time_nonempty: u64,
    pub cpu_time: u64,
    pub interrupt_wakeups: u64,
    pub platform_idle_wakeups: u64,
    pub bytesread: u64,
    pub byteswritten: u64,
    pub gpu_time: u64,
    pub cpu_time_billed_to_me: u64,
    pub cpu_time_billed_to_others: u64,
    pub energy: u64,
    pub logical_immediate_writes: u64,
    pub logical_deferred_writes: u64,
    pub logical_invalidated_writes: u64,
    pub logical_metadata_writes: u64,
    pub cpu_time_eqos: [u64; COALITION_NUM_THREAD_QOS_TYPES],
    pub phys_footprint: u64,
    pub gpu_energy_nj: u64,
}

impl CoalitionResourceUsage {
    pub fn rollup_from(&mut self, delta: &Self) {
        self.tasks_started = self.tasks_started.saturating_add(delta.tasks_started);
        self.tasks_exited = self.tasks_exited.saturating_add(delta.tasks_exited);
        self.time_nonempty = self.time_nonempty.saturating_add(delta.time_nonempty);
        self.cpu_time = self.cpu_time.saturating_add(delta.cpu_time);
        self.interrupt_wakeups = self.interrupt_wakeups.saturating_add(delta.interrupt_wakeups);
        self.platform_idle_wakeups = self.platform_idle_wakeups.saturating_add(delta.platform_idle_wakeups);
        self.bytesread = self.bytesread.saturating_add(delta.bytesread);
        self.byteswritten = self.byteswritten.saturating_add(delta.byteswritten);
        self.gpu_time = self.gpu_time.saturating_add(delta.gpu_time);
        self.cpu_time_billed_to_me = self.cpu_time_billed_to_me.saturating_add(delta.cpu_time_billed_to_me);
        self.cpu_time_billed_to_others = self.cpu_time_billed_to_others.saturating_add(delta.cpu_time_billed_to_others);
        self.energy = self.energy.saturating_add(delta.energy);
        self.logical_immediate_writes = self.logical_immediate_writes.saturating_add(delta.logical_immediate_writes);
        self.logical_deferred_writes = self.logical_deferred_writes.saturating_add(delta.logical_deferred_writes);
        self.logical_invalidated_writes = self.logical_invalidated_writes.saturating_add(delta.logical_invalidated_writes);
        self.logical_metadata_writes = self.logical_metadata_writes.saturating_add(delta.logical_metadata_writes);
        for (dst, src) in self.cpu_time_eqos.iter_mut().zip(delta.cpu_time_eqos.iter()) {
            *dst = dst.saturating_add(*src);
        }
        self.phys_footprint = self.phys_footprint.saturating_add(delta.phys_footprint);
        self.gpu_energy_nj = self.gpu_energy_nj.saturating_add(delta.gpu_energy_nj);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoalitionEntry {
    pub id: u64,
    pub ctype: u32,
    pub role: u32,
    pub privileged: bool,
    pub efficient: bool,
    pub state: CoalitionState,
    pub name: String,
    pub members: BTreeMap<u32, i32>, // pid -> COALITION_TASKROLE_*
    pub usage: CoalitionResourceUsage,
    pub logical_writes_limit_bytes: Option<u64>,
    pub sfi_suppress: u32,
}

#[derive(Debug)]
pub struct CoalitionManager {
    next_id: u64,
    coalitions: BTreeMap<u64, CoalitionEntry>,
}

impl Default for CoalitionManager { fn default() -> Self { Self::new() } }

impl CoalitionManager {
    pub fn new() -> Self {
        let mut coalitions = BTreeMap::new();
        coalitions.insert(
            COALITION_ID_KERNEL,
            CoalitionEntry {
                id: COALITION_ID_KERNEL,
                ctype: COALITION_TYPE_RESOURCE,
                role: COALITION_ROLE_SYSTEM,
                privileged: true,
                efficient: false,
                state: CoalitionState::Active,
                name: String::from("kernel"),
                members: BTreeMap::new(),
                usage: CoalitionResourceUsage::default(),
                logical_writes_limit_bytes: None,
                sfi_suppress: COALITION_POLICY_SUPPRESS_NONE,
            },
        );
        Self { next_id: COALITION_ID_KERNEL + 1, coalitions }
    }
    pub fn create(&mut self, flags: u32) -> Result<u64, CoalitionError> {
        if (flags & !COALITION_CREATE_FLAGS_MASK) != 0 {
            return Err(CoalitionError::InvalidFlags);
        }
        let ctype = coalition_create_flags_get_type(flags);
        if ctype > COALITION_TYPE_MAX {
            return Err(CoalitionError::InvalidType);
        }
        let role = coalition_create_flags_get_role(flags);
        if role >= COALITION_NUM_ROLES {
            return Err(CoalitionError::InvalidRole);
        }
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        self.coalitions.insert(
            id,
            CoalitionEntry {
                id,
                ctype,
                role,
                privileged: (flags & COALITION_CREATE_FLAGS_PRIVILEGED) != 0,
                efficient: (flags & COALITION_CREATE_FLAGS_EFFICIENT) != 0,
                state: CoalitionState::Active,
                name: String::new(),
                members: BTreeMap::new(),
                usage: CoalitionResourceUsage::default(),
                logical_writes_limit_bytes: None,
                sfi_suppress: COALITION_POLICY_SUPPRESS_NONE,
            },
        );
        Ok(id)
    }
    pub fn add_task(&mut self, id: u64, pid: u32, taskrole: i32) -> Result<(), CoalitionError> {
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        if entry.state != CoalitionState::Active {
            return Err(CoalitionError::AlreadyTerminated);
        }
        if entry.members.insert(pid, taskrole).is_none() {
            entry.usage.tasks_started = entry.usage.tasks_started.saturating_add(1);
        }
        Ok(())
    }
    pub fn record_task_exit(
        &mut self,
        id: u64,
        pid: u32,
        usage_delta: &CoalitionResourceUsage,
    ) -> Result<(), CoalitionError> {
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        if entry.members.remove(&pid).is_some() {
            entry.usage.tasks_exited = entry.usage.tasks_exited.saturating_add(1);
        }
        entry.usage.rollup_from(usage_delta);
        Ok(())
    }
    pub fn terminate(&mut self, id: u64) -> Result<(), CoalitionError> {
        if id == COALITION_ID_KERNEL {
            return Err(CoalitionError::KernelCoalitionImmutable);
        }
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        if entry.state != CoalitionState::Active {
            return Err(CoalitionError::AlreadyTerminated);
        }
        entry.state = CoalitionState::Terminated;
        Ok(())
    }
    pub fn reap(&mut self, id: u64) -> Result<CoalitionResourceUsage, CoalitionError> {
        if id == COALITION_ID_KERNEL {
            return Err(CoalitionError::KernelCoalitionImmutable);
        }
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        if entry.state == CoalitionState::Active {
            return Err(CoalitionError::NotTerminated);
        }
        if !entry.members.is_empty() {
            return Err(CoalitionError::HasActiveTasks);
        }
        entry.state = CoalitionState::Reaped;
        Ok(entry.usage.clone())
    }
    pub fn set_name(&mut self, id: u64, name: &str) -> Result<(), CoalitionError> {
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        entry.name = String::from(name);
        Ok(())
    }
    pub fn set_efficiency(&mut self, id: u64, flags: u32) -> Result<(), CoalitionError> {
        if (flags & !COALITION_FLAGS_EFFICIENT) != 0 {
            return Err(CoalitionError::InvalidFlags);
        }
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        entry.efficient = (flags & COALITION_FLAGS_EFFICIENT) != 0;
        Ok(())
    }
    pub fn set_logical_writes_limit(&mut self, id: u64, limit: u64) -> Result<(), CoalitionError> {
        let entry = self.coalitions.get_mut(&id).ok_or(CoalitionError::NotFound)?;
        entry.logical_writes_limit_bytes = Some(limit);
        Ok(())
    }
    pub fn get(&self, id: u64) -> Option<&CoalitionEntry> {
        self.coalitions.get(&id)
    }
    pub fn pid_list(&self, id: u64) -> Result<Vec<u32>, CoalitionError> {
        let entry = self.coalitions.get(&id).ok_or(CoalitionError::NotFound)?;
        Ok(entry.members.keys().copied().take(COALITION_INFO_PID_LIST_MAX_PIDS).collect())
    }
}

// 2. Darwin Private `fcntl` & OFD Byte-Range Locks (`fcntl.h`, `fcntl_private.h`)

pub const AT_REMOVEDIR_DATALESS: u32 = 0x0100;
pub const AT_SYSTEM_DISCARDED: u32 = 0x1000;
pub const FD_CLOEXEC: u32 = 1;
pub const FD_CLOFORK: u32 = 2;
pub const F_IOTYPE_ISOCHRONOUS: u32 = 0x0001;
pub const F_OPENFROM: u32 = 56;
pub const F_UNLINKFROM: u32 = 57;
pub const F_CHECK_OPENEVT: u32 = 58;
pub const F_MARKDEPENDENCY: u32 = 60;
pub const F_GETPROTECTIONCLASS: u32 = 63;
pub const F_SETPROTECTIONCLASS: u32 = 64;
pub const F_SETSTATICCONTENT: u32 = 68;
pub const F_MOVEDATAEXTENTS: u32 = 69;
pub const F_SETBACKINGSTORE: u32 = 70;
pub const F_GETPATH_MTMINFO: u32 = 71;
pub const F_TRANSCODEKEY: u32 = 75;
pub const F_SINGLE_WRITER: u32 = 76;
pub const F_GETDEFAULTPROTLEVEL: u32 = 79;
pub const F_MAKECOMPRESSED: u32 = 80;
pub const F_SET_GREEDY_MODE: u32 = 81;
pub const F_SETIOTYPE: u32 = 82;
pub const F_RECYCLE: u32 = 84;
pub const F_OFD_SETLK: u32 = 90;
pub const F_OFD_SETLKW: u32 = 91;
pub const F_OFD_GETLK: u32 = 92;
pub const F_OFD_SETLKWTIMEOUT: u32 = 93;
pub const F_OFD_GETLKPID: u32 = 94;
pub const F_SETCONFINED: u32 = 95;
pub const F_GETCONFINED: u32 = 96;
pub const F_CHECK_LV: u32 = 98;
pub const F_SPECULATIVE_READ: u32 = 101;
pub const F_GETSIGSINFO: u32 = 105;
pub const F_ASSERT_BG_ACCESS: u32 = 108;
pub const F_RELEASE_BG_ACCESS: u32 = 109;
pub const F_ATTRIBUTION_TAG: u32 = 111;
pub const F_RDLCK: u16 = 1;
pub const F_UNLCK: u16 = 2;
pub const F_WRLCK: u16 = 3;
pub const F_OFD_LOCK: u32 = 0x400;
pub const F_CONFINED: u32 = 0x1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfdLockType {
    Read,
    Write,
    Unlock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfdByteLock {
    pub ofd_id: u64,
    pub pid: u32,
    pub start: u64,
    /// `0` means to EOF (`u64::MAX` end sentinel internally).
    pub len: u64,
    pub lock_type: OfdLockType,
}

impl OfdByteLock {
    fn end_exclusive(&self) -> u64 {
        if self.len == 0 {
            u64::MAX
        } else {
            self.start.saturating_add(self.len)
        }
    }

    fn overlaps(&self, other: &Self) -> bool { self.start < other.end_exclusive() && other.start < self.end_exclusive() }

    fn conflicts_with(&self, other: &Self) -> bool {
        if self.ofd_id == other.ofd_id || !self.overlaps(other) {
            return false;
        }
        matches!(
            (self.lock_type, other.lock_type),
            (OfdLockType::Write, OfdLockType::Read | OfdLockType::Write)
                | (OfdLockType::Read, OfdLockType::Write)
        )
    }
}

#[derive(Debug, Default)]
pub struct OfdLockTable {
    locks: Vec<OfdByteLock>,
}

impl OfdLockTable {
    pub fn new() -> Self {
        Self { locks: Vec::new() }
    }
    pub fn get_lock(&self, req: OfdByteLock) -> Option<OfdByteLock> {
        self.locks.iter().copied().find(|existing| existing.conflicts_with(&req))
    }

    /// Implements `F_OFD_SETLK` with conflict check, overlap replacement, and splitting on unlock/override.
    pub fn set_lock(&mut self, req: OfdByteLock) -> Result<(), OfdByteLock> {
        if req.lock_type != OfdLockType::Unlock {
            if let Some(conflict) = self.get_lock(req) {
                return Err(conflict);
            }
        }
        let req_end = req.end_exclusive();
        let mut next = Vec::with_capacity(self.locks.len() + 2);
        for existing in self.locks.drain(..) {
            if existing.ofd_id != req.ofd_id || !existing.overlaps(&req) {
                next.push(existing);
                continue;
            }
            let ex_end = existing.end_exclusive();
            if existing.start < req.start {
                next.push(OfdByteLock { len: req.start - existing.start, ..existing });
            }
            if ex_end > req_end {
                let tail_len = if ex_end == u64::MAX { 0 } else { ex_end - req_end };
                next.push(OfdByteLock { start: req_end, len: tail_len, ..existing });
            }
        }
        if req.lock_type != OfdLockType::Unlock {
            next.push(req);
        }
        self.locks = next;
        Ok(())
    }
    pub fn len(&self) -> usize { self.locks.len() }
    pub fn is_empty(&self) -> bool { self.locks.is_empty() }
}

// 3. `kdebug_triage.h` & `kern_debug.h`

pub const KDBG_TRIAGE_CLASS_MASK: u32 = 0xff00_0000;
pub const KDBG_TRIAGE_CLASS_OFFSET: u32 = 24;
pub const KDBG_TRIAGE_RESERVED_MASK: u32 = 0x00ff_0000;
pub const KDBG_TRIAGE_RESERVED_OFFSET: u32 = 16;
pub const KDBG_TRIAGE_CODE_MASK: u32 = 0x0000_fffc;
pub const KDBG_TRIAGE_CODE_OFFSET: u32 = 2;
pub const KDBG_TRIAGE_CODE_MAX: u32 = 0x3fff;
pub const KDBG_TRIAGE_MAX_STRINGS: usize = 5;
pub const KDBG_TRIAGE_MAX_STRLEN: usize = 128;
pub const KDBG_TRIAGE_SUBSYS_VM: u8 = 1;
pub const KDBG_TRIAGE_SUBSYS_CLUSTER: u8 = 2;
pub const KDBG_TRIAGE_SUBSYS_SHARED_REGION: u8 = 3;
pub const KDBG_TRIAGE_SUBSYS_DYLD_PAGER: u8 = 4;
pub const KDBG_TRIAGE_SUBSYS_APPLE_PROTECT_PAGER: u8 = 5;
pub const KDBG_TRIAGE_SUBSYS_CORPSE: u8 = 6;
pub const KDBG_TRIAGE_SUBSYS_APFS: u8 = 7;
pub const KDBG_TRIAGE_SUBSYS_DECMPFS: u8 = 8;
pub const KDBG_TRIAGE_SUBSYS_VM_SANITIZE: u8 = 9;
pub const KDBG_TRIAGE_SUBSYS_MAX: u8 = KDBG_TRIAGE_SUBSYS_VM_SANITIZE;

#[inline]
pub const fn kdbg_triage_eventid(class: u8, reserved: u8, code: u16) -> u32 {
    ((class as u32) << KDBG_TRIAGE_CLASS_OFFSET)
        | ((reserved as u32) << KDBG_TRIAGE_RESERVED_OFFSET)
        | (((code as u32) & KDBG_TRIAGE_CODE_MAX) << KDBG_TRIAGE_CODE_OFFSET)
}

#[inline]
pub const fn kdbg_triage_extract_class(eventid: u32) -> u8 { ((eventid & KDBG_TRIAGE_CLASS_MASK) >> KDBG_TRIAGE_CLASS_OFFSET) as u8 }

#[inline]
pub const fn kdbg_triage_extract_code(eventid: u32) -> u16 { ((eventid & KDBG_TRIAGE_CODE_MASK) >> KDBG_TRIAGE_CODE_OFFSET) as u16 }
pub const fn kdbg_triage_subsys_name(subsys: u8) -> Option<&'static str> {
    match subsys {
        KDBG_TRIAGE_SUBSYS_VM => Some("VM"),
        KDBG_TRIAGE_SUBSYS_CLUSTER => Some("CLUSTER"),
        KDBG_TRIAGE_SUBSYS_SHARED_REGION => Some("SHARED_REGION"),
        KDBG_TRIAGE_SUBSYS_DYLD_PAGER => Some("DYLD_PAGER"),
        KDBG_TRIAGE_SUBSYS_APPLE_PROTECT_PAGER => Some("APPLE_PROTECT_PAGER"),
        KDBG_TRIAGE_SUBSYS_CORPSE => Some("CORPSE"),
        KDBG_TRIAGE_SUBSYS_APFS => Some("APFS"),
        KDBG_TRIAGE_SUBSYS_DECMPFS => Some("DECMPFS"),
        KDBG_TRIAGE_SUBSYS_VM_SANITIZE => Some("VM_SANITIZE"),
        _ => None,
    }
}
pub const SYSCALL_REJECTION_IS_ALLOW_MASK: u8 = 1 << 6;
pub const SYSCALL_REJECTION_NON_MASK_BITS: u8 = 1;
pub const SYSCALL_REJECTION_SELECTOR_BITS: u8 = 7;
pub const SYSCALL_REJECTION_SELECTOR_MASK: u8 = 0x7f;
pub const SYSCALL_REJECTION_SELECTOR_MASK_COUNT: usize = 64;
pub const SYSCALL_REJECTION_NULL: u8 = 0;
pub const SYSCALL_REJECTION_ALL: u8 = 1;
pub const SYSCALL_REJECTION_FLAGS_DEFAULT: u32 = 0;
pub const SYSCALL_REJECTION_FLAGS_FORCE_FATAL: u32 = 1;
pub const SYSCALL_REJECTION_FLAGS_ONCE: u32 = 2;

// 4. Selective Forced Idle (`sfi.h`, `mach/sfi_class.h`)

pub const SFI_PROCESS_SET_MANAGED: u32 = 0x1;
pub const SFI_PROCESS_SET_UNMANAGED: u32 = 0x2;
pub const SFI_PROCESS_SET_MANAGED_MASK: u32 = 0x3;
pub const SFI_CTL_OPERATION_SFI_SET_WINDOW: u32 = 1;
pub const SFI_CTL_OPERATION_SFI_GET_WINDOW: u32 = 2;
pub const SFI_CTL_OPERATION_SFI_SET_CLASS_OFFTIME: u32 = 3;
pub const SFI_CTL_OPERATION_SFI_GET_CLASS_OFFTIME: u32 = 4;
pub const SFI_PIDCTL_OPERATION_PID_SET_FLAGS: u32 = 1;
pub const SFI_PIDCTL_OPERATION_PID_GET_FLAGS: u32 = 2;
pub const SFI_CLASS_UNSPECIFIED: u32 = 0x0000_0000;
pub const SFI_CLASS_DARWIN_BG: u32 = 0x0000_0001;
pub const SFI_CLASS_APP_NAP: u32 = 0x0000_0002;
pub const SFI_CLASS_MANAGED_FOCAL: u32 = 0x0000_0003;
pub const SFI_CLASS_MANAGED_NONFOCAL: u32 = 0x0000_0004;
pub const SFI_CLASS_DEFAULT_FOCAL: u32 = 0x0000_0005;
pub const SFI_CLASS_DEFAULT_NONFOCAL: u32 = 0x0000_0006;
pub const SFI_CLASS_KERNEL: u32 = 0x0000_0007;
pub const SFI_CLASS_OPTED_OUT: u32 = 0x0000_0008;
pub const SFI_CLASS_UTILITY: u32 = 0x0000_0009;
pub const SFI_CLASS_LEGACY_FOCAL: u32 = 0x0000_000A;
pub const SFI_CLASS_LEGACY_NONFOCAL: u32 = 0x0000_000B;
pub const SFI_CLASS_USER_INITIATED_FOCAL: u32 = 0x0000_000C;
pub const SFI_CLASS_USER_INITIATED_NONFOCAL: u32 = 0x0000_000D;
pub const SFI_CLASS_USER_INTERACTIVE_FOCAL: u32 = 0x0000_000E;
pub const SFI_CLASS_USER_INTERACTIVE_NONFOCAL: u32 = 0x0000_000F;
pub const SFI_CLASS_MAINTENANCE: u32 = 0x0000_0010;
pub const SFI_CLASS_RUNAWAY_MITIGATION: u32 = 0x0000_0011;
pub const MAX_SFI_CLASS_ID: u32 = 0x0000_0012;
pub const MIN_SFI_WINDOW_USEC: u64 = 500;

#[derive(Debug)]
pub struct SfiController {
    window_usec: u64,
    class_offtime_usec: [u64; MAX_SFI_CLASS_ID as usize],
}

impl Default for SfiController { fn default() -> Self { Self::new() } }

impl SfiController {
    pub fn new() -> Self {
        Self { window_usec: MIN_SFI_WINDOW_USEC * 20, class_offtime_usec: [0; MAX_SFI_CLASS_ID as usize] }
    }
    pub fn set_window_usec(&mut self, requested_usec: u64) -> u64 {
        let clamped = requested_usec.max(MIN_SFI_WINDOW_USEC);
        self.window_usec = clamped;
        clamped
    }
    pub fn window_usec(&self) -> u64 { self.window_usec }
    pub fn set_class_offtime(&mut self, class_id: u32, offtime_usec: u64) -> bool {
        if class_id >= MAX_SFI_CLASS_ID || class_id == SFI_CLASS_OPTED_OUT {
            return false;
        }
        if offtime_usec >= self.window_usec {
            return false;
        }
        self.class_offtime_usec[class_id as usize] = offtime_usec;
        true
    }
    pub fn class_offtime(&self, class_id: u32) -> Option<u64> {
        self.class_offtime_usec.get(class_id as usize).copied()
    }

    /// Returns effective duty cycle in basis points (`0..=10_000`).
    pub fn duty_cycle_bps(&self, class_id: u32) -> Option<u32> {
        let off = self.class_offtime(class_id)?;
        let on = self.window_usec.saturating_sub(off);
        Some(((on.saturating_mul(10_000)) / self.window_usec) as u32)
    }
}
