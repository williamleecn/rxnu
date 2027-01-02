#![forbid(unsafe_code)]

//! Modular capability-safe VFS (`RamFs` + `UnifiedBufferCache` + Streaming `rxnu-apfs` Overlay +
//! Persistent Read-Write APFS `/System/Volumes/Data` + Dynamic Writable APFS Mounts +
//! Dynamic `/dev/[r]diskN` RAMDisks + POSIX Symbolic Links (`<= 16` hops) +
//! `FilePageSource` + `KqueueInstance` (`EVFILT_VNODE`) + `/dev/fsevents` + `PipeBuffer` + Multi-PTY)
//! and XNU Two-Level `FdTable`!

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{
    PipeBuffer, PtyPair, TIOCGWINSZ, TIOCPTYGRANT, TIOCPTYUNLK, TIOCSCTTY,
};
use crate::kqueue::{KqueueInstance, NOTE_EXIT};
use crate::shared_region::SharedRegionState;
use crate::signal::{SignalTable, SIGCHLD};
use crate::ubc::UnifiedBufferCache;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::{ApfsCatalogEntry, ApfsStreamingVolume, ApfsVolume, NativeApfsVolume};
use rxnu_fat32::Fat32Volume;
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_hal::kprint;
use rxnu_hal::sync::{IrqRwLock, IrqSpinLock};
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, FilePageSource, TaskVmSpace,
};
use rxnu_mach::KernReturn;
use rxnu_net::NetStack;

mod apfs_data_lazy;
mod apfs_mount;
mod apfs_root_mount;
mod apfs_rw_mount;
pub use apfs_root_mount::MountedApfsRoot;
pub mod consts;
mod fat32_mount;
mod hfs_dynamic;
mod hfsplus_mount;
pub use hfs_dynamic::MountedDynamicHfsVolume;
mod fd_ext;
mod dev_phase34;
mod fd_phase15;
mod fd_table;
mod open_file;
pub mod disk_consts; pub mod disk_dev; pub mod disk_dev_apfs; pub mod diskimages2_bridge; pub mod hdix_ramdisk;
pub mod audio_dsp; pub mod audio_dsp_consts; pub mod display_ctl; pub mod display_ctl_consts;
pub mod pf_dev; pub mod fsevents; pub mod fsevents_consts; pub mod fsctl_apfs_vol_p64;
pub mod pathconf_vfsnspace_p65; pub mod oslog; pub mod oslog_consts; pub mod proc_info_fd;
mod proc_meta_sig;
mod proc_wait;
mod synced_exited_children;
pub mod posix_shm;
pub mod tty_sshd;
pub mod attrlist;
pub mod attrlist_consts;
pub mod fcntl_dataprotect_attrtag;
pub mod xattr_ext;
pub mod xattr_firmlink;
pub mod sharded_overrides;
pub mod dir_link_nlink;
mod types;
pub use apfs_rw_mount::MountedRwApfsDataVolume;
pub use audio_dsp::AudioDspSubsystem;
pub use display_ctl::DisplayControlSubsystem;
pub use fcntl_dataprotect_attrtag::{ATTRIBUTION_NAME_MAX, ATTRIBUTION_TAG_CREATE, ATTRIBUTION_TAG_DELETE, ATTRIBUTION_TAG_NO_INHERIT, ATTRIBUTION_TAG_QUERY, FATTRIBUTIONTAG_WIRE_SIZE, FAttributionTagWire, F_ATTRIBUTION_TAG, F_GETPROTECTIONCLASS, F_GETPROTECTIONLEVEL, F_SETPROTECTIONCLASS, PROTECTION_CLASS_A, PROTECTION_CLASS_B, PROTECTION_CLASS_C, PROTECTION_CLASS_CX, PROTECTION_CLASS_D, PROTECTION_CLASS_DEFAULT, PROTECTION_CLASS_E, PROTECTION_CLASS_F, PROTECTION_LEVEL_TIER2, StoredAttributionTag, VfsDataProtectAttrTagEngine, compute_attribution_tag_fnv1a64, handle_fcntl_dataprotect_or_attrtag};
pub use fsctl_apfs_vol_p64::{ApfsCloneInfoWire, ApfsDirStatsExtWire, FsctlApfsVolEngine, FsctlApfsVolStatsSnapshot};
pub use fsevents::{FsEventRecord, FsEventsSubsystem, FsEventsWatcher};
pub use hdix_ramdisk::{attach_dynamic_ramdisk_iomedia_in_registry, eject_dynamic_ramdisk_in_vfs, provision_dynamic_ramdisk_in_vfs, provision_dynamic_ramdisk_with_ioregistry, DYNAMIC_RAMDISK_FIRST_UNIT, MAX_DYNAMIC_RAMDISK_SECTORS_512};
pub use posix_shm::PosixShmObject;
pub use xattr_ext::{
    XATTR_ALL_VALID_OPTIONS, XATTR_MAXNAMELEN, XATTR_NODEFAULT, XATTR_NOSECURITY,
};

pub use consts::*;
pub use fd_ext::*;
pub use fd_table::*;
pub use oslog::{OsLogRecord, OsLogSubsystem};
pub use open_file::*;
pub use types::{
    ExitedChildInfo, NativeApfsPageSource, RamFsPageSource, RegisteredProcMeta,
    StreamingApfsPageSource, VfsEntry, VfsStatInfo, normalize_vfs_path,
};
use types::fnv1a_ino;

pub fn resolve_cwd_path(cwd: &str, path: &str) -> BsdResult<String> {
    if path.is_empty() {
        return Err(Errno::Enoent);
    }
    if path.starts_with("/.vol/") {
        return crate::vfs_volfs_punchhole::try_resolve_volfs_global(path).ok_or(Errno::Enoent);
    }
    let norm = types::resolve_cwd_path(cwd, path)?;
    if norm.starts_with("/.vol/") {
        return crate::vfs_volfs_punchhole::try_resolve_volfs_global(&norm).ok_or(Errno::Enoent);
    }
    Ok(norm)
}

/// Backwards-compatible `IrqRwLock<T>` wrapper exposing `.read()`, `.write()`, and legacy `.lock()`.
pub(crate) struct RwLockCompat<T>(IrqRwLock<T>);

impl<T> RwLockCompat<T> {
    #[inline]
    pub(crate) const fn new(val: T) -> Self {
        Self(IrqRwLock::new(val))
    }

    #[inline]
    pub(crate) fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, T> {
        self.0.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, T> {
        self.0.write()
    }

    #[inline]
    pub(crate) fn lock(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, T> {
        self.0.write()
    }
}

/// `IrqRwLock`-backed `proc_kqueues` list with a `Drop`-synced `AtomicBool` presence flag
/// so `broadcast_proc_kevent` skips locking when no kqueue watchers are registered.
pub(crate) struct SyncedProcKqueues {
    inner: IrqRwLock<Vec<(u32, Weak<KqueueInstance>)>>,
    has_watchers: AtomicBool,
}

pub(crate) struct SyncedProcKqueuesWriteGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, Vec<(u32, Weak<KqueueInstance>)>>,
    has_watchers: &'a AtomicBool,
}

impl core::ops::Deref for SyncedProcKqueuesWriteGuard<'_> {
    type Target = Vec<(u32, Weak<KqueueInstance>)>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for SyncedProcKqueuesWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedProcKqueuesWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.has_watchers.store(!self.guard.is_empty(), Ordering::Release);
    }
}

impl SyncedProcKqueues {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            has_watchers: AtomicBool::new(false),
        }
    }

    #[inline]
    pub(crate) fn has_watchers(&self) -> bool {
        self.has_watchers.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<(u32, Weak<KqueueInstance>)>> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedProcKqueuesWriteGuard<'_> {
        SyncedProcKqueuesWriteGuard {
            guard: self.inner.write(),
            has_watchers: &self.has_watchers,
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> SyncedProcKqueuesWriteGuard<'_> {
        self.write()
    }
}

/// `IrqRwLock<Vec<u8>>` with a `Drop`-synced `AtomicUsize` length mirror so
/// empty checks and length polling take **0 lock acquisitions**, and concurrent
/// readers share `.read()`. Legacy `.lock()` delegates to `.write()`.
pub(crate) struct SyncedByteBuf {
    inner: IrqRwLock<Vec<u8>>,
    len: AtomicUsize,
}

pub(crate) struct SyncedByteBufWriteGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, Vec<u8>>,
    len: &'a AtomicUsize,
}

impl core::ops::Deref for SyncedByteBufWriteGuard<'_> {
    type Target = Vec<u8>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.guard
    }
}

impl core::ops::DerefMut for SyncedByteBufWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.guard
    }
}

impl Drop for SyncedByteBufWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.len.store(self.guard.len(), Ordering::Release);
    }
}

impl SyncedByteBuf {
    #[inline]
    pub(crate) const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(Vec::new()),
            len: AtomicUsize::new(0),
        }
    }

    #[inline]
    pub(crate) fn len_lockfree(&self) -> usize {
        self.len.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn is_empty_lockfree(&self) -> bool {
        self.len_lockfree() == 0
    }

    #[inline]
    pub(crate) fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<u8>> {
        self.inner.read()
    }

    #[inline]
    pub(crate) fn write(&self) -> SyncedByteBufWriteGuard<'_> {
        SyncedByteBufWriteGuard {
            guard: self.inner.write(),
            len: &self.len,
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> SyncedByteBufWriteGuard<'_> {
        self.write()
    }
}

pub struct SyncedSharedRegionState(IrqRwLock<SharedRegionState>);

impl SyncedSharedRegionState {
    #[inline]
    pub const fn new(state: SharedRegionState) -> Self {
        Self(IrqRwLock::new(state))
    }

    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, SharedRegionState> {
        self.0.read()
    }

    #[inline]
    pub fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, SharedRegionState> {
        self.0.write()
    }

    #[inline]
    pub fn lock(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, SharedRegionState> {
        self.0.write()
    }
}

pub struct SyncedSharedRegionVm {
    inner: IrqRwLock<TaskVmSpace>,
    use_hw_pmap: AtomicBool,
}

pub struct SyncedSharedRegionVmWriteGuard<'a> {
    guard: rxnu_hal::sync::IrqRwWriteGuard<'a, TaskVmSpace>,
    use_hw_pmap: &'a AtomicBool,
}

impl core::ops::Deref for SyncedSharedRegionVmWriteGuard<'_> {
    type Target = TaskVmSpace;
    #[inline]
    fn deref(&self) -> &Self::Target { &self.guard }
}
impl core::ops::DerefMut for SyncedSharedRegionVmWriteGuard<'_> {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target { &mut self.guard }
}
impl Drop for SyncedSharedRegionVmWriteGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.use_hw_pmap.store(self.guard.uses_hardware_pmap(), Ordering::Release);
    }
}
impl SyncedSharedRegionVm {
    #[inline]
    pub fn new(vm: TaskVmSpace) -> Self {
        let use_hw = vm.uses_hardware_pmap();
        Self { inner: IrqRwLock::new(vm), use_hw_pmap: AtomicBool::new(use_hw) }
    }
    #[inline]
    pub fn uses_hardware_pmap(&self) -> bool { self.use_hw_pmap.load(Ordering::Acquire) }
    #[inline]
    pub fn set_use_hardware_pmap(&self, enabled: bool) {
        if self.use_hw_pmap.load(Ordering::Acquire) == enabled { return; }
        let mut g = self.inner.write();
        g.set_use_hardware_pmap(enabled);
        self.use_hw_pmap.store(enabled, Ordering::Release);
    }
    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, TaskVmSpace> { self.inner.read() }
    #[inline]
    pub fn write(&self) -> SyncedSharedRegionVmWriteGuard<'_> {
        SyncedSharedRegionVmWriteGuard { guard: self.inner.write(), use_hw_pmap: &self.use_hw_pmap }
    }
    #[inline]
    pub fn lock(&self) -> SyncedSharedRegionVmWriteGuard<'_> { self.write() }
}

pub struct RamFs {
    files: IrqRwLock<BTreeMap<String, VfsEntry>>,
    console_capture: SyncedByteBuf,
    pub(super) console_rx_fifo: IrqRwLock<alloc::collections::VecDeque<u8>>,
    pub(super) echo_to_serial: bool,
    interactive_serial_in: AtomicBool,
    rng_state: AtomicU64,
    pub ubc: UnifiedBufferCache,
    pub oslog: OsLogSubsystem,
    pub fsevents: FsEventsSubsystem,
    pub audio_dsp: AudioDspSubsystem,
    pub display_ctl: DisplayControlSubsystem,
    pub rlimit_ledger: crate::rlimit_ledger::RlimitLedgerSubsystem,
    pub mach_exc: crate::mach_exc::MachExceptionPtraceSubsystem,
    pub kdebug: crate::kdebug::KdebugSubsystem,
    pub shared_region_telemetry: crate::shared_region::SharedRegionTelemetry,
    pub sysv_shm: crate::sysv_shm::SysvShmSubsystem,
    pub posix_sem: crate::posix_sem::PosixSemSubsystem,
    pub work_interval: crate::work_interval::WorkIntervalSubsystem,
    pub coalition_persona: crate::coalition_persona::CoalitionPersonaSubsystem,
    pub bsm_audit: crate::bsm_audit::BsmAuditKauthSubsystem,
    pub necp: crate::necp::NecpSubsystem,
    pub skywalk: crate::skywalk::SkywalkSubsystem,
    pub vsock: crate::vsock::VsockSubsystem,
    pub guarded_fd: crate::guarded_fd::GuardedFdSubsystem,
    pub uuid_policy: crate::uuid_policy::ProcUuidPolicySubsystem,
    pub sfi_policy: crate::sfi_policy::SfiPolicySubsystem,
    pub connectx: crate::connectx::ConnectxSubsystem,
    pub vconsole: crate::vconsole::VirtioConsoleSubsystem,
    pub os_reason: crate::os_reason::OsReasonSubsystem,
    pub fdinfo_ext: crate::fdinfo_ext::ProcFdInfoExtSubsystem,
    pub syscall_reject: crate::syscall_reject::SyscallRejectSubsystem,
    pub net_tracker_qos: crate::net_tracker_qos::NetTrackerQosSubsystem,
    pub vballoon: crate::vballoon::VirtioBalloonSubsystem,
    pub endpoint_sec: crate::endpoint_sec::EndpointSecSubsystem,
    pub eventlink: crate::eventlink::MachEventlinkSubsystem,
    pub sock_batch: crate::sock_batch::SockBatchNetagentSubsystem,
    pub stackshot: crate::stackshot::StackshotSubsystem,
    pub vscsi: crate::vscsi::VirtioScsiSubsystem,
    pub csr_maplink: crate::csr_maplink::CsrMaplinkSubsystem,
    pub mach_bridge_time: crate::mach_bridge_time::MachBridgeTimeSubsystem,
    pub mac_label: crate::mac_label::MacLabelSubsystem,
    pub sys_override: crate::sys_override::SysOverrideSubsystem,
    pub vcrypto: crate::vcrypto::VirtioCryptoSubsystem,
    pub graft_pgo: crate::graft_pgo::GraftPgoSubsystem,
    pub volfs_sparse: crate::vfs_volfs_punchhole::VolfsSparseEngine,
    pub dataprotect_attrtag: VfsDataProtectAttrTagEngine,
    pub fsctl_apfs_vol: FsctlApfsVolEngine,
    pub phase20: crate::phase20_hub::Phase20Hub,
    pub phase21: crate::phase21_hub::Phase21Hub,
    pub phase22: crate::phase22_hub::Phase22Hub,
    pub phase23: crate::phase23_hub::Phase23Hub,
    pub phase24: crate::phase24_hub::Phase24Hub,
    pub phase25: crate::phase25_hub::Phase25Hub,
    pub phase26: crate::phase26_hub::Phase26Hub,
    pub phase27: crate::phase27_hub::Phase27Hub,
    pub phase28: crate::phase28_hub::Phase28Hub,
    pub phase29: crate::phase29_hub::Phase29Hub,
    pub phase30: crate::phase30_hub::Phase30Hub,
    pub phase31: crate::phase31_hub::Phase31Hub,
    pub phase32: crate::phase32_hub::Phase32Hub,
    pub phase33: crate::phase33_hub::Phase33Hub,
    pub phase34: crate::phase34_hub::Phase34Hub,
    pub phase35: crate::phase35_hub::Phase35Hub,
    pub phase36: crate::phase36_hub::Phase36Hub,
    pub phase37: crate::phase37_hub::Phase37Hub,
    pub phase38: crate::phase38_hub::Phase38Hub,
    pub phase39: crate::phase39_hub::Phase39Hub,
    pub phase40: crate::phase40_hub::Phase40Hub,
    pub phase41: crate::phase41_hub::Phase41Hub,
    pub shared_region_state: SyncedSharedRegionState,
    pub shared_region_vm: SyncedSharedRegionVm,
    pub default_pty: Arc<PtyPair>,
    pub console_pty: Arc<PtyPair>,
    pub vt0_pty: Arc<PtyPair>,
    hid_kbd_state: IrqRwLock<tty_sshd::HidKeyboardState>,
    vt_capture: IrqRwLock<Vec<u8>>,
    next_pty_index: AtomicU32,
    pty_slots: IrqRwLock<BTreeMap<u32, Arc<PtyPair>>>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    pub(crate) exited_children: synced_exited_children::SyncedExitedChildren,
    #[allow(clippy::type_complexity)]
    pub(crate) exited_dirty: RwLockCompat<BTreeMap<u32, (u32, u32, String)>>,
    pub(crate) proc_signals: RwLockCompat<BTreeMap<u32, RegisteredProcMeta>>,
    proc_kqueues: SyncedProcKqueues,
    fat32_mounts: sharded_overrides::SyncedMountVec<(String, Arc<Fat32Volume>)>,
    apfs_data_rw: sharded_overrides::SyncedMountOption<Arc<MountedRwApfsDataVolume>>,
    apfs_data_lazy: IrqRwLock<Option<Arc<MountedApfsRoot>>>,
    #[allow(clippy::type_complexity)]
    pub(super) apfs_dynamic_mounts:
        sharded_overrides::SyncedMountVec<(String, Arc<MountedRwApfsDataVolume>)>,
    #[allow(clippy::type_complexity)]
    pub(super) hfs_dynamic_mounts:
        sharded_overrides::SyncedMountVec<(String, Arc<MountedDynamicHfsVolume>)>,
    pub(super) next_dynamic_disk_unit: AtomicU32,
    pub(super) dynamic_ramdisk_units: IrqRwLock<BTreeSet<u32>>,
    hfs_root: IrqRwLock<Option<Arc<HfsPlusVolume>>>,
    apfs_root: IrqRwLock<Option<Arc<MountedApfsRoot>>>,
    hfs_whiteouts: IrqRwLock<BTreeSet<String>>,
    has_hfs_whiteouts: AtomicBool,
    posix_shm: posix_shm::ShardedPosixShm,
    xattr_overlay: xattr_firmlink::ShardedXattrOverlay,
    mtime_overrides: sharded_overrides::ShardedPathOverrideMap<(i64, i64)>,
    last_mtime_ns: AtomicU64,
    pub(super) bsd_flags: sharded_overrides::ShardedPathOverrideMap<u32>,
    pub(super) owner_overrides: sharded_overrides::ShardedPathOverrideMap<(u32, u32)>,
    pub(super) dir_mode_overrides: sharded_overrides::ShardedPathOverrideMap<u16>,
    scm_rights_queues: sharded_overrides::ShardedScmRightsTable,
    data_firmlinks_active: AtomicBool,
}

/// Recognizes XNU `devfs`/`fdescfs` per-process descriptor paths `/dev/fd/<N>`.
pub fn parse_dev_fd_path(path: &str) -> Option<i32> {
    let rest = path.strip_prefix("/dev/fd/")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse::<i32>().ok().filter(|&n| n >= 0)
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let pty0 = PtyPair::new_with_index(0);
        let console_pty = PtyPair::new_with_geometry(998, 25, 80, 0, 0);
        let vt0_pty = PtyPair::new_with_geometry(999, 49, 160, 1280, 800);
        let hid = HidEventQueue::new();
        let net_stack = Arc::new(NetStack::new(
            [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            [10, 0, 2, 15],
        ));
        let mut init = BTreeMap::new();
        init.insert(String::from("/"), VfsEntry::Directory(String::from("/")));
        init.insert(String::from("/dev"), VfsEntry::Directory(String::from("/dev")));
        init.insert(String::from("/tmp"), VfsEntry::Directory(String::from("/tmp")));
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/tty"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/ttyv0"), VfsEntry::VtConsole(Arc::clone(&vt0_pty)));
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/zero"), VfsEntry::CharZero);
        init.insert(String::from("/dev/urandom"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/random"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/fd"), VfsEntry::Directory(String::from("/dev/fd")));
        init.insert(
            String::from("/dev/stdin"),
            VfsEntry::Symlink {
                path: String::from("/dev/stdin"),
                target: String::from("fd/0"),
            },
        );
        init.insert(
            String::from("/dev/stdout"),
            VfsEntry::Symlink {
                path: String::from("/dev/stdout"),
                target: String::from("fd/1"),
            },
        );
        init.insert(
            String::from("/dev/stderr"),
            VfsEntry::Symlink {
                path: String::from("/dev/stderr"),
                target: String::from("fd/2"),
            },
        );
        Self::seed_phase_dev_nodes(&mut init);
        init.insert(String::from("/dev/oslog_stream"), VfsEntry::OsLog { stream: true });
        init.insert(String::from("/dev/klog"), VfsEntry::OsLog { stream: true });
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtmxMux);
        init.insert(String::from("/dev/ttys000"), VfsEntry::PtySlave(Arc::clone(&pty0)));
        init.insert(String::from("/dev/hid0"), VfsEntry::HidDevice(Arc::clone(&hid)));
        let vfs = Arc::new(Self {
            files: IrqRwLock::new(init),
            console_capture: SyncedByteBuf::new(),
            console_rx_fifo: IrqRwLock::new(alloc::collections::VecDeque::with_capacity(256)),
            echo_to_serial,
            interactive_serial_in: AtomicBool::new(false),
            rng_state: AtomicU64::new(0x6A09_E667_F3BC_C908),
            ubc: UnifiedBufferCache::new(),
            oslog: OsLogSubsystem::new(),
            fsevents: FsEventsSubsystem::new(),
            audio_dsp: AudioDspSubsystem::new(),
            display_ctl: DisplayControlSubsystem::new(),
            rlimit_ledger: crate::rlimit_ledger::RlimitLedgerSubsystem::new(),
            mach_exc: crate::mach_exc::MachExceptionPtraceSubsystem::new(),
            kdebug: crate::kdebug::KdebugSubsystem::new(),
            shared_region_telemetry: crate::shared_region::SharedRegionTelemetry::new(),
            sysv_shm: crate::sysv_shm::SysvShmSubsystem::new(),
            posix_sem: crate::posix_sem::PosixSemSubsystem::new(),
            work_interval: crate::work_interval::WorkIntervalSubsystem::new(),
            coalition_persona: crate::coalition_persona::CoalitionPersonaSubsystem::new(),
            bsm_audit: crate::bsm_audit::BsmAuditKauthSubsystem::new(),
            necp: crate::necp::NecpSubsystem::new(),
            skywalk: crate::skywalk::SkywalkSubsystem::new(),
            vsock: crate::vsock::VsockSubsystem::new(),
            guarded_fd: crate::guarded_fd::GuardedFdSubsystem::new(),
            uuid_policy: crate::uuid_policy::ProcUuidPolicySubsystem::new(),
            sfi_policy: crate::sfi_policy::SfiPolicySubsystem::new(),
            connectx: crate::connectx::ConnectxSubsystem::new(),
            vconsole: crate::vconsole::VirtioConsoleSubsystem::new(),
            os_reason: crate::os_reason::OsReasonSubsystem::new(),
            fdinfo_ext: crate::fdinfo_ext::ProcFdInfoExtSubsystem::new(),
            syscall_reject: crate::syscall_reject::SyscallRejectSubsystem::new(),
            net_tracker_qos: crate::net_tracker_qos::NetTrackerQosSubsystem::new(),
            vballoon: crate::vballoon::VirtioBalloonSubsystem::new(),
            endpoint_sec: crate::endpoint_sec::EndpointSecSubsystem::new(),
            eventlink: crate::eventlink::MachEventlinkSubsystem::new(),
            sock_batch: crate::sock_batch::SockBatchNetagentSubsystem::new(),
            stackshot: crate::stackshot::StackshotSubsystem::new(),
            vscsi: crate::vscsi::VirtioScsiSubsystem::new(),
            csr_maplink: crate::csr_maplink::CsrMaplinkSubsystem::new(),
            mach_bridge_time: crate::mach_bridge_time::MachBridgeTimeSubsystem::new(),
            mac_label: crate::mac_label::MacLabelSubsystem::new(),
            sys_override: crate::sys_override::SysOverrideSubsystem::new(),
            vcrypto: crate::vcrypto::VirtioCryptoSubsystem::new(),
            graft_pgo: crate::graft_pgo::GraftPgoSubsystem::new(),
            volfs_sparse: crate::vfs_volfs_punchhole::VolfsSparseEngine::new(),
            dataprotect_attrtag: VfsDataProtectAttrTagEngine::new(),
            fsctl_apfs_vol: FsctlApfsVolEngine::new(),
            phase20: crate::phase20_hub::Phase20Hub::new(),
            phase21: crate::phase21_hub::Phase21Hub::new(),
            phase22: crate::phase22_hub::Phase22Hub::new(),
            phase23: crate::phase23_hub::Phase23Hub::new(),
            phase24: crate::phase24_hub::Phase24Hub::new(),
            phase25: crate::phase25_hub::Phase25Hub::new(),
            phase26: crate::phase26_hub::Phase26Hub::new(),
            phase27: crate::phase27_hub::Phase27Hub::new(),
            phase28: crate::phase28_hub::Phase28Hub::new(),
            phase29: crate::phase29_hub::Phase29Hub::new(),
            phase30: crate::phase30_hub::Phase30Hub::new(),
            phase31: crate::phase31_hub::Phase31Hub::new(),
            phase32: crate::phase32_hub::Phase32Hub::new(),
            phase33: crate::phase33_hub::Phase33Hub::new(),
            phase34: crate::phase34_hub::Phase34Hub::new(),
            phase35: crate::phase35_hub::Phase35Hub::new(),
            phase36: crate::phase36_hub::Phase36Hub::new(),
            phase37: crate::phase37_hub::Phase37Hub::new(),
            phase38: crate::phase38_hub::Phase38Hub::new(),
            phase39: crate::phase39_hub::Phase39Hub::new(),
            phase40: crate::phase40_hub::Phase40Hub::new(),
            phase41: crate::phase41_hub::Phase41Hub::new(),
            shared_region_state: SyncedSharedRegionState::new(SharedRegionState::default()),
            shared_region_vm: SyncedSharedRegionVm::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty0,
            console_pty,
            vt0_pty,
            hid_kbd_state: IrqRwLock::new(tty_sshd::HidKeyboardState::default()),
            vt_capture: IrqRwLock::new(Vec::new()),
            next_pty_index: AtomicU32::new(0),
            pty_slots: IrqRwLock::new(BTreeMap::new()),
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: synced_exited_children::SyncedExitedChildren::new(),
            #[allow(clippy::type_complexity)]
            exited_dirty: RwLockCompat::new(BTreeMap::new()),
            proc_signals: RwLockCompat::new(BTreeMap::new()),
            proc_kqueues: SyncedProcKqueues::new(),
            fat32_mounts: sharded_overrides::SyncedMountVec::new(),
            apfs_data_rw: sharded_overrides::SyncedMountOption::new_none(),
            apfs_data_lazy: IrqRwLock::new(None),
            apfs_dynamic_mounts: sharded_overrides::SyncedMountVec::new(),
            hfs_dynamic_mounts: sharded_overrides::SyncedMountVec::new(),
            next_dynamic_disk_unit: AtomicU32::new(hdix_ramdisk::DYNAMIC_RAMDISK_FIRST_UNIT),
            dynamic_ramdisk_units: IrqRwLock::new(BTreeSet::new()),
            hfs_root: IrqRwLock::new(None),
            apfs_root: IrqRwLock::new(None),
            hfs_whiteouts: IrqRwLock::new(BTreeSet::new()),
            has_hfs_whiteouts: AtomicBool::new(false),
            posix_shm: posix_shm::ShardedPosixShm::new(),
            xattr_overlay: xattr_firmlink::ShardedXattrOverlay::new(),
            mtime_overrides: sharded_overrides::ShardedPathOverrideMap::new(),
            last_mtime_ns: AtomicU64::new(0),
            bsd_flags: sharded_overrides::ShardedPathOverrideMap::new(),
            owner_overrides: sharded_overrides::ShardedPathOverrideMap::new(),
            dir_mode_overrides: sharded_overrides::ShardedPathOverrideMap::new(),
            scm_rights_queues: sharded_overrides::ShardedScmRightsTable::new(),
            data_firmlinks_active: AtomicBool::new(false),
        });
        crate::vfs_volfs_punchhole::register_volfs_ramfs(&vfs);
        vfs
    }

    #[inline]
    pub fn dynamic_ramdisk_unit_count(&self) -> usize {
        self.dynamic_ramdisk_units.read().len()
    }

    #[inline]
    pub fn allocated_pty_slot_count(&self) -> usize {
        self.pty_slots.read().len()
    }

    fn seed_phase_dev_nodes(g: &mut BTreeMap<String, VfsEntry>) {
        dev_phase34::seed_all_phase_dev_nodes(g);
    }

    pub fn enable_oslog_device(&self) {
        let mut g = self.files.write();
        g.insert(String::from("/dev/oslog"), VfsEntry::OsLog { stream: false });
        g.insert(String::from("/dev/oslog_stream"), VfsEntry::OsLog { stream: true });
        g.insert(String::from("/dev/klog"), VfsEntry::OsLog { stream: true });
        Self::seed_phase_dev_nodes(&mut g);
    }

    #[inline]
    pub(super) fn is_whiteout_unlocked(&self, path: &str) -> bool {
        if !self.has_hfs_whiteouts.load(Ordering::Acquire) {
            return false;
        }
        let wo = self.hfs_whiteouts.read();
        apfs_root_mount::is_whiteout_path_apfs(&wo, path)
    }

    #[inline]
    pub(super) fn insert_whiteout(&self, path: String) {
        self.hfs_whiteouts.write().insert(path);
        self.has_hfs_whiteouts.store(true, Ordering::Release);
    }

    #[inline]
    pub(super) fn remove_whiteout(&self, path: &str) {
        if self.has_hfs_whiteouts.load(Ordering::Acquire) {
            let mut wo = self.hfs_whiteouts.write();
            wo.remove(path);
            if wo.is_empty() {
                self.has_hfs_whiteouts.store(false, Ordering::Release);
            }
        }
    }

    #[inline]
    pub(super) fn has_ramfs_overlay_or_symlink_prefix_unlocked(&self, path: &str) -> bool {
        let map = self.files.read();
        if map.contains_key(path) {
            return true;
        }
        for (idx, b) in path.bytes().enumerate().skip(1) {
            if b == b'/' && matches!(map.get(&path[..idx]), Some(VfsEntry::Symlink { .. })) {
                return true;
            }
        }
        false
    }

    pub fn fill_random_bytes(&self, dst: &mut [u8]) {
        let _ = &self.rng_state;
        let _ = monotonic_ns();
        maybe_reseed_from_hw_rng();
        rxnu_hal::csprng::fill_csprng_bytes(dst);
    }

    pub fn alloc_proc_slot(&self) -> u64 {
        self.next_proc_slot.fetch_add(1, Ordering::Relaxed)
    }

    pub fn alloc_child_pid(&self) -> u32 {
        self.next_spawn_pid.fetch_add(1, Ordering::Relaxed)
    }

    /// Lock-free length (in bytes) of captured console output.
    #[inline]
    pub fn console_capture_len(&self) -> usize {
        self.console_capture.len_lockfree()
    }

    /// Lock-free empty check for captured console output.
    #[inline]
    pub fn console_capture_is_empty(&self) -> bool {
        self.console_capture.is_empty_lockfree()
    }

    /// Snapshots captured console output under a shared `.read()` lock (0 locks when empty).
    pub fn console_capture_snapshot(&self) -> Vec<u8> {
        if self.console_capture.is_empty_lockfree() {
            return Vec::new();
        }
        self.console_capture.read().clone()
    }

    /// Appends bytes to `console_capture`, syncing the atomic length mirror on drop.
    pub fn append_console_capture(&self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.console_capture.write().extend_from_slice(data);
    }

    /// Clears captured console output (0 locks when already empty).
    pub fn clear_console_capture(&self) {
        if self.console_capture.is_empty_lockfree() {
            return;
        }
        self.console_capture.write().clear();
    }
}
