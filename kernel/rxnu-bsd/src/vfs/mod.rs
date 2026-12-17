#![forbid(unsafe_code)]

//! Modular capability-safe VFS (`RamFs` + `UnifiedBufferCache` + Streaming `rxnu-apfs` Overlay +
//! Persistent Read-Write APFS `/System/Volumes/Data` + POSIX Symbolic Links (`<= 16` hops) +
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
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::{ApfsCatalogEntry, ApfsStreamingVolume, ApfsVolume, NativeApfsVolume};
use rxnu_fat32::Fat32Volume;
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_hal::kprint;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, FilePageSource, TaskVmSpace,
};
use rxnu_mach::KernReturn;
use rxnu_net::NetStack;

mod apfs_mount;
mod apfs_root_mount;
mod apfs_rw_mount;
pub use apfs_root_mount::MountedApfsRoot;
pub mod consts;
mod fat32_mount;
mod hfsplus_mount;
mod fd_ext;
mod dev_phase34;
mod fd_phase15;
mod fd_table;
mod open_file;
pub mod disk_consts;
pub mod disk_dev;
pub mod disk_dev_apfs;
pub mod audio_dsp;
pub mod audio_dsp_consts;
pub mod display_ctl;
pub mod display_ctl_consts;
pub mod pf_dev;
pub mod fsevents;
pub mod fsevents_consts;
pub mod oslog;
pub mod oslog_consts;
pub mod proc_info_fd;
mod proc_wait;
pub mod posix_shm;
pub mod tty_sshd;
pub mod attrlist;
pub mod attrlist_consts;
pub mod xattr_firmlink;
mod types;
pub use apfs_rw_mount::MountedRwApfsDataVolume;
pub use audio_dsp::AudioDspSubsystem;
pub use display_ctl::DisplayControlSubsystem;
pub use fsevents::{FsEventRecord, FsEventsSubsystem, FsEventsWatcher};
pub use posix_shm::PosixShmObject;

pub use consts::*;
pub use fd_ext::*;
pub use fd_table::*;
pub use oslog::{OsLogRecord, OsLogSubsystem};
pub use open_file::*;
pub use types::*;
use types::fnv1a_ino;

pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    pub(super) console_rx_fifo: IrqSpinLock<alloc::collections::VecDeque<u8>>,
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
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub console_pty: Arc<PtyPair>,
    pub vt0_pty: Arc<PtyPair>,
    hid_kbd_state: IrqSpinLock<tty_sshd::HidKeyboardState>,
    vt_capture: IrqSpinLock<Vec<u8>>,
    next_pty_index: AtomicU32,
    pty_slots: IrqSpinLock<BTreeMap<u32, Arc<PtyPair>>>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    pub(crate) exited_children: IrqSpinLock<BTreeMap<u32, ExitedChildInfo>>,
    #[allow(clippy::type_complexity)]
    pub(crate) exited_dirty: IrqSpinLock<BTreeMap<u32, (u32, u32, String)>>,
    pub(crate) proc_signals: IrqSpinLock<BTreeMap<u32, RegisteredProcMeta>>,
    proc_kqueues: IrqSpinLock<Vec<(u32, Weak<KqueueInstance>)>>,
    fat32_mounts: IrqSpinLock<Vec<(String, Arc<Fat32Volume>)>>,
    apfs_data_rw: IrqSpinLock<Option<Arc<MountedRwApfsDataVolume>>>,
    hfs_root: IrqSpinLock<Option<Arc<HfsPlusVolume>>>,
    apfs_root: IrqSpinLock<Option<Arc<MountedApfsRoot>>>,
    hfs_whiteouts: IrqSpinLock<BTreeSet<String>>,
    posix_shm: IrqSpinLock<BTreeMap<String, Arc<PosixShmObject>>>,
    #[allow(clippy::type_complexity)]
    xattr_overlay: IrqSpinLock<BTreeMap<String, BTreeMap<String, Option<Vec<u8>>>>>,
    mtime_overrides: IrqSpinLock<BTreeMap<String, i64>>,
    pub(super) bsd_flags: IrqSpinLock<BTreeMap<String, u32>>,
    pub(super) owner_overrides: IrqSpinLock<BTreeMap<String, (u32, u32)>>,
    pub(super) dir_mode_overrides: IrqSpinLock<BTreeMap<String, u16>>,
    #[allow(clippy::type_complexity)]
    scm_rights_queues: IrqSpinLock<BTreeMap<u32, alloc::collections::VecDeque<Vec<Arc<OpenFile>>>>>,
    data_firmlinks_active: AtomicBool,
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
        init.insert(
            String::from("/dev"),
            VfsEntry::Directory(String::from("/dev")),
        );
        init.insert(
            String::from("/tmp"),
            VfsEntry::Directory(String::from("/tmp")),
        );
        init.insert(String::from("/dev/console"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/tty"), VfsEntry::CharConsole);
        init.insert(String::from("/dev/ttyv0"), VfsEntry::VtConsole(Arc::clone(&vt0_pty)));
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/zero"), VfsEntry::CharZero);
        init.insert(String::from("/dev/urandom"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/random"), VfsEntry::CharRandom);
        Self::seed_phase_dev_nodes(&mut init);
        init.insert(String::from("/dev/oslog_stream"), VfsEntry::OsLog { stream: true });
        init.insert(String::from("/dev/klog"), VfsEntry::OsLog { stream: true });
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtmxMux);
        init.insert(
            String::from("/dev/ttys000"),
            VfsEntry::PtySlave(Arc::clone(&pty0)),
        );
        init.insert(
            String::from("/dev/hid0"),
            VfsEntry::HidDevice(Arc::clone(&hid)),
        );
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            console_rx_fifo: IrqSpinLock::new(alloc::collections::VecDeque::with_capacity(256)),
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
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty0,
            console_pty,
            vt0_pty,
            hid_kbd_state: IrqSpinLock::new(tty_sshd::HidKeyboardState::default()),
            vt_capture: IrqSpinLock::new(Vec::new()),
            next_pty_index: AtomicU32::new(0),
            pty_slots: IrqSpinLock::new(BTreeMap::new()),
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
            exited_dirty: IrqSpinLock::new(BTreeMap::new()),
            proc_signals: IrqSpinLock::new(BTreeMap::new()),
            proc_kqueues: IrqSpinLock::new(Vec::new()),
            fat32_mounts: IrqSpinLock::new(Vec::new()),
            apfs_data_rw: IrqSpinLock::new(None),
            hfs_root: IrqSpinLock::new(None),
            apfs_root: IrqSpinLock::new(None),
            hfs_whiteouts: IrqSpinLock::new(BTreeSet::new()),
            posix_shm: IrqSpinLock::new(BTreeMap::new()),
            xattr_overlay: IrqSpinLock::new(BTreeMap::new()),
            mtime_overrides: IrqSpinLock::new(BTreeMap::new()),
            bsd_flags: IrqSpinLock::new(BTreeMap::new()),
            owner_overrides: IrqSpinLock::new(BTreeMap::new()),
            dir_mode_overrides: IrqSpinLock::new(BTreeMap::new()),
            scm_rights_queues: IrqSpinLock::new(BTreeMap::new()),
            data_firmlinks_active: AtomicBool::new(false),
        })
    }

    fn seed_phase_dev_nodes(g: &mut BTreeMap<String, VfsEntry>) {
        dev_phase34::seed_all_phase_dev_nodes(g);
    }

    pub fn enable_oslog_device(&self) {
        let mut g = self.files.lock();
        g.insert(String::from("/dev/oslog"), VfsEntry::OsLog { stream: false });
        g.insert(String::from("/dev/oslog_stream"), VfsEntry::OsLog { stream: true });
        g.insert(String::from("/dev/klog"), VfsEntry::OsLog { stream: true });
        Self::seed_phase_dev_nodes(&mut g);
    }

    pub fn allocate_ptmx_master(&self) -> BsdResult<VfsEntry> {
        let idx = self.next_pty_index.fetch_add(1, Ordering::AcqRel);
        if idx == 0 {
            return Ok(VfsEntry::PtyMaster(Arc::clone(&self.default_pty)));
        }
        if idx < 64 {
            let pair = PtyPair::new_with_index(idx);
            let slave_path = pair.slave_dev_path();
            self.pty_slots.lock().insert(idx, Arc::clone(&pair));
            self.files
                .lock()
                .insert(slave_path, VfsEntry::PtySlave(Arc::clone(&pair)));
            return Ok(VfsEntry::PtyMaster(pair));
        }
        let recycled = {
            let mut pool = self.pty_slots.lock();
            let mut found = None;
            for slot in 1..64u32 {
                if let Some(existing) = pool.get(&slot) {
                    if existing.is_unused() {
                        existing.reset_for_reuse();
                        found = Some(Arc::clone(existing));
                        break;
                    }
                } else {
                    let created = PtyPair::new_with_index(slot);
                    pool.insert(slot, Arc::clone(&created));
                    found = Some(created);
                    break;
                }
            }
            found
        };
        if let Some(pair) = recycled {
            let slave_path = pair.slave_dev_path();
            self.files
                .lock()
                .insert(slave_path, VfsEntry::PtySlave(Arc::clone(&pair)));
            return Ok(VfsEntry::PtyMaster(pair));
        }
        if self.default_pty.is_unused() {
            self.default_pty.reset_for_reuse();
            self.files.lock().insert(
                String::from("/dev/ttys000"),
                VfsEntry::PtySlave(Arc::clone(&self.default_pty)),
            );
            return Ok(VfsEntry::PtyMaster(Arc::clone(&self.default_pty)));
        }
        Err(Errno::Enospc)
    }

    pub fn register_kqueue_watcher(&self, kq: &Arc<KqueueInstance>) {
        self.register_kqueue_watcher_for_pid(0, kq);
    }

    pub fn register_kqueue_watcher_for_pid(&self, owner_pid: u32, kq: &Arc<KqueueInstance>) {
        let mut g = self.proc_kqueues.lock();
        g.retain(|(_, w)| w.strong_count() > 0);
        g.push((owner_pid, Arc::downgrade(kq)));
    }

    pub fn broadcast_proc_kevent(&self, pid: u32, event_fflag: u32, status_or_child_data: i64) {
        let watchers: Vec<Arc<KqueueInstance>> = {
            let mut g = self.proc_kqueues.lock();
            g.retain(|(_, w)| w.strong_count() > 0);
            g.iter().filter_map(|(_, w)| w.upgrade()).collect()
        };
        for kq in watchers {
            kq.notify_proc_event(pid, event_fflag, status_or_child_data);
        }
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

    #[allow(clippy::too_many_arguments)]
    pub fn register_process_meta(
        &self,
        pid: u32,
        ppid: u32,
        uid: Arc<AtomicU32>,
        gid: Arc<AtomicU32>,
        pgid: Arc<AtomicU32>,
        sid: Arc<AtomicU32>,
        code_sig: Arc<IrqSpinLock<crate::codesign::MachOCodeSignature>>,
        comm: Arc<IrqSpinLock<String>>,
        exec_path: Arc<IrqSpinLock<String>>,
        argv: Arc<IrqSpinLock<Vec<String>>>,
        sigs: &Arc<IrqSpinLock<SignalTable>>,
    ) {
        let now_ns = monotonic_ns();
        let boot_epoch = rxnu_hal::time::boot_unix_epoch_sec() as i64;
        let start_sec = boot_epoch + ((now_ns / 1_000_000_000) as i64);
        let start_usec = ((now_ns % 1_000_000_000) / 1_000) as i32;
        self.proc_signals.lock().insert(
            pid,
            RegisteredProcMeta {
                ppid: AtomicU32::new(ppid),
                dirty_state: AtomicU32::new(0),
                pgid,
                sid,
                code_sig,
                uid,
                gid,
                comm,
                exec_path,
                argv,
                start_sec,
                start_usec,
                sigs: Arc::downgrade(sigs),
                task: Weak::new(),
                fds: Weak::new(),
                cwd: Weak::new(),
            },
        );
    }

    pub fn set_registered_fds_and_cwd(
        &self,
        pid: u32,
        fds: &Arc<IrqSpinLock<FdTable>>,
        cwd: &Arc<IrqSpinLock<String>>,
    ) {
        if let Some(m) = self.proc_signals.lock().get_mut(&pid) {
            m.fds = Arc::downgrade(fds);
            m.cwd = Arc::downgrade(cwd);
        }
    }

    pub fn set_registered_task(&self, pid: u32, task: &Arc<rxnu_mach::vm::MachTaskContext>) {
        if let Some(m) = self.proc_signals.lock().get_mut(&pid) {
            m.task = Arc::downgrade(task);
        }
    }

    pub fn get_registered_task(&self, pid: u32) -> Option<Arc<rxnu_mach::vm::MachTaskContext>> {
        self.proc_signals.lock().get(&pid).and_then(|m| m.task.upgrade())
    }

    pub fn get_registered_ppid(&self, pid: u32) -> u32 {
        self.proc_signals
            .lock()
            .get(&pid)
            .map(|m| m.ppid.load(Ordering::Acquire))
            .unwrap_or(1)
    }

    pub fn format_proc_table(&self) -> Vec<u8> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let mut out = String::from("PID\tPGID\tUID\tCMD\n");
        for (&pid, m) in g.iter() {
            let pgid = m.pgid.load(Ordering::Acquire);
            let uid = m.uid.load(Ordering::Acquire);
            let name = m.comm.lock().clone();
            out.push_str(&format!("{}\t{}\t{}\t{}\n", pid, pgid, uid, name));
        }
        out.into_bytes()
    }

    pub fn encode_darwin_kinfo_procs(&self, what: i32, flag: i32) -> Vec<u8> {
        crate::macos_cli_top_ps::encode_kern_proc_kinfo_list(self, what, flag)
    }

    pub fn encode_darwin_procargs2(&self, target_pid: u32) -> BsdResult<Vec<u8>> {
        crate::macos_cli_top_ps::encode_kern_procargs2(self, target_pid)
    }

    pub(crate) fn commit_shared_mmap_writeback(
        &self,
        path: &str,
        mode: u16,
        cache_id: &AtomicU64,
        buf: &IrqSpinLock<Vec<u8>>,
    ) {
        fd_table::rotate_regular_file_cache_id(cache_id);
        self.ubc.invalidate_file(path);
        let need_fat = self.match_fat32_mount(path).is_some();
        let need_apfs = self.has_apfs_rw_target(path);
        if need_fat || need_apfs {
            let snap = buf.lock().clone();
            if need_fat {
                let _ = self.persist_fat32_file_if_mounted(path, &snap);
            }
            if need_apfs {
                let _ = self.persist_apfs_rw_file_if_mounted(path, mode, &snap);
            }
        }
    }

    pub fn query_proc_info(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        self.query_proc_info_with_arg(callnum, pid, flavor, 0, buffersize)
    }

    pub fn query_proc_info_with_arg(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        arg: u64,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        if let Some(res) =
            crate::macos_cli_top_ps::try_query_top_ps_proc_info(self, callnum, pid, flavor, buffersize)
        {
            return res;
        }
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        match callnum {
            2 => {
                if matches!(flavor, 24 | 25) && self.exited_children.lock().contains_key(&(pid as u32)) {
                    return Err(Errno::Enoent);
                }
                let Some(m) = g.get(&(pid as u32)) else {
                    drop(g);
                    if self.exited_children.lock().contains_key(&(pid as u32))
                        && matches!(flavor, 24 | 25)
                    {
                        return Err(Errno::Enoent);
                    }
                    return Err(Errno::Esrch);
                };
                if let Some(ext_res) =
                    self.query_proc_pidinfo_extended(pid as u32, m, flavor, arg, buffersize)
                {
                    return ext_res;
                }
                let n = buffersize.min(256);
                Ok((vec![0u8; n], n as i64))
            }
            3 => {
                let m = g.get(&(pid as u32)).ok_or(Errno::Esrch)?;
                let res = self.query_proc_pidfdinfo(m, arg as i32, flavor, buffersize);
                drop(g);
                res
            }
            4 => {
                drop(g);
                let ring = self.oslog.snapshot_ring_text();
                if buffersize == 0 {
                    return Ok((Vec::new(), ring.len() as i64));
                }
                let take = ring.len().min(buffersize);
                Ok((ring[..take].to_vec(), take as i64))
            }
            8 => Ok((Vec::new(), 0)),
            9 => {
                drop(g);
                self.rlimit_ledger
                    .encode_proc_pid_rusage(self, pid as u32, flavor, buffersize)
            }
            _ => Ok((Vec::new(), 0)),
        }
    }

    pub fn format_df_table(&self) -> Vec<u8> {
        let g = self.files.lock();
        let mut file_count = 0usize;
        let mut total_bytes = 0u64;
        for entry in g.values() {
            match entry {
                VfsEntry::RegularFile { buf, .. } => {
                    file_count += 1;
                    total_bytes += buf.lock().len() as u64;
                }
                VfsEntry::StreamingApfsFile { source, .. } => {
                    file_count += 1;
                    total_bytes += source.file_len();
                }
                _ => {}
            }
        }
        format!(
            "Filesystem\tFiles\tBytes\tMounted on\nRamFs+APFS\t{}\t{}\t/\n",
            file_count, total_bytes
        )
        .into_bytes()
    }

    pub fn signal_pid(&self, target_pid: u32, signo: u32) -> BsdResult<()> {
        let (sigs, task_opt, uid_val) = {
            let g = self.proc_signals.lock();
            let Some(m) = g.get(&target_pid) else {
                return Err(Errno::Esrch);
            };
            (
                m.sigs.upgrade().ok_or(Errno::Esrch)?,
                m.task.upgrade(),
                m.uid.load(Ordering::Acquire),
            )
        };
        if signo == 0 {
            return Ok(());
        }
        if let Some(ref t) = task_opt {
            self.mach_exc
                .maybe_deliver_signal_exception(t, target_pid, uid_val, signo);
            if signo == crate::signal::SIGCONT || signo == crate::signal::SIGKILL {
                t.set_suspended(false);
            }
        }
        sigs.lock().post_signal(signo)?;
        let watchers: Vec<Arc<KqueueInstance>> = {
            let mut wk = self.proc_kqueues.lock();
            wk.retain(|(_, w)| w.strong_count() > 0);
            wk.iter()
                .filter(|(owner, _)| *owner == 0 || *owner == target_pid)
                .filter_map(|(_, w)| w.upgrade())
                .collect()
        };
        for kq in watchers {
            kq.notify_signal(signo);
        }
        Ok(())
    }

    pub fn set_pid_pgid(&self, target_pid: u32, new_pgid: u32) -> BsdResult<()> {
        let g = self.proc_signals.lock();
        let Some(m) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        m.pgid.store(new_pgid, Ordering::Release);
        Ok(())
    }

    pub fn get_pid_pgid(&self, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        Ok(m.pgid.load(Ordering::Acquire))
    }

    pub fn is_pgid_alive(&self, pgid: u32) -> bool {
        if pgid <= 1 {
            return false;
        }
        let g = self.proc_signals.lock();
        g.iter().any(|(&pid, m)| {
            pid > 1 && m.sigs.strong_count() > 0 && m.pgid.load(Ordering::Acquire) == pgid
        })
    }

    pub fn get_pid_sid(&self, target_pid: u32) -> BsdResult<u32> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        if m.sigs.strong_count() == 0 {
            return Err(Errno::Esrch);
        }
        Ok(m.sid.load(Ordering::Acquire))
    }

    pub fn get_pid_code_sig(
        &self,
        target_pid: u32,
    ) -> Option<Arc<IrqSpinLock<crate::codesign::MachOCodeSignature>>> {
        let g = self.proc_signals.lock();
        let m = g.get(&target_pid)?;
        if m.sigs.strong_count() == 0 {
            return None;
        }
        Some(Arc::clone(&m.code_sig))
    }

    pub fn signal_process_group(&self, target_pgid: u32, signo: u32) -> BsdResult<usize> {
        let targets: Vec<(
            u32,
            Arc<IrqSpinLock<SignalTable>>,
            Option<Arc<rxnu_mach::vm::MachTaskContext>>,
        )> = {
            let g = self.proc_signals.lock();
            g.iter()
                .filter(|(&pid, m)| pid != 1 && m.pgid.load(Ordering::Acquire) == target_pgid)
                .filter_map(|(&pid, m)| m.sigs.upgrade().map(|s| (pid, s, m.task.upgrade())))
                .collect()
        };
        if targets.is_empty() {
            return if target_pgid == 1 { Ok(0) } else { Err(Errno::Esrch) };
        }
        if signo != 0 {
            for (_, sigs, task_opt) in &targets {
                if signo == crate::signal::SIGCONT || signo == crate::signal::SIGKILL {
                    if let Some(t) = task_opt {
                        t.set_suspended(false);
                    }
                }
                sigs.lock().post_signal(signo)?;
            }
            let watchers: Vec<Arc<KqueueInstance>> = {
                let mut wk = self.proc_kqueues.lock();
                wk.retain(|(_, w)| w.strong_count() > 0);
                wk.iter()
                    .filter(|(owner, _)| {
                        *owner == 0 || targets.iter().any(|(tpid, _, _)| *tpid == *owner)
                    })
                    .filter_map(|(_, w)| w.upgrade())
                    .collect()
            };
            for kq in watchers {
                kq.notify_signal(signo);
            }
        }
        Ok(targets.len())
    }

    pub fn record_child_exit_for_proc(
        &self,
        pid: u32,
        fallback_ppid: u32,
        fallback_pgid: u32,
        fallback_uid: u32,
        wstatus: i32,
    ) {
        let (ppid, pgid, uid, dirty_st, gid, comm_s) = {
            let mut g = self.proc_signals.lock();
            let resolved = if let Some(m) = g.get(&pid) {
                (
                    m.ppid.load(Ordering::Acquire),
                    m.pgid.load(Ordering::Acquire),
                    m.uid.load(Ordering::Acquire),
                    m.dirty_state.load(Ordering::Acquire),
                    m.gid.load(Ordering::Acquire),
                    m.comm.lock().clone(),
                )
            } else {
                (fallback_ppid, fallback_pgid, fallback_uid, 0, 0, String::new())
            };
            if pid != 1 {
                for (&other_pid, meta) in g.iter_mut() {
                    if other_pid != pid && meta.ppid.load(Ordering::Acquire) == pid {
                        meta.ppid.store(1, Ordering::Release);
                    }
                }
            }
            g.remove(&pid);
            resolved
        };

        {
            let mut ex = self.exited_children.lock();
            if pid != 1 {
                for rec in ex.values_mut() {
                    if rec.ppid == pid {
                        rec.ppid = 1;
                    }
                }
            }
            ex.insert(
                pid,
                ExitedChildInfo {
                    pid,
                    ppid,
                    pgid,
                    uid,
                    wstatus,
                },
            );
        }

        self.exited_dirty.lock().insert(pid, (dirty_st, gid, comm_s));
        if ppid != 0 && ppid != pid {
            let _ = self.signal_pid(ppid, SIGCHLD);
        }
        self.mach_exc.cleanup_on_exit(pid);
        self.sysv_shm.cleanup_on_exec_or_exit(pid);
        self.phase21.on_process_exit(pid);
        self.phase22.on_process_exit(self, pid, uid, wstatus);
        self.phase23.on_process_exit(pid);
        self.phase24.on_process_exit(pid);
        self.phase25.on_process_exit(pid);
        self.phase26.on_process_exit(pid);
        self.phase27.on_process_exit(pid);
        self.phase28.on_process_exit(pid);
        self.phase29.on_process_exit(pid);
        self.phase30.on_process_exit(pid);
        self.phase31.on_process_exit(pid);
        self.phase32.on_process_exit(pid);
        self.phase33.on_process_exit(pid);
        self.phase34.on_process_exit(pid);
        self.phase35.on_process_exit(pid);
        self.phase36.on_process_exit(pid);
        self.phase37.on_process_exit(pid);
        self.phase38.on_process_exit(pid);
        self.phase39.on_process_exit(pid);
        self.phase40.on_process_exit(pid);
        self.phase41.on_process_exit(pid);
        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY.on_process_exit(pid);
        crate::macos_cli_clang_git::drop_shared_file_mmaps_for_pid(pid);
        self.broadcast_proc_kevent(pid, NOTE_EXIT, wstatus as i64);
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.record_child_exit_for_proc(pid, 1, pid, 0, exit_code);
    }

    #[inline]
    fn child_matches_wait_selector(
        rec_pid: u32,
        rec_ppid: u32,
        rec_pgid: u32,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
    ) -> bool {
        if caller_pid != 0 && rec_ppid != caller_pid {
            return false;
        }
        if req_pid > 0 {
            rec_pid == (req_pid as u32)
        } else if req_pid == -1 {
            true
        } else if req_pid == 0 {
            rec_pgid == caller_pgid
        } else {
            rec_pgid == ((-req_pid) as u32)
        }
    }

    pub fn reap_child_or_traced_stop(
        &self,
        caller_pid: u32,
        caller_pgid: u32,
        req_pid: i32,
        options: i32,
        peek_only: bool,
    ) -> Option<ExitedChildInfo> {
        if let Some(stopped) =
            self.mach_exc
                .take_traced_stop_for_wait(self, caller_pid, req_pid, options, peek_only)
        {
            return Some(stopped);
        }
        self.reap_child_for_parent(caller_pid, caller_pgid, req_pid, peek_only)
    }
}
