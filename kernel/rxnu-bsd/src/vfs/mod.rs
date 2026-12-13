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
mod apfs_rw_mount;
pub mod consts;
mod fat32_mount;
mod hfsplus_mount;
mod fd_ext;
mod fd_phase15;
mod fd_table;
mod open_file;
pub mod disk_consts;
pub mod disk_dev;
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
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub console_pty: Arc<PtyPair>,
    pub vt0_pty: Arc<PtyPair>,
    hid_kbd_state: IrqSpinLock<tty_sshd::HidKeyboardState>,
    vt_capture: IrqSpinLock<Vec<u8>>,
    next_pty_index: AtomicU32,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, ExitedChildInfo>>,
    pub(crate) proc_signals: IrqSpinLock<BTreeMap<u32, RegisteredProcMeta>>,
    proc_kqueues: IrqSpinLock<Vec<(u32, Weak<KqueueInstance>)>>,
    fat32_mounts: IrqSpinLock<Vec<(String, Arc<Fat32Volume>)>>,
    apfs_data_rw: IrqSpinLock<Option<Arc<MountedRwApfsDataVolume>>>,
    hfs_root: IrqSpinLock<Option<Arc<HfsPlusVolume>>>,
    hfs_whiteouts: IrqSpinLock<BTreeSet<String>>,
    posix_shm: IrqSpinLock<BTreeMap<String, Arc<PosixShmObject>>>,
    #[allow(clippy::type_complexity)]
    xattr_overlay: IrqSpinLock<BTreeMap<String, BTreeMap<String, Option<Vec<u8>>>>>,
    mtime_overrides: IrqSpinLock<BTreeMap<String, i64>>,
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
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty0,
            console_pty,
            vt0_pty,
            hid_kbd_state: IrqSpinLock::new(tty_sshd::HidKeyboardState::default()),
            vt_capture: IrqSpinLock::new(Vec::new()),
            next_pty_index: AtomicU32::new(0),
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
            proc_signals: IrqSpinLock::new(BTreeMap::new()),
            proc_kqueues: IrqSpinLock::new(Vec::new()),
            fat32_mounts: IrqSpinLock::new(Vec::new()),
            apfs_data_rw: IrqSpinLock::new(None),
            hfs_root: IrqSpinLock::new(None),
            hfs_whiteouts: IrqSpinLock::new(BTreeSet::new()),
            posix_shm: IrqSpinLock::new(BTreeMap::new()),
            xattr_overlay: IrqSpinLock::new(BTreeMap::new()),
            mtime_overrides: IrqSpinLock::new(BTreeMap::new()),
            scm_rights_queues: IrqSpinLock::new(BTreeMap::new()),
            data_firmlinks_active: AtomicBool::new(false),
        })
    }

    fn seed_phase_dev_nodes(g: &mut BTreeMap<String, VfsEntry>) {
        for (p, e) in [
            ("/dev/fsevents", VfsEntry::FsEventsControl), ("/dev/dsp", VfsEntry::AudioDsp),
            ("/dev/audio", VfsEntry::AudioDsp), ("/dev/display0", VfsEntry::DisplayControl),
            ("/dev/pf", VfsEntry::PacketFilter), ("/dev/vsock", VfsEntry::VsockDev),
            ("/dev/hvc0", VfsEntry::VirtioConsole), ("/dev/vballoon0", VfsEntry::VirtioBalloon),
            ("/dev/es", VfsEntry::EndpointSec), ("/dev/eventlink", VfsEntry::EventlinkDev),
            ("/dev/vscsi0", VfsEntry::VirtioScsi), ("/dev/vcrypto0", VfsEntry::VirtioCrypto),
            ("/dev/watchdog0", VfsEntry::WatchdogDev), ("/dev/pvpanic0", VfsEntry::PvPanicDev),
            ("/dev/ivshmem0", VfsEntry::IvshmemDev), ("/dev/mmcblk0", VfsEntry::SdhciMmcDev),
            ("/dev/edu0", VfsEntry::PciEduDev), ("/dev/ohci0", VfsEntry::PciOhciDev),
            ("/dev/iosurface", VfsEntry::IoSurfaceDev), ("/dev/ehci0", VfsEntry::PciEhciDev),
            ("/dev/corpse", VfsEntry::CorpseDev), ("/dev/dlil", VfsEntry::DlilDev),
            ("/dev/vmxnet0", VfsEntry::PciVmxnet3Dev), ("/dev/hv", VfsEntry::HypervisorHvDev),
            ("/dev/nstat", VfsEntry::NstatDev), ("/dev/rtl8139_0", VfsEntry::PciRtl8139Dev), ("/dev/dext", VfsEntry::DriverKitDextDev),
            ("/dev/ipsec", VfsEntry::IpsecDev), ("/dev/smc0", VfsEntry::SmcDev), ("/dev/tulip0", VfsEntry::PciTulipDev),
            ("/dev/cfil", VfsEntry::ContentFilterDev), ("/dev/iohid", VfsEntry::IohidDev), ("/dev/pfroute", VfsEntry::PfRouteDev),
            ("/dev/kperf", VfsEntry::KperfDev), ("/dev/ehci1", VfsEntry::PciEhci2Dev), ("/dev/trustcache", VfsEntry::TrustCacheDev),
            ("/dev/machboot", VfsEntry::MachBootDev), ("/dev/dummynet", VfsEntry::DummynetDev), ("/dev/ioaccel0", VfsEntry::IoAccelDev),
            ("/dev/megasas0", VfsEntry::PciMegasasDev), ("/dev/tcc", VfsEntry::TccDev), ("/dev/machreply", VfsEntry::MachReplyDev),
            ("/dev/pktap", VfsEntry::PktapDev), ("/dev/vmcomp", VfsEntry::VmCompDev), ("/dev/lsi0", VfsEntry::PciLsi53cDev),
            ("/dev/launchcons", VfsEntry::LaunchConsDev), ("/dev/machlabel", VfsEntry::MachLabelDev), ("/dev/l4skev", VfsEntry::L4sKevDev),
            ("/dev/vmreclaim", VfsEntry::VmReclaimDev), ("/dev/rocker0", VfsEntry::PciRockerDev), ("/dev/runningboard", VfsEntry::RunningBoardDev),
        ] {
            g.insert(String::from(p), e);
        }
        for s in 0..4u8 { g.insert(alloc::format!("/dev/bpf{}", s), VfsEntry::BpfDev(s)); }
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
        if idx >= 64 {
            return Err(Errno::Enospc);
        }
        let pair = PtyPair::new_with_index(idx);
        let slave_path = pair.slave_dev_path();
        self.files
            .lock()
            .insert(slave_path, VfsEntry::PtySlave(Arc::clone(&pair)));
        Ok(VfsEntry::PtyMaster(pair))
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
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let fg_pgid = self.default_pty.foreground_pgid() as i32;
        let mut out = Vec::with_capacity(g.len() * 648);

        for (&pid, m) in g.iter() {
            let uid = m.uid.load(Ordering::Acquire);
            let gid = m.gid.load(Ordering::Acquire);
            let pgid = m.pgid.load(Ordering::Acquire);
            let ppid = m.ppid.load(Ordering::Acquire);
            let keep = match what {
                1 => pid == (flag as u32),
                2 => pgid == (flag as u32),
                5 | 6 => uid == (flag as u32),
                _ => true,
            };
            if !keep {
                continue;
            }
            let mut kp = [0u8; 648];
            kp[0..8].copy_from_slice(&m.start_sec.to_le_bytes());
            kp[8..12].copy_from_slice(&m.start_usec.to_le_bytes());
            let pflags = 0x0000_0006u32 | self.mach_exc.proc_p_flags(pid);
            kp[0x20..0x24].copy_from_slice(&pflags.to_le_bytes());
            kp[0x24] = 2;
            kp[0x28..0x2c].copy_from_slice(&(pid as i32).to_le_bytes());
            let raw_comm = m.comm.lock().clone();
            let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
            let cb = short.as_bytes();
            let clen = cb.len().min(16);
            kp[0xf3..0xf3 + clen].copy_from_slice(&cb[..clen]);
            kp[0x188..0x18c].copy_from_slice(&uid.to_le_bytes());
            kp[0x18c..0x190].copy_from_slice(&uid.to_le_bytes());
            kp[0x190..0x194].copy_from_slice(&uid.to_le_bytes());
            kp[0x194..0x196].copy_from_slice(&1i16.to_le_bytes());
            kp[0x198..0x19c].copy_from_slice(&gid.to_le_bytes());
            kp[0x230..0x234].copy_from_slice(&(ppid as i32).to_le_bytes());
            kp[0x234..0x238].copy_from_slice(&(pgid as i32).to_le_bytes());
            kp[0x238..0x23a].copy_from_slice(&1i16.to_le_bytes());
            kp[0x23c..0x240].copy_from_slice(&0i32.to_le_bytes());
            let tpg = if fg_pgid > 0 { fg_pgid } else { pgid as i32 };
            kp[0x240..0x244].copy_from_slice(&tpg.to_le_bytes());
            out.extend_from_slice(&kp);
        }
        out
    }

    pub fn encode_darwin_procargs2(&self, target_pid: u32) -> BsdResult<Vec<u8>> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let m = g.get(&target_pid).ok_or(Errno::Esrch)?;
        let ep = m.exec_path.lock().clone();
        let av = m.argv.lock().clone();
        let argc = av.len().max(1) as i32;
        let mut out = Vec::with_capacity(128);
        out.extend_from_slice(&argc.to_le_bytes());
        let ep_str = if ep.is_empty() {
            av.first().map(|s| s.as_str()).unwrap_or("/bin/ps")
        } else {
            ep.as_str()
        };
        out.extend_from_slice(ep_str.as_bytes());
        out.push(0);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        if av.is_empty() {
            out.extend_from_slice(ep_str.as_bytes());
            out.push(0);
        } else {
            for a in &av {
                out.extend_from_slice(a.as_bytes());
                out.push(0);
            }
        }
        out.push(0);
        Ok(out)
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
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        match callnum {
            1 => {
                let pids: Vec<u32> = g.keys().copied().collect();
                let mut bytes = Vec::with_capacity(pids.len() * 4);
                for p in pids {
                    bytes.extend_from_slice(&p.to_le_bytes());
                }
                let total = bytes.len() as i64;
                if buffersize == 0 {
                    return Ok((Vec::new(), total));
                }
                bytes.truncate(buffersize);
                let ret = bytes.len() as i64;
                Ok((bytes, ret))
            }
            2 => {
                let m = g.get(&(pid as u32)).ok_or(Errno::Esrch)?;
                let uid = m.uid.load(Ordering::Acquire);
                let gid = m.gid.load(Ordering::Acquire);
                let pgid = m.pgid.load(Ordering::Acquire);
                let ppid = m.ppid.load(Ordering::Acquire);
                let raw_comm = m.comm.lock().clone();
                let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
                let ep = m.exec_path.lock().clone();

                let build_bsdinfo = || -> [u8; 136] {
                    let mut b = [0u8; 136];
                    let pbf = 0x06u32 | self.mach_exc.proc_p_flags(pid as u32);
                    b[0..4].copy_from_slice(&pbf.to_le_bytes());
                    b[4..8].copy_from_slice(&2u32.to_le_bytes());
                    b[12..16].copy_from_slice(&(pid as u32).to_le_bytes());
                    b[16..20].copy_from_slice(&ppid.to_le_bytes());
                    b[20..24].copy_from_slice(&uid.to_le_bytes());
                    b[24..28].copy_from_slice(&gid.to_le_bytes());
                    b[28..32].copy_from_slice(&uid.to_le_bytes());
                    b[32..36].copy_from_slice(&gid.to_le_bytes());
                    b[36..40].copy_from_slice(&uid.to_le_bytes());
                    b[40..44].copy_from_slice(&gid.to_le_bytes());
                    let cb = short.as_bytes();
                    let cl1 = cb.len().min(15);
                    b[48..48 + cl1].copy_from_slice(&cb[..cl1]);
                    let cl2 = cb.len().min(31);
                    b[64..64 + cl2].copy_from_slice(&cb[..cl2]);
                    let nfiles = m.fds.upgrade().map(|f| f.lock().table.len() as u32).unwrap_or(3);
                    b[96..100].copy_from_slice(&nfiles.to_le_bytes());
                    b[100..104].copy_from_slice(&pgid.to_le_bytes());
                    b[104..108].copy_from_slice(&1u32.to_le_bytes());
                    b[108..112].copy_from_slice(&0u32.to_le_bytes());
                    b[112..116].copy_from_slice(&pgid.to_le_bytes());
                    b[120..128].copy_from_slice(&(m.start_sec as u64).to_le_bytes());
                    b[128..136].copy_from_slice(&(m.start_usec as u64).to_le_bytes());
                    b
                };

                let build_taskinfo = || -> [u8; 96] {
                    let mut t = [0u8; 96];
                    t[0..8].copy_from_slice(&(16u64 * 1024 * 1024).to_le_bytes());
                    t[8..16].copy_from_slice(&(2u64 * 1024 * 1024).to_le_bytes());
                    t[16..24].copy_from_slice(&1_000_000u64.to_le_bytes());
                    t[24..32].copy_from_slice(&500_000u64.to_le_bytes());
                    t[48..52].copy_from_slice(&1i32.to_le_bytes());
                    t[84..88].copy_from_slice(&1i32.to_le_bytes());
                    t[88..92].copy_from_slice(&1i32.to_le_bytes());
                    t[92..96].copy_from_slice(&31i32.to_le_bytes());
                    t
                };

                if let Some(ext_res) = self.query_proc_pidinfo_extended(pid as u32, m, flavor, arg, buffersize) {
                    return ext_res;
                }
                match flavor {
                    3 => {
                        if buffersize == 0 {
                            return Ok((Vec::new(), 136));
                        }
                        let b = build_bsdinfo();
                        let n = b.len().min(buffersize);
                        Ok((b[..n].to_vec(), n as i64))
                    }
                    4 => {
                        let t = build_taskinfo();
                        let n = t.len().min(buffersize);
                        Ok((t[..n].to_vec(), n as i64))
                    }
                    2 => {
                        let mut all = Vec::with_capacity(232);
                        all.extend_from_slice(&build_bsdinfo());
                        all.extend_from_slice(&build_taskinfo());
                        let n = all.len().min(buffersize);
                        all.truncate(n);
                        Ok((all, n as i64))
                    }
                    11 => {
                        let path_s = if ep.is_empty() {
                            raw_comm.as_str()
                        } else {
                            ep.as_str()
                        };
                        let pb = path_s.as_bytes();
                        let copy_len = pb.len().min(buffersize.saturating_sub(1));
                        let mut buf = vec![0u8; copy_len + 1];
                        buf[..copy_len].copy_from_slice(&pb[..copy_len]);
                        Ok((buf, copy_len as i64))
                    }
                    13 => {
                        let mut sb = [0u8; 64];
                        sb[0..4].copy_from_slice(&(pid as u32).to_le_bytes());
                        sb[4..8].copy_from_slice(&ppid.to_le_bytes());
                        sb[8..12].copy_from_slice(&pgid.to_le_bytes());
                        sb[12..16].copy_from_slice(&2u32.to_le_bytes());
                        let cb = short.as_bytes();
                        let cl = cb.len().min(15);
                        sb[16..16 + cl].copy_from_slice(&cb[..cl]);
                        sb[32..36].copy_from_slice(&0x06u32.to_le_bytes());
                        sb[36..40].copy_from_slice(&uid.to_le_bytes());
                        sb[40..44].copy_from_slice(&gid.to_le_bytes());
                        let n = sb.len().min(buffersize);
                        Ok((sb[..n].to_vec(), n as i64))
                    }
                    _ => {
                        let n = buffersize.min(256);
                        Ok((vec![0u8; n], n as i64))
                    }
                }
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
            _ => {
                let n = buffersize.min(64);
                Ok((vec![0u8; n], 0))
            }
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
        let (ppid, pgid, uid) = {
            let mut g = self.proc_signals.lock();
            let resolved = if let Some(m) = g.get(&pid) {
                (
                    m.ppid.load(Ordering::Acquire),
                    m.pgid.load(Ordering::Acquire),
                    m.uid.load(Ordering::Acquire),
                )
            } else {
                (fallback_ppid, fallback_pgid, fallback_uid)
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

        if ppid != 0 && ppid != pid {
            let _ = self.signal_pid(ppid, SIGCHLD);
        }
        self.rlimit_ledger.cleanup_on_exit(pid);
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
