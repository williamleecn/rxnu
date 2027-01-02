#![forbid(unsafe_code)]

//! VFS Demand-Paged `FilePageSource` Adapters, Directory Entries, Stat Metadata & Process Tree Records.

use super::*;

pub struct SyncedFileBuf(IrqRwLock<Vec<u8>>);

impl SyncedFileBuf {
    #[inline]
    pub const fn new(v: Vec<u8>) -> Self { Self(IrqRwLock::new(v)) }
    #[inline]
    pub fn arc(v: Vec<u8>) -> Arc<Self> { Arc::new(Self::new(v)) }
    #[inline]
    pub fn read(&self) -> rxnu_hal::sync::IrqRwReadGuard<'_, Vec<u8>> { self.0.read() }
    #[inline]
    pub fn write(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, Vec<u8>> { self.0.write() }
    #[inline]
    pub fn lock(&self) -> rxnu_hal::sync::IrqRwWriteGuard<'_, Vec<u8>> { self.0.write() }
}

pub struct RamFsPageSource {
    pub(super) cache_id: Arc<AtomicU64>,
    pub(super) buf: Arc<SyncedFileBuf>,
}

impl FilePageSource for RamFsPageSource {
    fn cache_id(&self) -> u64 { self.cache_id.load(Ordering::Acquire) }
    fn file_len(&self) -> u64 { self.buf.read().len() as u64 }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let g = self.buf.read();
        let off = file_offset as usize;
        if off >= g.len() || dst.is_empty() { return Ok(0); }
        let take = (g.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&g[off..off + take]);
        Ok(take)
    }
}

pub struct StreamingApfsPageSource {
    pub(super) cache_id: u64,
    pub(super) vol: Arc<IrqRwLock<ApfsStreamingVolume>>,
    pub(super) oid: u64,
    size_bytes: u64,
}

impl StreamingApfsPageSource {
    pub fn new(vol: Arc<IrqRwLock<ApfsStreamingVolume>>, oid: u64, size_bytes: u64) -> Arc<Self> {
        Arc::new(Self { cache_id: alloc_file_page_cache_id(), vol, oid, size_bytes })
    }
    pub const fn oid(&self) -> u64 { self.oid }
}

impl FilePageSource for StreamingApfsPageSource {
    fn cache_id(&self) -> u64 { self.cache_id }
    fn file_len(&self) -> u64 { self.size_bytes }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.vol.write().stream_read_oid_range(self.oid, file_offset as usize, dst).map_err(|_| KernReturn::Failure)
    }
}

pub struct NativeApfsPageSource {
    pub(super) cache_id: u64,
    pub(super) vol: Arc<super::apfs_root_mount::SharedNativeApfsVol>,
    pub(super) oid: u64,
    size_bytes: u64,
    immutable_root: bool,
    last_window: IrqRwLock<Option<(u64, u64, Arc<[u8]>)>>,
    /// Lazily snapshotted extent table for immutable uncompressed System files (`dyld_shared_cache`,
    /// `Assets.car`, frameworks): `None` = unprobed, `Some(None)` = compressed, `Some(Some(ext))` = lock-free!
    direct_extents: IrqRwLock<Option<Option<rxnu_apfs::DirectImmutableExtents>>>,
}

impl NativeApfsPageSource {
    pub fn new(vol: Arc<IrqRwLock<NativeApfsVolume>>, oid: u64, size_bytes: u64) -> Arc<Self> {
        Self::new_shared(
            super::apfs_root_mount::SharedNativeApfsVol::from_rw_arc(vol),
            oid,
            size_bytes,
        )
    }

    pub fn new_shared(
        vol: Arc<super::apfs_root_mount::SharedNativeApfsVol>,
        oid: u64,
        size_bytes: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache_id: alloc_file_page_cache_id(),
            vol,
            oid,
            size_bytes,
            immutable_root: false,
            last_window: IrqRwLock::new(None),
            direct_extents: IrqRwLock::new(None),
        })
    }

    pub fn new_with_cache_id(
        vol: Arc<IrqRwLock<NativeApfsVolume>>,
        oid: u64,
        size_bytes: u64,
        cache_id: u64,
    ) -> Arc<Self> {
        Self::new_shared_with_cache_id(
            super::apfs_root_mount::SharedNativeApfsVol::from_rw_arc(vol),
            oid,
            size_bytes,
            cache_id,
        )
    }

    pub fn new_shared_with_cache_id(
        vol: Arc<super::apfs_root_mount::SharedNativeApfsVol>,
        oid: u64,
        size_bytes: u64,
        cache_id: u64,
    ) -> Arc<Self> {
        Arc::new(Self {
            cache_id,
            vol,
            oid,
            size_bytes,
            immutable_root: true,
            last_window: IrqRwLock::new(None),
            direct_extents: IrqRwLock::new(None),
        })
    }

    pub const fn oid(&self) -> u64 { self.oid }
}

impl FilePageSource for NativeApfsPageSource {
    fn cache_id(&self) -> u64 { self.cache_id }
    fn file_len(&self) -> u64 { self.size_bytes }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() || file_offset >= self.size_bytes {
            return Ok(0);
        }
        if self.immutable_root {
            // Fast path 1: immutable uncompressed file direct extent read — ZERO `self.vol.lock()`!
            let probed = self.direct_extents.read().clone();
            match probed {
                Some(Some(ext)) => {
                    return ext
                        .read_range(file_offset, dst)
                        .map_err(|_| KernReturn::Failure);
                }
                None => {
                    let snap = self
                        .vol
                        .with_shared(|vg| vg.snapshot_immutable_uncompressed_extents_shared(self.oid))
                        .map_err(|_| KernReturn::Failure)?;
                    *self.direct_extents.write() = Some(snap.clone());
                    if let Some(ext) = snap {
                        return ext
                            .read_range(file_offset, dst)
                            .map_err(|_| KernReturn::Failure);
                    }
                }
                Some(None) => {}
            }

            // Fast path 2: immutable compressed file cached window hit with zero vol.lock().
            let want = dst.len().min((self.size_bytes - file_offset) as usize);
            if let Some((_xid, win_base, win_bytes)) = self.last_window.read().clone() {
                if file_offset >= win_base {
                    let rel = (file_offset - win_base) as usize;
                    if rel < win_bytes.len() && win_bytes.len() - rel >= want {
                        dst[..want].copy_from_slice(&win_bytes[rel..rel + want]);
                        return Ok(want);
                    }
                }
            }
        }
        // Data & System volumes share two-phase lock-free decmpfs decompression.
        // Mutable Data volume validates cached window & commit against `vg.xid()`.
        let want = dst.len().min((self.size_bytes - file_offset) as usize);
        let (cur_xid, prep) = {
            let mut vg = self.vol.lock();
            let xid = vg.xid();
            if !self.immutable_root {
                let mut invalidate = false;
                if let Some((win_xid, win_base, win_bytes)) = self.last_window.read().clone() {
                    if win_xid == xid && file_offset >= win_base {
                        let rel = (file_offset - win_base) as usize;
                        if rel < win_bytes.len() && win_bytes.len() - rel >= want {
                            dst[..want].copy_from_slice(&win_bytes[rel..rel + want]);
                            return Ok(want);
                        }
                    } else if win_xid != xid {
                        invalidate = true;
                    }
                }
                if invalidate {
                    *self.last_window.write() = None;
                }
            }
            match vg.prepare_compressed_window_by_oid(self.oid, file_offset).map_err(|_| KernReturn::Failure)? {
                rxnu_apfs::PreparedCompressedWindow::Uncompressed => {
                    return vg.read_file_range_by_oid(self.oid, file_offset, dst).map_err(|_| KernReturn::Failure);
                }
                other => (xid, other),
            }
        };
        // Phase 2 (100% LOCK-FREE PARALLEL across all CPUs): run zlib/lzvn/lzfse decompression!
        let Some(decoded) = rxnu_apfs::decode_prepared_window(prep).map_err(|_| KernReturn::Failure)? else {
            return self.vol.lock().read_file_range_by_oid(self.oid, file_offset, dst).map_err(|_| KernReturn::Failure);
        };
        if decoded.freshly_decoded {
            let mut vg = self.vol.lock();
            if self.immutable_root || vg.xid() == cur_xid {
                vg.commit_decoded_window(&decoded);
            }
        }
        let (win_base, win_bytes) = (decoded.win_base, decoded.win_bytes);
        if win_bytes.is_empty() || file_offset < win_base {
            return Ok(0);
        }
        let rel = (file_offset - win_base) as usize;
        if rel >= win_bytes.len() {
            return Ok(0);
        }
        let avail = win_bytes.len() - rel;
        if avail >= want {
            dst[..want].copy_from_slice(&win_bytes[rel..rel + want]);
            *self.last_window.write() = Some((cur_xid, win_base, win_bytes));
            return Ok(want);
        }
        dst[..avail].copy_from_slice(&win_bytes[rel..rel + avail]);
        *self.last_window.write() = Some((cur_xid, win_base, win_bytes));
        let tail = self.read_at(file_offset + avail as u64, &mut dst[avail..want])?;
        Ok(avail + tail)
    }
}

#[derive(Clone)]
pub enum VfsEntry {
    RegularFile { path: String, buf: Arc<SyncedFileBuf>, cache_id: Arc<AtomicU64>, mode: u16 },
    StreamingApfsFile { path: String, source: Arc<dyn FilePageSource>, mode: u16 },
    Symlink { path: String, target: String },
    Directory(String),
    CharConsole,
    VtConsole(Arc<PtyPair>),
    CharNull,
    CharZero,
    CharRandom,
    PtmxMux,
    Kqueue(Arc<KqueueInstance>),
    PipeRead(Arc<PipeBuffer>),
    PipeWrite(Arc<PipeBuffer>),
    PtyMaster(Arc<PtyPair>),
    PtySlave(Arc<PtyPair>),
    Socket(u32),
    HidDevice(Arc<HidEventQueue>),
    PosixShm(Arc<PosixShmObject>),
    OsLog { stream: bool },
    DiskDevice(Arc<super::disk_dev::VirtualDiskDevice>),
    FsEventsControl,
    FsEventsClone(Arc<super::fsevents::FsEventsWatcher>),
    AudioDsp, DisplayControl, PacketFilter,
    NecpHandle(u64), SkywalkCtl(u64), SkywalkChannel(u64),
    Vsock(u32), VsockDev, VirtioConsole, VirtioBalloon,
    EndpointSec, EventlinkDev, VirtioScsi, VirtioCrypto,
    WatchdogDev, PvPanicDev, IvshmemDev, SdhciMmcDev,
    PciEduDev, PciOhciDev, IoSurfaceDev, BpfDev(u8),
    PciEhciDev, CorpseDev, DlilDev, PciVmxnet3Dev,
    HypervisorHvDev, NstatDev, PciRtl8139Dev, DriverKitDextDev,
    IpsecDev, SmcDev, PciTulipDev, ContentFilterDev,
    IohidDev, PfRouteDev, KperfDev, PciEhci2Dev,
    TrustCacheDev, MachBootDev, DummynetDev, IoAccelDev,
    PciMegasasDev, TccDev, MachReplyDev, PktapDev,
    VmCompDev, PciLsi53cDev, LaunchConsDev, MachLabelDev,
    L4sKevDev, VmReclaimDev, PciRockerDev, RunningBoardDev,
    MachNotifyDev, Clat46Dev, IoReportDev, PciPvscsiDev,
    SbxExtDev, MachPortSetDev, NetAgentDev, VmLedgerDev,
    PciCxlDev, KrngGuardDev, MachWgDev, QuicPaceDev,
    DarkWakeDev, PciVmemDev, CredGuardDev, MachVoucherDev,
    MptcpSchedDev, ClpcDev, PciVpmemDev, ZoneGuardDev,
    MachSyncLinkDev, TcpRackDev, IoMemPoolDev, PciFxpDev,
    ThStatePacDev, MachKnoteDev, BbrPaceDev, IoCommandGateDev,
    PciMptsasDev, VmMapSealDev, MachKmsgSigDev, TcpAoDev,
    IoMemMapDev, PciEm82545Dev, KtrrSealDev, MachQlimDev,
    TcpTfoDev, IoDmaSgDev, PciVirtio9pDev, TxmGuardDev,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsStatInfo {
    pub mode: u16,
    pub ino: u64,
    pub size: u64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

pub fn normalize_vfs_path(path: &str) -> BsdResult<String> {
    if path.is_empty() || !path.starts_with('/') { return Err(Errno::Einval); }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        } else if seg == ".." {
            let _ = parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() { return Ok(String::from("/")); }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

pub fn resolve_cwd_path(cwd: &str, path: &str) -> BsdResult<String> {
    if path.is_empty() { return Err(Errno::Enoent); }
    if path.starts_with('/') {
        normalize_vfs_path(path)
    } else if cwd == "/" {
        normalize_vfs_path(&format!("/{}", path))
    } else {
        normalize_vfs_path(&format!("{}/{}", cwd, path))
    }
}

pub(super) fn fnv1a_ino(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[derive(Clone, Copy)]
pub(crate) struct ProcThreadTelemetryEntry {
    pub tid: u64,
    pub name: [u8; 64],
    pub has_explicit_name: bool,
    pub user_time_ns: u64,
    pub system_time_ns: u64,
    pub qos_tier: u8,
    pub base_priority: i32,
    pub cur_priority: i32,
    pub max_priority: i32,
    pub cpu_usage: i32,
    pub run_state: i32,
    pub flags: i32,
    pub sleep_time: i32,
}

impl ProcThreadTelemetryEntry {
    pub(crate) const fn new_default(tid: u64, seq_offset: u64) -> Self {
        Self {
            tid,
            name: [0u8; 64],
            has_explicit_name: false,
            user_time_ns: 1_250_000 + seq_offset * 350_000,
            system_time_ns: 450_000 + seq_offset * 125_000,
            qos_tier: 0,
            base_priority: 31,
            cur_priority: 31,
            max_priority: 63,
            cpu_usage: 12,
            run_state: 1,
            flags: 0,
            sleep_time: 0,
        }
    }
}

#[derive(Clone)]
pub(crate) struct ProcExitReasonEntry {
    pub namespace: u32,
    pub code: u64,
    pub flags: u64,
    pub reason_buf_size: u32,
    pub reason_text: String,
}

const VFS_PROC_MAP_SHARDS: usize = 16;

type ProcThreadInnerMap = BTreeMap<usize, BTreeMap<u64, ProcThreadTelemetryEntry>>;

#[repr(align(64))]
struct ProcThreadShard(IrqRwLock<ProcThreadInnerMap>);

impl ProcThreadShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

pub(in crate::vfs) struct ShardedProcThreadMap([ProcThreadShard; VFS_PROC_MAP_SHARDS]);

impl ShardedProcThreadMap {
    const fn new() -> Self {
        Self([const { ProcThreadShard::new() }; VFS_PROC_MAP_SHARDS])
    }

    #[inline]
    pub(in crate::vfs) fn read_for_key(
        &self,
        key: usize,
    ) -> rxnu_hal::sync::IrqRwReadGuard<'_, ProcThreadInnerMap> {
        self.0[udata_shard_idx(key)].0.read()
    }

    #[inline]
    pub(in crate::vfs) fn write_for_key(
        &self,
        key: usize,
    ) -> rxnu_hal::sync::IrqRwWriteGuard<'_, ProcThreadInnerMap> {
        self.0[udata_shard_idx(key)].0.write()
    }
}

pub(in crate::vfs) static PROC_THREAD_MAP: ShardedProcThreadMap = ShardedProcThreadMap::new();

#[repr(align(64))]
struct ProcExitReasonShard(IrqRwLock<BTreeMap<(usize, u32), ProcExitReasonEntry>>);

impl ProcExitReasonShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[repr(align(64))]
struct ProcUdataShard(IrqRwLock<BTreeMap<usize, u64>>);

impl ProcUdataShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
const fn vfs_proc_splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

#[inline]
const fn exit_reason_shard_idx(vfs_addr: usize, pid: u32) -> usize {
    let key = (vfs_addr as u64) ^ ((pid as u64).rotate_left(32));
    (vfs_proc_splitmix64(key) as usize) & (VFS_PROC_MAP_SHARDS - 1)
}

#[inline]
const fn udata_shard_idx(key: usize) -> usize {
    (vfs_proc_splitmix64(key as u64) as usize) & (VFS_PROC_MAP_SHARDS - 1)
}

static PROC_EXIT_REASON_MAP: [ProcExitReasonShard; VFS_PROC_MAP_SHARDS] = [
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
    ProcExitReasonShard::new(),
];
static PROC_UDATA_MAP: [ProcUdataShard; VFS_PROC_MAP_SHARDS] = [
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
    ProcUdataShard::new(),
];
static NEXT_PROC_INSTANCE_ID: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(1);

pub(crate) fn alloc_proc_instance_id() -> usize {
    NEXT_PROC_INSTANCE_ID.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn purge_proc_instance_maps(key: usize) {
    if PROC_THREAD_MAP.read_for_key(key).contains_key(&key) {
        PROC_THREAD_MAP.write_for_key(key).remove(&key);
    }
    let udata_shard = &PROC_UDATA_MAP[udata_shard_idx(key)].0;
    if udata_shard.read().contains_key(&key) {
        udata_shard.write().remove(&key);
    }
}

pub(crate) fn store_proc_exit_reason(vfs_addr: usize, pid: u32, entry: ProcExitReasonEntry) {
    let idx = exit_reason_shard_idx(vfs_addr, pid);
    PROC_EXIT_REASON_MAP[idx].0.write().insert((vfs_addr, pid), entry);
}

pub(crate) fn load_proc_exit_reason(vfs_addr: usize, pid: u32) -> Option<ProcExitReasonEntry> {
    let idx = exit_reason_shard_idx(vfs_addr, pid);
    PROC_EXIT_REASON_MAP[idx].0.read().get(&(vfs_addr, pid)).cloned()
}

pub struct RegisteredProcMeta {
    pub instance_id: usize,
    pub ppid: AtomicU32,
    pub dirty_state: AtomicU32,
    pub pgid: Arc<AtomicU32>,
    pub sid: Arc<AtomicU32>,
    pub code_sig: Arc<crate::proc::ProcRwField<crate::codesign::MachOCodeSignature>>,
    pub uid: Arc<AtomicU32>,
    pub gid: Arc<AtomicU32>,
    pub comm: Arc<crate::proc::ProcRwField<String>>,
    pub exec_path: Arc<crate::proc::ProcRwField<String>>,
    pub argv: Arc<crate::proc::ProcRwField<Vec<String>>>,
    pub start_sec: i64,
    pub start_usec: i32,
    pub sigs: Weak<crate::proc::ProcRwField<SignalTable>>,
    pub task: Weak<rxnu_mach::vm::MachTaskContext>,
    pub fds: Weak<crate::proc::ProcRwField<FdTable>>,
    pub cwd: Weak<crate::proc::ProcRwField<String>>,
}

impl RegisteredProcMeta {
    #[inline]
    pub fn proc_instance_key(&self) -> usize {
        self.instance_id
    }

    #[inline]
    pub fn load_udata_token(&self) -> u64 {
        let key = self.proc_instance_key();
        PROC_UDATA_MAP[udata_shard_idx(key)]
            .0
            .read()
            .get(&key)
            .copied()
            .unwrap_or(0)
    }

    #[inline]
    pub fn store_udata_token(&self, token: u64) {
        let key = self.proc_instance_key();
        PROC_UDATA_MAP[udata_shard_idx(key)]
            .0
            .write()
            .insert(key, token);
    }

    pub fn register_thread_telemetry(&self, pid: u32, tid: u64) {
        let main_tid = ((pid as u64) << 16) | 1;
        let key = self.proc_instance_key();
        let mut g = PROC_THREAD_MAP.write_for_key(key);
        let map = g.entry(key).or_default();
        map.entry(main_tid)
            .or_insert_with(|| ProcThreadTelemetryEntry::new_default(main_tid, 0));
        if tid != 0 && tid != main_tid {
            let idx = (map.len() as u64).min(64);
            map.entry(tid)
                .or_insert_with(|| ProcThreadTelemetryEntry::new_default(tid, idx));
        }
    }

    pub fn unregister_thread_telemetry(&self, pid: u32, tid: u64) {
        let main_tid = ((pid as u64) << 16) | 1;
        if tid != main_tid {
            let key = self.proc_instance_key();
            let mut g = PROC_THREAD_MAP.write_for_key(key);
            if let Some(map) = g.get_mut(&key) {
                map.remove(&tid);
            }
        }
    }

    pub fn clone_snapshot(&self) -> Self {
        Self {
            instance_id: self.instance_id,
            ppid: AtomicU32::new(self.ppid.load(Ordering::Acquire)),
            dirty_state: AtomicU32::new(self.dirty_state.load(Ordering::Acquire)),
            pgid: Arc::clone(&self.pgid),
            sid: Arc::clone(&self.sid),
            code_sig: Arc::clone(&self.code_sig),
            uid: Arc::clone(&self.uid),
            gid: Arc::clone(&self.gid),
            comm: Arc::clone(&self.comm),
            exec_path: Arc::clone(&self.exec_path),
            argv: Arc::clone(&self.argv),
            start_sec: self.start_sec,
            start_usec: self.start_usec,
            sigs: Weak::clone(&self.sigs),
            task: Weak::clone(&self.task),
            fds: Weak::clone(&self.fds),
            cwd: Weak::clone(&self.cwd),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitedChildInfo {
    pub pid: u32,
    pub ppid: u32,
    pub pgid: u32,
    pub uid: u32,
    pub wstatus: i32,
}
