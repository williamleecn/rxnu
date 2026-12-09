//! Modular capability-safe VFS (`RamFs` + `UnifiedBufferCache` + Streaming `rxnu-apfs` Overlay +
//! POSIX Symbolic Links (`<= 16` hops) + `FilePageSource` + `KqueueInstance` + `PipeBuffer` + `PtyPair`)
//! and per-process `FdTable`.

use crate::errno::{BsdResult, Errno};
use crate::ipc_tty::{PipeBuffer, PtyPair, TIOCGWINSZ};
use crate::kqueue::KqueueInstance;
use crate::shared_region::SharedRegionState;
use crate::signal::SignalTable;
use crate::ubc::UnifiedBufferCache;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use drv_hid_input::HidEventQueue;
use rxnu_apfs::{ApfsCatalogEntry, ApfsStreamingVolume, ApfsVolume};
use rxnu_hal::kprint;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::{
    alloc_file_page_cache_id, invalidate_global_page_cache_file, FilePageSource, TaskVmSpace,
};
use rxnu_mach::KernReturn;
use rxnu_net::NetStack;

pub const O_RDONLY: i32 = 0x0000;
pub const O_WRONLY: i32 = 0x0001;
pub const O_RDWR: i32 = 0x0002;
pub const O_NONBLOCK: i32 = 0x0004;
pub const O_APPEND: i32 = 0x0008;
pub const O_NOFOLLOW: i32 = 0x0100;
pub const O_CREAT: i32 = 0x0200;
pub const O_TRUNC: i32 = 0x0400;
pub const O_SYMLINK: i32 = 0x0020_0000;

pub const SEEK_SET: i32 = 0;
pub const SEEK_CUR: i32 = 1;
pub const SEEK_END: i32 = 2;

pub const MAX_SYMLINK_HOPS: usize = 16;

/// `FilePageSource` backed by an in-memory `RamFs` regular file buffer, rotating `cache_id`
/// and invalidating `GLOBAL_FILE_PAGE_CACHE` whenever the file is mutated.
pub struct RamFsPageSource {
    cache_id: Arc<AtomicU64>,
    buf: Arc<IrqSpinLock<Vec<u8>>>,
}

impl FilePageSource for RamFsPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id.load(Ordering::Acquire)
    }

    fn file_len(&self) -> u64 {
        self.buf.lock().len() as u64
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let g = self.buf.lock();
        let off = file_offset as usize;
        if off >= g.len() || dst.is_empty() {
            return Ok(0);
        }
        let take = (g.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&g[off..off + take]);
        Ok(take)
    }
}

/// Zero-copy `FilePageSource` backed by a read-only `ApfsStreamingVolume` inode (`oid`),
/// streaming 4 KiB chunks directly from SATA/NVMe into `GLOBAL_FILE_PAGE_CACHE` on `#PF`!
pub struct StreamingApfsPageSource {
    cache_id: u64,
    vol: Arc<IrqSpinLock<ApfsStreamingVolume>>,
    oid: u64,
    size_bytes: u64,
}

impl StreamingApfsPageSource {
    pub fn new(vol: Arc<IrqSpinLock<ApfsStreamingVolume>>, oid: u64, size_bytes: u64) -> Arc<Self> {
        Arc::new(Self {
            cache_id: alloc_file_page_cache_id(),
            vol,
            oid,
            size_bytes,
        })
    }

    pub const fn oid(&self) -> u64 {
        self.oid
    }
}

impl FilePageSource for StreamingApfsPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        self.size_bytes
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.vol
            .lock()
            .stream_read_oid_range(self.oid, file_offset as usize, dst)
            .map_err(|_| KernReturn::Failure)
    }
}

#[derive(Clone)]
pub enum VfsEntry {
    RegularFile {
        path: String,
        buf: Arc<IrqSpinLock<Vec<u8>>>,
        cache_id: Arc<AtomicU64>,
        mode: u16,
    },
    StreamingApfsFile {
        path: String,
        source: Arc<StreamingApfsPageSource>,
        mode: u16,
    },
    Symlink {
        path: String,
        target: String,
    },
    Directory(String),
    CharConsole,
    CharNull,
    CharZero,
    CharRandom,
    Kqueue(Arc<KqueueInstance>),
    PipeRead(Arc<PipeBuffer>),
    PipeWrite(Arc<PipeBuffer>),
    PtyMaster(Arc<PtyPair>),
    PtySlave(Arc<PtyPair>),
    Socket(u32),
    HidDevice(Arc<HidEventQueue>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VfsStatInfo {
    pub mode: u16,
    pub ino: u64,
    pub size: u64,
}

pub fn normalize_vfs_path(path: &str) -> BsdResult<String> {
    if path.is_empty() || !path.starts_with('/') {
        return Err(Errno::Einval);
    }
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            let _ = parts.pop();
        } else {
            parts.push(seg);
        }
    }
    if parts.is_empty() {
        return Ok(String::from("/"));
    }
    let mut out = String::new();
    for seg in parts {
        out.push('/');
        out.push_str(seg);
    }
    Ok(out)
}

pub fn resolve_cwd_path(cwd: &str, path: &str) -> BsdResult<String> {
    if path.is_empty() {
        return Err(Errno::Enoent);
    }
    if path.starts_with('/') {
        normalize_vfs_path(path)
    } else if cwd == "/" {
        normalize_vfs_path(&format!("/{}", path))
    } else {
        normalize_vfs_path(&format!("{}/{}", cwd, path))
    }
}

fn fnv1a_ino(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in s.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub struct RegisteredProcMeta {
    pub ppid: u32,
    pub pgid: Arc<AtomicU32>,
    pub uid: Arc<AtomicU32>,
    pub gid: Arc<AtomicU32>,
    pub comm: Arc<IrqSpinLock<String>>,
    pub exec_path: Arc<IrqSpinLock<String>>,
    pub argv: Arc<IrqSpinLock<Vec<String>>>,
    pub start_sec: i64,
    pub start_usec: i32,
    pub sigs: Weak<IrqSpinLock<SignalTable>>,
}

pub struct RamFs {
    files: IrqSpinLock<BTreeMap<String, VfsEntry>>,
    console_capture: IrqSpinLock<Vec<u8>>,
    echo_to_serial: bool,
    interactive_serial_in: AtomicBool,
    rng_state: AtomicU64,
    pub ubc: UnifiedBufferCache,
    pub shared_region_state: IrqSpinLock<SharedRegionState>,
    pub shared_region_vm: IrqSpinLock<TaskVmSpace>,
    pub default_pty: Arc<PtyPair>,
    pub default_hid: Arc<HidEventQueue>,
    pub net_stack: Arc<NetStack>,
    next_proc_slot: AtomicU64,
    next_spawn_pid: AtomicU32,
    exited_children: IrqSpinLock<BTreeMap<u32, i32>>,
    proc_signals: IrqSpinLock<BTreeMap<u32, RegisteredProcMeta>>,
}

impl RamFs {
    pub fn new(echo_to_serial: bool) -> Arc<Self> {
        let pty = PtyPair::new();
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
        init.insert(String::from("/dev/null"), VfsEntry::CharNull);
        init.insert(String::from("/dev/zero"), VfsEntry::CharZero);
        init.insert(String::from("/dev/urandom"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/random"), VfsEntry::CharRandom);
        init.insert(String::from("/dev/ptmx"), VfsEntry::PtyMaster(Arc::clone(&pty)));
        init.insert(
            String::from("/dev/ttys000"),
            VfsEntry::PtySlave(Arc::clone(&pty)),
        );
        init.insert(
            String::from("/dev/hid0"),
            VfsEntry::HidDevice(Arc::clone(&hid)),
        );
        Arc::new(Self {
            files: IrqSpinLock::new(init),
            console_capture: IrqSpinLock::new(Vec::new()),
            echo_to_serial,
            interactive_serial_in: AtomicBool::new(false),
            rng_state: AtomicU64::new(0x6A09_E667_F3BC_C908),
            ubc: UnifiedBufferCache::new(),
            shared_region_state: IrqSpinLock::new(SharedRegionState::default()),
            shared_region_vm: IrqSpinLock::new(TaskVmSpace::with_slot(false, 60)),
            default_pty: pty,
            default_hid: hid,
            net_stack,
            next_proc_slot: AtomicU64::new(0),
            next_spawn_pid: AtomicU32::new(2),
            exited_children: IrqSpinLock::new(BTreeMap::new()),
            proc_signals: IrqSpinLock::new(BTreeMap::new()),
        })
    }

    pub fn fill_random_bytes(&self, dst: &mut [u8]) {
        let mut pos = 0usize;
        while pos < dst.len() {
            let prev = self
                .rng_state
                .fetch_add(monotonic_ns() ^ 0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
            let mut z = prev.wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            let take = (dst.len() - pos).min(8);
            dst[pos..pos + take].copy_from_slice(&bytes[..take]);
            pos += take;
        }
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
        comm: Arc<IrqSpinLock<String>>,
        exec_path: Arc<IrqSpinLock<String>>,
        argv: Arc<IrqSpinLock<Vec<String>>>,
        sigs: &Arc<IrqSpinLock<SignalTable>>,
    ) {
        let (start_sec, start_usec) = rxnu_hal::time::wall_clock_unix_us();
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        g.insert(
            pid,
            RegisteredProcMeta {
                ppid,
                pgid,
                uid,
                gid,
                comm,
                exec_path,
                argv,
                start_sec,
                start_usec,
                sigs: Arc::downgrade(sigs),
            },
        );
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

    /// Encodes standard Darwin `x86_64` **648-byte (`0x288`) `struct kinfo_proc`** entries for `/bin/ps`
    /// (`sysctl [CTL_KERN=1, KERN_PROC=14, what, flag]`).
    pub fn encode_darwin_kinfo_procs(&self, what: i32, flag: i32) -> Vec<u8> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        let fg_pgid = self.default_pty.foreground_pgid() as i32;
        let mut out = Vec::with_capacity(g.len() * 648);

        for (&pid, m) in g.iter() {
            let uid = m.uid.load(Ordering::Acquire);
            let gid = m.gid.load(Ordering::Acquire);
            let pgid = m.pgid.load(Ordering::Acquire);
            let keep = match what {
                1 => pid == (flag as u32),        // KERN_PROC_PID
                2 => pgid == (flag as u32),       // KERN_PROC_PGRP
                5 | 6 => uid == (flag as u32),    // KERN_PROC_UID / RUID
                _ => true,                        // KERN_PROC_ALL (0) / KERN_PROC_TTY (4)
            };
            if !keep {
                continue;
            }
            let mut kp = [0u8; 648];
            // +0x000: kp_proc.p_un.__p_starttime (timeval: i64 tv_sec, i32 tv_usec)
            kp[0..8].copy_from_slice(&m.start_sec.to_le_bytes());
            kp[8..12].copy_from_slice(&m.start_usec.to_le_bytes());
            // +0x020: kp_proc.p_flag = P_LP64 (0x4) | P_CONTROLT (0x2)
            kp[0x20..0x24].copy_from_slice(&0x0000_0006u32.to_le_bytes());
            // +0x024: kp_proc.p_stat = SRUN (2)
            kp[0x24] = 2;
            // +0x028: kp_proc.p_pid
            kp[0x28..0x2c].copy_from_slice(&(pid as i32).to_le_bytes());
            // +0x0f3: kp_proc.p_comm (MAXCOMLEN+1 = 17 bytes, basename)
            let raw_comm = m.comm.lock().clone();
            let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
            let cb = short.as_bytes();
            let clen = cb.len().min(16);
            kp[0xf3..0xf3 + clen].copy_from_slice(&cb[..clen]);
            // +0x188: kp_eproc.e_pcred.p_ruid / p_svuid / p_rgid / p_svgid
            kp[0x188..0x18c].copy_from_slice(&uid.to_le_bytes());
            kp[0x18c..0x190].copy_from_slice(&uid.to_le_bytes());
            // +0x190: kp_eproc.e_ucred.cr_uid, +0x194: cr_ngroups = 1, +0x198: cr_groups[0] = gid
            kp[0x190..0x194].copy_from_slice(&uid.to_le_bytes());
            kp[0x194..0x196].copy_from_slice(&1i16.to_le_bytes());
            kp[0x198..0x19c].copy_from_slice(&gid.to_le_bytes());
            // +0x230: e_ppid, +0x234: e_pgid, +0x238: e_jobc, +0x23c: e_tdev (0 = /dev/console), +0x240: e_tpgid
            kp[0x230..0x234].copy_from_slice(&(m.ppid as i32).to_le_bytes());
            kp[0x234..0x238].copy_from_slice(&(pgid as i32).to_le_bytes());
            kp[0x238..0x23a].copy_from_slice(&1i16.to_le_bytes());
            kp[0x23c..0x240].copy_from_slice(&0i32.to_le_bytes());
            let tpg = if fg_pgid > 0 { fg_pgid } else { pgid as i32 };
            kp[0x240..0x244].copy_from_slice(&tpg.to_le_bytes());
            out.extend_from_slice(&kp);
        }
        out
    }

    /// Encodes Darwin `KERN_PROCARGS2` (`sysctl [1, 38, pid]`): `[argc: i32, exec_path\0, align, argv...\0, 0]`.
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

    /// Implements BSD `#336 proc_info(callnum, pid, flavor, arg, buffer, buffersize)`.
    pub fn query_proc_info(
        &self,
        callnum: i32,
        pid: i32,
        flavor: i32,
        buffersize: usize,
    ) -> BsdResult<(Vec<u8>, i64)> {
        let mut g = self.proc_signals.lock();
        g.retain(|_, m| m.sigs.strong_count() > 0);
        match callnum {
            1 => {
                // PROC_INFO_CALL_LISTPIDS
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
                // PROC_INFO_CALL_PIDINFO
                let m = g.get(&(pid as u32)).ok_or(Errno::Esrch)?;
                let uid = m.uid.load(Ordering::Acquire);
                let gid = m.gid.load(Ordering::Acquire);
                let pgid = m.pgid.load(Ordering::Acquire);
                let raw_comm = m.comm.lock().clone();
                let short = raw_comm.rsplit('/').next().unwrap_or(&raw_comm);
                let ep = m.exec_path.lock().clone();

                let build_bsdinfo = || -> [u8; 136] {
                    let mut b = [0u8; 136];
                    b[0..4].copy_from_slice(&0x06u32.to_le_bytes()); // pbi_flags: 64-bit + ctty
                    b[4..8].copy_from_slice(&2u32.to_le_bytes());    // pbi_status = SRUN
                    b[12..16].copy_from_slice(&(pid as u32).to_le_bytes());
                    b[16..20].copy_from_slice(&m.ppid.to_le_bytes());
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
                    b[100..104].copy_from_slice(&pgid.to_le_bytes());
                    b[104..108].copy_from_slice(&1u32.to_le_bytes());
                    b[108..112].copy_from_slice(&0u32.to_le_bytes()); // e_tdev = 0 (/dev/console)
                    b[112..116].copy_from_slice(&pgid.to_le_bytes());
                    b[120..128].copy_from_slice(&(m.start_sec as u64).to_le_bytes());
                    b[128..136].copy_from_slice(&(m.start_usec as u64).to_le_bytes());
                    b
                };

                let build_taskinfo = || -> [u8; 96] {
                    let mut t = [0u8; 96];
                    t[0..8].copy_from_slice(&(16u64 * 1024 * 1024).to_le_bytes()); // virtual_size
                    t[8..16].copy_from_slice(&(2u64 * 1024 * 1024).to_le_bytes()); // resident_size
                    t[16..24].copy_from_slice(&1_000_000u64.to_le_bytes()); // total_user ns
                    t[24..32].copy_from_slice(&500_000u64.to_le_bytes());   // total_system ns
                    t[48..52].copy_from_slice(&1i32.to_le_bytes());         // policy
                    t[84..88].copy_from_slice(&1i32.to_le_bytes());         // pti_threadnum
                    t[88..92].copy_from_slice(&1i32.to_le_bytes());         // pti_numrunning
                    t[92..96].copy_from_slice(&31i32.to_le_bytes());        // pti_priority
                    t
                };

                match flavor {
                    3 => {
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
                        // PROC_PIDPATHINFO
                        let path_s = if ep.is_empty() { raw_comm.as_str() } else { ep.as_str() };
                        let pb = path_s.as_bytes();
                        let copy_len = pb.len().min(buffersize.saturating_sub(1));
                        let mut buf = vec![0u8; copy_len + 1];
                        buf[..copy_len].copy_from_slice(&pb[..copy_len]);
                        Ok((buf, copy_len as i64))
                    }
                    13 => {
                        // PROC_PIDSHORTBSDINFO (64B)
                        let mut sb = [0u8; 64];
                        sb[0..4].copy_from_slice(&(pid as u32).to_le_bytes());
                        sb[4..8].copy_from_slice(&m.ppid.to_le_bytes());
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
        let g = self.proc_signals.lock();
        let Some(m) = g.get(&target_pid) else {
            return Err(Errno::Esrch);
        };
        let Some(sigs) = m.sigs.upgrade() else {
            return Err(Errno::Esrch);
        };
        if signo == 0 {
            return Ok(());
        }
        let res = sigs.lock().post_signal(signo);
        res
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

    pub fn signal_process_group(&self, target_pgid: u32, signo: u32) -> BsdResult<usize> {
        let g = self.proc_signals.lock();
        let mut delivered = 0usize;
        for m in g.values() {
            if m.pgid.load(Ordering::Acquire) == target_pgid {
                if let Some(sigs) = m.sigs.upgrade() {
                    if signo != 0 {
                        sigs.lock().post_signal(signo)?;
                    }
                    delivered += 1;
                }
            }
        }
        if delivered == 0 {
            Err(Errno::Esrch)
        } else {
            Ok(delivered)
        }
    }

    pub fn record_child_exit(&self, pid: u32, exit_code: i32) {
        self.exited_children.lock().insert(pid, exit_code);
    }

    pub fn reap_child_exit(&self, pid: i32) -> Option<(u32, i32)> {
        let mut g = self.exited_children.lock();
        if pid > 0 {
            let p = pid as u32;
            g.remove(&p).map(|st| (p, st))
        } else {
            let first = g.keys().next().copied()?;
            g.remove(&first).map(|st| (first, st))
        }
    }

    pub fn mount_apfs_volume(
        &self,
        vol: &ApfsVolume,
        mount_as_root_overlay: bool,
    ) -> BsdResult<usize> {
        let exported = vol.export_all_files().map_err(|_| Errno::Eio)?;
        let clean_vol = vol.volume_name().replace(' ', "");
        let count = exported.len();
        for (rel_path, bytes) in exported {
            let vol_path = format!("/Volumes/{}{}", clean_vol, rel_path);
            self.insert_file(&vol_path, bytes.clone())?;
            if mount_as_root_overlay {
                self.insert_file(&rel_path, bytes)?;
            }
        }
        Ok(count)
    }

    /// Mounts a large `ApfsStreamingVolume` (such as the `204.2 MiB` macOS 15.2 Base System)
    /// into `/Volumes/<VolumeName>` (and optionally overlays `/`) with **zero** upfront file
    /// data blocks read into RAM!
    ///
    /// Returns `(regular_file_count, symlink_count, directory_count)`.
    pub fn mount_streaming_apfs_volume(
        &self,
        vol: Arc<IrqSpinLock<ApfsStreamingVolume>>,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        let (clean_vol, catalog) = {
            let vg = vol.lock();
            let cv = vg.volume_name().replace(' ', "");
            let cat = vg.export_catalog_entries().map_err(|_| Errno::Eio)?;
            (cv, cat)
        };

        let mut reg_cnt = 0usize;
        let mut sym_cnt = 0usize;
        let mut dir_cnt = 0usize;
        let mut g = self.files.lock();

        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    dir_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs(&mut g, &vp);
                    g.entry(vp.clone())
                        .or_insert_with(|| VfsEntry::Directory(vp));
                    if mount_as_root_overlay && path != "/dev" {
                        Self::ensure_parent_dirs(&mut g, &path);
                        // If `/tmp` was pre-seeded as an empty Directory, allow rootfs `/tmp -> private/tmp` symlink to replace it,
                        // or keep Directory if rootfs also has Directory.
                        g.entry(path.clone())
                            .or_insert_with(|| VfsEntry::Directory(path));
                    }
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    sym_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::Symlink {
                            path: vp,
                            target: target.clone(),
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs(&mut g, &path);
                        g.insert(path.clone(), VfsEntry::Symlink { path, target });
                    }
                }
                ApfsCatalogEntry::RegularFile {
                    path,
                    oid,
                    mode,
                    size_bytes,
                } => {
                    reg_cnt += 1;
                    let src = StreamingApfsPageSource::new(Arc::clone(&vol), oid, size_bytes);
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::StreamingApfsFile {
                            path: vp,
                            source: Arc::clone(&src),
                            mode,
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs(&mut g, &path);
                        g.insert(
                            path.clone(),
                            VfsEntry::StreamingApfsFile { path, source: src, mode },
                        );
                    }
                }
            }
        }
        Ok((reg_cnt, sym_cnt, dir_cnt))
    }

    fn ensure_parent_dirs(map: &mut BTreeMap<String, VfsEntry>, norm: &str) {
        let mut acc = String::new();
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        for seg in &parts[..parts.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            map.entry(acc.clone())
                .or_insert_with(|| VfsEntry::Directory(acc.clone()));
        }
    }

    /// Resolves `path` inside `map` traversing up to `MAX_SYMLINK_HOPS` (`16`) symbolic links.
    /// Non-leaf directory symlinks (e.g. `/etc -> private/etc` in `/etc/passwd`) are ALWAYS traversed;
    /// the final leaf component is traversed iff `follow_leaf == true`.
    fn resolve_in_map(
        map: &BTreeMap<String, VfsEntry>,
        path: &str,
        follow_leaf: bool,
    ) -> BsdResult<String> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let mut pending: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .rev()
            .map(String::from)
            .collect();
        let mut resolved: Vec<String> = Vec::new();
        let mut hops = 0usize;

        while let Some(seg) = pending.pop() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let _ = resolved.pop();
                continue;
            }

            let is_last = pending.is_empty();
            let mut cand = String::new();
            for r in &resolved {
                cand.push('/');
                cand.push_str(r);
            }
            cand.push('/');
            cand.push_str(&seg);

            if (!is_last || follow_leaf)
                && matches!(map.get(&cand), Some(VfsEntry::Symlink { .. }))
            {
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return Err(Errno::Eloop);
                }
                let Some(VfsEntry::Symlink { target, .. }) = map.get(&cand) else {
                    unreachable!()
                };
                if target.starts_with('/') {
                    resolved.clear();
                }
                for t_seg in target
                    .split('/')
                    .filter(|s| !s.is_empty() && *s != ".")
                    .rev()
                {
                    pending.push(String::from(t_seg));
                }
            } else {
                resolved.push(seg);
            }
        }

        if resolved.is_empty() {
            return Ok(String::from("/"));
        }
        let mut out = String::new();
        for r in resolved {
            out.push('/');
            out.push_str(&r);
        }
        Ok(out)
    }

    pub fn resolve_path_with_symlinks(&self, path: &str, follow_leaf: bool) -> BsdResult<String> {
        let g = self.files.lock();
        Self::resolve_in_map(&g, path, follow_leaf)
    }

    pub fn insert_symlink(&self, path: &str, target: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, false)?;
        Self::ensure_parent_dirs(&mut g, &norm);
        g.insert(
            norm.clone(),
            VfsEntry::Symlink {
                path: norm,
                target: String::from(target),
            },
        );
        Ok(())
    }

    pub fn insert_file(&self, path: &str, contents: Vec<u8>) -> BsdResult<()> {
        self.insert_file_with_mode(path, 0o100755, contents)
    }

    pub fn insert_file_with_mode(
        &self,
        path: &str,
        mode: u16,
        contents: Vec<u8>,
    ) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, true)?;
        if let Some(VfsEntry::RegularFile { cache_id, .. }) = g.get(&norm) {
            invalidate_global_page_cache_file(cache_id.load(Ordering::Acquire));
        }
        Self::ensure_parent_dirs(&mut g, &norm);
        g.insert(
            norm.clone(),
            VfsEntry::RegularFile {
                path: norm.clone(),
                buf: Arc::new(IrqSpinLock::new(contents)),
                cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                mode: 0o100000 | (mode & 0o7777),
            },
        );
        drop(g);
        self.ubc.invalidate_file(&norm);
        Ok(())
    }

    /// Promotes a read-only `StreamingApfsFile` into an in-memory mutable `RegularFile` on first write open (`copy-up`).
    pub fn copy_up_streaming_file_for_write(&self, resolved_path: &str) -> BsdResult<VfsEntry> {
        let src_opt = {
            let g = self.files.lock();
            match g.get(resolved_path) {
                Some(VfsEntry::StreamingApfsFile { source, mode, .. }) => {
                    Some((Arc::clone(source), *mode))
                }
                Some(other) => return Ok(other.clone()),
                None => None,
            }
        };
        let Some((source, mode)) = src_opt else {
            return Err(Errno::Enoent);
        };
        let len = source.file_len() as usize;
        let mut bytes = vec![0u8; len];
        if len > 0 {
            let _ = source
                .read_at(0, &mut bytes)
                .map_err(Errno::from_kern_return)?;
        }
        let mut g = self.files.lock();
        let entry = VfsEntry::RegularFile {
            path: String::from(resolved_path),
            buf: Arc::new(IrqSpinLock::new(bytes)),
            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
            mode,
        };
        g.insert(String::from(resolved_path), entry.clone());
        Ok(entry)
    }

    pub fn mkdir(&self, path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, false)?;
        if g.contains_key(&norm) {
            return Err(Errno::Eexist);
        }
        Self::ensure_parent_dirs(&mut g, &norm);
        g.insert(norm.clone(), VfsEntry::Directory(norm));
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, false)?;
        match g.get(&norm) {
            Some(VfsEntry::RegularFile { cache_id, .. }) => {
                let cid = cache_id.load(Ordering::Acquire);
                g.remove(&norm);
                drop(g);
                invalidate_global_page_cache_file(cid);
                self.ubc.invalidate_file(&norm);
                Ok(())
            }
            Some(VfsEntry::StreamingApfsFile { .. }) | Some(VfsEntry::Symlink { .. }) => {
                g.remove(&norm);
                drop(g);
                self.ubc.invalidate_file(&norm);
                Ok(())
            }
            Some(VfsEntry::Directory(_)) => Err(Errno::Eperm),
            Some(_) => Err(Errno::Eperm),
            None => Err(Errno::Enoent),
        }
    }

    pub fn rmdir(&self, path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, false)?;
        if norm == "/" {
            return Err(Errno::Eperm);
        }
        let prefix = format!("{}/", norm);
        if !matches!(g.get(&norm), Some(VfsEntry::Directory(_))) {
            return Err(Errno::Enoent);
        }
        if g.keys().any(|k| k.starts_with(&prefix)) {
            return Err(Errno::Einval);
        }
        g.remove(&norm);
        Ok(())
    }

    pub fn rename(&self, old_path: &str, new_path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let old_norm = Self::resolve_in_map(&g, old_path, false)?;
        let new_norm = Self::resolve_in_map(&g, new_path, false)?;
        if old_norm == new_norm {
            return Ok(());
        }
        let removed = g.remove(&old_norm).ok_or(Errno::Enoent)?;
        Self::ensure_parent_dirs(&mut g, &new_norm);
        let updated = match removed {
            VfsEntry::RegularFile {
                buf,
                cache_id,
                mode,
                ..
            } => VfsEntry::RegularFile {
                path: new_norm.clone(),
                buf,
                cache_id,
                mode,
            },
            VfsEntry::StreamingApfsFile { source, mode, .. } => VfsEntry::StreamingApfsFile {
                path: new_norm.clone(),
                source,
                mode,
            },
            VfsEntry::Symlink { target, .. } => VfsEntry::Symlink {
                path: new_norm.clone(),
                target,
            },
            VfsEntry::Directory(_) => VfsEntry::Directory(new_norm.clone()),
            other => other,
        };
        g.insert(new_norm.clone(), updated);
        drop(g);
        self.ubc.invalidate_file(&old_norm);
        self.ubc.invalidate_file(&new_norm);
        Ok(())
    }

    /// Reads the raw symbolic link target of `path` (`follow_leaf = false`).
    /// Per POSIX/Darwin `readlink(2)`, returns `ENOENT` if `path` does not exist and `EINVAL` if it is not a symlink.
    pub fn readlink(&self, path: &str) -> BsdResult<String> {
        let g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, false)?;
        match g.get(&norm) {
            Some(VfsEntry::Symlink { target, .. }) => Ok(target.clone()),
            Some(_) => Err(Errno::Einval),
            None => Err(Errno::Enoent),
        }
    }

    /// Lists immediate children `(name, dtype, size_bytes)` under `dir_path`, where `dtype` is
    /// Darwin `DT_CHR (2)`, `DT_DIR (4)`, `DT_REG (8)`, or `DT_LNK (10)`.
    pub fn list_dir_entries_typed(&self, dir_path: &str) -> BsdResult<Vec<(String, u8, u64)>> {
        let g = self.files.lock();
        let norm = Self::resolve_in_map(&g, dir_path, true)?;
        if !matches!(g.get(&norm), Some(VfsEntry::Directory(_))) {
            return Err(Errno::Enoent);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{}/", norm)
        };
        let mut seen: BTreeMap<String, (u8, u64)> = BTreeMap::new();
        for (k, entry) in g.iter() {
            if k == &norm || !k.starts_with(&prefix) {
                continue;
            }
            let rest = &k[prefix.len()..];
            if rest.is_empty() {
                continue;
            }
            if let Some(slash_idx) = rest.find('/') {
                let child_dir = String::from(&rest[..slash_idx]);
                seen.entry(child_dir).or_insert((4, 0));
            } else {
                let (dtype, sz) = match entry {
                    VfsEntry::Directory(_) => (4, 0),
                    VfsEntry::RegularFile { buf, .. } => (8, buf.lock().len() as u64),
                    VfsEntry::StreamingApfsFile { source, .. } => (8, source.file_len()),
                    VfsEntry::Symlink { target, .. } => (10, target.len() as u64),
                    _ => (2, 0),
                };
                seen.insert(String::from(rest), (dtype, sz));
            }
        }
        Ok(seen
            .into_iter()
            .map(|(n, (dt, sz))| (n, dt, sz))
            .collect())
    }

    /// Lists immediate children `(name, is_dir, size_bytes)` under `dir_path`.
    pub fn list_dir_entries(&self, dir_path: &str) -> BsdResult<Vec<(String, bool, u64)>> {
        Ok(self
            .list_dir_entries_typed(dir_path)?
            .into_iter()
            .map(|(n, dt, sz)| (n, dt == 4, sz))
            .collect())
    }

    pub fn stat_path_ex(&self, path: &str, follow_leaf: bool) -> BsdResult<VfsStatInfo> {
        let g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, follow_leaf)?;
        let entry = g.get(&norm).ok_or(Errno::Enoent)?;
        let ino = fnv1a_ino(&norm);
        let info = match entry {
            VfsEntry::Directory(_) => VfsStatInfo {
                mode: 0o040755,
                ino,
                size: 0,
            },
            VfsEntry::RegularFile { buf, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: buf.lock().len() as u64,
            },
            VfsEntry::StreamingApfsFile { source, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: source.file_len(),
            },
            VfsEntry::Symlink { target, .. } => VfsStatInfo {
                mode: 0o120777,
                ino,
                size: target.len() as u64,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino,
                size: 0,
            },
        };
        Ok(info)
    }

    pub fn stat_path(&self, path: &str) -> BsdResult<(bool, bool, u64, u64)> {
        let info = self.stat_path_ex(path, true)?;
        let ftype = info.mode & 0o170000;
        Ok((ftype == 0o040000, ftype == 0o020000, info.ino, info.size))
    }

    pub fn lookup_ex(&self, path: &str, follow_leaf: bool) -> BsdResult<VfsEntry> {
        let g = self.files.lock();
        let norm = Self::resolve_in_map(&g, path, follow_leaf)?;
        g.get(&norm).cloned().ok_or(Errno::Enoent)
    }

    pub fn lookup(&self, path: &str) -> BsdResult<VfsEntry> {
        self.lookup_ex(path, true)
    }

    /// Returns a lazy `FilePageSource` for `path` (following symlinks) without reading file bytes!
    pub fn open_file_page_source(&self, path: &str) -> BsdResult<Arc<dyn FilePageSource>> {
        match self.lookup_ex(path, true)? {
            VfsEntry::RegularFile { buf, cache_id, .. } => Ok(Arc::new(RamFsPageSource {
                cache_id,
                buf,
            })),
            VfsEntry::StreamingApfsFile { source, .. } => Ok(source),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_file_bytes(&self, path: &str) -> BsdResult<Arc<Vec<u8>>> {
        match self.lookup_ex(path, true)? {
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.lock().clone())),
            VfsEntry::StreamingApfsFile { source, .. } => {
                let len = source.file_len() as usize;
                let mut out = vec![0u8; len];
                if len > 0 {
                    let _ = source
                        .read_at(0, &mut out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(Arc::new(out))
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn set_interactive_serial_input(&self, enabled: bool) {
        self.interactive_serial_in.store(enabled, Ordering::Release);
    }

    pub fn is_interactive_serial_input(&self) -> bool {
        self.interactive_serial_in.load(Ordering::Acquire)
    }

    pub fn write_console(&self, data: &[u8]) {
        if self.is_interactive_serial_input() {
            rxnu_hal::console::write_serial_bytes(data);
            return;
        }
        self.console_capture.lock().extend_from_slice(data);
        if self.echo_to_serial {
            if let Ok(s) = core::str::from_utf8(data) {
                kprint!("{}", s);
            }
        }
    }

    pub fn captured_console_output(&self) -> Vec<u8> {
        self.console_capture.lock().clone()
    }
}

fn rotate_regular_file_cache_id(cache_id: &AtomicU64) {
    let prev = cache_id.swap(alloc_file_page_cache_id(), Ordering::AcqRel);
    invalidate_global_page_cache_file(prev);
}

#[derive(Clone)]
pub struct OpenFileDesc {
    pub entry: VfsEntry,
    pub flags: i32,
    pub offset: usize,
}

pub struct FdTable {
    vfs: Arc<RamFs>,
    next_fd: i32,
    table: BTreeMap<i32, OpenFileDesc>,
}

impl FdTable {
    pub fn new_with_stdio(vfs: Arc<RamFs>) -> Self {
        let mut table = BTreeMap::new();
        table.insert(
            0,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_RDONLY,
                offset: 0,
            },
        );
        table.insert(
            1,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_WRONLY,
                offset: 0,
            },
        );
        table.insert(
            2,
            OpenFileDesc {
                entry: VfsEntry::CharConsole,
                flags: O_WRONLY,
                offset: 0,
            },
        );
        Self {
            vfs,
            next_fd: 3,
            table,
        }
    }

    pub fn clone_for_fork(&self) -> Self {
        let mut cloned = BTreeMap::new();
        for (&fd, desc) in &self.table {
            if let VfsEntry::PipeWrite(ref p) = desc.entry {
                p.add_writer();
            }
            cloned.insert(fd, desc.clone());
        }
        Self {
            vfs: Arc::clone(&self.vfs),
            next_fd: self.next_fd,
            table: cloned,
        }
    }

    /// Allocates the lowest unused file descriptor (`0..1024`) per POSIX.1 & XNU `bsd/kern/kern_descrip.c` (`fdalloc`).
    fn alloc_free_fd(&mut self) -> BsdResult<i32> {
        let _ = self.next_fd;
        let mut cand = 0i32;
        while cand < 1024 {
            if !self.table.contains_key(&cand) {
                return Ok(cand);
            }
            cand += 1;
        }
        Err(Errno::Emfile)
    }

    pub fn alloc_socket_fd(&mut self, sid: u32) -> BsdResult<i32> {
        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry: VfsEntry::Socket(sid),
                flags: O_RDWR,
                offset: 0,
            },
        );
        Ok(fd)
    }

    pub fn get_socket_id(&self, fd: i32) -> BsdResult<u32> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match desc.entry {
            VfsEntry::Socket(sid) => Ok(sid),
            _ => Err(Errno::Enotsock),
        }
    }

    pub fn get_fd_flags(&self, fd: i32) -> BsdResult<i32> {
        Ok(self.table.get(&fd).ok_or(Errno::Ebadf)?.flags)
    }

    pub fn set_fd_flags(&mut self, fd: i32, flags: i32) -> BsdResult<()> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        desc.flags = (desc.flags & 0x3) | (flags & !0x3);
        Ok(())
    }

    pub fn poll_fd_readiness(&self, fd: i32) -> (usize, bool) {
        let Some(desc) = self.table.get(&fd) else {
            return (0, false);
        };
        match &desc.entry {
            VfsEntry::Socket(sid) => self.vfs.net_stack.poll_readiness(*sid),
            VfsEntry::PipeRead(p) => {
                let rd = p.readable_bytes();
                if rd > 0 || !p.has_open_writers() {
                    (rd.max(1), false)
                } else {
                    (0, false)
                }
            }
            VfsEntry::PipeWrite(_) => (0, true),
            VfsEntry::HidDevice(h) => (h.readable_bytes(), false),
            VfsEntry::RegularFile { buf, .. } => {
                (buf.lock().len().saturating_sub(desc.offset), true)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                ((source.file_len() as usize).saturating_sub(desc.offset), true)
            }
            VfsEntry::PtyMaster(pty) => (pty.readable_master_bytes(), true),
            VfsEntry::PtySlave(pty) => (pty.readable_slave_bytes(), true),
            VfsEntry::CharConsole => {
                let rd = if self.vfs.is_interactive_serial_input()
                    && rxnu_hal::console::has_serial_rx_byte()
                {
                    1
                } else {
                    0
                };
                (rd, true)
            }
            VfsEntry::CharNull => (0, true),
            VfsEntry::CharZero | VfsEntry::CharRandom => (4096, true),
            _ => (0, false),
        }
    }

    pub fn alloc_kqueue(&mut self) -> BsdResult<i32> {
        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry: VfsEntry::Kqueue(KqueueInstance::new()),
                flags: O_RDWR,
                offset: 0,
            },
        );
        Ok(fd)
    }

    pub fn alloc_pipe_pair(&mut self) -> BsdResult<(i32, i32)> {
        let pipe = PipeBuffer::new();
        let rfd = self.alloc_free_fd()?;
        self.table.insert(
            rfd,
            OpenFileDesc {
                entry: VfsEntry::PipeRead(Arc::clone(&pipe)),
                flags: O_RDONLY,
                offset: 0,
            },
        );
        let wfd = self.alloc_free_fd()?;
        self.table.insert(
            wfd,
            OpenFileDesc {
                entry: VfsEntry::PipeWrite(pipe),
                flags: O_WRONLY,
                offset: 0,
            },
        );
        Ok((rfd, wfd))
    }

    pub fn is_fd_nonblocking(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|d| (d.flags & O_NONBLOCK) != 0)
            .unwrap_or(false)
    }

    pub fn is_blocking_stream_fd(&self, fd: i32) -> bool {
        let Some(desc) = self.table.get(&fd) else {
            return false;
        };
        if (desc.flags & O_NONBLOCK) != 0 {
            return false;
        }
        matches!(
            desc.entry,
            VfsEntry::PipeRead(_)
                | VfsEntry::PtyMaster(_)
                | VfsEntry::PtySlave(_)
                | VfsEntry::Socket(_)
                | VfsEntry::CharConsole
        )
    }

    /// Duplicates `old_fd` into the lowest unused descriptor `>= min_fd` (`#41 dup` & `fcntl F_DUPFD`/`F_DUPFD_CLOEXEC`).
    pub fn dup_from(&mut self, old_fd: i32, min_fd: i32) -> BsdResult<i32> {
        if !(0..1024).contains(&min_fd) {
            return Err(Errno::Einval);
        }
        let desc = self.table.get(&old_fd).ok_or(Errno::Ebadf)?.clone();
        let mut cand = min_fd;
        while cand < 1024 && self.table.contains_key(&cand) {
            cand += 1;
        }
        if cand >= 1024 {
            return Err(Errno::Emfile);
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(cand, desc);
        Ok(cand)
    }

    pub fn dup2(&mut self, old_fd: i32, new_fd: i32) -> BsdResult<i32> {
        if !(0..1024).contains(&new_fd) {
            return Err(Errno::Ebadf);
        }
        let desc = self.table.get(&old_fd).ok_or(Errno::Ebadf)?.clone();
        if old_fd == new_fd {
            return Ok(new_fd);
        }
        if let Some(prev) = self.table.remove(&new_fd) {
            if let VfsEntry::PipeWrite(ref p) = prev.entry {
                p.remove_writer();
            }
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(new_fd, desc);
        Ok(new_fd)
    }

    pub fn ioctl(&self, fd: i32, cmd: u64) -> BsdResult<[u8; 8]> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match (&desc.entry, cmd) {
            (VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty), TIOCGWINSZ) => {
                Ok(pty.winsize_bytes())
            }
            (VfsEntry::CharConsole, TIOCGWINSZ) => Ok([25, 0, 80, 0, 0, 0, 0, 0]),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_tty_pty(&self, fd: i32) -> BsdResult<Option<Arc<PtyPair>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::PtyMaster(pty) | VfsEntry::PtySlave(pty) => Ok(Some(Arc::clone(pty))),
            VfsEntry::CharConsole => Ok(None),
            _ => Err(Errno::Enotty),
        }
    }

    pub fn get_kqueue(&self, fd: i32) -> BsdResult<Arc<KqueueInstance>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::Kqueue(kq) => Ok(Arc::clone(kq)),
            _ => Err(Errno::Einval),
        }
    }

    pub fn notify_kqueues_proc_exit(&self, pid: u32, status: i32) {
        for desc in self.table.values() {
            if let VfsEntry::Kqueue(ref kq) = desc.entry {
                kq.notify_proc_exit(pid, status);
            }
        }
    }

    pub fn open(&mut self, path: &str, flags: i32) -> BsdResult<i32> {
        let follow_leaf = (flags & (O_NOFOLLOW | O_SYMLINK)) == 0;
        let resolved = self.vfs.resolve_path_with_symlinks(path, follow_leaf)?;

        let mut entry = match self.vfs.lookup_ex(&resolved, false) {
            Ok(VfsEntry::Symlink { .. }) if (flags & O_NOFOLLOW) != 0 => {
                return Err(Errno::Eloop);
            }
            Ok(e) => e,
            Err(Errno::Enoent) if (flags & O_CREAT) != 0 => {
                self.vfs
                    .insert_file_with_mode(&resolved, 0o100644, Vec::new())?;
                self.vfs.lookup_ex(&resolved, false)?
            }
            Err(e) => return Err(e),
        };

        // Writable overlay copy-up if opening a read-only `StreamingApfsFile` for writing!
        if (flags & 0x3) != O_RDONLY {
            if let VfsEntry::StreamingApfsFile { ref path, .. } = entry {
                let p = path.clone();
                entry = self.vfs.copy_up_streaming_file_for_write(&p)?;
            }
        }

        let mut init_offset = 0usize;
        if let VfsEntry::RegularFile {
            ref path,
            ref buf,
            ref cache_id,
            ..
        } = entry
        {
            if (flags & O_TRUNC) != 0 && (flags & 0x3) != O_RDONLY {
                buf.lock().clear();
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
            } else if (flags & O_APPEND) != 0 {
                init_offset = buf.lock().len();
            }
        }

        let fd = self.alloc_free_fd()?;
        self.table.insert(
            fd,
            OpenFileDesc {
                entry,
                flags,
                offset: init_offset,
            },
        );
        Ok(fd)
    }

    pub fn clone_fd_entry(&self, fd: i32) -> BsdResult<OpenFileDesc> {
        self.table.get(&fd).cloned().ok_or(Errno::Ebadf)
    }

    pub fn install_inherited_fd(&mut self, dst_fd: i32, desc: OpenFileDesc) -> BsdResult<()> {
        if !(0..256).contains(&dst_fd) {
            return Err(Errno::Ebadf);
        }
        if let Some(prev) = self.table.remove(&dst_fd) {
            if let VfsEntry::PipeWrite(ref p) = prev.entry {
                p.remove_writer();
            }
        }
        if let VfsEntry::PipeWrite(ref p) = desc.entry {
            p.add_writer();
        }
        self.table.insert(dst_fd, desc);
        Ok(())
    }

    pub fn close_all(&mut self) {
        let keys: Vec<i32> = self.table.keys().copied().collect();
        for fd in keys {
            let _ = self.close(fd);
        }
    }

    pub fn close(&mut self, fd: i32) -> BsdResult<()> {
        let removed = self.table.remove(&fd).ok_or(Errno::Ebadf)?;
        match removed.entry {
            VfsEntry::PipeWrite(ref p) => p.remove_writer(),
            VfsEntry::Socket(sid) => {
                let still_ref = self
                    .table
                    .values()
                    .any(|d| matches!(d.entry, VfsEntry::Socket(other) if other == sid));
                if !still_ref {
                    let _ = self.vfs.net_stack.shutdown_or_close(sid, true);
                }
            }
            _ => {}
        }
        Ok(())
    }

    pub fn read(&mut self, fd: i32, dst: &mut [u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                let avail = self.vfs.ubc.cached_read(path, &g, desc.offset, dst);
                desc.offset += avail;
                Ok(avail)
            }
            VfsEntry::StreamingApfsFile { source, .. } => {
                let n = source
                    .read_at(desc.offset as u64, dst)
                    .map_err(Errno::from_kern_return)?;
                desc.offset += n;
                Ok(n)
            }
            VfsEntry::PipeRead(pipe) => pipe.read(dst),
            VfsEntry::PtyMaster(pty) => pty.read_master(dst),
            VfsEntry::PtySlave(pty) => pty.read_slave(dst),
            VfsEntry::Socket(sid) => self
                .vfs
                .net_stack
                .recvfrom(*sid, dst)
                .map(|(n, _)| n)
                .map_err(Errno::from_net_error),
            VfsEntry::HidDevice(hid) => Ok(hid.read_wire_bytes(dst)),
            VfsEntry::CharConsole => {
                if !self.vfs.is_interactive_serial_input() || dst.is_empty() {
                    return Ok(0);
                }
                if (desc.flags & O_NONBLOCK) != 0 {
                    match rxnu_hal::console::try_read_serial_byte() {
                        Some(b) => {
                            dst[0] = b;
                            Ok(1)
                        }
                        None => Err(Errno::Eagain),
                    }
                } else {
                    loop {
                        if let Some(b) = rxnu_hal::console::try_read_serial_byte() {
                            if b == 0x04 {
                                return Ok(0);
                            }
                            dst[0] = b;
                            return Ok(1);
                        }
                        core::hint::spin_loop();
                    }
                }
            }
            VfsEntry::CharNull => Ok(0),
            VfsEntry::CharZero => {
                dst.fill(0);
                Ok(dst.len())
            }
            VfsEntry::CharRandom => {
                self.vfs.fill_random_bytes(dst);
                Ok(dst.len())
            }
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeWrite(_) => Err(Errno::Einval),
        }
    }

    pub fn write(&mut self, fd: i32, src: &[u8]) -> BsdResult<usize> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                let mut g = buf.lock();
                if (desc.flags & O_APPEND) != 0 {
                    desc.offset = g.len();
                }
                let end = desc.offset.saturating_add(src.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[desc.offset..end].copy_from_slice(src);
                desc.offset = end;
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                Ok(src.len())
            }
            VfsEntry::CharConsole => {
                self.vfs.write_console(src);
                Ok(src.len())
            }
            VfsEntry::CharNull | VfsEntry::CharZero | VfsEntry::CharRandom => Ok(src.len()),
            VfsEntry::PipeWrite(pipe) => pipe.write(src),
            VfsEntry::PtyMaster(pty) => {
                let (n, sigs) = pty.write_master_with_signals(src)?;
                for (pgid, signo) in sigs {
                    let _ = self.vfs.signal_process_group(pgid, signo);
                }
                Ok(n)
            }
            VfsEntry::PtySlave(pty) => pty.write_slave(src),
            VfsEntry::Socket(sid) => self
                .vfs
                .net_stack
                .sendto(*sid, src, None)
                .map_err(Errno::from_net_error),
            VfsEntry::StreamingApfsFile { .. } => Err(Errno::Erofs),
            VfsEntry::Directory(_)
            | VfsEntry::Symlink { .. }
            | VfsEntry::Kqueue(_)
            | VfsEntry::PipeRead(_)
            | VfsEntry::HidDevice(_) => Err(Errno::Eacces),
        }
    }

    pub fn ftruncate(&mut self, fd: i32, new_len: usize) -> BsdResult<()> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Einval);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                buf.lock().resize(new_len, 0);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn pread(&self, fd: i32, dst: &mut [u8], offset: usize) -> BsdResult<usize> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile { path, buf, .. } => {
                let g = buf.lock();
                Ok(self.vfs.ubc.cached_read(path, &g, offset, dst))
            }
            VfsEntry::StreamingApfsFile { source, .. } => source
                .read_at(offset as u64, dst)
                .map_err(Errno::from_kern_return),
            _ => Err(Errno::Espipe),
        }
    }

    pub fn pwrite(&self, fd: i32, src: &[u8], offset: usize) -> BsdResult<usize> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_RDONLY {
            return Err(Errno::Ebadf);
        }
        match &desc.entry {
            VfsEntry::RegularFile {
                path,
                buf,
                cache_id,
                ..
            } => {
                let mut g = buf.lock();
                let end = offset.saturating_add(src.len());
                if end > g.len() {
                    g.resize(end, 0);
                }
                g[offset..end].copy_from_slice(src);
                drop(g);
                rotate_regular_file_cache_id(cache_id);
                self.vfs.ubc.invalidate_file(path);
                Ok(src.len())
            }
            _ => Err(Errno::Espipe),
        }
    }

    pub fn lseek(&mut self, fd: i32, offset: i64, whence: i32) -> BsdResult<u64> {
        let desc = self.table.get_mut(&fd).ok_or(Errno::Ebadf)?;
        let len: i64 = match &desc.entry {
            VfsEntry::RegularFile { buf, .. } => buf.lock().len() as i64,
            VfsEntry::StreamingApfsFile { source, .. } => source.file_len() as i64,
            _ => return Err(Errno::Espipe),
        };
        let base: i64 = match whence {
            SEEK_SET => 0,
            SEEK_CUR => desc.offset as i64,
            SEEK_END => len,
            _ => return Err(Errno::Einval),
        };
        let new_pos = base.checked_add(offset).ok_or(Errno::Einval)?;
        if new_pos < 0 {
            return Err(Errno::Einval);
        }
        desc.offset = new_pos as usize;
        Ok(new_pos as u64)
    }

    /// Returns a lazy `FilePageSource` for `fd` without copying or reading any file data blocks!
    pub fn get_file_page_source(&self, fd: i32) -> BsdResult<Arc<dyn FilePageSource>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        if (desc.flags & 0x3) == O_WRONLY {
            return Err(Errno::Eacces);
        }
        match &desc.entry {
            VfsEntry::RegularFile { buf, cache_id, .. } => Ok(Arc::new(RamFsPageSource {
                cache_id: Arc::clone(cache_id),
                buf: Arc::clone(buf),
            })),
            VfsEntry::StreamingApfsFile { source, .. } => {
                Ok(Arc::clone(source) as Arc<dyn FilePageSource>)
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_regular_file_bytes(&self, fd: i32) -> BsdResult<Arc<Vec<u8>>> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.lock().clone())),
            VfsEntry::StreamingApfsFile { source, .. } => {
                let len = source.file_len() as usize;
                let mut out = vec![0u8; len];
                if len > 0 {
                    let _ = source
                        .read_at(0, &mut out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(Arc::new(out))
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn get_fd_path(&self, fd: i32) -> BsdResult<String> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &desc.entry {
            VfsEntry::RegularFile { path, .. }
            | VfsEntry::StreamingApfsFile { path, .. }
            | VfsEntry::Symlink { path, .. }
            | VfsEntry::Directory(path) => Ok(path.clone()),
            VfsEntry::CharConsole => Ok(String::from("/dev/console")),
            VfsEntry::CharNull => Ok(String::from("/dev/null")),
            VfsEntry::CharZero => Ok(String::from("/dev/zero")),
            VfsEntry::CharRandom => Ok(String::from("/dev/urandom")),
            VfsEntry::PtyMaster(_) => Ok(String::from("/dev/ptmx")),
            VfsEntry::PtySlave(_) => Ok(String::from("/dev/ttys000")),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_direntries64(&mut self, fd: i32, max_bytes: usize) -> BsdResult<(Vec<u8>, u64)> {
        let (dir_path, cur_idx) = {
            let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
            match &desc.entry {
                VfsEntry::Directory(p) => (p.clone(), desc.offset),
                _ => return Err(Errno::Einval),
            }
        };
        let entries = self.vfs.list_dir_entries_typed(&dir_path)?;
        let base_off = cur_idx as u64;
        if cur_idx >= entries.len() {
            return Ok((Vec::new(), base_off));
        }

        let mut out = Vec::new();
        let mut idx = cur_idx;
        while idx < entries.len() {
            let (ref name, dtype, _) = entries[idx];
            let namlen = name.len().min(255);
            let reclen = (21 + namlen + 1 + 7) & !7usize;
            if out.len() + reclen > max_bytes {
                break;
            }
            let ino = fnv1a_ino(name);
            let seekoff = (idx + 1) as u64;
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&seekoff.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18..start + 20].copy_from_slice(&(namlen as u16).to_le_bytes());
            out[start + 20] = dtype;
            out[start + 21..start + 21 + namlen].copy_from_slice(&name.as_bytes()[..namlen]);
            idx += 1;
        }
        if let Some(desc) = self.table.get_mut(&fd) {
            desc.offset = idx;
        }
        Ok((out, base_off))
    }

    pub fn stat_fd_ex(&self, fd: i32) -> BsdResult<VfsStatInfo> {
        let desc = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let info = match &desc.entry {
            VfsEntry::Directory(p) => VfsStatInfo {
                mode: 0o040755,
                ino: fnv1a_ino(p),
                size: 0,
            },
            VfsEntry::RegularFile {
                path, buf, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: buf.lock().len() as u64,
            },
            VfsEntry::StreamingApfsFile {
                path, source, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: source.file_len(),
            },
            VfsEntry::Symlink { path, target } => VfsStatInfo {
                mode: 0o120777,
                ino: fnv1a_ino(path),
                size: target.len() as u64,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino: 0x1000 + (fd as u64),
                size: 0,
            },
        };
        Ok(info)
    }

    pub fn stat_fd(&self, fd: i32) -> BsdResult<(bool, u64)> {
        let info = self.stat_fd_ex(fd)?;
        Ok(((info.mode & 0o170000) == 0o040000, info.size))
    }
}

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;
pub type HwNetPumpFn = fn();

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_NET_PUMP_HOOK: IrqSpinLock<Option<HwNetPumpFn>> = IrqSpinLock::new(None);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    *GLOBAL_HW_NET_PUMP_HOOK.lock() = pump;
}

#[inline]
pub fn pump_hw_network_io() {
    let cb_opt = *GLOBAL_HW_NET_PUMP_HOOK.lock();
    if let Some(cb) = cb_opt {
        cb();
    }
}

pub fn query_hw_ifconfig() -> Vec<u8> {
    if let Some(cb) = *GLOBAL_HW_IFCONFIG_HOOK.lock() {
        return cb().into_bytes();
    }
    String::from(
        "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1\n\
         en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 inet 10.0.2.15\n",
    )
    .into_bytes()
}

pub fn execute_hw_ping(target_ip: [u8; 4], seq: u16) -> (u64, u64) {
    if target_ip == [127, 0, 0, 1] {
        return (1, 8);
    }
    if let Some(cb) = *GLOBAL_HW_PING_HOOK.lock() {
        if let Some(rtt_us) = cb(target_ip, seq) {
            return (1, rtt_us);
        }
    }
    (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rxnu_apfs::ApfsImageBuilder;
    use rxnu_storage::{
        build_gpt_disk_with_apfs_partition, parse_gpt_from_device, PartitionSlice, RamBlockDevice,
    };

    #[test]
    fn test_vfs_symlinks_eloop_streaming_apfs_overlay_and_dev_urandom() {
        let mut b = ApfsImageBuilder::new_multilevel("macOSBaseHD", 2201);
        b.add_symlink("/etc", "private/etc");
        b.add_symlink("/tmp", "private/tmp");
        b.add_dir("/private/tmp");
        b.add_file_with_mode("/private/etc/passwd", 0o644, b"root:*:0:0:System Administrator:/var/root:/bin/sh\n".to_vec());
        b.add_file_with_mode("/usr/lib/dyld", 0o755, b"\xCF\xFA\xED\xFEDYLD_STUB".to_vec());
        b.add_symlink("/usr/lib/libalias.dylib", "dyld");
        let apfs_img = b.build();

        let gpt_img = build_gpt_disk_with_apfs_partition("macOS 15.2 BaseHD", &apfs_img, 64);
        let ram_disk = RamBlockDevice::from_bytes(gpt_img);
        let gpt = parse_gpt_from_device(ram_disk.as_ref()).unwrap();
        let part = PartitionSlice::new(
            ram_disk,
            gpt.partitions[0].first_lba,
            gpt.partitions[0].last_lba,
        )
        .unwrap();
        let sv = Arc::new(IrqSpinLock::new(
            ApfsStreamingVolume::open_streaming(part).unwrap(),
        ));

        let vfs = RamFs::new(false);
        let (reg, sym, _dirs) = vfs.mount_streaming_apfs_volume(Arc::clone(&sv), true).unwrap();
        assert_eq!((reg, sym), (2, 3));

        // Zero file extent blocks were read during mount!
        assert_eq!(vfs.readlink("/etc").unwrap(), "private/etc");
        assert_eq!(vfs.readlink("/private/etc/passwd").err(), Some(Errno::Einval));
        let lstat_etc = vfs.stat_path_ex("/etc", false).unwrap();
        assert_eq!(lstat_etc.mode & 0o170000, 0o120000);
        let stat_etc = vfs.stat_path_ex("/etc", true).unwrap();
        assert_eq!(stat_etc.mode & 0o170000, 0o040000);

        // Traverse `/etc/passwd -> /private/etc/passwd` and relative `/usr/lib/libalias.dylib -> /usr/lib/dyld`
        let pw = vfs.read_file_bytes("/etc/passwd").unwrap();
        assert!(pw.starts_with(b"root:*:0:0:"));
        let dyld_via_alias = vfs.read_file_bytes("/usr/lib/libalias.dylib").unwrap();
        assert_eq!(&dyld_via_alias[0..4], b"\xCF\xFA\xED\xFE");

        // Writable overlay creation through `/tmp -> private/tmp` + copy-up write on `/etc/passwd`
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let tfd = fds.open("/tmp/overlay_test.txt", O_CREAT | O_RDWR).unwrap();
        fds.write(tfd, b"OVERLAY_OK").unwrap();
        fds.close(tfd).unwrap();
        assert_eq!(
            vfs.read_file_bytes("/private/tmp/overlay_test.txt")
                .unwrap()
                .as_slice(),
            b"OVERLAY_OK"
        );

        // `/dev/urandom` & `/dev/zero`
        let rfd = fds.open("/dev/urandom", O_RDONLY).unwrap();
        let mut rnd = [0u8; 32];
        assert_eq!(fds.read(rfd, &mut rnd).unwrap(), 32);
        assert!(rnd.iter().any(|&x| x != 0));
        fds.close(rfd).unwrap();

        let zfd = fds.open("/dev/zero", O_RDONLY).unwrap();
        assert_eq!(fds.read(zfd, &mut rnd).unwrap(), 32);
        assert!(rnd.iter().all(|&x| x == 0));
        fds.close(zfd).unwrap();

        // Symlink loop -> `Errno::Eloop`
        vfs.insert_symlink("/tmp/loop_a", "loop_b").unwrap();
        vfs.insert_symlink("/tmp/loop_b", "loop_a").unwrap();
        assert_eq!(vfs.stat_path_ex("/tmp/loop_a", true).err(), Some(Errno::Eloop));
    }
}
