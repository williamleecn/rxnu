#![forbid(unsafe_code)]

//! Phase LX (`M296`) — Safe-Rust Darwin 25 `volfs` (`/.vol/<fsid>/<ino>[/<rel>...]`) Path
//! Resolution & `fcntl` `F_PREALLOCATE(42)` / `F_PUNCHHOLE(99)` / `F_TRIM_ACTIVE_FILE(100)`
//! Sparse Block Engine for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::consts::{MAX_RAMFS_FILE_BYTES, O_RDONLY};
use crate::vfs::xattr_firmlink::DATA_VOLUME_MOUNT_POINT;
use crate::vfs::{RamFs, normalize_vfs_path};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::sync::IrqSpinLock;

pub const F_PREALLOCATE_DARWIN: i32 = 42;
pub const F_PUNCHHOLE_DARWIN: i32 = 99;
pub const F_TRIM_ACTIVE_FILE_DARWIN: i32 = 100;

pub const F_ALLOCATECONTIG: u32 = 0x0000_0002;
pub const F_ALLOCATEALL: u32 = 0x0000_0004;
pub const F_ALLOCATEPERSIST: u32 = 0x0000_0008;

pub const F_PEOFPOSMODE: i32 = 3;
pub const F_VOLPOSMODE: i32 = 4;

pub const DARWIN_SPARSE_BLOCK_SIZE: u64 = 4096;
pub const FSTORE_WIRE_SIZE: usize = 32;
pub const FPUNCHHOLE_WIRE_SIZE: usize = 24;
pub const FTRIMACTIVEFILE_WIRE_SIZE: usize = 16;
pub const DATA_VOLUME_FSID0: u64 = 0x0100_0010;

static LIVE_VOLFS_RAMFS: IrqSpinLock<Vec<Weak<RamFs>>> = IrqSpinLock::new(Vec::new());

pub(crate) fn register_volfs_ramfs(vfs: &Arc<RamFs>) {
    let mut g = LIVE_VOLFS_RAMFS.lock();
    g.retain(|w| w.strong_count() > 0);
    if g.len() >= 128 {
        let drop_cnt = g.len() - 64;
        g.drain(0..drop_cnt);
    }
    g.push(Arc::downgrade(vfs));
}

pub(crate) fn try_resolve_volfs_global(path: &str) -> Option<String> {
    let (fsid, ino, _rest) = parse_volfs_components(path)?;
    let instances: Vec<Arc<RamFs>> = {
        let mut g = LIVE_VOLFS_RAMFS.lock();
        g.retain(|w| w.strong_count() > 0);
        g.iter().rev().filter_map(|w| w.upgrade()).collect()
    };
    if ino == 2 && (fsid == DATA_VOLUME_FSID0 || (fsid & 0xFFFF_FFFF) == DATA_VOLUME_FSID0) {
        for vfs in &instances {
            if vfs.has_data_volume_firmlinks() {
                if let Some(res) = vfs.try_resolve_volfs_path(path) {
                    if vfs.stat_path_ex(&res, false).is_ok() {
                        return Some(res);
                    }
                }
            }
        }
        for vfs in &instances {
            if vfs.has_data_volume_firmlinks() {
                if let Some(res) = vfs.try_resolve_volfs_path(path) {
                    return Some(res);
                }
            }
        }
    }
    for vfs in &instances {
        if let Some(res) = vfs.try_resolve_volfs_path(path) {
            if vfs.stat_path_ex(&res, false).is_ok() {
                return Some(res);
            }
        }
    }
    for vfs in &instances {
        if let Some(res) = vfs.try_resolve_volfs_path(path) {
            return Some(res);
        }
    }
    None
}

/// Rounds `len` up to the next 4096-byte APFS/HFS+ allocation block boundary.
#[inline]
pub const fn align_up_4k(len: u64) -> u64 {
    if len == 0 {
        0
    } else {
        (len.saturating_add(DARWIN_SPARSE_BLOCK_SIZE - 1)) & !(DARWIN_SPARSE_BLOCK_SIZE - 1)
    }
}

/// 32-byte `struct fstore` (`x86_64` Darwin `sys/fcntl.h`) for `F_PREALLOCATE (42)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFStore {
    pub fst_flags: u32,
    pub fst_posmode: i32,
    pub fst_offset: i64,
    pub fst_length: i64,
    pub fst_bytesalloc: i64,
}

impl DarwinFStore {
    #[inline]
    pub fn decode_le(b: &[u8; FSTORE_WIRE_SIZE]) -> Self {
        Self {
            fst_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            fst_posmode: i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            fst_offset: i64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            fst_length: i64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
            fst_bytesalloc: i64::from_le_bytes([
                b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FSTORE_WIRE_SIZE] {
        let mut b = [0u8; FSTORE_WIRE_SIZE];
        b[0..4].copy_from_slice(&self.fst_flags.to_le_bytes());
        b[4..8].copy_from_slice(&self.fst_posmode.to_le_bytes());
        b[8..16].copy_from_slice(&self.fst_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.fst_length.to_le_bytes());
        b[24..32].copy_from_slice(&self.fst_bytesalloc.to_le_bytes());
        b
    }
}

/// 24-byte `struct fpunchhole` (`x86_64` Darwin `sys/fcntl.h`) for `F_PUNCHHOLE (99)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFPunchHole {
    pub fp_flags: u32,
    pub reserved: u32,
    pub fp_offset: i64,
    pub fp_length: i64,
}

impl DarwinFPunchHole {
    #[inline]
    pub fn decode_le(b: &[u8; FPUNCHHOLE_WIRE_SIZE]) -> Self {
        Self {
            fp_flags: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            reserved: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
            fp_offset: i64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
            fp_length: i64::from_le_bytes([
                b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FPUNCHHOLE_WIRE_SIZE] {
        let mut b = [0u8; FPUNCHHOLE_WIRE_SIZE];
        b[0..4].copy_from_slice(&self.fp_flags.to_le_bytes());
        b[4..8].copy_from_slice(&self.reserved.to_le_bytes());
        b[8..16].copy_from_slice(&self.fp_offset.to_le_bytes());
        b[16..24].copy_from_slice(&self.fp_length.to_le_bytes());
        b
    }
}

/// 16-byte `ftrimactivefile_t` (`x86_64` Darwin `sys/fcntl.h`) for `F_TRIM_ACTIVE_FILE (100)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DarwinFTrimActiveFile {
    pub fta_offset: i64,
    pub fta_length: i64,
}

impl DarwinFTrimActiveFile {
    #[inline]
    pub fn decode_le(b: &[u8; FTRIMACTIVEFILE_WIRE_SIZE]) -> Self {
        Self {
            fta_offset: i64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
            fta_length: i64::from_le_bytes([
                b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15],
            ]),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; FTRIMACTIVEFILE_WIRE_SIZE] {
        let mut b = [0u8; FTRIMACTIVEFILE_WIRE_SIZE];
        b[0..8].copy_from_slice(&self.fta_offset.to_le_bytes());
        b[8..16].copy_from_slice(&self.fta_length.to_le_bytes());
        b
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VolfsPunchholeStatsSnapshot {
    pub volfs_resolutions: u64,
    pub preallocate_calls: u64,
    pub preallocated_bytes_total: u64,
    pub punchhole_calls: u64,
    pub punchhole_bytes_zeroed: u64,
    pub trim_active_calls: u64,
    pub trim_active_bytes_total: u64,
}

pub struct VolfsSparseEngine {
    volfs_resolutions: AtomicU64,
    preallocate_calls: AtomicU64,
    preallocated_bytes_total: AtomicU64,
    punchhole_calls: AtomicU64,
    punchhole_bytes_zeroed: AtomicU64,
    trim_active_calls: AtomicU64,
    trim_active_bytes_total: AtomicU64,
    prealloc_by_path: IrqSpinLock<BTreeMap<String, u64>>,
    punched_holes_by_path: IrqSpinLock<BTreeMap<String, Vec<(u64, u64)>>>,
}

impl Default for VolfsSparseEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl VolfsSparseEngine {
    pub const fn new() -> Self {
        Self {
            volfs_resolutions: AtomicU64::new(0),
            preallocate_calls: AtomicU64::new(0),
            preallocated_bytes_total: AtomicU64::new(0),
            punchhole_calls: AtomicU64::new(0),
            punchhole_bytes_zeroed: AtomicU64::new(0),
            trim_active_calls: AtomicU64::new(0),
            trim_active_bytes_total: AtomicU64::new(0),
            prealloc_by_path: IrqSpinLock::new(BTreeMap::new()),
            punched_holes_by_path: IrqSpinLock::new(BTreeMap::new()),
        }
    }

    pub fn snapshot(&self) -> VolfsPunchholeStatsSnapshot {
        VolfsPunchholeStatsSnapshot {
            volfs_resolutions: self.volfs_resolutions.load(Ordering::Acquire),
            preallocate_calls: self.preallocate_calls.load(Ordering::Acquire),
            preallocated_bytes_total: self.preallocated_bytes_total.load(Ordering::Acquire),
            punchhole_calls: self.punchhole_calls.load(Ordering::Acquire),
            punchhole_bytes_zeroed: self.punchhole_bytes_zeroed.load(Ordering::Acquire),
            trim_active_calls: self.trim_active_calls.load(Ordering::Acquire),
            trim_active_bytes_total: self.trim_active_bytes_total.load(Ordering::Acquire),
        }
    }

    fn record_preallocate(&self, path: &str, bytes_alloc: u64) {
        self.preallocate_calls.fetch_add(1, Ordering::AcqRel);
        self.preallocated_bytes_total.fetch_add(bytes_alloc, Ordering::AcqRel);
        let mut g = self.prealloc_by_path.lock();
        let entry = g.entry(String::from(path)).or_insert(0);
        *entry = (*entry).max(bytes_alloc);
    }

    fn record_punchhole(&self, path: &str, offset: u64, length: u64, zeroed: u64) {
        self.punchhole_calls.fetch_add(1, Ordering::AcqRel);
        self.punchhole_bytes_zeroed.fetch_add(zeroed, Ordering::AcqRel);
        let mut g = self.punched_holes_by_path.lock();
        let list = g.entry(String::from(path)).or_default();
        if list.len() < 256 {
            list.push((offset, length));
        }
    }

    fn record_trim(&self, length: u64) {
        self.trim_active_calls.fetch_add(1, Ordering::AcqRel);
        self.trim_active_bytes_total.fetch_add(length, Ordering::AcqRel);
    }
}

#[inline]
fn parse_volfs_fsid(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(hex, 16).ok()
    } else if s.starts_with('-') {
        if s.len() <= 1 || !s[1..].bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        s.parse::<i32>().ok().map(|v| (v as u32) as u64)
    } else if s.bytes().all(|b| b.is_ascii_digit()) {
        s.parse::<u64>().ok()
    } else {
        None
    }
}

#[inline]
fn parse_volfs_components(path: &str) -> Option<(u64, u64, &str)> {
    if path.contains('\0') {
        return None;
    }
    let tail = path.strip_prefix("/.vol/")?.trim_start_matches('/');
    if tail.is_empty() {
        return None;
    }
    let (fsid_str, after_fsid) = tail.split_once('/')?;
    let after_fsid = after_fsid.trim_start_matches('/');
    if after_fsid.is_empty() {
        return None;
    }
    let (ino_str, rest) = match after_fsid.split_once('/') {
        Some((i, r)) => (i, r.trim_matches('/')),
        None => (after_fsid, ""),
    };
    if ino_str.is_empty() || !ino_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let fsid = parse_volfs_fsid(fsid_str)?;
    let ino = ino_str.parse::<u64>().ok()?;
    if ino == 0 {
        return None;
    }
    Some((fsid, ino, rest))
}

impl RamFs {
    /// Resolves Darwin 25 `volfs` paths (`/.vol/<dev_or_fsid>/<ino>[/<rel>...]`) into canonical VFS paths.
    pub fn try_resolve_volfs_path(&self, path: &str) -> Option<String> {
        let (fsid, ino, rest) = parse_volfs_components(path)?;
        let base = if ino == 2 {
            if (fsid == DATA_VOLUME_FSID0 || (fsid & 0xFFFF_FFFF) == DATA_VOLUME_FSID0)
                && self.has_data_volume_firmlinks()
            {
                String::from(DATA_VOLUME_MOUNT_POINT)
            } else {
                String::from("/")
            }
        } else {
            self.resolve_fsgetpath(ino)
                .ok()
                .or_else(|| self.find_special_entry_ino_path(ino))?
        };
        let resolved = if rest.is_empty() {
            base
        } else {
            let joined = if base == "/" {
                format!("/{}", rest)
            } else {
                format!("{}/{}", base.trim_end_matches('/'), rest)
            };
            normalize_vfs_path(&joined).ok()?
        };
        self.volfs_sparse.volfs_resolutions.fetch_add(1, Ordering::Relaxed);
        Some(resolved)
    }

    pub fn volfs_punchhole_stats(&self) -> VolfsPunchholeStatsSnapshot {
        self.volfs_sparse.snapshot()
    }

    pub fn preallocated_bytes_for_path(&self, path: &str) -> u64 {
        self.volfs_sparse.prealloc_by_path.lock().get(path).copied().unwrap_or(0)
    }

    pub fn punched_hole_ranges_for_path(&self, path: &str) -> Vec<(u64, u64)> {
        self.volfs_sparse.punched_holes_by_path.lock().get(path).cloned().unwrap_or_default()
    }
}

/// Dispatches Darwin `fcntl` `F_PREALLOCATE(42)`, `F_PUNCHHOLE(99)`, and `F_TRIM_ACTIVE_FILE(100)`.
pub fn handle_fcntl_sparse_block_op(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let flags = proc.fds.lock().get_fd_flags(fd)?;
    if arg < 0x1000 {
        return Err(Errno::Efault);
    }
    if (flags & 0x3) == O_RDONLY {
        return Err(Errno::Ebadf);
    }

    match cmd {
        F_PREALLOCATE_DARWIN => {
            let mut raw = [0u8; FSTORE_WIRE_SIZE];
            proc.task.vm.lock().read_user_into(arg, &mut raw).map_err(Errno::from_kern_return)?;
            let mut fst = DarwinFStore::decode_le(&raw);
            if fst.fst_offset < 0 || fst.fst_length < 0 {
                return Err(Errno::Einval);
            }
            if !matches!(fst.fst_posmode, 0 | F_PEOFPOSMODE | F_VOLPOSMODE) {
                return Err(Errno::Einval);
            }
            let raw_len = fst.fst_length as u64;
            if raw_len > (i64::MAX as u64) - (DARWIN_SPARSE_BLOCK_SIZE - 1) {
                return Err(Errno::Einval);
            }
            let (_, path, buf, _, _) = proc.fds.lock().get_regular_file_backing(fd).ok_or(Errno::Einval)?;
            let bytes_alloc = align_up_4k(raw_len);
            if bytes_alloc > 0 {
                let mut g = buf.lock();
                let target_cap = (bytes_alloc as usize).min(MAX_RAMFS_FILE_BYTES);
                let cur_len = g.len();
                if target_cap > cur_len { let _ = g.try_reserve(target_cap - cur_len); }
            }
            fst.fst_bytesalloc = bytes_alloc as i64;
            proc.task.vm.lock().write_user_bytes(arg, &fst.encode_le()).map_err(Errno::from_kern_return)?;
            proc.vfs.volfs_sparse.record_preallocate(&path, bytes_alloc);
            Ok(0)
        }
        F_PUNCHHOLE_DARWIN => {
            let mut raw = [0u8; FPUNCHHOLE_WIRE_SIZE];
            proc.task.vm.lock().read_user_into(arg, &mut raw).map_err(Errno::from_kern_return)?;
            let fp = DarwinFPunchHole::decode_le(&raw);
            if fp.fp_flags != 0
                || fp.fp_offset < 0
                || fp.fp_length <= 0
                || fp.fp_offset.checked_add(fp.fp_length).is_none()
            {
                return Err(Errno::Einval);
            }
            let (off_u, len_u) = (fp.fp_offset as u64, fp.fp_length as u64);
            if (off_u % DARWIN_SPARSE_BLOCK_SIZE) != 0 || (len_u % DARWIN_SPARSE_BLOCK_SIZE) != 0 {
                return Err(Errno::Einval);
            }
            let (_, path, buf, cache_id, mode) =
                proc.fds.lock().get_regular_file_backing(fd).ok_or(Errno::Einval)?;
            let zeroed = {
                let mut g = buf.lock();
                let file_len = g.len() as u64;
                let start = off_u.min(file_len) as usize;
                let end = off_u.saturating_add(len_u).min(file_len) as usize;
                if start < end {
                    g[start..end].fill(0);
                    (end - start) as u64
                } else {
                    0
                }
            };
            proc.vfs.commit_sparse_punchhole(&path, mode, &cache_id, &buf);
            proc.vfs.volfs_sparse.record_punchhole(&path, off_u, len_u, zeroed);
            Ok(0)
        }
        F_TRIM_ACTIVE_FILE_DARWIN => {
            let mut raw = [0u8; FTRIMACTIVEFILE_WIRE_SIZE];
            proc.task.vm.lock().read_user_into(arg, &mut raw).map_err(Errno::from_kern_return)?;
            let fta = DarwinFTrimActiveFile::decode_le(&raw);
            if fta.fta_offset < 0
                || fta.fta_length < 0
                || fta.fta_offset.checked_add(fta.fta_length).is_none()
            {
                return Err(Errno::Einval);
            }
            let _ = proc.fds.lock().get_regular_file_backing(fd).ok_or(Errno::Einval)?;
            proc.vfs.volfs_sparse.record_trim(fta.fta_length as u64);
            Ok(0)
        }
        _ => Err(Errno::Einval),
    }
}
