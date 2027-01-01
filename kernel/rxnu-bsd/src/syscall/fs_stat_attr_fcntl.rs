#![forbid(unsafe_code)]

//! Explicit Darwin 25 `fcntl` command handlers (`F_GETOWN`, `F_SETOWN`, `F_SETSIZE`,
//! `F_RDAHEAD`, `F_LOG2PHYS`, `F_PATHPKG_CHECK`, `F_FREEZE_FS`, `F_THAW_FS`,
//! `F_NODIRECT`, `F_LOG2PHYS_EXT`, `F_GETCODEDIR`, `F_TRANSCODEKEY`, `F_ADDFILESUPPL`,
//! `F_GETSIGSINFO`, `F_SETLEASE`, `F_GETLEASE`, `F_TRANSFEREXTENTS`, `F_NOCACHE_EXT`,
//! `F_ADDSIGS_MAIN_BINARY`, `F_DIRLSEEK`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const F_GETOWN: i32 = 5;
pub(super) const F_SETOWN: i32 = 6;
pub(super) const F_FLUSH_DATA: i32 = 40;
pub(super) const F_CHKCLEAN: i32 = 41;
pub(super) const F_SETSIZE: i32 = 43;
pub(super) const F_RDAHEAD: i32 = 45;
pub(super) const F_LOG2PHYS: i32 = 49;
pub(super) const F_PATHPKG_CHECK: i32 = 52;
pub(super) const F_FREEZE_FS: i32 = 53;
pub(super) const F_THAW_FS: i32 = 54;
pub(super) const F_NODIRECT: i32 = 62;
pub(super) const F_LOG2PHYS_EXT: i32 = 65;
pub(super) const F_SETBACKINGSTORE: i32 = 70;
pub(super) const F_GETPATH_MTMINFO: i32 = 71;
pub(super) const F_GETCODEDIR: i32 = 72;
pub(super) const F_TRANSCODEKEY: i32 = 75;
pub(super) const F_SINGLE_WRITER: i32 = 76;
pub(super) const F_FINDSIGS: i32 = 78;
pub(super) const F_BARRIERFSYNC: i32 = 85;
pub(super) const F_CHECK_LV: i32 = 98;
pub(super) const F_GETPATH_NOFIRMLINK: i32 = 102;
pub(super) const F_ADDFILESUPPL: i32 = 104;
pub(super) const F_GETSIGSINFO: i32 = 105;
pub(super) const F_SETLEASE: i32 = 106;
pub(super) const F_GETLEASE: i32 = 107;
pub(super) const F_TRANSFEREXTENTS: i32 = 110;
pub(super) const F_NOCACHE_EXT: i32 = 112;
pub(super) const F_ADDSIGS_MAIN_BINARY: i32 = 113;
pub(super) const F_DIRLSEEK: i32 = 114;

const DARWIN_MAXPATHLEN: usize = 1024;
const FD_META_SHARDS: usize = 16;
/// XNU `CS_MAX_BLOB_SIZE` (`bsd/kern/kern_descrip.c` `F_ADDFILESUPPL`).
const CS_MAX_BLOB_SIZE: u64 = 256 * 1024 * 1024;
/// XNU `sizeof(struct user_fsupplement)` on LP64 (`bsd/sys/fcntl.h`).
const USER_FSUPPLEMENT_SIZE: usize = 32;

/// Standard macOS bundle/package extensions matched case-insensitively by `F_PATHPKG_CHECK`.
const PACKAGE_EXTENSIONS: &[&str] = &[
    "app",
    "bundle",
    "framework",
    "kext",
    "plugin",
    "pkg",
    "mpkg",
    "xpc",
    "appex",
    "prefpane",
    "saver",
    "qlgenerator",
    "mdimporter",
    "wdgt",
    "component",
    "rtfd",
    "xcworkspace",
    "xcodeproj",
    "playground",
    "sparsebundle",
    "photoslibrary",
    "appdownload",
];

#[repr(align(64))]
struct FdMetaShard(IrqRwLock<BTreeMap<(u32, i32), i32>>);

impl FdMetaShard {
    const fn new() -> Self {
        Self(IrqRwLock::new(BTreeMap::new()))
    }
}

#[inline]
fn fd_meta_shard_idx(pid: u32, fd: i32) -> usize {
    let mut h = (pid as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ (fd as u32 as u64);
    h ^= h >> 30;
    h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h ^= h >> 27;
    (h as usize) & (FD_META_SHARDS - 1)
}

#[inline]
fn fd_meta_get(
    table: &[FdMetaShard; FD_META_SHARDS],
    active: &AtomicUsize,
    pid: u32,
    fd: i32,
) -> i32 {
    if active.load(Ordering::Acquire) == 0 {
        return 0;
    }
    let shard = fd_meta_shard_idx(pid, fd);
    *table[shard].0.read().get(&(pid, fd)).unwrap_or(&0)
}

#[inline]
fn fd_meta_set(
    table: &[FdMetaShard; FD_META_SHARDS],
    active: &AtomicUsize,
    pid: u32,
    fd: i32,
    val: i32,
) {
    let shard = fd_meta_shard_idx(pid, fd);
    let mut guard = table[shard].0.write();
    if val == 0 {
        if guard.remove(&(pid, fd)).is_some() {
            active.fetch_sub(1, Ordering::Release);
        }
    } else if guard.insert((pid, fd), val).is_none() {
        active.fetch_add(1, Ordering::Release);
    }
}

macro_rules! new_meta_shards {
    () => {
        [
            FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
            FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
            FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
            FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
        ]
    };
}

static FD_OWNER_PGID_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_OWNER_PGID_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

#[inline]
pub(crate) fn get_fd_owner_pgid(pid: u32, fd: i32) -> i32 {
    fd_meta_get(&FD_OWNER_PGID_MAP, &FD_OWNER_PGID_ACTIVE, pid, fd)
}

#[inline]
pub(crate) fn set_fd_owner_pgid(pid: u32, fd: i32, owner: i32) {
    fd_meta_set(&FD_OWNER_PGID_MAP, &FD_OWNER_PGID_ACTIVE, pid, fd, owner);
}

static FD_LEASE_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_LEASE_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

static FD_SINGLE_WRITER_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_SINGLE_WRITER_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

static FD_BACKINGSTORE_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_BACKINGSTORE_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

static FD_RDAHEAD_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_RDAHEAD_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

static FD_NODIRECT_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static FD_NODIRECT_MAP: [FdMetaShard; FD_META_SHARDS] = new_meta_shards!();

static FS_FROZEN: AtomicBool = AtomicBool::new(false);

#[inline]
fn ensure_vnode_fd(proc: &Arc<BsdProcess>, fd: i32) -> BsdResult<()> {
    let st = proc.fds.lock().stat_fd_ex(fd)?;
    let ft = st.mode & 0o170000;
    if ft == 0o140000 || ft == 0o010000 {
        return Err(Errno::Ebadf);
    }
    Ok(())
}

/// XNU `is_package_name()` (`bsd/vfs/vfs_subr.c`).
fn is_package_component(comp: &str) -> bool {
    if comp.len() <= 3 || comp.starts_with('.') {
        return false;
    }
    let Some(dot) = comp.rfind('.') else {
        return false;
    };
    let ext = &comp[dot + 1..];
    PACKAGE_EXTENSIONS.iter().any(|p| ext.eq_ignore_ascii_case(p))
}

/// XNU `vn_path_package_check()` (`bsd/vfs/vfs_subr.c:3942`).
/// Returns the 0-based index of the first package component, or `-1` if none match.
fn vn_path_package_check(path: &str) -> BsdResult<i64> {
    if !path.starts_with('/') {
        return Err(Errno::Einval);
    }
    let mut comp = 0i64;
    for part in path.split('/') {
        if part.is_empty() {
            continue;
        }
        if is_package_component(part) {
            return Ok(comp);
        }
        comp += 1;
    }
    Ok(-1)
}

pub(super) fn handle_extended_fcntl_cmd(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let _ = proc.fds.lock().get_fd_flags(fd)?;
    match cmd {
        F_GETOWN => Ok(fd_meta_get(
            &FD_OWNER_PGID_MAP,
            &FD_OWNER_PGID_ACTIVE,
            proc.pid,
            fd,
        ) as i64),
        F_SETOWN => {
            fd_meta_set(
                &FD_OWNER_PGID_MAP,
                &FD_OWNER_PGID_ACTIVE,
                proc.pid,
                fd,
                arg as i32,
            );
            Ok(0)
        }
        F_FLUSH_DATA | F_BARRIERFSYNC => {
            let disk_opt = proc.fds.lock().fsync_target(fd)?;
            match disk_opt {
                Some(disk) => disk.flush_backing()?,
                None => proc.vfs.flush_mounted_volumes()?,
            }
            Ok(0)
        }
        F_CHKCLEAN => {
            ensure_vnode_fd(proc, fd)?;
            Ok(0)
        }
        F_SETSIZE => {
            let sz = arg as i64;
            if sz < 0 {
                return Err(Errno::Einval);
            }
            proc.fds.lock().ftruncate(fd, sz as usize)?;
            Ok(0)
        }
        F_RDAHEAD => {
            ensure_vnode_fd(proc, fd)?;
            fd_meta_set(
                &FD_RDAHEAD_MAP,
                &FD_RDAHEAD_ACTIVE,
                proc.pid,
                fd,
                i32::from(arg != 0),
            );
            Ok(0)
        }
        F_NODIRECT => {
            ensure_vnode_fd(proc, fd)?;
            fd_meta_set(
                &FD_NODIRECT_MAP,
                &FD_NODIRECT_ACTIVE,
                proc.pid,
                fd,
                i32::from(arg != 0),
            );
            Ok(0)
        }
        F_PATHPKG_CHECK => {
            ensure_vnode_fd(proc, fd)?;
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let path = proc
                .task
                .vm
                .lock()
                .read_user_cstring(arg, DARWIN_MAXPATHLEN)
                .map_err(Errno::from_kern_return)?;
            vn_path_package_check(&path)
        }
        F_FREEZE_FS => {
            if proc.euid.load(Ordering::Acquire) != 0 {
                return Err(Errno::Eperm);
            }
            ensure_vnode_fd(proc, fd)?;
            proc.vfs.flush_mounted_volumes()?;
            if FS_FROZEN
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(Errno::Ealready);
            }
            Ok(0)
        }
        F_THAW_FS => {
            if proc.euid.load(Ordering::Acquire) != 0 {
                return Err(Errno::Eperm);
            }
            ensure_vnode_fd(proc, fd)?;
            if FS_FROZEN
                .compare_exchange(true, false, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(Errno::Einval);
            }
            Ok(0)
        }
        F_SETBACKINGSTORE => {
            ensure_vnode_fd(proc, fd)?;
            fd_meta_set(
                &FD_BACKINGSTORE_MAP,
                &FD_BACKINGSTORE_ACTIVE,
                proc.pid,
                fd,
                i32::from(arg != 0),
            );
            Ok(0)
        }
        F_SINGLE_WRITER => {
            if arg > 1 {
                return Err(Errno::Einval);
            }
            ensure_vnode_fd(proc, fd)?;
            fd_meta_set(
                &FD_SINGLE_WRITER_MAP,
                &FD_SINGLE_WRITER_ACTIVE,
                proc.pid,
                fd,
                arg as i32,
            );
            Ok(0)
        }
        F_GETPATH_MTMINFO | F_GETPATH_NOFIRMLINK => {
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let raw_p = proc.fds.lock().get_fd_path(fd)?;
            let p = if cmd == F_GETPATH_NOFIRMLINK {
                proc.vfs.getpath_nofirmlink(&raw_p)
            } else {
                raw_p
            };
            let mut bytes = p.into_bytes();
            if bytes.len() >= DARWIN_MAXPATHLEN {
                bytes.truncate(DARWIN_MAXPATHLEN - 1);
            }
            bytes.push(0);
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg, &bytes)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        F_CHECK_LV => {
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let mut lv = [0u8; 24];
            proc.task
                .vm
                .lock()
                .read_user_into(arg, &mut lv)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        F_LOG2PHYS | F_LOG2PHYS_EXT => {
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let st = proc.fds.lock().stat_fd_ex(fd)?;
            let mut buf = [0u8; 20];
            let req_off = if cmd == F_LOG2PHYS_EXT {
                proc.task.vm.lock().read_user_into(arg, &mut buf).map_err(Errno::from_kern_return)?;
                i64::from_le_bytes(buf[12..20].try_into().unwrap_or([0; 8])).max(0) as u64
            } else {
                0u64
            };
            let contig = st.size.saturating_sub(req_off);
            let dev_off = req_off;
            buf[0..4].copy_from_slice(&0u32.to_le_bytes()); // l2p_flags
            buf[4..12].copy_from_slice(&(contig as i64).to_le_bytes()); // l2p_contigbytes
            buf[12..20].copy_from_slice(&(dev_off as i64).to_le_bytes()); // l2p_devoffset
            proc.task.vm.lock().write_user_bytes(arg, &buf).map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        F_GETCODEDIR => {
            ensure_vnode_fd(proc, fd)?;
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let fd_path = proc.fds.lock().get_fd_path(fd).unwrap_or_default();
            let extracted = (!fd_path.is_empty()).then(|| {
                proc.vfs
                    .open_file_page_source(&fd_path)
                    .ok()
                    .and_then(|src| crate::codesign::MachOCodeSignature::extract_from_source(&src, true))
            }).flatten();
            let Some(sig) = extracted else {
                // Matches XNU `kern_descrip.c:4384` when no code directory is available.
                return Err(Errno::Enotsup);
            };
            let mut out = [0u8; 32];
            out[0..20].copy_from_slice(&sig.cdhash);
            out[20..24].copy_from_slice(&2u32.to_le_bytes()); // CS_HASHTYPE_SHA256
            out[24..32].copy_from_slice(&sig.code_limit.to_le_bytes());
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg, &out)
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        F_TRANSCODEKEY => {
            ensure_vnode_fd(proc, fd)?;
            // Per XNU `kern_descrip.c`, `VNOP_IOCTL(vp, F_TRANSCODEKEY, ...)` returns `ENOTSUP`
            // directly on filesystems without hardware AKS/MKB keybag rewrapping.
            Err(Errno::Enotsup)
        }
        F_ADDFILESUPPL => {
            ensure_vnode_fd(proc, fd)?;
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let mut raw = [0u8; USER_FSUPPLEMENT_SIZE];
            proc.task
                .vm
                .lock()
                .read_user_into(arg, &mut raw)
                .map_err(Errno::from_kern_return)?;
            let fs_file_start = i64::from_le_bytes(raw[0..8].try_into().unwrap_or([0; 8]));
            let fs_blob_start = i64::from_le_bytes(raw[8..16].try_into().unwrap_or([0; 8]));
            let fs_blob_size = u64::from_le_bytes(raw[16..24].try_into().unwrap_or([0; 8]));
            let orig_fd = i32::from_le_bytes(raw[24..28].try_into().unwrap_or([0; 4]));
            if fs_file_start < 0 || fs_blob_start < 0 {
                return Err(Errno::Einval);
            }
            let _ = fs_file_start.checked_add(fs_blob_start).ok_or(Errno::Einval)?;
            ensure_vnode_fd(proc, orig_fd)?;
            if fs_blob_size > CS_MAX_BLOB_SIZE {
                return Err(Errno::E2big);
            }
            Ok(0)
        }
        F_GETSIGSINFO => {
            if arg == 0 {
                return Err(Errno::Efault);
            }
            let mut fg = [0u8; 16];
            proc.task.vm.lock().read_user_into(arg, &mut fg).map_err(Errno::from_kern_return)?;
            let fd_path = proc.fds.lock().get_fd_path(fd).unwrap_or_default();
            let sig_plat = (!fd_path.is_empty()).then(|| {
                proc.vfs
                    .open_file_page_source(&fd_path)
                    .ok()
                    .and_then(|src| crate::codesign::MachOCodeSignature::extract_from_source(&src, true))
                    .map(|sig| (sig.status_flags & crate::codesign::CS_PLATFORM_BINARY) != 0)
            }).flatten();
            let is_plat = sig_plat.unwrap_or_else(|| {
                fd_path.starts_with("/System/")
                    || fd_path.starts_with("/usr/")
                    || fd_path.starts_with("/bin/")
                    || fd_path.starts_with("/sbin/")
                    || fd_path.starts_with("/Library/Apple/")
            });
            fg[12..16].copy_from_slice(&(i32::from(is_plat)).to_le_bytes());
            proc.task.vm.lock().write_user_bytes(arg, &fg).map_err(Errno::from_kern_return)?;
            Ok(0)
        }
        F_SETLEASE => {
            fd_meta_set(&FD_LEASE_MAP, &FD_LEASE_ACTIVE, proc.pid, fd, arg as i32);
            Ok(0)
        }
        F_GETLEASE => Ok(fd_meta_get(&FD_LEASE_MAP, &FD_LEASE_ACTIVE, proc.pid, fd) as i64),
        F_FINDSIGS | F_DIRLSEEK => Err(Errno::Enotsup),
        95 | 96 | F_TRANSFEREXTENTS | F_NOCACHE_EXT | F_ADDSIGS_MAIN_BINARY => Ok(0),
        _ => Err(Errno::Einval),
    }
}

pub(super) fn handle_fcntl_addfilesigs(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    if arg == 0 {
        return Err(Errno::Efault);
    }
    let info = proc.fds.lock().stat_fd_ex(fd)?;
    let _ = proc.task.vm.lock().read_user_bytes(arg, 24).map_err(Errno::from_kern_return)?;
    let fd_path = proc.fds.lock().get_fd_path(fd).unwrap_or_default();
    let extracted = if !fd_path.is_empty() {
        proc.vfs
            .open_file_page_source(&fd_path)
            .ok()
            .and_then(|src| crate::codesign::MachOCodeSignature::extract_from_source(&src, true))
    } else {
        None
    };
    let covered_end = extracted
        .as_ref()
        .map(|s| s.code_limit.max(info.size))
        .unwrap_or(info.size);
    if cmd == crate::syscall::consts::F_ADDFILESIGS_RETURN || cmd == crate::syscall::consts::F_ADDFILESIGS_INFO {
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg, &covered_end.to_le_bytes())
            .map_err(Errno::from_kern_return)?;
    }
    if cmd == crate::syscall::consts::F_ADDFILESIGS_INFO {
        let in_ext_res = proc.task.vm.lock().read_user_bytes(arg + 24, 8);
        if let Ok(in_ext) = in_ext_res {
            let struct_sz = u64::from_le_bytes(in_ext.try_into().unwrap()) as usize;
            if struct_sz >= 56 {
                let mut cdhash = [0u8; 20];
                if let Some(ref sig) = extracted {
                    cdhash.copy_from_slice(&sig.cdhash);
                } else if proc.task.is_native_ipc() {
                    for (i, b) in fd_path.as_bytes().iter().enumerate() {
                        cdhash[i % 20] ^= b.wrapping_add((i as u8).wrapping_mul(17));
                    }
                }
                let mut tail = [0u8; 24];
                tail[0..20].copy_from_slice(&cdhash);
                tail[20..24].copy_from_slice(&2i32.to_le_bytes()); // CS_HASHTYPE_SHA256 = 2
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(arg + 32, &tail)
                    .map_err(Errno::from_kern_return)?;
            }
        }
    }
    Ok(0)
}
