#![forbid(unsafe_code)]

//! Explicit Darwin 25 `fcntl` command handlers (`F_GETOWN`, `F_SETOWN`, `F_SETSIZE`,
//! `F_LOG2PHYS`, `F_LOG2PHYS_EXT`, `F_GETSIGSINFO`, `F_SETLEASE`, `F_GETLEASE`,
//! `F_TRANSFEREXTENTS`, `F_NOCACHE_EXT`, `F_ADDSIGS_MAIN_BINARY`, `F_DIRLSEEK`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use rxnu_hal::sync::IrqSpinLock;

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;

pub(super) const F_GETOWN: i32 = 5;
pub(super) const F_SETOWN: i32 = 6;
pub(super) const F_FLUSH_DATA: i32 = 40;
pub(super) const F_CHKCLEAN: i32 = 41;
pub(super) const F_SETSIZE: i32 = 43;
pub(super) const F_LOG2PHYS: i32 = 49;
pub(super) const F_LOG2PHYS_EXT: i32 = 65;
pub(super) const F_SETBACKINGSTORE: i32 = 70;
pub(super) const F_GETPATH_MTMINFO: i32 = 71;
pub(super) const F_SINGLE_WRITER: i32 = 76;
pub(super) const F_FINDSIGS: i32 = 78;
pub(super) const F_BARRIERFSYNC: i32 = 85;
pub(super) const F_CHECK_LV: i32 = 98;
pub(super) const F_GETPATH_NOFIRMLINK: i32 = 102;
pub(super) const F_GETSIGSINFO: i32 = 105;
pub(super) const F_SETLEASE: i32 = 106;
pub(super) const F_GETLEASE: i32 = 107;
pub(super) const F_TRANSFEREXTENTS: i32 = 110;
pub(super) const F_NOCACHE_EXT: i32 = 112;
pub(super) const F_ADDSIGS_MAIN_BINARY: i32 = 113;
pub(super) const F_DIRLSEEK: i32 = 114;

const DARWIN_MAXPATHLEN: usize = 1024;
const FD_META_SHARDS: usize = 16;

#[repr(align(64))]
struct FdMetaShard(IrqSpinLock<BTreeMap<(u32, i32), i32>>);

impl FdMetaShard {
    const fn new() -> Self {
        Self(IrqSpinLock::new(BTreeMap::new()))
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

static FD_OWNER_PGID_MAP: [FdMetaShard; FD_META_SHARDS] = [
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
];

static FD_LEASE_MAP: [FdMetaShard; FD_META_SHARDS] = [
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
];

static FD_SINGLE_WRITER_MAP: [FdMetaShard; FD_META_SHARDS] = [
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
];

static FD_BACKINGSTORE_MAP: [FdMetaShard; FD_META_SHARDS] = [
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
    FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(), FdMetaShard::new(),
];

pub(super) fn handle_extended_fcntl_cmd(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let _ = proc.fds.lock().get_fd_flags(fd)?;
    match cmd {
        F_GETOWN => {
            let shard = fd_meta_shard_idx(proc.pid, fd);
            Ok(*FD_OWNER_PGID_MAP[shard].0.lock().get(&(proc.pid, fd)).unwrap_or(&0) as i64)
        }
        F_SETOWN => {
            let shard = fd_meta_shard_idx(proc.pid, fd);
            FD_OWNER_PGID_MAP[shard].0.lock().insert((proc.pid, fd), arg as i32);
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
            let st = proc.fds.lock().stat_fd_ex(fd)?;
            // Per XNU kern_descrip.c, non-vnode descriptors (sockets/pipes) return EBADF.
            let ft = st.mode & 0o170000;
            if ft == 0o140000 || ft == 0o010000 {
                return Err(Errno::Ebadf);
            }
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
        F_SETBACKINGSTORE => {
            let st = proc.fds.lock().stat_fd_ex(fd)?;
            let ft = st.mode & 0o170000;
            if ft == 0o140000 || ft == 0o010000 {
                return Err(Errno::Ebadf);
            }
            let shard = fd_meta_shard_idx(proc.pid, fd);
            let flag = i32::from(arg != 0);
            FD_BACKINGSTORE_MAP[shard].0.lock().insert((proc.pid, fd), flag);
            Ok(0)
        }
        F_SINGLE_WRITER => {
            if arg > 1 {
                return Err(Errno::Einval);
            }
            let st = proc.fds.lock().stat_fd_ex(fd)?;
            let ft = st.mode & 0o170000;
            if ft == 0o140000 || ft == 0o010000 {
                return Err(Errno::Ebadf);
            }
            let shard = fd_meta_shard_idx(proc.pid, fd);
            FD_SINGLE_WRITER_MAP[shard].0.lock().insert((proc.pid, fd), arg as i32);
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
            let shard = fd_meta_shard_idx(proc.pid, fd);
            FD_LEASE_MAP[shard].0.lock().insert((proc.pid, fd), arg as i32);
            Ok(0)
        }
        F_GETLEASE => {
            let shard = fd_meta_shard_idx(proc.pid, fd);
            Ok(*FD_LEASE_MAP[shard].0.lock().get(&(proc.pid, fd)).unwrap_or(&0) as i64)
        }
        53 | 54 => {
            if proc.euid.load(core::sync::atomic::Ordering::Acquire) != 0 {
                return Err(Errno::Eperm);
            }
            Ok(0)
        }
        72 | 75 | F_FINDSIGS | F_DIRLSEEK => Err(Errno::Enotsup),
        45 | 52 | 62 | 95 | 96 | 104
        | F_TRANSFEREXTENTS | F_NOCACHE_EXT | F_ADDSIGS_MAIN_BINARY => Ok(0),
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
