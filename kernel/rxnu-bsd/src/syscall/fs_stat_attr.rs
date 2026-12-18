#![forbid(unsafe_code)]

//! Darwin VFS `stat64`/`statfs64`/`getfsstat64`, `getattrlist`/`setattrlist`, `xattr`,
//! `fsgetpath`/`fsctl`, `getdirentries64`, and `dup`/`fcntl` Syscalls (including Phase LVII POSIX
//! `F_GETLK`/`F_SETLK`/`F_SETLKW`/`F_SETLKWTIMEOUT` 24-byte `struct flock` advisory byte-range
//! record locking for SQLite3 WAL & Phase LVIII `M287c` symlink-aware `st_dev` / `getfsstat64`).

use super::*;
use alloc::collections::BTreeMap;
use alloc::sync::Weak;

const F_GETLK_DARWIN: i32 = 7;
const F_SETLK_DARWIN: i32 = 8;
const F_SETLKW_DARWIN: i32 = 9;
const F_SETLKWTIMEOUT_DARWIN: i32 = 10;
const F_GETLKPID_DARWIN: i32 = 66;
const F_OFD_SETLK_DARWIN: i32 = 90;
const F_OFD_SETLKW_DARWIN: i32 = 91;
const F_OFD_GETLK_DARWIN: i32 = 92;
const F_OFD_SETLKWTIMEOUT_DARWIN: i32 = 93;
const F_OFD_GETLKPID_DARWIN: i32 = 94;

const F_RDLCK_DARWIN: i16 = 1;
const F_UNLCK_DARWIN: i16 = 2;
const F_WRLCK_DARWIN: i16 = 3;

const SEEK_SET_I16: i16 = 0;
const SEEK_CUR_I16: i16 = 1;
const SEEK_END_I16: i16 = 2;

const DARWIN_FLOCK_WIRE_LEN: usize = 24;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum LockOwner {
    PosixPid(u32),
    Ofd(usize),
}

#[derive(Clone)]
struct AdvisoryByteLock {
    owner: LockOwner,
    owner_pid: u32,
    owner_fds: Weak<IrqSpinLock<crate::vfs::FdTable>>,
    holders: Vec<Weak<crate::vfs::OpenFile>>,
    start: u64,
    end: u64,
    l_type: i16,
}

type AdvisoryLockMap = BTreeMap<(usize, String), Vec<AdvisoryByteLock>>;

static ADVISORY_BYTE_LOCKS: IrqSpinLock<AdvisoryLockMap> = IrqSpinLock::new(BTreeMap::new());

#[inline]
fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start <= b_end && b_start <= a_end
}

#[inline]
fn locks_conflict(existing_type: i16, req_type: i16) -> bool {
    existing_type == F_WRLCK_DARWIN || req_type == F_WRLCK_DARWIN
}

fn is_advisory_lock_live(vfs: &crate::vfs::RamFs, rec: &AdvisoryByteLock) -> bool {
    if !rec.holders.iter().any(|w| w.strong_count() > 0) {
        return false;
    }
    if matches!(rec.owner, LockOwner::Ofd(_)) {
        return true;
    }
    if rec.owner_fds.strong_count() == 0 {
        return false;
    }
    if vfs.exited_children.lock().contains_key(&rec.owner_pid) {
        return false;
    }
    vfs.proc_signals
        .lock()
        .get(&rec.owner_pid)
        .map(|m| m.sigs.strong_count() > 0)
        .unwrap_or(false)
}

fn subtract_owner_range(
    list: Vec<AdvisoryByteLock>,
    owner: LockOwner,
    cut_start: u64,
    cut_end: u64,
) -> Vec<AdvisoryByteLock> {
    let mut out = Vec::with_capacity(list.len() + 1);
    for mut rec in list {
        if rec.owner != owner || !ranges_overlap(rec.start, rec.end, cut_start, cut_end) {
            out.push(rec);
            continue;
        }
        if cut_start <= rec.start && rec.end <= cut_end {
            continue;
        }
        if rec.start < cut_start && cut_end < rec.end {
            let mut left = rec.clone();
            left.end = cut_start - 1;
            rec.start = cut_end + 1;
            out.push(left);
            out.push(rec);
        } else if cut_start <= rec.start {
            rec.start = cut_end + 1;
            out.push(rec);
        } else {
            rec.end = cut_start - 1;
            out.push(rec);
        }
    }
    out
}

fn coalesce_owner_locks(mut list: Vec<AdvisoryByteLock>) -> Vec<AdvisoryByteLock> {
    list.sort_by_key(|r| (r.owner, r.start, r.end));
    let mut merged: Vec<AdvisoryByteLock> = Vec::with_capacity(list.len());
    for mut rec in list {
        rec.holders.retain(|w| w.strong_count() > 0);
        if let Some(prev) = merged.last_mut() {
            let adjacent_or_overlapping =
                prev.end == u64::MAX || prev.end.saturating_add(1) >= rec.start;
            if prev.owner == rec.owner
                && prev.l_type == rec.l_type
                && adjacent_or_overlapping
            {
                if rec.end > prev.end {
                    prev.end = rec.end;
                }
                for h in rec.holders {
                    if !prev.holders.iter().any(|eh| Weak::ptr_eq(eh, &h)) {
                        prev.holders.push(h);
                    }
                }
                continue;
            }
        }
        merged.push(rec);
    }
    merged
}

fn handle_fcntl_advisory_lock(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let (desc, stat_info, fd_path_opt) = {
        let fds = proc.fds.lock();
        let d = fds.clone_fd_entry(fd)?;
        let st = fds.stat_fd_ex(fd)?;
        let p = fds.get_fd_path(fd).ok();
        (d, st, p)
    };
    if arg == 0 {
        return Err(Errno::Efault);
    }
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(arg, DARWIN_FLOCK_WIRE_LEN)
        .map_err(|_| Errno::Efault)?;

    let l_start = i64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let l_len = i64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    let l_pid_in = i32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let l_type = i16::from_le_bytes([raw[20], raw[21]]);
    let l_whence = i16::from_le_bytes([raw[22], raw[23]]);

    let is_ofd = matches!(
        cmd,
        F_OFD_SETLK_DARWIN
            | F_OFD_SETLKW_DARWIN
            | F_OFD_GETLK_DARWIN
            | F_OFD_SETLKWTIMEOUT_DARWIN
            | F_OFD_GETLKPID_DARWIN
    );
    let is_getlkpid = matches!(cmd, F_GETLKPID_DARWIN | F_OFD_GETLKPID_DARWIN);
    let is_getlk = matches!(cmd, F_GETLK_DARWIN | F_OFD_GETLK_DARWIN) || is_getlkpid;
    let is_timeout = matches!(cmd, F_SETLKWTIMEOUT_DARWIN | F_OFD_SETLKWTIMEOUT_DARWIN);
    let owner = if is_ofd {
        LockOwner::Ofd(Arc::as_ptr(&desc.file) as usize)
    } else {
        LockOwner::PosixPid(proc.pid)
    };

    if is_getlk {
        if !matches!(l_type, F_RDLCK_DARWIN | F_WRLCK_DARWIN) {
            return Err(Errno::Einval);
        }
    } else {
        if !matches!(l_type, F_RDLCK_DARWIN | F_UNLCK_DARWIN | F_WRLCK_DARWIN) {
            return Err(Errno::Einval);
        }
        let accmode = desc.file.flags() & 0x3;
        if l_type == F_RDLCK_DARWIN && accmode == crate::vfs::consts::O_WRONLY {
            return Err(Errno::Ebadf);
        }
        if l_type == F_WRLCK_DARWIN && accmode == crate::vfs::consts::O_RDONLY {
            return Err(Errno::Ebadf);
        }
    }

    let base: i64 = match l_whence {
        SEEK_SET_I16 => 0,
        SEEK_CUR_I16 => i64::try_from(desc.file.offset()).map_err(|_| Errno::Eoverflow)?,
        SEEK_END_I16 => i64::try_from(stat_info.size).map_err(|_| Errno::Eoverflow)?,
        _ => return Err(Errno::Einval),
    };
    let raw_start = base.checked_add(l_start).ok_or(Errno::Eoverflow)?;
    let (req_start, req_end): (u64, u64) = if l_len == 0 {
        if raw_start < 0 {
            return Err(Errno::Einval);
        }
        (raw_start as u64, u64::MAX)
    } else if l_len > 0 {
        if raw_start < 0 {
            return Err(Errno::Einval);
        }
        let end_excl = raw_start.checked_add(l_len).ok_or(Errno::Eoverflow)?;
        (raw_start as u64, (end_excl - 1) as u64)
    } else {
        let adj_start = raw_start.checked_add(l_len).ok_or(Errno::Einval)?;
        if adj_start < 0 || raw_start <= 0 {
            return Err(Errno::Einval);
        }
        (adj_start as u64, (raw_start - 1) as u64)
    };

    let vfs_id = Arc::as_ptr(&proc.vfs) as usize;
    let target_key = match &desc.file.entry {
        VfsEntry::PosixShm(shm) => alloc::format!("posix_shm:{:#x}:{}", shm.ino(), shm.name()),
        _ => match fd_path_opt {
            Some(p) => proc.vfs.getpath_nofirmlink(&p),
            None => alloc::format!("ino:{:#x}", stat_info.ino),
        },
    };
    let map_key = (vfs_id, target_key);

    if is_getlk {
        let conflict_opt = {
            let mut table = ADVISORY_BYTE_LOCKS.lock();
            let mut found = None;
            if let Some(entries) = table.get_mut(&map_key) {
                entries.retain(|r| is_advisory_lock_live(&proc.vfs, r));
                for rec in entries.iter() {
                    let owner_matches = if is_getlkpid && l_pid_in > 0 {
                        rec.owner_pid == l_pid_in as u32
                    } else {
                        rec.owner != owner
                    };
                    if owner_matches
                        && ranges_overlap(rec.start, rec.end, req_start, req_end)
                        && locks_conflict(rec.l_type, l_type)
                    {
                        let rep_pid = if is_getlkpid || matches!(rec.owner, LockOwner::PosixPid(_)) {
                            rec.owner_pid as i32
                        } else {
                            -1
                        };
                        found = Some((rec.start, rec.end, rep_pid, rec.l_type));
                        break;
                    }
                }
                if entries.is_empty() {
                    table.remove(&map_key);
                }
            }
            found
        };

        let mut out = [0u8; DARWIN_FLOCK_WIRE_LEN];
        out.copy_from_slice(&raw);
        if let Some((c_start, c_end, c_pid, c_type)) = conflict_opt {
            let c_len: i64 = if c_end == u64::MAX {
                0
            } else {
                i64::try_from((c_end - c_start).saturating_add(1)).unwrap_or(i64::MAX)
            };
            out[0..8].copy_from_slice(&(c_start as i64).to_le_bytes());
            out[8..16].copy_from_slice(&c_len.to_le_bytes());
            out[16..20].copy_from_slice(&c_pid.to_le_bytes());
            out[20..22].copy_from_slice(&c_type.to_le_bytes());
            out[22..24].copy_from_slice(&SEEK_SET_I16.to_le_bytes());
        } else {
            out[20..22].copy_from_slice(&F_UNLCK_DARWIN.to_le_bytes());
        }
        proc.task
            .vm
            .lock()
            .write_user_bytes(arg, &out)
            .map_err(|_| Errno::Efault)?;
        return Ok(0);
    }

    let mut table = ADVISORY_BYTE_LOCKS.lock();
    let mut entries = table.remove(&map_key).unwrap_or_default();
    entries.retain(|r| is_advisory_lock_live(&proc.vfs, r));

    if l_type == F_UNLCK_DARWIN {
        let updated = subtract_owner_range(entries, owner, req_start, req_end);
        if !updated.is_empty() {
            table.insert(map_key, updated);
        }
        return Ok(0);
    }

    let has_conflict = entries.iter().any(|rec| {
        rec.owner != owner
            && ranges_overlap(rec.start, rec.end, req_start, req_end)
            && locks_conflict(rec.l_type, l_type)
    });
    if has_conflict {
        if !entries.is_empty() {
            table.insert(map_key, entries);
        }
        return Err(if is_timeout {
            Errno::Etimedout
        } else {
            Errno::Eagain
        });
    }

    let mut updated = subtract_owner_range(entries, owner, req_start, req_end);
    updated.push(AdvisoryByteLock {
        owner,
        owner_pid: proc.pid,
        owner_fds: Arc::downgrade(&proc.fds),
        holders: alloc::vec![Arc::downgrade(&desc.file)],
        start: req_start,
        end: req_end,
        l_type,
    });
    let coalesced = coalesce_owner_locks(updated);
    if !coalesced.is_empty() {
        table.insert(map_key, coalesced);
    }
    Ok(0)
}

#[inline]
fn copyin_path_or_fd(proc: &BsdProcess, va_or_fd: u64, by_path: bool) -> BsdResult<String> {
    if by_path {
        copyin_cwd_path(proc, va_or_fd)
    } else {
        proc.fds.lock().get_fd_path(va_or_fd as i32)
    }
}

#[inline]
fn encode_stat64_with_overrides(
    proc: &BsdProcess,
    mut info: VfsStatInfo,
    path_ref: &str,
    follow_leaf: bool,
) -> [u8; 144] {
    if (info.mode & 0o170000) == 0o040000
        && !matches!(path_ref, "/private/var/db/mds" | "/var/db/mds")
    {
        if let Some(dir_perm) = proc.vfs.get_dir_mode_override(path_ref, follow_leaf) {
            info.mode = 0o040000 | (dir_perm & 0o7777);
        }
    }
    let dev_id = proc.vfs.fast_fsid0_for_path_ex(path_ref, follow_leaf);
    let st_fl = proc.vfs.get_path_bsd_flags(path_ref, follow_leaf);
    let owner_opt = proc.vfs.get_path_owner(path_ref, follow_leaf);
    let (uid, gid) = owner_opt.unwrap_or_else(|| {
        (
            proc.euid.load(Ordering::Acquire),
            proc.egid.load(Ordering::Acquire),
        )
    });
    let mut wire = encode_darwin_stat64_info(info, path_ref, dev_id, uid, gid, st_fl);
    if let Some((ov_u, ov_g)) = owner_opt {
        wire[16..20].copy_from_slice(&ov_u.to_le_bytes());
        wire[20..24].copy_from_slice(&ov_g.to_le_bytes());
    }
    wire
}

impl XnuSyscallRouter {
    pub(super) fn try_handle_fs_stat_attr_syscall(
        &self,
        proc: &Arc<BsdProcess>,
        num: u32,
        frame: &SyscallFrame,
        is_native: bool,
    ) -> Option<BsdResult<i64>> {
        let _ = is_native;
        let mut handled = true;
        let res: BsdResult<i64> = (|| match num {
            SYS_STAT64
            | SYS_LSTAT64
            | SYS_STAT64_EXTENDED
            | SYS_LSTAT64_EXTENDED
            | SYS_STAT
            | SYS_LSTAT
            | SYS_STAT_EXTENDED
            | SYS_LSTAT_EXTENDED => {
                let follow_leaf =
                    matches!(num, SYS_STAT64 | SYS_STAT64_EXTENDED | SYS_STAT | SYS_STAT_EXTENDED);
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let wire = encode_stat64_with_overrides(proc, info, &norm, follow_leaf);
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                if matches!(
                    num,
                    SYS_STAT64_EXTENDED | SYS_LSTAT64_EXTENDED | SYS_STAT_EXTENDED | SYS_LSTAT_EXTENDED
                ) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(
                        proc,
                        &norm,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    )?;
                }
                Ok(0)
            }
            SYS_FSTATAT64 | SYS_FSTATAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                let flag = frame.arg3_r10 as i32;
                let follow_leaf =
                    (flag & (AT_SYMLINK_NOFOLLOW_DARWIN | AT_SYMLINK_NOFOLLOW_ANY_DARWIN)) == 0;
                let info = proc.vfs.stat_path_ex(&norm, follow_leaf)?;
                let wire = encode_stat64_with_overrides(proc, info, &norm, follow_leaf);
                proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTAT64 | SYS_FSTAT64_EXTENDED | SYS_FSTAT | SYS_FSTAT_EXTENDED => {
                let fd = frame.arg0_rdi as i32;
                let (info, fd_path_opt) = {
                    let fds = proc.fds.lock();
                    (fds.stat_fd_ex(fd)?, fds.get_fd_path(fd).ok())
                };
                let p_ref = fd_path_opt.as_deref().unwrap_or("/");
                let wire = encode_stat64_with_overrides(proc, info, p_ref, false);
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                if matches!(num, SYS_FSTAT64_EXTENDED | SYS_FSTAT_EXTENDED) {
                    proc.vfs.phase21.kauth_acl_ext.handle_sys_xsecurity_readout(
                        proc,
                        p_ref,
                        frame.arg2_rdx,
                        frame.arg3_r10,
                    )?;
                }
                Ok(0)
            }

            SYS_STATFS64 | SYS_STATFS => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                let _ = proc.vfs.stat_path_ex(&norm, true)?;
                let wire = proc.vfs.statfs_for_path(&norm).encode_statfs64();
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_FSTATFS64 | SYS_FSTATFS => {
                let fd = frame.arg0_rdi as i32;
                let p = {
                    let fds = proc.fds.lock();
                    let _ = fds.stat_fd_ex(fd)?;
                    fds.get_fd_path(fd).unwrap_or_else(|_| String::from("/"))
                };
                let wire = proc.vfs.statfs_for_path(&p).encode_statfs64();
                proc.task.vm.lock().write_user_bytes(frame.arg1_rsi, &wire).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_GETFSSTAT64 | SYS_GETFSSTAT => {
                let raw_bufsize = frame.arg1_rsi as i32;
                if raw_bufsize < 0 {
                    return Err(Errno::Einval);
                }
                let (buf_va, bufsize) = (frame.arg0_rdi, raw_bufsize as usize);
                let mounts = proc.vfs.active_mount_entries();
                if buf_va == 0 {
                    return Ok(mounts.len() as i64);
                }
                let max_items = (bufsize / 2168).min(mounts.len());
                let mut vm = proc.task.vm.lock();
                for (i, m) in mounts.iter().take(max_items).enumerate() {
                    vm.write_user_bytes(buf_va + (i * 2168) as u64, &m.encode_statfs64())
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(max_items as i64)
            }

            SYS_GETATTRLIST | SYS_FGETATTRLIST | SYS_GETATTRLISTAT => {
                let (norm, alist_va, buf_va, buf_sz, opts) = if num == SYS_GETATTRLIST {
                    (copyin_cwd_path(proc, frame.arg0_rdi)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
                } else if num == SYS_FGETATTRLIST {
                    (proc.fds.lock().get_fd_path(frame.arg0_rdi as i32)?, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8)
                } else {
                    (copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?, frame.arg2_rdx, frame.arg3_r10, frame.arg4_r8 as usize, frame.arg5_r9)
                };
                let mut raw_al = [0u8; crate::vfs::attrlist::AttrListReq::SIZE];
                proc.task.vm.lock().read_user_into(alist_va, &mut raw_al).map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let packed = proc.vfs.pack_getattrlist_for_path(&norm, &alp, buf_sz, opts)?;
                let copy_len = buf_sz.min(packed.len());
                if copy_len > 0 {
                    proc.task.vm.lock().write_user_bytes(buf_va, &packed[..copy_len]).map_err(Errno::from_kern_return)?;
                }
                Ok(0)
            }
            SYS_SETATTRLIST => {
                let norm = copyin_cwd_path(proc, frame.arg0_rdi)?;
                proc.vfs.apply_setattrlist_for_path(
                    proc,
                    &norm,
                    frame.arg1_rsi,
                    frame.arg2_rdx,
                    frame.arg3_r10 as usize,
                    (frame.arg4_r8 as u32 & 0x1) == 0,
                )?;
                Ok(0)
            }
            SYS_FSETATTRLIST => {
                let fd = frame.arg0_rdi as i32;
                let p_opt = {
                    let fds = proc.fds.lock();
                    let _ = fds.stat_fd_ex(fd)?;
                    fds.get_fd_path(fd).ok()
                };
                if let Some(p) = p_opt {
                    proc.vfs.apply_setattrlist_for_path(proc, &p, frame.arg1_rsi, frame.arg2_rdx, frame.arg3_r10 as usize, false)?;
                }
                Ok(0)
            }
            SYS_SETATTRLISTAT => {
                let norm = copyin_dirfd_path(proc, frame.arg0_rdi as i32, frame.arg1_rsi)?;
                proc.vfs.apply_setattrlist_for_path(
                    proc,
                    &norm,
                    frame.arg2_rdx,
                    frame.arg3_r10,
                    frame.arg4_r8 as usize,
                    (frame.arg5_r9 as u32 & 0x1) == 0,
                )?;
                Ok(0)
            }
            SYS_GETATTRLISTBULK => {
                let mut raw_al = [0u8; crate::vfs::attrlist::AttrListReq::SIZE];
                proc.task.vm.lock().read_user_into(frame.arg1_rsi, &mut raw_al).map_err(Errno::from_kern_return)?;
                let alp = crate::vfs::attrlist::AttrListReq::decode(&raw_al)?;
                let (packed, count) = proc.fds.lock().read_getattrlistbulk(
                    frame.arg0_rdi as i32,
                    &alp,
                    frame.arg3_r10 as usize,
                    frame.arg4_r8,
                )?;
                if !packed.is_empty() {
                    proc.task.vm.lock().write_user_bytes(frame.arg2_rdx, &packed).map_err(Errno::from_kern_return)?;
                }
                Ok(count as i64)
            }

            SYS_GETXATTR | SYS_FGETXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_GETXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let (val_va, cap, pos, opts) = (frame.arg2_rdx, frame.arg3_r10 as usize, frame.arg4_r8 as usize, frame.arg5_r9 as i32);
                let data = proc.vfs.get_xattr(&path, &attr_name, opts)?;
                let slice = if pos < data.len() { &data[pos..] } else { &[] };
                if val_va == 0 {
                    return Ok(slice.len() as i64);
                }
                if cap < slice.len() {
                    return Err(Errno::Erange);
                }
                if !slice.is_empty() {
                    proc.task.vm.lock().write_user_bytes(val_va, slice).map_err(Errno::from_kern_return)?;
                }
                Ok(slice.len() as i64)
            }
            SYS_SETXATTR | SYS_FSETXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_SETXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                let (val_va, sz, opts) = (frame.arg2_rdx, (frame.arg3_r10 as usize).min(65536), frame.arg5_r9 as i32);
                let val = if sz > 0 && val_va != 0 {
                    proc.task.vm.lock().read_user_bytes(val_va, sz).map_err(Errno::from_kern_return)?
                } else {
                    Vec::new()
                };
                proc.vfs.set_xattr(&path, &attr_name, val, opts)?;
                Ok(0)
            }
            SYS_REMOVEXATTR | SYS_FREMOVEXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_REMOVEXATTR)?;
                let attr_name = proc.task.vm.lock().read_user_cstring(frame.arg1_rsi, 128).map_err(Errno::from_kern_return)?;
                proc.vfs.remove_xattr(&path, &attr_name, frame.arg2_rdx as i32)?;
                Ok(0)
            }
            SYS_LISTXATTR | SYS_FLISTXATTR => {
                let path = copyin_path_or_fd(proc, frame.arg0_rdi, num == SYS_LISTXATTR)?;
                let (buf_va, cap, opts) = (frame.arg1_rsi, frame.arg2_rdx as usize, frame.arg3_r10 as i32);
                let blob = proc.vfs.list_xattrs_nul_blob(&path, opts)?;
                if buf_va == 0 {
                    return Ok(blob.len() as i64);
                }
                if cap < blob.len() {
                    return Err(Errno::Erange);
                }
                if !blob.is_empty() {
                    proc.task.vm.lock().write_user_bytes(buf_va, &blob).map_err(Errno::from_kern_return)?;
                }
                Ok(blob.len() as i64)
            }

            SYS_PATHCONF | SYS_FPATHCONF => Ok(match frame.arg1_rsi as i32 {
                4 => 255,
                5 => 1024,
                6 => 16384,
                11 => 1,
                _ => 1024,
            }),
            SYS_FSGETPATH | SYS_FSGETPATH_EXT => proc.vfs.handle_sys_fsgetpath(
                proc,
                frame.arg0_rdi,
                frame.arg1_rsi as usize,
                frame.arg2_rdx,
                frame.arg3_r10,
                if num == SYS_FSGETPATH_EXT { frame.arg4_r8 } else { 0 },
            ),
            SYS_FSCTL | SYS_FFSCTL => {
                super::super::fsctl::handle_fsctl_or_ffsctl(proc, frame, num == SYS_FFSCTL)
            }

            SYS_GETDIRENTRIES64 => {
                let bufsize = (frame.arg2_rdx as usize).min(65536);
                let (bytes, base_off) = proc.fds.lock().read_direntries64(frame.arg0_rdi as i32, bufsize)?;
                let mut vm = proc.task.vm.lock();
                if !bytes.is_empty() {
                    vm.write_user_bytes(frame.arg1_rsi, &bytes).map_err(Errno::from_kern_return)?;
                }
                if frame.arg3_r10 != 0 {
                    vm.write_user_bytes(frame.arg3_r10, &base_off.to_le_bytes()).map_err(Errno::from_kern_return)?;
                }
                Ok(bytes.len() as i64)
            }

            SYS_DUP => Ok(proc.fds.lock().dup_from(frame.arg0_rdi as i32, 0)? as i64),
            SYS_DUP2 => Ok(proc.fds.lock().dup2(frame.arg0_rdi as i32, frame.arg1_rsi as i32)? as i64),

            SYS_FCNTL | SYS_FCNTL_NOCANCEL => {
                let (fd, cmd, arg) = (frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx);
                match cmd {
                    F_DUPFD | F_DUPFD_CLOEXEC => {
                        Ok(proc.fds.lock().dup_from_ex(fd, (arg as i32).max(0), cmd == F_DUPFD_CLOEXEC)? as i64)
                    }
                    F_GETFD => Ok(proc.fds.lock().get_cloexec_flags(fd)? as i64),
                    F_SETFD => {
                        proc.fds.lock().set_cloexec_flags(fd, arg as u32)?;
                        Ok(0)
                    }
                    F_GETFL => Ok(proc.fds.lock().get_fd_flags(fd)? as i64),
                    F_SETFL => {
                        proc.fds.lock().set_fd_flags(fd, arg as i32)?;
                        Ok(0)
                    }
                    F_GETLK_DARWIN
                    | F_SETLK_DARWIN
                    | F_SETLKW_DARWIN
                    | F_SETLKWTIMEOUT_DARWIN
                    | F_GETLKPID_DARWIN
                    | F_OFD_SETLK_DARWIN
                    | F_OFD_SETLKW_DARWIN
                    | F_OFD_GETLK_DARWIN
                    | F_OFD_SETLKWTIMEOUT_DARWIN
                    | F_OFD_GETLKPID_DARWIN => handle_fcntl_advisory_lock(proc, fd, cmd, arg),
                    crate::macos_cli_go_py_consts::F_SETNOSIGPIPE_DARWIN => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .set_fd_nosigpipe(proc.pid, fd, (arg as i32) != 0);
                        Ok(0)
                    }
                    crate::macos_cli_go_py_consts::F_GETNOSIGPIPE_DARWIN => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(crate::macos_cli_go_py::GLOBAL_MACOS_CLI_GO_PY_PARITY
                            .get_fd_nosigpipe(proc.pid, fd) as i64)
                    }
                    F_GETPATH | F_GETPATH_NOFIRMLINK => {
                        let raw_p = proc.fds.lock().get_fd_path(fd)?;
                        let p = if cmd == F_GETPATH_NOFIRMLINK { proc.vfs.getpath_nofirmlink(&raw_p) } else { raw_p };
                        let mut bytes = p.into_bytes();
                        bytes.push(0);
                        proc.task.vm.lock().write_user_bytes(arg, &bytes).map_err(Errno::from_kern_return)?;
                        Ok(0)
                    }
                    F_ADDSIGS
                    | F_ADDFILESIGS
                    | F_ADDFILESIGS_FOR_DYLD_SIM
                    | F_ADDFILESIGS_RETURN
                    | F_ADDFILESIGS_INFO => {
                        let info = proc.fds.lock().stat_fd_ex(fd)?;
                        if (cmd == F_ADDFILESIGS_RETURN || cmd == F_ADDFILESIGS_INFO) && arg != 0 {
                            let covered_end: u64 = info.size.max(0x4000_0000);
                            proc.task.vm.lock().write_user_bytes(arg, &covered_end.to_le_bytes()).map_err(Errno::from_kern_return)?;
                        }
                        Ok(0)
                    }
                    F_CHECK_LV
                    | F_SPECULATIVE_READ
                    | F_FINDSIGS
                    | F_RDADVISE
                    | F_NOCACHE
                    | F_GLOBAL_NOCACHE
                    | F_SINGLE_WRITER => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        Ok(0)
                    }
                    F_FULLFSYNC | F_BARRIERFSYNC => {
                        proc.fds.lock().fsync_fd(fd)?;
                        Ok(0)
                    }
                    _ => {
                        let _ = proc.fds.lock().get_fd_flags(fd)?;
                        if cmd >= 40 { Ok(0) } else { Err(Errno::Einval) }
                    }
                }
            }

            _ => {
                handled = false;
                Ok(0)
            }
        })();
        if handled { Some(res) } else { None }
    }
}
