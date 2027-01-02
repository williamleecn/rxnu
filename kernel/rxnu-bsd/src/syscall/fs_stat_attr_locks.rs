//! Darwin `fcntl` POSIX & Open-File-Description (`F_OFD_*`) Advisory Byte-Range Record Locking.

use super::*;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_hal::sync::IrqRwLock;

pub(super) const F_GETLK_DARWIN: i32 = 7;
pub(super) const F_SETLK_DARWIN: i32 = 8;
pub(super) const F_SETLKW_DARWIN: i32 = 9;
pub(super) const F_SETLKWTIMEOUT_DARWIN: i32 = 10;
pub(super) const F_GETLKPID_DARWIN: i32 = 66;
pub(super) const F_OFD_SETLK_DARWIN: i32 = 90;
pub(super) const F_OFD_SETLKW_DARWIN: i32 = 91;
pub(super) const F_OFD_GETLK_DARWIN: i32 = 92;
pub(super) const F_OFD_SETLKWTIMEOUT_DARWIN: i32 = 93;
pub(super) const F_OFD_GETLKPID_DARWIN: i32 = 94;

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
    owner_fds: Weak<crate::proc::ProcRwField<crate::vfs::FdTable>>,
    holders: Vec<Weak<crate::vfs::OpenFile>>,
    start: u64,
    end: u64,
    l_type: i16,
}

type AdvisoryLockMap = BTreeMap<(usize, String), Vec<AdvisoryByteLock>>;

const ADVISORY_LOCK_SHARDS: usize = 32;

/// Global count of active advisory byte-range lock records across all 32 shards.
/// Enables zero-lock O(1) empty fast-paths for `F_GETLK`/`F_OFD_GETLK` and unlock/sweep paths.
static ACTIVE_ADVISORY_LOCK_COUNT: AtomicUsize = AtomicUsize::new(0);

#[repr(align(64))]
struct AdvisoryLockShard {
    locks: IrqRwLock<AdvisoryLockMap>,
    count: AtomicUsize,
}

const _: () = assert!(core::mem::align_of::<AdvisoryLockShard>() == 64);

impl AdvisoryLockShard {
    const fn new() -> Self {
        Self {
            locks: IrqRwLock::new(BTreeMap::new()),
            count: AtomicUsize::new(0),
        }
    }
}

#[inline]
fn saturating_sub_atomic(counter: &AtomicUsize, delta: usize) {
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        let next = cur.saturating_sub(delta);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

#[inline]
fn update_lock_counts(shard: &AdvisoryLockShard, old_len: usize, new_len: usize) {
    if new_len > old_len {
        let delta = new_len - old_len;
        shard.count.fetch_add(delta, Ordering::Release);
        ACTIVE_ADVISORY_LOCK_COUNT.fetch_add(delta, Ordering::Release);
    } else if old_len > new_len {
        let delta = old_len - new_len;
        saturating_sub_atomic(&shard.count, delta);
        saturating_sub_atomic(&ACTIVE_ADVISORY_LOCK_COUNT, delta);
    }
}

static ADVISORY_BYTE_LOCKS: [AdvisoryLockShard; ADVISORY_LOCK_SHARDS] = [
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
    AdvisoryLockShard::new(), AdvisoryLockShard::new(),
];

#[inline]
fn fnv1a_64_path_shard(path: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in path.as_bytes() {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    (hash as usize) & (ADVISORY_LOCK_SHARDS - 1)
}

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
    if vfs.exited_children.read().contains_key(&rec.owner_pid) {
        return false;
    }
    vfs.proc_signals
        .read()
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

pub(super) fn handle_fcntl_advisory_lock(
    proc: &Arc<BsdProcess>,
    fd: i32,
    cmd: i32,
    arg: u64,
) -> BsdResult<i64> {
    let (desc, stat_info, fd_path_opt) = {
        let fds = proc.fds.read();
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
    if is_timeout {
        let ts = proc
            .task
            .vm
            .lock()
            .read_user_bytes(arg.saturating_add(24), 16)
            .map_err(|_| Errno::Efault)?;
        let tv_sec = i64::from_le_bytes(ts[0..8].try_into().unwrap());
        let tv_nsec = i64::from_le_bytes(ts[8..16].try_into().unwrap());
        if tv_sec < 0 || !(0..1_000_000_000).contains(&tv_nsec) {
            return Err(Errno::Einval);
        }
    }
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
    let shard_idx = fnv1a_64_path_shard(&target_key);
    let map_key = (vfs_id, target_key);

    let shard = &ADVISORY_BYTE_LOCKS[shard_idx];

    if is_getlk {
        let conflict_opt = if ACTIVE_ADVISORY_LOCK_COUNT.load(Ordering::Acquire) == 0
            || shard.count.load(Ordering::Acquire) == 0
        {
            None
        } else {
            let table = shard.locks.read();
            let mut found = None;
            if let Some(entries) = table.get(&map_key) {
                for rec in entries.iter() {
                    if !is_advisory_lock_live(&proc.vfs, rec) {
                        continue;
                    }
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

    if l_type == F_UNLCK_DARWIN
        && (ACTIVE_ADVISORY_LOCK_COUNT.load(Ordering::Acquire) == 0
            || shard.count.load(Ordering::Acquire) == 0)
    {
        return Ok(0);
    }

    let mut table = shard.locks.write();
    let mut entries = table.remove(&map_key).unwrap_or_default();
    let old_len = entries.len();
    entries.retain(|r| is_advisory_lock_live(&proc.vfs, r));

    if l_type == F_UNLCK_DARWIN {
        let updated = subtract_owner_range(entries, owner, req_start, req_end);
        let new_len = updated.len();
        if !updated.is_empty() {
            table.insert(map_key, updated);
        }
        update_lock_counts(shard, old_len, new_len);
        return Ok(0);
    }

    let has_conflict = entries.iter().any(|rec| {
        rec.owner != owner
            && ranges_overlap(rec.start, rec.end, req_start, req_end)
            && locks_conflict(rec.l_type, l_type)
    });
    if has_conflict {
        let new_len = entries.len();
        if !entries.is_empty() {
            table.insert(map_key, entries);
        }
        update_lock_counts(shard, old_len, new_len);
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
    let new_len = coalesced.len();
    if !coalesced.is_empty() {
        table.insert(map_key, coalesced);
    }
    update_lock_counts(shard, old_len, new_len);
    Ok(0)
}

