#![forbid(unsafe_code)]

//! Stage M101 (`v19.1.0`) — Darwin System V Semaphore Sets (`#254 semctl`, `#255 semget`,
//! `#256 semop`, `#251 semsys`), Atomic Multi-Operation Pre-Check & Per-Process `SEM_UNDO`
//! Exit Rollback Engine, and `sysctl kern.sysv_sem_summary` (`[1, 182]`) Subsystem.

pub use crate::sysv_sem_consts::*;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::sync::IrqRwLock;
use rxnu_hal::time::monotonic_ns;

use crate::errno::Errno;
use crate::proc::BsdProcess;

/// Architectural Ring 3 syscall frame alias (`rxnu_hal::arch::SyscallFrame`).
pub type TrapFrame = rxnu_hal::arch::SyscallFrame;

#[inline]
fn current_unix_sec_u64() -> u64 {
    SYSV_SEM_UNIX_EPOCH_BASE_SEC.saturating_add(monotonic_ns() / SYSV_SEM_NS_PER_SEC)
}

#[derive(Debug, Clone, Copy, Default)]
struct SysvSemaphore {
    semval: u16,
    sempid: u32,
    semncnt: u16,
    semzcnt: u16,
}

#[derive(Debug, Clone)]
struct SysvSemSet {
    uid: u32,
    gid: u32,
    cuid: u32,
    cgid: u32,
    mode: u16,
    seq: u16,
    key: i32,
    otime: u64,
    ctime: u64,
    sems: Vec<SysvSemaphore>,
}

impl SysvSemSet {
    fn to_wire_ds(&self) -> User64SemidDsWire {
        User64SemidDsWire {
            uid: self.uid,
            gid: self.gid,
            cuid: self.cuid,
            cgid: self.cgid,
            mode: self.mode,
            seq: self.seq,
            key: self.key,
            sem_nsems: self.sems.len() as u16,
            sem_otime: self.otime as i64,
            sem_ctime: self.ctime as i64,
            ..User64SemidDsWire::default()
        }
    }
}

struct SysvSemTable {
    next_semid: i32,
    next_seq: u16,
    sets: BTreeMap<i32, SysvSemSet>,
    key_to_semid: BTreeMap<i32, i32>,
    proc_undos: BTreeMap<u32, BTreeMap<(i32, u16), i32>>,
}

impl SysvSemTable {
    fn purge_undo_for_semid(&mut self, semid: i32) {
        for entries in self.proc_undos.values_mut() {
            entries.retain(|&(id, _), _| id != semid);
        }
        self.proc_undos.retain(|_, entries| !entries.is_empty());
    }

    fn purge_undo_for_sem(&mut self, semid: i32, sem_num: u16) {
        for entries in self.proc_undos.values_mut() {
            entries.remove(&(semid, sem_num));
        }
        self.proc_undos.retain(|_, entries| !entries.is_empty());
    }
}

/// Kernel-wide Darwin System V Semaphore Sets (`#251`, `#254..#256`) & Per-Process `SEM_UNDO`
/// Exit Rollback Subsystem (`xnu/bsd/kern/sysv_sem.c`).
pub struct SysvSemSubsystem {
    inner: IrqRwLock<SysvSemTable>,
    semget_calls: AtomicU64,
    semop_calls: AtomicU64,
    semctl_calls: AtomicU64,
    undo_ops: AtomicU64,
    exit_rollbacks: AtomicU64,
}

impl Default for SysvSemSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SysvSemSubsystem {
    /// Creates an empty `SysvSemSubsystem` with monotonic `semid >= 100` and zeroed counters.
    pub const fn new() -> Self {
        Self {
            inner: IrqRwLock::new(SysvSemTable {
                next_semid: SYSV_SEMID_BASE,
                next_seq: 1,
                sets: BTreeMap::new(),
                key_to_semid: BTreeMap::new(),
                proc_undos: BTreeMap::new(),
            }),
            semget_calls: AtomicU64::new(0),
            semop_calls: AtomicU64::new(0),
            semctl_calls: AtomicU64::new(0),
            undo_ops: AtomicU64::new(0),
            exit_rollbacks: AtomicU64::new(0),
        }
    }

    fn check_perm(set: &SysvSemSet, uid: u32, gid: u32, want_r: bool, want_a: bool) -> Result<(), Errno> {
        if uid == SYSV_SEM_SUPERUSER_UID {
            return Ok(());
        }
        let shift = if uid == set.uid || uid == set.cuid {
            SYSV_SEM_PERM_OWNER_SHIFT
        } else if gid == set.gid || gid == set.cgid {
            SYSV_SEM_PERM_GROUP_SHIFT
        } else {
            SYSV_SEM_PERM_OTHER_SHIFT
        };
        let granted = (set.mode >> shift) & SYSV_SEM_CLASS_MASK;
        let needed = (if want_r { SYSV_SEM_READ_BIT } else { 0 })
            | (if want_a { SYSV_SEM_ALTER_BIT } else { 0 });
        if (granted & needed) != needed {
            return Err(Errno::Eacces);
        }
        Ok(())
    }

    #[inline]
    fn check_owner_or_root(set: &SysvSemSet, uid: u32) -> Result<(), Errno> {
        if uid != SYSV_SEM_SUPERUSER_UID && uid != set.uid && uid != set.cuid {
            return Err(Errno::Eperm);
        }
        Ok(())
    }

    #[inline]
    fn record_undo_step(undo: &mut BTreeMap<u16, i32>, sem_num: u16, delta: i32) -> Result<(), Errno> {
        let cur_adj = *undo.get(&sem_num).unwrap_or(&0);
        let next_adj = cur_adj.checked_sub(delta).ok_or(Errno::Erange)?;
        if next_adj.unsigned_abs() > (SEMAEM as u32) {
            return Err(Errno::Erange);
        }
        undo.insert(sem_num, next_adj);
        Ok(())
    }

    fn read_single_sem<T>(
        &self,
        uid: u32,
        gid: u32,
        semid: i32,
        semnum: usize,
        proj: impl FnOnce(&SysvSemaphore) -> T,
    ) -> Result<T, Errno> {
        let g = self.inner.read();
        let set = g.sets.get(&semid).ok_or(Errno::Einval)?;
        let sem = set.sems.get(semnum).ok_or(Errno::Einval)?;
        Self::check_perm(set, uid, gid, true, false)?;
        let out = proj(sem);
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    #[inline]
    fn read_user(proc: &BsdProcess, uptr: u64, len: usize) -> Result<Vec<u8>, Errno> {
        proc.task.vm.lock().read_user_bytes(uptr, len).map_err(Errno::from_kern_return)
    }

    #[inline]
    fn write_user(proc: &BsdProcess, uptr: u64, data: &[u8]) -> Result<(), Errno> {
        proc.task.vm.lock().write_user_bytes(uptr, data).map_err(Errno::from_kern_return)
    }

    /// Direct Rust-level `#255 semget(key, nsems, semflg)` implementation.
    pub fn semget_raw(&self, uid: u32, gid: u32, key: i32, nsems: i32, semflg: i32) -> Result<i32, Errno> {
        let mut g = self.inner.write();
        if key != IPC_PRIVATE {
            if let Some(&existing_id) = g.key_to_semid.get(&key) {
                if let Some(set) = g.sets.get(&existing_id) {
                    if (semflg & IPC_CREAT) != 0 && (semflg & IPC_EXCL) != 0 {
                        return Err(Errno::Eexist);
                    }
                    if nsems < 0 || (nsems > 0 && (nsems as usize) > set.sems.len()) {
                        return Err(Errno::Einval);
                    }
                    let req_mode = (semflg as u16) & SYSV_SEM_PERM_MODE_MASK;
                    Self::check_perm(
                        set,
                        uid,
                        gid,
                        (req_mode & SYSV_SEM_ANY_READ_MASK) != 0,
                        (req_mode & SYSV_SEM_ANY_ALTER_MASK) != 0,
                    )?;
                    drop(g);
                    self.semget_calls.fetch_add(1, Ordering::Relaxed);
                    return Ok(existing_id);
                }
                g.key_to_semid.remove(&key);
            }
            if (semflg & IPC_CREAT) == 0 {
                return Err(Errno::Enoent);
            }
        }

        if nsems <= 0 || (nsems as usize) > SEMMSL {
            return Err(Errno::Einval);
        }
        if g.sets.len() >= SEMMNI {
            return Err(Errno::Enospc);
        }

        let mut semid = g.next_semid.max(SYSV_SEMID_BASE);
        while g.sets.contains_key(&semid) {
            semid = semid.checked_add(1).ok_or(Errno::Enospc)?;
        }
        g.next_semid = semid.saturating_add(1).max(SYSV_SEMID_BASE);
        let seq = g.next_seq;
        g.next_seq = g.next_seq.wrapping_add(1).max(1);

        let set = SysvSemSet {
            uid,
            gid,
            cuid: uid,
            cgid: gid,
            mode: (semflg as u16) & SYSV_SEM_PERM_MODE_MASK,
            seq,
            key,
            otime: 0,
            ctime: current_unix_sec_u64(),
            sems: vec![SysvSemaphore::default(); nsems as usize],
        };
        if key != IPC_PRIVATE {
            g.key_to_semid.insert(key, semid);
        }
        g.sets.insert(semid, set);
        drop(g);

        self.semget_calls.fetch_add(1, Ordering::Relaxed);
        Ok(semid)
    }

    /// Direct Rust-level `#256 semop(semid, sops, nsops)` atomic batch engine with `SEM_UNDO`.
    pub fn semop_raw(
        &self,
        pid: u32,
        uid: u32,
        gid: u32,
        semid: i32,
        ops: &[SemOpDesc],
        now_sec: u64,
    ) -> Result<(), Errno> {
        if ops.is_empty() {
            return Err(Errno::Einval);
        }
        if ops.len() > SEMOPM {
            return Err(Errno::E2big);
        }

        let mut g = self.inner.write();
        let (mut working_vals, mut working_undo) = {
            let set = g.sets.get(&semid).ok_or(Errno::Einval)?;
            let nsems = set.sems.len();
            let (mut want_r, mut want_a) = (false, false);
            for op in ops {
                if (op.sem_num as usize) >= nsems {
                    return Err(Errno::Efbig);
                }
                if op.sem_op == 0 {
                    want_r = true;
                } else {
                    want_a = true;
                }
            }
            Self::check_perm(set, uid, gid, want_r, want_a)?;

            let vals: Vec<u16> = set.sems.iter().map(|s| s.semval).collect();
            let mut undo_map = BTreeMap::new();
            if let Some(proc_map) = g.proc_undos.get(&pid) {
                for op in ops {
                    if (op.sem_flg & SEM_UNDO) != 0 {
                        if let Some(&adj) = proc_map.get(&(semid, op.sem_num)) {
                            undo_map.insert(op.sem_num, adj);
                        }
                    }
                }
            }
            (vals, undo_map)
        };

        let mut undo_count: u64 = 0;
        for op in ops {
            let idx = op.sem_num as usize;
            let cur = working_vals[idx] as i32;
            let delta = op.sem_op as i32;
            if delta > 0 {
                let next = cur.checked_add(delta).ok_or(Errno::Erange)?;
                if next > (SEMVMX as i32) {
                    return Err(Errno::Erange);
                }
                if (op.sem_flg & SEM_UNDO) != 0 {
                    Self::record_undo_step(&mut working_undo, op.sem_num, delta)?;
                    undo_count += 1;
                }
                working_vals[idx] = next as u16;
            } else if delta < 0 {
                let next = cur.checked_add(delta).ok_or(Errno::Eagain)?;
                if next < 0 {
                    return Err(Errno::Eagain);
                }
                if (op.sem_flg & SEM_UNDO) != 0 {
                    Self::record_undo_step(&mut working_undo, op.sem_num, delta)?;
                    undo_count += 1;
                }
                working_vals[idx] = next as u16;
            } else {
                if cur != 0 {
                    return Err(Errno::Eagain);
                }
                if (op.sem_flg & SEM_UNDO) != 0 {
                    undo_count += 1;
                }
            }
        }

        if !working_undo.is_empty() {
            let proc_entry = g.proc_undos.entry(pid).or_default();
            for (sem_num, adj) in working_undo {
                if adj == 0 {
                    proc_entry.remove(&(semid, sem_num));
                } else {
                    proc_entry.insert((semid, sem_num), adj);
                }
            }
            if proc_entry.is_empty() {
                g.proc_undos.remove(&pid);
            }
        }

        let set = g.sets.get_mut(&semid).ok_or(Errno::Einval)?;
        for (idx, &val) in working_vals.iter().enumerate() {
            set.sems[idx].semval = val;
        }
        for op in ops {
            set.sems[op.sem_num as usize].sempid = pid;
        }
        set.otime = now_sec;
        drop(g);

        self.semop_calls.fetch_add(1, Ordering::Relaxed);
        if undo_count > 0 {
            self.undo_ops.fetch_add(undo_count, Ordering::Relaxed);
        }
        Ok(())
    }

    /// `#254 semctl(semid, semnum, GETVAL)`.
    pub fn semctl_getval(&self, uid: u32, gid: u32, semid: i32, semnum: usize) -> Result<u16, Errno> {
        self.read_single_sem(uid, gid, semid, semnum, |s| s.semval)
    }

    /// `#254 semctl(semid, semnum, SETVAL, val)` — updates `semval` and clears `(semid, semnum)` `SEM_UNDO`.
    pub fn semctl_setval(&self, uid: u32, gid: u32, semid: i32, semnum: usize, val: i32, now_sec: u64) -> Result<(), Errno> {
        if val < 0 || val > (SEMVMX as i32) {
            return Err(Errno::Erange);
        }
        let mut g = self.inner.write();
        {
            let set = g.sets.get_mut(&semid).ok_or(Errno::Einval)?;
            if semnum >= set.sems.len() {
                return Err(Errno::Einval);
            }
            Self::check_perm(set, uid, gid, false, true)?;
            set.sems[semnum].semval = val as u16;
            set.ctime = now_sec;
        }
        g.purge_undo_for_sem(semid, semnum as u16);
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// `#254 semctl(semid, semnum, GETPID)`.
    pub fn semctl_getpid(&self, uid: u32, gid: u32, semid: i32, semnum: usize) -> Result<u32, Errno> {
        self.read_single_sem(uid, gid, semid, semnum, |s| s.sempid)
    }

    /// `#254 semctl(semid, semnum, GETNCNT)`.
    pub fn semctl_getncnt(&self, uid: u32, gid: u32, semid: i32, semnum: usize) -> Result<u16, Errno> {
        self.read_single_sem(uid, gid, semid, semnum, |s| s.semncnt)
    }

    /// `#254 semctl(semid, semnum, GETZCNT)`.
    pub fn semctl_getzcnt(&self, uid: u32, gid: u32, semid: i32, semnum: usize) -> Result<u16, Errno> {
        self.read_single_sem(uid, gid, semid, semnum, |s| s.semzcnt)
    }

    /// `#254 semctl(semid, 0, GETALL)`.
    pub fn semctl_getall(&self, uid: u32, gid: u32, semid: i32) -> Result<Vec<u16>, Errno> {
        let g = self.inner.read();
        let set = g.sets.get(&semid).ok_or(Errno::Einval)?;
        Self::check_perm(set, uid, gid, true, false)?;
        let out: Vec<u16> = set.sems.iter().map(|s| s.semval).collect();
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(out)
    }

    /// `#254 semctl(semid, 0, SETALL, array)` — updates all `semval`s and clears `semid` `SEM_UNDO`.
    pub fn semctl_setall(&self, uid: u32, gid: u32, semid: i32, vals: &[u16], now_sec: u64) -> Result<(), Errno> {
        let mut g = self.inner.write();
        {
            let set = g.sets.get_mut(&semid).ok_or(Errno::Einval)?;
            if vals.len() != set.sems.len() {
                return Err(Errno::Einval);
            }
            Self::check_perm(set, uid, gid, false, true)?;
            if vals.iter().any(|&v| v > SEMVMX) {
                return Err(Errno::Erange);
            }
            for (sem, &v) in set.sems.iter_mut().zip(vals.iter()) {
                sem.semval = v;
            }
            set.ctime = now_sec;
        }
        g.purge_undo_for_semid(semid);
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// `#254 semctl(semid, 0, IPC_STAT)` returning the 88-byte LP64 `user64_semid_ds` buffer.
    pub fn semctl_stat_bytes(&self, uid: u32, gid: u32, semid: i32) -> Result<[u8; USER64_SEMID_DS_SIZE], Errno> {
        let g = self.inner.read();
        let set = g.sets.get(&semid).ok_or(Errno::Einval)?;
        Self::check_perm(set, uid, gid, true, false)?;
        let raw = set.to_wire_ds().encode();
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(raw)
    }

    /// `#254 semctl(semid, 0, IPC_SET)` updating `uid`, `gid`, and `mode & 0o777`.
    pub fn semctl_set_perm(&self, uid: u32, semid: i32, new_uid: u32, new_gid: u32, new_mode: u16, now_sec: u64) -> Result<(), Errno> {
        let mut g = self.inner.write();
        let set = g.sets.get_mut(&semid).ok_or(Errno::Einval)?;
        Self::check_owner_or_root(set, uid)?;
        set.uid = new_uid;
        set.gid = new_gid;
        set.mode = new_mode & SYSV_SEM_PERM_MODE_MASK;
        set.ctime = now_sec;
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// `#254 semctl(semid, 0, IPC_RMID)` removing the semaphore set and purging its `SEM_UNDO` entries.
    pub fn semctl_rmid(&self, uid: u32, semid: i32) -> Result<(), Errno> {
        let mut g = self.inner.write();
        let key = {
            let set = g.sets.get(&semid).ok_or(Errno::Einval)?;
            Self::check_owner_or_root(set, uid)?;
            set.key
        };
        g.sets.remove(&semid);
        if key != IPC_PRIVATE && g.key_to_semid.get(&key) == Some(&semid) {
            g.key_to_semid.remove(&key);
        }
        g.purge_undo_for_semid(semid);
        drop(g);
        self.semctl_calls.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Atomically rolls back all accumulated `SEM_UNDO` `semadj` entries for exiting `pid`.
    pub fn on_process_exit(&self, pid: u32) -> usize {
        let mut g = self.inner.write();
        let Some(entries) = g.proc_undos.remove(&pid) else {
            return 0;
        };
        let now = current_unix_sec_u64();
        let mut rolled_back = 0usize;
        for ((semid, sem_num), adj) in entries {
            if adj == 0 {
                continue;
            }
            if let Some(set) = g.sets.get_mut(&semid) {
                if let Some(sem) = set.sems.get_mut(sem_num as usize) {
                    sem.semval = ((sem.semval as i64) + (adj as i64)).clamp(0, SEMVMX as i64) as u16;
                    sem.sempid = pid;
                    set.otime = now;
                    rolled_back += 1;
                }
            }
        }
        drop(g);
        if rolled_back > 0 {
            self.exit_rollbacks.fetch_add(rolled_back as u64, Ordering::Relaxed);
        }
        rolled_back
    }

    /// Handles Darwin BSD `#255 semget(key_t key, int nsems, int semflg)`.
    pub fn handle_sys_semget(&self, proc: &BsdProcess, frame: &TrapFrame) -> Result<u64, Errno> {
        let uid = proc.euid.load(Ordering::Acquire);
        let gid = proc.egid.load(Ordering::Acquire);
        let id = self.semget_raw(uid, gid, frame.arg0_rdi as i32, frame.arg1_rsi as i32, frame.arg2_rdx as i32)?;
        Ok(id as u64)
    }

    /// Handles Darwin BSD `#256 semop(int semid, struct sembuf *sops, size_t nsops)`.
    pub fn handle_sys_semop(&self, proc: &BsdProcess, frame: &TrapFrame) -> Result<u64, Errno> {
        let semid = frame.arg0_rdi as i32;
        let sops_va = frame.arg1_rsi;
        let nsops = frame.arg2_rdx as usize;
        if nsops == 0 {
            return Err(Errno::Einval);
        }
        if nsops > SEMOPM {
            return Err(Errno::E2big);
        }
        if sops_va == 0 {
            return Err(Errno::Efault);
        }
        let raw = Self::read_user(proc, sops_va, nsops * SEMBUF_SIZE)?;
        let mut ops = Vec::with_capacity(nsops);
        for chunk in raw.chunks_exact(SEMBUF_SIZE) {
            ops.push(SemOpDesc::decode(chunk).ok_or(Errno::Einval)?);
        }
        let uid = proc.euid.load(Ordering::Acquire);
        let gid = proc.egid.load(Ordering::Acquire);
        self.semop_raw(proc.pid, uid, gid, semid, &ops, current_unix_sec_u64())?;
        Ok(0)
    }

    /// Handles Darwin BSD `#254 semctl(int semid, int semnum, int cmd, union semun arg)`.
    pub fn handle_sys_semctl(&self, proc: &BsdProcess, frame: &TrapFrame) -> Result<u64, Errno> {
        let semid = frame.arg0_rdi as i32;
        let semnum_i32 = frame.arg1_rsi as i32;
        let cmd = frame.arg2_rdx as i32;
        let arg = frame.arg3_r10;
        let uid = proc.euid.load(Ordering::Acquire);
        let gid = proc.egid.load(Ordering::Acquire);
        let now = current_unix_sec_u64();

        match cmd {
            IPC_RMID => self.semctl_rmid(uid, semid).map(|()| 0),
            IPC_SET => {
                if arg == 0 {
                    return Err(Errno::Efault);
                }
                let raw = Self::read_user(proc, arg, USER64_SEMID_DS_SIZE)?;
                let ds = User64SemidDsWire::decode(&raw).ok_or(Errno::Einval)?;
                self.semctl_set_perm(uid, semid, ds.uid, ds.gid, ds.mode, now).map(|()| 0)
            }
            IPC_STAT => {
                if arg == 0 {
                    return Err(Errno::Efault);
                }
                let wire = self.semctl_stat_bytes(uid, gid, semid)?;
                Self::write_user(proc, arg, &wire).map(|()| 0)
            }
            GETNCNT => {
                let idx = usize::try_from(semnum_i32).map_err(|_| Errno::Einval)?;
                self.semctl_getncnt(uid, gid, semid, idx).map(|v| v as u64)
            }
            GETPID => {
                let idx = usize::try_from(semnum_i32).map_err(|_| Errno::Einval)?;
                self.semctl_getpid(uid, gid, semid, idx).map(|v| v as u64)
            }
            GETVAL => {
                let idx = usize::try_from(semnum_i32).map_err(|_| Errno::Einval)?;
                self.semctl_getval(uid, gid, semid, idx).map(|v| v as u64)
            }
            GETZCNT => {
                let idx = usize::try_from(semnum_i32).map_err(|_| Errno::Einval)?;
                self.semctl_getzcnt(uid, gid, semid, idx).map(|v| v as u64)
            }
            GETALL => {
                if arg == 0 {
                    return Err(Errno::Efault);
                }
                let vals = self.semctl_getall(uid, gid, semid)?;
                let mut wire = Vec::with_capacity(vals.len() * SYSV_SEM_VAL_WIRE_SIZE);
                for v in vals {
                    wire.extend_from_slice(&v.to_le_bytes());
                }
                Self::write_user(proc, arg, &wire).map(|()| 0)
            }
            SETVAL => {
                let idx = usize::try_from(semnum_i32).map_err(|_| Errno::Einval)?;
                self.semctl_setval(uid, gid, semid, idx, arg as i32, now).map(|()| 0)
            }
            SETALL => {
                if arg == 0 {
                    return Err(Errno::Efault);
                }
                let nsems = self.inner.read().sets.get(&semid).ok_or(Errno::Einval)?.sems.len();
                let raw = Self::read_user(proc, arg, nsems * SYSV_SEM_VAL_WIRE_SIZE)?;
                let vals: Vec<u16> = raw
                    .chunks_exact(SYSV_SEM_VAL_WIRE_SIZE)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                self.semctl_setall(uid, gid, semid, &vals, now).map(|()| 0)
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Handles Darwin BSD `#251 semsys(u_int which, ...)` multiplexer routing `0`/`1`/`2`.
    pub fn handle_sys_semsys(&self, proc: &BsdProcess, frame: &TrapFrame) -> Result<u64, Errno> {
        let which = frame.arg0_rdi as u32;
        let shifted = TrapFrame {
            arg0_rdi: frame.arg1_rsi,
            arg1_rsi: frame.arg2_rdx,
            arg2_rdx: frame.arg3_r10,
            arg3_r10: frame.arg4_r8,
            arg4_r8: frame.arg5_r9,
            arg5_r9: 0,
            ..*frame
        };
        match which {
            SEMSYS_WHICH_SEMCTL => self.handle_sys_semctl(proc, &shifted),
            SEMSYS_WHICH_SEMGET => self.handle_sys_semget(proc, &shifted),
            SEMSYS_WHICH_SEMOP => self.handle_sys_semop(proc, &shifted),
            _ => Err(Errno::Einval),
        }
    }

    #[inline]
    pub fn active_sets_count(&self) -> usize {
        self.inner.read().sets.len()
    }

    #[inline]
    pub fn active_sems_count(&self) -> usize {
        self.inner.read().sets.values().map(|s| s.sems.len()).sum()
    }

    #[inline]
    pub fn semget_calls_count(&self) -> u64 {
        self.semget_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn semop_calls_count(&self) -> u64 {
        self.semop_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn semctl_calls_count(&self) -> u64 {
        self.semctl_calls.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn undo_ops_count(&self) -> u64 {
        self.undo_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn exit_rollbacks_count(&self) -> u64 {
        self.exit_rollbacks.load(Ordering::Relaxed)
    }

    /// Formats `sysctl kern.sysv_sem_summary` (`[1, 182]`) telemetry snapshot.
    pub fn format_summary(&self) -> String {
        let (active_sets, active_sems) = {
            let g = self.inner.read();
            (g.sets.len(), g.sets.values().map(|s| s.sems.len()).sum::<usize>())
        };
        format!(
            "active_sets={} active_sems={} semget_calls={} semop_calls={} semctl_calls={} undo_ops={} exit_rollbacks={}",
            active_sets,
            active_sems,
            self.semget_calls.load(Ordering::Relaxed),
            self.semop_calls.load(Ordering::Relaxed),
            self.semctl_calls.load(Ordering::Relaxed),
            self.undo_ops.load(Ordering::Relaxed),
            self.exit_rollbacks.load(Ordering::Relaxed),
        )
    }
}
