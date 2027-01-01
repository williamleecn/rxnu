//! `#254 semctl`, `#251 semsys`, Process Exit `SEM_UNDO` Rollback, & Telemetry Methods.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use super::{current_unix_sec_u64, SysvSemSubsystem, TrapFrame};
use crate::errno::Errno;
use crate::proc::BsdProcess;
use crate::sysv_sem_consts::*;

impl SysvSemSubsystem {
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
        if self.inner.active_undo_pids() == 0 {
            return 0;
        }
        if !self.inner.read().proc_undos.contains_key(&pid) {
            return 0;
        }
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
