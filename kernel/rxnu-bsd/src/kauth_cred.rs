//! Stage M70 (`v13.0.0` GA) — `IrqRwLock`-Accelerated Darwin Kauth Copy-on-Write Process
//! Credential & Supplementary-Group Cache (`kauth_cred_t` deduplicated pool + lock-shared readers).

use crate::bsm_audit_consts::{KAUTH_MAXLOGNAME, KAUTH_NGROUPS_MAX};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::syscall::consts::{
    SYS_GETGROUPS, SYS_GETLOGIN, SYS_INITGROUPS, SYS_SETEGID, SYS_SETEUID, SYS_SETGID,
    SYS_SETGROUPS, SYS_SETLOGIN, SYS_SETREGID, SYS_SETREUID, SYS_SETUID,
};
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

/// Immutable Copy-on-Write Darwin `kauth_cred` record cached under `IrqRwLock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KauthCredEntry {
    pub euid: u32,
    pub ruid: u32,
    pub svuid: u32,
    pub egid: u32,
    pub rgid: u32,
    pub svgid: u32,
    pub groups: [u32; KAUTH_NGROUPS_MAX],
    pub ngroups: usize,
    pub login: String,
    pub cred_hash: u64,
}

impl KauthCredEntry {
    pub fn compute_hash(
        euid: u32,
        ruid: u32,
        svuid: u32,
        egid: u32,
        rgid: u32,
        svgid: u32,
        groups: &[u32],
        login: &str,
    ) -> u64 {
        let mut h: u64 = 0xCBF2_9CE4_8422_2325;
        for word in [euid, ruid, svuid, egid, rgid, svgid] {
            for b in word.to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
        }
        for &g in groups {
            for b in g.to_le_bytes() {
                h ^= b as u64;
                h = h.wrapping_mul(0x0100_0000_01B3);
            }
        }
        for &b in login.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0100_0000_01B3);
        }
        h
    }

    pub fn root_default() -> Self {
        let mut groups = [0u32; KAUTH_NGROUPS_MAX];
        groups[0] = 0;
        let login = String::from("root");
        let cred_hash = Self::compute_hash(0, 0, 0, 0, 0, 0, &[0], &login);
        Self {
            euid: 0,
            ruid: 0,
            svuid: 0,
            egid: 0,
            rgid: 0,
            svgid: 0,
            groups,
            ngroups: 1,
            login,
            cred_hash,
        }
    }

    pub fn from_proc(proc: &BsdProcess) -> Self {
        let euid = proc.euid.load(Ordering::Acquire);
        let ruid = proc.ruid.load(Ordering::Acquire);
        let svuid = proc.suid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);
        let rgid = proc.gid.load(Ordering::Acquire);
        let svgid = proc.sgid.load(Ordering::Acquire);
        let mut groups = [0u32; KAUTH_NGROUPS_MAX];
        groups[0] = rgid;
        let login = if euid == 0 {
            String::from("root")
        } else {
            format!("uid{}", euid)
        };
        let cred_hash = Self::compute_hash(euid, ruid, svuid, egid, rgid, svgid, &[rgid], &login);
        Self {
            euid,
            ruid,
            svuid,
            egid,
            rgid,
            svgid,
            groups,
            ngroups: 1,
            login,
            cred_hash,
        }
    }

    #[inline]
    pub fn groups_slice(&self) -> &[u32] {
        &self.groups[..self.ngroups]
    }
}

pub struct KauthCredCache {
    by_pid: IrqRwLock<BTreeMap<u32, Arc<KauthCredEntry>>>,
    pool: IrqRwLock<BTreeMap<u64, Arc<KauthCredEntry>>>,
    rw_hits: AtomicU64,
    cow_updates: AtomicU64,
}

impl Default for KauthCredCache {
    fn default() -> Self {
        Self::new()
    }
}

impl KauthCredCache {
    pub fn new() -> Self {
        let root_cred = Arc::new(KauthCredEntry::root_default());
        let mut pool = BTreeMap::new();
        pool.insert(root_cred.cred_hash, Arc::clone(&root_cred));
        let mut by_pid = BTreeMap::new();
        by_pid.insert(1, root_cred);
        Self {
            by_pid: IrqRwLock::new(by_pid),
            pool: IrqRwLock::new(pool),
            rw_hits: AtomicU64::new(0),
            cow_updates: AtomicU64::new(0),
        }
    }

    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let parent_cred = self.by_pid.read().get(&parent_pid).cloned();
        if let Some(cred) = parent_cred {
            self.rw_hits.fetch_add(1, Ordering::Relaxed);
            self.by_pid.write().insert(child_pid, cred);
        }
    }

    pub fn cleanup_for_pid(&self, pid: u32) {
        if pid > 1 {
            self.by_pid.write().remove(&pid);
        }
    }

    pub fn stats(&self) -> (usize, usize, u64, u64) {
        (
            self.by_pid.read().len(),
            self.pool.read().len(),
            self.rw_hits.load(Ordering::Relaxed),
            self.cow_updates.load(Ordering::Relaxed),
        )
    }

    /// Lock-shared `IrqRwLock` fast lookup of a process's immutable Kauth credential record.
    pub fn snapshot(&self, proc: &BsdProcess) -> Arc<KauthCredEntry> {
        {
            let rg = self.by_pid.read();
            if let Some(c) = rg.get(&proc.pid) {
                self.rw_hits.fetch_add(1, Ordering::Relaxed);
                return Arc::clone(c);
            }
        }
        let built = KauthCredEntry::from_proc(proc);
        self.install_cow(proc.pid, built)
    }

    fn install_cow(&self, pid: u32, mut next: KauthCredEntry) -> Arc<KauthCredEntry> {
        next.cred_hash = KauthCredEntry::compute_hash(
            next.euid,
            next.ruid,
            next.svuid,
            next.egid,
            next.rgid,
            next.svgid,
            &next.groups[..next.ngroups],
            &next.login,
        );
        let arc_cred = {
            let rg = self.pool.read();
            if let Some(existing) = rg.get(&next.cred_hash) {
                self.rw_hits.fetch_add(1, Ordering::Relaxed);
                Some(Arc::clone(existing))
            } else {
                None
            }
        }
        .unwrap_or_else(|| {
            let mut wg = self.pool.write();
            Arc::clone(wg.entry(next.cred_hash).or_insert_with(|| Arc::new(next)))
        });
        self.by_pid.write().insert(pid, Arc::clone(&arc_cred));
        self.cow_updates.fetch_add(1, Ordering::Relaxed);
        arc_cred
    }

    pub fn handle_syscall(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        match num {
            SYS_GETGROUPS => {
                let max_cnt = frame.arg0_rdi as usize;
                let list_va = frame.arg1_rsi;
                let cred = self.snapshot(proc);
                if max_cnt == 0 {
                    return Ok(cred.ngroups as i64);
                }
                if max_cnt < cred.ngroups {
                    return Err(Errno::Einval);
                }
                if list_va != 0 {
                    let mut raw = Vec::with_capacity(cred.ngroups * 4);
                    for &g in cred.groups_slice() {
                        raw.extend_from_slice(&g.to_le_bytes());
                    }
                    proc.task
                        .vm
                        .lock()
                        .write_user_bytes(list_va, &raw)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(cred.ngroups as i64)
            }
            SYS_SETGROUPS | SYS_INITGROUPS => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let mut cur = (*self.snapshot(proc)).clone();
                if num == SYS_SETGROUPS {
                    let cnt = frame.arg0_rdi as usize;
                    let list_va = frame.arg1_rsi;
                    if cnt > KAUTH_NGROUPS_MAX {
                        return Err(Errno::Einval);
                    }
                    cur.groups = [0u32; KAUTH_NGROUPS_MAX];
                    if cnt == 0 {
                        cur.groups[0] = cur.egid;
                        cur.ngroups = 1;
                    } else {
                        if list_va == 0 {
                            return Err(Errno::Efault);
                        }
                        let raw = proc
                            .task
                            .vm
                            .lock()
                            .read_user_bytes(list_va, cnt * 4)
                            .map_err(Errno::from_kern_return)?;
                        for i in 0..cnt {
                            cur.groups[i] = u32::from_le_bytes([
                                raw[i * 4],
                                raw[i * 4 + 1],
                                raw[i * 4 + 2],
                                raw[i * 4 + 3],
                            ]);
                        }
                        cur.ngroups = cnt;
                        cur.egid = cur.groups[0];
                        proc.egid.store(cur.egid, Ordering::Release);
                    }
                } else {
                    cur.groups[0] = frame.arg2_rdx as u32;
                    cur.ngroups = cur.ngroups.max(1);
                }
                proc.task.update_audit_credentials(cur.ruid, cur.euid, cur.rgid, cur.egid);
                self.install_cow(proc.pid, cur);
                Ok(0)
            }
            SYS_GETLOGIN => {
                let buf_va = frame.arg0_rdi;
                let max_len = (frame.arg1_rsi as usize).min(KAUTH_MAXLOGNAME);
                let cred = self.snapshot(proc);
                let mut bytes = cred.login.as_bytes().to_vec();
                bytes.push(0);
                if buf_va == 0 {
                    return Err(Errno::Efault);
                }
                if max_len < bytes.len() {
                    return Err(Errno::Erange);
                }
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_va, &bytes)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            SYS_SETLOGIN => {
                if proc.euid.load(Ordering::Acquire) != 0 {
                    return Err(Errno::Eperm);
                }
                let name = read_user_cstr_checked(proc, frame.arg0_rdi, KAUTH_MAXLOGNAME)?;
                if name.is_empty() {
                    return Err(Errno::Einval);
                }
                let mut cur = (*self.snapshot(proc)).clone();
                cur.login = name;
                self.install_cow(proc.pid, cur);
                Ok(0)
            }
            SYS_SETUID | SYS_SETEUID | SYS_SETREUID | SYS_SETGID | SYS_SETEGID | SYS_SETREGID => {
                self.apply_uid_gid_mutation(proc, num, frame)
            }
            _ => Err(Errno::Enosys),
        }
    }

    fn apply_uid_gid_mutation(
        &self,
        proc: &BsdProcess,
        num: u32,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let mut cur = (*self.snapshot(proc)).clone();
        let cur_euid = proc.euid.load(Ordering::Acquire);
        let cur_ruid = proc.ruid.load(Ordering::Acquire);
        let cur_suid = proc.suid.load(Ordering::Acquire);
        let cur_rgid = proc.gid.load(Ordering::Acquire);
        let cur_egid = proc.egid.load(Ordering::Acquire);
        let cur_sgid = proc.sgid.load(Ordering::Acquire);

        match num {
            SYS_SETUID => {
                let t = frame.arg0_rdi as u32;
                if cur_euid == 0 {
                    proc.ruid.store(t, Ordering::Release);
                    proc.euid.store(t, Ordering::Release);
                    proc.suid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.ruid = t;
                    cur.euid = t;
                    cur.svuid = t;
                } else if t == cur_ruid || t == cur_suid || t == cur_euid {
                    proc.euid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.euid = t;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETEUID => {
                let t = frame.arg0_rdi as u32;
                if cur_euid == 0 || t == cur_ruid || t == cur_suid || t == cur_euid {
                    proc.euid.store(t, Ordering::Release);
                    proc.task.set_effective_uid(t);
                    cur.euid = t;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETREUID => {
                let r = frame.arg0_rdi as u32;
                let e = frame.arg1_rsi as u32;
                if cur_euid != 0 {
                    if r != u32::MAX && r != cur_ruid && r != cur_euid {
                        return Err(Errno::Eperm);
                    }
                    if e != u32::MAX && e != cur_ruid && e != cur_euid && e != cur_suid {
                        return Err(Errno::Eperm);
                    }
                }
                if r != u32::MAX {
                    proc.ruid.store(r, Ordering::Release);
                    cur.ruid = r;
                }
                if e != u32::MAX {
                    proc.euid.store(e, Ordering::Release);
                    proc.task.set_effective_uid(e);
                    cur.euid = e;
                    if r != u32::MAX {
                        proc.suid.store(e, Ordering::Release);
                        cur.svuid = e;
                    }
                }
            }
            SYS_SETGID => {
                let g = frame.arg0_rdi as u32;
                if cur_euid == 0 {
                    proc.gid.store(g, Ordering::Release);
                    proc.egid.store(g, Ordering::Release);
                    proc.sgid.store(g, Ordering::Release);
                    cur.rgid = g;
                    cur.egid = g;
                    cur.svgid = g;
                } else if g == cur_rgid || g == cur_sgid || g == cur_egid {
                    proc.egid.store(g, Ordering::Release);
                    cur.egid = g;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETEGID => {
                let g = frame.arg0_rdi as u32;
                if cur_euid == 0 || g == cur_rgid || g == cur_sgid || g == cur_egid {
                    proc.egid.store(g, Ordering::Release);
                    cur.egid = g;
                } else {
                    return Err(Errno::Eperm);
                }
            }
            SYS_SETREGID => {
                let rg = frame.arg0_rdi as u32;
                let eg = frame.arg1_rsi as u32;
                if cur_euid != 0 {
                    if rg != u32::MAX && rg != cur_rgid && rg != cur_egid {
                        return Err(Errno::Eperm);
                    }
                    if eg != u32::MAX && eg != cur_rgid && eg != cur_egid && eg != cur_sgid {
                        return Err(Errno::Eperm);
                    }
                }
                if rg != u32::MAX {
                    proc.gid.store(rg, Ordering::Release);
                    cur.rgid = rg;
                }
                if eg != u32::MAX {
                    proc.egid.store(eg, Ordering::Release);
                    cur.egid = eg;
                    if rg != u32::MAX {
                        proc.sgid.store(eg, Ordering::Release);
                        cur.svgid = eg;
                    }
                }
            }
            _ => {}
        }
        proc.task.update_audit_credentials(cur.ruid, cur.euid, cur.rgid, cur.egid);
        self.install_cow(proc.pid, cur);
        Ok(0)
    }
}

pub(crate) fn read_user_cstr_checked(
    proc: &BsdProcess,
    va: u64,
    max_bytes: usize,
) -> BsdResult<String> {
    if va == 0 {
        return Err(Errno::Efault);
    }
    let mut vm = proc.task.vm.lock();
    let mut out = Vec::new();
    for i in 0..max_bytes {
        let b = vm
            .read_user_bytes(va + (i as u64), 1)
            .map_err(Errno::from_kern_return)?[0];
        if b == 0 {
            return String::from_utf8(out).map_err(|_| Errno::Einval);
        }
        out.push(b);
    }
    Err(Errno::Enametoolong)
}
