#![forbid(unsafe_code)]

//! Stage M70 (`v13.0.0` GA) — `IrqRwLock`-Accelerated Darwin Kauth Copy-on-Write Process
//! Credential & Supplementary-Group Cache (`kauth_cred_t` deduplicated pool + lock-shared readers).

#[path = "kauth_cred_p64.rs"]
mod kauth_cred_p64;
pub(crate) use self::kauth_cred_p64::*;

use crate::bsm_audit_consts::KAUTH_NGROUPS_MAX;
use crate::proc::BsdProcess;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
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
        if pid > 1 && self.by_pid.read().contains_key(&pid) {
            self.by_pid.write().remove(&pid);
        }
    }

    /// Applies POSIX/Darwin `S_ISUID`/`S_ISGID` effective + saved credential elevation on `execve`.
    pub fn apply_exec_setugid(
        &self,
        proc: &BsdProcess,
        new_euid: Option<u32>,
        new_egid: Option<u32>,
    ) {
        if new_euid.is_none() && new_egid.is_none() {
            return;
        }
        let mut next = (*self.snapshot(proc)).clone();
        if let Some(u) = new_euid {
            proc.euid.store(u, Ordering::Release);
            proc.suid.store(u, Ordering::Release);
            proc.task.set_effective_uid(u);
            next.euid = u;
            next.svuid = u;
        }
        if let Some(g) = new_egid {
            proc.egid.store(g, Ordering::Release);
            proc.sgid.store(g, Ordering::Release);
            next.egid = g;
            next.svgid = g;
        }
        let _ = self.install_cow(proc.pid, next);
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
}
