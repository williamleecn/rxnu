//! Stage M60 (`v11.0.0` GA) — 100% `#![forbid(unsafe_code)]` Darwin System V Shared Memory Subsystem
//! (`xnu/bsd/kern/sysv_shm.c`), implementing BSD `#262 shmat`, `#263 shmctl`, `#264 shmdt`, and `#265 shmget`
//! with exact 76-byte `#pragma pack(4)` `struct __shmid_ds_new` LP64 wire layout, cross-`CR3` physical
//! `SharedCowFrame` sharing, `fork()` attachment inheritance, `execve`/`exit` detach, and deferred `IPC_RMID`.

use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::shared_region::SharedRegionTelemetry;
pub use crate::sysv_shm_consts::*;
use crate::vfs::PosixShmObject;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hal::time::monotonic_ns;
use rxnu_mach::vm::VmProt;

const UNIX_EPOCH_BASE_SEC: i64 = 1_735_689_600;

#[inline]
fn current_unix_sec() -> i64 {
    UNIX_EPOCH_BASE_SEC + ((monotonic_ns() / 1_000_000_000) as i64)
}

#[derive(Debug, Clone, Copy)]
pub struct DarwinShmidDs {
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u16,
    pub seq: u16,
    pub key: i32,
    pub shm_segsz: u64,
    pub shm_lpid: i32,
    pub shm_cpid: i32,
    pub shm_nattch: u16,
    pub shm_atime: i64,
    pub shm_dtime: i64,
    pub shm_ctime: i64,
}

impl DarwinShmidDs {
    pub fn encode(&self) -> [u8; DARWIN_SHMID_DS_SIZE] {
        let mut b = [0u8; DARWIN_SHMID_DS_SIZE];
        b[SHMID_DS_OFF_UID..SHMID_DS_OFF_UID + 4].copy_from_slice(&self.uid.to_le_bytes());
        b[SHMID_DS_OFF_GID..SHMID_DS_OFF_GID + 4].copy_from_slice(&self.gid.to_le_bytes());
        b[SHMID_DS_OFF_CUID..SHMID_DS_OFF_CUID + 4].copy_from_slice(&self.cuid.to_le_bytes());
        b[SHMID_DS_OFF_CGID..SHMID_DS_OFF_CGID + 4].copy_from_slice(&self.cgid.to_le_bytes());
        b[SHMID_DS_OFF_MODE..SHMID_DS_OFF_MODE + 2].copy_from_slice(&self.mode.to_le_bytes());
        b[SHMID_DS_OFF_SEQ..SHMID_DS_OFF_SEQ + 2].copy_from_slice(&self.seq.to_le_bytes());
        b[SHMID_DS_OFF_KEY..SHMID_DS_OFF_KEY + 4].copy_from_slice(&self.key.to_le_bytes());
        b[SHMID_DS_OFF_SEGSZ..SHMID_DS_OFF_SEGSZ + 8]
            .copy_from_slice(&self.shm_segsz.to_le_bytes());
        b[SHMID_DS_OFF_LPID..SHMID_DS_OFF_LPID + 4].copy_from_slice(&self.shm_lpid.to_le_bytes());
        b[SHMID_DS_OFF_CPID..SHMID_DS_OFF_CPID + 4].copy_from_slice(&self.shm_cpid.to_le_bytes());
        b[SHMID_DS_OFF_NATTCH..SHMID_DS_OFF_NATTCH + 2]
            .copy_from_slice(&self.shm_nattch.to_le_bytes());
        b[SHMID_DS_OFF_ATIME..SHMID_DS_OFF_ATIME + 8]
            .copy_from_slice(&self.shm_atime.to_le_bytes());
        b[SHMID_DS_OFF_DTIME..SHMID_DS_OFF_DTIME + 8]
            .copy_from_slice(&self.shm_dtime.to_le_bytes());
        b[SHMID_DS_OFF_CTIME..SHMID_DS_OFF_CTIME + 8]
            .copy_from_slice(&self.shm_ctime.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> BsdResult<Self> {
        if b.len() < DARWIN_SHMID_DS_SIZE {
            return Err(Errno::Efault);
        }
        let rd_u32 = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let rd_i32 = |o: usize| i32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let rd_u16 = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
        let rd_u64 = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let rd_i64 = |o: usize| i64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        Ok(Self {
            uid: rd_u32(SHMID_DS_OFF_UID),
            gid: rd_u32(SHMID_DS_OFF_GID),
            cuid: rd_u32(SHMID_DS_OFF_CUID),
            cgid: rd_u32(SHMID_DS_OFF_CGID),
            mode: rd_u16(SHMID_DS_OFF_MODE),
            seq: rd_u16(SHMID_DS_OFF_SEQ),
            key: rd_i32(SHMID_DS_OFF_KEY),
            shm_segsz: rd_u64(SHMID_DS_OFF_SEGSZ),
            shm_lpid: rd_i32(SHMID_DS_OFF_LPID),
            shm_cpid: rd_i32(SHMID_DS_OFF_CPID),
            shm_nattch: rd_u16(SHMID_DS_OFF_NATTCH),
            shm_atime: rd_i64(SHMID_DS_OFF_ATIME),
            shm_dtime: rd_i64(SHMID_DS_OFF_DTIME),
            shm_ctime: rd_i64(SHMID_DS_OFF_CTIME),
        })
    }
}

struct SysvShmSegment {
    shmid: i32,
    ds: DarwinShmidDs,
    rmid_pending: bool,
    backing: Arc<PosixShmObject>,
}

#[derive(Debug, Clone, Copy)]
struct ShmAttachment {
    base_va: u64,
    mapped_len: usize,
    shmid: i32,
}

#[derive(Default)]
struct SysvShmInner {
    next_seq: u16,
    next_slot: u16,
    segments: BTreeMap<i32, SysvShmSegment>,
    key_to_shmid: BTreeMap<i32, i32>,
    proc_attaches: BTreeMap<u32, Vec<ShmAttachment>>,
}

pub struct SysvShmSubsystem {
    inner: IrqSpinLock<SysvShmInner>,
    shmget_ops: AtomicU64,
    shmat_ops: AtomicU64,
    shmdt_ops: AtomicU64,
    shmctl_ops: AtomicU64,
    segments_created: AtomicU64,
    segments_reclaimed: AtomicU64,
}

impl Default for SysvShmSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl SysvShmSubsystem {
    pub const fn new() -> Self {
        Self {
            inner: IrqSpinLock::new(SysvShmInner {
                next_seq: 1,
                next_slot: 1,
                segments: BTreeMap::new(),
                key_to_shmid: BTreeMap::new(),
                proc_attaches: BTreeMap::new(),
            }),
            shmget_ops: AtomicU64::new(0),
            shmat_ops: AtomicU64::new(0),
            shmdt_ops: AtomicU64::new(0),
            shmctl_ops: AtomicU64::new(0),
            segments_created: AtomicU64::new(0),
            segments_reclaimed: AtomicU64::new(0),
        }
    }

    fn check_ipc_perm(ds: &DarwinShmidDs, euid: u32, egid: u32, want_write: bool) -> BsdResult<()> {
        if euid == 0 {
            return Ok(());
        }
        let shift = if euid == ds.uid || euid == ds.cuid {
            6
        } else if egid == ds.gid || egid == ds.cgid {
            3
        } else {
            0
        };
        let perm_bits = (ds.mode >> shift) & 0o7;
        let need = if want_write { 0o6 } else { 0o4 };
        if (perm_bits & need) != need {
            return Err(Errno::Eacces);
        }
        Ok(())
    }

    /// BSD `#265 shmget(key_t key, size_t size, int shmflg) -> int shmid`.
    pub fn shmget(&self, proc: &BsdProcess, key: i32, size: usize, shmflg: i32) -> BsdResult<i32> {
        self.shmget_ops.fetch_add(1, Ordering::Relaxed);
        let euid = proc.euid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);
        let use_hw = proc.task.vm.lock().uses_hardware_pmap();
        let req_mode = (shmflg as u16) & 0o777;

        let mut g = self.inner.lock();
        if key != IPC_PRIVATE {
            if let Some(&existing_id) = g.key_to_shmid.get(&key) {
                if let Some(seg) = g.segments.get(&existing_id) {
                    if (shmflg & IPC_CREAT) != 0 && (shmflg & IPC_EXCL) != 0 {
                        return Err(Errno::Eexist);
                    }
                    if size != 0 && (size as u64) > seg.ds.shm_segsz {
                        return Err(Errno::Einval);
                    }
                    let want_w = (req_mode & 0o222) != 0;
                    Self::check_ipc_perm(&seg.ds, euid, egid, want_w)?;
                    return Ok(existing_id);
                }
                g.key_to_shmid.remove(&key);
            }
            if (shmflg & IPC_CREAT) == 0 {
                return Err(Errno::Enoent);
            }
        }

        if !(SHMMIN_BYTES..=SHMMAX_BYTES).contains(&size) {
            return Err(Errno::Einval);
        }
        if g.segments.len() >= SHMMNI_MAX_SEGMENTS {
            return Err(Errno::Enospc);
        }

        let seq = {
            let s = if g.next_seq == 0 { 1 } else { g.next_seq };
            g.next_seq = s.wrapping_add(1).max(1);
            s & 0x7FFF
        };
        let slot = {
            let sl = if g.next_slot == 0 { 1 } else { g.next_slot };
            g.next_slot = (sl % (SHMMNI_MAX_SEGMENTS as u16)) + 1;
            sl
        };
        let mut shmid = (((seq as i32) << 16) | (slot as i32)).max(1);
        while g.segments.contains_key(&shmid) {
            shmid = shmid.wrapping_add(1).max(1);
        }

        let aligned_bytes = (size + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let backing = PosixShmObject::new(format!("sysv_shm_{}", shmid), req_mode);
        backing.resize(aligned_bytes, use_hw)?;

        let now = current_unix_sec();
        let ds = DarwinShmidDs {
            uid: euid,
            gid: egid,
            cuid: euid,
            cgid: egid,
            mode: req_mode | SHMSEG_ALLOCATED,
            seq,
            key,
            shm_segsz: size as u64,
            shm_lpid: 0,
            shm_cpid: proc.pid as i32,
            shm_nattch: 0,
            shm_atime: 0,
            shm_dtime: 0,
            shm_ctime: now,
        };
        if key != IPC_PRIVATE {
            g.key_to_shmid.insert(key, shmid);
        }
        g.segments.insert(
            shmid,
            SysvShmSegment {
                shmid,
                ds,
                rmid_pending: false,
                backing,
            },
        );
        self.segments_created.fetch_add(1, Ordering::Relaxed);
        Ok(shmid)
    }

    /// BSD `#262 shmat(int shmid, const void *shmaddr, int shmflg) -> user_addr_t`.
    pub fn shmat(
        &self,
        proc: &BsdProcess,
        shmid: i32,
        shmaddr: u64,
        shmflg: i32,
    ) -> BsdResult<u64> {
        self.shmat_ops.fetch_add(1, Ordering::Relaxed);
        let euid = proc.euid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);
        let rdonly = (shmflg & SHM_RDONLY) != 0;
        let prot = if rdonly { VmProt::RO } else { VmProt::RW };

        let (addr_hint, fixed_overwrite) = if shmaddr != 0 {
            if (shmflg & SHM_RND) != 0 {
                (shmaddr & !(SHMLBA - 1), false)
            } else if (shmaddr & (SHMLBA - 1)) != 0 {
                return Err(Errno::Einval);
            } else {
                (shmaddr, false)
            }
        } else {
            (0, false)
        };

        let (backing, aligned_len) = {
            let g = self.inner.lock();
            if g.proc_attaches
                .get(&proc.pid)
                .map(|v| v.len())
                .unwrap_or(0)
                >= SHMSEG_MAX_PER_PROC
            {
                return Err(Errno::Emfile);
            }
            let seg = g.segments.get(&shmid).ok_or(Errno::Einval)?;
            if seg.rmid_pending {
                return Err(Errno::Einval);
            }
            Self::check_ipc_perm(&seg.ds, euid, egid, !rdonly)?;
            let alen = ((seg.ds.shm_segsz as usize) + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
            (Arc::clone(&seg.backing), alen)
        };

        proc.vfs
            .rlimit_ledger
            .check_as_limit(proc.pid, &proc.task, aligned_len)?;
        let use_hw = proc.task.vm.lock().uses_hardware_pmap();
        let (phys, keep_hw, sim_rw) = backing.prepare_shared_mapping(aligned_len, use_hw)?;
        let mapped_va = proc
            .task
            .vm
            .lock()
            .map_mmap_shared_shm(
                addr_hint,
                fixed_overwrite,
                aligned_len,
                prot,
                0,
                phys,
                keep_hw,
                sim_rw,
            )
            .map_err(Errno::from_kern_return)?;

        let mut g = self.inner.lock();
        let Some(seg) = g.segments.get_mut(&shmid) else {
            let _ = proc.task.vm.lock().unmap_range(mapped_va, aligned_len);
            return Err(Errno::Einval);
        };
        seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_add(1);
        seg.ds.shm_lpid = proc.pid as i32;
        seg.ds.shm_atime = current_unix_sec();
        g.proc_attaches
            .entry(proc.pid)
            .or_default()
            .push(ShmAttachment {
                base_va: mapped_va,
                mapped_len: aligned_len,
                shmid,
            });
        Ok(mapped_va)
    }

    /// BSD `#264 shmdt(const void *shmaddr) -> int`.
    pub fn shmdt(&self, proc: &BsdProcess, shmaddr: u64) -> BsdResult<()> {
        self.shmdt_ops.fetch_add(1, Ordering::Relaxed);
        let removed_att = {
            let mut g = self.inner.lock();
            let list = g.proc_attaches.get_mut(&proc.pid).ok_or(Errno::Einval)?;
            let pos = list
                .iter()
                .position(|a| a.base_va == shmaddr)
                .ok_or(Errno::Einval)?;
            let att = list.remove(pos);
            if list.is_empty() {
                g.proc_attaches.remove(&proc.pid);
            }
            att
        };

        let _ = proc
            .task
            .vm
            .lock()
            .unmap_range(removed_att.base_va, removed_att.mapped_len);

        let mut g = self.inner.lock();
        let mut reclaim_id = None;
        if let Some(seg) = g.segments.get_mut(&removed_att.shmid) {
            seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_sub(1);
            seg.ds.shm_lpid = proc.pid as i32;
            seg.ds.shm_dtime = current_unix_sec();
            if seg.rmid_pending && seg.ds.shm_nattch == 0 {
                reclaim_id = Some(seg.shmid);
            }
        }
        if let Some(id) = reclaim_id {
            g.segments.remove(&id);
            self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    }

    /// BSD `#263 shmctl(int shmid, int cmd, struct shmid_ds *buf) -> int`.
    pub fn shmctl(
        &self,
        proc: &BsdProcess,
        shmid: i32,
        cmd: i32,
        buf_uptr: u64,
    ) -> BsdResult<()> {
        self.shmctl_ops.fetch_add(1, Ordering::Relaxed);
        let euid = proc.euid.load(Ordering::Acquire);
        let egid = proc.egid.load(Ordering::Acquire);

        match cmd {
            IPC_STAT => {
                if buf_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let wire = {
                    let g = self.inner.lock();
                    let seg = g.segments.get(&shmid).ok_or(Errno::Einval)?;
                    Self::check_ipc_perm(&seg.ds, euid, egid, false)?;
                    let mut out = seg.ds;
                    out.mode &= 0o777;
                    out.encode()
                };
                proc.task
                    .vm
                    .lock()
                    .write_user_bytes(buf_uptr, &wire)
                    .map_err(Errno::from_kern_return)?;
                Ok(())
            }
            IPC_SET => {
                if buf_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let raw = proc
                    .task
                    .vm
                    .lock()
                    .read_user_bytes(buf_uptr, DARWIN_SHMID_DS_SIZE)
                    .map_err(Errno::from_kern_return)?;
                let upd = DarwinShmidDs::decode(&raw)?;
                let mut g = self.inner.lock();
                let seg = g.segments.get_mut(&shmid).ok_or(Errno::Einval)?;
                if euid != 0 && euid != seg.ds.cuid && euid != seg.ds.uid {
                    return Err(Errno::Eperm);
                }
                seg.ds.uid = upd.uid;
                seg.ds.gid = upd.gid;
                seg.ds.mode = (seg.ds.mode & !0o777) | (upd.mode & 0o777);
                seg.ds.shm_ctime = current_unix_sec();
                Ok(())
            }
            IPC_RMID => {
                let mut g = self.inner.lock();
                let (key_to_drop, reclaim_now) = {
                    let seg = g.segments.get_mut(&shmid).ok_or(Errno::Einval)?;
                    if euid != 0 && euid != seg.ds.cuid && euid != seg.ds.uid {
                        return Err(Errno::Eperm);
                    }
                    seg.rmid_pending = true;
                    seg.ds.mode |= SHMSEG_REMOVED;
                    seg.ds.shm_ctime = current_unix_sec();
                    (seg.ds.key, seg.ds.shm_nattch == 0)
                };
                if key_to_drop != IPC_PRIVATE && g.key_to_shmid.get(&key_to_drop) == Some(&shmid) {
                    g.key_to_shmid.remove(&key_to_drop);
                }
                if reclaim_now {
                    g.segments.remove(&shmid);
                    self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            }
            _ => Err(Errno::Einval),
        }
    }

    /// Inherits active SysV SHM mappings across `fork()` (`#2`) by incrementing `shm_nattch`.
    pub fn inherit_on_fork(&self, parent_pid: u32, child_pid: u32) {
        let mut g = self.inner.lock();
        let Some(cloned) = g.proc_attaches.get(&parent_pid).cloned() else {
            return;
        };
        if cloned.is_empty() {
            return;
        }
        for att in &cloned {
            if let Some(seg) = g.segments.get_mut(&att.shmid) {
                seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_add(1);
            }
        }
        g.proc_attaches.insert(child_pid, cloned);
    }

    /// Detaches all SysV SHM mappings held by `pid` on `execve` (`#59`) or process exit (`#1`).
    pub fn cleanup_on_exec_or_exit(&self, pid: u32) {
        let mut g = self.inner.lock();
        let Some(list) = g.proc_attaches.remove(&pid) else {
            return;
        };
        let now = current_unix_sec();
        let mut to_reclaim = Vec::new();
        for att in list {
            if let Some(seg) = g.segments.get_mut(&att.shmid) {
                seg.ds.shm_nattch = seg.ds.shm_nattch.saturating_sub(1);
                seg.ds.shm_lpid = pid as i32;
                seg.ds.shm_dtime = now;
                if seg.rmid_pending && seg.ds.shm_nattch == 0 && !to_reclaim.contains(&att.shmid) {
                    to_reclaim.push(att.shmid);
                }
            }
        }
        for id in to_reclaim {
            g.segments.remove(&id);
            self.segments_reclaimed.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn format_combined_summary(&self, sr: &SharedRegionTelemetry) -> String {
        let (active_segs, active_attaches) = {
            let g = self.inner.lock();
            let att_sum: usize = g.proc_attaches.values().map(|v| v.len()).sum();
            (g.segments.len(), att_sum)
        };
        format!(
            "sr_checks={} sr_maps={} sr_hdrs={} sr_segs={} sr_v2={} sr_v3={} sr_zf={} sr_rebased={} shm_active={} shm_attaches={} shm_created={} shm_reclaimed={} shmget={} shmat={} shmdt={} shmctl={}",
            sr.check_calls.load(Ordering::Relaxed),
            sr.map_calls.load(Ordering::Relaxed),
            sr.validated_headers.load(Ordering::Relaxed),
            sr.mapped_segments.load(Ordering::Relaxed),
            sr.v2_slid_segments.load(Ordering::Relaxed),
            sr.v3_slid_segments.load(Ordering::Relaxed),
            sr.zero_fill_segments.load(Ordering::Relaxed),
            sr.rebased_pointers.load(Ordering::Relaxed),
            active_segs,
            active_attaches,
            self.segments_created.load(Ordering::Relaxed),
            self.segments_reclaimed.load(Ordering::Relaxed),
            self.shmget_ops.load(Ordering::Relaxed),
            self.shmat_ops.load(Ordering::Relaxed),
            self.shmdt_ops.load(Ordering::Relaxed),
            self.shmctl_ops.load(Ordering::Relaxed),
        )
    }
}
