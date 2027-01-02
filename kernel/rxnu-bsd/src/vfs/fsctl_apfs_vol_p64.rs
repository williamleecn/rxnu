#![forbid(unsafe_code)]

//! Phase LXIV (`M316`, `v63.0.0` GA) — Darwin 25 APFS & VFS `fsctl` / `ffsctl` (`#242` / `#245`)
//! Extended Volume, CoW Clone Info, Sparse Extent, Directory Stats, Low-Disk Watermark Engine,
//! `vfs.generic.vfsidlist` (`[3, 0, 5]`) `fsid_t` Encoder, & Extracted `RamFs` Process Registry
//! for macOS 26.7.3 Tahoe (`25G342` / Darwin `25.6.0`).

use super::*;
use alloc::collections::VecDeque;

pub use crate::syscall::fsctl_consts::{
    APFSIOC_GET_CLONE_INFO, APFSIOC_GET_DIR_STATS_EXT, APFSIOC_GET_NEAR_LOW_DISK,
    APFSIOC_IS_SPARSE, APFSIOC_MAINTAIN_DIR_STATS, APFSIOC_SET_NEAR_LOW_DISK,
    APFS_CLONE_INFO_FLAG_CLONED, DEFAULT_APFS_NEAR_LOW_DISK_BYTES, FSOPT_NOFOLLOW,
    HFSIOC_VOLUME_STATUS, VQ_LOWDISK, VQ_VERYLOWDISK,
};

pub const APFS_CLONE_INFO_WIRE_SIZE: usize = 16;
pub const APFS_DIR_STATS_EXT_WIRE_SIZE: usize = 32;
pub const DARWIN_FSID_WIRE_SIZE: usize = 8;
const MAX_DIR_STATS_SCAN_NODES: usize = 16_384;

/// 16-byte Darwin 25 `apfs_clone_info_t` wire layout (`_IOR('J', 61, apfs_clone_info_t)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApfsCloneInfoWire {
    pub private_id: u64,
    pub clone_flags: u64,
}

impl ApfsCloneInfoWire {
    #[inline]
    pub fn decode_le(b: &[u8; APFS_CLONE_INFO_WIRE_SIZE]) -> Self {
        Self {
            private_id: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            clone_flags: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; APFS_CLONE_INFO_WIRE_SIZE] {
        let mut out = [0u8; APFS_CLONE_INFO_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.private_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.clone_flags.to_le_bytes());
        out
    }
}

/// 32-byte Darwin 25 `apfs_dir_stats_t` wire layout (`_IOWR('J', 55, apfs_dir_stats_t)`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ApfsDirStatsExtWire {
    pub num_children: u64,
    pub total_size: u64,
    pub chained_key: u64,
    pub flags: u64,
}

impl ApfsDirStatsExtWire {
    #[inline]
    pub fn decode_le(b: &[u8; APFS_DIR_STATS_EXT_WIRE_SIZE]) -> Self {
        Self {
            num_children: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            total_size: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            chained_key: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            flags: u64::from_le_bytes(b[24..32].try_into().unwrap()),
        }
    }

    #[inline]
    pub fn encode_le(&self) -> [u8; APFS_DIR_STATS_EXT_WIRE_SIZE] {
        let mut out = [0u8; APFS_DIR_STATS_EXT_WIRE_SIZE];
        out[0..8].copy_from_slice(&self.num_children.to_le_bytes());
        out[8..16].copy_from_slice(&self.total_size.to_le_bytes());
        out[16..24].copy_from_slice(&self.chained_key.to_le_bytes());
        out[24..32].copy_from_slice(&self.flags.to_le_bytes());
        out
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FsctlApfsVolStatsSnapshot {
    pub clone_info_queries: u64,
    pub sparse_queries: u64,
    pub near_low_disk_gets: u64,
    pub near_low_disk_sets: u64,
    pub volume_status_queries: u64,
    pub dir_stats_queries: u64,
    pub vfsidlist_queries: u64,
}

pub struct FsctlApfsVolEngine {
    near_low_disk_by_mount: IrqRwLock<BTreeMap<String, u64>>,
    near_low_disk_count: core::sync::atomic::AtomicUsize,
    explicit_cloned_paths: IrqRwLock<BTreeSet<String>>,
    explicit_cloned_count: core::sync::atomic::AtomicUsize,
    explicit_sparse_paths: IrqRwLock<BTreeSet<String>>,
    explicit_sparse_count: core::sync::atomic::AtomicUsize,
    pub(crate) clone_info_queries: AtomicU64,
    pub(crate) sparse_queries: AtomicU64,
    pub(crate) near_low_disk_gets: AtomicU64,
    pub(crate) near_low_disk_sets: AtomicU64,
    pub(crate) volume_status_queries: AtomicU64,
    pub(crate) dir_stats_queries: AtomicU64,
    pub(crate) vfsidlist_queries: AtomicU64,
}

impl Default for FsctlApfsVolEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl FsctlApfsVolEngine {
    pub const fn new() -> Self {
        Self {
            near_low_disk_by_mount: IrqRwLock::new(BTreeMap::new()),
            near_low_disk_count: core::sync::atomic::AtomicUsize::new(0),
            explicit_cloned_paths: IrqRwLock::new(BTreeSet::new()),
            explicit_cloned_count: core::sync::atomic::AtomicUsize::new(0),
            explicit_sparse_paths: IrqRwLock::new(BTreeSet::new()),
            explicit_sparse_count: core::sync::atomic::AtomicUsize::new(0),
            clone_info_queries: AtomicU64::new(0),
            sparse_queries: AtomicU64::new(0),
            near_low_disk_gets: AtomicU64::new(0),
            near_low_disk_sets: AtomicU64::new(0),
            volume_status_queries: AtomicU64::new(0),
            dir_stats_queries: AtomicU64::new(0),
            vfsidlist_queries: AtomicU64::new(0),
        }
    }

    pub fn snapshot(&self) -> FsctlApfsVolStatsSnapshot {
        FsctlApfsVolStatsSnapshot {
            clone_info_queries: self.clone_info_queries.load(Ordering::Acquire),
            sparse_queries: self.sparse_queries.load(Ordering::Acquire),
            near_low_disk_gets: self.near_low_disk_gets.load(Ordering::Acquire),
            near_low_disk_sets: self.near_low_disk_sets.load(Ordering::Acquire),
            volume_status_queries: self.volume_status_queries.load(Ordering::Acquire),
            dir_stats_queries: self.dir_stats_queries.load(Ordering::Acquire),
            vfsidlist_queries: self.vfsidlist_queries.load(Ordering::Acquire),
        }
    }

    pub fn mark_path_cloned(&self, canon_path: &str) {
        let mut g = self.explicit_cloned_paths.write();
        if g.insert(String::from(canon_path)) {
            self.explicit_cloned_count.fetch_add(1, Ordering::Release);
        }
    }

    pub fn mark_path_sparse(&self, canon_path: &str) {
        let mut g = self.explicit_sparse_paths.write();
        if g.insert(String::from(canon_path)) {
            self.explicit_sparse_count.fetch_add(1, Ordering::Release);
        }
    }
}

impl RamFs {
    pub fn is_path_cow_cloned(&self, target_path: &str, ino: u64) -> bool {
        let folded = self.fold_firmlink_path(target_path);
        if self.fsctl_apfs_vol.explicit_cloned_count.load(Ordering::Acquire) != 0 {
            let g = self.fsctl_apfs_vol.explicit_cloned_paths.read();
            if g.contains(target_path) || g.contains(&folded) {
                return true;
            }
        }
        let cu = &self.phase20.vfs_clone_usrctl;
        if cu.clone_ops_count().saturating_add(cu.fclone_ops_count()) == 0 {
            return false;
        }
        match cu.lookup_indexed_path(ino) {
            Some(indexed) => indexed == target_path || self.fold_firmlink_path(&indexed) == folded,
            None => false,
        }
    }

    pub fn is_path_sparse(&self, target_path: &str, st: &VfsStatInfo) -> bool {
        if st.size == 0 {
            return false;
        }
        let folded = self.fold_firmlink_path(target_path);
        if self.fsctl_apfs_vol.explicit_sparse_count.load(Ordering::Acquire) != 0 {
            let g = self.fsctl_apfs_vol.explicit_sparse_paths.read();
            if g.contains(target_path) || g.contains(&folded) {
                return true;
            }
        }
        if !self.punched_hole_ranges_for_path(target_path).is_empty() {
            return true;
        }
        if folded != target_path && !self.punched_hole_ranges_for_path(&folded).is_empty() {
            return true;
        }
        let nofirm = self.getpath_nofirmlink(target_path);
        nofirm != target_path && !self.punched_hole_ranges_for_path(&nofirm).is_empty()
    }

    pub fn near_low_disk_watermark_for_path(&self, target_path: &str) -> u64 {
        if self.fsctl_apfs_vol.near_low_disk_count.load(Ordering::Acquire) == 0 {
            return DEFAULT_APFS_NEAR_LOW_DISK_BYTES;
        }
        let mnt = self.statfs_for_path(target_path);
        self.fsctl_apfs_vol
            .near_low_disk_by_mount
            .read()
            .get(&mnt.mnton)
            .copied()
            .unwrap_or(DEFAULT_APFS_NEAR_LOW_DISK_BYTES)
    }

    pub fn set_near_low_disk_watermark_for_path(&self, target_path: &str, watermark_bytes: u64) {
        let mnt = self.statfs_for_path(target_path);
        let mut g = self.fsctl_apfs_vol.near_low_disk_by_mount.write();
        if g.insert(mnt.mnton, watermark_bytes).is_none() {
            self.fsctl_apfs_vol
                .near_low_disk_count
                .fetch_add(1, Ordering::Release);
        }
    }

    pub fn evaluate_hfsioc_volume_status_for_path(&self, target_path: &str) -> u32 {
        let mnt = self.statfs_for_path(target_path);
        let watermark = if self.fsctl_apfs_vol.near_low_disk_count.load(Ordering::Acquire) == 0 {
            DEFAULT_APFS_NEAR_LOW_DISK_BYTES
        } else {
            self.fsctl_apfs_vol
                .near_low_disk_by_mount
                .read()
                .get(&mnt.mnton)
                .copied()
                .unwrap_or(DEFAULT_APFS_NEAR_LOW_DISK_BYTES)
        };
        let avail_blocks = mnt.bavail.min(mnt.bfree).min(mnt.blocks);
        let free_bytes = avail_blocks.saturating_mul((mnt.bsize.max(512)) as u64);
        if free_bytes >= watermark {
            0
        } else if free_bytes < (watermark / 4) {
            VQ_LOWDISK | VQ_VERYLOWDISK
        } else {
            VQ_LOWDISK
        }
    }

    pub fn compute_apfs_dir_stats_ext(
        &self,
        target_path: &str,
        req: &ApfsDirStatsExtWire,
    ) -> BsdResult<ApfsDirStatsExtWire> {
        let st = self.stat_path_ex(target_path, false)?;
        if (st.mode & 0o170000) != 0o040000 {
            return Err(Errno::Enotdir);
        }
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        queue.push_back(String::from(target_path));
        visited.insert(String::from(target_path));

        let (mut num_children, mut total_size, mut scanned) = (0u64, 0u64, 0usize);
        while let Some(dir_path) = queue.pop_front() {
            if scanned >= MAX_DIR_STATS_SCAN_NODES {
                break;
            }
            let Ok(entries) = self.list_dir_entries_typed(&dir_path) else {
                continue;
            };
            for (name, dt, hint_sz) in entries {
                if name == "." || name == ".." {
                    continue;
                }
                if scanned >= MAX_DIR_STATS_SCAN_NODES {
                    break;
                }
                scanned += 1;
                num_children = num_children.saturating_add(1);
                let child_path = if dir_path == "/" {
                    format!("/{}", name)
                } else {
                    format!("{}/{}", dir_path, name)
                };
                match self.stat_path_ex(&child_path, false) {
                    Ok(cst) if (cst.mode & 0o170000) == 0o040000 => {
                        if visited.insert(child_path.clone()) {
                            queue.push_back(child_path);
                        }
                    }
                    Ok(cst) => total_size = total_size.saturating_add(cst.size),
                    Err(_) if dt == 4 => {
                        if visited.insert(child_path.clone()) {
                            queue.push_back(child_path);
                        }
                    }
                    Err(_) => total_size = total_size.saturating_add(hint_sz),
                }
            }
        }

        Ok(ApfsDirStatsExtWire {
            num_children,
            total_size,
            chained_key: if req.chained_key != 0 { req.chained_key } else { st.ino },
            flags: req.flags,
        })
    }

    /// Encodes `vfs.generic.vfsidlist` (`[3, 0, 5]`): packed `8`-byte `fsid_t` (`[fsid0, fstype_id]`)
    /// entries for every active VFS mount in `active_mount_entries()`.
    pub fn encode_vfsidlist_bytes(&self) -> Vec<u8> {
        self.fsctl_apfs_vol.vfsidlist_queries.fetch_add(1, Ordering::Relaxed);
        let mounts = self.active_mount_entries();
        let mut out = Vec::with_capacity(mounts.len() * DARWIN_FSID_WIRE_SIZE);
        for mnt in &mounts {
            out.extend_from_slice(&mnt.fsid0.to_le_bytes());
            out.extend_from_slice(&(mnt.fstype_id as i32).to_le_bytes());
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_process_meta(
        &self,
        pid: u32,
        ppid: u32,
        uid: Arc<AtomicU32>,
        gid: Arc<AtomicU32>,
        pgid: Arc<AtomicU32>,
        sid: Arc<AtomicU32>,
        code_sig: Arc<crate::proc::ProcRwField<crate::codesign::MachOCodeSignature>>,
        comm: Arc<crate::proc::ProcRwField<String>>,
        exec_path: Arc<crate::proc::ProcRwField<String>>,
        argv: Arc<crate::proc::ProcRwField<Vec<String>>>,
        sigs: &Arc<crate::proc::ProcRwField<SignalTable>>,
    ) {
        let now_ns = monotonic_ns();
        let boot_epoch = rxnu_hal::time::boot_unix_epoch_sec() as i64;
        let start_sec = boot_epoch + ((now_ns / 1_000_000_000) as i64);
        let start_usec = ((now_ns % 1_000_000_000) / 1_000) as i32;
        let old = self.proc_signals.write().insert(
            pid,
            RegisteredProcMeta {
                instance_id: crate::vfs::types::alloc_proc_instance_id(),
                ppid: AtomicU32::new(ppid),
                dirty_state: AtomicU32::new(0),
                pgid,
                sid,
                code_sig,
                uid,
                gid,
                comm,
                exec_path,
                argv,
                start_sec,
                start_usec,
                sigs: Arc::downgrade(sigs),
                task: Weak::new(),
                fds: Weak::new(),
                cwd: Weak::new(),
            },
        );
        if let Some(prev) = old {
            crate::vfs::types::purge_proc_instance_maps(prev.instance_id);
        }
    }

    pub fn set_registered_fds_and_cwd(
        &self,
        pid: u32,
        fds: &Arc<crate::proc::ProcRwField<FdTable>>,
        cwd: &Arc<crate::proc::ProcRwField<String>>,
    ) {
        if let Some(m) = self.proc_signals.write().get_mut(&pid) {
            m.fds = Arc::downgrade(fds);
            m.cwd = Arc::downgrade(cwd);
        }
    }

    pub fn set_registered_task(&self, pid: u32, task: &Arc<rxnu_mach::vm::MachTaskContext>) {
        if let Some(m) = self.proc_signals.write().get_mut(&pid) {
            m.task = Arc::downgrade(task);
        }
    }

    pub fn get_registered_task(&self, pid: u32) -> Option<Arc<rxnu_mach::vm::MachTaskContext>> {
        self.proc_signals.read().get(&pid).and_then(|m| m.task.upgrade())
    }

    pub fn get_registered_ppid(&self, pid: u32) -> u32 {
        self.proc_signals
            .read()
            .get(&pid)
            .map(|m| m.ppid.load(Ordering::Acquire))
            .unwrap_or(1)
    }
}
