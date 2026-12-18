#![forbid(unsafe_code)]

//! Stage M98 (`v18.3.0`) — Generic `RamFs` VFS Copy-on-Write File & Directory-Tree Cloning
//! (`#462 clonefileat`, `#517 fclonefileat`, zero APFS edits), File-ID Direct Open
//! (`#479 openbyid_np`), `#293 identitysvc` `UID <-> UUID` Identity Service, `#445 usrctl`
//! Policy Flags Controller, & `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`) Subsystem.

pub use crate::vfs_clone_usrctl_consts::*;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicU64, Ordering};

use rxnu_hal::arch::SyscallFrame;
use rxnu_hal::sync::IrqRwLock;

use crate::errno::{BsdResult, Errno};
use crate::mac_label_consts::MAC_DEFAULT_VNODE_LABEL;
use crate::proc::BsdProcess;
use crate::vfs::xattr_firmlink::XATTR_NOFOLLOW;
use crate::vfs::{resolve_cwd_path, VfsEntry, O_CREAT};

/// Resolves a relative or absolute user pathname against `AT_FDCWD_DARWIN` (`-2`) or an open `dirfd`.
fn resolve_at_path(proc: &BsdProcess, dirfd: i32, raw_path: &str) -> BsdResult<String> {
    if raw_path.is_empty() {
        return Err(Errno::Enoent);
    }
    if raw_path.starts_with('/') {
        return resolve_cwd_path("/", raw_path);
    }
    if dirfd == AT_FDCWD_DARWIN {
        let cwd = proc.cwd.lock().clone();
        return resolve_cwd_path(&cwd, raw_path);
    }
    let base = proc.fds.lock().get_fd_path(dirfd)?;
    match proc.vfs.lookup_ex(&base, true)? {
        VfsEntry::Directory(_) => resolve_cwd_path(&base, raw_path),
        _ => Err(Errno::Enotdir),
    }
}

/// Extracts the normalized parent directory path of `norm_path`.
#[inline]
fn parent_vfs_dir(norm_path: &str) -> &str {
    match norm_path.rfind('/') {
        Some(0) | None => "/",
        Some(idx) => &norm_path[..idx],
    }
}

/// Joins a normalized directory path and a single directory-entry basename.
#[inline]
fn join_vfs_child(dir_path: &str, child_name: &str) -> String {
    if dir_path == "/" {
        format!("/{}", child_name)
    } else {
        format!("{}/{}", dir_path, child_name)
    }
}

/// Returns `true` when `cand` equals `ancestor` or lies strictly beneath `ancestor/`.
#[inline]
fn is_same_or_descendant_path(cand: &str, ancestor: &str) -> bool {
    if cand == ancestor {
        return true;
    }
    if ancestor == "/" {
        return cand.starts_with('/');
    }
    cand.starts_with(ancestor) && cand.as_bytes().get(ancestor.len()) == Some(&b'/')
}

/// Kernel-wide `RamFs` Copy-on-Write File/Tree Cloning (`#462` / `#517`), `objid` Direct-Open
/// Index (`#479 openbyid_np`), Darwin `UID <-> UUID` Identity Mapper (`#293 identitysvc`), and
/// `#445 usrctl` Controller backed by `IrqRwLock` and lock-free `AtomicU64` counters.
pub struct VfsCloneUsrctlSubsystem {
    objid_index: IrqRwLock<BTreeMap<u64, String>>,
    cloned_mac_labels: IrqRwLock<BTreeMap<String, String>>,
    clone_ops: AtomicU64,
    fclone_ops: AtomicU64,
    cloned_bytes: AtomicU64,
    openbyid_ops: AtomicU64,
    identity_ops: AtomicU64,
    usrctl_ops: AtomicU64,
    usrctl_flags: AtomicU64,
}

impl Default for VfsCloneUsrctlSubsystem {
    fn default() -> Self {
        Self::new()
    }
}

impl VfsCloneUsrctlSubsystem {
    /// Creates an empty `VfsCloneUsrctlSubsystem` with zeroed VFS clone, `openbyid_np`, `identitysvc`, and `usrctl` state.
    pub const fn new() -> Self {
        Self {
            objid_index: IrqRwLock::new(BTreeMap::new()),
            cloned_mac_labels: IrqRwLock::new(BTreeMap::new()),
            clone_ops: AtomicU64::new(0),
            fclone_ops: AtomicU64::new(0),
            cloned_bytes: AtomicU64::new(0),
            openbyid_ops: AtomicU64::new(0),
            identity_ops: AtomicU64::new(0),
            usrctl_ops: AtomicU64::new(0),
            usrctl_flags: AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn clone_ops_count(&self) -> u64 {
        self.clone_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn fclone_ops_count(&self) -> u64 {
        self.fclone_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn cloned_bytes_count(&self) -> u64 {
        self.cloned_bytes.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn openbyid_ops_count(&self) -> u64 {
        self.openbyid_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn identity_ops_count(&self) -> u64 {
        self.identity_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn usrctl_ops_count(&self) -> u64 {
        self.usrctl_ops.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn active_usrctl_flags(&self) -> u32 {
        self.usrctl_flags.load(Ordering::Acquire) as u32
    }

    /// Looks up an indexed canonical `RamFs` path by 64-bit `objid` (`st_ino`).
    #[inline]
    pub fn lookup_indexed_path(&self, objid: u64) -> Option<String> {
        self.objid_index.read().get(&objid).cloned()
    }

    /// Looks up a MAC label propagated onto `dst_path` during `clonefileat` / `fclonefileat`.
    #[inline]
    pub fn lookup_cloned_mac_label(&self, path: &str) -> Option<String> {
        self.cloned_mac_labels.read().get(path).cloned()
    }

    /// Records `(st_ino, canonical_path)` in `objid_index` for fast `#479 openbyid_np` resolution.
    fn index_vfs_path(&self, proc: &BsdProcess, path: &str, follow_leaf: bool) {
        if let Ok(resolved) = proc.vfs.resolve_path_with_symlinks(path, follow_leaf) {
            let ino = proc
                .vfs
                .stat_path_ex(&resolved, false)
                .map(|st| st.ino)
                .unwrap_or_else(|_| vfs_fnv1a_objid(&resolved));
            if ino != 0 {
                self.objid_index.write().insert(ino, resolved);
            }
        }
    }

    /// Copies extended attributes (`xattrs`), custom MAC policy labels, `mtime`, and `objid` index entries.
    fn propagate_cloned_metadata(
        &self,
        proc: &BsdProcess,
        src_path: &str,
        dst_path: &str,
        follow_src: bool,
    ) {
        let xattr_opt = if follow_src { 0 } else { XATTR_NOFOLLOW };
        if let Ok(blob) = proc.vfs.list_xattrs_nul_blob(src_path, xattr_opt) {
            for raw_name in blob.split(|&b| b == 0) {
                if raw_name.is_empty() {
                    continue;
                }
                if let Ok(attr_name) = core::str::from_utf8(raw_name) {
                    if let Ok(val) = proc.vfs.get_xattr(src_path, attr_name, xattr_opt) {
                        let _ = proc.vfs.set_xattr(dst_path, attr_name, val, XATTR_NOFOLLOW);
                    }
                }
            }
        }

        let src_mac = self
            .lookup_cloned_mac_label(src_path)
            .unwrap_or_else(|| proc.vfs.mac_label.lookup_path_label(src_path));
        if src_mac != MAC_DEFAULT_VNODE_LABEL {
            self.cloned_mac_labels
                .write()
                .insert(String::from(dst_path), src_mac);
        }

        if let Ok(st) = proc.vfs.stat_path_ex(src_path, follow_src) {
            let _ = proc.vfs.set_path_mtime_ns(dst_path, st.mtime_sec, st.mtime_nsec, false);
        }

        self.index_vfs_path(proc, src_path, follow_src);
        self.index_vfs_path(proc, dst_path, false);
    }

    /// Clones a `RamFs` symlink, regular/streaming file, or directory subtree from `src_norm` into `dst_norm`.
    fn clone_vfs_node_recursive(
        &self,
        proc: &BsdProcess,
        src_norm: &str,
        dst_norm: &str,
        follow_leaf: bool,
        depth: usize,
    ) -> BsdResult<u64> {
        if depth > CLONE_MAX_TREE_DEPTH {
            return Err(Errno::Eloop);
        }

        let target_src = proc.vfs.resolve_path_with_symlinks(src_norm, follow_leaf)?;
        let src_entry = proc.vfs.lookup_ex(&target_src, false)?;

        match src_entry {
            VfsEntry::Symlink { target, .. } => {
                proc.vfs.insert_symlink(dst_norm, &target)?;
                self.propagate_cloned_metadata(proc, &target_src, dst_norm, false);
                Ok(0)
            }
            VfsEntry::RegularFile { buf, mode, .. } => {
                let data = buf.lock().clone();
                let byte_len = data.len() as u64;
                proc.vfs.insert_file_with_mode(dst_norm, mode, data)?;
                self.propagate_cloned_metadata(proc, &target_src, dst_norm, false);
                Ok(byte_len)
            }
            VfsEntry::StreamingApfsFile { mode, .. } => {
                let arc_bytes = proc.vfs.read_file_bytes(&target_src)?;
                let data = arc_bytes.as_ref().clone();
                let byte_len = data.len() as u64;
                proc.vfs.insert_file_with_mode(dst_norm, mode, data)?;
                self.propagate_cloned_metadata(proc, &target_src, dst_norm, false);
                Ok(byte_len)
            }
            VfsEntry::Directory(_) => {
                if is_same_or_descendant_path(dst_norm, &target_src) {
                    return Err(Errno::Einval);
                }
                proc.vfs.mkdir(dst_norm)?;
                self.propagate_cloned_metadata(proc, &target_src, dst_norm, false);

                let children = proc.vfs.list_dir_entries_typed(&target_src)?;
                let mut total_bytes = 0u64;
                for (child_name, _dtype, _sz) in children {
                    let child_src = join_vfs_child(&target_src, &child_name);
                    let child_dst = join_vfs_child(dst_norm, &child_name);
                    let cloned = self.clone_vfs_node_recursive(
                        proc,
                        &child_src,
                        &child_dst,
                        false,
                        depth + 1,
                    )?;
                    total_bytes = total_bytes.saturating_add(cloned);
                }
                Ok(total_bytes)
            }
            _ => Err(Errno::Enotsup),
        }
    }

    /// Validates `flags` and destination path invariants, then clones `src_path` to `dst_path`.
    fn execute_clone_paths(
        &self,
        proc: &BsdProcess,
        src_path: &str,
        dst_path: &str,
        flags: u32,
    ) -> BsdResult<u64> {
        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        let nofollow_any = (flags & CLONE_NOFOLLOW_ANY) != 0;
        let follow_leaf = (flags & (CLONE_NOFOLLOW | CLONE_NOFOLLOW_ANY)) == 0;

        let src_no_leaf = proc.vfs.resolve_path_with_symlinks(src_path, false)?;
        if nofollow_any && src_no_leaf != src_path {
            return Err(Errno::Eloop);
        }

        let dst_canonical = proc.vfs.resolve_path_with_symlinks(dst_path, false)?;
        if nofollow_any && dst_canonical != dst_path {
            return Err(Errno::Eloop);
        }

        if proc.vfs.lookup_ex(&dst_canonical, false).is_ok() {
            return Err(Errno::Eexist);
        }

        let dst_parent = parent_vfs_dir(&dst_canonical);
        match proc.vfs.lookup_ex(dst_parent, true)? {
            VfsEntry::Directory(_) => {}
            _ => return Err(Errno::Enotdir),
        }

        self.clone_vfs_node_recursive(proc, &src_no_leaf, &dst_canonical, follow_leaf, 0)
    }

    /// Resolves a `RamFs` canonical path from a 64-bit `objid` (`st_ino`) using `objid_index` or a bounded VFS scan.
    fn resolve_vfs_path_by_objid(&self, proc: &BsdProcess, objid: u64) -> BsdResult<String> {
        if let Some(cached) = self.lookup_indexed_path(objid) {
            match proc.vfs.stat_path_ex(&cached, false) {
                Ok(st) if st.ino == objid => return Ok(cached),
                _ => {
                    self.objid_index.write().remove(&objid);
                }
            }
        }

        if proc
            .vfs
            .stat_path_ex("/", false)
            .map(|st| st.ino == objid)
            .unwrap_or(false)
        {
            let root = String::from("/");
            self.objid_index.write().insert(objid, root.clone());
            return Ok(root);
        }

        let has_hfs = proc.vfs.has_mounted_disk_root();
        let mut queue = VecDeque::new();
        let mut visited_dirs = BTreeSet::new();
        queue.push_back(String::from("/"));
        visited_dirs.insert(String::from("/"));
        let mut scanned = 0usize;

        while let Some(dir_path) = queue.pop_front() {
            if scanned >= OPENBYID_MAX_SCAN_NODES {
                break;
            }
            let Ok(entries) = proc.vfs.list_dir_entries_typed(&dir_path) else {
                continue;
            };
            for (child_name, dtype, _sz) in entries {
                if scanned >= OPENBYID_MAX_SCAN_NODES {
                    break;
                }
                scanned += 1;
                let child_path = join_vfs_child(&dir_path, &child_name);

                let check_stat = vfs_fnv1a_objid(&child_path) == objid
                    || child_path.starts_with("/dev/")
                    || has_hfs;
                let matched = check_stat
                    && proc
                        .vfs
                        .stat_path_ex(&child_path, false)
                        .map(|st| st.ino == objid)
                        .unwrap_or(false);

                if matched {
                    self.objid_index.write().insert(objid, child_path.clone());
                    return Ok(child_path);
                }

                if dtype == VFS_DTYPE_DIR && visited_dirs.insert(child_path.clone()) {
                    queue.push_back(child_path);
                }
            }
        }

        Err(Errno::Enoent)
    }

    /// Handles Darwin BSD syscall `#462 clonefileat(int src_dirfd, const char *src, int dst_dirfd, const char *dst, uint32_t flags)`.
    pub fn handle_sys_clonefileat(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (src_dirfd, src_va, dst_dirfd, dst_va, flags) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi,
            frame.arg2_rdx as i32,
            frame.arg3_r10,
            frame.arg4_r8 as u32,
        );

        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if src_va == 0 || dst_va == 0 {
            return Err(Errno::Efault);
        }

        let (raw_src, raw_dst) = {
            let mut vm = proc.task.vm.lock();
            let s = vm
                .read_user_cstring(src_va, CLONE_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            let d = vm
                .read_user_cstring(dst_va, CLONE_PATH_MAX_LEN)
                .map_err(Errno::from_kern_return)?;
            (s, d)
        };

        let src_path = resolve_at_path(proc, src_dirfd, &raw_src)?;
        let dst_path = resolve_at_path(proc, dst_dirfd, &raw_dst)?;
        let bytes = self.execute_clone_paths(proc, &src_path, &dst_path, flags)?;

        self.clone_ops.fetch_add(1, Ordering::Relaxed);
        self.cloned_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#517 fclonefileat(int src_fd, int dst_dirfd, const char *dst, uint32_t flags)`.
    pub fn handle_sys_fclonefileat(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (src_fd, dst_dirfd, dst_va, flags) = (
            frame.arg0_rdi as i32,
            frame.arg1_rsi as i32,
            frame.arg2_rdx,
            frame.arg3_r10 as u32,
        );

        if (flags & !CLONE_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }
        if dst_va == 0 {
            return Err(Errno::Efault);
        }

        let src_path = proc.fds.lock().get_fd_path(src_fd)?;
        let raw_dst = proc
            .task
            .vm
            .lock()
            .read_user_cstring(dst_va, CLONE_PATH_MAX_LEN)
            .map_err(Errno::from_kern_return)?;
        let dst_path = resolve_at_path(proc, dst_dirfd, &raw_dst)?;
        let bytes = self.execute_clone_paths(proc, &src_path, &dst_path, flags)?;

        self.fclone_ops.fetch_add(1, Ordering::Relaxed);
        self.cloned_bytes.fetch_add(bytes, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#479 openbyid_np(const fsid_t *fsid, const fsobj_id_t *objid, int oflags)`.
    pub fn handle_sys_openbyid_np(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (fsid_va, objid_va, oflags) = (frame.arg0_rdi, frame.arg1_rsi, frame.arg2_rdx as i32);

        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        if fsid_va == 0 || objid_va == 0 || (oflags & O_CREAT) != 0 {
            return Err(Errno::Einval);
        }

        let (raw_fsid, raw_objid) = {
            let mut vm = proc.task.vm.lock();
            let f = vm
                .read_user_bytes(fsid_va, OPENBYID_FSID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            let o = vm
                .read_user_bytes(objid_va, OPENBYID_OBJID_WIRE_LEN)
                .map_err(Errno::from_kern_return)?;
            (f, o)
        };

        let _fsid = OpenByIdFsidWire::decode(&raw_fsid).ok_or(Errno::Einval)?;
        let objid = u64::from_le_bytes([
            raw_objid[0],
            raw_objid[1],
            raw_objid[2],
            raw_objid[3],
            raw_objid[4],
            raw_objid[5],
            raw_objid[6],
            raw_objid[7],
        ]);
        if objid == 0 {
            return Err(Errno::Einval);
        }

        let target_path = self.resolve_vfs_path_by_objid(proc, objid)?;
        let fd = proc.fds.lock().open(&target_path, oflags)?;
        self.openbyid_ops.fetch_add(1, Ordering::Relaxed);
        Ok(fd as i64)
    }

    /// Handles Darwin BSD syscall `#293 identitysvc(int opcode, void *message)`.
    pub fn handle_sys_identitysvc(
        &self,
        proc: &BsdProcess,
        frame: &SyscallFrame,
    ) -> BsdResult<i64> {
        let (opcode, msg_va) = (frame.arg0_rdi as i32, frame.arg1_rsi);

        if msg_va == 0 {
            return Err(Errno::Einval);
        }
        if !matches!(
            opcode,
            IDENTITYSVC_OP_MAP_UID_TO_UUID | IDENTITYSVC_OP_MAP_UUID_TO_UID
        ) {
            return Err(Errno::Einval);
        }

        let raw = proc
            .task
            .vm
            .lock()
            .read_user_bytes(msg_va, IDENTITYSVC_MSG_WIRE_LEN)
            .map_err(Errno::from_kern_return)?;
        let mut msg = IdentitySvcMsgWire::decode(&raw).ok_or(Errno::Einval)?;

        match opcode {
            IDENTITYSVC_OP_MAP_UID_TO_UUID => {
                msg.uuid = darwin_uid_to_uuid(msg.uid);
            }
            IDENTITYSVC_OP_MAP_UUID_TO_UID => {
                msg.uid = darwin_uuid_to_uid(&msg.uuid).ok_or(Errno::Einval)?;
            }
            _ => return Err(Errno::Einval),
        }

        let wire = msg.encode();
        proc.task
            .vm
            .lock()
            .write_user_bytes(msg_va, &wire)
            .map_err(Errno::from_kern_return)?;
        self.identity_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Handles Darwin BSD syscall `#445 usrctl(uint32_t flags)`.
    pub fn handle_sys_usrctl(&self, proc: &BsdProcess, frame: &SyscallFrame) -> BsdResult<i64> {
        if proc.euid.load(Ordering::Acquire) != 0 {
            return Err(Errno::Eperm);
        }
        let flags = frame.arg0_rdi as u32;
        if (flags & !USRCTL_VALID_FLAGS_MASK) != 0 {
            return Err(Errno::Einval);
        }

        self.usrctl_flags.store(flags as u64, Ordering::Release);
        self.usrctl_ops.fetch_add(1, Ordering::Relaxed);
        Ok(0)
    }

    /// Formats `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`) telemetry summary string.
    pub fn telemetry_summary(&self) -> alloc::string::String {
        format!(
            "clone_ops={} fclone_ops={} cloned_bytes={} openbyid_ops={} identity_ops={} usrctl_ops={} usrctl_flags=0x{:x}",
            self.clone_ops.load(Ordering::Relaxed),
            self.fclone_ops.load(Ordering::Relaxed),
            self.cloned_bytes.load(Ordering::Relaxed),
            self.openbyid_ops.load(Ordering::Relaxed),
            self.identity_ops.load(Ordering::Relaxed),
            self.usrctl_ops.load(Ordering::Relaxed),
            self.usrctl_flags.load(Ordering::Acquire),
        )
    }
}
