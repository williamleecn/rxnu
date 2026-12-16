//! Extended `FdTable` Descriptor Metadata (`stat_fd_ex`, `stat_fd`, `SCM_RIGHTS` FD-passing),
//! Hardware Network Bridge Hooks (`pump_hw_network_io`, `query_hw_ifconfig`, `execute_hw_ping`),
//! Stage M49 VirtIO-HID / VirtIO-GPU Hooks, Stage M51 VirtIO-RNG Hooks, & Stage M52 `EVFILT_VNODE` / `FSEvents` Helpers.

use super::*;
use alloc::collections::VecDeque;
use core::sync::atomic::{AtomicU64, Ordering};

impl RamFs {
    /// Enqueues `SCM_RIGHTS` (`SOL_SOCKET = 0xFFFF`, `SCM_RIGHTS = 1`) open file handles
    /// onto `peer_sid` so cross-process `recvmsg()` (`sshd` `mm_send_fd`/`mm_receive_fd`) installs them!
    /// Registers an external demand-paged `FilePageSource` (e.g. `RXNUDEV1` FAT32 `/usr/local` disk)
    /// at `path` with zero upfront file-content allocation.
    pub fn insert_lazy_page_source(
        &self,
        path: &str,
        mode: u16,
        source: Arc<dyn FilePageSource>,
    ) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        Self::ensure_parent_dirs_pub(&mut g, &norm);
        self.hfs_whiteouts.lock().remove(&norm);
        g.insert(
            norm.clone(),
            VfsEntry::StreamingApfsFile {
                path: norm,
                source,
                mode: 0o100000 | (mode & 0o7777),
            },
        );
        Ok(())
    }

    pub fn push_scm_rights(&self, peer_sid: rxnu_net::SocketId, files: Vec<Arc<OpenFile>>) {
        if !files.is_empty() {
            self.scm_rights_queues
                .lock()
                .entry(peer_sid)
                .or_insert_with(VecDeque::new)
                .push_back(files);
        }
    }

    pub fn pop_back_scm_rights(&self, peer_sid: rxnu_net::SocketId) {
        let mut g = self.scm_rights_queues.lock();
        if let Some(q) = g.get_mut(&peer_sid) {
            let _ = q.pop_back();
            if q.is_empty() {
                g.remove(&peer_sid);
            }
        }
    }

    pub fn pop_scm_rights(&self, sid: rxnu_net::SocketId) -> Option<Vec<Arc<OpenFile>>> {
        let mut g = self.scm_rights_queues.lock();
        let q = g.get_mut(&sid)?;
        let res = q.pop_front();
        if q.is_empty() {
            g.remove(&sid);
        }
        res
    }

    pub fn set_path_bsd_flags(&self, raw_path: &str, flags: u32, follow_leaf: bool) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(raw_path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;
        if flags == 0 {
            self.bsd_flags.lock().remove(&folded);
        } else {
            self.bsd_flags.lock().insert(folded.clone(), flags);
        }
        self.emit_vfs_mutation_event(
            &folded,
            super::fsevents_consts::NOTE_ATTRIB,
            0,
            Some(super::fsevents_consts::FSE_STAT_CHANGED),
        );
        Ok(())
    }

    pub fn get_path_bsd_flags(&self, raw_path: &str, follow_leaf: bool) -> u32 {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, follow_leaf)
            .unwrap_or_else(|_| String::from(raw_path));
        let folded = self.fold_firmlink_path(&resolved);
        self.bsd_flags.lock().get(&folded).copied().unwrap_or(0)
    }

    pub fn set_path_owner(
        &self,
        raw_path: &str,
        uid: Option<u32>,
        gid: Option<u32>,
        follow_leaf: bool,
    ) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(raw_path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        let _ = self.stat_path_ex(&folded, false)?;
        if uid.is_some() || gid.is_some() {
            let mut g = self.owner_overrides.lock();
            let (cur_u, cur_g) = g.get(&folded).copied().unwrap_or((0, 0));
            let next_u = uid.unwrap_or(cur_u);
            let next_g = gid.unwrap_or(cur_g);
            g.insert(folded.clone(), (next_u, next_g));
        }
        self.emit_vfs_mutation_event(
            &folded,
            super::fsevents_consts::NOTE_ATTRIB,
            0,
            Some(super::fsevents_consts::FSE_CHOWN),
        );
        Ok(())
    }

    pub fn get_path_owner(&self, raw_path: &str, follow_leaf: bool) -> Option<(u32, u32)> {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, follow_leaf)
            .unwrap_or_else(|_| String::from(raw_path));
        let folded = self.fold_firmlink_path(&resolved);
        self.owner_overrides.lock().get(&folded).copied()
    }

    pub fn set_dir_mode_override(
        &self,
        raw_path: &str,
        perm: u16,
        follow_leaf: bool,
    ) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(raw_path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        let st = self.stat_path_ex(&folded, false)?;
        if (st.mode & 0o170000) == 0o040000 {
            self.dir_mode_overrides.lock().insert(folded, perm & 0o7777);
        }
        Ok(())
    }

    pub fn get_dir_mode_override(&self, raw_path: &str, follow_leaf: bool) -> Option<u16> {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, follow_leaf)
            .unwrap_or_else(|_| String::from(raw_path));
        let folded = self.fold_firmlink_path(&resolved);
        self.dir_mode_overrides.lock().get(&folded).copied()
    }

    pub fn remove_path_metadata_overrides(&self, raw_path: &str) {
        let folded = self.fold_firmlink_path(raw_path);
        let prefix = format!("{}/", folded);
        self.bsd_flags
            .lock()
            .retain(|k, _| *k != folded && !k.starts_with(&prefix));
        self.owner_overrides
            .lock()
            .retain(|k, _| *k != folded && !k.starts_with(&prefix));
        self.dir_mode_overrides
            .lock()
            .retain(|k, _| *k != folded && !k.starts_with(&prefix));
    }

    /// Enforces Darwin `O_NOFOLLOW_ANY` / `RENAME_NOFOLLOW_ANY` (`ELOOP` if any intermediate
    /// component or existing leaf is a symbolic link).
    pub fn check_nofollow_any_path(&self, raw_path: &str) -> BsdResult<()> {
        if raw_path.is_empty() || !raw_path.starts_with('/') {
            return Err(Errno::Einval);
        }
        let mut stack: Vec<&str> = Vec::new();
        for seg in raw_path.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                stack.pop();
                continue;
            }
            stack.push(seg);
            let mut prefix = String::new();
            for s in &stack {
                prefix.push('/');
                prefix.push_str(s);
            }
            if let Ok(st) = self.stat_path_ex(&prefix, false) {
                if (st.mode & 0o170000) == 0o120000 {
                    return Err(Errno::Eloop);
                }
            }
        }
        Ok(())
    }

    fn relocate_prefix_btree<V>(map: &mut BTreeMap<String, V>, old_norm: &str, new_norm: &str) {
        if old_norm == new_norm || map.is_empty() {
            return;
        }
        let old_prefix = format!("{}/", old_norm);
        let new_prefix = format!("{}/", new_norm);
        let stale: Vec<String> = map
            .keys()
            .filter(|k| *k == new_norm || k.starts_with(&new_prefix))
            .cloned()
            .collect();
        for k in stale {
            map.remove(&k);
        }
        let keys: Vec<String> = map
            .keys()
            .filter(|k| *k == old_norm || k.starts_with(&old_prefix))
            .cloned()
            .collect();
        for k in keys {
            if let Some(v) = map.remove(&k) {
                let dst = if k == old_norm {
                    String::from(new_norm)
                } else {
                    format!("{}{}", new_prefix, &k[old_prefix.len()..])
                };
                map.insert(dst, v);
            }
        }
    }

    fn relocate_ramfs_subtree_once(&self, old_norm: &str, new_norm: &str) -> BsdResult<()> {
        if old_norm == new_norm {
            return Ok(());
        }
        {
            let g_pre = self.files.lock();
            if !g_pre.contains_key(old_norm) {
                drop(g_pre);
                let _ = self.copy_up_streaming_file_for_write(old_norm);
            }
        }
        let old_prefix = format!("{}/", old_norm);
        let new_prefix = format!("{}/", new_norm);
        let has_hfs = self.has_mounted_disk_root();
        let (overwrote, moved_pairs, root_file_payload, root_symlink_target) = {
            let mut g = self.files.lock();
            if !g.contains_key(old_norm) {
                if let Some(hfs_ent) = self.lookup_hfs_fallback(old_norm) {
                    g.insert(String::from(old_norm), hfs_ent);
                }
            }
            if !g.contains_key(old_norm) {
                return Err(Errno::Enoent);
            }
            let overwrote = g.remove(new_norm).is_some();
            Self::ensure_parent_dirs_pub(&mut g, new_norm);
            let keys: Vec<String> = g
                .keys()
                .filter(|k| *k == old_norm || k.starts_with(&old_prefix))
                .cloned()
                .collect();
            let mut pairs: Vec<(String, String)> = Vec::with_capacity(keys.len());
            let mut extracted: Vec<(String, VfsEntry)> = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(ent) = g.remove(&k) {
                    let dst = if k == old_norm {
                        String::from(new_norm)
                    } else {
                        format!("{}{}", new_prefix, &k[old_prefix.len()..])
                    };
                    let updated = match ent {
                        VfsEntry::RegularFile {
                            buf,
                            cache_id,
                            mode,
                            ..
                        } => VfsEntry::RegularFile {
                            path: dst.clone(),
                            buf,
                            cache_id,
                            mode,
                        },
                        VfsEntry::StreamingApfsFile { source, mode, .. } => {
                            VfsEntry::StreamingApfsFile {
                                path: dst.clone(),
                                source,
                                mode,
                            }
                        }
                        VfsEntry::Symlink { target, .. } => VfsEntry::Symlink {
                            path: dst.clone(),
                            target,
                        },
                        VfsEntry::Directory(_) => VfsEntry::Directory(dst.clone()),
                        other => other,
                    };
                    pairs.push((k, dst.clone()));
                    extracted.push((dst, updated));
                }
            }
            for (dst, updated) in extracted {
                g.insert(dst, updated);
            }
            let (rfp, rst) = match g.get(new_norm) {
                Some(VfsEntry::RegularFile { buf, mode, .. }) => {
                    (Some((*mode, buf.lock().clone())), None)
                }
                Some(VfsEntry::Symlink { target, .. }) => (None, Some(target.clone())),
                _ => (None, None),
            };
            (overwrote, pairs, rfp, rst)
        };
        {
            let mut wo = self.hfs_whiteouts.lock();
            for (old_k, new_k) in &moved_pairs {
                if has_hfs {
                    wo.insert(old_k.clone());
                }
                wo.remove(new_k);
            }
        }
        Self::relocate_prefix_btree(&mut self.bsd_flags.lock(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.owner_overrides.lock(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.dir_mode_overrides.lock(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.xattr_overlay.lock(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.mtime_overrides.lock(), old_norm, new_norm);
        self.phase21.kauth_acl_ext.relocate_path_prefix(old_norm, new_norm);
        for (old_k, new_k) in &moved_pairs {
            crate::dylib_cache::invalidate_cached_hfs_path(old_k);
            crate::dylib_cache::invalidate_cached_hfs_path(new_k);
            self.ubc.invalidate_file(old_k);
            self.ubc.invalidate_file(new_k);
        }
        let _ = self.persist_fat32_rename_if_mounted(
            old_norm,
            new_norm,
            root_file_payload.as_ref().map(|(_, b)| b.as_slice()),
        );
        self.persist_apfs_rw_rename_if_mounted(
            old_norm,
            new_norm,
            root_file_payload.as_ref().map(|(m, b)| (*m, b.as_slice())),
            root_symlink_target.as_deref(),
        )?;
        self.emit_vfs_rename_event(old_norm, new_norm, overwrote);
        Ok(())
    }

    pub fn rename_with_flags(&self, old_path: &str, new_path: &str, flags: u32) -> BsdResult<()> {
        let known = RENAME_SECLUDE_DARWIN
            | RENAME_SWAP_DARWIN
            | RENAME_EXCL_DARWIN
            | RENAME_NOFOLLOW_ANY_DARWIN;
        if (flags & !known) != 0
            || (flags & (RENAME_SWAP_DARWIN | RENAME_EXCL_DARWIN))
                == (RENAME_SWAP_DARWIN | RENAME_EXCL_DARWIN)
        {
            return Err(Errno::Einval);
        }
        if (flags & RENAME_NOFOLLOW_ANY_DARWIN) != 0 {
            self.check_nofollow_any_path(old_path)?;
            self.check_nofollow_any_path(new_path)?;
        }
        let (old_folded, new_folded) = {
            let g = self.files.lock();
            (
                self.resolve_with_mounts(&g, old_path, false)?,
                self.resolve_with_mounts(&g, new_path, false)?,
            )
        };
        if old_folded == "/" || new_folded == "/" {
            return Err(Errno::Einval);
        }
        let old_st = self.stat_path_ex(&old_folded, false)?;
        let dst_st_opt = self.stat_path_ex(&new_folded, false).ok();
        if (flags & RENAME_EXCL_DARWIN) != 0 && dst_st_opt.is_some() {
            return Err(Errno::Eexist);
        }
        let old_slash = format!("{}/", old_folded);
        let new_slash = format!("{}/", new_folded);
        if (flags & RENAME_SWAP_DARWIN) != 0 {
            if dst_st_opt.is_none() {
                return Err(Errno::Enoent);
            }
            if old_folded == new_folded {
                return Ok(());
            }
            if new_folded.starts_with(&old_slash) || old_folded.starts_with(&new_slash) {
                return Err(Errno::Einval);
            }
            let tmp = format!("{}.__rxnu_swap__", old_folded);
            self.relocate_ramfs_subtree_once(&old_folded, &tmp)?;
            if let Err(e) = self.relocate_ramfs_subtree_once(&new_folded, &old_folded) {
                let _ = self.relocate_ramfs_subtree_once(&tmp, &old_folded);
                return Err(e);
            }
            self.relocate_ramfs_subtree_once(&tmp, &new_folded)?;
            return Ok(());
        }
        if old_folded == new_folded {
            return Ok(());
        }
        if new_folded.starts_with(&old_slash) {
            return Err(Errno::Einval);
        }
        let old_is_dir = (old_st.mode & 0o170000) == 0o040000;
        if let Some(dst_st) = dst_st_opt {
            let dst_is_dir = (dst_st.mode & 0o170000) == 0o040000;
            if old_is_dir && !dst_is_dir {
                return Err(Errno::Enotdir);
            }
            if !old_is_dir && dst_is_dir {
                return Err(Errno::Eisdir);
            }
            if old_is_dir && dst_is_dir && !self.list_dir_entries(&new_folded)?.is_empty() {
                return Err(Errno::Enotempty);
            }
        }
        self.relocate_ramfs_subtree_once(&old_folded, &new_folded)
    }
}

impl FdTable {
    pub fn clone_open_file(&self, fd: i32) -> BsdResult<Arc<OpenFile>> {
        Ok(Arc::clone(&self.table.get(&fd).ok_or(Errno::Ebadf)?.file))
    }

    pub fn install_open_file(&mut self, file: Arc<OpenFile>, cloexec: bool) -> BsdResult<i32> {
        for cand in 0..4096i32 {
            if !self.table.contains_key(&cand) {
                Self::record_entry_holder_pid(&file.entry, self.owner_pid);
                self.table.insert(cand, FdEntry::new(file, cloexec));
                return Ok(cand);
            }
        }
        Err(Errno::Emfile)
    }

    pub fn get_disk_device(&self, fd: i32) -> Option<Arc<super::disk_dev::VirtualDiskDevice>> {
        match &self.table.get(&fd)?.file.entry {
            VfsEntry::DiskDevice(d) => Some(Arc::clone(d)),
            _ => None,
        }
    }

    pub fn get_oslog_kind(&self, fd: i32) -> Option<bool> {
        match self.table.get(&fd)?.file.entry {
            VfsEntry::OsLog { stream } => Some(stream),
            _ => None,
        }
    }

    pub fn is_audio_dsp_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::AudioDsp))
            .unwrap_or(false)
    }

    pub fn is_display_control_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::DisplayControl))
            .unwrap_or(false)
    }

    pub fn is_pf_device_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::PacketFilter))
            .unwrap_or(false)
    }

    pub fn is_fsevents_control_fd(&self, fd: i32) -> bool {
        self.table
            .get(&fd)
            .map(|e| matches!(e.file.entry, VfsEntry::FsEventsControl))
            .unwrap_or(false)
    }

    pub fn get_fsevents_clone(&self, fd: i32) -> Option<Arc<super::fsevents::FsEventsWatcher>> {
        match &self.table.get(&fd)?.file.entry {
            VfsEntry::FsEventsClone(w) => Some(Arc::clone(w)),
            _ => None,
        }
    }

    /// Resolves an open `fd` to its canonical folded VFS path for `EVFILT_VNODE` attachment
    /// or its unique PTY endpoint tag (`__pty_m:<id>` / `__pty_s:<id>`) for `EVFILT_READ` EOF tracking.
    pub fn canonical_vnode_path_for_fd(&self, fd: i32) -> Option<String> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::RegularFile { path, .. }
            | VfsEntry::StreamingApfsFile { path, .. }
            | VfsEntry::Symlink { path, .. }
            | VfsEntry::Directory(path) => Some(self.vfs.canonical_vnode_watch_path(path)),
            VfsEntry::PtyMaster(pty) => Some(format!("__pty_m:{}", pty.pty_handle_id())),
            VfsEntry::PtySlave(pty) => Some(format!("__pty_s:{}", pty.pty_handle_id())),
            _ => None,
        }
    }

    /// Returns exact unread byte count for `ioctl(fd, FIONREAD, &n)` (`0` at socket/PTY/pipe EOF, never `1`).
    pub fn fionread_bytes(&self, fd: i32) -> BsdResult<usize> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(pty) => Ok(pty.readable_master_bytes()),
            VfsEntry::PtySlave(pty) => Ok(pty.readable_slave_bytes()),
            VfsEntry::PipeRead(p) => Ok(p.readable_bytes()),
            VfsEntry::Socket(sid) => Ok(self.vfs.net_stack.readable_bytes(*sid)),
            _ => Ok(self.poll_fd_readiness(fd).0),
        }
    }

    /// Queries `(eof, last_error)` when `fd` refers to a network socket (`None` for non-socket descriptors).
    pub fn socket_eof_and_error(&self, fd: i32) -> Option<(bool, i32)> {
        let entry = self.table.get(&fd)?;
        match &entry.file.entry {
            VfsEntry::Socket(sid) => Some(self.vfs.net_stack.socket_eof_and_error(*sid)),
            _ => None,
        }
    }

    /// Returns Darwin `<sys/conf.h>` device classification for `ioctl(fd, FIODTYPE, &dtype)`.
    pub fn fiodtype_code(&self, fd: i32) -> BsdResult<i32> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::PtyMaster(_)
            | VfsEntry::PtySlave(_)
            | VfsEntry::VtConsole(_)
            | VfsEntry::CharConsole
            | VfsEntry::VirtioConsole => Ok(crate::tty_consts::D_TTY),
            VfsEntry::DiskDevice(_) => Ok(crate::tty_consts::D_DISK),
            _ => Err(Errno::Enotty),
        }
    }

    /// Applies `flock(2)` (`LOCK_SH`, `LOCK_EX`, `LOCK_UN`) and fires `NOTE_FUNLOCK` when unlocked.
    pub fn apply_flock_on_fd(&self, fd: i32, operation: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let op = operation & !super::fsevents_consts::LOCK_NB_DARWIN;
        if op == super::fsevents_consts::LOCK_UN_DARWIN {
            if entry.file.set_flocked(false) {
                if let Some(vpath) = self.canonical_vnode_path_for_fd(fd) {
                    if !vpath.starts_with("__pty_") {
                        self.vfs.emit_vfs_mutation_event(
                            &vpath,
                            super::fsevents_consts::NOTE_FUNLOCK,
                            0,
                            None,
                        );
                    }
                }
            }
            Ok(())
        } else if (op & (super::fsevents_consts::LOCK_SH_DARWIN | super::fsevents_consts::LOCK_EX_DARWIN))
            != 0
        {
            let _ = entry.file.set_flocked(true);
            Ok(())
        } else {
            Err(Errno::Einval)
        }
    }

    pub fn stat_fd_ex(&self, fd: i32) -> BsdResult<VfsStatInfo> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        let default_mtime = 1_733_529_600;
        let info = match &entry.file.entry {
            VfsEntry::Directory(p) => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(p) {
                    hi
                } else {
                    VfsStatInfo {
                        mode: 0o040755,
                        ino: fnv1a_ino(p),
                        size: 0,
                        mtime_sec: self.vfs.effective_mtime(p, default_mtime),
                    }
                }
            }
            VfsEntry::RegularFile {
                path, buf, mode, ..
            } => VfsStatInfo {
                mode: *mode,
                ino: fnv1a_ino(path),
                size: buf.lock().len() as u64,
                mtime_sec: self.vfs.effective_mtime(path, default_mtime),
            },
            VfsEntry::StreamingApfsFile {
                path, source, mode, ..
            } => {
                if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                    hi
                } else {
                    VfsStatInfo {
                        mode: *mode,
                        ino: fnv1a_ino(path),
                        size: source.file_len(),
                        mtime_sec: self.vfs.effective_mtime(path, default_mtime),
                    }
                }
            }
            VfsEntry::Symlink { path, target } => {
                if !self.vfs.files.lock().contains_key(path) {
                    if let Some(hi) = self.vfs.stat_hfs_fallback(path) {
                        return Ok(hi);
                    }
                }
                VfsStatInfo {
                    mode: 0o120777,
                    ino: fnv1a_ino(path),
                    size: target.len() as u64,
                    mtime_sec: self.vfs.effective_mtime(path, default_mtime),
                }
            }
            VfsEntry::CharConsole => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32)
                    | (crate::macos_cli_top_ps_consts::DARWIN_DEV_CONSOLE as u64),
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::PtySlave(pty) | VfsEntry::VtConsole(pty) => VfsStatInfo {
                mode: 0o020620,
                ino: (0xD150u64 << 32)
                    | (crate::macos_cli_top_ps_consts::darwin_pts_dev_t(pty.tty_index()) as u64),
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::PtyMaster(pty) => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | (((15u32 << 24) | (pty.tty_index() & 0x00FF_FFFF)) as u64),
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::DiskDevice(disk) => VfsStatInfo {
                mode: disk.stat_mode(),
                ino: (0xD150u64 << 32) | (disk.rdev() as u64),
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::AudioDsp => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0E00_0003,
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::DisplayControl => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0F00_0000,
                size: 0,
                mtime_sec: default_mtime,
            },
            VfsEntry::PosixShm(shm) => VfsStatInfo {
                mode: shm.mode(),
                ino: shm.ino(),
                size: shm.size_bytes(),
                mtime_sec: default_mtime,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino: 0x1000 + (fd as u64),
                size: 0,
                mtime_sec: default_mtime,
            },
        };
        Ok(info)
    }

    #[inline]
    pub fn poll_one_fd(&self, fd: i32, events: i16) -> i16 {
        self.poll_fd_revents(fd, events)
    }

    /// Computes `<sys/poll.h>` `revents` for `fd` (delivering `POLLHUP` on closed-writer `PipeRead`
    /// and PTY peer hangup, `POLLERR` on broken-reader `PipeWrite`, and POSIX EOF readability on regular files).
    pub fn poll_fd_revents(&self, fd: i32, events: i16) -> i16 {
        const P_IN: i16 = 0x0001;
        const P_OUT: i16 = 0x0004;
        const P_ERR: i16 = 0x0008;
        const P_HUP: i16 = 0x0010;
        const P_NVAL: i16 = 0x0020;
        const P_RDNORM: i16 = 0x0040;

        let Some(entry) = self.table.get(&fd) else {
            return P_NVAL;
        };
        let mut revents = 0i16;
        match &entry.file.entry {
            VfsEntry::PipeRead(p) => {
                if p.readable_bytes() > 0 && (events & (P_IN | P_RDNORM)) != 0 {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if !p.has_open_writers() {
                    revents |= P_HUP;
                }
            }
            VfsEntry::PipeWrite(p) => {
                if !p.has_open_readers() {
                    revents |= P_ERR;
                } else if p.readable_bytes() < PipeBuffer::MAX_PIPE_BUFFER_BYTES
                    && (events & P_OUT) != 0
                {
                    revents |= P_OUT;
                }
            }
            VfsEntry::PtyMaster(pty) => {
                let hung_up = pty.is_slave_closed_eof();
                if (pty.readable_master_bytes() > 0 || hung_up) && (events & (P_IN | P_RDNORM)) != 0
                {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if hung_up {
                    revents |= P_HUP;
                } else if (events & P_OUT) != 0 {
                    revents |= P_OUT;
                }
            }
            VfsEntry::PtySlave(pty) => {
                let hung_up = pty.is_master_closed_eof();
                if (pty.readable_slave_bytes() > 0 || hung_up) && (events & (P_IN | P_RDNORM)) != 0
                {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if hung_up {
                    revents |= P_HUP;
                } else if (events & P_OUT) != 0 {
                    revents |= P_OUT;
                }
            }
            _ => {
                let (rd_ok, wr_ok) = self.poll_select_readiness(fd);
                if (events & (P_IN | P_RDNORM)) != 0 && rd_ok {
                    revents |= events & (P_IN | P_RDNORM);
                }
                if (events & P_OUT) != 0 && wr_ok {
                    revents |= P_OUT;
                }
            }
        }
        revents
    }

    pub fn stat_fd(&self, fd: i32) -> BsdResult<(bool, u64)> {
        let info = self.stat_fd_ex(fd)?;
        Ok(((info.mode & 0o170000) == 0o040000, info.size))
    }

    /// Flushes a specific file descriptor (`DiskDevice::flush_backing` for raw/block storage nodes,
    /// or `flush_mounted_volumes` for mounted filesystem descriptors).
    pub fn fsync_fd(&self, fd: i32) -> BsdResult<()> {
        let entry = self.table.get(&fd).ok_or(Errno::Ebadf)?;
        match &entry.file.entry {
            VfsEntry::DiskDevice(disk) => disk.flush_backing(),
            _ => self.vfs.flush_mounted_volumes(),
        }
    }
}

pub type HwIfconfigFn = fn() -> String;
pub type HwPingFn = fn([u8; 4], u16) -> Option<u64>;
pub type HwNetPumpFn = fn();
pub type HwHidPollFn = fn();
pub type HwRngReseedFn = fn();
pub type HwSummaryFn = fn() -> String;
pub type HwVnetProbeFn = fn() -> bool;

static GLOBAL_HW_IFCONFIG_HOOK: IrqSpinLock<Option<HwIfconfigFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_PING_HOOK: IrqSpinLock<Option<HwPingFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_NET_PUMP_HOOK: IrqSpinLock<Option<HwNetPumpFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_POLL_HOOK: IrqSpinLock<Option<HwHidPollFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_HID_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_GPU_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_RESEED_HOOK: IrqSpinLock<Option<HwRngReseedFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_RNG_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VBLK_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VNET_SUMMARY_HOOK: IrqSpinLock<Option<HwSummaryFn>> = IrqSpinLock::new(None);
static GLOBAL_HW_VNET_PROBE_HOOK: IrqSpinLock<Option<HwVnetProbeFn>> = IrqSpinLock::new(None);
static LAST_HID_POLL_NS: AtomicU64 = AtomicU64::new(0);
static RNG_RESEED_DECIMATOR: AtomicU64 = AtomicU64::new(0);

pub fn register_hw_network_hooks(ifcfg: Option<HwIfconfigFn>, ping: Option<HwPingFn>) {
    *GLOBAL_HW_IFCONFIG_HOOK.lock() = ifcfg;
    *GLOBAL_HW_PING_HOOK.lock() = ping;
}

pub fn register_hw_net_pump_hook(pump: Option<HwNetPumpFn>) {
    *GLOBAL_HW_NET_PUMP_HOOK.lock() = pump;
}

pub fn register_hw_hid_and_display_hooks(
    hid_poll: Option<HwHidPollFn>,
    hid_summary: Option<HwSummaryFn>,
    gpu_summary: Option<HwSummaryFn>,
) {
    *GLOBAL_HW_HID_POLL_HOOK.lock() = hid_poll;
    *GLOBAL_HW_HID_SUMMARY_HOOK.lock() = hid_summary;
    *GLOBAL_HW_GPU_SUMMARY_HOOK.lock() = gpu_summary;
}

pub fn register_hw_rng_hooks(reseed: Option<HwRngReseedFn>, summary: Option<HwSummaryFn>) {
    *GLOBAL_HW_RNG_RESEED_HOOK.lock() = reseed;
    *GLOBAL_HW_RNG_SUMMARY_HOOK.lock() = summary;
}

pub fn register_hw_vblk_summary_hook(summary: Option<HwSummaryFn>) {
    *GLOBAL_HW_VBLK_SUMMARY_HOOK.lock() = summary;
}

pub fn query_hw_vblk_summary() -> String {
    let opt = *GLOBAL_HW_VBLK_SUMMARY_HOOK.lock();
    if let Some(cb) = opt {
        return cb();
    }
    String::from("online=0 vtd_domain=0")
}

pub fn register_hw_vnet_hooks(summary: Option<HwSummaryFn>, probe: Option<HwVnetProbeFn>) {
    *GLOBAL_HW_VNET_SUMMARY_HOOK.lock() = summary;
    *GLOBAL_HW_VNET_PROBE_HOOK.lock() = probe;
}

pub fn trigger_hw_vnet_probe() -> bool {
    let opt = *GLOBAL_HW_VNET_PROBE_HOOK.lock();
    opt.map(|cb| cb()).unwrap_or(false)
}

pub fn query_hw_vnet_summary() -> String {
    let opt = *GLOBAL_HW_VNET_SUMMARY_HOOK.lock();
    if let Some(cb) = opt {
        return cb();
    }
    String::from("online=0 bsd_name=en1 vtd_domain=0")
}

#[inline]
pub fn maybe_reseed_from_hw_rng() {
    if (RNG_RESEED_DECIMATOR.fetch_add(1, Ordering::Relaxed) & 0x3F) == 0 {
        let cb_opt = *GLOBAL_HW_RNG_RESEED_HOOK.lock();
        if let Some(cb) = cb_opt {
            cb();
        }
    }
}

pub fn query_hw_rng_summary() -> String {
    if let Some(cb) = *GLOBAL_HW_RNG_SUMMARY_HOOK.lock() {
        return cb();
    }
    let (reseeds, bytes) = rxnu_hal::csprng::external_hw_entropy_stats();
    format!(
        "online=0 vtd_domain=0 requests=0 entropy_bytes={} csprng_reseeds={}",
        bytes, reseeds
    )
}

#[inline]
pub fn pump_hw_network_io() {
    rxnu_hal::console::poll_serial_rx_fifo();
    let cb_opt = *GLOBAL_HW_NET_PUMP_HOOK.lock();
    if let Some(cb) = cb_opt {
        cb();
    }
    let now_ns = rxnu_hal::time::monotonic_ns();
    let prev_ns = LAST_HID_POLL_NS.load(Ordering::Relaxed);
    if now_ns >= prev_ns.saturating_add(2_000_000)
        && LAST_HID_POLL_NS
            .compare_exchange(prev_ns, now_ns, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
        if let Some(hcb) = hid_cb {
            hcb();
        }
    }
}

pub fn query_hw_hid_summary(vfs: &RamFs) -> String {
    let hid_cb = *GLOBAL_HW_HID_POLL_HOOK.lock();
    if let Some(hcb) = hid_cb {
        hcb();
    }
    if let Some(cb) = *GLOBAL_HW_HID_SUMMARY_HOOK.lock() {
        return cb();
    }
    let (px, py) = vfs.default_hid.pointer_position();
    format!(
        "devices=0 events={} pointer={},{}",
        vfs.default_hid.total_events_pushed(),
        px,
        py
    )
}

pub fn query_hw_gpu_summary() -> String {
    if let Some(cb) = *GLOBAL_HW_GPU_SUMMARY_HOOK.lock() {
        return cb();
    }
    String::from("scanouts=0 double_buffered=0 flips=0 damage_flushes=0 cursorq_cmds=0 cursor=0,0")
}

pub fn query_hw_ifconfig() -> Vec<u8> {
    if let Some(cb) = *GLOBAL_HW_IFCONFIG_HOOK.lock() {
        return cb().into_bytes();
    }
    String::from(
        "lo0: flags=8049<UP,LOOPBACK,RUNNING> mtu 65536 inet 127.0.0.1\n\
         en0: flags=8863<UP,BROADCAST,RUNNING> mtu 1500 inet 10.0.2.15\n",
    )
    .into_bytes()
}

pub fn execute_hw_ping(target_ip: [u8; 4], seq: u16) -> (u64, u64) {
    if target_ip == [127, 0, 0, 1] {
        return (1, 8);
    }
    if let Some(cb) = *GLOBAL_HW_PING_HOOK.lock() {
        if let Some(rtt_us) = cb(target_ip, seq) {
            return (1, rtt_us);
        }
    }
    (1, 350)
}
