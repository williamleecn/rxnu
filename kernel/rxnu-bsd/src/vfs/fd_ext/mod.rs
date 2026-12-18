#![forbid(unsafe_code)]

//! Extended `FdTable` Descriptor Metadata (`stat_fd_ex`, `stat_fd`, `SCM_RIGHTS` FD-passing),
//! Hardware Network Bridge Hooks (`pump_hw_network_io`, `query_hw_ifconfig`, `execute_hw_ping`),
//! Stage M49 VirtIO-HID / VirtIO-GPU Hooks, Stage M51 VirtIO-RNG Hooks, & Stage M52 `EVFILT_VNODE` / `FSEvents` Helpers.

use super::*;
use alloc::collections::VecDeque;

mod fd_hooks;
pub use self::fd_hooks::*;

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
        self.touch_parent_mtime_now(old_norm);
        self.touch_parent_mtime_now(new_norm);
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
