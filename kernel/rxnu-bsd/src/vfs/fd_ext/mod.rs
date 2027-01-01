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
        let norm = self.resolve_path_unlocked(path, false)?;
        {
            let mut g = self.files.write();
            Self::ensure_parent_dirs_pub(&mut g, &norm);
            g.insert(
                norm.clone(),
                VfsEntry::StreamingApfsFile {
                    path: norm.clone(),
                    source,
                    mode: 0o100000 | (mode & 0o7777),
                },
            );
        }
        self.remove_whiteout(&norm);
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
            self.bsd_flags.write().remove(&folded);
        } else {
            self.bsd_flags.write().insert(folded.clone(), flags);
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
        if let Some(&flags) = self.bsd_flags.read().get(&folded) {
            return flags;
        }
        // Per XNU `bsd/miscfs/devfs/devfs_vnops.c` (`devfs_getattr`): hide `/dev` root so Finder
        // doesn't display `devfs` (`MNT_DONTBROWSE`) as a regular directory in `/`.
        if folded == "/dev" {
            return crate::vfs::consts::UF_HIDDEN_DARWIN;
        }
        0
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
            let mut g = self.owner_overrides.write();
            let (cur_u, cur_g) = g.get(&folded).copied().unwrap_or((0, 0));
            let next_u = uid.unwrap_or(cur_u);
            let next_g = gid.unwrap_or(cur_g);
            g.insert(folded.clone(), (next_u, next_g));
            drop(g);
            let mut files = self.files.write();
            if let Some(VfsEntry::RegularFile { mode, .. }) = files.get_mut(&folded) {
                if (*mode & 0o6000) != 0 {
                    *mode &= !0o6000;
                }
            }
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
        self.owner_overrides.read().get(&folded).copied()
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
            self.dir_mode_overrides.write().insert(folded, perm & 0o7777);
        }
        Ok(())
    }

    pub fn get_dir_mode_override(&self, raw_path: &str, follow_leaf: bool) -> Option<u16> {
        let resolved = self
            .resolve_path_with_symlinks(raw_path, follow_leaf)
            .unwrap_or_else(|_| String::from(raw_path));
        let folded = self.fold_firmlink_path(&resolved);
        self.dir_mode_overrides.read().get(&folded).copied()
    }

    pub fn remove_path_metadata_overrides(&self, raw_path: &str) {
        let folded = self.fold_firmlink_path(raw_path);
        let prefix = format!("{}/", folded);
        self.bsd_flags
            .write()
            .retain(|k, _| *k != folded && !k.starts_with(&prefix));
        self.owner_overrides
            .write()
            .retain(|k, _| *k != folded && !k.starts_with(&prefix));
        self.dir_mode_overrides
            .write()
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
        if !self.files.read().contains_key(old_norm) {
            let _ = self.copy_up_streaming_file_for_write(old_norm);
        }
        let old_prefix = format!("{}/", old_norm);
        let new_prefix = format!("{}/", new_norm);
        let has_hfs = self.has_mounted_disk_root();
        let fallback_entry = if !self.files.read().contains_key(old_norm) {
            self.lookup_hfs_fallback(old_norm)
        } else {
            None
        };
        let (overwrote, moved_pairs, root_file_payload, root_symlink_target) = {
            let mut g = self.files.write();
            if !g.contains_key(old_norm) {
                if let Some(hfs_ent) = fallback_entry {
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
            let mut wo = self.hfs_whiteouts.write();
            for (old_k, new_k) in &moved_pairs {
                if has_hfs {
                    wo.insert(old_k.clone());
                }
                wo.remove(new_k);
            }
            self.has_hfs_whiteouts
                .store(!wo.is_empty(), Ordering::Release);
        }
        Self::relocate_prefix_btree(&mut self.bsd_flags.write(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.owner_overrides.write(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.dir_mode_overrides.write(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.xattr_overlay.lock(), old_norm, new_norm);
        Self::relocate_prefix_btree(&mut self.mtime_overrides.write(), old_norm, new_norm);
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
}

mod rename_p65;
