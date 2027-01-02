#![forbid(unsafe_code)]

//! Phase LXIII (`v62.0.0` GA) Modularity Split — `RamFs` File Insertion, Streaming Copy-Up,
//! `mkdir`, `unlink`, `rmdir`, and `chmod_path` Write-Through & `EVFILT_VNODE` / `FSEvents` Hooks.

use crate::vfs::fsevents_consts::{
    FSE_CONTENT_MODIFIED, FSE_CREATE_DIR, FSE_CREATE_FILE, FSE_DELETE, FSE_STAT_CHANGED,
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_WRITE,
};
use crate::vfs::*;

impl RamFs {
    pub fn insert_file(&self, path: &str, contents: Vec<u8>) -> BsdResult<()> {
        self.insert_file_with_mode(path, 0o100755, contents)
    }

    pub fn insert_file_with_mode(
        &self,
        path: &str,
        mode: u16,
        contents: Vec<u8>,
    ) -> BsdResult<()> {
        let norm = self.resolve_path_unlocked(path, true)?;
        let new_len = contents.len();
        let reg_mode = if (mode & 0o170000) != 0 {
            (mode & 0o170000) | (mode & 0o7777)
        } else {
            0o100000 | (mode & 0o7777)
        };
        let buf_arc = crate::vfs::types::SyncedFileBuf::arc(contents);
        let (existed, prev_len) = {
            let mut g = self.files.write();
            let mut existed = false;
            let mut prev_len = 0usize;
            if let Some(VfsEntry::RegularFile { cache_id, buf, .. }) = g.get(&norm) {
                existed = true;
                prev_len = buf.read().len();
                invalidate_global_page_cache_file(cache_id.load(Ordering::Acquire));
            }
            Self::ensure_parent_dirs_pub(&mut g, &norm);
            g.insert(
                norm.clone(),
                VfsEntry::RegularFile {
                    path: norm.clone(),
                    buf: Arc::clone(&buf_arc),
                    cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                    mode: reg_mode,
                },
            );
            (existed, prev_len)
        };
        self.remove_whiteout(&norm);
        let need_fat = self.match_fat32_mount(&norm).is_some();
        let need_apfs = self.has_apfs_rw_target(&norm);
        let snapshot = if need_fat || need_apfs {
            Some(buf_arc.read().clone())
        } else {
            None
        };
        self.touch_mtime_now(&norm);
        if !existed {
            self.touch_parent_mtime_now(&norm);
        }
        crate::dylib_cache::invalidate_cached_hfs_path(&norm);
        self.ubc.invalidate_file(&norm);
        if let Some(ref b) = snapshot {
            if need_fat {
                self.persist_fat32_file_if_mounted(&norm, b)?;
            }
            if need_apfs {
                self.persist_apfs_rw_file_if_mounted(&norm, reg_mode, b)?;
            }
        }
        if existed {
            let notes = if new_len > prev_len {
                NOTE_WRITE | NOTE_EXTEND
            } else {
                NOTE_WRITE
            };
            self.emit_vfs_mutation_event(&norm, notes, 0, Some(FSE_CONTENT_MODIFIED));
        } else {
            let notes = if new_len > 0 {
                NOTE_WRITE | NOTE_EXTEND
            } else {
                0
            };
            self.emit_vfs_mutation_event(&norm, notes, NOTE_WRITE, Some(FSE_CREATE_FILE));
        }
        Ok(())
    }

    pub fn copy_up_streaming_file_for_write(&self, resolved_path: &str) -> BsdResult<VfsEntry> {
        let src_opt = {
            let ram_hit = {
                let g = self.files.read();
                match g.get(resolved_path) {
                    Some(VfsEntry::StreamingApfsFile { source, mode, .. }) => {
                        Some(Ok((Arc::clone(source), *mode)))
                    }
                    Some(other) => Some(Err(other.clone())),
                    None => None,
                }
            };
            match ram_hit {
                Some(Ok(v)) => Some(v),
                Some(Err(existing)) => return Ok(existing),
                None => match self.lookup_hfs_fallback(resolved_path) {
                    Some(VfsEntry::StreamingApfsFile { source, mode, .. }) => Some((source, mode)),
                    _ => None,
                },
            }
        };
        let Some((source, mode)) = src_opt else {
            return Err(Errno::Enoent);
        };
        let len = source.file_len() as usize;
        let mut bytes = vec![0u8; len];
        if len > 0 {
            let _ = source
                .read_at(0, &mut bytes)
                .map_err(Errno::from_kern_return)?;
        }
        crate::dylib_cache::invalidate_cached_hfs_path(resolved_path);
        let mut g = self.files.write();
        let entry = VfsEntry::RegularFile {
            path: String::from(resolved_path),
            buf: crate::vfs::types::SyncedFileBuf::arc(bytes),
            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
            mode,
        };
        g.insert(String::from(resolved_path), entry.clone());
        Ok(entry)
    }

    pub fn mkdir(&self, path: &str) -> BsdResult<()> {
        let norm = self.resolve_path_unlocked(path, false)?;
        if self.files.read().contains_key(&norm) || self.lookup_hfs_fallback(&norm).is_some() {
            return Err(Errno::Eexist);
        }
        {
            let mut g = self.files.write();
            if g.contains_key(&norm) {
                return Err(Errno::Eexist);
            }
            Self::ensure_parent_dirs_pub(&mut g, &norm);
            g.insert(norm.clone(), VfsEntry::Directory(norm.clone()));
        }
        self.remove_whiteout(&norm);
        self.touch_mtime_now(&norm);
        self.touch_parent_mtime_now(&norm);
        self.persist_fat32_mkdir_if_mounted(&norm)?;
        self.persist_apfs_rw_mkdir_if_mounted(&norm)?;
        self.emit_vfs_mutation_event(&norm, 0, NOTE_WRITE | NOTE_LINK, Some(FSE_CREATE_DIR));
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> BsdResult<()> {
        let norm = self.resolve_path_unlocked(path, false)?;
        let folded_bflags = self
            .bsd_flags
            .read()
            .get(&self.fold_firmlink_path(&norm))
            .copied()
            .unwrap_or(0);
        if (folded_bflags & (UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN | SF_NOUNLINK_DARWIN)) != 0 {
            return Err(Errno::Eperm);
        }
        let mut g = self.files.write();
        match g.get(&norm) {
            Some(VfsEntry::RegularFile { cache_id, .. }) => {
                let cid = cache_id.load(Ordering::Acquire);
                g.remove(&norm);
                drop(g);
                self.remove_mtime_override(&norm);
                self.touch_parent_mtime_now(&norm);
                crate::dylib_cache::invalidate_cached_hfs_path(&norm);
                invalidate_global_page_cache_file(cid);
                self.ubc.invalidate_file(&norm);
                let _ = self.persist_fat32_unlink_if_mounted(&norm);
                let _ = self.persist_apfs_rw_unlink_if_mounted(&norm);
                self.emit_vfs_mutation_event(
                    &norm,
                    NOTE_DELETE | NOTE_LINK,
                    NOTE_WRITE,
                    Some(FSE_DELETE),
                );
                Ok(())
            }
            Some(VfsEntry::StreamingApfsFile { .. }) | Some(VfsEntry::Symlink { .. }) => {
                g.remove(&norm);
                drop(g);
                self.remove_mtime_override(&norm);
                self.touch_parent_mtime_now(&norm);
                crate::dylib_cache::invalidate_cached_hfs_path(&norm);
                self.ubc.invalidate_file(&norm);
                let _ = self.persist_apfs_rw_unlink_if_mounted(&norm);
                self.emit_vfs_mutation_event(
                    &norm,
                    NOTE_DELETE | NOTE_LINK,
                    NOTE_WRITE,
                    Some(FSE_DELETE),
                );
                Ok(())
            }
            Some(VfsEntry::Directory(_)) => Err(Errno::Eperm),
            Some(_) => Err(Errno::Eperm),
            None => {
                drop(g);
                if self.lookup_hfs_fallback(&norm).is_some() {
                    self.insert_whiteout(norm.clone());
                    self.remove_mtime_override(&norm);
                    self.touch_parent_mtime_now(&norm);
                    crate::dylib_cache::invalidate_cached_hfs_path(&norm);
                    self.ubc.invalidate_file(&norm);
                    self.emit_vfs_mutation_event(
                        &norm,
                        NOTE_DELETE | NOTE_LINK,
                        NOTE_WRITE,
                        Some(FSE_DELETE),
                    );
                    Ok(())
                } else {
                    Err(Errno::Enoent)
                }
            }
        }
    }

    pub fn rmdir(&self, path: &str) -> BsdResult<()> {
        self.rmdir_checked(path)
    }

    pub fn chmod_path(&self, path: &str, new_perm: u16, follow_leaf: bool) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        let need_copy_up = {
            let g_pre = self.files.read();
            matches!(
                g_pre.get(&folded),
                None | Some(VfsEntry::StreamingApfsFile { .. })
            )
        };
        if need_copy_up {
            let _ = self.copy_up_streaming_file_for_write(&folded);
        }
        let in_ram = {
            let mut g = self.files.write();
            if let Some(VfsEntry::RegularFile { mode, buf, .. }) = g.get_mut(&folded) {
                *mode = (*mode & 0o170000) | (new_perm & 0o7777);
                let updated_mode = *mode;
                let snap = if self.has_apfs_rw_target(&folded) {
                    Some(buf.read().clone())
                } else {
                    None
                };
                drop(g);
                if let Some(ref b) = snap {
                    let _ = self.persist_apfs_rw_file_if_mounted(&folded, updated_mode, b);
                }
                self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_STAT_CHANGED));
                return Ok(());
            }
            g.contains_key(&folded)
        };
        if in_ram || self.lookup_hfs_fallback(&folded).is_some() {
            self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_STAT_CHANGED));
            return Ok(());
        }
        Err(Errno::Enoent)
    }
}
