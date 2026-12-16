//! `RamFs` Read-Only / Streaming APFS Root Overlay, Catalog Mount, Write-Through Mutation Hooks,
//! & Stage M52 `EVFILT_VNODE` / `/dev/fsevents` Real-Time Mutation Notifications.

use super::fsevents_consts::{
    FSE_CONTENT_MODIFIED, FSE_CREATE_DIR, FSE_CREATE_FILE, FSE_DELETE, FSE_STAT_CHANGED,
    NOTE_ATTRIB, NOTE_DELETE, NOTE_EXTEND, NOTE_LINK, NOTE_REVOKE, NOTE_WRITE,
};
use super::*;

impl RamFs {
    pub fn mount_apfs_volume(
        &self,
        vol: &ApfsVolume,
        mount_as_root_overlay: bool,
    ) -> BsdResult<usize> {
        let exported = vol.export_all_files().map_err(|_| Errno::Eio)?;
        let clean_vol = vol.volume_name().replace(' ', "");
        let count = exported.len();
        for (rel_path, bytes) in exported {
            let vol_path = format!("/Volumes/{}{}", clean_vol, rel_path);
            self.insert_file(&vol_path, bytes.clone())?;
            if mount_as_root_overlay {
                self.insert_file(&rel_path, bytes)?;
            }
        }
        Ok(count)
    }

    pub fn mount_streaming_apfs_volume(
        &self,
        vol: Arc<IrqSpinLock<ApfsStreamingVolume>>,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        let (clean_vol, catalog) = {
            let vg = vol.lock();
            let cv = vg.volume_name().replace(' ', "");
            let cat = vg.export_catalog_entries().map_err(|_| Errno::Eio)?;
            (cv, cat)
        };

        let mut reg_cnt = 0usize;
        let mut sym_cnt = 0usize;
        let mut dir_cnt = 0usize;
        let mut g = self.files.lock();

        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    dir_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.entry(vp.clone())
                        .or_insert_with(|| VfsEntry::Directory(vp));
                    if mount_as_root_overlay && path != "/dev" {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.entry(path.clone())
                            .or_insert_with(|| VfsEntry::Directory(path));
                    }
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    sym_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::Symlink {
                            path: vp,
                            target: target.clone(),
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.insert(path.clone(), VfsEntry::Symlink { path, target });
                    }
                }
                ApfsCatalogEntry::RegularFile {
                    path,
                    oid,
                    mode,
                    size_bytes,
                } => {
                    reg_cnt += 1;
                    let src: Arc<dyn FilePageSource> =
                        StreamingApfsPageSource::new(Arc::clone(&vol), oid, size_bytes);
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::StreamingApfsFile {
                            path: vp,
                            source: Arc::clone(&src),
                            mode,
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.insert(
                            path.clone(),
                            VfsEntry::StreamingApfsFile { path, source: src, mode },
                        );
                    }
                }
            }
        }
        Ok((reg_cnt, sym_cnt, dir_cnt))
    }

    /// Mount a genuine Apple `NativeApfsVolume` (macOS / `hdiutil` / RXNU-formatted) via
    /// on-demand `NativeApfsPageSource` streaming (zero full-file RAM preload!).
    pub fn mount_native_apfs_streaming_volume(
        &self,
        vol: Arc<IrqSpinLock<NativeApfsVolume>>,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        let (clean_vol, catalog, all_xattrs) = {
            let mut vg = vol.lock();
            let cv = vg.volume_name().replace(' ', "");
            let cat = vg.export_catalog_entries().map_err(|_| Errno::Eio)?;
            let xas = vg.export_all_xattrs().unwrap_or_default();
            (cv, cat, xas)
        };

        let mut reg_cnt = 0usize;
        let mut sym_cnt = 0usize;
        let mut dir_cnt = 0usize;
        let mut g = self.files.lock();

        for item in catalog {
            match item {
                ApfsCatalogEntry::Directory { path, .. } => {
                    dir_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.entry(vp.clone())
                        .or_insert_with(|| VfsEntry::Directory(vp));
                    if mount_as_root_overlay && path != "/dev" {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.entry(path.clone())
                            .or_insert_with(|| VfsEntry::Directory(path));
                    }
                }
                ApfsCatalogEntry::Symlink { path, target, .. } => {
                    sym_cnt += 1;
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::Symlink {
                            path: vp,
                            target: target.clone(),
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.insert(path.clone(), VfsEntry::Symlink { path, target });
                    }
                }
                ApfsCatalogEntry::RegularFile {
                    path,
                    oid,
                    mode,
                    size_bytes,
                } => {
                    reg_cnt += 1;
                    let src: Arc<dyn FilePageSource> =
                        NativeApfsPageSource::new(Arc::clone(&vol), oid, size_bytes);
                    let vp = format!("/Volumes/{}{}", clean_vol, path);
                    Self::ensure_parent_dirs_pub(&mut g, &vp);
                    g.insert(
                        vp.clone(),
                        VfsEntry::StreamingApfsFile {
                            path: vp,
                            source: Arc::clone(&src),
                            mode,
                        },
                    );
                    if mount_as_root_overlay && !path.starts_with("/dev/") {
                        Self::ensure_parent_dirs_pub(&mut g, &path);
                        g.insert(
                            path.clone(),
                            VfsEntry::StreamingApfsFile { path, source: src, mode },
                        );
                    }
                }
            }
        }
        drop(g);

        if !all_xattrs.is_empty() {
            let mut xo = self.xattr_overlay.lock();
            for (rel_path, attr_name, val) in all_xattrs {
                let vp = format!("/Volumes/{}{}", clean_vol, rel_path);
                xo.entry(vp).or_default().insert(attr_name.clone(), Some(val.clone()));
                if mount_as_root_overlay && !rel_path.starts_with("/dev/") {
                    xo.entry(rel_path).or_default().insert(attr_name, Some(val));
                }
            }
        }
        Ok((reg_cnt, sym_cnt, dir_cnt))
    }

    pub(super) fn ensure_parent_dirs_pub(map: &mut BTreeMap<String, VfsEntry>, norm: &str) {
        let mut acc = String::new();
        let parts: Vec<&str> = norm.split('/').filter(|s| !s.is_empty()).collect();
        if parts.len() <= 1 {
            return;
        }
        for seg in &parts[..parts.len() - 1] {
            acc.push('/');
            acc.push_str(seg);
            map.entry(acc.clone())
                .or_insert_with(|| VfsEntry::Directory(acc.clone()));
        }
    }

    pub fn resolve_path_with_symlinks(&self, path: &str, follow_leaf: bool) -> BsdResult<String> {
        let g = self.files.lock();
        self.resolve_with_mounts(&g, path, follow_leaf)
    }

    pub fn insert_symlink(&self, path: &str, target: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        Self::ensure_parent_dirs_pub(&mut g, &norm);
        self.hfs_whiteouts.lock().remove(&norm);
        g.insert(
            norm.clone(),
            VfsEntry::Symlink {
                path: norm.clone(),
                target: String::from(target),
            },
        );
        drop(g);
        crate::dylib_cache::invalidate_cached_hfs_path(&norm);
        self.persist_apfs_rw_symlink_if_mounted(&norm, target)?;
        self.emit_vfs_mutation_event(&norm, NOTE_WRITE, NOTE_WRITE, Some(FSE_CREATE_FILE));
        Ok(())
    }

    pub fn hard_link(&self, src_path: &str, dst_path: &str) -> BsdResult<()> {
        {
            let g_pre = self.files.lock();
            let src_norm = self.resolve_with_mounts(&g_pre, src_path, true)?;
            if matches!(
                g_pre.get(&src_norm),
                None | Some(VfsEntry::StreamingApfsFile { .. })
            ) {
                drop(g_pre);
                let _ = self.copy_up_streaming_file_for_write(&src_norm);
            }
        }
        let mut g = self.files.lock();
        let src_norm = self.resolve_with_mounts(&g, src_path, true)?;
        let dst_norm = self.resolve_with_mounts(&g, dst_path, false)?;
        if g.contains_key(&dst_norm) {
            return Err(Errno::Eexist);
        }
        let (buf, cache_id, mode) = match g.get(&src_norm) {
            Some(VfsEntry::RegularFile {
                buf,
                cache_id,
                mode,
                ..
            }) => (Arc::clone(buf), Arc::clone(cache_id), *mode),
            Some(VfsEntry::Directory(_)) => return Err(Errno::Eperm),
            Some(_) => return Err(Errno::Einval),
            None => return Err(Errno::Enoent),
        };
        Self::ensure_parent_dirs_pub(&mut g, &dst_norm);
        self.hfs_whiteouts.lock().remove(&dst_norm);
        g.insert(
            dst_norm.clone(),
            VfsEntry::RegularFile {
                path: dst_norm.clone(),
                buf: Arc::clone(&buf),
                cache_id,
                mode,
            },
        );
        let snap = if self.has_apfs_rw_target(&dst_norm) {
            Some(buf.lock().clone())
        } else {
            None
        };
        drop(g);
        crate::dylib_cache::invalidate_cached_hfs_path(&dst_norm);
        if let Some(ref b) = snap {
            let _ = self.persist_apfs_rw_hardlink_if_mounted(&src_norm, &dst_norm, mode, b);
        }
        self.emit_vfs_mutation_event(&src_norm, NOTE_LINK, 0, None);
        self.emit_vfs_mutation_event(&dst_norm, NOTE_LINK, NOTE_WRITE | NOTE_LINK, Some(FSE_CREATE_FILE));
        Ok(())
    }

    pub fn revoke_path(&self, path: &str) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(path, true)?;
        let _ = self.stat_path_ex(&resolved, false)?;
        self.emit_vfs_mutation_event(&resolved, NOTE_REVOKE, 0, None);
        Ok(())
    }

    pub fn insert_file(&self, path: &str, contents: Vec<u8>) -> BsdResult<()> {
        self.insert_file_with_mode(path, 0o100755, contents)
    }

    pub fn insert_file_with_mode(
        &self,
        path: &str,
        mode: u16,
        contents: Vec<u8>,
    ) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, true)?;
        let mut existed = false;
        let mut prev_len = 0usize;
        if let Some(VfsEntry::RegularFile { cache_id, buf, .. }) = g.get(&norm) {
            existed = true;
            prev_len = buf.lock().len();
            invalidate_global_page_cache_file(cache_id.load(Ordering::Acquire));
        }
        let new_len = contents.len();
        Self::ensure_parent_dirs_pub(&mut g, &norm);
        self.hfs_whiteouts.lock().remove(&norm);
        let reg_mode = 0o100000 | (mode & 0o7777);
        g.insert(
            norm.clone(),
            VfsEntry::RegularFile {
                path: norm.clone(),
                buf: Arc::new(IrqSpinLock::new(contents)),
                cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                mode: reg_mode,
            },
        );
        let need_fat = self.match_fat32_mount(&norm).is_some();
        let need_apfs = self.has_apfs_rw_target(&norm);
        let snapshot = if need_fat || need_apfs {
            if let Some(VfsEntry::RegularFile { buf, .. }) = g.get(&norm) {
                Some(buf.lock().clone())
            } else {
                None
            }
        } else {
            None
        };
        drop(g);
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
            let g = self.files.lock();
            match g.get(resolved_path) {
                Some(VfsEntry::StreamingApfsFile { source, mode, .. }) => {
                    Some((Arc::clone(source), *mode))
                }
                Some(other) => return Ok(other.clone()),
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
        let mut g = self.files.lock();
        let entry = VfsEntry::RegularFile {
            path: String::from(resolved_path),
            buf: Arc::new(IrqSpinLock::new(bytes)),
            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
            mode,
        };
        g.insert(String::from(resolved_path), entry.clone());
        Ok(entry)
    }

    pub fn mkdir(&self, path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        if g.contains_key(&norm) || self.lookup_hfs_fallback(&norm).is_some() {
            return Err(Errno::Eexist);
        }
        Self::ensure_parent_dirs_pub(&mut g, &norm);
        self.hfs_whiteouts.lock().remove(&norm);
        g.insert(norm.clone(), VfsEntry::Directory(norm.clone()));
        drop(g);
        self.persist_fat32_mkdir_if_mounted(&norm)?;
        self.persist_apfs_rw_mkdir_if_mounted(&norm)?;
        self.emit_vfs_mutation_event(&norm, 0, NOTE_WRITE | NOTE_LINK, Some(FSE_CREATE_DIR));
        Ok(())
    }

    pub fn unlink(&self, path: &str) -> BsdResult<()> {
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        match g.get(&norm) {
            Some(VfsEntry::RegularFile { cache_id, .. }) => {
                let cid = cache_id.load(Ordering::Acquire);
                g.remove(&norm);
                drop(g);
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
                    self.hfs_whiteouts.lock().insert(norm.clone());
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
        let mut g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        if norm == "/" {
            return Err(Errno::Eperm);
        }
        let prefix = format!("{}/", norm);
        let ram_is_dir = matches!(g.get(&norm), Some(VfsEntry::Directory(_)));
        let hfs_is_dir = matches!(self.lookup_hfs_fallback(&norm), Some(VfsEntry::Directory(_)));
        if !ram_is_dir && !hfs_is_dir {
            return Err(Errno::Enoent);
        }
        if g.keys().any(|k| k.starts_with(&prefix)) {
            return Err(Errno::Einval);
        }
        g.remove(&norm);
        drop(g);
        let _ = self.persist_fat32_rmdir_if_mounted(&norm);
        let _ = self.persist_apfs_rw_rmdir_if_mounted(&norm);
        self.emit_vfs_mutation_event(
            &norm,
            NOTE_DELETE | NOTE_LINK,
            NOTE_WRITE | NOTE_LINK,
            Some(FSE_DELETE),
        );
        Ok(())
    }

    pub fn chmod_path(&self, path: &str, new_perm: u16, follow_leaf: bool) -> BsdResult<()> {
        let resolved = self.resolve_path_with_symlinks(path, follow_leaf)?;
        let folded = self.fold_firmlink_path(&resolved);
        {
            let g_pre = self.files.lock();
            if matches!(
                g_pre.get(&folded),
                None | Some(VfsEntry::StreamingApfsFile { .. })
            ) {
                drop(g_pre);
                let _ = self.copy_up_streaming_file_for_write(&folded);
            }
        }
        let mut g = self.files.lock();
        if let Some(VfsEntry::RegularFile { mode, buf, .. }) = g.get_mut(&folded) {
            *mode = (*mode & 0o170000) | (new_perm & 0o7777);
            let updated_mode = *mode;
            let snap = if self.has_apfs_rw_target(&folded) {
                Some(buf.lock().clone())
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
        let exists = g.contains_key(&folded) || self.lookup_hfs_fallback(&folded).is_some();
        drop(g);
        if exists {
            self.emit_vfs_mutation_event(&folded, NOTE_ATTRIB, 0, Some(FSE_STAT_CHANGED));
            return Ok(());
        }
        Err(Errno::Enoent)
    }

    pub fn rename(&self, old_path: &str, new_path: &str) -> BsdResult<()> {
        {
            let g_pre = self.files.lock();
            let old_pre = self.resolve_with_mounts(&g_pre, old_path, false)?;
            if !g_pre.contains_key(&old_pre) {
                drop(g_pre);
                let _ = self.copy_up_streaming_file_for_write(&old_pre);
            }
        }
        let mut g = self.files.lock();
        let old_norm = self.resolve_with_mounts(&g, old_path, false)?;
        let new_norm = self.resolve_with_mounts(&g, new_path, false)?;
        if old_norm == new_norm {
            return Ok(());
        }
        let overwrote = g.contains_key(&new_norm);
        let removed = g.remove(&old_norm).ok_or(Errno::Enoent)?;
        let has_disk_root = self.has_mounted_disk_root();
        {
            let mut wo = self.hfs_whiteouts.lock();
            if has_disk_root {
                wo.insert(old_norm.clone());
            }
            wo.remove(&new_norm);
        }
        Self::ensure_parent_dirs_pub(&mut g, &new_norm);
        let updated = match removed {
            VfsEntry::RegularFile {
                buf,
                cache_id,
                mode,
                ..
            } => VfsEntry::RegularFile {
                path: new_norm.clone(),
                buf,
                cache_id,
                mode,
            },
            VfsEntry::StreamingApfsFile { source, mode, .. } => VfsEntry::StreamingApfsFile {
                path: new_norm.clone(),
                source,
                mode,
            },
            VfsEntry::Symlink { target, .. } => VfsEntry::Symlink {
                path: new_norm.clone(),
                target,
            },
            VfsEntry::Directory(_) => VfsEntry::Directory(new_norm.clone()),
            other => other,
        };
        g.insert(new_norm.clone(), updated);
        let (new_file_payload, new_symlink_target) = match g.get(&new_norm) {
            Some(VfsEntry::RegularFile { buf, mode, .. }) => {
                (Some((*mode, buf.lock().clone())), None)
            }
            Some(VfsEntry::Symlink { target, .. }) => (None, Some(target.clone())),
            _ => (None, None),
        };
        drop(g);
        crate::dylib_cache::invalidate_cached_hfs_path(&old_norm);
        crate::dylib_cache::invalidate_cached_hfs_path(&new_norm);
        self.ubc.invalidate_file(&old_norm);
        self.ubc.invalidate_file(&new_norm);
        let _ = self.persist_fat32_rename_if_mounted(
            &old_norm,
            &new_norm,
            new_file_payload.as_ref().map(|(_, b)| b.as_slice()),
        );
        self.persist_apfs_rw_rename_if_mounted(
            &old_norm,
            &new_norm,
            new_file_payload.as_ref().map(|(m, b)| (*m, b.as_slice())),
            new_symlink_target.as_deref(),
        )?;
        self.emit_vfs_rename_event(&old_norm, &new_norm, overwrote);
        Ok(())
    }

    pub fn readlink(&self, path: &str) -> BsdResult<String> {
        let g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, false)?;
        if let Some(entry) = g.get(&norm) {
            return match entry {
                VfsEntry::Symlink { target, .. } => Ok(target.clone()),
                _ => Err(Errno::Einval),
            };
        }
        drop(g);
        match self.lookup_hfs_fallback(&norm) {
            Some(VfsEntry::Symlink { target, .. }) => Ok(target),
            Some(_) => Err(Errno::Einval),
            None => Err(Errno::Enoent),
        }
    }

    pub fn list_dir_entries_typed(&self, dir_path: &str) -> BsdResult<Vec<(String, u8, u64)>> {
        let g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, dir_path, true)?;
        let ram_is_dir = matches!(g.get(&norm), Some(VfsEntry::Directory(_)));
        let hfs_is_dir = matches!(self.lookup_hfs_fallback(&norm), Some(VfsEntry::Directory(_)));
        if !ram_is_dir && !hfs_is_dir {
            return Err(Errno::Enoent);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{}/", norm)
        };
        let mut seen: BTreeMap<String, (u8, u64)> = BTreeMap::new();
        for (k, entry) in g.iter() {
            if k == &norm || !k.starts_with(&prefix) {
                continue;
            }
            let rest = &k[prefix.len()..];
            if rest.is_empty() {
                continue;
            }
            if let Some(slash_idx) = rest.find('/') {
                let child_dir = String::from(&rest[..slash_idx]);
                seen.entry(child_dir).or_insert((4, 0));
            } else {
                let (dtype, sz) = match entry {
                    VfsEntry::Directory(_) => (4, 0),
                    VfsEntry::RegularFile { buf, .. } => (8, buf.lock().len() as u64),
                    VfsEntry::StreamingApfsFile { source, .. } => (8, source.file_len()),
                    VfsEntry::Symlink { target, .. } => (10, target.len() as u64),
                    _ => (2, 0),
                };
                seen.insert(String::from(rest), (dtype, sz));
            }
        }
        drop(g);
        self.merge_hfs_readdir(&norm, &mut seen);
        Ok(seen
            .into_iter()
            .map(|(n, (dt, sz))| (n, dt, sz))
            .collect())
    }

    pub fn list_dir_entries(&self, dir_path: &str) -> BsdResult<Vec<(String, bool, u64)>> {
        Ok(self
            .list_dir_entries_typed(dir_path)?
            .into_iter()
            .map(|(n, dt, sz)| (n, dt == 4, sz))
            .collect())
    }

    pub fn stat_path_ex(&self, path: &str, follow_leaf: bool) -> BsdResult<VfsStatInfo> {
        let g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, follow_leaf)?;
        let entry_owned = match g.get(&norm).cloned() {
            Some(e) => e,
            None => {
                drop(g);
                return self.stat_hfs_fallback(&norm).ok_or(Errno::Enoent);
            }
        };
        drop(g);
        let entry = &entry_owned;
        if matches!(entry, VfsEntry::Directory(_)) {
            if let Some(hi) = self.stat_hfs_fallback(&norm) {
                if (hi.mode & 0o170000) == 0o040000 {
                    return Ok(hi);
                }
            }
        }
        let ino = fnv1a_ino(&norm);
        let mtime_sec = self.effective_mtime(&norm, 1_733_529_600);
        let info = match entry {
            VfsEntry::Directory(_) => VfsStatInfo {
                mode: 0o040755,
                ino,
                size: 0,
                mtime_sec,
            },
            VfsEntry::RegularFile { buf, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: buf.lock().len() as u64,
                mtime_sec,
            },
            VfsEntry::StreamingApfsFile { source, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: source.file_len(),
                mtime_sec,
            },
            VfsEntry::DiskDevice(disk) => VfsStatInfo {
                mode: disk.stat_mode(),
                ino: (0xD150_0000u64) | (disk.rdev() as u64),
                size: 0,
                mtime_sec,
            },
            VfsEntry::AudioDsp => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0E00_0003,
                size: 0,
                mtime_sec,
            },
            VfsEntry::DisplayControl => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0F00_0000,
                size: 0,
                mtime_sec,
            },
            VfsEntry::Symlink { target, .. } => VfsStatInfo {
                mode: 0o120777,
                ino,
                size: target.len() as u64,
                mtime_sec,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino,
                size: 0,
                mtime_sec,
            },
        };
        Ok(info)
    }

    pub fn stat_path(&self, path: &str) -> BsdResult<(bool, bool, u64, u64)> {
        let info = self.stat_path_ex(path, true)?;
        let ftype = info.mode & 0o170000;
        Ok((ftype == 0o040000, ftype == 0o020000, info.ino, info.size))
    }

    pub fn lookup_ex(&self, path: &str, follow_leaf: bool) -> BsdResult<VfsEntry> {
        let g = self.files.lock();
        let norm = self.resolve_with_mounts(&g, path, follow_leaf)?;
        if let Some(e) = g.get(&norm).cloned() {
            return Ok(e);
        }
        drop(g);
        self.lookup_hfs_fallback(&norm).ok_or(Errno::Enoent)
    }

    pub fn lookup(&self, path: &str) -> BsdResult<VfsEntry> {
        self.lookup_ex(path, true)
    }

    pub fn open_file_page_source(&self, path: &str) -> BsdResult<Arc<dyn FilePageSource>> {
        match self.lookup_ex(path, true)? {
            VfsEntry::RegularFile { buf, cache_id, .. } => Ok(Arc::new(RamFsPageSource {
                cache_id,
                buf,
            })),
            VfsEntry::StreamingApfsFile { source, .. } => Ok(source),
            _ => Err(Errno::Einval),
        }
    }

    pub fn read_file_bytes(&self, path: &str) -> BsdResult<Arc<Vec<u8>>> {
        match self.lookup_ex(path, true)? {
            VfsEntry::RegularFile { buf, .. } => Ok(Arc::new(buf.lock().clone())),
            VfsEntry::StreamingApfsFile { source, .. } => {
                let len = source.file_len() as usize;
                let mut out = vec![0u8; len];
                if len > 0 {
                    let _ = source
                        .read_at(0, &mut out)
                        .map_err(Errno::from_kern_return)?;
                }
                Ok(Arc::new(out))
            }
            _ => Err(Errno::Einval),
        }
    }

    pub fn set_interactive_serial_input(&self, enabled: bool) {
        self.interactive_serial_in.store(enabled, Ordering::Release);
    }

    pub fn is_interactive_serial_input(&self) -> bool {
        self.interactive_serial_in.load(Ordering::Acquire)
    }

    pub fn write_console(&self, data: &[u8]) {
        let is_launchd_internal = data
            .windows(21)
            .any(|w| w == b"com.apple.xpc.launchd");
        if is_launchd_internal {
            let mut end = data.len();
            while end > 0 && matches!(data[end - 1], 0 | 10 | 13 | 32) {
                end -= 1;
            }
            if end > 0 {
                let _ = self.oslog.append_log_data(1, "launchd", 0, 0x00, &data[..end]);
            }
            if !self.is_interactive_serial_input() {
                self.console_capture.lock().extend_from_slice(data);
            }
            return;
        }
        if self.is_interactive_serial_input() {
            rxnu_hal::console::write_serial_bytes(data);
            return;
        }
        self.console_capture.lock().extend_from_slice(data);
        if self.echo_to_serial {
            if let Ok(s) = core::str::from_utf8(data) {
                kprint!("{}", s);
            }
        }
    }

    pub fn captured_console_output(&self) -> Vec<u8> {
        self.console_capture.lock().clone()
    }
}
