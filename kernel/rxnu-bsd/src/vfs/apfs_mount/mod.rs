#![forbid(unsafe_code)]

//! `RamFs` Read-Only / Streaming APFS Root Overlay, Catalog Mount, Symlink & Hard-Link Hooks.

use super::fsevents_consts::{FSE_CREATE_FILE, NOTE_LINK, NOTE_REVOKE, NOTE_WRITE};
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
        vol: Arc<IrqRwLock<ApfsStreamingVolume>>,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        let (clean_vol, catalog) = {
            let vg = vol.read();
            let cv = vg.volume_name().replace(' ', "");
            let cat = vg.export_catalog_entries().map_err(|_| Errno::Eio)?;
            (cv, cat)
        };

        let mut reg_cnt = 0usize;
        let mut sym_cnt = 0usize;
        let mut dir_cnt = 0usize;
        let mut g = self.files.write();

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

    /// Mount a genuine Apple `NativeApfsVolume` directly into `SharedNativeApfsVol::Rw(IrqRwLock)`
    /// via on-demand `NativeApfsPageSource` streaming (zero `IrqSpinLock`, zero full-file preload).
    pub fn mount_native_apfs_streaming_volume_owned(
        &self,
        vol: NativeApfsVolume,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        self.mount_native_apfs_streaming_shared(
            super::apfs_root_mount::SharedNativeApfsVol::from_owned(vol),
            mount_as_root_overlay,
        )
    }

    /// Mount a genuine Apple `NativeApfsVolume` (macOS / `hdiutil` / RXNU-formatted) via
    /// on-demand `NativeApfsPageSource` streaming (zero full-file RAM preload!).
    pub fn mount_native_apfs_streaming_volume(
        &self,
        vol: Arc<IrqSpinLock<NativeApfsVolume>>,
        mount_as_root_overlay: bool,
    ) -> BsdResult<(usize, usize, usize)> {
        self.mount_native_apfs_streaming_shared(
            super::apfs_root_mount::SharedNativeApfsVol::from_spin_arc(vol),
            mount_as_root_overlay,
        )
    }

    fn mount_native_apfs_streaming_shared(
        &self,
        vol: Arc<super::apfs_root_mount::SharedNativeApfsVol>,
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
        let mut g = self.files.write();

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
                        NativeApfsPageSource::new_shared(Arc::clone(&vol), oid, size_bytes);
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
        let trailing_slash = path.ends_with('/') && !path.bytes().all(|b| b == b'/');
        let resolved = self.resolve_path_unlocked(path, follow_leaf || trailing_slash)?;
        if trailing_slash {
            if let Ok(st) = self.stat_path_ex(&resolved, false) {
                if (st.mode & 0o170000) != 0o040000 {
                    return Err(Errno::Enotdir);
                }
            }
        }
        Ok(resolved)
    }

    pub fn insert_symlink(&self, path: &str, target: &str) -> BsdResult<()> {
        let norm = self.resolve_path_unlocked(path, false)?;
        {
            let mut g = self.files.write();
            Self::ensure_parent_dirs_pub(&mut g, &norm);
            g.insert(
                norm.clone(),
                VfsEntry::Symlink {
                    path: norm.clone(),
                    target: String::from(target),
                },
            );
        }
        self.remove_whiteout(&norm);
        self.touch_mtime_now(&norm);
        self.touch_parent_mtime_now(&norm);
        crate::dylib_cache::invalidate_cached_hfs_path(&norm);
        self.persist_apfs_rw_symlink_if_mounted(&norm, target)?;
        self.emit_vfs_mutation_event(&norm, NOTE_WRITE, NOTE_WRITE, Some(FSE_CREATE_FILE));
        Ok(())
    }

    pub fn hard_link(&self, src_path: &str, dst_path: &str) -> BsdResult<()> {
        let src_pre = self.resolve_path_unlocked(src_path, true)?;
        let need_copy_up = matches!(
            self.files.read().get(&src_pre),
            None | Some(VfsEntry::StreamingApfsFile { .. })
        );
        if need_copy_up {
            let _ = self.copy_up_streaming_file_for_write(&src_pre);
        }
        let src_norm = self.resolve_path_unlocked(src_path, true)?;
        let dst_norm = self.resolve_path_unlocked(dst_path, false)?;
        let (mode, snap) = {
            let mut g = self.files.write();
            if g.contains_key(&dst_norm) {
                return Err(Errno::Eexist);
            }
            let (buf, cache_id, mode) = match g.get(&src_norm) {
                Some(VfsEntry::RegularFile { buf, cache_id, mode, .. }) => {
                    (Arc::clone(buf), Arc::clone(cache_id), *mode)
                }
                Some(VfsEntry::Directory(_)) => return Err(Errno::Eperm),
                Some(_) => return Err(Errno::Einval),
                None => return Err(Errno::Enoent),
            };
            Self::ensure_parent_dirs_pub(&mut g, &dst_norm);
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
            (mode, snap)
        };
        self.remove_whiteout(&dst_norm);
        self.mtime_overrides.copy_entry(&src_norm, dst_norm.clone());
        self.touch_parent_mtime_now(&dst_norm);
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
}

#[path = "apfs_mount_p63.rs"]
mod apfs_mount_p63;
mod lookup_console;
