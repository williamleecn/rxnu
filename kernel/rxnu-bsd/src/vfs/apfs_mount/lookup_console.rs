//! `RamFs` Rename, Symlink `readlink`, Directory Listing, `stat`, Path Lookup, `FilePageSource`, and Serial Console Helpers.

use super::*;

impl RamFs {
    pub fn rename(&self, old_path: &str, new_path: &str) -> BsdResult<()> {
        let old_pre = self.resolve_path_unlocked(old_path, false)?;
        if !self.files.read().contains_key(&old_pre) {
            let _ = self.copy_up_streaming_file_for_write(&old_pre);
        }
        let old_norm = self.resolve_path_unlocked(old_path, false)?;
        let new_norm = self.resolve_path_unlocked(new_path, false)?;
        if old_norm == new_norm {
            return Ok(());
        }
        let has_disk_root = self.has_mounted_disk_root();
        let (overwrote, new_file_payload, new_symlink_target) = {
            let mut g = self.files.write();
            let overwrote = g.contains_key(&new_norm);
            let removed = g.remove(&old_norm).ok_or(Errno::Enoent)?;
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
            (overwrote, new_file_payload, new_symlink_target)
        };
        if has_disk_root {
            self.insert_whiteout(old_norm.clone());
        }
        self.remove_whiteout(&new_norm);
        {
            let mut m = self.mtime_overrides.write();
            let old_prefix = format!("{}/", old_norm);
            let moved_keys: Vec<String> = m
                .keys()
                .filter(|k| k.as_str() == old_norm || k.starts_with(&old_prefix))
                .cloned()
                .collect();
            let dst_prefix = format!("{}/", new_norm);
            m.retain(|k, _| k.as_str() != new_norm && !k.starts_with(&dst_prefix));
            for k in moved_keys {
                if let Some(ts) = m.remove(&k) {
                    let dst_k = if k == old_norm {
                        new_norm.clone()
                    } else {
                        format!("{}{}", new_norm, &k[old_norm.len()..])
                    };
                    m.insert(dst_k, ts);
                }
            }
        }
        self.touch_parent_mtime_now(&old_norm);
        self.touch_parent_mtime_now(&new_norm);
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
        let norm = self.resolve_path_unlocked(path, false)?;
        {
            let g = self.files.read();
            if let Some(entry) = g.get(&norm) {
                return match entry {
                    VfsEntry::Symlink { target, .. } => Ok(target.clone()),
                    _ => Err(Errno::Einval),
                };
            }
        }
        match self.lookup_hfs_fallback(&norm) {
            Some(VfsEntry::Symlink { target, .. }) => Ok(target),
            Some(_) => Err(Errno::Einval),
            None => Err(Errno::Enoent),
        }
    }

    pub fn list_dir_entries_typed(&self, dir_path: &str) -> BsdResult<Vec<(String, u8, u64)>> {
        let norm = self.resolve_path_unlocked(dir_path, true)?;
        let ram_is_dir = matches!(self.files.read().get(&norm), Some(VfsEntry::Directory(_)));
        let hfs_is_dir = !ram_is_dir
            && matches!(self.lookup_hfs_fallback(&norm), Some(VfsEntry::Directory(_)));
        if !ram_is_dir && !hfs_is_dir {
            return Err(Errno::Enoent);
        }
        let prefix = if norm == "/" {
            String::from("/")
        } else {
            format!("{}/", norm)
        };
        let mut seen: BTreeMap<String, (u8, u64)> = BTreeMap::new();
        {
            let g = self.files.read();
            let iter = if norm == "/" {
                g.range::<str, _>((core::ops::Bound::Unbounded, core::ops::Bound::Unbounded))
            } else {
                g.range::<str, _>((
                    core::ops::Bound::Included(prefix.as_str()),
                    core::ops::Bound::Unbounded,
                ))
            };
            for (k, entry) in iter {
                if k == &norm {
                    continue;
                }
                if !k.starts_with(&prefix) {
                    if norm != "/" {
                        break;
                    }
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
        }
        self.merge_hfs_readdir(&norm, &mut seen);
        if crate::sched::boot_audit::is_enabled() {
            crate::sched::boot_audit::record_file_access(
                &norm,
                0,
                crate::sched::boot_audit::ACC_READDIR,
                0,
            );
        }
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
        let norm = self.resolve_path_unlocked(path, follow_leaf)?;
        let entry_owned = match self.files.read().get(&norm).cloned() {
            Some(e) => e,
            None => return self.stat_hfs_fallback(&norm).ok_or(Errno::Enoent),
        };
        let entry = &entry_owned;
        if matches!(entry, VfsEntry::Directory(_)) {
            if let Some(hi) = self.stat_hfs_fallback(&norm) {
                if (hi.mode & 0o170000) == 0o040000 {
                    return Ok(hi);
                }
            }
        }
        let ino = fnv1a_ino(&norm);
        let (mtime_sec, mtime_nsec) = self.effective_mtime_ns(&norm, 1_733_529_600, 0);
        let info = match entry {
            VfsEntry::Directory(_) => VfsStatInfo {
                mode: 0o040755,
                ino,
                size: 0,
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::RegularFile { buf, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: buf.lock().len() as u64,
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::StreamingApfsFile { source, mode, .. } => VfsStatInfo {
                mode: *mode,
                ino,
                size: source.file_len(),
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::DiskDevice(disk) => VfsStatInfo {
                mode: disk.stat_mode(),
                ino: (0xD150_0000u64) | (disk.rdev() as u64),
                size: 0,
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::AudioDsp => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0E00_0003,
                size: 0,
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::DisplayControl => VfsStatInfo {
                mode: 0o020666,
                ino: (0xD150u64 << 32) | 0x0F00_0000,
                size: 0,
                mtime_sec,
                mtime_nsec,
            },
            VfsEntry::Symlink { target, .. } => VfsStatInfo {
                mode: 0o120777,
                ino,
                size: target.len() as u64,
                mtime_sec,
                mtime_nsec,
            },
            _ => VfsStatInfo {
                mode: 0o020666,
                ino,
                size: 0,
                mtime_sec,
                mtime_nsec,
            },
        };
        if crate::sched::boot_audit::is_enabled() {
            let vol = if matches!(entry, VfsEntry::RegularFile { .. } | VfsEntry::Symlink { .. } | VfsEntry::Directory(_)) {
                crate::sched::boot_audit::VOL_BIT_OVL
            } else {
                0
            };
            crate::sched::boot_audit::record_file_access(
                &norm,
                vol,
                crate::sched::boot_audit::ACC_STAT,
                info.size,
            );
            if let Ok(raw_norm) = normalize_vfs_path(path) {
                if raw_norm != norm {
                    crate::sched::boot_audit::record_file_access(
                        &raw_norm,
                        0,
                        crate::sched::boot_audit::ACC_STAT
                            | crate::sched::boot_audit::ACC_SYMLINK,
                        0,
                    );
                }
            }
        }
        Ok(info)
    }

    pub fn stat_path(&self, path: &str) -> BsdResult<(bool, bool, u64, u64)> {
        let info = self.stat_path_ex(path, true)?;
        let ftype = info.mode & 0o170000;
        Ok((ftype == 0o040000, ftype == 0o020000, info.ino, info.size))
    }

    pub fn lookup_ex(&self, path: &str, follow_leaf: bool) -> BsdResult<VfsEntry> {
        let norm = self.resolve_path_unlocked(path, follow_leaf)?;
        if let Some(e) = self.files.read().get(&norm).cloned() {
            if crate::sched::boot_audit::is_enabled() {
                let sz = match &e {
                    VfsEntry::RegularFile { buf, .. } => buf.lock().len() as u64,
                    VfsEntry::StreamingApfsFile { source, .. } => source.file_len(),
                    _ => 0,
                };
                let vol = if matches!(e, VfsEntry::RegularFile { .. } | VfsEntry::Symlink { .. } | VfsEntry::Directory(_)) {
                    crate::sched::boot_audit::VOL_BIT_OVL
                } else {
                    0
                };
                crate::sched::boot_audit::record_file_access(
                    &norm,
                    vol,
                    crate::sched::boot_audit::ACC_OPEN,
                    sz,
                );
            }
            return Ok(e);
        }
        let res = self.lookup_hfs_fallback(&norm).ok_or(Errno::Enoent)?;
        if crate::sched::boot_audit::is_enabled() {
            if let Ok(raw_norm) = normalize_vfs_path(path) {
                if raw_norm != norm {
                    crate::sched::boot_audit::record_file_access(
                        &raw_norm,
                        0,
                        crate::sched::boot_audit::ACC_OPEN
                            | crate::sched::boot_audit::ACC_SYMLINK,
                        0,
                    );
                }
            }
        }
        Ok(res)
    }

    pub fn lookup(&self, path: &str) -> BsdResult<VfsEntry> {
        self.lookup_ex(path, true)
    }

    pub fn open_file_page_source(&self, path: &str) -> BsdResult<Arc<dyn FilePageSource>> {
        match self.lookup_ex(path, true)? {
            VfsEntry::RegularFile { path: p, buf, cache_id, .. } => {
                let len = buf.lock().len() as u64;
                if crate::sched::boot_audit::is_enabled() {
                    crate::sched::boot_audit::record_file_access(
                        &p,
                        crate::sched::boot_audit::VOL_BIT_OVL,
                        crate::sched::boot_audit::ACC_READ,
                        len,
                    );
                }
                Ok(Arc::new(RamFsPageSource { cache_id, buf }))
            }
            VfsEntry::StreamingApfsFile { path: p, source, .. } => {
                if crate::sched::boot_audit::is_enabled() {
                    crate::sched::boot_audit::record_file_access(
                        &p,
                        0,
                        crate::sched::boot_audit::ACC_READ,
                        source.file_len(),
                    );
                }
                Ok(source)
            }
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
                let msg = &data[..end];
                if msg.windows(25).any(|w| w == b"System shutdown initiated")
                    || msg.windows(14).any(|w| w == b"BEGIN_SHUTDOWN")
                {
                    self.os_reason.mark_system_shutdown_initiated();
                }
                let _ = self.oslog.append_log_data(1, "launchd", 0, 0x00, msg);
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
