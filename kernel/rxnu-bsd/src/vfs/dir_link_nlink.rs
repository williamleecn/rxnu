#![forbid(unsafe_code)]

//! Phase LXI (`M301`, `v60.0.0` GA) — Darwin 25 `fts_open` / `removefile(3)` / `/bin/rm -rf`
//! Directory Traversal Engine:
//! - Live `(entry_count, subdir_count)` for `#461 getattrlistbulk` (`ATTR_DIR_ENTRYCOUNT` /
//!   `ATTR_DIR_LINKCOUNT`) with `O(log N)` `/System` bulk fast-path
//! - Authentic POSIX/APFS `st_nlink` (`2 + subdir_cnt` for directories, shared-`Arc` link count
//!   for hard-linked `RamFs` regular files)
//! - `#344 getdirentries64` virtual `"."` & `".."` records + canonical `stat_path_ex` `d_ino`
//! - `RamFs::rmdir` `Errno::Enotempty` (`66`) & HFS+/APFS fallback whiteout deletion.

use super::fsevents_consts::{
    FSE_CONTENT_MODIFIED, FSE_DELETE, NOTE_DELETE, NOTE_LINK, NOTE_WRITE,
};
use super::*;

#[inline]
fn is_immutable_system_tree_path(full_path: &str) -> bool {
    if full_path == "/System/Volumes/Data" || full_path.starts_with("/System/Volumes/Data/") {
        return false;
    }
    full_path.starts_with("/System/")
        || full_path == "/usr/lib"
        || full_path.starts_with("/usr/lib/")
        || full_path == "/usr/share"
        || full_path.starts_with("/usr/share/")
}

impl RamFs {
    /// `O(log N + K_ram)` `BTreeMap::range` scan over `self.files` returning `(entry_cnt, subdir_cnt)`
    /// for immediate RAM-overlay children of `norm_dir` without touching HFS+/APFS B-tree disk I/O.
    pub(super) fn ram_overlay_dir_counts(&self, norm_dir: &str) -> (u32, u32) {
        let g = self.files.read();
        let mut seen: BTreeMap<&str, bool> = BTreeMap::new();
        if norm_dir == "/" || norm_dir.is_empty() {
            for (k, entry) in g.iter() {
                if k == "/" || !k.starts_with('/') {
                    continue;
                }
                let rest = &k[1..];
                if rest.is_empty() {
                    continue;
                }
                let (child, is_dir) = match rest.find('/') {
                    Some(slash) => (&rest[..slash], true),
                    None => (rest, matches!(entry, VfsEntry::Directory(_))),
                };
                let slot = seen.entry(child).or_insert(false);
                if is_dir {
                    *slot = true;
                }
            }
        } else {
            let prefix = format!("{}/", norm_dir.trim_end_matches('/'));
            for (k, entry) in g.range(prefix.clone()..) {
                if !k.starts_with(&prefix) {
                    break;
                }
                let rest = &k[prefix.len()..];
                if rest.is_empty() {
                    continue;
                }
                let (child, is_dir) = match rest.find('/') {
                    Some(slash) => (&rest[..slash], true),
                    None => (rest, matches!(entry, VfsEntry::Directory(_))),
                };
                let slot = seen.entry(child).or_insert(false);
                if is_dir {
                    *slot = true;
                }
            }
        }
        let entry_cnt = seen.len() as u32;
        let subdir_cnt = seen.values().filter(|&&d| d).count() as u32;
        (entry_cnt, subdir_cnt)
    }

    /// Computes `(entry_count, subdir_count)` for `getattrlist` and `#461 getattrlistbulk`.
    /// Uses exact `list_dir_entries_typed` on mutable trees (`/tmp`, `/private`, `/var`, `/Users`,
    /// `/Library`, `/Volumes`, `/System/Volumes/Data`, etc.) and non-bulk queries, and an `O(log N)`
    /// RAM-overlay range check on immutable `/System/...` bulk scans.
    pub fn fast_dir_entry_and_subdir_counts(&self, full_path: &str, is_bulk: bool) -> (u32, u32) {
        let norm = if full_path.is_empty() { "/" } else { full_path };
        if is_bulk && is_immutable_system_tree_path(norm) {
            let (ram_entries, ram_subdirs) = self.ram_overlay_dir_counts(norm);
            return (ram_entries.max(1), ram_subdirs);
        }
        match self.list_dir_entries_typed(norm) {
            Ok(entries) => {
                let mut entry_cnt = 0u32;
                let mut subdir_cnt = 0u32;
                for (name, dt, _) in entries {
                    if name == "." || name == ".." {
                        continue;
                    }
                    entry_cnt = entry_cnt.saturating_add(1);
                    if dt == 4 {
                        subdir_cnt = subdir_cnt.saturating_add(1);
                    }
                }
                (entry_cnt, subdir_cnt)
            }
            Err(_) => (0, 0),
        }
    }

    /// Computes authentic POSIX/Darwin `st_nlink` for `path`:
    /// - Directories (`0o040000`): `2 + subdir_cnt` (always `>= 2` so BSD `fts_build` never underflows).
    /// - Regular files (`0o100000`): `1` when uniquely linked, or exact shared-backing hardlink count.
    /// - Symlinks & special nodes: `1`.
    pub fn effective_nlink_for_path(&self, path: &str, mode: u16) -> u16 {
        match mode & 0o170000 {
            0o040000 => {
                let canon = self
                    .resolve_path_with_symlinks(path, true)
                    .unwrap_or_else(|_| String::from(if path.is_empty() { "/" } else { path }));
                let subdirs = if is_immutable_system_tree_path(&canon) {
                    self.ram_overlay_dir_counts(&canon).1
                } else {
                    self.fast_dir_entry_and_subdir_counts(&canon, false).1
                };
                2u32.saturating_add(subdirs).min(u16::MAX as u32) as u16
            }
            0o100000 => {
                let canon = self
                    .resolve_path_with_symlinks(path, true)
                    .unwrap_or_else(|_| String::from(path));
                let g = self.files.read();
                if let Some(VfsEntry::RegularFile { buf, cache_id, .. }) = g.get(&canon) {
                    if Arc::strong_count(buf) <= 1 && Arc::strong_count(cache_id) <= 1 {
                        return 1;
                    }
                    let mut links = 0usize;
                    for v in g.values() {
                        if let VfsEntry::RegularFile {
                            buf: other_buf,
                            cache_id: other_cid,
                            ..
                        } = v
                        {
                            if Arc::ptr_eq(other_buf, buf) || Arc::ptr_eq(other_cid, cache_id) {
                                links += 1;
                            }
                        }
                    }
                    return links.max(1).min(u16::MAX as usize) as u16;
                }
                1
            }
            _ => 1,
        }
    }

    /// Encodes a paginated `#344 getdirentries64` buffer starting with `"."` and `".."` followed
    /// by sorted directory entries with canonical `stat_path_ex(..., false).ino` `d_ino` values.
    pub(super) fn encode_direntries64_page(
        &self,
        dir_path: &str,
        cur_idx: usize,
        max_bytes: usize,
    ) -> BsdResult<(Vec<u8>, u64, usize)> {
        let canon_dir = self
            .resolve_path_with_symlinks(dir_path, true)
            .unwrap_or_else(|_| String::from(dir_path));
        let children: Vec<(String, u8)> = self
            .list_dir_entries_typed(&canon_dir)?
            .into_iter()
            .filter(|(n, _, _)| n != "." && n != "..")
            .map(|(n, dt, _)| (n, dt))
            .collect();

        let total_entries = 2 + children.len();
        let base_off = cur_idx as u64;
        if cur_idx >= total_entries {
            return Ok((Vec::new(), base_off, cur_idx));
        }

        let dot_ino = if cur_idx == 0 {
            self.stat_path_ex(&canon_dir, true)
                .map(|s| s.ino)
                .unwrap_or_else(|_| fnv1a_ino(&canon_dir))
        } else {
            0
        };
        let dotdot_ino = if cur_idx <= 1 {
            let parent_dir = if canon_dir == "/" {
                "/"
            } else {
                match canon_dir.rfind('/') {
                    Some(0) | None => "/",
                    Some(slash) => &canon_dir[..slash],
                }
            };
            if parent_dir == canon_dir && cur_idx == 0 {
                dot_ino
            } else {
                self.stat_path_ex(parent_dir, true)
                    .map(|s| s.ino)
                    .unwrap_or_else(|_| fnv1a_ino(parent_dir))
            }
        } else {
            0
        };

        let mut out = Vec::new();
        let mut idx = cur_idx;
        while idx < total_entries {
            let (name_str, dtype): (&str, u8) = match idx {
                0 => (".", 4),
                1 => ("..", 4),
                _ => {
                    let (ref n, dt) = children[idx - 2];
                    (n.as_str(), dt)
                }
            };
            let namlen = name_str.len().min(1023);
            let reclen = (21 + namlen + 1 + 7) & !7usize;
            if out.len() + reclen > max_bytes {
                break;
            }
            let ino = match idx {
                0 => dot_ino,
                1 => dotdot_ino,
                _ => {
                    let child_path = if canon_dir == "/" {
                        format!("/{}", name_str)
                    } else {
                        format!("{}/{}", canon_dir, name_str)
                    };
                    self.mounted_apfs_root()
                        .and_then(|apfs| crate::dylib_cache::lookup_cached_hfs_stat(apfs.dylib_cache_vol_key(), &child_path))
                        .map(|s| s.ino)
                        .or_else(|| {
                            let g = self.files.read();
                            match g.get(&child_path) {
                                Some(VfsEntry::RegularFile { .. } | VfsEntry::Directory(_) | VfsEntry::Symlink { .. }) => {
                                    Some(fnv1a_ino(&child_path))
                                }
                                _ => None,
                            }
                        })
                        .unwrap_or_else(|| self.stat_path_ex(&child_path, false).map(|s| s.ino).unwrap_or_else(|_| fnv1a_ino(&child_path)))
                }
            };
            let seekoff = (idx + 1) as u64;
            let start = out.len();
            out.resize(start + reclen, 0);
            out[start..start + 8].copy_from_slice(&ino.to_le_bytes());
            out[start + 8..start + 16].copy_from_slice(&seekoff.to_le_bytes());
            out[start + 16..start + 18].copy_from_slice(&(reclen as u16).to_le_bytes());
            out[start + 18..start + 20].copy_from_slice(&(namlen as u16).to_le_bytes());
            out[start + 20] = dtype;
            out[start + 21..start + 21 + namlen].copy_from_slice(&name_str.as_bytes()[..namlen]);
            idx += 1;
        }
        Ok((out, base_off, idx))
    }

    /// POSIX / Darwin `rmdir(2)` enforcing `Errno::Enotempty` (`66`) across both `RamFs` overlay
    /// and HFS+/APFS fallback children, `Errno::Enotdir` (`20`) on non-directory leaves, and
    /// whiteout recording when removing empty fallback directories.
    pub(super) fn rmdir_checked(&self, path: &str) -> BsdResult<()> {
        let norm = self.resolve_path_unlocked(path, false)?;
        if norm == "/" {
            return Err(Errno::Eperm);
        }
        let folded_bflags = self
            .bsd_flags
            .read()
            .get(&self.fold_firmlink_path(&norm))
            .copied()
            .unwrap_or(0);
        if (folded_bflags & (UF_IMMUTABLE_DARWIN | SF_IMMUTABLE_DARWIN | SF_NOUNLINK_DARWIN)) != 0 {
            return Err(Errno::Eperm);
        }
        let ram_is_dir = {
            let g = self.files.read();
            let ram_is_dir = match g.get(&norm) {
                Some(VfsEntry::Directory(_)) => true,
                Some(_) => return Err(Errno::Enotdir),
                None => false,
            };
            let prefix = format!("{}/", norm);
            if g.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix)) {
                return Err(Errno::Enotempty);
            }
            ram_is_dir
        };
        let hfs_entry = self.lookup_hfs_fallback(&norm);
        let hfs_is_dir = matches!(hfs_entry, Some(VfsEntry::Directory(_)));
        if !ram_is_dir {
            match hfs_entry {
                Some(VfsEntry::Directory(_)) => {}
                Some(_) => return Err(Errno::Enotdir),
                None => return Err(Errno::Enoent),
            }
        }

        if !self.list_dir_entries_typed(&norm)?.is_empty() {
            return Err(Errno::Enotempty);
        }

        {
            let mut g = self.files.write();
            let prefix = format!("{}/", norm);
            if g.range(prefix.clone()..).next().is_some_and(|(k, _)| k.starts_with(&prefix)) {
                return Err(Errno::Enotempty);
            }
            g.remove(&norm);
        }
        if hfs_is_dir {
            self.insert_whiteout(norm.clone());
            crate::dylib_cache::invalidate_cached_hfs_path(&norm);
        }
        self.remove_mtime_override(&norm);
        self.dir_mode_overrides.write().remove(&norm);
        self.owner_overrides.write().remove(&norm);
        self.bsd_flags.write().remove(&norm);
        self.xattr_overlay.lock().remove(&norm);
        self.touch_parent_mtime_now(&norm);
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

    pub(crate) fn commit_sparse_punchhole(
        &self,
        path: &str,
        mode: u16,
        cache_id: &AtomicU64,
        buf: &IrqSpinLock<Vec<u8>>,
    ) {
        self.commit_shared_mmap_writeback(path, mode, cache_id, buf);
        self.touch_mtime_now(path);
        self.emit_vfs_mutation_event(path, NOTE_WRITE, 0, Some(FSE_CONTENT_MODIFIED));
    }

    pub(crate) fn find_special_entry_ino_path(&self, target_ino: u64) -> Option<String> {
        let g = self.files.read();
        for (k, entry) in g.iter() {
            let special_ino = match entry {
                VfsEntry::DiskDevice(disk) => (0xD150_0000u64) | (disk.rdev() as u64),
                VfsEntry::AudioDsp => (0xD150u64 << 32) | 0x0E00_0003,
                VfsEntry::DisplayControl => (0xD150u64 << 32) | 0x0F00_0000,
                _ => continue,
            };
            if special_ino == target_ino {
                return Some(k.clone());
            }
        }
        None
    }
}
