//! Stage M28 (`v4.2.0`) — VFS Multi-Mount Prefix Table & Write-Through `rxnu-fat32` Persistence.
//!
//! Mounts read-write `Fat32Volume` block partitions (e.g. `/Volumes/Data` or `/Users` on NVMe / USB 3.0)
//! into `RamFs`, hydrating existing VFAT LFN files into the VFS tree and writing every file/directory
//! mutation (`open(O_CREAT|O_TRUNC)`, `write`, `pwrite`, `ftruncate`, `mkdir`, `rmdir`, `unlink`,
//! `rename`, `fsync`, `msync`) straight through to the underlying FAT32 cluster chains!

use super::*;
use rxnu_fat32::{Fat32Error, Fat32Volume};

fn map_fat32_err(e: Fat32Error) -> Errno {
    match e {
        Fat32Error::NotFound => Errno::Enoent,
        Fat32Error::AlreadyExists => Errno::Eexist,
        Fat32Error::NotADirectory => Errno::Enotdir,
        Fat32Error::IsADirectory => Errno::Eisdir,
        Fat32Error::DirectoryNotEmpty => Errno::Enotempty,
        Fat32Error::NoSpace => Errno::Enospc,
        Fat32Error::InvalidPath => Errno::Einval,
        Fat32Error::IoError | Fat32Error::InvalidBpb | Fat32Error::CorruptFatChain => Errno::Eio,
    }
}

impl RamFs {
    /// Mounts a read-write `Fat32Volume` at `mount_point` (e.g. `"/Volumes/Data"`), importing all
    /// existing directories and files and enabling live write-through persistence to the block device!
    /// Returns the number of imported file & directory nodes.
    pub fn mount_fat32_volume(
        &self,
        mount_point: &str,
        vol: Arc<Fat32Volume>,
    ) -> BsdResult<usize> {
        let norm_mp = normalize_vfs_path(mount_point)?;
        if norm_mp == "/" {
            return Err(Errno::Einval);
        }

        // Ensure mount point directory exists in RamFs without re-entering write-through
        {
            let mut g = self.files.write();
            Self::ensure_parent_dirs_pub(&mut g, &norm_mp);
            g.insert(norm_mp.clone(), VfsEntry::Directory(norm_mp.clone()));
        }

        let mut imported = 0usize;
        let mut dir_stack = vec![String::from("/")];
        while let Some(rel_dir) = dir_stack.pop() {
            let entries = vol.list_dir(&rel_dir).map_err(map_fat32_err)?;
            for ent in entries {
                let child_rel = if rel_dir == "/" {
                    format!("/{}", ent.name)
                } else {
                    format!("{}/{}", rel_dir, ent.name)
                };
                let full_vfs_path = format!("{}{}", norm_mp, child_rel);
                if ent.is_dir {
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &full_vfs_path);
                    g.insert(
                        full_vfs_path.clone(),
                        VfsEntry::Directory(full_vfs_path),
                    );
                    imported += 1;
                    dir_stack.push(child_rel);
                } else {
                    let bytes = vol.read_file(&child_rel).map_err(map_fat32_err)?;
                    let mut g = self.files.write();
                    Self::ensure_parent_dirs_pub(&mut g, &full_vfs_path);
                    g.insert(
                        full_vfs_path.clone(),
                        VfsEntry::RegularFile {
                            path: full_vfs_path,
                            buf: super::types::SyncedFileBuf::arc(bytes),
                            cache_id: Arc::new(AtomicU64::new(alloc_file_page_cache_id())),
                            mode: 0o100755,
                        },
                    );
                    imported += 1;
                }
            }
        }

        let mut mounts = self.fat32_mounts.lock();
        mounts.retain(|(mp, _)| mp != &norm_mp);
        mounts.push((norm_mp, vol));
        // Longest prefix first for nested mount points
        mounts.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        Ok(imported)
    }

    /// Resolves `(Arc<Fat32Volume>, rel_path_inside_volume)` if `norm_path` resides inside a mounted FAT32 volume.
    pub(super) fn match_fat32_mount(&self, norm_path: &str) -> Option<(Arc<Fat32Volume>, String)> {
        if self.fat32_mounts.is_empty_lockfree() {
            return None;
        }
        let mounts = self.fat32_mounts.read();
        for (mp, vol) in mounts.iter() {
            if norm_path == mp {
                return Some((Arc::clone(vol), String::from("/")));
            }
            if norm_path.starts_with(mp.as_str())
                && norm_path.as_bytes().get(mp.len()) == Some(&b'/')
            {
                let rel = String::from(&norm_path[mp.len()..]);
                return Some((Arc::clone(vol), rel));
            }
        }
        None
    }

    pub(super) fn persist_fat32_file_if_mounted(&self, norm_path: &str, data: &[u8]) -> BsdResult<()> {
        if let Some((vol, rel)) = self.match_fat32_mount(norm_path) {
            if rel != "/" {
                vol.write_file(&rel, data).map_err(map_fat32_err)?;
            }
        }
        Ok(())
    }

    pub(super) fn persist_fat32_mkdir_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((vol, rel)) = self.match_fat32_mount(norm_path) {
            if rel != "/" {
                match vol.mkdir(&rel) {
                    Ok(()) | Err(Fat32Error::AlreadyExists) => {}
                    Err(e) => return Err(map_fat32_err(e)),
                }
            }
        }
        Ok(())
    }

    pub(super) fn persist_fat32_unlink_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((vol, rel)) = self.match_fat32_mount(norm_path) {
            if rel != "/" {
                vol.unlink(&rel).map_err(map_fat32_err)?;
            }
        }
        Ok(())
    }

    pub(super) fn persist_fat32_rmdir_if_mounted(&self, norm_path: &str) -> BsdResult<()> {
        if let Some((vol, rel)) = self.match_fat32_mount(norm_path) {
            if rel == "/" {
                return Err(Errno::Ebusy);
            }
            vol.rmdir(&rel).map_err(map_fat32_err)?;
        }
        Ok(())
    }

    pub(super) fn persist_fat32_rename_if_mounted(
        &self,
        old_norm: &str,
        new_norm: &str,
        new_file_bytes: Option<&[u8]>,
    ) -> BsdResult<()> {
        match (self.match_fat32_mount(old_norm), self.match_fat32_mount(new_norm)) {
            (Some((v1, r1)), Some((v2, r2))) if Arc::ptr_eq(&v1, &v2) => {
                v1.rename(&r1, &r2).map_err(map_fat32_err)?;
            }
            (Some((v1, r1)), None) => {
                let _ = v1.unlink(&r1);
            }
            (None, Some((v2, r2))) => {
                if let Some(b) = new_file_bytes {
                    v2.write_file(&r2, b).map_err(map_fat32_err)?;
                }
            }
            (Some((v1, r1)), Some((v2, r2))) => {
                if let Some(b) = new_file_bytes {
                    v2.write_file(&r2, b).map_err(map_fat32_err)?;
                    let _ = v1.unlink(&r1);
                }
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Flushes all mounted `Fat32Volume` and Read-Write APFS Data block devices (`#95 fsync`, `#36 sync`, `#65 msync`, `F_BARRIERFSYNC`, `FSIOC_SYNC_VOLUME`).
    pub fn flush_mounted_volumes(&self) -> BsdResult<()> {
        if self.fat32_mounts.has_any_lockfree() {
            let vols: Vec<Arc<Fat32Volume>> = self
                .fat32_mounts
                .read()
                .iter()
                .map(|(_, v)| Arc::clone(v))
                .collect();
            for v in vols {
                v.flush().map_err(map_fat32_err)?;
            }
        }
        self.flush_apfs_rw_if_mounted()?;
        Ok(())
    }
}
