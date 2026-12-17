#![forbid(unsafe_code)]

//! HFS+ POSIX Path Resolution (`lookup_path`, `readlink`), Cached Directory Listing
//! (`readdir_arc` / `readdir`), Fork File Readers, and `HfsPlusPageSource`.

use super::*;
use crate::btree::btree_list_children;
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

impl HfsPlusVolume {
    /// Resolves an absolute POSIX path (`/`-prefixed) with zero-alloc positive & negative dual-mode path/dentry caching!
    pub fn lookup_path(&self, path: &str, follow_leaf: bool) -> HfsResult<(String, HfsNodeInfo)> {
        if path.is_empty() || !path.starts_with('/') {
            return Err(HfsError::NotFound);
        }
        if path == "/" {
            return Ok((
                String::from("/"),
                HfsNodeInfo {
                    cnid: CNID_ROOT_FOLDER,
                    mode: S_IFDIR | 0o755,
                    uid: 0,
                    gid: 0,
                    size: 0,
                    mtime_unix: 1_733_529_600,
                    kind: HfsNodeKind::Directory { valence: 0 },
                },
            ));
        }

        if let Some(cached_opt) = self.path_cache.lock().get(follow_leaf, path) {
            return cached_opt.ok_or(HfsError::NotFound);
        }

        let mut pending: Vec<String> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .rev()
            .map(String::from)
            .collect();

        let mut stack: Vec<(String, HfsNodeInfo)> = Vec::new();
        let root_info = HfsNodeInfo {
            cnid: CNID_ROOT_FOLDER,
            mode: S_IFDIR | 0o755,
            uid: 0,
            gid: 0,
            size: 0,
            mtime_unix: 1_733_529_600,
            kind: HfsNodeKind::Directory { valence: 0 },
        };
        let mut hops = 0usize;

        while let Some(seg) = pending.pop() {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                let _ = stack.pop();
                continue;
            }

            let parent_cnid = match stack.last() {
                Some((_, info)) => match info.kind {
                    HfsNodeKind::Directory { .. } => info.cnid,
                    _ => return Err(HfsError::NotADirectory),
                },
                None => CNID_ROOT_FOLDER,
            };

            let Some((disk_name, node)) = self.lookup_dentry_cached(parent_cnid, &seg)? else {
                let mut pc = self.path_cache.lock();
                pc.insert(follow_leaf, String::from(path), None);
                if hops == 0 && !path.contains("/..") {
                    pc.insert(!follow_leaf, String::from(path), None);
                }
                return Err(HfsError::NotFound);
            };
            let is_last = pending.is_empty();

            if let HfsNodeKind::Symlink { ref target } = node.kind {
                if !is_last || follow_leaf {
                    hops += 1;
                    if hops > MAX_HFS_SYMLINK_HOPS {
                        return Err(HfsError::SymlinkLoop);
                    }
                    if target.starts_with('/') {
                        stack.clear();
                    }
                    for t_seg in target.split('/').filter(|s| !s.is_empty() && *s != ".").rev() {
                        pending.push(String::from(t_seg));
                    }
                    continue;
                }
            }

            stack.push((disk_name, node));
        }

        let Some((_, final_info)) = stack.last().cloned() else {
            return Ok((String::from("/"), root_info));
        };
        let mut canonical = String::new();
        for (name, _) in &stack {
            canonical.push('/');
            canonical.push_str(name);
        }
        let hit = (canonical.clone(), final_info.clone());
        {
            let mut pc = self.path_cache.lock();
            pc.insert(follow_leaf, String::from(path), Some(hit.clone()));
            if canonical != path {
                pc.insert(follow_leaf, canonical.clone(), Some(hit));
            }
        }
        Ok((canonical, final_info))
    }

    /// Reads the raw symlink target string for `path` (`follow_leaf = false`).
    pub fn readlink(&self, path: &str) -> HfsResult<String> {
        let (_, info) = self.lookup_path(path, false)?;
        match info.kind {
            HfsNodeKind::Symlink { target } => Ok(target),
            _ => Err(HfsError::NotASymlink),
        }
    }

    /// Returns total `PathLruCache` hits (`positive_hits + negative_hits`).
    pub fn path_cache_hits(&self) -> u64 {
        let (_, _, pos_hits, neg_hits, _) = self.path_cache.lock().stats();
        pos_hits + neg_hits
    }

    /// Returns positive `PathLruCache` hits (`Ok((canon, info))`).
    pub fn positive_path_cache_hits(&self) -> u64 {
        self.path_cache.lock().stats().2
    }

    /// Returns negative (`ENOENT` / `HfsError::NotFound`) `PathLruCache` hits.
    pub fn negative_cache_hits(&self) -> u64 {
        self.path_cache.lock().stats().3
    }

    /// Returns `PathLruCache` lookup misses.
    pub fn path_cache_misses(&self) -> u64 {
        self.path_cache.lock().stats().4
    }

    /// Returns `(positive_entries, negative_entries, positive_hits, negative_hits, misses)` of `PathLruCache`.
    pub fn path_cache_stats(&self) -> (usize, usize, u64, u64, u64) {
        self.path_cache.lock().stats()
    }

    /// Returns `(cached_files, total_bytes, hits, misses)` of the `decmpfs` decompression cache.
    pub fn decmpfs_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.lock().stats()
    }

    /// Returns the number of decoded directories cached in `DirLruCache`.
    pub fn dir_cache_len(&self) -> usize {
        self.dir_cache.lock().len()
    }

    /// Lists all immediate entries inside directory `dir_path` (`follow_leaf = true`, `O(1)` cached via `DirLruCache`).
    pub fn readdir_arc(&self, dir_path: &str) -> HfsResult<Arc<[HfsDirEntry]>> {
        let (_, dir_info) = self.lookup_path(dir_path, true)?;
        let HfsNodeKind::Directory { .. } = dir_info.kind else {
            return Err(HfsError::NotADirectory);
        };
        if let Some(cached) = self.dir_cache.lock().get(dir_info.cnid) {
            return Ok(cached);
        }
        let raw_children = btree_list_children(
            &self.catalog_bt,
            |node_num| {
                self.read_btree_node(
                    CNID_CATALOG_FILE,
                    &self.catalog_fork,
                    &self.catalog_bt,
                    node_num,
                )
            },
            dir_info.cnid,
        )?;
        let mut entries = Vec::with_capacity(raw_children.len());
        for (name, rec) in raw_children {
            let info = self.record_to_node_info(rec)?;
            let dtype = match info.mode & S_IFMT {
                S_IFDIR => DT_DIR,
                S_IFLNK => DT_LNK,
                S_IFCHR => DT_CHR,
                S_IFBLK => DT_BLK,
                _ => DT_REG,
            };
            entries.push(HfsDirEntry {
                name,
                cnid: info.cnid,
                dtype,
                size: info.size,
            });
        }
        let arc_entries: Arc<[HfsDirEntry]> = Arc::from(entries);
        self.dir_cache.lock().insert(dir_info.cnid, Arc::clone(&arc_entries));
        Ok(arc_entries)
    }

    /// Lists all immediate entries inside directory `dir_path` (`follow_leaf = true`).
    pub fn readdir(&self, dir_path: &str) -> HfsResult<Vec<HfsDirEntry>> {
        Ok(self.readdir_arc(dir_path)?.to_vec())
    }

    /// Reads up to `dst.len()` bytes from regular file `path` at `offset` (transparently decompressing `decmpfs`!).
    pub fn read_file_at(&self, path: &str, offset: u64, dst: &mut [u8]) -> HfsResult<usize> {
        let (_, info) = self.lookup_path(path, true)?;
        match info.kind {
            HfsNodeKind::RegularFile {
                ref data_fork,
                ref resource_fork,
                is_decmpfs,
            } => {
                if is_decmpfs {
                    self.read_decmpfs_file_range(info.cnid, resource_fork, offset, dst)
                } else {
                    self.read_fork_range(info.cnid, data_fork, offset, dst)
                }
            }
            HfsNodeKind::Directory { .. } => Err(HfsError::IsADirectory),
            HfsNodeKind::Symlink { .. } => Err(HfsError::NotFound),
        }
    }

    /// Reads an entire regular file into a `Vec<u8>` (transparently decompressing `decmpfs`!).
    pub fn read_all(&self, path: &str) -> HfsResult<Vec<u8>> {
        let (_, info) = self.lookup_path(path, true)?;
        match info.kind {
            HfsNodeKind::RegularFile {
                ref data_fork,
                ref resource_fork,
                is_decmpfs,
            } => {
                if is_decmpfs {
                    Ok(self.decompress_decmpfs_cached(info.cnid, resource_fork)?.to_vec())
                } else {
                    let mut out = vec![0u8; data_fork.logical_size as usize];
                    if !out.is_empty() {
                        let _ = self.read_fork_range(info.cnid, data_fork, 0, &mut out)?;
                    }
                    Ok(out)
                }
            }
            HfsNodeKind::Directory { .. } => Err(HfsError::IsADirectory),
            HfsNodeKind::Symlink { .. } => Err(HfsError::NotFound),
        }
    }

    /// Creates a zero-copy demand-paged `HfsPlusPageSource` (`impl FilePageSource`) for `info`.
    pub fn make_page_source(
        self: &Arc<Self>,
        cnid: u32,
        data_fork: HfsForkData,
    ) -> Arc<HfsPlusPageSource> {
        let fork_key = if data_fork.logical_size > 0 {
            data_fork.extents[0].start_block as u64
        } else {
            0x8000_0000u64 | (cnid as u64)
        };
        Arc::new(HfsPlusPageSource {
            cache_id: self.volume_cache_ns | fork_key,
            vol: Arc::clone(self),
            cnid,
            data_fork,
        })
    }
}

/// Zero-copy `FilePageSource` backed by an `HfsPlusVolume` `HfsForkData` (`8` inline extents +
/// Extents Overflow B-Tree), demand-paging 4 KiB chunks directly from SATA/NVMe into `GLOBAL_FILE_PAGE_CACHE`!
pub struct HfsPlusPageSource {
    cache_id: u64,
    vol: Arc<HfsPlusVolume>,
    cnid: u32,
    data_fork: HfsForkData,
}

impl FilePageSource for HfsPlusPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        self.data_fork.logical_size
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        self.vol
            .read_fork_range(self.cnid, &self.data_fork, file_offset, dst)
            .map_err(|_| KernReturn::Failure)
    }
}
