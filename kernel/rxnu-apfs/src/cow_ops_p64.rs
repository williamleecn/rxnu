#![forbid(unsafe_code)]

//! Extracted Copy-on-Write Symlink, Unlink, Rename & Extended Attribute (`APFS_TYPE_XATTR`)
//! Operations for `ApfsVolume` (`Phase LXIV`).

use super::*;

impl ApfsVolume {
    pub fn commit_symlink_cow(
        &mut self,
        path: &str,
        target: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let comps: Vec<&str> = path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if comps.is_empty() {
            return Err(ApfsError::AlreadyExists);
        }
        self.check_meta_space(0)?;
        let cur_dir = self.ensure_parent_dir_chain_locked(&comps[..comps.len() - 1])?;
        let lname = String::from(comps[comps.len() - 1]);
        let mut pending_reclaim = Vec::new();
        let sym_oid = if let Some(&oid) = self.dir_entries.get(&(cur_dir, lname.clone())) {
            let ino = self.inodes.get(&oid).ok_or(ApfsError::CorruptBTree)?;
            if (ino.mode & S_IFMT) == S_IFDIR {
                return Err(ApfsError::IsADirectory);
            }
            if let Some(old) = self.extents.remove(&oid) {
                pending_reclaim = Self::collect_extent_blocks(&old);
            }
            oid
        } else {
            let oid = self.next_oid;
            self.next_oid += 1;
            self.dir_entries.insert((cur_dir, lname), oid);
            oid
        };
        self.inodes.insert(
            sym_oid,
            ApfsInode {
                oid: sym_oid,
                parent_id: cur_dir,
                mode: S_IFLNK | 0o777,
                size_bytes: target.len() as u64,
            },
        );
        self.symlinks.insert(sym_oid, String::from(target));
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_unlink_any_cow(
        &mut self,
        path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let (parent_oid, leaf_name) = self.resolve_parent_and_leaf(path)?;
        let entry_oid = *self
            .dir_entries
            .get(&(parent_oid, String::from(leaf_name)))
            .ok_or(ApfsError::NotFound)?;
        let ino = self.inodes.get(&entry_oid).ok_or(ApfsError::NotFound)?;
        if (ino.mode & S_IFMT) == S_IFDIR {
            return Err(ApfsError::IsADirectory);
        }
        self.check_meta_space(0)?;
        self.dir_entries.remove(&(parent_oid, String::from(leaf_name)));
        self.inodes.remove(&entry_oid);
        self.symlinks.remove(&entry_oid);
        self.xattrs.retain(|(oid, _), _| *oid != entry_oid);
        let pending_reclaim = self
            .extents
            .remove(&entry_oid)
            .map(|old| Self::collect_extent_blocks(&old))
            .unwrap_or_default();
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_rename_cow(
        &mut self,
        old_path: &str,
        new_path: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let (old_parent, old_leaf) = self.resolve_parent_and_leaf(old_path)?;
        let src_oid = *self
            .dir_entries
            .get(&(old_parent, String::from(old_leaf)))
            .ok_or(ApfsError::NotFound)?;

        let new_comps: Vec<&str> =
            new_path.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
        if new_comps.is_empty() {
            return Err(ApfsError::AlreadyExists);
        }
        self.check_meta_space(0)?;
        let new_parent = self.ensure_parent_dir_chain_locked(&new_comps[..new_comps.len() - 1])?;
        let new_leaf = String::from(new_comps[new_comps.len() - 1]);

        if old_parent == new_parent && old_leaf == new_leaf {
            return Ok(self.xid);
        }

        let mut pending_reclaim = Vec::new();
        if let Some(&dst_oid) = self.dir_entries.get(&(new_parent, new_leaf.clone())) {
            let dst_ino = self.inodes.get(&dst_oid).ok_or(ApfsError::CorruptBTree)?;
            if (dst_ino.mode & S_IFMT) == S_IFDIR
                && self.dir_entries.keys().any(|(p, _)| *p == dst_oid)
            {
                return Err(ApfsError::DirectoryNotEmpty);
            }
            self.dir_entries.remove(&(new_parent, new_leaf.clone()));
            self.inodes.remove(&dst_oid);
            self.symlinks.remove(&dst_oid);
            self.xattrs.retain(|(oid, _), _| *oid != dst_oid);
            if let Some(old_ext) = self.extents.remove(&dst_oid) {
                pending_reclaim = Self::collect_extent_blocks(&old_ext);
            }
        }

        self.dir_entries.remove(&(old_parent, String::from(old_leaf)));
        self.dir_entries.insert((new_parent, new_leaf), src_oid);
        if let Some(ino) = self.inodes.get_mut(&src_oid) {
            ino.parent_id = new_parent;
        }

        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(
            new_xid,
            &mut alloc_cursor,
            Vec::new(),
            pending_reclaim,
            target_dev,
        )
    }

    pub fn commit_set_xattr_cow(
        &mut self,
        path: &str,
        attr_name: &str,
        value: Vec<u8>,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        if attr_name.is_empty() || attr_name.len() > 128 || value.len() > 2048 {
            return Err(ApfsError::NoSpace);
        }
        self.check_meta_space(0)?;
        self.xattrs.insert((oid, String::from(attr_name)), value);
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn commit_remove_xattr_cow(
        &mut self,
        path: &str,
        attr_name: &str,
        target_dev: Option<&dyn BlockDevice>,
    ) -> Result<u64, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        if self.xattrs.remove(&(oid, String::from(attr_name))).is_none() {
            return Err(ApfsError::NotFound);
        }
        self.check_meta_space(0)?;
        let new_xid = self.xid + 1;
        let mut alloc_cursor = self.used_blocks;
        self.commit_metadata_tree_cow(new_xid, &mut alloc_cursor, Vec::new(), Vec::new(), target_dev)
    }

    pub fn get_xattr(&self, path: &str, attr_name: &str) -> Result<Option<Vec<u8>>, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        Ok(self.xattrs.get(&(oid, String::from(attr_name))).cloned())
    }

    pub fn list_xattrs(&self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.stat_path(path)?.oid;
        let mut names = Vec::new();
        for ((k_oid, name), _) in &self.xattrs {
            if *k_oid == oid {
                names.push(name.clone());
            }
        }
        Ok(names)
    }

    pub fn export_all_xattrs(&self) -> Result<Vec<(String, String, Vec<u8>)>, ApfsError> {
        let mut oid_paths = BTreeMap::new();
        oid_paths.insert(APFS_ROOT_DIR_OID, String::from("/"));
        for entry in self.export_catalog_entries()? {
            match entry {
                ApfsCatalogEntry::Directory { path, oid }
                | ApfsCatalogEntry::Symlink { path, oid, .. }
                | ApfsCatalogEntry::RegularFile { path, oid, .. } => {
                    oid_paths.insert(oid, path);
                }
            }
        }
        let mut out = Vec::new();
        for ((oid, name), val) in &self.xattrs {
            if let Some(p) = oid_paths.get(oid) {
                out.push((p.clone(), name.clone(), val.clone()));
            }
        }
        Ok(out)
    }
}
