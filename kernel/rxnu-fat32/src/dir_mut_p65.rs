#![forbid(unsafe_code)]

use super::*;

impl Fat32Volume {
    pub fn mkdir(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::AlreadyExists);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        if recs.iter().any(|r| r.stat.name.eq_ignore_ascii_case(leaf)) {
            return Err(Fat32Error::AlreadyExists);
        }

        let dir_clus = g.alloc_single_zeroed_cluster()?;
        let mut init_dir = vec![0u8; g.cluster_bytes()];
        init_dir[0..11].copy_from_slice(b".          ");
        init_dir[11] = ATTR_DIRECTORY;
        write_short_entry_cluster_and_size(&mut init_dir[0..32], dir_clus, 0);

        init_dir[32..43].copy_from_slice(b"..         ");
        init_dir[43] = ATTR_DIRECTORY;
        let dotdot_clus = if parent_clus == g.root_cluster { 0 } else { parent_clus };
        write_short_entry_cluster_and_size(&mut init_dir[32..64], dotdot_clus, 0);

        g.write_cluster_bytes(dir_clus, &init_dir)?;
        g.insert_new_dir_record(parent_clus, &mut dir_bytes, &recs, leaf, ATTR_DIRECTORY, dir_clus, 0)
    }

    pub fn unlink(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::IsADirectory);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        let rec = recs
            .into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .ok_or(Fat32Error::NotFound)?;
        if rec.stat.is_dir {
            return Err(Fat32Error::IsADirectory);
        }
        if rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
            g.free_cluster_chain(rec.stat.first_cluster)?;
        }
        mark_dir_span_deleted(&mut dir_bytes, rec.span_start_offset, rec.short_entry_offset);
        g.overwrite_cluster_chain(parent_clus, &dir_bytes)
    }

    pub fn rmdir(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::InvalidPath);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        let rec = recs
            .into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .ok_or(Fat32Error::NotFound)?;
        if !rec.stat.is_dir {
            return Err(Fat32Error::NotADirectory);
        }
        let (_, child_recs) = g.read_dir_records(rec.stat.first_cluster)?;
        if child_recs.iter().any(|c| c.stat.name != "." && c.stat.name != "..") {
            return Err(Fat32Error::DirectoryNotEmpty);
        }
        if rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
            g.free_cluster_chain(rec.stat.first_cluster)?;
        }
        mark_dir_span_deleted(&mut dir_bytes, rec.span_start_offset, rec.short_entry_offset);
        g.overwrite_cluster_chain(parent_clus, &dir_bytes)
    }

    pub fn rename(&self, src_path: &str, dst_path: &str) -> Result<(), Fat32Error> {
        let st = self.stat_path(src_path)?;
        if st.is_dir {
            let children = self.list_dir(src_path)?;
            if !children.is_empty() {
                return Err(Fat32Error::DirectoryNotEmpty);
            }
            if self.stat_path(dst_path).is_ok() {
                let _ = self.rmdir(dst_path);
            }
            self.mkdir(dst_path)?;
            return self.rmdir(src_path);
        }
        let payload = self.read_file(src_path)?;
        self.write_file(dst_path, &payload)?;
        self.unlink(src_path)
    }

    pub fn flush(&self) -> Result<(), Fat32Error> {
        self.inner.lock().dev.flush().map_err(Fat32Error::from)
    }
}
