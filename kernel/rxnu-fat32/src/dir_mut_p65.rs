#![forbid(unsafe_code)]

use super::*;

impl Fat32Volume {
    pub fn mkdir(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.write();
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
        let mut g = self.inner.write();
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
        let mut g = self.inner.write();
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
        let mut g = self.inner.write();
        let src_parts = split_rel_path(src_path)?;
        let dst_parts = split_rel_path(dst_path)?;
        if src_parts.is_empty() || dst_parts.is_empty() {
            return Err(Fat32Error::InvalidPath);
        }
        let (src_parent, src_leaf) = g.resolve_parent_dir(&src_parts)?;
        let (dst_parent, dst_leaf) = g.resolve_parent_dir(&dst_parts)?;
        let (mut src_dir_bytes, src_recs) = g.read_dir_records(src_parent)?;
        let src_rec = src_recs
            .iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(src_leaf))
            .cloned()
            .ok_or(Fat32Error::NotFound)?;

        if src_parent == dst_parent && src_leaf.eq_ignore_ascii_case(dst_leaf) {
            return Ok(());
        }
        if src_rec.stat.is_dir
            && dst_parts.len() > src_parts.len()
            && dst_parts[..src_parts.len()]
                .iter()
                .zip(src_parts.iter())
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            return Err(Fat32Error::InvalidPath);
        }

        let (mut dst_dir_bytes, mut dst_recs) = if dst_parent == src_parent {
            (src_dir_bytes.clone(), src_recs.clone())
        } else {
            g.read_dir_records(dst_parent)?
        };

        if let Some(pos) = dst_recs
            .iter()
            .position(|r| r.stat.name.eq_ignore_ascii_case(dst_leaf))
        {
            let dst_rec = dst_recs.remove(pos);
            if src_rec.stat.is_dir != dst_rec.stat.is_dir {
                return Err(if dst_rec.stat.is_dir {
                    Fat32Error::IsADirectory
                } else {
                    Fat32Error::NotADirectory
                });
            }
            if dst_rec.stat.is_dir {
                let (_, ch) = g.read_dir_records(dst_rec.stat.first_cluster)?;
                if ch.iter().any(|c| c.stat.name != "." && c.stat.name != "..") {
                    return Err(Fat32Error::DirectoryNotEmpty);
                }
            }
            if dst_rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
                g.free_cluster_chain(dst_rec.stat.first_cluster)?;
            }
            mark_dir_span_deleted(
                &mut dst_dir_bytes,
                dst_rec.span_start_offset,
                dst_rec.short_entry_offset,
            );
            if dst_parent == src_parent {
                src_dir_bytes.clone_from(&dst_dir_bytes);
            }
        }

        if dst_parent == src_parent {
            mark_dir_span_deleted(
                &mut dst_dir_bytes,
                src_rec.span_start_offset,
                src_rec.short_entry_offset,
            );
            dst_recs.retain(|r| r.short_entry_offset != src_rec.short_entry_offset);
            g.insert_new_dir_record(
                dst_parent,
                &mut dst_dir_bytes,
                &dst_recs,
                dst_leaf,
                src_rec.stat.attr,
                src_rec.stat.first_cluster,
                src_rec.stat.size_bytes,
            )?;
        } else {
            g.insert_new_dir_record(
                dst_parent,
                &mut dst_dir_bytes,
                &dst_recs,
                dst_leaf,
                src_rec.stat.attr,
                src_rec.stat.first_cluster,
                src_rec.stat.size_bytes,
            )?;
            mark_dir_span_deleted(
                &mut src_dir_bytes,
                src_rec.span_start_offset,
                src_rec.short_entry_offset,
            );
            g.overwrite_cluster_chain(src_parent, &src_dir_bytes)?;
            if src_rec.stat.is_dir && src_rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
                let (mut ch_bytes, _) = g.read_dir_records(src_rec.stat.first_cluster)?;
                if ch_bytes.len() >= 64 && &ch_bytes[32..43] == b"..         " {
                    let dotdot = if dst_parent == g.root_cluster { 0 } else { dst_parent };
                    write_short_entry_cluster_and_size(&mut ch_bytes[32..64], dotdot, 0);
                    g.overwrite_cluster_chain(src_rec.stat.first_cluster, &ch_bytes)?;
                }
            }
        }
        Ok(())
    }

    pub fn flush(&self) -> Result<(), Fat32Error> {
        self.inner.read().dev.flush().map_err(Fat32Error::from)
    }
}
