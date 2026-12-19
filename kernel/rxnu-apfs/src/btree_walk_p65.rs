#![forbid(unsafe_code)]

use super::*;

impl ApfsVolume {
    pub(super) fn parse_fs_btree_node_recursive(&mut self, node_paddr: u64, depth: u16) -> Result<(), ApfsError> {
        if depth > 8 {
            return Err(ApfsError::CorruptBTree);
        }
        let blk = self.get_verified_block(node_paddr)?.to_vec();
        let flags = read_u16(&blk, 32)?;
        let level = read_u16(&blk, 34)?;
        let nkeys = read_u32(&blk, 36)? as usize;

        if depth == 0 {
            self.btree_height = level + 1;
        }

        if (flags & BTNODE_LEAF) == 0 {
            let mut pos = 56usize;
            for _ in 0..nkeys {
                if pos + 12 > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let key_len = read_u16(&blk, pos)? as usize;
                let val_len = read_u16(&blk, pos + 2)? as usize;
                pos += 4;
                if key_len < 8 || val_len < 8 || pos + key_len + val_len > APFS_BLOCK_SIZE {
                    return Err(ApfsError::CorruptBTree);
                }
                let child_paddr = read_u64(&blk, pos + key_len)?;
                pos += key_len + val_len;
                self.parse_fs_btree_node_recursive(child_paddr, depth + 1)?;
            }
            return Ok(());
        }

        let mut pos = 56usize;
        for _ in 0..nkeys {
            if pos + 8 > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key_len = read_u16(&blk, pos)? as usize;
            let val_len = read_u16(&blk, pos + 2)? as usize;
            pos += 4;
            if key_len < 8 || pos + key_len + val_len > APFS_BLOCK_SIZE {
                return Err(ApfsError::CorruptBTree);
            }
            let key = &blk[pos..pos + key_len];
            let val = &blk[pos + key_len..pos + key_len + val_len];
            pos += key_len + val_len;

            let obj_id_and_type = read_u64(key, 0)?;
            let oid = obj_id_and_type & 0x0FFF_FFFF_FFFF_FFFF;
            let rec_type = (obj_id_and_type >> 60) as u8;

            match rec_type {
                APFS_TYPE_INODE => {
                    if val.len() < 26 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let parent_id = read_u64(val, 0)?;
                    let mode = read_u16(val, 16)?;
                    let size_bytes = read_u64(val, 18)?;
                    self.inodes.insert(
                        oid,
                        ApfsInode {
                            oid,
                            parent_id,
                            mode,
                            size_bytes,
                        },
                    );
                }
                APFS_TYPE_DIR_REC => {
                    if key.len() < 10 || val.len() < 8 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let name_raw = &key[8..];
                    let end = name_raw
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_raw.len());
                    let name = String::from(
                        core::str::from_utf8(&name_raw[..end])
                            .map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    let child_oid = read_u64(val, 0)?;
                    self.dir_entries.insert((oid, name), child_oid);
                }
                APFS_TYPE_FILE_EXTENT => {
                    if key.len() < 16 || val.len() < 16 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let logical_off = read_u64(key, 8)?;
                    let length_bytes = read_u64(val, 0)?;
                    let phys_block = read_u64(val, 8)?;
                    self.extents.entry(oid).or_default().push(FileExtent {
                        logical_off,
                        length_bytes,
                        phys_block,
                    });
                }
                APFS_TYPE_XATTR => {
                    if key.len() < 10 {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let name_raw = &key[8..];
                    let end = name_raw.iter().position(|&b| b == 0).unwrap_or(name_raw.len());
                    let attr_name = String::from(
                        core::str::from_utf8(&name_raw[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.xattrs.insert((oid, attr_name), val.to_vec());
                }
                APFS_TYPE_SYMLINK_TARGET => {
                    let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                    let target = String::from(
                        core::str::from_utf8(&val[..end]).map_err(|_| ApfsError::CorruptBTree)?,
                    );
                    self.symlinks.insert(oid, target);
                }
                _ => {}
            }
        }
        Ok(())
    }
}
