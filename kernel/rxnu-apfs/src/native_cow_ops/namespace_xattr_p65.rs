#![forbid(unsafe_code)]

use super::*;

impl NativeApfsVolume {
    pub fn set_xattr_cow(&mut self, path: &str, name: &str, value: &[u8]) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let bs_u64 = self.block_size() as u64;
        let mut tx = self.begin_tx()?;

        let key = FsXattr::encode_key(oid, name);
        let old_dstream_oid = tx
            .entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(k, v)| FsXattr::decode(k, v).ok())
            .and_then(|xa| match xa.payload {
                FsXattrPayload::Dstream { xattr_obj_id, .. } => Some(xattr_obj_id),
                FsXattrPayload::Inline(_) => None,
            });
        if let Some(old_xoid) = old_dstream_oid {
            tx.release_extents(old_xoid, bs_u64);
        }

        let xa = if value.len() <= XATTR_MAX_EMBEDDED_SIZE {
            FsXattr {
                oid,
                name: String::from(name),
                flags: XATTR_DATA_EMBEDDED,
                payload: FsXattrPayload::Inline(value.to_vec()),
            }
        } else {
            let xattr_obj_id = tx.alloc_oid();
            let (exts, alloced) = self.write_new_data_extents(xattr_obj_id, 0, value)?;
            for e in exts {
                tx.entries.push((
                    FsFileExtent::encode_key(e.private_id, e.logical_addr),
                    e.encode_val(),
                ));
            }
            FsXattr {
                oid,
                name: String::from(name),
                flags: XATTR_DATA_STREAM,
                payload: FsXattrPayload::Dstream {
                    xattr_obj_id,
                    dstream: FsDstream {
                        size: value.len() as u64,
                        alloced_size: alloced,
                        default_crypto_id: 0,
                        total_bytes_written: value.len() as u64,
                        total_bytes_read: 0,
                    },
                },
            }
        };
        tx.upsert_exact_key(key, xa.encode_val());
        let mut ino = tx.get_inode(oid)?;
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);
        self.commit_tx(tx)
    }

    /// Remove an extended attribute from `path`, freeing external dstream blocks if any.
    pub fn remove_xattr_cow(&mut self, path: &str, name: &str) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let bs_u64 = self.block_size() as u64;
        let mut tx = self.begin_tx()?;
        let key = FsXattr::encode_key(oid, name);
        let existing = tx
            .entries
            .iter()
            .find(|(k, _)| *k == key)
            .and_then(|(k, v)| FsXattr::decode(k, v).ok())
            .ok_or(ApfsError::NotFound)?;
        if let FsXattrPayload::Dstream { xattr_obj_id, .. } = existing.payload {
            tx.release_extents(xattr_obj_id, bs_u64);
        }
        tx.remove_exact_key(&key);
        self.commit_tx(tx)
    }

    /// Update POSIX permission bits (`mode & 0o7777`) on `path`.
    pub fn chmod_cow(&mut self, path: &str, mode: u16) -> Result<(), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let mut tx = self.begin_tx()?;
        let mut ino = tx.get_inode(oid)?;
        ino.mode = (ino.mode & S_IFMT) | (mode & 0o7777);
        ino.change_time = tx.now_ns;
        tx.put_inode(oid, &ino);
        self.commit_tx(tx)
    }
}
