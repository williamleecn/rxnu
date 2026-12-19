#![forbid(unsafe_code)]

use super::*;

impl HfsPlusVolume {
    pub fn read_decmpfs_file_range(
        &self,
        cnid: u32,
        rsrc_fork: &HfsForkData,
        offset: u64,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        if dst.is_empty() {
            return Ok(0);
        }
        if self.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
            if let Some(full) = self.decmpfs_cache.lock().get(cnid) {
                if offset >= (full.len() as u64) {
                    return Ok(0);
                }
                let off = offset as usize;
                let take = (full.len() - off).min(dst.len());
                dst[..take].copy_from_slice(&full[off..off + take]);
                return Ok(take);
            }
        }
        if let Some((codec, uncomp_sz, chunks)) =
            self.decmpfs_rsrc_tables.lock().get(&cnid).cloned()
        {
            if (uncomp_sz as u64) > DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES {
                if offset >= (uncomp_sz as u64) {
                    return Ok(0);
                }
                return self.read_lazy_decmpfs_chunks(
                    cnid, rsrc_fork, codec, uncomp_sz, &chunks, offset as usize, dst,
                );
            }
        }

        let xattr = self.get_xattr_by_cnid(cnid, DECMPFS_XATTR_NAME)?.ok_or(HfsError::NotFound)?;
        let (comp_type, uncomp_sz_u64) = parse_decmpfs_xattr_hdr(&xattr)?;
        let uncomp_sz = uncomp_sz_u64 as usize;
        if uncomp_sz == 0 || offset >= uncomp_sz_u64 {
            return Ok(0);
        }
        let off = offset as usize;

        match comp_type {
            3 | 7 | 4 | 8
                if matches!(comp_type, 3 | 7)
                    || uncomp_sz_u64 <= DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES =>
            {
                let arc_bytes: Arc<[u8]> =
                    Arc::from(self.decompress_decmpfs_with_xattr(cnid, &xattr, rsrc_fork)?);
                self.cache_eager_decmpfs(cnid, Arc::clone(&arc_bytes));
                if off >= arc_bytes.len() {
                    return Ok(0);
                }
                let take = (arc_bytes.len() - off).min(dst.len());
                dst[..take].copy_from_slice(&arc_bytes[off..off + take]);
                Ok(take)
            }
            4 | 8 => {
                let (codec, chunks) =
                    self.parse_decmpfs_rsrc_chunk_table(cnid, rsrc_fork, comp_type, uncomp_sz)?;
                self.cache_rsrc_chunk_table(cnid, codec, uncomp_sz, Arc::clone(&chunks));
                self.read_lazy_decmpfs_chunks(cnid, rsrc_fork, codec, uncomp_sz, &chunks, off, dst)
            }
            _ => Err(HfsError::CorruptBTree),
        }
    }

    /// Decompresses a `UF_COMPRESSED` `com.apple.decmpfs` file (Types `3`/`4` `zlib` & Types `7`/`8` `LZVN`)!
    pub fn decompress_decmpfs_file(&self, cnid: u32, rsrc_fork: &HfsForkData) -> HfsResult<Vec<u8>> {
        let xattr = self.get_xattr_by_cnid(cnid, DECMPFS_XATTR_NAME)?.ok_or(HfsError::NotFound)?;
        self.decompress_decmpfs_with_xattr(cnid, &xattr, rsrc_fork)
    }

    /// Decompresses a `com.apple.decmpfs` file once and caches its immutable `Arc<[u8]>` in `DecmpfsLruCache`!
    pub fn decompress_decmpfs_cached(
        &self,
        cnid: u32,
        rsrc_fork: &HfsForkData,
    ) -> HfsResult<Arc<[u8]>> {
        if self.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
            if let Some(hit) = self.decmpfs_cache.lock().get(cnid) {
                return Ok(hit);
            }
        }
        let arc_bytes: Arc<[u8]> = Arc::from(self.decompress_decmpfs_file(cnid, rsrc_fork)?);
        self.cache_eager_decmpfs(cnid, Arc::clone(&arc_bytes));
        Ok(arc_bytes)
    }
}
