#![forbid(unsafe_code)]

//! Apple HFS+ `com.apple.decmpfs` Resource-Fork Chunk Table Parser, Hybrid Eager/Lazy
//! `64 KiB`-Chunk Decompression Engine, and Demand-Paged `DecmpfsPageSource`.

use super::*;
use crate::consts::{DECMPFS_CHUNK_SIZE, DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES};
use crate::deflate_lzvn::{
    decode_decmpfs_chunk_lzvn, decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib,
    decode_decmpfs_chunk_zlib_into,
};
use rxnu_mach::vm::FilePageSource;
use rxnu_mach::KernReturn;

impl HfsPlusVolume {
    /// Parses and validates ONLY the compact resource-fork header + `u32` chunk-offset table
    /// for Type 4 (`zlib`) or Type 8 (`LZVN`) without reading the compressed payload blocks!
    fn parse_decmpfs_rsrc_chunk_table(
        &self,
        cnid: u32,
        rsrc_fork: &HfsForkData,
        comp_type: u32,
        uncomp_sz: usize,
    ) -> HfsResult<(DecmpfsCodec, Arc<[(u64, u32)]>)> {
        let rlen = rsrc_fork.logical_size;
        let max_chunks = (DECMPFS_MAX_UNCOMPRESSED / DECMPFS_CHUNK_SIZE) + 1;
        let max_chunk_comp = (DECMPFS_CHUNK_SIZE * 2 + 64) as u64;

        match comp_type {
            4 => {
                if rlen < 12 {
                    return Err(HfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut hdr4)? != 4 {
                    return Err(HfsError::CorruptBTree);
                }
                let base = (u32::from_be_bytes(hdr4) as u64)
                    .checked_add(4)
                    .ok_or(HfsError::CorruptBTree)?;
                if base.checked_add(4).map_or(true, |end| end > rlen) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut nbuf = [0u8; 4];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, base, &mut nbuf)? != 4
                {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes(nbuf) as usize;
                if nchunks == 0
                    || nchunks > max_chunks
                    || nchunks.saturating_mul(DECMPFS_CHUNK_SIZE) < uncomp_sz
                {
                    return Err(HfsError::CorruptBTree);
                }
                let tbl_len = nchunks * 8;
                let tbl_off = base + 4;
                if tbl_off.checked_add(tbl_len as u64).map_or(true, |end| end > rlen) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; tbl_len];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, tbl_off, &mut tbl)?
                    != tbl_len
                {
                    return Err(HfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let eoff = i * 8;
                    let rel = u32::from_le_bytes(tbl[eoff..eoff + 4].try_into().unwrap()) as u64;
                    let clen = u32::from_le_bytes(tbl[eoff + 4..eoff + 8].try_into().unwrap());
                    let cstart = base.checked_add(rel).ok_or(HfsError::CorruptBTree)?;
                    let cend = cstart.checked_add(clen as u64).ok_or(HfsError::CorruptBTree)?;
                    if cend > rlen || (clen as u64) > max_chunk_comp {
                        return Err(HfsError::CorruptBTree);
                    }
                    spans.push((cstart, clen));
                }
                Ok((DecmpfsCodec::Zlib, Arc::from(spans)))
            }
            8 => {
                if rlen < 8 {
                    return Err(HfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut hdr4)? != 4 {
                    return Err(HfsError::CorruptBTree);
                }
                let first_off = u32::from_le_bytes(hdr4) as usize;
                if first_off < 8 || (first_off & 3) != 0 || (first_off as u64) > rlen {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                if nchunks == 0
                    || nchunks > max_chunks
                    || nchunks.saturating_mul(DECMPFS_CHUNK_SIZE) < uncomp_sz
                {
                    return Err(HfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; first_off];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut tbl)?
                    != first_off
                {
                    return Err(HfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let s_off =
                        u32::from_le_bytes(tbl[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
                    let e_off =
                        u32::from_le_bytes(tbl[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap())
                            as u64;
                    if e_off < s_off || e_off > rlen || (e_off - s_off) > max_chunk_comp {
                        return Err(HfsError::CorruptBTree);
                    }
                    spans.push((s_off, (e_off - s_off) as u32));
                }
                Ok((DecmpfsCodec::Lzvn, Arc::from(spans)))
            }
            _ => Err(HfsError::CorruptBTree),
        }
    }

    fn decompress_decmpfs_with_xattr(
        &self,
        cnid: u32,
        xattr: &[u8],
        rsrc_fork: &HfsForkData,
    ) -> HfsResult<Vec<u8>> {
        let (comp_type, uncomp_sz_u64) = parse_decmpfs_xattr_hdr(xattr)?;
        let uncomp_sz = uncomp_sz_u64 as usize;
        if uncomp_sz == 0 {
            return Ok(Vec::new());
        }

        let mut out = match comp_type {
            3 => decode_decmpfs_chunk_zlib(&xattr[16..], uncomp_sz)?,
            7 => decode_decmpfs_chunk_lzvn(&xattr[16..], uncomp_sz)?,
            4 => {
                let rlen = rsrc_fork.logical_size as usize;
                if rlen < 12 || rlen > DECMPFS_MAX_UNCOMPRESSED.saturating_mul(2) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)? != rlen
                {
                    return Err(HfsError::CorruptBTree);
                }
                let base =
                    (u32::from_be_bytes(rbuf[0..4].try_into().unwrap()) as usize).saturating_add(4);
                if base.saturating_add(4) > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes(rbuf[base..base + 4].try_into().unwrap()) as usize;
                if base.saturating_add(4).saturating_add(nchunks.saturating_mul(8)) > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let eoff = base + 4 + i * 8;
                    let rel = u32::from_le_bytes(rbuf[eoff..eoff + 4].try_into().unwrap()) as usize;
                    let clen =
                        u32::from_le_bytes(rbuf[eoff + 4..eoff + 8].try_into().unwrap()) as usize;
                    let cstart = base.saturating_add(rel);
                    if cstart.saturating_add(clen) > rbuf.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    pos += decode_decmpfs_chunk_zlib_into(
                        &rbuf[cstart..cstart + clen],
                        &mut full[pos..pos + want],
                    )?;
                }
                full.truncate(pos);
                full
            }
            8 => {
                let rlen = rsrc_fork.logical_size as usize;
                if rlen < 8 || rlen > DECMPFS_MAX_UNCOMPRESSED.saturating_mul(2) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)? != rlen
                {
                    return Err(HfsError::CorruptBTree);
                }
                let first_off = u32::from_le_bytes(rbuf[0..4].try_into().unwrap()) as usize;
                if first_off < 8 || (first_off & 3) != 0 || first_off > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let s_off =
                        u32::from_le_bytes(rbuf[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
                    let e_off =
                        u32::from_le_bytes(rbuf[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap())
                            as usize;
                    if e_off < s_off || e_off > rbuf.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    pos += decode_decmpfs_chunk_lzvn_into(
                        &rbuf[s_off..e_off],
                        &mut full[pos..pos + want],
                    )?;
                }
                full.truncate(pos);
                full
            }
            _ => return Err(HfsError::CorruptBTree),
        };
        out.truncate(uncomp_sz);
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    fn read_lazy_decmpfs_chunks(
        &self,
        cnid: u32,
        rsrc_fork: &HfsForkData,
        codec: DecmpfsCodec,
        uncompressed_size: usize,
        chunks: &[(u64, u32)],
        off: usize,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        if off >= uncompressed_size || dst.is_empty() {
            return Ok(0);
        }
        let total_take = (uncompressed_size - off).min(dst.len());
        let mut written = 0usize;
        let mut scratch: Option<ScratchGuard<'_>> = None;

        while written < total_take {
            let cur_off = off + written;
            let chunk_idx = cur_off / DECMPFS_CHUNK_SIZE;
            let in_chunk_off = cur_off % DECMPFS_CHUNK_SIZE;
            if chunk_idx >= chunks.len() {
                return Err(HfsError::CorruptBTree);
            }
            let expected_chunk_len =
                (uncompressed_size - chunk_idx * DECMPFS_CHUNK_SIZE).min(DECMPFS_CHUNK_SIZE);
            if in_chunk_off >= expected_chunk_len {
                break;
            }
            let copy_len = (expected_chunk_len - in_chunk_off).min(total_take - written);

            let cached = self.decmpfs_chunk_cache.lock().get((cnid, chunk_idx as u32));
            let chunk_arc = match cached {
                Some(hit) => hit,
                None => {
                    let guard = scratch.get_or_insert_with(|| ScratchGuard::acquire(self));
                    let (comp_off, comp_len_u32) = chunks[chunk_idx];
                    let comp_len = comp_len_u32 as usize;
                    if guard.comp.len() < comp_len {
                        guard.comp.resize(comp_len, 0);
                    }
                    if self.read_fork_range_typed(
                        cnid,
                        FORK_TYPE_RSRC,
                        rsrc_fork,
                        comp_off,
                        &mut guard.comp[..comp_len],
                    )? != comp_len
                    {
                        return Err(HfsError::CorruptBTree);
                    }
                    if guard.decomp.len() < expected_chunk_len {
                        guard.decomp.resize(expected_chunk_len, 0);
                    }
                    let dec_len = match codec {
                        DecmpfsCodec::Zlib => decode_decmpfs_chunk_zlib_into(
                            &guard.comp[..comp_len],
                            &mut guard.decomp[..expected_chunk_len],
                        )?,
                        DecmpfsCodec::Lzvn => decode_decmpfs_chunk_lzvn_into(
                            &guard.comp[..comp_len],
                            &mut guard.decomp[..expected_chunk_len],
                        )?,
                    };
                    if dec_len != expected_chunk_len {
                        return Err(HfsError::CorruptBTree);
                    }
                    let arc: Arc<[u8]> = Arc::from(&guard.decomp[..dec_len]);
                    self.decmpfs_chunk_cache.lock().insert((cnid, chunk_idx as u32), Arc::clone(&arc));
                    arc
                }
            };

            if in_chunk_off + copy_len > chunk_arc.len() {
                return Err(HfsError::CorruptBTree);
            }
            dst[written..written + copy_len]
                .copy_from_slice(&chunk_arc[in_chunk_off..in_chunk_off + copy_len]);
            written += copy_len;
        }
        Ok(written)
    }

    /// Reads `[offset .. offset + dst.len())` from a `com.apple.decmpfs` file, decoding ONLY
    /// touched `64 KiB` chunks via `decmpfs_rsrc_tables` + `DecmpfsChunkLruCache` + `DecmpfsScratchPool`
    /// for Type-4/Type-8 resource-fork files `> DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES` (`256 KiB`)!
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

    /// Creates either a zero-copy `HfsPlusPageSource` or a transparently decompressed `DecmpfsPageSource`
    /// using `DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES` (`256 KiB`).
    pub fn make_node_page_source(
        self: &Arc<Self>,
        info: &HfsNodeInfo,
    ) -> HfsResult<Arc<dyn FilePageSource>> {
        self.make_node_page_source_with_threshold(info, DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES)
    }

    /// Creates a `FilePageSource` with a configurable `lazy_threshold_bytes` split between
    /// `DecmpfsBacking::Eager` (`<= lazy_threshold_bytes`) and `DecmpfsBacking::LazyResourceFork` (`> lazy_threshold_bytes`).
    pub fn make_node_page_source_with_threshold(
        self: &Arc<Self>,
        info: &HfsNodeInfo,
        lazy_threshold_bytes: u64,
    ) -> HfsResult<Arc<dyn FilePageSource>> {
        match info.kind {
            HfsNodeKind::RegularFile {
                data_fork,
                resource_fork,
                is_decmpfs,
            } => {
                if !is_decmpfs {
                    return Ok(self.make_page_source(info.cnid, data_fork));
                }
                let cache_id = self.volume_cache_ns | 0x4000_0000u64 | (info.cnid as u64);
                if self.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
                    if let Some(bytes) = self.decmpfs_cache.lock().get(info.cnid) {
                        return Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::Eager(bytes),
                        }));
                    }
                }
                if let Some((codec, uncomp_sz, chunks)) =
                    self.decmpfs_rsrc_tables.lock().get(&info.cnid).cloned()
                {
                    if (uncomp_sz as u64) > lazy_threshold_bytes {
                        return Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::LazyResourceFork {
                                vol: Arc::clone(self),
                                cnid: info.cnid,
                                rsrc_fork: resource_fork,
                                codec,
                                uncompressed_size: uncomp_sz,
                                chunks,
                            },
                        }));
                    }
                }

                let xattr = self
                    .get_xattr_by_cnid(info.cnid, DECMPFS_XATTR_NAME)?
                    .ok_or(HfsError::NotFound)?;
                let (comp_type, uncomp_sz_u64) = parse_decmpfs_xattr_hdr(&xattr)?;
                let uncomp_sz = uncomp_sz_u64 as usize;
                if uncomp_sz == 0 {
                    return Ok(Arc::new(DecmpfsPageSource {
                        cache_id,
                        backing: DecmpfsBacking::Eager(Arc::from(&[][..])),
                    }));
                }

                match comp_type {
                    3 | 7 | 4 | 8
                        if matches!(comp_type, 3 | 7) || uncomp_sz_u64 <= lazy_threshold_bytes =>
                    {
                        let arc_bytes: Arc<[u8]> = Arc::from(self.decompress_decmpfs_with_xattr(
                            info.cnid,
                            &xattr,
                            &resource_fork,
                        )?);
                        self.cache_eager_decmpfs(info.cnid, Arc::clone(&arc_bytes));
                        Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::Eager(arc_bytes),
                        }))
                    }
                    4 | 8 => {
                        let (codec, chunks) = self.parse_decmpfs_rsrc_chunk_table(
                            info.cnid,
                            &resource_fork,
                            comp_type,
                            uncomp_sz,
                        )?;
                        self.cache_rsrc_chunk_table(info.cnid, codec, uncomp_sz, Arc::clone(&chunks));
                        Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::LazyResourceFork {
                                vol: Arc::clone(self),
                                cnid: info.cnid,
                                rsrc_fork: resource_fork,
                                codec,
                                uncompressed_size: uncomp_sz,
                                chunks,
                            },
                        }))
                    }
                    _ => Err(HfsError::CorruptBTree),
                }
            }
            HfsNodeKind::Directory { .. } => Err(HfsError::IsADirectory),
            HfsNodeKind::Symlink { .. } => Err(HfsError::NotFound),
        }
    }
}

enum DecmpfsBacking {
    Eager(Arc<[u8]>),
    LazyResourceFork {
        vol: Arc<HfsPlusVolume>,
        cnid: u32,
        rsrc_fork: HfsForkData,
        codec: DecmpfsCodec,
        uncompressed_size: usize,
        chunks: Arc<[(u64, u32)]>,
    },
}

/// Demand-paged `FilePageSource` serving transparently decompressed `com.apple.decmpfs` file data
/// (either eager `<= 256 KiB` `Arc<[u8]>` or lazy `64 KiB`-chunk `> 256 KiB` Type 4/8 resource-fork decompression).
pub struct DecmpfsPageSource {
    cache_id: u64,
    backing: DecmpfsBacking,
}

impl FilePageSource for DecmpfsPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        match &self.backing {
            DecmpfsBacking::Eager(bytes) => bytes.len() as u64,
            DecmpfsBacking::LazyResourceFork { uncompressed_size, .. } => *uncompressed_size as u64,
        }
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() {
            return Ok(0);
        }
        match &self.backing {
            DecmpfsBacking::Eager(bytes) => {
                if file_offset >= (bytes.len() as u64) {
                    return Ok(0);
                }
                let off = file_offset as usize;
                let take = (bytes.len() - off).min(dst.len());
                dst[..take].copy_from_slice(&bytes[off..off + take]);
                Ok(take)
            }
            DecmpfsBacking::LazyResourceFork {
                vol,
                cnid,
                rsrc_fork,
                codec,
                uncompressed_size,
                chunks,
            } => {
                if file_offset >= (*uncompressed_size as u64) {
                    return Ok(0);
                }
                let off = file_offset as usize;
                let total_take = (*uncompressed_size - off).min(dst.len());

                if vol.decmpfs_has_eager.load(AtomicOrdering::Acquire) {
                    if let Some(full) = vol.decmpfs_cache.lock().get(*cnid) {
                        if off >= full.len() {
                            return Ok(0);
                        }
                        let take = (full.len() - off).min(total_take);
                        dst[..take].copy_from_slice(&full[off..off + take]);
                        return Ok(take);
                    }
                }

                vol.read_lazy_decmpfs_chunks(
                    *cnid,
                    rsrc_fork,
                    *codec,
                    *uncompressed_size,
                    chunks,
                    off,
                    &mut dst[..total_take],
                )
                .map_err(|_| KernReturn::Failure)
            }
        }
    }
}
