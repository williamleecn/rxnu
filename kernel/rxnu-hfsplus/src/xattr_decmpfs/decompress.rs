#![forbid(unsafe_code)]

//! Apple HFS+ `com.apple.decmpfs` Resource-Fork Chunk Table Parser & Hybrid Eager/Lazy
//! `64 KiB`-Chunk Decompression Engine.

#[path = "page_source.rs"]
mod page_source;

#[path = "decompress_p65.rs"]
mod decompress_p65;
pub use self::page_source::DecmpfsPageSource;

use super::*;
use crate::consts::{DECMPFS_CHUNK_SIZE, DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES};
use crate::deflate_lzvn::{
    decode_decmpfs_chunk_lzvn, decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib,
    decode_decmpfs_chunk_zlib_into,
};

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
                if rlen < 12 || rlen > DECMPFS_MAX_UNCOMPRESSED {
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
                    let dec_len = decode_decmpfs_chunk_zlib_into(
                        &rbuf[cstart..cstart + clen],
                        &mut full[pos..pos + want],
                    )?;
                    if dec_len != want {
                        return Err(HfsError::CorruptBTree);
                    }
                    pos += dec_len;
                }
                if pos != uncomp_sz {
                    return Err(HfsError::CorruptBTree);
                }
                full
            }
            8 => {
                let rlen = rsrc_fork.logical_size as usize;
                if rlen < 8 || rlen > DECMPFS_MAX_UNCOMPRESSED {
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
                    let dec_len = decode_decmpfs_chunk_lzvn_into(
                        &rbuf[s_off..e_off],
                        &mut full[pos..pos + want],
                    )?;
                    if dec_len != want {
                        return Err(HfsError::CorruptBTree);
                    }
                    pos += dec_len;
                }
                if pos != uncomp_sz {
                    return Err(HfsError::CorruptBTree);
                }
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

}
