#![forbid(unsafe_code)]

//! `NativeApfsVolume` Transparent `com.apple.decmpfs` Resource-Fork Chunk Table Parsing
//! & Eager File Decompression.

#[path = "volume_io_p63.rs"]
mod volume_io_p63;
pub use self::volume_io_p63::{
    decode_prepared_window, DecodedCompressedWindow, PreparedCompressedWindow,
};

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use super::{
    decode_decmpfs_chunk_lzfse_into, decode_decmpfs_chunk_lzvn_into,
    decode_decmpfs_chunk_zlib_into, decode_decmpfs_lzfse_inline, decode_decmpfs_type9_inline,
    parse_decmpfs_header, DecmpfsChunkTable, DecmpfsCodec, DecmpfsHeader,
};
use crate::consts::{
    APFS_DECMPFS_XATTR_NAME, APFS_RSRC_FORK_XATTR_NAME, DECMPFS_CHUNK_SIZE,
    DECMPFS_EAGER_FILE_MAX_BYTES, DECMPFS_MAX_UNCOMPRESSED,
};
use crate::hash::rd_u32;
use crate::native_fs_records::{FsInodeVal, FsXattrPayload};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

impl NativeApfsVolume {
    /// Returns `(cached_files, total_bytes, hits, misses)` of the eager `decmpfs` file LRU cache.
    pub fn decmpfs_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.full_stats()
    }

    /// Returns `(cached_chunks, total_bytes, hits, misses)` of the lazy `64 KiB`-chunk LRU cache.
    pub fn decmpfs_chunk_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.chunk_stats()
    }

    /// Returns the true logical file size of `oid`, transparently resolving `UF_COMPRESSED`
    /// (`com.apple.decmpfs`) uncompressed sizes when `j_inode_val_t.uncompressed_size` is set or via xattr.
    pub fn effective_file_size(&mut self, oid: u64, ino: &FsInodeVal) -> u64 {
        if !ino.is_compressed() {
            return ino.dstream.map(|d| d.size).unwrap_or(0);
        }
        if ino.uncompressed_size > 0 {
            return ino.uncompressed_size;
        }
        if let Some(hdr) = self.decmpfs_cache.get_header(oid) {
            return hdr.uncompressed_size;
        }
        if let Ok(raw) = self.get_xattr_by_oid(oid, APFS_DECMPFS_XATTR_NAME) {
            if let Ok(hdr) = parse_decmpfs_header(&raw) {
                self.decmpfs_cache.insert_header(oid, hdr);
                return hdr.uncompressed_size;
            }
        }
        ino.dstream.map(|d| d.size).unwrap_or(0)
    }

    /// Parses ONLY the compact `com.apple.ResourceFork` chunk-offset table for Type `4` (`zlib`)
    /// or Type `8` (`LZVN`) without reading the compressed payload blocks!
    pub(crate) fn parse_decmpfs_rsrc_chunk_table(
        &mut self,
        rsrc: &FsXattrPayload,
        comp_type: u32,
        uncomp_sz: u64,
    ) -> Result<DecmpfsChunkTable, ApfsError> {
        let rlen = rsrc.byte_len();
        let max_chunks = ((DECMPFS_MAX_UNCOMPRESSED as usize) / DECMPFS_CHUNK_SIZE) + 2;
        let max_chunk_comp = (DECMPFS_CHUNK_SIZE * 2 + 64) as u64;

        match comp_type {
            4 => {
                if rlen < 12 {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, 0, &mut hdr4)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let data_off = u32::from_be_bytes(hdr4) as u64;
                let base = data_off.checked_add(4).ok_or(ApfsError::CorruptBTree)?;
                if base.checked_add(4).map_or(true, |end| end > rlen) {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut nbuf = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, base, &mut nbuf)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes(nbuf) as usize;
                if nchunks == 0
                    || nchunks > max_chunks
                    || (nchunks as u64).saturating_mul(DECMPFS_CHUNK_SIZE as u64) < uncomp_sz
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let tbl_len = nchunks * 8;
                let tbl_off = base + 4;
                if tbl_off
                    .checked_add(tbl_len as u64)
                    .map_or(true, |end| end > rlen)
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; tbl_len];
                if self.read_xattr_payload_range(rsrc, tbl_off, &mut tbl)? != tbl_len {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let eoff = i * 8;
                    let rel = rd_u32(&tbl, eoff)? as u64;
                    let clen = rd_u32(&tbl, eoff + 4)?;
                    let cstart = base.checked_add(rel).ok_or(ApfsError::CorruptBTree)?;
                    let cend = cstart
                        .checked_add(clen as u64)
                        .ok_or(ApfsError::CorruptBTree)?;
                    if cend > rlen || (clen as u64) > max_chunk_comp {
                        return Err(ApfsError::CorruptBTree);
                    }
                    spans.push((cstart, clen));
                }
                Ok(DecmpfsChunkTable {
                    codec: DecmpfsCodec::Zlib,
                    rsrc: rsrc.clone(),
                    uncompressed_size: uncomp_sz,
                    spans: Arc::from(spans),
                })
            }
            8 | 12 => {
                if rlen < 8 {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut hdr4 = [0u8; 4];
                if self.read_xattr_payload_range(rsrc, 0, &mut hdr4)? != 4 {
                    return Err(ApfsError::CorruptBTree);
                }
                let first_off = u32::from_le_bytes(hdr4) as usize;
                if first_off < 8 || (first_off & 3) != 0 || (first_off as u64) > rlen {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                if nchunks == 0
                    || nchunks > max_chunks
                    || (nchunks as u64).saturating_mul(DECMPFS_CHUNK_SIZE as u64) < uncomp_sz
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut tbl = vec![0u8; first_off];
                if self.read_xattr_payload_range(rsrc, 0, &mut tbl)? != first_off {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut spans = Vec::with_capacity(nchunks);
                for i in 0..nchunks {
                    let s_off = rd_u32(&tbl, i * 4)? as u64;
                    let e_off = rd_u32(&tbl, (i + 1) * 4)? as u64;
                    if e_off < s_off || e_off > rlen || (e_off - s_off) > max_chunk_comp {
                        return Err(ApfsError::CorruptBTree);
                    }
                    spans.push((s_off, (e_off - s_off) as u32));
                }
                Ok(DecmpfsChunkTable {
                    codec: if comp_type == 12 {
                        DecmpfsCodec::Lzfse
                    } else {
                        DecmpfsCodec::Lzvn
                    },
                    rsrc: rsrc.clone(),
                    uncompressed_size: uncomp_sz,
                    spans: Arc::from(spans),
                })
            }
            _ => Err(ApfsError::CorruptBTree),
        }
    }

    fn decompress_decmpfs_eager(
        &mut self,
        oid: u64,
        hdr: DecmpfsHeader,
        xattr: &[u8],
    ) -> Result<Vec<u8>, ApfsError> {
        let uncomp_sz = hdr.uncompressed_size as usize;
        if uncomp_sz == 0 {
            return Ok(Vec::new());
        }
        let payload = &xattr[16..];
        let mut out = match hdr.comp_type {
            1 => {
                let take = payload.len().min(uncomp_sz);
                payload[..take].to_vec()
            }
            3 => {
                let mut dst = vec![0u8; uncomp_sz];
                let n = decode_decmpfs_chunk_zlib_into(payload, &mut dst)?;
                dst.truncate(n);
                dst
            }
            7 => {
                let mut dst = vec![0u8; uncomp_sz];
                let n = decode_decmpfs_chunk_lzvn_into(payload, &mut dst)?;
                dst.truncate(n);
                dst
            }
            9 => decode_decmpfs_type9_inline(payload, uncomp_sz)?,
            11 => decode_decmpfs_lzfse_inline(payload, uncomp_sz)?,
            4 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 12
                    || rlen
                        > (DECMPFS_EAGER_FILE_MAX_BYTES as usize)
                            .saturating_mul(2)
                            .max(8 * 1024 * 1024)
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_xattr_payload_range(&rsrc_xa.payload, 0, &mut rbuf)? != rlen {
                    return Err(ApfsError::IoError);
                }
                let data_off = u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
                let base = data_off.saturating_add(4);
                if base.saturating_add(4) > rbuf.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = rd_u32(&rbuf, base)? as usize;
                if base
                    .saturating_add(4)
                    .saturating_add(nchunks.saturating_mul(8))
                    > rbuf.len()
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let eoff = base + 4 + i * 8;
                    let rel = rd_u32(&rbuf, eoff)? as usize;
                    let clen = rd_u32(&rbuf, eoff + 4)? as usize;
                    let cstart = base.saturating_add(rel);
                    if cstart.saturating_add(clen) > rbuf.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    let dec_len = decode_decmpfs_chunk_zlib_into(
                        &rbuf[cstart..cstart + clen],
                        &mut full[pos..pos + want],
                    )?;
                    pos += dec_len;
                }
                full.truncate(pos);
                full
            }
            8 | 12 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 8
                    || rlen
                        > (DECMPFS_EAGER_FILE_MAX_BYTES as usize)
                            .saturating_mul(2)
                            .max(8 * 1024 * 1024)
                {
                    return Err(ApfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_xattr_payload_range(&rsrc_xa.payload, 0, &mut rbuf)? != rlen {
                    return Err(ApfsError::IoError);
                }
                let first_off = u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
                if first_off < 8 || (first_off & 3) != 0 || first_off > rbuf.len() {
                    return Err(ApfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                let mut full = vec![0u8; uncomp_sz];
                let mut pos = 0usize;
                for i in 0..nchunks {
                    if pos >= uncomp_sz {
                        break;
                    }
                    let s_off = rd_u32(&rbuf, i * 4)? as usize;
                    let e_off = rd_u32(&rbuf, (i + 1) * 4)? as usize;
                    if e_off < s_off || e_off > rbuf.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - pos).min(DECMPFS_CHUNK_SIZE);
                    let dec_len = if hdr.comp_type == 12 {
                        decode_decmpfs_chunk_lzfse_into(&rbuf[s_off..e_off], &mut full[pos..pos + want])?
                    } else {
                        decode_decmpfs_chunk_lzvn_into(&rbuf[s_off..e_off], &mut full[pos..pos + want])?
                    };
                    pos += dec_len;
                }
                full.truncate(pos);
                full
            }
            _ => return Err(ApfsError::CorruptBTree),
        };
        out.truncate(uncomp_sz);
        Ok(out)
    }
}
