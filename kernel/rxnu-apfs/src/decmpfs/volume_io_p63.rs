#![forbid(unsafe_code)]

//! `NativeApfsVolume` Lazy `64 KiB`-Chunk Decompression & Zero-Copy Decompressed Window Reads
//! (extracted from `decmpfs/volume_io.rs`).

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::{
    APFS_DECMPFS_XATTR_NAME, APFS_RSRC_FORK_XATTR_NAME, DECMPFS_CHUNK_SIZE,
    DECMPFS_EAGER_FILE_MAX_BYTES,
};
use crate::decmpfs::{
    decode_decmpfs_chunk_lzfse_into, decode_decmpfs_chunk_lzvn_into,
    decode_decmpfs_chunk_zlib_into, decode_decmpfs_lzfse_inline, decode_decmpfs_type9_inline,
    parse_decmpfs_header, DecmpfsChunkTable, DecmpfsCodec, DecmpfsHeader,
};
use crate::native_fs_records::FsInodeVal;
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

/// Two-phase `decmpfs` window read token allowing callers to drop `NativeApfsVolume`'s lock
/// BEFORE running CPU-intensive `zlib`/`lzvn` decompression across multiple CPUs in parallel.
pub enum PreparedCompressedWindow {
    Uncompressed,
    Ready {
        win_base: u64,
        win_bytes: Arc<[u8]>,
    },
    DecodeChunk {
        oid: u64,
        chunk_idx: u32,
        win_base: u64,
        codec: DecmpfsCodec,
        expected: usize,
        comp_buf: Vec<u8>,
    },
    DecodeEager {
        oid: u64,
        hdr: DecmpfsHeader,
        xattr: Vec<u8>,
        rsrc_buf: Option<Vec<u8>>,
    },
}

/// Result of lock-free [`decode_prepared_window`] ready for optional cache commit.
pub struct DecodedCompressedWindow {
    pub oid: u64,
    pub chunk_idx: Option<u32>,
    pub win_base: u64,
    pub win_bytes: Arc<[u8]>,
    pub freshly_decoded: bool,
}

#[inline]
fn rd_u32_le(buf: &[u8], off: usize) -> Result<u32, ApfsError> {
    if off + 4 > buf.len() {
        return Err(ApfsError::CorruptBTree);
    }
    Ok(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

/// Pure CPU decompression executed completely OUTSIDE `NativeApfsVolume`'s spinlock.
pub fn decode_prepared_window(
    prep: PreparedCompressedWindow,
) -> Result<Option<DecodedCompressedWindow>, ApfsError> {
    match prep {
        PreparedCompressedWindow::Uncompressed => Ok(None),
        PreparedCompressedWindow::Ready {
            win_base,
            win_bytes,
        } => Ok(Some(DecodedCompressedWindow {
            oid: 0,
            chunk_idx: None,
            win_base,
            win_bytes,
            freshly_decoded: false,
        })),
        PreparedCompressedWindow::DecodeChunk {
            oid,
            chunk_idx,
            win_base,
            codec,
            expected,
            comp_buf,
        } => {
            let mut plain = vec![0u8; expected];
            let decoded = match codec {
                DecmpfsCodec::Zlib => decode_decmpfs_chunk_zlib_into(&comp_buf, &mut plain)?,
                DecmpfsCodec::Lzvn => decode_decmpfs_chunk_lzvn_into(&comp_buf, &mut plain)?,
                DecmpfsCodec::Lzfse => decode_decmpfs_chunk_lzfse_into(&comp_buf, &mut plain)?,
            };
            plain.truncate(decoded);
            Ok(Some(DecodedCompressedWindow {
                oid,
                chunk_idx: Some(chunk_idx),
                win_base,
                win_bytes: Arc::from(plain),
                freshly_decoded: true,
            }))
        }
        PreparedCompressedWindow::DecodeEager {
            oid,
            hdr,
            xattr,
            rsrc_buf,
        } => {
            let uncomp_sz = hdr.uncompressed_size as usize;
            if uncomp_sz == 0 {
                return Ok(Some(DecodedCompressedWindow {
                    oid,
                    chunk_idx: None,
                    win_base: 0,
                    win_bytes: Arc::from(&[][..]),
                    freshly_decoded: false,
                }));
            }
            let payload = &xattr[16..];
            let mut out = match hdr.comp_type {
                1 => payload[..payload.len().min(uncomp_sz)].to_vec(),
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
                    let rbuf = rsrc_buf.ok_or(ApfsError::CorruptBTree)?;
                    let data_off =
                        u32::from_be_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
                    let base = data_off.saturating_add(4);
                    if base.saturating_add(4) > rbuf.len() {
                        return Err(ApfsError::CorruptBTree);
                    }
                    let nchunks = rd_u32_le(&rbuf, base)? as usize;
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
                        let rel = rd_u32_le(&rbuf, eoff)? as usize;
                        let clen = rd_u32_le(&rbuf, eoff + 4)? as usize;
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
                    let rbuf = rsrc_buf.ok_or(ApfsError::CorruptBTree)?;
                    let first_off =
                        u32::from_le_bytes([rbuf[0], rbuf[1], rbuf[2], rbuf[3]]) as usize;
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
                        let s_off = rd_u32_le(&rbuf, i * 4)? as usize;
                        let e_off = rd_u32_le(&rbuf, (i + 1) * 4)? as usize;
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
            Ok(Some(DecodedCompressedWindow {
                oid,
                chunk_idx: None,
                win_base: 0,
                win_bytes: Arc::from(out),
                freshly_decoded: true,
            }))
        }
    }
}

impl NativeApfsVolume {
    fn get_or_decode_lazy_chunk(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        chunk_idx: usize,
    ) -> Result<Arc<[u8]>, ApfsError> {
        if let Some(hit) = self.decmpfs_cache.get_chunk(oid, chunk_idx as u32) {
            return Ok(hit);
        }
        let &(c_off, c_len) = table.spans.get(chunk_idx).ok_or(ApfsError::CorruptBTree)?;
        let chunk_start = (chunk_idx as u64) * (DECMPFS_CHUNK_SIZE as u64);
        let expected =
            (table.uncompressed_size.saturating_sub(chunk_start) as usize).min(DECMPFS_CHUNK_SIZE);
        let mut comp_buf = vec![0u8; c_len as usize];
        if c_len > 0 {
            let got = self.read_xattr_payload_range(&table.rsrc, c_off, &mut comp_buf)?;
            if got != c_len as usize {
                return Err(ApfsError::IoError);
            }
        }
        let mut plain = vec![0u8; expected];
        let decoded = match table.codec {
            DecmpfsCodec::Zlib => decode_decmpfs_chunk_zlib_into(&comp_buf, &mut plain)?,
            DecmpfsCodec::Lzvn => decode_decmpfs_chunk_lzvn_into(&comp_buf, &mut plain)?,
            DecmpfsCodec::Lzfse => decode_decmpfs_chunk_lzfse_into(&comp_buf, &mut plain)?,
        };
        plain.truncate(decoded);
        let arc_chunk: Arc<[u8]> = Arc::from(plain);
        self.decmpfs_cache
            .insert_chunk(oid, chunk_idx as u32, Arc::clone(&arc_chunk));
        Ok(arc_chunk)
    }

    fn read_lazy_chunked(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if offset >= table.uncompressed_size || dst.is_empty() {
            return Ok(0);
        }
        let total_want = ((table.uncompressed_size - offset) as usize).min(dst.len());
        let mut copied = 0usize;
        while copied < total_want {
            let cur_off = offset + copied as u64;
            let chunk_idx = (cur_off / (DECMPFS_CHUNK_SIZE as u64)) as usize;
            let in_chunk_off = (cur_off % (DECMPFS_CHUNK_SIZE as u64)) as usize;
            let chunk_bytes = self.get_or_decode_lazy_chunk(oid, table, chunk_idx)?;
            if in_chunk_off >= chunk_bytes.len() {
                break;
            }
            let take = (chunk_bytes.len() - in_chunk_off).min(total_want - copied);
            dst[copied..copied + take]
                .copy_from_slice(&chunk_bytes[in_chunk_off..in_chunk_off + take]);
            copied += take;
        }
        Ok(copied)
    }

    pub(crate) fn read_compressed_file_range_with_table(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        offset: u64,
        dst: &mut [u8],
    ) -> Result<usize, ApfsError> {
        self.read_lazy_chunked(oid, table, offset, dst)
    }

    /// Returns a zero-copy decompressed `(window_base_offset, Arc<[u8]>)` covering `offset`
    /// (`0` for eager `<= 256 KiB` / inline files, `chunk_idx * 64 KiB` for chunked files),
    /// or `Ok(None)` when `oid` is an uncompressed regular file.
    fn load_rsrc_table_window(
        &mut self,
        oid: u64,
        hdr: DecmpfsHeader,
        offset: u64,
    ) -> Result<Option<(u64, Arc<[u8]>)>, ApfsError> {
        if offset >= hdr.uncompressed_size {
            return Ok(Some((offset, Arc::from(&[][..]))));
        }
        let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
        let table = Arc::new(self.parse_decmpfs_rsrc_chunk_table(
            &rsrc_xa.payload,
            hdr.comp_type,
            hdr.uncompressed_size,
        )?);
        self.decmpfs_cache.insert_table(oid, Arc::clone(&table));
        let chunk_idx = (offset / (DECMPFS_CHUNK_SIZE as u64)) as usize;
        let base = (chunk_idx as u64) * (DECMPFS_CHUNK_SIZE as u64);
        let chunk = self.get_or_decode_lazy_chunk(oid, &table, chunk_idx)?;
        Ok(Some((base, chunk)))
    }

    pub fn read_compressed_window_by_oid(
        &mut self,
        oid: u64,
        offset: u64,
    ) -> Result<Option<(u64, Arc<[u8]>)>, ApfsError> {
        self.resolve_compressed_window(oid, offset, 0)
    }

    fn prepare_lazy_chunk_locked(
        &mut self,
        oid: u64,
        table: &DecmpfsChunkTable,
        chunk_idx: usize,
    ) -> Result<PreparedCompressedWindow, ApfsError> {
        let base = (chunk_idx as u64) * (DECMPFS_CHUNK_SIZE as u64);
        if let Some(hit) = self.decmpfs_cache.get_chunk(oid, chunk_idx as u32) {
            return Ok(PreparedCompressedWindow::Ready {
                win_base: base,
                win_bytes: hit,
            });
        }
        let &(c_off, c_len) = table.spans.get(chunk_idx).ok_or(ApfsError::CorruptBTree)?;
        let expected =
            (table.uncompressed_size.saturating_sub(base) as usize).min(DECMPFS_CHUNK_SIZE);
        let mut comp_buf = vec![0u8; c_len as usize];
        if c_len > 0 {
            let got = self.read_xattr_payload_range(&table.rsrc, c_off, &mut comp_buf)?;
            if got != c_len as usize {
                return Err(ApfsError::IoError);
            }
        }
        Ok(PreparedCompressedWindow::DecodeChunk {
            oid,
            chunk_idx: chunk_idx as u32,
            win_base: base,
            codec: table.codec,
            expected,
            comp_buf,
        })
    }

    fn prepare_rsrc_table_window_locked(
        &mut self,
        oid: u64,
        hdr: DecmpfsHeader,
        offset: u64,
    ) -> Result<PreparedCompressedWindow, ApfsError> {
        if offset >= hdr.uncompressed_size {
            return Ok(PreparedCompressedWindow::Ready {
                win_base: offset,
                win_bytes: Arc::from(&[][..]),
            });
        }
        let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
        let table = Arc::new(self.parse_decmpfs_rsrc_chunk_table(
            &rsrc_xa.payload,
            hdr.comp_type,
            hdr.uncompressed_size,
        )?);
        self.decmpfs_cache.insert_table(oid, Arc::clone(&table));
        let chunk_idx = (offset / (DECMPFS_CHUNK_SIZE as u64)) as usize;
        self.prepare_lazy_chunk_locked(oid, &table, chunk_idx)
    }

    /// Reads ONLY metadata / raw compressed payload under the volume lock without decompressing,
    /// returning a [`PreparedCompressedWindow`] that callers decode lock-free via
    /// [`decode_prepared_window`] and commit back via [`Self::commit_decoded_window`].
    pub fn prepare_compressed_window_by_oid(
        &mut self,
        oid: u64,
        offset: u64,
    ) -> Result<PreparedCompressedWindow, ApfsError> {
        if let Some(full) = self.decmpfs_cache.get_full(oid) {
            return Ok(PreparedCompressedWindow::Ready {
                win_base: 0,
                win_bytes: full,
            });
        }
        if let Some(table) = self.decmpfs_cache.get_table(oid) {
            if offset >= table.uncompressed_size {
                return Ok(PreparedCompressedWindow::Ready {
                    win_base: offset,
                    win_bytes: Arc::from(&[][..]),
                });
            }
            let chunk_idx = (offset / (DECMPFS_CHUNK_SIZE as u64)) as usize;
            return self.prepare_lazy_chunk_locked(oid, &table, chunk_idx);
        }
        let ino = self.stat_oid(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if !ino.is_compressed() {
            return Ok(PreparedCompressedWindow::Uncompressed);
        }
        if let Some(hdr) = self.decmpfs_cache.get_header(oid) {
            if matches!(hdr.comp_type, 4 | 8 | 12)
                && hdr.uncompressed_size > DECMPFS_EAGER_FILE_MAX_BYTES
            {
                return self.prepare_rsrc_table_window_locked(oid, hdr, offset);
            }
        }
        let xattr = match self.get_xattr_by_oid(oid, APFS_DECMPFS_XATTR_NAME) {
            Ok(x) => x,
            Err(ApfsError::NotFound) => return Ok(PreparedCompressedWindow::Uncompressed),
            Err(e) => return Err(e),
        };
        let hdr = parse_decmpfs_header(&xattr)?;
        self.decmpfs_cache.insert_header(oid, hdr);
        if hdr.uncompressed_size == 0 || offset >= hdr.uncompressed_size {
            return Ok(PreparedCompressedWindow::Ready {
                win_base: offset,
                win_bytes: Arc::from(&[][..]),
            });
        }
        match hdr.comp_type {
            4 | 8 | 12 if hdr.uncompressed_size > DECMPFS_EAGER_FILE_MAX_BYTES => {
                self.prepare_rsrc_table_window_locked(oid, hdr, offset)
            }
            1 | 3 | 7 | 9 | 11 => {
                self.decmpfs_cache.record_full_miss();
                Ok(PreparedCompressedWindow::DecodeEager {
                    oid,
                    hdr,
                    xattr,
                    rsrc_buf: None,
                })
            }
            4 | 8 | 12 => {
                self.decmpfs_cache.record_full_miss();
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                let min_rlen = if hdr.comp_type == 4 { 12 } else { 8 };
                if rlen < min_rlen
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
                Ok(PreparedCompressedWindow::DecodeEager {
                    oid,
                    hdr,
                    xattr,
                    rsrc_buf: Some(rbuf),
                })
            }
            _ => Err(ApfsError::CorruptBTree),
        }
    }

    /// Commits a lock-free decoded `decmpfs` chunk or full file back into `self.decmpfs_cache`.
    pub fn commit_decoded_window(&mut self, decoded: &DecodedCompressedWindow) {
        if !decoded.freshly_decoded || decoded.oid == 0 {
            return;
        }
        if let Some(chunk_idx) = decoded.chunk_idx {
            self.decmpfs_cache
                .insert_chunk(decoded.oid, chunk_idx, Arc::clone(&decoded.win_bytes));
        } else {
            self.decmpfs_cache
                .insert_full(decoded.oid, Arc::clone(&decoded.win_bytes));
        }
    }

    fn resolve_compressed_window(
        &mut self,
        oid: u64,
        offset: u64,
        caller_want_len: usize,
    ) -> Result<Option<(u64, Arc<[u8]>)>, ApfsError> {
        if let Some(full) = self.decmpfs_cache.get_full(oid) {
            return Ok(Some((0, full)));
        }
        if let Some(table) = self.decmpfs_cache.get_table(oid) {
            if offset >= table.uncompressed_size {
                return Ok(Some((offset, Arc::from(&[][..]))));
            }
            let chunk_idx = (offset / (DECMPFS_CHUNK_SIZE as u64)) as usize;
            let base = (chunk_idx as u64) * (DECMPFS_CHUNK_SIZE as u64);
            let chunk = self.get_or_decode_lazy_chunk(oid, &table, chunk_idx)?;
            return Ok(Some((base, chunk)));
        }
        let ino = self.stat_oid(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if !ino.is_compressed() {
            return Ok(None);
        }
        // Demand-paged / partial reads (`caller_want_len < file_size`) use `256 KiB` eager cutoff;
        // explicit full-file reads (`offset == 0 && caller_want_len >= file_size <= 4 MiB`) batch into `full_files`.
        let eager_cap = |uncomp: u64| -> u64 {
            if offset == 0 && (caller_want_len as u64) >= uncomp {
                4 * 1024 * 1024
            } else {
                DECMPFS_EAGER_FILE_MAX_BYTES
            }
        };
        if let Some(hdr) = self.decmpfs_cache.get_header(oid) {
            if matches!(hdr.comp_type, 4 | 8 | 12)
                && hdr.uncompressed_size > eager_cap(hdr.uncompressed_size)
            {
                return self.load_rsrc_table_window(oid, hdr, offset);
            }
        }
        let xattr = match self.get_xattr_by_oid(oid, APFS_DECMPFS_XATTR_NAME) {
            Ok(x) => x,
            Err(ApfsError::NotFound) => return Ok(None),
            Err(e) => return Err(e),
        };
        let hdr = parse_decmpfs_header(&xattr)?;
        self.decmpfs_cache.insert_header(oid, hdr);
        if hdr.uncompressed_size == 0 || offset >= hdr.uncompressed_size {
            return Ok(Some((offset, Arc::from(&[][..]))));
        }
        match hdr.comp_type {
            4 | 8 | 12 if hdr.uncompressed_size > eager_cap(hdr.uncompressed_size) => {
                self.load_rsrc_table_window(oid, hdr, offset)
            }
            1 | 3 | 4 | 7 | 8 | 9 | 11 | 12 => {
                self.decmpfs_cache.record_full_miss();
                let raw = self.decompress_decmpfs_eager(oid, hdr, &xattr)?;
                let arc_full: Arc<[u8]> = Arc::from(raw);
                self.decmpfs_cache.insert_full(oid, Arc::clone(&arc_full));
                Ok(Some((0, arc_full)))
            }
            _ => Err(ApfsError::CorruptBTree),
        }
    }

    /// Transparently reads bytes `[offset .. offset + out.len())` from a `UF_COMPRESSED` inode (`oid`).
    pub(crate) fn read_compressed_file_range(
        &mut self,
        oid: u64,
        ino: &FsInodeVal,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some((win_base, win_bytes)) =
            self.resolve_compressed_window(oid, offset, out.len())?
        {
            if win_bytes.is_empty() || offset < win_base {
                return Ok(0);
            }
            let rel = (offset - win_base) as usize;
            if rel >= win_bytes.len() {
                return Ok(0);
            }
            let first_take = (win_bytes.len() - rel).min(out.len());
            out[..first_take].copy_from_slice(&win_bytes[rel..rel + first_take]);
            if first_take < out.len() {
                if let Some(table) = self.decmpfs_cache.get_table(oid) {
                    let rem = self.read_lazy_chunked(
                        oid,
                        &table,
                        offset + first_take as u64,
                        &mut out[first_take..],
                    )?;
                    return Ok(first_take + rem);
                }
            }
            return Ok(first_take);
        }
        let sz = ino.dstream.map(|d| d.size).unwrap_or(0);
        self.read_dstream_range(ino.private_id, sz, offset, out)
    }
}
