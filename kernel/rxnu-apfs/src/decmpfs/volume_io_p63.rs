#![forbid(unsafe_code)]

//! `NativeApfsVolume` Lazy `64 KiB`-Chunk Decompression & Zero-Copy Decompressed Window Reads
//! (extracted from `decmpfs/volume_io.rs`).

use alloc::sync::Arc;
use alloc::vec;

use crate::consts::{
    APFS_DECMPFS_XATTR_NAME, APFS_RSRC_FORK_XATTR_NAME, DECMPFS_CHUNK_SIZE,
    DECMPFS_EAGER_FILE_MAX_BYTES,
};
use crate::decmpfs::{
    decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib_into, parse_decmpfs_header,
    DecmpfsChunkTable, DecmpfsCodec, DecmpfsHeader,
};
use crate::native_fs_records::FsInodeVal;
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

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
            if matches!(hdr.comp_type, 4 | 8)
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
            4 | 8 if hdr.uncompressed_size > eager_cap(hdr.uncompressed_size) => {
                self.load_rsrc_table_window(oid, hdr, offset)
            }
            1 | 3 | 4 | 7 | 8 | 9 => {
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
