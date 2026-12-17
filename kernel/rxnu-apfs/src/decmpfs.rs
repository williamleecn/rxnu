//! Apple APFS `com.apple.decmpfs` (`cmpf` `0x636D7066`) Transparent Decompression Engine.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.
//!
//! Supports all non-LZFSE Apple `decmpfs` compression types found across macOS APFS system volumes:
//! - Type `1`: raw uncompressed inline in `com.apple.decmpfs`
//! - Type `3`: RFC 1950/1951 `zlib`/DEFLATE inline in `com.apple.decmpfs` (`0xFF` raw escape)
//! - Type `4`: `64 KiB`-chunked `zlib` in `com.apple.ResourceFork` (Apple rsrc header + `(rel, clen)` table)
//! - Type `7`: Apple `LZVN` inline in `com.apple.decmpfs` (`0xFF` / `0x06` raw escapes)
//! - Type `8`: `64 KiB`-chunked Apple `LZVN` in `com.apple.ResourceFork` (LE `[u32; nchunks + 1]` offset table)
//! - Type `9`: inline `0xCC` / `0xFF` uncompressed (or LZVN fallback) in `com.apple.decmpfs`
//!
//! Uses hybrid caching matching `rxnu-hfsplus`:
//! - Files `<= DECMPFS_EAGER_FILE_MAX_BYTES` (`4 MiB`) or inline types decompress in 1 batched read
//!   into a byte-budgeted true-LRU `full_files` cache (`64 MiB`).
//! - Larger Type `4` / `8` files (e.g. `947 MiB` `dyld_shared_cache_x86_64`) parse ONLY the compact
//!   chunk-offset table once and stream-decompress individual `64 KiB` chunks on demand through a
//!   byte-budgeted true-LRU `chunks` cache (`64 MiB`) — zero full-file allocation!

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use crate::consts::*;
use crate::hash::rd_u32;
use crate::native_fs_records::{FsInodeVal, FsXattrPayload};
use crate::native_volume::NativeApfsVolume;
use crate::ApfsError;

pub use crate::decmpfs_codecs::{
    decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib_into, decode_decmpfs_type9_inline,
    decompress_lzvn_into, decompress_zlib_or_raw_deflate_into,
};

// ---------------------------------------------------------------------------
// Header Parsing, Chunk Tables & True-LRU Decompression Caches
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecmpfsHeader {
    pub comp_type: u32,
    pub uncompressed_size: u64,
}

pub fn parse_decmpfs_header(xattr: &[u8]) -> Result<DecmpfsHeader, ApfsError> {
    if xattr.len() < 16 {
        return Err(ApfsError::CorruptBTree);
    }
    let magic = u32::from_le_bytes([xattr[0], xattr[1], xattr[2], xattr[3]]);
    if magic != DECMPFS_MAGIC {
        return Err(ApfsError::CorruptBTree);
    }
    let comp_type = u32::from_le_bytes([xattr[4], xattr[5], xattr[6], xattr[7]]);
    let uncompressed_size = u64::from_le_bytes([
        xattr[8], xattr[9], xattr[10], xattr[11], xattr[12], xattr[13], xattr[14], xattr[15],
    ]);
    if uncompressed_size > DECMPFS_MAX_UNCOMPRESSED {
        return Err(ApfsError::InvalidImageSize);
    }
    Ok(DecmpfsHeader {
        comp_type,
        uncompressed_size,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecmpfsCodec {
    Zlib,
    Lzvn,
}

#[derive(Debug, Clone)]
pub(crate) struct DecmpfsChunkTable {
    pub(crate) codec: DecmpfsCodec,
    pub(crate) rsrc: FsXattrPayload,
    pub(crate) uncompressed_size: u64,
    pub(crate) spans: Arc<[(u64, u32)]>,
}

/// Byte-budgeted `O(log N)` true-LRU cache storing full small compressed files (`<= 4 MiB`),
/// individual `64 KiB` decompressed chunks for huge compressed files, and parsed chunk offset tables.
pub(crate) struct ApfsDecmpfsCache {
    full_files: BTreeMap<u64, (u64, Arc<[u8]>)>,
    full_lru: BTreeMap<u64, u64>,
    full_bytes: usize,
    full_max_bytes: usize,
    full_hits: u64,
    full_misses: u64,

    chunks: BTreeMap<(u64, u32), (u64, Arc<[u8]>)>,
    chunk_lru: BTreeMap<u64, (u64, u32)>,
    chunk_bytes: usize,
    chunk_max_bytes: usize,
    chunk_hits: u64,
    chunk_misses: u64,

    tables: BTreeMap<u64, (u64, Arc<DecmpfsChunkTable>)>,
    table_lru: BTreeMap<u64, u64>,
    table_max_entries: usize,

    headers: BTreeMap<u64, DecmpfsHeader>,
    next_stamp: u64,
}

impl ApfsDecmpfsCache {
    pub(crate) fn new() -> Self {
        Self {
            full_files: BTreeMap::new(),
            full_lru: BTreeMap::new(),
            full_bytes: 0,
            full_max_bytes: DECMPFS_FULL_CACHE_MAX_BYTES,
            full_hits: 0,
            full_misses: 0,
            chunks: BTreeMap::new(),
            chunk_lru: BTreeMap::new(),
            chunk_bytes: 0,
            chunk_max_bytes: DECMPFS_CHUNK_CACHE_MAX_BYTES,
            chunk_hits: 0,
            chunk_misses: 0,
            tables: BTreeMap::new(),
            table_lru: BTreeMap::new(),
            table_max_entries: DECMPFS_TABLE_CACHE_CAPACITY,
            headers: BTreeMap::new(),
            next_stamp: 0,
        }
    }

    pub(crate) fn clear(&mut self) {
        self.full_files.clear();
        self.full_lru.clear();
        self.full_bytes = 0;
        self.chunks.clear();
        self.chunk_lru.clear();
        self.chunk_bytes = 0;
        self.tables.clear();
        self.table_lru.clear();
        self.headers.clear();
    }

    #[inline]
    pub(crate) fn get_header(&self, oid: u64) -> Option<DecmpfsHeader> {
        self.headers.get(&oid).copied()
    }

    pub(crate) fn insert_header(&mut self, oid: u64, hdr: DecmpfsHeader) {
        if self.headers.len() >= DECMPFS_HEADER_CACHE_CAPACITY && !self.headers.contains_key(&oid) {
            if let Some(&first) = self.headers.keys().next() {
                self.headers.remove(&first);
            }
        }
        self.headers.insert(oid, hdr);
    }

    pub(crate) fn full_stats(&self) -> (usize, usize, u64, u64) {
        (
            self.full_files.len(),
            self.full_bytes,
            self.full_hits,
            self.full_misses,
        )
    }

    pub(crate) fn chunk_stats(&self) -> (usize, usize, u64, u64) {
        (
            self.chunks.len(),
            self.chunk_bytes,
            self.chunk_hits,
            self.chunk_misses,
        )
    }

    #[inline]
    fn alloc_stamp(&mut self) -> u64 {
        self.next_stamp = self.next_stamp.wrapping_add(1);
        self.next_stamp
    }

    pub(crate) fn get_full(&mut self, oid: u64) -> Option<Arc<[u8]>> {
        if let Some(&(old_stamp, _)) = self.full_files.get(&oid) {
            let fresh = self.alloc_stamp();
            self.full_lru.remove(&old_stamp);
            self.full_lru.insert(fresh, oid);
            if let Some((st, data)) = self.full_files.get_mut(&oid) {
                *st = fresh;
                self.full_hits += 1;
                return Some(Arc::clone(data));
            }
        }
        None
    }

    pub(crate) fn record_full_miss(&mut self) {
        self.full_misses += 1;
    }

    pub(crate) fn insert_full(&mut self, oid: u64, data: Arc<[u8]>) {
        let len = data.len();
        if len > self.full_max_bytes {
            return;
        }
        if let Some((old_stamp, old_data)) = self.full_files.remove(&oid) {
            self.full_lru.remove(&old_stamp);
            self.full_bytes = self.full_bytes.saturating_sub(old_data.len());
        }
        while self.full_bytes.saturating_add(len) > self.full_max_bytes {
            let Some((&oldest_st, &oldest_oid)) = self.full_lru.iter().next() else {
                break;
            };
            self.full_lru.remove(&oldest_st);
            if let Some((_, evicted)) = self.full_files.remove(&oldest_oid) {
                self.full_bytes = self.full_bytes.saturating_sub(evicted.len());
            }
        }
        let fresh = self.alloc_stamp();
        self.full_lru.insert(fresh, oid);
        self.full_files.insert(oid, (fresh, data));
        self.full_bytes = self.full_bytes.saturating_add(len);
    }

    pub(crate) fn get_chunk(&mut self, oid: u64, chunk_idx: u32) -> Option<Arc<[u8]>> {
        let key = (oid, chunk_idx);
        if let Some(&(old_stamp, _)) = self.chunks.get(&key) {
            let fresh = self.alloc_stamp();
            self.chunk_lru.remove(&old_stamp);
            self.chunk_lru.insert(fresh, key);
            if let Some((st, data)) = self.chunks.get_mut(&key) {
                *st = fresh;
                self.chunk_hits += 1;
                return Some(Arc::clone(data));
            }
        }
        self.chunk_misses += 1;
        None
    }

    pub(crate) fn insert_chunk(&mut self, oid: u64, chunk_idx: u32, data: Arc<[u8]>) {
        let len = data.len();
        if len > self.chunk_max_bytes {
            return;
        }
        let key = (oid, chunk_idx);
        if let Some((old_stamp, old_data)) = self.chunks.remove(&key) {
            self.chunk_lru.remove(&old_stamp);
            self.chunk_bytes = self.chunk_bytes.saturating_sub(old_data.len());
        }
        while self.chunk_bytes.saturating_add(len) > self.chunk_max_bytes {
            let Some((&oldest_st, &oldest_key)) = self.chunk_lru.iter().next() else {
                break;
            };
            self.chunk_lru.remove(&oldest_st);
            if let Some((_, evicted)) = self.chunks.remove(&oldest_key) {
                self.chunk_bytes = self.chunk_bytes.saturating_sub(evicted.len());
            }
        }
        let fresh = self.alloc_stamp();
        self.chunk_lru.insert(fresh, key);
        self.chunks.insert(key, (fresh, data));
        self.chunk_bytes = self.chunk_bytes.saturating_add(len);
    }

    pub(crate) fn get_table(&mut self, oid: u64) -> Option<Arc<DecmpfsChunkTable>> {
        if let Some(&(old_stamp, _)) = self.tables.get(&oid) {
            let fresh = self.alloc_stamp();
            self.table_lru.remove(&old_stamp);
            self.table_lru.insert(fresh, oid);
            if let Some((st, tbl)) = self.tables.get_mut(&oid) {
                *st = fresh;
                return Some(Arc::clone(tbl));
            }
        }
        None
    }

    pub(crate) fn insert_table(&mut self, oid: u64, tbl: Arc<DecmpfsChunkTable>) {
        if let Some((old_stamp, _)) = self.tables.remove(&oid) {
            self.table_lru.remove(&old_stamp);
        }
        while self.tables.len() >= self.table_max_entries {
            let Some((&oldest_st, &oldest_oid)) = self.table_lru.iter().next() else {
                break;
            };
            self.table_lru.remove(&oldest_st);
            self.tables.remove(&oldest_oid);
        }
        let fresh = self.alloc_stamp();
        self.table_lru.insert(fresh, oid);
        self.tables.insert(oid, (fresh, tbl));
    }
}

// ---------------------------------------------------------------------------
// `NativeApfsVolume` Transparent `decmpfs` Methods
// ---------------------------------------------------------------------------

impl FsXattrPayload {
    #[inline]
    pub fn byte_len(&self) -> u64 {
        match self {
            FsXattrPayload::Inline(v) => v.len() as u64,
            FsXattrPayload::Dstream { dstream, .. } => dstream.size,
        }
    }
}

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
            8 => {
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
                    codec: DecmpfsCodec::Lzvn,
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
            4 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 12 || rlen > (DECMPFS_EAGER_FILE_MAX_BYTES as usize).saturating_mul(2).max(8 * 1024 * 1024) {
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
            8 => {
                let rsrc_xa = self.lookup_xattr_raw_by_oid(oid, APFS_RSRC_FORK_XATTR_NAME)?;
                let rlen = rsrc_xa.payload.byte_len() as usize;
                if rlen < 8 || rlen > (DECMPFS_EAGER_FILE_MAX_BYTES as usize).saturating_mul(2).max(8 * 1024 * 1024) {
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
                    let dec_len = decode_decmpfs_chunk_lzvn_into(
                        &rbuf[s_off..e_off],
                        &mut full[pos..pos + want],
                    )?;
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
            if matches!(hdr.comp_type, 4 | 8) && hdr.uncompressed_size > eager_cap(hdr.uncompressed_size)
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
        if let Some((win_base, win_bytes)) = self.resolve_compressed_window(oid, offset, out.len())? {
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
