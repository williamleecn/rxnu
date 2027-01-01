#![forbid(unsafe_code)]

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

pub mod lzfse;
mod volume_io;
pub use lzfse::{
    decode_decmpfs_chunk_lzfse_into, decode_decmpfs_lzfse_inline, decompress_lzfse_into,
    DECMPFS_TYPE_LZFSE_INLINE, DECMPFS_TYPE_LZFSE_RSRC,
};
pub use volume_io::{decode_prepared_window, DecodedCompressedWindow, PreparedCompressedWindow};

use alloc::collections::BTreeMap;
use alloc::sync::Arc;

use crate::consts::{
    DECMPFS_CHUNK_CACHE_MAX_BYTES, DECMPFS_FULL_CACHE_MAX_BYTES, DECMPFS_HEADER_CACHE_CAPACITY,
    DECMPFS_MAGIC, DECMPFS_MAX_UNCOMPRESSED, DECMPFS_TABLE_CACHE_CAPACITY,
};
use crate::native_fs_records::FsXattrPayload;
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
pub enum DecmpfsCodec {
    Zlib,
    Lzvn,
    Lzfse,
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

impl FsXattrPayload {
    #[inline]
    pub fn byte_len(&self) -> u64 {
        match self {
            FsXattrPayload::Inline(v) => v.len() as u64,
            FsXattrPayload::Dstream { dstream, .. } => dstream.size,
        }
    }
}
