//! Stage M38 (`v6.3.0`) & Wave 12 — Apple TN1150 HFS+ `AttributesFile` (`CNID = 8`) Extended
//! Attributes B-Tree (`get_xattr` / `list_xattrs`) & `com.apple.decmpfs` (`cmpf` `0x636D7066`)
//! Transparent Decompression (Types `3` & `4` `zlib`, Types `7` & `8` `LZVN`) with Hybrid Eager
//! (`<= 16 MiB` `DecmpfsLruCache`) and Lazy `64 KiB`-Chunk (`> 16 MiB` `DecmpfsChunkLruCache`) `DecmpfsPageSource`.

use super::*;
use crate::btree::{get_node_record_slice, BtNodeDescriptor};
pub use crate::cache::DecmpfsChunkLruCache;
use crate::consts::{DECMPFS_CHUNK_SIZE, DECMPFS_LAZY_THRESHOLD_BYTES};
use crate::deflate_lzvn::{
    decode_decmpfs_chunk_lzvn, decode_decmpfs_chunk_lzvn_into, decode_decmpfs_chunk_zlib,
    decode_decmpfs_chunk_zlib_into,
};
use crate::unicode::{decode_hfs_utf16be_to_posix, utf8_component_to_hfs_utf16};
use core::cmp::Ordering;

pub const ATTR_RECORD_INLINE_DATA: u32 = 0x0000_0010;
pub const ATTR_RECORD_FORK_DATA: u32 = 0x0000_0020;
pub const UF_COMPRESSED: u32 = 0x0000_0020;
pub const DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";
pub const DECMPFS_MAGIC: u32 = 0x636D_7066; // "cmpf" LE
pub const DECMPFS_MAX_UNCOMPRESSED: usize = crate::consts::DECMPFS_MAX_UNCOMPRESSED;

fn split_attr_kv(rec: &[u8], big_keys: bool) -> HfsResult<(&[u8], &[u8])> {
    let (k_sz, key_len) = if big_keys {
        if rec.len() < 2 {
            return Err(HfsError::CorruptBTree);
        }
        (2usize, u16::from_be_bytes([rec[0], rec[1]]) as usize)
    } else {
        if rec.is_empty() {
            return Err(HfsError::CorruptBTree);
        }
        (1usize, rec[0] as usize)
    };
    let key_end = k_sz + key_len;
    if key_end > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    let mut val_off = key_end;
    if (val_off & 1) != 0 {
        val_off += 1;
    }
    if val_off > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok((&rec[k_sz..key_end], &rec[val_off..]))
}

/// Parsed `HFSPlusAttrKey` (`pad: u16, fileID: u32, startBlock: u32, attrNameLen: u16, attrName: [u16]`).
struct ParsedAttrKey<'a> {
    file_id: u32,
    start_block: u32,
    name_be_bytes: &'a [u8],
}

fn parse_attr_key(key: &[u8]) -> HfsResult<ParsedAttrKey<'_>> {
    if key.len() < 12 {
        return Err(HfsError::CorruptBTree);
    }
    let file_id = u32::from_be_bytes(key[2..6].try_into().unwrap());
    let start_block = u32::from_be_bytes(key[6..10].try_into().unwrap());
    let char_cnt = u16::from_be_bytes([key[10], key[11]]) as usize;
    let byte_len = char_cnt * 2;
    if 12 + byte_len > key.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok(ParsedAttrKey {
        file_id,
        start_block,
        name_be_bytes: &key[12..12 + byte_len],
    })
}

/// Attributes B-Tree always compares `(file_id, attr_name_utf16_binary, start_block)`!
fn cmp_attr_key(
    key: &ParsedAttrKey<'_>,
    target_cnid: u32,
    target_name: &[u16],
    target_blk: u32,
) -> Ordering {
    match key.file_id.cmp(&target_cnid) {
        Ordering::Equal => {}
        ord => return ord,
    }
    let key_chars = key.name_be_bytes.len() / 2;
    let common = key_chars.min(target_name.len());
    for i in 0..common {
        let ku = u16::from_be_bytes([key.name_be_bytes[i * 2], key.name_be_bytes[i * 2 + 1]]);
        match ku.cmp(&target_name[i]) {
            Ordering::Equal => {}
            ord => return ord,
        }
    }
    match key_chars.cmp(&target_name.len()) {
        Ordering::Equal => key.start_block.cmp(&target_blk),
        ord => ord,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DecmpfsCodec {
    Zlib,
    Lzvn,
}

impl HfsPlusVolume {
    /// Returns `(cached_chunks, total_bytes, hits, misses)` of the `128 MiB` `DecmpfsChunkLruCache`.
    pub fn decmpfs_chunk_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_cache.lock().chunks.stats()
    }

    /// Looks up extended attribute `attr_name` for `cnid` inside `AttributesFile` B-Tree (`CNID = 8`).
    pub fn get_xattr_by_cnid(&self, cnid: u32, attr_name: &str) -> HfsResult<Option<Vec<u8>>> {
        let Some(ref hdr) = self.attributes_bt else {
            return Ok(None);
        };
        if hdr.leaf_records == 0 || hdr.tree_depth == 0 || hdr.root_node == 0 {
            return Ok(None);
        }
        let target_u16 = utf8_component_to_hfs_utf16(attr_name);
        let mut cur_node = hdr.root_node;

        for _ in 0..MAX_BTREE_DEPTH {
            let node =
                self.read_btree_node(CNID_ATTRIBUTES_FILE, &self.attributes_fork, hdr, cur_node)?;
            let desc = BtNodeDescriptor::parse_be(&node)?;
            let nrecs = desc.num_records as usize;
            if nrecs == 0 {
                return Ok(None);
            }

            if desc.kind == BT_INDEX_NODE {
                let mut chosen: Option<u32> = None;
                for idx in 0..nrecs {
                    let rec_slice = get_node_record_slice(&node, idx)?;
                    let (key, val) = split_attr_kv(rec_slice, hdr.uses_big_keys())?;
                    if val.len() < 4 {
                        return Err(HfsError::CorruptBTree);
                    }
                    let child = u32::from_be_bytes(val[0..4].try_into().unwrap());
                    let pk = parse_attr_key(key)?;
                    if cmp_attr_key(&pk, cnid, &target_u16, 0) != Ordering::Greater {
                        chosen = Some(child);
                    } else {
                        break;
                    }
                }
                match chosen {
                    Some(c) => cur_node = c,
                    None => return Ok(None),
                }
            } else if desc.kind == BT_LEAF_NODE {
                for idx in 0..nrecs {
                    let rec_slice = get_node_record_slice(&node, idx)?;
                    let (key, val) = split_attr_kv(rec_slice, hdr.uses_big_keys())?;
                    let pk = parse_attr_key(key)?;
                    match cmp_attr_key(&pk, cnid, &target_u16, 0) {
                        Ordering::Less => continue,
                        Ordering::Greater => return Ok(None),
                        Ordering::Equal => {
                            return self.decode_attr_record_value(cnid, val).map(Some)
                        }
                    }
                }
                if desc.flink == 0 {
                    return Ok(None);
                }
                cur_node = desc.flink;
            } else {
                return Err(HfsError::CorruptBTree);
            }
        }
        Err(HfsError::CorruptBTree)
    }

    fn decode_attr_record_value(&self, cnid: u32, val: &[u8]) -> HfsResult<Vec<u8>> {
        if val.len() < 4 {
            return Err(HfsError::CorruptBTree);
        }
        let rec_type = u32::from_be_bytes(val[0..4].try_into().unwrap());
        match rec_type {
            ATTR_RECORD_INLINE_DATA => {
                if val.len() < 16 {
                    return Err(HfsError::CorruptBTree);
                }
                let attr_sz = u32::from_be_bytes(val[12..16].try_into().unwrap()) as usize;
                if 16 + attr_sz > val.len() {
                    return Err(HfsError::CorruptBTree);
                }
                Ok(val[16..16 + attr_sz].to_vec())
            }
            ATTR_RECORD_FORK_DATA => {
                if val.len() < 88 {
                    return Err(HfsError::CorruptBTree);
                }
                let fork = HfsForkData::parse_be(&val[8..88])?;
                let sz = (fork.logical_size as usize).min(DECMPFS_MAX_UNCOMPRESSED);
                let mut out = vec![0u8; sz];
                if sz > 0 {
                    let _ = self.read_fork_range(cnid, &fork, 0, &mut out)?;
                }
                Ok(out)
            }
            _ => Err(HfsError::CorruptBTree),
        }
    }

    /// Lists all extended attribute names stored in `AttributesFile` B-Tree for `cnid`.
    pub fn list_xattrs_by_cnid(&self, cnid: u32) -> HfsResult<Vec<String>> {
        let Some(ref hdr) = self.attributes_bt else {
            return Ok(Vec::new());
        };
        if hdr.leaf_records == 0 || hdr.tree_depth == 0 || hdr.root_node == 0 {
            return Ok(Vec::new());
        }
        let mut cur_node = hdr.root_node;
        for _ in 0..MAX_BTREE_DEPTH {
            let node =
                self.read_btree_node(CNID_ATTRIBUTES_FILE, &self.attributes_fork, hdr, cur_node)?;
            let desc = BtNodeDescriptor::parse_be(&node)?;
            let nrecs = desc.num_records as usize;
            if nrecs == 0 {
                return Ok(Vec::new());
            }
            if desc.kind == BT_INDEX_NODE {
                let mut chosen: Option<u32> = None;
                for idx in 0..nrecs {
                    let rec_slice = get_node_record_slice(&node, idx)?;
                    let (key, val) = split_attr_kv(rec_slice, hdr.uses_big_keys())?;
                    let child = u32::from_be_bytes(val[0..4].try_into().unwrap());
                    let pk = parse_attr_key(key)?;
                    if idx == 0 || pk.file_id < cnid {
                        chosen = Some(child);
                    } else {
                        break;
                    }
                }
                match chosen {
                    Some(c) => cur_node = c,
                    None => return Ok(Vec::new()),
                }
            } else if desc.kind == BT_LEAF_NODE {
                let mut names = Vec::new();
                let mut leaf_id = cur_node;
                let mut visited = 0usize;
                while leaf_id != 0 && visited < (hdr.total_nodes as usize + 1) {
                    visited += 1;
                    let lnode = self.read_btree_node(
                        CNID_ATTRIBUTES_FILE,
                        &self.attributes_fork,
                        hdr,
                        leaf_id,
                    )?;
                    let ldesc = BtNodeDescriptor::parse_be(&lnode)?;
                    let ln = ldesc.num_records as usize;
                    for idx in 0..ln {
                        let rec_slice = get_node_record_slice(&lnode, idx)?;
                        let (key, _) = split_attr_kv(rec_slice, hdr.uses_big_keys())?;
                        let pk = parse_attr_key(key)?;
                        if pk.file_id < cnid {
                            continue;
                        }
                        if pk.file_id > cnid {
                            return Ok(names);
                        }
                        if pk.start_block == 0 {
                            names.push(decode_hfs_utf16be_to_posix(pk.name_be_bytes).1);
                        }
                    }
                    leaf_id = ldesc.flink;
                }
                return Ok(names);
            } else {
                return Err(HfsError::CorruptBTree);
            }
        }
        Ok(Vec::new())
    }

    pub fn get_xattr(
        &self,
        path: &str,
        attr_name: &str,
        follow_leaf: bool,
    ) -> HfsResult<Option<Vec<u8>>> {
        let (_, info) = self.lookup_path(path, follow_leaf)?;
        self.get_xattr_by_cnid(info.cnid, attr_name)
    }

    pub fn list_xattrs(&self, path: &str, follow_leaf: bool) -> HfsResult<Vec<String>> {
        let (_, info) = self.lookup_path(path, follow_leaf)?;
        self.list_xattrs_by_cnid(info.cnid)
    }

    /// Checks if `cnid` carries a valid `com.apple.decmpfs` (`cmpf`) header and returns `(comp_type, uncompressed_size)`.
    pub(crate) fn probe_decmpfs_header(&self, cnid: u32) -> Option<(u32, u64)> {
        let raw = self.get_xattr_by_cnid(cnid, DECMPFS_XATTR_NAME).ok()??;
        if raw.len() < 16 {
            return None;
        }
        let magic = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if magic != DECMPFS_MAGIC {
            return None;
        }
        let comp_type = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let uncomp_sz = u64::from_le_bytes(raw[8..16].try_into().unwrap());
        if matches!(comp_type, 3 | 4 | 7 | 8) && (uncomp_sz as usize) <= DECMPFS_MAX_UNCOMPRESSED {
            Some((comp_type, uncomp_sz))
        } else {
            None
        }
    }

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
                let data_off = u32::from_be_bytes(hdr4) as u64;
                let base = data_off.checked_add(4).ok_or(HfsError::CorruptBTree)?;
                if base.checked_add(4).map_or(true, |end| end > rlen) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut nbuf = [0u8; 4];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, base, &mut nbuf)?
                    != 4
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
                if tbl_off
                    .checked_add(tbl_len as u64)
                    .map_or(true, |end| end > rlen)
                {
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
                    let cend = cstart
                        .checked_add(clen as u64)
                        .ok_or(HfsError::CorruptBTree)?;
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
                    let e_off = u32::from_le_bytes(
                        tbl[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap(),
                    ) as u64;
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
        if xattr.len() < 16 {
            return Err(HfsError::CorruptBTree);
        }
        let magic = u32::from_le_bytes(xattr[0..4].try_into().unwrap());
        let comp_type = u32::from_le_bytes(xattr[4..8].try_into().unwrap());
        let uncomp_sz = u64::from_le_bytes(xattr[8..16].try_into().unwrap()) as usize;
        if magic != DECMPFS_MAGIC || uncomp_sz > DECMPFS_MAX_UNCOMPRESSED {
            return Err(HfsError::CorruptBTree);
        }
        if uncomp_sz == 0 {
            return Ok(Vec::new());
        }

        let mut out = match comp_type {
            3 => decode_decmpfs_chunk_zlib(&xattr[16..], uncomp_sz)?,
            7 => decode_decmpfs_chunk_lzvn(&xattr[16..], uncomp_sz)?,
            4 => {
                // Single bulk resource-fork read + zero-copy in-place chunk decode into `full`.
                let rlen = rsrc_fork.logical_size as usize;
                if rlen < 12 || rlen > DECMPFS_MAX_UNCOMPRESSED.saturating_mul(2) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)?
                    != rlen
                {
                    return Err(HfsError::CorruptBTree);
                }
                let data_off = u32::from_be_bytes(rbuf[0..4].try_into().unwrap()) as usize;
                let base = data_off.saturating_add(4);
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
                    pos += dec_len;
                }
                full.truncate(pos);
                full
            }
            8 => {
                // Single bulk resource-fork read + zero-copy in-place chunk decode into `full`.
                let rlen = rsrc_fork.logical_size as usize;
                if rlen < 8 || rlen > DECMPFS_MAX_UNCOMPRESSED.saturating_mul(2) {
                    return Err(HfsError::CorruptBTree);
                }
                let mut rbuf = vec![0u8; rlen];
                if self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)?
                    != rlen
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
                    let e_off = u32::from_le_bytes(
                        rbuf[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap(),
                    ) as usize;
                    if e_off < s_off || e_off > rbuf.len() {
                        return Err(HfsError::CorruptBTree);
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
            _ => return Err(HfsError::CorruptBTree),
        };
        out.truncate(uncomp_sz);
        Ok(out)
    }

    /// Decompresses a `UF_COMPRESSED` `com.apple.decmpfs` file (Types `3`/`4` `zlib` & Types `7`/`8` `LZVN`)!
    pub fn decompress_decmpfs_file(&self, cnid: u32, rsrc_fork: &HfsForkData) -> HfsResult<Vec<u8>> {
        let xattr = self
            .get_xattr_by_cnid(cnid, DECMPFS_XATTR_NAME)?
            .ok_or(HfsError::NotFound)?;
        self.decompress_decmpfs_with_xattr(cnid, &xattr, rsrc_fork)
    }

    /// Decompresses a `com.apple.decmpfs` file once and caches its immutable `Arc<[u8]>` in `DecmpfsLruCache`!
    pub fn decompress_decmpfs_cached(
        &self,
        cnid: u32,
        rsrc_fork: &HfsForkData,
    ) -> HfsResult<Arc<[u8]>> {
        if let Some(hit) = self.decmpfs_cache.lock().get(cnid) {
            return Ok(hit);
        }
        let raw = self.decompress_decmpfs_file(cnid, rsrc_fork)?;
        let arc_bytes: Arc<[u8]> = Arc::from(raw);
        self.decmpfs_cache
            .lock()
            .insert(cnid, Arc::clone(&arc_bytes));
        Ok(arc_bytes)
    }

    /// Creates either a zero-copy `HfsPlusPageSource` or a transparently decompressed `DecmpfsPageSource`:
    /// - `uncomp_sz <= DECMPFS_LAZY_THRESHOLD_BYTES` (`<= 16 MiB`): eager 1-shot `DecmpfsLruCache` (`768 MiB`)
    ///   for lock-free `memcpy` across `amfi` SHA-256 verification and `dyld` page-ins.
    /// - `uncomp_sz > DECMPFS_LAZY_THRESHOLD_BYTES` (`> 16 MiB`, e.g. `Safari` / `WebKit` / `JSC` / `WebCore`):
    ///   lazy `64 KiB`-chunk `LazyResourceFork` backed by `128 MiB` `DecmpfsChunkLruCache`.
    pub fn make_node_page_source(
        self: &Arc<Self>,
        info: &HfsNodeInfo,
    ) -> HfsResult<Arc<dyn FilePageSource>> {
        self.make_node_page_source_with_threshold(info, DECMPFS_LAZY_THRESHOLD_BYTES)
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
                if let Some(bytes) = self.decmpfs_cache.lock().get(info.cnid) {
                    return Ok(Arc::new(DecmpfsPageSource {
                        cache_id,
                        backing: DecmpfsBacking::Eager(bytes),
                    }));
                }

                let xattr = self
                    .get_xattr_by_cnid(info.cnid, DECMPFS_XATTR_NAME)?
                    .ok_or(HfsError::NotFound)?;
                if xattr.len() < 16 {
                    return Err(HfsError::CorruptBTree);
                }
                let magic = u32::from_le_bytes(xattr[0..4].try_into().unwrap());
                let comp_type = u32::from_le_bytes(xattr[4..8].try_into().unwrap());
                let uncomp_sz_u64 = u64::from_le_bytes(xattr[8..16].try_into().unwrap());
                let uncomp_sz = uncomp_sz_u64 as usize;
                if magic != DECMPFS_MAGIC || uncomp_sz > DECMPFS_MAX_UNCOMPRESSED {
                    return Err(HfsError::CorruptBTree);
                }
                if uncomp_sz == 0 {
                    let empty: Arc<[u8]> = Arc::from(&[][..]);
                    return Ok(Arc::new(DecmpfsPageSource {
                        cache_id,
                        backing: DecmpfsBacking::Eager(empty),
                    }));
                }

                match comp_type {
                    3 | 7 => {
                        let raw = self.decompress_decmpfs_with_xattr(
                            info.cnid,
                            &xattr,
                            &resource_fork,
                        )?;
                        let arc_bytes: Arc<[u8]> = Arc::from(raw);
                        self.decmpfs_cache
                            .lock()
                            .insert(info.cnid, Arc::clone(&arc_bytes));
                        Ok(Arc::new(DecmpfsPageSource {
                            cache_id,
                            backing: DecmpfsBacking::Eager(arc_bytes),
                        }))
                    }
                    4 | 8 if uncomp_sz_u64 <= lazy_threshold_bytes => {
                        let raw = self.decompress_decmpfs_with_xattr(
                            info.cnid,
                            &xattr,
                            &resource_fork,
                        )?;
                        let arc_bytes: Arc<[u8]> = Arc::from(raw);
                        self.decmpfs_cache
                            .lock()
                            .insert(info.cnid, Arc::clone(&arc_bytes));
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
/// (either eager `<= 16 MiB` `Arc<[u8]>` or lazy `64 KiB`-chunk `> 16 MiB` Type 4/8 resource-fork decompression).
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
            DecmpfsBacking::LazyResourceFork {
                uncompressed_size, ..
            } => *uncompressed_size as u64,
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

                if let Some(full) = vol.decmpfs_cache.lock().get(*cnid) {
                    if off >= full.len() {
                        return Ok(0);
                    }
                    let take = (full.len() - off).min(total_take);
                    dst[..take].copy_from_slice(&full[off..off + take]);
                    return Ok(take);
                }

                let mut written = 0usize;
                let mut comp_buf: Vec<u8> = Vec::new();
                let mut decomp_buf: Vec<u8> = Vec::new();

                while written < total_take {
                    let cur_off = off + written;
                    let chunk_idx = cur_off / DECMPFS_CHUNK_SIZE;
                    let in_chunk_off = cur_off % DECMPFS_CHUNK_SIZE;
                    if chunk_idx >= chunks.len() {
                        return Err(KernReturn::Failure);
                    }
                    let chunk_base = chunk_idx * DECMPFS_CHUNK_SIZE;
                    let expected_chunk_len =
                        (*uncompressed_size - chunk_base).min(DECMPFS_CHUNK_SIZE);
                    if in_chunk_off >= expected_chunk_len {
                        break;
                    }
                    let copy_len =
                        (expected_chunk_len - in_chunk_off).min(total_take - written);

                    let cached = vol
                        .decmpfs_cache
                        .lock()
                        .chunks
                        .get((*cnid, chunk_idx as u32));

                    let chunk_arc = match cached {
                        Some(hit) => hit,
                        None => {
                            let (comp_off, comp_len_u32) = chunks[chunk_idx];
                            let comp_len = comp_len_u32 as usize;
                            if comp_buf.len() < comp_len {
                                comp_buf.resize(comp_len, 0);
                            }
                            let got = vol
                                .read_fork_range_typed(
                                    *cnid,
                                    FORK_TYPE_RSRC,
                                    rsrc_fork,
                                    comp_off,
                                    &mut comp_buf[..comp_len],
                                )
                                .map_err(|_| KernReturn::Failure)?;
                            if got != comp_len {
                                return Err(KernReturn::Failure);
                            }
                            if decomp_buf.len() < expected_chunk_len {
                                decomp_buf.resize(expected_chunk_len, 0);
                            }
                            let dec_len = match codec {
                                DecmpfsCodec::Zlib => decode_decmpfs_chunk_zlib_into(
                                    &comp_buf[..comp_len],
                                    &mut decomp_buf[..expected_chunk_len],
                                ),
                                DecmpfsCodec::Lzvn => decode_decmpfs_chunk_lzvn_into(
                                    &comp_buf[..comp_len],
                                    &mut decomp_buf[..expected_chunk_len],
                                ),
                            }
                            .map_err(|_| KernReturn::Failure)?;
                            if dec_len != expected_chunk_len {
                                return Err(KernReturn::Failure);
                            }
                            let arc: Arc<[u8]> = Arc::from(&decomp_buf[..dec_len]);
                            vol.decmpfs_cache
                                .lock()
                                .chunks
                                .insert((*cnid, chunk_idx as u32), Arc::clone(&arc));
                            arc
                        }
                    };

                    if in_chunk_off + copy_len > chunk_arc.len() {
                        return Err(KernReturn::Failure);
                    }
                    dst[written..written + copy_len]
                        .copy_from_slice(&chunk_arc[in_chunk_off..in_chunk_off + copy_len]);
                    written += copy_len;
                }

                Ok(written)
            }
        }
    }
}
