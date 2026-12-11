//! Stage M38 (`v6.3.0`) — Apple TN1150 HFS+ `AttributesFile` (`CNID = 8`) Extended Attributes B-Tree
//! (`get_xattr` / `list_xattrs`) & `com.apple.decmpfs` (`cmpf` `0x636D7066`) Transparent Decompression
//! (Types `3` & `4` `zlib`, Types `7` & `8` `LZVN` + Demand-Paged `DecmpfsPageSource`).

use super::*;
use crate::btree::{get_node_record_slice, BtNodeDescriptor};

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
use crate::deflate_lzvn::{decompress_lzvn, decompress_zlib_or_raw_deflate};
use crate::unicode::{decode_hfs_utf16be_to_posix, utf8_component_to_hfs_utf16};
use core::cmp::Ordering;

pub const ATTR_RECORD_INLINE_DATA: u32 = 0x0000_0010;
pub const ATTR_RECORD_FORK_DATA: u32 = 0x0000_0020;
pub const UF_COMPRESSED: u32 = 0x0000_0020;
pub const DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";
pub const DECMPFS_MAGIC: u32 = 0x636D_7066; // "cmpf" LE
pub const DECMPFS_MAX_UNCOMPRESSED: usize = 32 * 1024 * 1024;
const DECMPFS_CHUNK_SIZE: usize = 65_536;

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
fn cmp_attr_key(key: &ParsedAttrKey<'_>, target_cnid: u32, target_name: &[u16], target_blk: u32) -> Ordering {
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

fn decode_decmpfs_chunk_zlib(chunk: &[u8], expected_max: usize) -> HfsResult<Vec<u8>> {
    if chunk.is_empty() {
        return Ok(Vec::new());
    }
    if chunk[0] == 0xFF {
        let take = (chunk.len() - 1).min(expected_max);
        return Ok(chunk[1..1 + take].to_vec());
    }
    decompress_zlib_or_raw_deflate(chunk, expected_max)
}

fn decode_decmpfs_chunk_lzvn(chunk: &[u8], expected_max: usize) -> HfsResult<Vec<u8>> {
    if chunk.is_empty() {
        return Ok(Vec::new());
    }
    if chunk[0] == 0xFF {
        let take = (chunk.len() - 1).min(expected_max);
        return Ok(chunk[1..1 + take].to_vec());
    }
    decompress_lzvn(chunk, expected_max)
}

impl HfsPlusVolume {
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
            let node = self.read_btree_node(CNID_ATTRIBUTES_FILE, &self.attributes_fork, hdr, cur_node)?;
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
                        Ordering::Equal => return self.decode_attr_record_value(cnid, val).map(Some),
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
                // `HFSPlusAttrData`: `recordType: u32, reserved[2]: u32, attrSize: u32, attrData[...]`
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
                // `HFSPlusAttrForkData`: `recordType: u32, reserved: u32, theFork: HFSPlusForkData (80B)`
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
            let node = self.read_btree_node(CNID_ATTRIBUTES_FILE, &self.attributes_fork, hdr, cur_node)?;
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
                    let lnode = self.read_btree_node(CNID_ATTRIBUTES_FILE, &self.attributes_fork, hdr, leaf_id)?;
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

    pub fn get_xattr(&self, path: &str, attr_name: &str, follow_leaf: bool) -> HfsResult<Option<Vec<u8>>> {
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

    /// Decompresses a `UF_COMPRESSED` `com.apple.decmpfs` file (Types `3`/`4` `zlib` & Types `7`/`8` `LZVN`)!
    pub fn decompress_decmpfs_file(&self, cnid: u32, rsrc_fork: &HfsForkData) -> HfsResult<Vec<u8>> {
        let xattr = self
            .get_xattr_by_cnid(cnid, DECMPFS_XATTR_NAME)?
            .ok_or(HfsError::NotFound)?;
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
                // Resource fork Type 4 (`zlib` 64 KiB chunks):
                // `rsrc[0..4]` = BE `data_offset`; at `data_offset + 4`: LE `num_chunks`,
                // followed by `num_chunks` entries of `(rel_off: u32 LE, comp_len: u32 LE)` relative to `data_offset + 4`!
                let rlen = (rsrc_fork.logical_size as usize).min(DECMPFS_MAX_UNCOMPRESSED);
                let mut rbuf = vec![0u8; rlen];
                self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)?;
                if rbuf.len() < 12 {
                    return Err(HfsError::CorruptBTree);
                }
                let data_off = u32::from_be_bytes(rbuf[0..4].try_into().unwrap()) as usize;
                let base = data_off.saturating_add(4);
                if base + 4 > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = u32::from_le_bytes(rbuf[base..base + 4].try_into().unwrap()) as usize;
                if base + 4 + nchunks * 8 > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let mut full = Vec::with_capacity(uncomp_sz);
                for i in 0..nchunks {
                    let eoff = base + 4 + i * 8;
                    let rel = u32::from_le_bytes(rbuf[eoff..eoff + 4].try_into().unwrap()) as usize;
                    let clen = u32::from_le_bytes(rbuf[eoff + 4..eoff + 8].try_into().unwrap()) as usize;
                    let cstart = base.saturating_add(rel);
                    if cstart.saturating_add(clen) > rbuf.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - full.len()).min(DECMPFS_CHUNK_SIZE);
                    let dec = decode_decmpfs_chunk_zlib(&rbuf[cstart..cstart + clen], want)?;
                    full.extend_from_slice(&dec);
                }
                full
            }
            8 => {
                // Resource fork Type 8 (`LZVN` 64 KiB chunks):
                // Direct table of `(num_chunks + 1)` LE `u32` offsets at byte 0 (`offsets[0] == (nchunks + 1) * 4`)!
                let rlen = (rsrc_fork.logical_size as usize).min(DECMPFS_MAX_UNCOMPRESSED);
                let mut rbuf = vec![0u8; rlen];
                self.read_fork_range_typed(cnid, FORK_TYPE_RSRC, rsrc_fork, 0, &mut rbuf)?;
                if rbuf.len() < 8 {
                    return Err(HfsError::CorruptBTree);
                }
                let first_off = u32::from_le_bytes(rbuf[0..4].try_into().unwrap()) as usize;
                if first_off < 8 || (first_off & 3) != 0 || first_off > rbuf.len() {
                    return Err(HfsError::CorruptBTree);
                }
                let nchunks = (first_off / 4) - 1;
                let mut full = Vec::with_capacity(uncomp_sz);
                for i in 0..nchunks {
                    let s_off = u32::from_le_bytes(rbuf[i * 4..i * 4 + 4].try_into().unwrap()) as usize;
                    let e_off = u32::from_le_bytes(rbuf[(i + 1) * 4..(i + 1) * 4 + 4].try_into().unwrap()) as usize;
                    if e_off < s_off || e_off > rbuf.len() {
                        return Err(HfsError::CorruptBTree);
                    }
                    let want = (uncomp_sz - full.len()).min(DECMPFS_CHUNK_SIZE);
                    let dec = decode_decmpfs_chunk_lzvn(&rbuf[s_off..e_off], want)?;
                    full.extend_from_slice(&dec);
                }
                full
            }
            _ => return Err(HfsError::CorruptBTree),
        };
        out.truncate(uncomp_sz);
        Ok(out)
    }

    /// Decompresses a `com.apple.decmpfs` file once and caches its immutable `Arc<[u8]>` in `DecmpfsLruCache`!
    pub fn decompress_decmpfs_cached(&self, cnid: u32, rsrc_fork: &HfsForkData) -> HfsResult<Arc<[u8]>> {
        if let Some(hit) = self.decmpfs_cache.lock().get(cnid) {
            return Ok(hit);
        }
        let raw = self.decompress_decmpfs_file(cnid, rsrc_fork)?;
        let arc_bytes: Arc<[u8]> = Arc::from(raw);
        self.decmpfs_cache.lock().insert(cnid, Arc::clone(&arc_bytes));
        Ok(arc_bytes)
    }

    /// Creates either a zero-copy `HfsPlusPageSource` or a transparently decompressed `DecmpfsPageSource`!
    pub fn make_node_page_source(self: &Arc<Self>, info: &HfsNodeInfo) -> HfsResult<Arc<dyn FilePageSource>> {
        match info.kind {
            HfsNodeKind::RegularFile {
                data_fork,
                resource_fork,
                is_decmpfs,
            } => {
                if is_decmpfs {
                    let bytes = self.decompress_decmpfs_cached(info.cnid, &resource_fork)?;
                    Ok(Arc::new(DecmpfsPageSource {
                        cache_id: self.volume_cache_ns | 0x4000_0000u64 | (info.cnid as u64),
                        bytes,
                    }))
                } else {
                    Ok(self.make_page_source(info.cnid, data_fork))
                }
            }
            HfsNodeKind::Directory { .. } => Err(HfsError::IsADirectory),
            HfsNodeKind::Symlink { .. } => Err(HfsError::NotFound),
        }
    }
}

/// Demand-paged `FilePageSource` serving transparently decompressed `com.apple.decmpfs` file data.
pub struct DecmpfsPageSource {
    cache_id: u64,
    bytes: Arc<[u8]>,
}

impl FilePageSource for DecmpfsPageSource {
    fn cache_id(&self) -> u64 {
        self.cache_id
    }

    fn file_len(&self) -> u64 {
        self.bytes.len() as u64
    }

    fn read_at(&self, file_offset: u64, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let off = file_offset as usize;
        if off >= self.bytes.len() || dst.is_empty() {
            return Ok(0);
        }
        let take = (self.bytes.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&self.bytes[off..off + take]);
        Ok(take)
    }
}
