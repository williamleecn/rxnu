#![forbid(unsafe_code)]

//! Stage M38 (`v6.3.0`), Wave 12 & Wave 15 — Apple TN1150 HFS+ `AttributesFile` (`CNID = 8`)
//! Extended Attributes B-Tree (`get_xattr` / `list_xattrs`) & `com.apple.decmpfs` (`cmpf` `0x636D7066`)
//! Transparent Decompression (Types `3` & `4` `zlib`, Types `7` & `8` `LZVN`) with `256 KiB`-Threshold
//! Hybrid Eager (`DecmpfsLruCache`), Cached Resource-Fork Chunk Tables (`decmpfs_rsrc_tables`), and
//! Lazy `64 KiB`-Chunk (`512 MiB` `DecmpfsChunkLruCache` + `DecmpfsScratchPool`) `DecmpfsPageSource`.


mod decompress;
pub use self::decompress::DecmpfsPageSource;

use super::*;
use crate::btree::{get_node_record_slice, BtNodeDescriptor};
pub use crate::cache::{DecmpfsChunkLruCache, DecmpfsScratchPool};
use crate::consts::DECMPFS_RSRC_TABLE_CACHE_MAX_ENTRIES;
use crate::unicode::{decode_hfs_utf16be_to_posix, utf8_component_to_hfs_utf16};
use core::cmp::Ordering;
use core::sync::atomic::Ordering as AtomicOrdering;

pub const ATTR_RECORD_INLINE_DATA: u32 = 0x0000_0010;
pub const ATTR_RECORD_FORK_DATA: u32 = 0x0000_0020;
pub const UF_COMPRESSED: u32 = 0x0000_0020;
pub const DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";
pub const DECMPFS_MAGIC: u32 = 0x636D_7066; // "cmpf" LE
pub const DECMPFS_MAX_UNCOMPRESSED: usize = crate::consts::DECMPFS_MAX_UNCOMPRESSED;

struct ScratchGuard<'a> {
    vol: &'a HfsPlusVolume,
    comp: Vec<u8>,
    decomp: Vec<u8>,
}

impl<'a> ScratchGuard<'a> {
    #[inline]
    fn acquire(vol: &'a HfsPlusVolume) -> Self {
        let (comp, decomp) = vol.decmpfs_scratch.lock().take();
        Self { vol, comp, decomp }
    }
}

impl Drop for ScratchGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        let comp = core::mem::take(&mut self.comp);
        let decomp = core::mem::take(&mut self.decomp);
        self.vol.decmpfs_scratch.lock().put(comp, decomp);
    }
}

#[inline]
fn parse_decmpfs_xattr_hdr(xattr: &[u8]) -> HfsResult<(u32, u64)> {
    if xattr.len() < 16 {
        return Err(HfsError::CorruptBTree);
    }
    let magic = u32::from_le_bytes(xattr[0..4].try_into().unwrap());
    let comp_type = u32::from_le_bytes(xattr[4..8].try_into().unwrap());
    let uncomp_sz = u64::from_le_bytes(xattr[8..16].try_into().unwrap());
    if magic != DECMPFS_MAGIC || (uncomp_sz as usize) > DECMPFS_MAX_UNCOMPRESSED {
        return Err(HfsError::CorruptBTree);
    }
    Ok((comp_type, uncomp_sz))
}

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
    let val_off = key_end + (key_end & 1);
    if key_end > rec.len() || val_off > rec.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok((&rec[k_sz..key_end], &rec[val_off..]))
}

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
    let byte_len = (u16::from_be_bytes([key[10], key[11]]) as usize) * 2;
    if 12 + byte_len > key.len() {
        return Err(HfsError::CorruptBTree);
    }
    Ok(ParsedAttrKey {
        file_id,
        start_block,
        name_be_bytes: &key[12..12 + byte_len],
    })
}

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
    for (i, &tu) in target_name.iter().enumerate().take(key_chars) {
        let ku = u16::from_be_bytes([key.name_be_bytes[i * 2], key.name_be_bytes[i * 2 + 1]]);
        if ku != tu {
            return ku.cmp(&tu);
        }
    }
    key_chars.cmp(&target_name.len()).then_with(|| key.start_block.cmp(&target_blk))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecmpfsCodec {
    Zlib,
    Lzvn,
}

impl HfsPlusVolume {
    /// Returns `(cached_chunks, total_bytes, hits, misses)` of the volume's `512 MiB` `DecmpfsChunkLruCache`.
    pub fn decmpfs_chunk_cache_stats(&self) -> (usize, usize, u64, u64) {
        self.decmpfs_chunk_cache.lock().stats()
    }

    #[inline]
    fn cache_eager_decmpfs(&self, cnid: u32, bytes: Arc<[u8]>) {
        let mut cache = self.decmpfs_cache.lock();
        if cache.insert(cnid, bytes) {
            self.decmpfs_has_eager.store(true, AtomicOrdering::Release);
        }
    }

    #[inline]
    fn cache_rsrc_chunk_table(
        &self,
        cnid: u32,
        codec: DecmpfsCodec,
        uncomp_sz: usize,
        chunks: Arc<[(u64, u32)]>,
    ) {
        let mut tables = self.decmpfs_rsrc_tables.lock();
        if !tables.contains_key(&cnid) && tables.len() >= DECMPFS_RSRC_TABLE_CACHE_MAX_ENTRIES {
            if let Some(&evict_cnid) = tables.keys().next() {
                tables.remove(&evict_cnid);
            }
        }
        tables.insert(cnid, (codec, uncomp_sz, chunks));
    }

    /// Looks up extended attribute `attr_name` for `cnid` inside `AttributesFile` B-Tree (`CNID = 8`).
    pub fn get_xattr_by_cnid(&self, cnid: u32, attr_name: &str) -> HfsResult<Option<Vec<u8>>> {
        let Some(ref hdr) = self.attributes_bt else { return Ok(None) };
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
                let Some(c) = chosen else { return Ok(None) };
                cur_node = c;
            } else if desc.kind == BT_LEAF_NODE {
                let mut leaf_id = cur_node;
                let mut seen = alloc::collections::BTreeSet::new();
                while leaf_id != 0 {
                    if !seen.insert(leaf_id) || seen.len() > (hdr.total_nodes as usize + 1) {
                        return Err(HfsError::CorruptBTree);
                    }
                    let lnode = self.read_btree_node(
                        CNID_ATTRIBUTES_FILE,
                        &self.attributes_fork,
                        hdr,
                        leaf_id,
                    )?;
                    let ldesc = BtNodeDescriptor::parse_be(&lnode)?;
                    if ldesc.kind != BT_LEAF_NODE {
                        return Err(HfsError::CorruptBTree);
                    }
                    for idx in 0..(ldesc.num_records as usize) {
                        let rec_slice = get_node_record_slice(&lnode, idx)?;
                        let (key, val) = split_attr_kv(rec_slice, hdr.uses_big_keys())?;
                        let pk = parse_attr_key(key)?;
                        match cmp_attr_key(&pk, cnid, &target_u16, 0) {
                            Ordering::Less => continue,
                            Ordering::Greater => return Ok(None),
                            Ordering::Equal => {
                                return self.decode_attr_record_value(cnid, val).map(Some);
                            }
                        }
                    }
                    leaf_id = ldesc.flink;
                }
                return Ok(None);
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
        match u32::from_be_bytes(val[0..4].try_into().unwrap()) {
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
        let Some(ref hdr) = self.attributes_bt else { return Ok(Vec::new()) };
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
                    if val.len() < 4 {
                        return Err(HfsError::CorruptBTree);
                    }
                    let child = u32::from_be_bytes(val[0..4].try_into().unwrap());
                    let pk = parse_attr_key(key)?;
                    if idx == 0 || pk.file_id < cnid {
                        chosen = Some(child);
                    } else {
                        break;
                    }
                }
                let Some(c) = chosen else { return Ok(Vec::new()) };
                cur_node = c;
            } else if desc.kind == BT_LEAF_NODE {
                let mut names = Vec::new();
                let mut leaf_id = cur_node;
                let mut seen = alloc::collections::BTreeSet::new();
                while leaf_id != 0 {
                    if !seen.insert(leaf_id) || seen.len() > (hdr.total_nodes as usize + 1) {
                        return Err(HfsError::CorruptBTree);
                    }
                    let lnode = self.read_btree_node(
                        CNID_ATTRIBUTES_FILE,
                        &self.attributes_fork,
                        hdr,
                        leaf_id,
                    )?;
                    let ldesc = BtNodeDescriptor::parse_be(&lnode)?;
                    if ldesc.kind != BT_LEAF_NODE {
                        return Err(HfsError::CorruptBTree);
                    }
                    for idx in 0..(ldesc.num_records as usize) {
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
        let (comp_type, uncomp_sz) = parse_decmpfs_xattr_hdr(&raw).ok()?;
        matches!(comp_type, 3 | 4 | 7 | 8).then_some((comp_type, uncomp_sz))
    }
}
