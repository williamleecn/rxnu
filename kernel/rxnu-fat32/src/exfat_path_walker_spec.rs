#![forbid(unsafe_code)]

//! ExFAT multi-level hierarchical path lookup, `NameHash`-accelerated directory-stream
//! walker, and file byte-range reader supporting both contiguous (`NoFatChain = 1`)
//! and FAT-chained (`NoFatChain = 0`) clusters.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::exfat_appledouble_darwin25::{
    compute_exfat_name_hash_utf16le, EXFAT_DIR_ENTRY_SIZE, EXFAT_ENTRY_FILE,
    EXFAT_ENTRY_FILE_NAME, EXFAT_ENTRY_STREAM_EXT, EXFAT_FLAG_ALLOC_POSSIBLE,
    EXFAT_FLAG_NO_FAT_CHAIN,
};
use crate::exfat_fileset_stream_spec::{
    EXFAT_FIRST_DATA_CLUSTER, EXFAT_MAX_NAME_UNITS, EXFAT_NAME_CHARS_PER_ENTRY,
};

pub const EXFAT_FILE_ATTR_DIRECTORY: u16 = 0x0010;
pub const EXFAT_WALK_EOC_MIN: u32 = 0xFFFF_FFF8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExFatWalkError {
    NotFound,
    NotADirectory,
    IsADirectory,
    InvalidPath,
    CorruptDirEntry,
    CorruptFatChain,
    ClusterOutOfBounds,
    CycleDetected,
}

/// Abstract read-only ExFAT cluster/FAT backing store for the path walker.
pub trait ExFatClusterReader {
    fn cluster_size_bytes(&self) -> usize;
    fn root_cluster(&self) -> u32;
    fn read_cluster(&self, cluster: u32) -> Result<Vec<u8>, ExFatWalkError>;
    fn next_fat_cluster(&self, cluster: u32) -> Result<u32, ExFatWalkError>;
}

/// Simple in-memory ExFAT cluster store useful for tests, staging, and ramdisks.
#[derive(Debug, Clone)]
pub struct MemoryExFatVolume {
    pub cluster_size: usize,
    pub root_dir_cluster: u32,
    pub clusters: BTreeMap<u32, Vec<u8>>,
    pub fat: BTreeMap<u32, u32>,
}

impl ExFatClusterReader for MemoryExFatVolume {
    fn cluster_size_bytes(&self) -> usize {
        self.cluster_size
    }

    fn root_cluster(&self) -> u32 {
        self.root_dir_cluster
    }

    fn read_cluster(&self, cluster: u32) -> Result<Vec<u8>, ExFatWalkError> {
        self.clusters
            .get(&cluster)
            .cloned()
            .ok_or(ExFatWalkError::ClusterOutOfBounds)
    }

    fn next_fat_cluster(&self, cluster: u32) -> Result<u32, ExFatWalkError> {
        self.fat
            .get(&cluster)
            .copied()
            .ok_or(ExFatWalkError::CorruptFatChain)
    }
}

/// Parsed ExFAT directory-entry-set metadata (`0x85` + `0xC0` + `0xC1*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExFatWalkEntry {
    pub name: String,
    pub name_utf16: Vec<u16>,
    pub name_hash: u16,
    pub file_attributes: u16,
    pub general_secondary_flags: u8,
    pub first_cluster: u32,
    pub valid_data_length: u64,
    pub data_length: u64,
}

impl ExFatWalkEntry {
    pub fn is_dir(&self) -> bool {
        (self.file_attributes & EXFAT_FILE_ATTR_DIRECTORY) != 0
    }

    pub fn allocation_possible(&self) -> bool {
        (self.general_secondary_flags & EXFAT_FLAG_ALLOC_POSSIBLE) != 0
    }

    pub fn no_fat_chain(&self) -> bool {
        (self.general_secondary_flags & EXFAT_FLAG_NO_FAT_CHAIN) != 0
    }
}

/// ASCII-focused UTF-16 case folder matching the default ExFAT Up-Case table mapping.
#[inline]
pub fn exfat_upcase_utf16(units: &[u16]) -> Vec<u16> {
    units
        .iter()
        .map(|&u| {
            if (b'a' as u16..=b'z' as u16).contains(&u) {
                u - 32
            } else {
                u
            }
        })
        .collect()
}

/// Computes the ExFAT 16-bit `NameHash` for a UTF-8 component after Up-Case folding.
pub fn exfat_component_hash(name: &str) -> (Vec<u16>, u16) {
    let raw: Vec<u16> = name.encode_utf16().collect();
    let upper = exfat_upcase_utf16(&raw);
    let hash = compute_exfat_name_hash_utf16le(&upper);
    (upper, hash)
}

fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn read_le_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        b[off], b[off + 1], b[off + 2], b[off + 3], b[off + 4], b[off + 5], b[off + 6], b[off + 7],
    ])
}

/// Resolves the ordered list of clusters backing an entry (`NoFatChain=1` contiguous
/// fast-path vs `NoFatChain=0` FAT-chain walk with cycle protection).
pub fn resolve_exfat_entry_clusters<R: ExFatClusterReader>(
    fs: &R,
    first_cluster: u32,
    data_length: u64,
    no_fat_chain: bool,
) -> Result<Vec<u32>, ExFatWalkError> {
    let csz = fs.cluster_size_bytes() as u64;
    if csz == 0 {
        return Err(ExFatWalkError::CorruptDirEntry);
    }
    if first_cluster < EXFAT_FIRST_DATA_CLUSTER || data_length == 0 {
        return Ok(Vec::new());
    }
    if no_fat_chain {
        let count = data_length.div_ceil(csz);
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count {
            let c = first_cluster
                .checked_add(i as u32)
                .ok_or(ExFatWalkError::ClusterOutOfBounds)?;
            out.push(c);
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    let mut cur = first_cluster;
    let max_hops = data_length.div_ceil(csz).saturating_add(16) as usize;
    loop {
        if out.len() >= max_hops || out.contains(&cur) {
            return Err(ExFatWalkError::CycleDetected);
        }
        out.push(cur);
        let next = fs.next_fat_cluster(cur)?;
        if next >= EXFAT_WALK_EOC_MIN {
            break;
        }
        if next < EXFAT_FIRST_DATA_CLUSTER {
            return Err(ExFatWalkError::CorruptFatChain);
        }
        cur = next;
    }
    Ok(out)
}

/// Reads an entire directory stream across its cluster chain (with cycle protection).
pub fn read_exfat_dir_stream<R: ExFatClusterReader>(
    fs: &R,
    first_cluster: u32,
    no_fat_chain: bool,
    data_length_hint: u64,
) -> Result<Vec<u8>, ExFatWalkError> {
    let mut bytes = Vec::new();
    if no_fat_chain && data_length_hint > 0 {
        let clusters = resolve_exfat_entry_clusters(fs, first_cluster, data_length_hint, true)?;
        for c in clusters {
            bytes.extend_from_slice(&fs.read_cluster(c)?);
        }
        return Ok(bytes);
    }

    let mut cur = first_cluster;
    let mut visited = Vec::new();
    loop {
        if cur < EXFAT_FIRST_DATA_CLUSTER || visited.contains(&cur) {
            return Err(ExFatWalkError::CycleDetected);
        }
        visited.push(cur);
        bytes.extend_from_slice(&fs.read_cluster(cur)?);
        let next = fs.next_fat_cluster(cur)?;
        if next >= EXFAT_WALK_EOC_MIN {
            break;
        }
        cur = next;
    }
    Ok(bytes)
}

/// Parses all valid `0x85` + `0xC0` + `0xC1*` file/directory entry sets from a directory stream.
pub fn parse_exfat_dir_entries(stream: &[u8]) -> Result<Vec<ExFatWalkEntry>, ExFatWalkError> {
    let mut out = Vec::new();
    let total = stream.len() / EXFAT_DIR_ENTRY_SIZE;
    let mut i = 0usize;

    while i < total {
        let off = i * EXFAT_DIR_ENTRY_SIZE;
        let etype = stream[off];
        if etype == 0x00 {
            break;
        }
        if etype != EXFAT_ENTRY_FILE {
            i += 1;
            continue;
        }
        let sec_count = stream[off + 1] as usize;
        if sec_count < 2 || i + 1 + sec_count > total {
            return Err(ExFatWalkError::CorruptDirEntry);
        }
        let file_attributes = read_le_u16(stream, off + 4);

        let s_off = (i + 1) * EXFAT_DIR_ENTRY_SIZE;
        if stream[s_off] != EXFAT_ENTRY_STREAM_EXT {
            i += 1 + sec_count;
            continue;
        }
        let general_secondary_flags = stream[s_off + 1];
        let name_len = stream[s_off + 3] as usize;
        if name_len == 0 || name_len > EXFAT_MAX_NAME_UNITS {
            return Err(ExFatWalkError::CorruptDirEntry);
        }
        let name_hash = read_le_u16(stream, s_off + 4);
        let valid_data_length = read_le_u64(stream, s_off + 8);
        let first_cluster = read_le_u32(stream, s_off + 20);
        let data_length = read_le_u64(stream, s_off + 24);

        let mut name_utf16 = Vec::with_capacity(name_len);
        for k in 1..sec_count {
            let n_off = (i + 1 + k) * EXFAT_DIR_ENTRY_SIZE;
            if stream[n_off] != EXFAT_ENTRY_FILE_NAME {
                return Err(ExFatWalkError::CorruptDirEntry);
            }
            for c in 0..EXFAT_NAME_CHARS_PER_ENTRY {
                if name_utf16.len() == name_len {
                    break;
                }
                name_utf16.push(read_le_u16(stream, n_off + 2 + c * 2));
            }
        }
        let name = String::from_utf16(&name_utf16).map_err(|_| ExFatWalkError::CorruptDirEntry)?;
        out.push(ExFatWalkEntry {
            name,
            name_utf16,
            name_hash,
            file_attributes,
            general_secondary_flags,
            first_cluster,
            valid_data_length,
            data_length,
        });
        i += 1 + sec_count;
    }
    Ok(out)
}

/// Lists all active file/directory entries inside an ExFAT directory.
pub fn list_exfat_directory<R: ExFatClusterReader>(
    fs: &R,
    dir_cluster: u32,
    no_fat_chain: bool,
    data_length: u64,
) -> Result<Vec<ExFatWalkEntry>, ExFatWalkError> {
    let stream = read_exfat_dir_stream(fs, dir_cluster, no_fat_chain, data_length)?;
    parse_exfat_dir_entries(&stream)
}

/// Walks a hierarchical ExFAT path (e.g. `"/System/Library/CoreServices/boot.efi"`)
/// using case-insensitive Up-Case `NameHash` fast-rejection before full UTF-16 comparison.
pub fn walk_exfat_path<R: ExFatClusterReader>(
    fs: &R,
    path: &str,
) -> Result<ExFatWalkEntry, ExFatWalkError> {
    let mut parts = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ExFatWalkError::InvalidPath);
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Ok(ExFatWalkEntry {
            name: String::from("/"),
            name_utf16: Vec::new(),
            name_hash: 0,
            file_attributes: EXFAT_FILE_ATTR_DIRECTORY,
            general_secondary_flags: EXFAT_FLAG_ALLOC_POSSIBLE,
            first_cluster: fs.root_cluster(),
            valid_data_length: 0,
            data_length: 0,
        });
    }

    let mut cur_cluster = fs.root_cluster();
    let mut cur_no_fat_chain = false;
    let mut cur_data_len = 0u64;

    for (idx, comp) in parts.iter().enumerate() {
        let (target_upper, target_hash) = exfat_component_hash(comp);
        let entries = list_exfat_directory(fs, cur_cluster, cur_no_fat_chain, cur_data_len)?;
        let mut matched: Option<ExFatWalkEntry> = None;
        for entry in entries {
            // Fast-reject by 16-bit Up-Case NameHash before full UTF-16 comparison.
            if entry.name_hash != target_hash {
                continue;
            }
            if exfat_upcase_utf16(&entry.name_utf16) == target_upper {
                matched = Some(entry);
                break;
            }
        }
        let found = matched.ok_or(ExFatWalkError::NotFound)?;
        let is_last = idx + 1 == parts.len();
        if is_last {
            return Ok(found);
        }
        if !found.is_dir() {
            return Err(ExFatWalkError::NotADirectory);
        }
        cur_cluster = found.first_cluster;
        cur_no_fat_chain = found.no_fat_chain();
        cur_data_len = found.data_length;
    }
    Err(ExFatWalkError::NotFound)
}

/// Reads `[offset .. offset + len]` bytes of an ExFAT file entry, supporting both
/// `NoFatChain = 1` contiguous clusters and `NoFatChain = 0` FAT-chained clusters.
pub fn read_exfat_file_range<R: ExFatClusterReader>(
    fs: &R,
    entry: &ExFatWalkEntry,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, ExFatWalkError> {
    if entry.is_dir() {
        return Err(ExFatWalkError::IsADirectory);
    }
    if len == 0 || offset >= entry.data_length {
        return Ok(Vec::new());
    }
    let avail = (entry.data_length - offset).min(len as u64) as usize;
    let csz = fs.cluster_size_bytes();
    let clusters = resolve_exfat_entry_clusters(
        fs,
        entry.first_cluster,
        entry.data_length,
        entry.no_fat_chain(),
    )?;

    let mut out = vec![0u8; avail];
    let mut written = 0usize;
    let mut file_pos = offset as usize;
    while written < avail {
        let clus_idx = file_pos / csz;
        let in_clus = file_pos % csz;
        let &clus = clusters
            .get(clus_idx)
            .ok_or(ExFatWalkError::ClusterOutOfBounds)?;
        let data = fs.read_cluster(clus)?;
        let take = (data.len().saturating_sub(in_clus)).min(avail - written);
        out[written..written + take].copy_from_slice(&data[in_clus..in_clus + take]);
        written += take;
        file_pos += take;
    }
    Ok(out)
}

/// Helper to serialize an ExFAT `0x85` + `0xC0` + `0xC1*` entry set into raw 32-byte records.
pub fn encode_exfat_walk_entry(entry: &ExFatWalkEntry) -> Vec<u8> {
    let units = &entry.name_utf16;
    let name_slots = units.len().div_ceil(EXFAT_NAME_CHARS_PER_ENTRY);
    let sec_count = 1 + name_slots;
    let mut out = vec![0u8; (1 + sec_count) * EXFAT_DIR_ENTRY_SIZE];

    // 0x85 File entry
    out[0] = EXFAT_ENTRY_FILE;
    out[1] = sec_count as u8;
    out[4..6].copy_from_slice(&entry.file_attributes.to_le_bytes());

    // 0xC0 Stream Extension
    let s = EXFAT_DIR_ENTRY_SIZE;
    out[s] = EXFAT_ENTRY_STREAM_EXT;
    out[s + 1] = entry.general_secondary_flags;
    out[s + 3] = units.len() as u8;
    out[s + 4..s + 6].copy_from_slice(&entry.name_hash.to_le_bytes());
    out[s + 8..s + 16].copy_from_slice(&entry.valid_data_length.to_le_bytes());
    out[s + 20..s + 24].copy_from_slice(&entry.first_cluster.to_le_bytes());
    out[s + 24..s + 32].copy_from_slice(&entry.data_length.to_le_bytes());

    // 0xC1 File Name entries
    for k in 0..name_slots {
        let n = (2 + k) * EXFAT_DIR_ENTRY_SIZE;
        out[n] = EXFAT_ENTRY_FILE_NAME;
        let base = k * EXFAT_NAME_CHARS_PER_ENTRY;
        for c in 0..EXFAT_NAME_CHARS_PER_ENTRY {
            if let Some(&u) = units.get(base + c) {
                out[n + 2 + c * 2..n + 4 + c * 2].copy_from_slice(&u.to_le_bytes());
            }
        }
    }
    out
}
