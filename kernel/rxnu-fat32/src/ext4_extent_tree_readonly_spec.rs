#![forbid(unsafe_code)]

//! Pure safe `#![no_std]` + `alloc` read-only `ext4` (`0xEF53`) Volume, Inode Extent-Tree
//! (`0xF30A`), and Directory (`ext4_dir_entry_2`) Inspector.

extern crate alloc;

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

pub const EXT4_SUPER_OFFSET: usize = 1024;
pub const EXT4_SUPER_SIZE: usize = 1024;
pub const EXT4_SUPER_MAGIC: u16 = 0xEF53;
pub const EXT4_EXT_MAGIC: u16 = 0xF30A;
pub const EXT4_ROOT_INO: u32 = 2;

pub const EXT4_FEATURE_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_FEATURE_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_FEATURE_INCOMPAT_64BIT: u32 = 0x0080;

pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_EXTENT_UNWRITTEN_THRESHOLD: u16 = 0x8000;
pub const EXT4_MAX_EXTENT_DEPTH: u16 = 5;

pub const EXT4_S_IFMT: u16 = 0xF000;
pub const EXT4_S_IFDIR: u16 = 0x4000;
pub const EXT4_S_IFREG: u16 = 0x8000;

pub const EXT4_FT_UNKNOWN: u8 = 0;
pub const EXT4_FT_REG_FILE: u8 = 1;
pub const EXT4_FT_DIR: u8 = 2;
pub const EXT4_FT_SYMLINK: u8 = 7;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ext4Error {
    Truncated,
    InvalidMagic,
    InvalidBlockSize,
    InvalidGroupDescriptor,
    InvalidInodeNumber,
    InvalidExtentMagic,
    ExtentDepthTooDeep,
    CorruptExtentTree,
    InvalidDirEntry,
    NotADirectory,
    NotFound,
    UnsupportedDirectBlocks,
    OutOfBounds,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4SuperBlock {
    pub s_inodes_count: u32,
    pub s_blocks_count: u64,
    pub s_first_data_block: u32,
    pub s_log_block_size: u32,
    pub s_blocks_per_group: u32,
    pub s_inodes_per_group: u32,
    pub s_magic: u16,
    pub s_rev_level: u32,
    pub s_inode_size: u16,
    pub s_feature_incompat: u32,
    pub s_desc_size: u16,
    pub s_uuid: [u8; 16],
    pub s_volume_name: String,
}

impl Ext4SuperBlock {
    #[inline]
    pub const fn block_size(&self) -> u32 {
        1024u32 << self.s_log_block_size
    }

    #[inline]
    pub const fn has_extents(&self) -> bool {
        (self.s_feature_incompat & EXT4_FEATURE_INCOMPAT_EXTENTS) != 0
    }

    #[inline]
    pub const fn has_64bit(&self) -> bool {
        (self.s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0
    }

    #[inline]
    pub const fn has_filetype(&self) -> bool {
        (self.s_feature_incompat & EXT4_FEATURE_INCOMPAT_FILETYPE) != 0
    }

    #[inline]
    pub const fn desc_size(&self) -> usize {
        if self.has_64bit() && self.s_desc_size >= 64 {
            self.s_desc_size as usize
        } else {
            32
        }
    }

    pub const fn group_count(&self) -> u32 {
        if self.s_blocks_per_group == 0 {
            return 0;
        }
        let data_blocks = self.s_blocks_count.saturating_sub(self.s_first_data_block as u64);
        data_blocks.div_ceil(self.s_blocks_per_group as u64) as u32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4GroupDesc {
    pub bg_block_bitmap: u64,
    pub bg_inode_bitmap: u64,
    pub bg_inode_table: u64,
    pub bg_free_blocks_count: u32,
    pub bg_free_inodes_count: u32,
    pub bg_used_dirs_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4Inode {
    pub ino: u32,
    pub i_mode: u16,
    pub i_uid: u32,
    pub i_size: u64,
    pub i_gid: u32,
    pub i_links_count: u16,
    pub i_flags: u32,
    pub i_block: [u8; 60],
}

impl Ext4Inode {
    #[inline]
    pub const fn is_dir(&self) -> bool {
        (self.i_mode & EXT4_S_IFMT) == EXT4_S_IFDIR
    }

    #[inline]
    pub const fn is_regular(&self) -> bool {
        (self.i_mode & EXT4_S_IFMT) == EXT4_S_IFREG
    }

    #[inline]
    pub const fn uses_extents(&self) -> bool {
        (self.i_flags & EXT4_EXTENTS_FL) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4ExtentHeader {
    pub eh_magic: u16,
    pub eh_entries: u16,
    pub eh_max: u16,
    pub eh_depth: u16,
    pub eh_generation: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4ExtentIdx {
    pub ei_block: u32,
    pub ei_leaf: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ext4Extent {
    pub ee_block: u32,
    pub ee_len_raw: u16,
    pub ee_len: u16,
    pub is_unwritten: bool,
    pub ee_start: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ext4BlockMapping {
    Mapped { physical_block: u64 },
    Unwritten,
    Hole,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ext4DirEntry {
    pub inode: u32,
    pub rec_len: u16,
    pub name_len: u8,
    pub file_type: u8,
    pub name: String,
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16, Ext4Error> {
    let s = buf.get(off..off + 2).ok_or(Ext4Error::Truncated)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32, Ext4Error> {
    let s = buf.get(off..off + 4).ok_or(Ext4Error::Truncated)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_block<'a>(image: &'a [u8], sb: &Ext4SuperBlock, block_num: u64) -> Result<&'a [u8], Ext4Error> {
    let bs = sb.block_size() as usize;
    let off = usize::try_from(block_num)
        .ok()
        .and_then(|b| b.checked_mul(bs))
        .ok_or(Ext4Error::OutOfBounds)?;
    image.get(off..off + bs).ok_or(Ext4Error::OutOfBounds)
}

/// Parses the `ext4` superblock at byte offset `1024`.
pub fn parse_ext4_superblock(image: &[u8]) -> Result<Ext4SuperBlock, Ext4Error> {
    let sb = image
        .get(EXT4_SUPER_OFFSET..EXT4_SUPER_OFFSET + EXT4_SUPER_SIZE)
        .ok_or(Ext4Error::Truncated)?;
    let s_magic = read_u16_le(sb, 0x38)?;
    if s_magic != EXT4_SUPER_MAGIC {
        return Err(Ext4Error::InvalidMagic);
    }

    let s_inodes_count = read_u32_le(sb, 0x00)?;
    let blocks_lo = read_u32_le(sb, 0x04)? as u64;
    let s_first_data_block = read_u32_le(sb, 0x14)?;
    let s_log_block_size = read_u32_le(sb, 0x18)?;
    if s_log_block_size > 6 {
        return Err(Ext4Error::InvalidBlockSize);
    }
    let s_blocks_per_group = read_u32_le(sb, 0x20)?;
    let s_inodes_per_group = read_u32_le(sb, 0x28)?;
    let s_rev_level = read_u32_le(sb, 0x4C)?;
    let s_inode_size = if s_rev_level >= 1 {
        read_u16_le(sb, 0x58)?
    } else {
        128
    };
    let s_feature_incompat = read_u32_le(sb, 0x60)?;
    let blocks_hi = if (s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT) != 0 {
        read_u32_le(sb, 0x150)? as u64
    } else {
        0
    };
    let s_blocks_count = blocks_lo | (blocks_hi << 32);
    let s_desc_size = read_u16_le(sb, 0xFE)?;

    let mut s_uuid = [0u8; 16];
    s_uuid.copy_from_slice(&sb[0x68..0x78]);
    let raw_label = &sb[0x78..0x88];
    let nul_pos = raw_label.iter().position(|&b| b == 0).unwrap_or(raw_label.len());
    let s_volume_name = String::from(core::str::from_utf8(&raw_label[..nul_pos]).unwrap_or(""));

    Ok(Ext4SuperBlock {
        s_inodes_count,
        s_blocks_count,
        s_first_data_block,
        s_log_block_size,
        s_blocks_per_group,
        s_inodes_per_group,
        s_magic,
        s_rev_level,
        s_inode_size,
        s_feature_incompat,
        s_desc_size,
        s_uuid,
        s_volume_name,
    })
}

/// Parses a 32-byte or 64-byte `ext4_group_desc` entry for `group_idx`.
pub fn parse_ext4_group_desc(
    image: &[u8],
    sb: &Ext4SuperBlock,
    group_idx: u32,
) -> Result<Ext4GroupDesc, Ext4Error> {
    let gdt_block = (sb.s_first_data_block as u64) + 1;
    let desc_sz = sb.desc_size();
    let gdt_off = usize::try_from(gdt_block)
        .ok()
        .and_then(|b| b.checked_mul(sb.block_size() as usize))
        .and_then(|base| base.checked_add((group_idx as usize).checked_mul(desc_sz)?))
        .ok_or(Ext4Error::OutOfBounds)?;
    let d = image.get(gdt_off..gdt_off + desc_sz).ok_or(Ext4Error::InvalidGroupDescriptor)?;

    let is_64 = sb.has_64bit() && desc_sz >= 64;
    let bg_block_bitmap = (read_u32_le(d, 0x00)? as u64)
        | if is_64 { (read_u32_le(d, 0x20)? as u64) << 32 } else { 0 };
    let bg_inode_bitmap = (read_u32_le(d, 0x04)? as u64)
        | if is_64 { (read_u32_le(d, 0x24)? as u64) << 32 } else { 0 };
    let bg_inode_table = (read_u32_le(d, 0x08)? as u64)
        | if is_64 { (read_u32_le(d, 0x28)? as u64) << 32 } else { 0 };
    let bg_free_blocks_count = (read_u16_le(d, 0x0C)? as u32)
        | if is_64 { (read_u16_le(d, 0x2C)? as u32) << 16 } else { 0 };
    let bg_free_inodes_count = (read_u16_le(d, 0x0E)? as u32)
        | if is_64 { (read_u16_le(d, 0x2E)? as u32) << 16 } else { 0 };
    let bg_used_dirs_count = (read_u16_le(d, 0x10)? as u32)
        | if is_64 { (read_u16_le(d, 0x30)? as u32) << 16 } else { 0 };

    Ok(Ext4GroupDesc {
        bg_block_bitmap,
        bg_inode_bitmap,
        bg_inode_table,
        bg_free_blocks_count,
        bg_free_inodes_count,
        bg_used_dirs_count,
    })
}

/// Reads and parses `ext4_inode` number `ino` (1-indexed).
pub fn read_ext4_inode(image: &[u8], sb: &Ext4SuperBlock, ino: u32) -> Result<Ext4Inode, Ext4Error> {
    if ino == 0 || ino > sb.s_inodes_count || sb.s_inodes_per_group == 0 {
        return Err(Ext4Error::InvalidInodeNumber);
    }
    let group_idx = (ino - 1) / sb.s_inodes_per_group;
    let local_idx = (ino - 1) % sb.s_inodes_per_group;
    let gd = parse_ext4_group_desc(image, sb, group_idx)?;
    let inode_sz = sb.s_inode_size.max(128) as usize;
    let table_off = usize::try_from(gd.bg_inode_table)
        .ok()
        .and_then(|b| b.checked_mul(sb.block_size() as usize))
        .and_then(|base| base.checked_add((local_idx as usize).checked_mul(inode_sz)?))
        .ok_or(Ext4Error::OutOfBounds)?;
    let raw = image.get(table_off..table_off + inode_sz).ok_or(Ext4Error::OutOfBounds)?;

    let i_mode = read_u16_le(raw, 0x00)?;
    let uid_lo = read_u16_le(raw, 0x02)? as u32;
    let size_lo = read_u32_le(raw, 0x04)? as u64;
    let gid_lo = read_u16_le(raw, 0x18)? as u32;
    let i_links_count = read_u16_le(raw, 0x1A)?;
    let i_flags = read_u32_le(raw, 0x20)?;
    let mut i_block = [0u8; 60];
    i_block.copy_from_slice(&raw[0x28..0x64]);
    let size_hi = read_u32_le(raw, 0x6C)? as u64;
    let uid_hi = read_u16_le(raw, 0x78)? as u32;
    let gid_hi = read_u16_le(raw, 0x7A)? as u32;

    Ok(Ext4Inode {
        ino,
        i_mode,
        i_uid: uid_lo | (uid_hi << 16),
        i_size: size_lo | (size_hi << 32),
        i_gid: gid_lo | (gid_hi << 16),
        i_links_count,
        i_flags,
        i_block,
    })
}

/// Parses a 12-byte `ext4_extent_header` (`eh_magic = 0xF30A`).
pub fn parse_extent_header(buf: &[u8]) -> Result<Ext4ExtentHeader, Ext4Error> {
    let eh_magic = read_u16_le(buf, 0)?;
    if eh_magic != EXT4_EXT_MAGIC {
        return Err(Ext4Error::InvalidExtentMagic);
    }
    let eh_entries = read_u16_le(buf, 2)?;
    let eh_max = read_u16_le(buf, 4)?;
    let eh_depth = read_u16_le(buf, 6)?;
    let eh_generation = read_u32_le(buf, 8)?;
    if eh_depth > EXT4_MAX_EXTENT_DEPTH {
        return Err(Ext4Error::ExtentDepthTooDeep);
    }
    if eh_entries > eh_max {
        return Err(Ext4Error::CorruptExtentTree);
    }
    Ok(Ext4ExtentHeader {
        eh_magic,
        eh_entries,
        eh_max,
        eh_depth,
        eh_generation,
    })
}

/// Parses a 12-byte `ext4_extent_idx` internal tree node entry.
pub fn parse_extent_idx(buf: &[u8]) -> Result<Ext4ExtentIdx, Ext4Error> {
    let ei_block = read_u32_le(buf, 0)?;
    let leaf_lo = read_u32_le(buf, 4)? as u64;
    let leaf_hi = read_u16_le(buf, 8)? as u64;
    Ok(Ext4ExtentIdx {
        ei_block,
        ei_leaf: leaf_lo | (leaf_hi << 32),
    })
}

/// Parses a 12-byte `ext4_extent` leaf entry (handling unwritten `ee_len > 0x8000`).
pub fn parse_extent_leaf(buf: &[u8]) -> Result<Ext4Extent, Ext4Error> {
    let ee_block = read_u32_le(buf, 0)?;
    let ee_len_raw = read_u16_le(buf, 4)?;
    let start_hi = read_u16_le(buf, 6)? as u64;
    let start_lo = read_u32_le(buf, 8)? as u64;
    let (is_unwritten, ee_len) = if ee_len_raw > EXT4_EXTENT_UNWRITTEN_THRESHOLD {
        (true, ee_len_raw - EXT4_EXTENT_UNWRITTEN_THRESHOLD)
    } else if ee_len_raw == EXT4_EXTENT_UNWRITTEN_THRESHOLD {
        return Err(Ext4Error::CorruptExtentTree);
    } else {
        (false, ee_len_raw)
    };
    Ok(Ext4Extent {
        ee_block,
        ee_len_raw,
        ee_len,
        is_unwritten,
        ee_start: start_lo | (start_hi << 32),
    })
}

/// Resolves a logical file block through a multi-level `ext4` extent B-tree (`eh_depth 0..=5`).
pub fn resolve_extent_block(
    image: &[u8],
    sb: &Ext4SuperBlock,
    node_bytes: &[u8],
    logical_block: u32,
) -> Result<Ext4BlockMapping, Ext4Error> {
    let mut current: &[u8] = node_bytes;
    for _depth_step in 0..=EXT4_MAX_EXTENT_DEPTH {
        let hdr = parse_extent_header(current)?;
        let entries = hdr.eh_entries as usize;
        let needed = 12usize
            .checked_add(entries.checked_mul(12).ok_or(Ext4Error::CorruptExtentTree)?)
            .ok_or(Ext4Error::CorruptExtentTree)?;
        if current.len() < needed {
            return Err(Ext4Error::CorruptExtentTree);
        }

        if hdr.eh_depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let ext = parse_extent_leaf(&current[off..off + 12])?;
                let end = ext.ee_block.saturating_add(ext.ee_len as u32);
                if logical_block >= ext.ee_block && logical_block < end {
                    if ext.is_unwritten {
                        return Ok(Ext4BlockMapping::Unwritten);
                    }
                    let delta = (logical_block - ext.ee_block) as u64;
                    return Ok(Ext4BlockMapping::Mapped {
                        physical_block: ext.ee_start + delta,
                    });
                }
            }
            return Ok(Ext4BlockMapping::Hole);
        }

        let mut chosen: Option<Ext4ExtentIdx> = None;
        for i in 0..entries {
            let off = 12 + i * 12;
            let idx = parse_extent_idx(&current[off..off + 12])?;
            if idx.ei_block <= logical_block {
                chosen = Some(idx);
            } else {
                break;
            }
        }
        let Some(next_idx) = chosen else {
            return Ok(Ext4BlockMapping::Hole);
        };
        current = read_block(image, sb, next_idx.ei_leaf)?;
    }
    Err(Ext4Error::ExtentDepthTooDeep)
}

/// Reads the full byte content of an extent-based `ext4` inode (zero-filling holes/unwritten extents).
pub fn read_ext4_inode_data(
    image: &[u8],
    sb: &Ext4SuperBlock,
    inode: &Ext4Inode,
) -> Result<Vec<u8>, Ext4Error> {
    if !inode.uses_extents() {
        return Err(Ext4Error::UnsupportedDirectBlocks);
    }
    let total_size = usize::try_from(inode.i_size).map_err(|_| Ext4Error::OutOfBounds)?;
    if total_size == 0 {
        return Ok(Vec::new());
    }
    let bs = sb.block_size() as usize;
    let num_blocks = total_size.div_ceil(bs);
    let mut out = vec![0u8; total_size];

    for lb in 0..num_blocks {
        let dst_start = lb * bs;
        let copy_len = (total_size - dst_start).min(bs);
        match resolve_extent_block(image, sb, &inode.i_block, lb as u32)? {
            Ext4BlockMapping::Mapped { physical_block } => {
                let blk = read_block(image, sb, physical_block)?;
                out[dst_start..dst_start + copy_len].copy_from_slice(&blk[..copy_len]);
            }
            Ext4BlockMapping::Unwritten | Ext4BlockMapping::Hole => {
                // Already zero-filled.
            }
        }
    }
    Ok(out)
}

/// Parses linear `ext4_dir_entry_2` records from directory data bytes.
pub fn parse_ext4_dir_entries(dir_data: &[u8]) -> Result<Vec<Ext4DirEntry>, Ext4Error> {
    let mut entries = Vec::new();
    let mut off = 0usize;
    while off + 8 <= dir_data.len() {
        let inode = read_u32_le(dir_data, off)?;
        let rec_len = read_u16_le(dir_data, off + 4)?;
        let name_len = dir_data[off + 6];
        let file_type = dir_data[off + 7];
        if rec_len < 8 || (off + rec_len as usize) > dir_data.len() {
            return Err(Ext4Error::InvalidDirEntry);
        }
        if inode != 0 {
            let name_end = off + 8 + (name_len as usize);
            if name_end > off + (rec_len as usize) {
                return Err(Ext4Error::InvalidDirEntry);
            }
            let name_str = core::str::from_utf8(&dir_data[off + 8..name_end])
                .map_err(|_| Ext4Error::InvalidDirEntry)?;
            entries.push(Ext4DirEntry {
                inode,
                rec_len,
                name_len,
                file_type,
                name: String::from(name_str),
            });
        }
        off += rec_len as usize;
    }
    Ok(entries)
}

/// Resolves a POSIX-style path (e.g. `"/etc/os-release"`) starting from `EXT4_ROOT_INO = 2`.
pub fn resolve_ext4_path(
    image: &[u8],
    sb: &Ext4SuperBlock,
    path: &str,
) -> Result<Ext4Inode, Ext4Error> {
    let mut cur = read_ext4_inode(image, sb, EXT4_ROOT_INO)?;
    for part in path.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if !cur.is_dir() {
            return Err(Ext4Error::NotADirectory);
        }
        let dir_bytes = read_ext4_inode_data(image, sb, &cur)?;
        let entries = parse_ext4_dir_entries(&dir_bytes)?;
        let found = entries
            .into_iter()
            .find(|e| e.name == part)
            .ok_or(Ext4Error::NotFound)?;
        cur = read_ext4_inode(image, sb, found.inode)?;
    }
    Ok(cur)
}

/// Convenience helper: resolves `path` and reads its file bytes.
pub fn read_ext4_file_by_path(
    image: &[u8],
    sb: &Ext4SuperBlock,
    path: &str,
) -> Result<Vec<u8>, Ext4Error> {
    let inode = resolve_ext4_path(image, sb, path)?;
    read_ext4_inode_data(image, sb, &inode)
}
