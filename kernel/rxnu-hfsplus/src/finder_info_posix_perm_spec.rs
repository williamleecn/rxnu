#![forbid(unsafe_code)]

//! Apple TN1150 HFS+ `HFSPlusBSDInfo` (`16` B BE) and
//! `FndrFileInfo`+`FndrExtendedFileInfo` / `FndrDirInfo`+`FndrExtendedDirInfo` (`32` B BE)
//! wire codecs, Finder flags, hard-link/symlink detection, and immutable write guard.

pub use crate::consts::{
    HARD_LINK_CREATOR, HARD_LINK_FILE_TYPE, S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFMT,
    S_IFREG, S_IFSOCK,
};

/// Wire size of `HFSPlusBSDInfo` (`16` bytes BE).
pub const HFS_PLUS_BSD_INFO_SIZE: usize = 16;

/// Wire size of `FndrFileInfo` + `FndrExtendedFileInfo` (`32` bytes BE).
pub const HFS_FINDER_FILE_INFO_32_SIZE: usize = 32;

/// Wire size of `FndrDirInfo` + `FndrExtendedDirInfo` (`32` bytes BE).
pub const HFS_FINDER_DIR_INFO_32_SIZE: usize = 32;

/// HFS+ symlink FOURCC `file_type` (`"slnk"`) and `file_creator` (`"rhap"`).
pub const SYMLINK_FILE_TYPE: u32 = 0x736C_6E6B;
pub const SYMLINK_CREATOR: u32 = 0x7268_6170;

/// BSD `adminFlags` bits.
pub const SF_ARCHIVED: u8 = 0x01;
pub const SF_IMMUTABLE: u8 = 0x02;
pub const SF_APPEND: u8 = 0x04;

/// BSD `ownerFlags` bits.
pub const UF_NODUMP: u8 = 0x01;
pub const UF_IMMUTABLE: u8 = 0x02;
pub const UF_APPEND: u8 = 0x04;
pub const UF_OPAQUE: u8 = 0x08;
pub const UF_COMPRESSED: u8 = 0x20;

/// POSIX setuid / setgid / sticky mode bits.
pub const S_ISUID: u16 = 0o004000;
pub const S_ISGID: u16 = 0o002000;
pub const S_ISVTX: u16 = 0o001000;

/// Classic / HFS+ `finderFlags` bitmasks.
pub const K_IS_ON_DESK: u16 = 0x0001;
pub const K_COLOR: u16 = 0x000E;
pub const K_IS_SHARED: u16 = 0x0040;
pub const K_HAS_NO_INITS: u16 = 0x0080;
pub const K_HAS_BEEN_INITED: u16 = 0x0100;
pub const K_HAS_CUSTOM_ICON: u16 = 0x0400;
pub const K_IS_STATIONERY: u16 = 0x0800;
pub const K_NAME_LOCKED: u16 = 0x1000;
pub const K_HAS_BUNDLE: u16 = 0x2000;
pub const K_IS_INVISIBLE: u16 = 0x4000;
pub const K_IS_ALIAS: u16 = 0x8000;

/// Extended Finder flags (`extended_finder_flags`).
pub const K_EXTENDED_FLAGS_ARE_INVALID: u16 = 0x8000;
pub const K_EXTENDED_FLAG_HAS_CUSTOM_BADGE: u16 = 0x0100;
pub const K_EXTENDED_FLAG_HAS_ROUTING_INFO: u16 = 0x0004;

/// Errors returned by HFS+ BSD info and Finder info wire codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FinderBsdSpecError {
    Truncated,
}

#[inline]
fn rd_u16_be(buf: &[u8], off: usize) -> u16 {
    u16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_i16_be(buf: &[u8], off: usize) -> i16 {
    i16::from_be_bytes([buf[off], buf[off + 1]])
}

#[inline]
fn rd_u32_be(buf: &[u8], off: usize) -> u32 {
    u32::from_be_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Big-endian 2D Finder icon position (`Point`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Point2D {
    pub v: i16,
    pub h: i16,
}

/// Big-endian 16-bit Finder window rectangle (`Rect`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Rect16 {
    pub top: i16,
    pub left: i16,
    pub bottom: i16,
    pub right: i16,
}

/// Big-endian on-disk `HFSPlusBSDInfo` (`16` bytes).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsPlusBsdInfoPermWire {
    pub owner_id: u32,
    pub group_id: u32,
    pub admin_flags: u8,
    pub owner_flags: u8,
    pub file_mode: u16,
    pub special: u32,
}

impl HfsPlusBsdInfoPermWire {
    pub fn encode_be(&self) -> [u8; HFS_PLUS_BSD_INFO_SIZE] {
        let mut out = [0u8; HFS_PLUS_BSD_INFO_SIZE];
        out[0..4].copy_from_slice(&self.owner_id.to_be_bytes());
        out[4..8].copy_from_slice(&self.group_id.to_be_bytes());
        out[8] = self.admin_flags;
        out[9] = self.owner_flags;
        out[10..12].copy_from_slice(&self.file_mode.to_be_bytes());
        out[12..16].copy_from_slice(&self.special.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, FinderBsdSpecError> {
        if buf.len() < HFS_PLUS_BSD_INFO_SIZE {
            return Err(FinderBsdSpecError::Truncated);
        }
        Ok(Self {
            owner_id: rd_u32_be(buf, 0),
            group_id: rd_u32_be(buf, 4),
            admin_flags: buf[8],
            owner_flags: buf[9],
            file_mode: rd_u16_be(buf, 10),
            special: rd_u32_be(buf, 12),
        })
    }

    #[inline]
    pub const fn file_type_bits(&self) -> u16 {
        self.file_mode & S_IFMT
    }

    /// Returns `false` if immutable flags block a write by `(euid, is_root)`:
    /// - `SF_IMMUTABLE` blocks all callers including root.
    /// - `UF_IMMUTABLE` blocks non-root callers.
    #[inline]
    pub const fn can_write(&self, _euid: u32, is_root: bool) -> bool {
        if (self.admin_flags & SF_IMMUTABLE) != 0 {
            return false;
        }
        if (self.owner_flags & UF_IMMUTABLE) != 0 && !is_root {
            return false;
        }
        true
    }
}

/// Combined big-endian `FndrFileInfo` (`16` B) + `FndrExtendedFileInfo` (`16` B) = `32` bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsFndrFileInfo32Wire {
    pub file_type: u32,
    pub file_creator: u32,
    pub finder_flags: u16,
    pub location: Point2D,
    pub opaque: u16,
    pub reserved1: [u16; 4],
    pub extended_finder_flags: u16,
    pub reserved2: u16,
    pub put_away_folder_id: u32,
}

impl HfsFndrFileInfo32Wire {
    pub fn encode_be(&self) -> [u8; HFS_FINDER_FILE_INFO_32_SIZE] {
        let mut out = [0u8; HFS_FINDER_FILE_INFO_32_SIZE];
        out[0..4].copy_from_slice(&self.file_type.to_be_bytes());
        out[4..8].copy_from_slice(&self.file_creator.to_be_bytes());
        out[8..10].copy_from_slice(&self.finder_flags.to_be_bytes());
        out[10..12].copy_from_slice(&self.location.v.to_be_bytes());
        out[12..14].copy_from_slice(&self.location.h.to_be_bytes());
        out[14..16].copy_from_slice(&self.opaque.to_be_bytes());
        for (i, &w) in self.reserved1.iter().enumerate() {
            out[16 + i * 2..18 + i * 2].copy_from_slice(&w.to_be_bytes());
        }
        out[24..26].copy_from_slice(&self.extended_finder_flags.to_be_bytes());
        out[26..28].copy_from_slice(&self.reserved2.to_be_bytes());
        out[28..32].copy_from_slice(&self.put_away_folder_id.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, FinderBsdSpecError> {
        if buf.len() < HFS_FINDER_FILE_INFO_32_SIZE {
            return Err(FinderBsdSpecError::Truncated);
        }
        Ok(Self {
            file_type: rd_u32_be(buf, 0),
            file_creator: rd_u32_be(buf, 4),
            finder_flags: rd_u16_be(buf, 8),
            location: Point2D {
                v: rd_i16_be(buf, 10),
                h: rd_i16_be(buf, 12),
            },
            opaque: rd_u16_be(buf, 14),
            reserved1: [
                rd_u16_be(buf, 16),
                rd_u16_be(buf, 18),
                rd_u16_be(buf, 20),
                rd_u16_be(buf, 22),
            ],
            extended_finder_flags: rd_u16_be(buf, 24),
            reserved2: rd_u16_be(buf, 26),
            put_away_folder_id: rd_u32_be(buf, 28),
        })
    }

    #[inline]
    pub const fn is_hard_link(&self) -> bool {
        self.file_type == HARD_LINK_FILE_TYPE && self.file_creator == HARD_LINK_CREATOR
    }

    #[inline]
    pub const fn is_symlink(&self) -> bool {
        self.file_type == SYMLINK_FILE_TYPE && self.file_creator == SYMLINK_CREATOR
    }
}

/// Combined big-endian `FndrDirInfo` (`16` B) + `FndrExtendedDirInfo` (`16` B) = `32` bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HfsFndrDirInfo32Wire {
    pub rect: Rect16,
    pub finder_flags: u16,
    pub location: Point2D,
    pub opaque: u16,
    pub scroll_position: Point2D,
    pub reserved1: u32,
    pub extended_finder_flags: u16,
    pub reserved2: u16,
    pub put_away_folder_id: u32,
}

impl HfsFndrDirInfo32Wire {
    pub fn encode_be(&self) -> [u8; HFS_FINDER_DIR_INFO_32_SIZE] {
        let mut out = [0u8; HFS_FINDER_DIR_INFO_32_SIZE];
        out[0..2].copy_from_slice(&self.rect.top.to_be_bytes());
        out[2..4].copy_from_slice(&self.rect.left.to_be_bytes());
        out[4..6].copy_from_slice(&self.rect.bottom.to_be_bytes());
        out[6..8].copy_from_slice(&self.rect.right.to_be_bytes());
        out[8..10].copy_from_slice(&self.finder_flags.to_be_bytes());
        out[10..12].copy_from_slice(&self.location.v.to_be_bytes());
        out[12..14].copy_from_slice(&self.location.h.to_be_bytes());
        out[14..16].copy_from_slice(&self.opaque.to_be_bytes());
        out[16..18].copy_from_slice(&self.scroll_position.v.to_be_bytes());
        out[18..20].copy_from_slice(&self.scroll_position.h.to_be_bytes());
        out[20..24].copy_from_slice(&self.reserved1.to_be_bytes());
        out[24..26].copy_from_slice(&self.extended_finder_flags.to_be_bytes());
        out[26..28].copy_from_slice(&self.reserved2.to_be_bytes());
        out[28..32].copy_from_slice(&self.put_away_folder_id.to_be_bytes());
        out
    }

    pub fn decode_be(buf: &[u8]) -> Result<Self, FinderBsdSpecError> {
        if buf.len() < HFS_FINDER_DIR_INFO_32_SIZE {
            return Err(FinderBsdSpecError::Truncated);
        }
        Ok(Self {
            rect: Rect16 {
                top: rd_i16_be(buf, 0),
                left: rd_i16_be(buf, 2),
                bottom: rd_i16_be(buf, 4),
                right: rd_i16_be(buf, 6),
            },
            finder_flags: rd_u16_be(buf, 8),
            location: Point2D {
                v: rd_i16_be(buf, 10),
                h: rd_i16_be(buf, 12),
            },
            opaque: rd_u16_be(buf, 14),
            scroll_position: Point2D {
                v: rd_i16_be(buf, 16),
                h: rd_i16_be(buf, 18),
            },
            reserved1: rd_u32_be(buf, 20),
            extended_finder_flags: rd_u16_be(buf, 24),
            reserved2: rd_u16_be(buf, 26),
            put_away_folder_id: rd_u32_be(buf, 28),
        })
    }
}
