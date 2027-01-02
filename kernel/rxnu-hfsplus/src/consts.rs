//! Apple Technical Note TN1150 (`HFS Plus Volume Format`) Constants, Record Types & Cache Capacities.

/// Big-Endian HFS, HFS+ (`'H+'` v4), and HFSX (`'HX'` v5) Volume Signatures & Versions.
pub const HFS_SIG_WORD: u16 = 0x4244;
pub const HFS_PLUS_SIG_WORD: u16 = 0x482B;
pub const HFSX_SIG_WORD: u16 = 0x4858;
pub const HFS_PLUS_SIGNATURE: u16 = HFS_PLUS_SIG_WORD;
pub const HFSX_SIGNATURE: u16 = HFSX_SIG_WORD;
pub const HFS_PLUS_VERSION: u16 = 4;
pub const HFSX_VERSION: u16 = 5;

/// `HFSPlusVolumeHeader.lastMountedVersion` identifiers (`'H+Lx'`, `'10.0'`, `'HFSJ'`).
pub const HFS_PLUS_MOUNT_VERSION: u32 = 0x482B_4C78;
#[allow(non_upper_case_globals)]
pub const kHFSPlusMountVersion: u32 = 0x3130_2E30;
pub const HFSJ_MOUNT_VERSION: u32 = 0x4846_534A;

/// Byte offset of `HFSPlusVolumeHeader` from the start of the HFS+ partition (`+0x400`).
pub const VOLUME_HEADER_BYTE_OFFSET: u64 = 1024;
pub const VOLUME_HEADER_SIZE: usize = 512;

/// Reserved HFS+ Catalog Node IDs (`HFSCatalogNodeID`, TN1150 / `hfs_format.h`).
pub const HFS_ROOT_PARENT_ID: u32 = 1;
pub const HFS_ROOT_FOLDER_ID: u32 = 2;
pub const HFS_EXTENTS_FILE_ID: u32 = 3;
pub const HFS_CATALOG_FILE_ID: u32 = 4;
pub const HFS_BAD_BLOCK_FILE_ID: u32 = 5;
pub const HFS_ALLOCATION_FILE_ID: u32 = 6;
pub const HFS_STARTUP_FILE_ID: u32 = 7;
pub const HFS_ATTRIBUTES_FILE_ID: u32 = 8;
pub const HFS_REPAIR_CATALOG_FILE_ID: u32 = 14;
pub const HFS_BOGUS_EXTENT_FILE_ID: u32 = 15;
pub const HFS_FIRST_USER_CATALOG_NODE_ID: u32 = 16;

pub const CNID_ROOT_PARENT: u32 = HFS_ROOT_PARENT_ID;
pub const CNID_ROOT_FOLDER: u32 = HFS_ROOT_FOLDER_ID;
pub const CNID_EXTENTS_FILE: u32 = HFS_EXTENTS_FILE_ID;
pub const CNID_CATALOG_FILE: u32 = HFS_CATALOG_FILE_ID;
pub const CNID_BAD_BLOCKS_FILE: u32 = HFS_BAD_BLOCK_FILE_ID;
pub const CNID_ALLOCATION_FILE: u32 = HFS_ALLOCATION_FILE_ID;
pub const CNID_STARTUP_FILE: u32 = HFS_STARTUP_FILE_ID;
pub const CNID_ATTRIBUTES_FILE: u32 = HFS_ATTRIBUTES_FILE_ID;

/// `HFSPlusVolumeHeader.attributes` bit positions and bitmasks (`kHFSVolume*Bit` / `kHFSVolume*Mask`).
pub const HFS_VOL_HARDWARE_LOCK_BIT: u32 = 7;
pub const HFS_VOL_UNMOUNTED_BIT: u32 = 8;
pub const HFS_VOL_SPARED_BLOCKS_BIT: u32 = 9;
pub const HFS_VOL_NO_CACHE_REQUIRED_BIT: u32 = 10;
pub const HFS_BOOT_VOLUME_INCONSISTENT_BIT: u32 = 11;
pub const HFS_CATALOG_NODE_IDS_REUSED_BIT: u32 = 12;
pub const HFS_VOL_JOURNALED_BIT: u32 = 13;
pub const HFS_VOL_INCONSISTENT_BIT: u32 = 14;
pub const HFS_VOL_SOFTWARE_LOCK_BIT: u32 = 15;
pub const HFS_VOL_UNUSED_NODE_FIX_BIT: u32 = 31;

pub const HFS_VOL_HARDWARE_LOCK_MASK: u32 = 1u32 << HFS_VOL_HARDWARE_LOCK_BIT;
pub const HFS_VOL_UNMOUNTED_MASK: u32 = 1u32 << HFS_VOL_UNMOUNTED_BIT;
pub const HFS_VOL_SPARED_BLOCKS_MASK: u32 = 1u32 << HFS_VOL_SPARED_BLOCKS_BIT;
pub const HFS_VOL_NO_CACHE_REQUIRED_MASK: u32 = 1u32 << HFS_VOL_NO_CACHE_REQUIRED_BIT;
pub const HFS_BOOT_VOLUME_INCONSISTENT_MASK: u32 = 1u32 << HFS_BOOT_VOLUME_INCONSISTENT_BIT;
pub const HFS_CATALOG_NODE_IDS_REUSED_MASK: u32 = 1u32 << HFS_CATALOG_NODE_IDS_REUSED_BIT;
pub const HFS_VOL_JOURNALED_MASK: u32 = 1u32 << HFS_VOL_JOURNALED_BIT;
pub const HFS_VOL_INCONSISTENT_MASK: u32 = 1u32 << HFS_VOL_INCONSISTENT_BIT;
pub const HFS_VOL_SOFTWARE_LOCK_MASK: u32 = 1u32 << HFS_VOL_SOFTWARE_LOCK_BIT;
pub const HFS_VOL_UNUSED_NODE_FIX_MASK: u32 = 1u32 << HFS_VOL_UNUSED_NODE_FIX_BIT;

/// `BTNodeDescriptor.kind` (`SInt8`).
pub const BT_LEAF_NODE: i8 = -1;
pub const BT_INDEX_NODE: i8 = 0;
pub const BT_HEADER_NODE: i8 = 1;
pub const BT_MAP_NODE: i8 = 2;

/// `BTHeaderRec.attributes` bitflags (`UInt32`).
pub const BT_BAD_CLOSE_MASK: u32 = 0x0000_0001;
pub const BT_BIG_KEYS_MASK: u32 = 0x0000_0002;
pub const BT_VARIABLE_INDEX_KEYS_MASK: u32 = 0x0000_0004;

/// `BTHeaderRec.keyCompareType` (`UInt8`, HFSX / HFS+ Catalog B-Tree).
pub const HFSX_CASE_FOLDING: u8 = 0xCF;
pub const HFSX_BINARY_COMPARE: u8 = 0xBC;
pub const KEY_COMPARE_CASE_FOLDING: u8 = HFSX_CASE_FOLDING;
pub const KEY_COMPARE_BINARY: u8 = HFSX_BINARY_COMPARE;

/// Catalog leaf record types (`SInt16`, TN1150 / `hfs_format.h`).
pub const HFS_PLUS_FOLDER_RECORD: i16 = 0x0001;
pub const HFS_PLUS_FILE_RECORD: i16 = 0x0002;
pub const HFS_PLUS_FOLDER_THREAD_RECORD: i16 = 0x0003;
pub const HFS_PLUS_FILE_THREAD_RECORD: i16 = 0x0004;

pub const RECORD_FOLDER: i16 = HFS_PLUS_FOLDER_RECORD;
pub const RECORD_FILE: i16 = HFS_PLUS_FILE_RECORD;
pub const RECORD_FOLDER_THREAD: i16 = HFS_PLUS_FOLDER_THREAD_RECORD;
pub const RECORD_FILE_THREAD: i16 = HFS_PLUS_FILE_THREAD_RECORD;

/// Catalog file/folder record `flags` bit positions and masks (`UInt16`, `hfs_format.h`).
pub const HFS_FILE_LOCKED_BIT: u16 = 0;
pub const HFS_THREAD_EXISTS_BIT: u16 = 1;
pub const HFS_HAS_ATTRIBUTES_BIT: u16 = 2;
pub const HFS_HAS_SECURITY_BIT: u16 = 3;
pub const HFS_FOLDER_HAS_FOLDER_COUNT_BIT: u16 = 4;
pub const HFS_HAS_LINK_CHAIN_BIT: u16 = 5;
pub const HFS_HAS_CHILD_LINK_BIT: u16 = 6;
pub const HFS_HAS_DATE_ADDED_BIT: u16 = 7;
pub const HFS_FAST_DEV_PINNED_BIT: u16 = 8;
pub const HFS_DO_NOT_FAST_DEV_PIN_BIT: u16 = 9;
pub const HFS_FAST_DEV_CANDIDATE_BIT: u16 = 10;
pub const HFS_AUTO_CANDIDATE_BIT: u16 = 11;

pub const HFS_FILE_LOCKED_MASK: u16 = 1u16 << HFS_FILE_LOCKED_BIT;
pub const HFS_THREAD_EXISTS_MASK: u16 = 1u16 << HFS_THREAD_EXISTS_BIT;
pub const HFS_HAS_ATTRIBUTES_MASK: u16 = 1u16 << HFS_HAS_ATTRIBUTES_BIT;
pub const HFS_HAS_SECURITY_MASK: u16 = 1u16 << HFS_HAS_SECURITY_BIT;
pub const HFS_FOLDER_HAS_FOLDER_COUNT_MASK: u16 = 1u16 << HFS_FOLDER_HAS_FOLDER_COUNT_BIT;
pub const HFS_HAS_LINK_CHAIN_MASK: u16 = 1u16 << HFS_HAS_LINK_CHAIN_BIT;
pub const HFS_HAS_CHILD_LINK_MASK: u16 = 1u16 << HFS_HAS_CHILD_LINK_BIT;
pub const HFS_HAS_DATE_ADDED_MASK: u16 = 1u16 << HFS_HAS_DATE_ADDED_BIT;
pub const HFS_FAST_DEV_PINNED_MASK: u16 = 1u16 << HFS_FAST_DEV_PINNED_BIT;
pub const HFS_DO_NOT_FAST_DEV_PIN_MASK: u16 = 1u16 << HFS_DO_NOT_FAST_DEV_PIN_BIT;
pub const HFS_FAST_DEV_CANDIDATE_MASK: u16 = 1u16 << HFS_FAST_DEV_CANDIDATE_BIT;
pub const HFS_AUTO_CANDIDATE_MASK: u16 = 1u16 << HFS_AUTO_CANDIDATE_BIT;

/// Attributes B-Tree record types (`UInt32`, TN1150 / `hfs_format.h`).
pub const HFS_PLUS_ATTR_INLINE_DATA: u32 = 0x10;
pub const HFS_PLUS_ATTR_FORK_DATA: u32 = 0x20;
pub const HFS_PLUS_ATTR_EXTENTS: u32 = 0x30;

/// Extents Overflow B-Tree fork types (`UInt8`).
pub const HFS_EXTENT_DATA_FORK: u8 = 0x00;
pub const HFS_EXTENT_RESOURCE_FORK: u8 = 0xFF;
pub const FORK_TYPE_DATA: u8 = HFS_EXTENT_DATA_FORK;
pub const FORK_TYPE_RSRC: u8 = HFS_EXTENT_RESOURCE_FORK;

/// HFS+ Finder type/creator codes for file hard links (`'hlnk'` / `'hfs+'`, TN1150 "Hard Links").
pub const HARD_LINK_FILE_TYPE: u32 = 0x686C_6E6B;
pub const HARD_LINK_CREATOR: u32 = 0x6866_732B;
pub const HFS_PRIVATE_METADATA_DIR_NAME: &str = ".HFS+ Private Directory Data\r";
pub const HFS_PRIVATE_FILE_DATA_DIR_NAME: &str = "\0\0\0\0HFS+ Private Data";

/// POSIX / BSD `fileMode` (`st_mode`) file type masks inside `HFSPlusBSDInfo`.
pub const S_IFMT: u16 = 0o170000;
pub const S_IFIFO: u16 = 0o010000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFSOCK: u16 = 0o140000;

/// Darwin `dirent` `d_type` codes.
pub const DT_CHR: u8 = 2;
pub const DT_DIR: u8 = 4;
pub const DT_BLK: u8 = 6;
pub const DT_REG: u8 = 8;
pub const DT_LNK: u8 = 10;

/// Maximum B-Tree traversal depth & symlink resolution hops to guarantee bounded termination.
pub const MAX_BTREE_DEPTH: usize = 16;
pub const MAX_HFS_SYMLINK_HOPS: usize = 16;

/// Bounded Zero-Copy Block, B-Tree Node, Dentry, Path, Directory & `decmpfs` Decompression Caches.
pub const BLOCK_CACHE_CAPACITY: usize = 16_384;
pub const BTREE_NODE_CACHE_CAPACITY: usize = 1_024;
pub const DENTRY_CACHE_CAPACITY: usize = 32_768;
pub const PATH_CACHE_CAPACITY: usize = 16_384;
pub const NEGATIVE_PATH_CACHE_CAPACITY: usize = 16_384;
pub const DIR_CACHE_CAPACITY: usize = 1_024;
pub const DECMPFS_CACHE_MAX_BYTES: usize = 768 * 1024 * 1024;
pub const DECMPFS_CHUNK_SIZE: usize = 65_536;
pub const DECMPFS_LAZY_THRESHOLD_BYTES: u64 = 16 * 1024 * 1024;
pub const DECMPFS_PAGE_SOURCE_LAZY_THRESHOLD_BYTES: u64 = 256 * 1024;
pub const DECMPFS_CHUNK_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
pub const DECMPFS_VOLUME_CHUNK_CACHE_MAX_BYTES: usize = 512 * 1024 * 1024;
pub const DECMPFS_RSRC_TABLE_CACHE_MAX_ENTRIES: usize = 2048;
pub const DECMPFS_SCRATCH_POOL_CAPACITY: usize = 4;
pub const DECMPFS_MAX_UNCOMPRESSED: usize = 256 * 1024 * 1024;
pub const MAX_CLUSTER_READAHEAD_BLOCKS: u32 = 16;

/// Wave 24 Track 3 (Phase 142): TN1150 Journal & Hot Files On-Disk Specification Parity.
/// `JournalInfoBlock.flags` bitmasks (`hfs_format.h`).
pub const K_JI_JOURNAL_IN_FS_MASK: u32 = 0x0000_0001;
pub const K_JI_JOURNAL_ON_OTHER_DEVICE_MASK: u32 = 0x0000_0002;
pub const K_JI_JOURNAL_NEED_INIT_MASK: u32 = 0x0000_0004;

/// `journal_header` magic (`'JNLx'`), endianness sentinel, size, and default journal buffer size.
pub const HFS_JOURNAL_HEADER_MAGIC: u32 = 0x4A4E_4C78;
pub const HFS_JOURNAL_ENDIAN_MAGIC: u32 = 0x1234_5678;
pub const HFS_JOURNAL_HEADER_SIZE: usize = 44;
pub const HFS_JOURNAL_DEFAULT_SIZE: u64 = 8 * 1024 * 1024;

/// Hot Files B-Tree (`HotFilesInfo`) magic (`'HFC '`) and version.
pub const HFS_HOTFILE_MAGIC: u32 = 0x4846_4320;
pub const HFS_HOTFILE_VERSION: u32 = 1;

/// Parses an on-disk TN1150 `journal_header` (`44` bytes), auto-detecting little- vs. big-endian
/// byte order via `endian == HFS_JOURNAL_ENDIAN_MAGIC`.
///
/// On-disk layout:
/// - `+0x00`: `magic: u32` (`HFS_JOURNAL_HEADER_MAGIC` = `'JNLx'`)
/// - `+0x04`: `endian: u32` (`HFS_JOURNAL_ENDIAN_MAGIC` = `0x1234_5678`)
/// - `+0x08`: `start: u64`
/// - `+0x10`: `end: u64`
/// - `+0x18`: `size: u64`
/// - `+0x20`: `blhdr_size: u32`
/// - `+0x24`: `checksum: u32`
/// - `+0x28`: `jhdr_size: u32`
///
/// Returns `Some((is_little_endian, start, end, size, jhdr_size))` if valid; returns `None` on
/// truncated input, invalid magic/endian values, or out-of-bounds ring indices
/// (`size == 0 || start >= size || end > size`).
pub fn parse_hfs_journal_header(buf: &[u8]) -> Option<(bool, u64, u64, u64, u32)> {
    if buf.len() < HFS_JOURNAL_HEADER_SIZE {
        return None;
    }
    let endian_le = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let endian_be = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    let is_le = if endian_le == HFS_JOURNAL_ENDIAN_MAGIC {
        true
    } else if endian_be == HFS_JOURNAL_ENDIAN_MAGIC {
        false
    } else {
        return None;
    };

    let read_u32 = |off: usize| -> u32 {
        let b = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        if is_le {
            u32::from_le_bytes(b)
        } else {
            u32::from_be_bytes(b)
        }
    };
    let read_u64 = |off: usize| -> u64 {
        let b = [
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ];
        if is_le {
            u64::from_le_bytes(b)
        } else {
            u64::from_be_bytes(b)
        }
    };

    let magic = read_u32(0);
    if magic != HFS_JOURNAL_HEADER_MAGIC {
        return None;
    }
    let start = read_u64(8);
    let end = read_u64(16);
    let size = read_u64(24);
    let jhdr_size = read_u32(40);
    if size == 0 || start >= size || end > size {
        return None;
    }
    Some((is_le, start, end, size, jhdr_size))
}
