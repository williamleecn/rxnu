//! Apple Technical Note TN1150 (`HFS Plus Volume Format`) Constants, Record Types & Cache Capacities.

/// Big-Endian HFS+ Volume Signature `'H+'` (`0x482B`, version 4) and HFSX `'HX'` (`0x4858`, version 5).
pub const HFS_PLUS_SIGNATURE: u16 = 0x482B;
pub const HFSX_SIGNATURE: u16 = 0x4858;
pub const HFS_PLUS_VERSION: u16 = 4;
pub const HFSX_VERSION: u16 = 5;

/// Byte offset of `HFSPlusVolumeHeader` from the start of the HFS+ partition (`+0x400`).
pub const VOLUME_HEADER_BYTE_OFFSET: u64 = 1024;
pub const VOLUME_HEADER_SIZE: usize = 512;

/// Reserved HFS+ Catalog Node IDs (`HFSCatalogNodeID`, TN1150 "Catalog File").
pub const CNID_ROOT_PARENT: u32 = 1;
pub const CNID_ROOT_FOLDER: u32 = 2;
pub const CNID_EXTENTS_FILE: u32 = 3;
pub const CNID_CATALOG_FILE: u32 = 4;
pub const CNID_BAD_BLOCKS_FILE: u32 = 5;
pub const CNID_ALLOCATION_FILE: u32 = 6;
pub const CNID_STARTUP_FILE: u32 = 7;
pub const CNID_ATTRIBUTES_FILE: u32 = 8;

/// `BTNodeDescriptor.kind` (`SInt8`).
pub const BT_LEAF_NODE: i8 = -1;
pub const BT_INDEX_NODE: i8 = 0;
pub const BT_HEADER_NODE: i8 = 1;
pub const BT_MAP_NODE: i8 = 2;

/// `BTHeaderRec.attributes` bitflags (`UInt32`).
pub const BT_BIG_KEYS_MASK: u32 = 0x0000_0002;
pub const BT_VARIABLE_INDEX_KEYS_MASK: u32 = 0x0000_0004;

/// `BTHeaderRec.keyCompareType` (`UInt8`, HFSX / HFS+ Catalog B-Tree).
pub const KEY_COMPARE_CASE_FOLDING: u8 = 0xCF;
pub const KEY_COMPARE_BINARY: u8 = 0xBC;

/// Catalog leaf record types (`SInt16`, TN1150).
pub const RECORD_FOLDER: i16 = 0x0001;
pub const RECORD_FILE: i16 = 0x0002;
pub const RECORD_FOLDER_THREAD: i16 = 0x0003;
pub const RECORD_FILE_THREAD: i16 = 0x0004;

/// Extents Overflow B-Tree fork types (`UInt8`).
pub const FORK_TYPE_DATA: u8 = 0x00;
pub const FORK_TYPE_RSRC: u8 = 0xFF;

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
