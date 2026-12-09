//! APFS On-Disk Format Magic Numbers, Object Types & Inode Mode Constants.

pub const APFS_BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_APFS_BLOCK: u64 = 8; // 4096 / 512
pub const NX_MAGIC: u32 = 0x4253_584E;      // 'BSXN' LE ("NXSB")
pub const APFS_MAGIC: u32 = 0x4253_5041;    // 'BSPA' LE ("APSB")

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x8000_0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x8000_0002;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x0000_0003;
pub const OBJECT_TYPE_OMAP: u32 = 0x8000_000B;
pub const OBJECT_TYPE_FS: u32 = 0x0000_000D;

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;

pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;
pub const APFS_TYPE_SYMLINK_TARGET: u8 = 10;

pub const APFS_ROOT_DIR_OID: u64 = 2;
pub const S_IFMT: u16 = 0o170000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;
