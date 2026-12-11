//! APFS On-Disk Format Magic Numbers, Object Types, Volume Roles & Inode Mode Constants.

pub const APFS_BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_APFS_BLOCK: u64 = 8; // 4096 / 512
pub const NX_MAGIC: u32 = 0x4253_584E; // 'BSXN' LE ("NXSB")
pub const APFS_MAGIC: u32 = 0x4253_5041; // 'BSPA' LE ("APSB")

pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = 0x8000_0001;
pub const OBJECT_TYPE_BTREE: u32 = 0x8000_0002;
pub const OBJECT_TYPE_BTREE_NODE: u32 = 0x0000_0003;
pub const OBJECT_TYPE_OMAP: u32 = 0x8000_000B;
pub const OBJECT_TYPE_FS: u32 = 0x0000_000D;

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;

pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_XATTR: u8 = 4;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;
pub const APFS_TYPE_SYMLINK_TARGET: u8 = 10;

/// Offset of `apfs_role` (`uint16_t`) inside `apfs_superblock_t` (`0x2BC`, immediately preceding `apfs_volname` at `0x2C0`).
pub const APSB_ROLE_OFFSET: usize = 0x2BC;

pub const APFS_VOL_ROLE_NONE: u16 = 0x0000;
pub const APFS_VOL_ROLE_SYSTEM: u16 = 0x0001;
pub const APFS_VOL_ROLE_USER: u16 = 0x0002;
pub const APFS_VOL_ROLE_RECOVERY: u16 = 0x0004;
pub const APFS_VOL_ROLE_VM: u16 = 0x0008;
pub const APFS_VOL_ROLE_PREBOOT: u16 = 0x0010;
pub const APFS_VOL_ROLE_INSTALLER: u16 = 0x0020;
pub const APFS_VOL_ROLE_DATA: u16 = 0x0040;
pub const APFS_VOL_ROLE_BASEBAND: u16 = 0x0080;

pub const APFS_ROOT_DIR_OID: u64 = 2;
pub const S_IFMT: u16 = 0o170000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;
