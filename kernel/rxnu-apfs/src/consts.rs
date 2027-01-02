//! Apple APFS On-Disk Format Magic Numbers, Object Types, B-Tree Flags,
//! FS Record Types, Spaceman Constants, Volume Roles & POSIX Mode Bits.
//!
//! Reference: Apple APFS Reference & macOS `apfs.kext` on-disk specification.
//! Legacy `RXNU-APFS-Lite` compatibility constants are preserved alongside
//! spec-compliant Apple APFS constants so both legacy tiny partitions and
//! native Apple APFS containers are supported cleanly.

pub const APFS_BLOCK_SIZE: usize = 4096;
pub const SECTORS_PER_APFS_BLOCK: u64 = 8; // 4096 / 512

pub const NX_MAGIC: u32 = 0x4253_584E; // 'BSXN' LE ("NXSB")
pub const APFS_MAGIC: u32 = 0x4253_5041; // 'BSPA' LE ("APSB")

// Object Header (obj_phys_t, 32 bytes)
pub const OBJ_PHYS_SIZE: usize = 0x20;
pub const OBJECT_TYPE_MASK: u32 = 0x0000_FFFF;
pub const OBJECT_TYPE_FLAGS_MASK: u32 = 0xFFFF_0000;
pub const OBJ_STORAGETYPE_MASK: u32 = 0xC000_0000;
pub const OBJ_VIRTUAL: u32 = 0x0000_0000;
pub const OBJ_PHYSICAL: u32 = 0x4000_0000;
pub const OBJ_EPHEMERAL: u32 = 0x8000_0000;
pub const OBJ_NOHEADER: u32 = 0x2000_0000;
pub const OBJ_ENCRYPTED: u32 = 0x1000_0000;
pub const OBJ_NONPERSISTENT: u32 = 0x0800_0000;

// Raw Object Types (low 16 bits of o_type / o_subtype)
pub const OBJ_TYPE_NX_SUPERBLOCK: u32 = 0x0001;
pub const OBJ_TYPE_BTREE: u32 = 0x0002;
pub const OBJ_TYPE_BTREE_NODE: u32 = 0x0003;
pub const OBJ_TYPE_SPACEMAN: u32 = 0x0005;
pub const OBJ_TYPE_SPACEMAN_CAB: u32 = 0x0006;
pub const OBJ_TYPE_SPACEMAN_CIB: u32 = 0x0007;
pub const OBJ_TYPE_SPACEMAN_BITMAP: u32 = 0x0008;
pub const OBJ_TYPE_SPACEMAN_FREE_QUEUE: u32 = 0x0009;
pub const OBJ_TYPE_EXTENT_LIST_TREE: u32 = 0x000A;
pub const OBJ_TYPE_OMAP: u32 = 0x000B;
pub const OBJ_TYPE_CHECKPOINT_MAP: u32 = 0x000C;
pub const OBJ_TYPE_FS: u32 = 0x000D;
pub const OBJ_TYPE_FSTREE: u32 = 0x000E;
pub const OBJ_TYPE_BLOCKREFTREE: u32 = 0x000F;
pub const OBJ_TYPE_SNAPMETATREE: u32 = 0x0010;
pub const OBJ_TYPE_NX_REAPER: u32 = 0x0011;
pub const OBJ_TYPE_NX_REAP_LIST: u32 = 0x0012;
pub const OBJ_TYPE_OMAP_SNAPSHOT: u32 = 0x0013;
pub const OBJ_TYPE_EFI_JUMPSTART: u32 = 0x0014;
pub const OBJ_TYPE_FUSION_MIDDLE_TREE: u32 = 0x0015;
pub const OBJ_TYPE_NX_FUSION_WBC: u32 = 0x0016;
pub const OBJ_TYPE_NX_FUSION_WBC_LIST: u32 = 0x0017;
pub const OBJ_TYPE_ER_STATE: u32 = 0x0018;
pub const OBJ_TYPE_GBITMAP: u32 = 0x0019;
pub const OBJ_TYPE_GBITMAP_TREE: u32 = 0x001A;
pub const OBJ_TYPE_GBITMAP_BLOCK: u32 = 0x001B;
pub const OBJ_TYPE_ER_RECOVERY_BLOCK: u32 = 0x001C;
pub const OBJ_TYPE_SNAP_META_EXT: u32 = 0x001D;
pub const OBJ_TYPE_INTEGRITY_META: u32 = 0x001E;
pub const OBJ_TYPE_FEXT_TREE: u32 = 0x001F;
pub const OBJ_TYPE_RESERVED_20: u32 = 0x0020;

// Combined Storage + Type Constants (Apple Spec + Legacy Compat)
pub const OBJECT_TYPE_NX_SUPERBLOCK: u32 = OBJ_EPHEMERAL | OBJ_TYPE_NX_SUPERBLOCK; // 0x8000_0001
pub const OBJECT_TYPE_BTREE: u32 = OBJ_EPHEMERAL | OBJ_TYPE_BTREE; // 0x8000_0002 (legacy/ephemeral)
pub const OBJECT_TYPE_BTREE_PHYS: u32 = OBJ_PHYSICAL | OBJ_TYPE_BTREE; // 0x4000_0002
pub const OBJECT_TYPE_BTREE_VIRT: u32 = OBJ_VIRTUAL | OBJ_TYPE_BTREE; // 0x0000_0002
pub const OBJECT_TYPE_BTREE_NODE: u32 = OBJ_VIRTUAL | OBJ_TYPE_BTREE_NODE; // 0x0000_0003
pub const OBJECT_TYPE_BTREE_NODE_PHYS: u32 = OBJ_PHYSICAL | OBJ_TYPE_BTREE_NODE; // 0x4000_0003
pub const OBJECT_TYPE_SPACEMAN: u32 = OBJ_EPHEMERAL | OBJ_TYPE_SPACEMAN; // 0x8000_0005
pub const OBJECT_TYPE_SPACEMAN_CAB: u32 = OBJ_PHYSICAL | OBJ_TYPE_SPACEMAN_CAB; // 0x4000_0006
pub const OBJECT_TYPE_SPACEMAN_CIB: u32 = OBJ_PHYSICAL | OBJ_TYPE_SPACEMAN_CIB; // 0x4000_0007
pub const OBJECT_TYPE_OMAP: u32 = OBJ_EPHEMERAL | OBJ_TYPE_OMAP; // 0x8000_000B (legacy)
pub const OBJECT_TYPE_OMAP_PHYS: u32 = OBJ_PHYSICAL | OBJ_TYPE_OMAP; // 0x4000_000B (Apple spec)
pub const OBJECT_TYPE_CHECKPOINT_MAP: u32 = OBJ_PHYSICAL | OBJ_TYPE_CHECKPOINT_MAP; // 0x4000_000C
pub const OBJECT_TYPE_FS: u32 = OBJ_VIRTUAL | OBJ_TYPE_FS; // 0x0000_000D
pub const OBJECT_TYPE_NX_REAPER: u32 = OBJ_EPHEMERAL | OBJ_TYPE_NX_REAPER; // 0x8000_0011

// B-Tree Node & Info Constants
pub const BTREE_NODE_HEADER_SIZE: usize = 0x38;
pub const BTREE_INFO_SIZE: usize = 0x28; // 40 bytes trailer at end of root node

pub const BTNODE_ROOT: u16 = 0x0001;
pub const BTNODE_LEAF: u16 = 0x0002;
pub const BTNODE_FIXED_KV_SIZE: u16 = 0x0004;
pub const BTNODE_HASHED: u16 = 0x0008;
pub const BTNODE_NOHEADER: u16 = 0x0010;
pub const BTNODE_CHECK_KOFF_INVAL: u16 = 0x8000;

pub const BTREE_UINT64_KEYS: u32 = 0x0000_0001;
pub const BTREE_SEQUENTIAL_INSERT: u32 = 0x0000_0002;
pub const BTREE_ALLOW_GHOSTS: u32 = 0x0000_0004;
pub const BTREE_EPHEMERAL: u32 = 0x0000_0008;
pub const BTREE_PHYSICAL: u32 = 0x0000_0010;
pub const BTREE_NONPERSISTENT: u32 = 0x0000_0020;
pub const BTREE_KV_NONALIGNED: u32 = 0x0000_0040;
pub const BTREE_HASHED: u32 = 0x0000_0080;
pub const BTREE_NOHEADER: u32 = 0x0000_0100;

pub const BTOFF_INVALID: u16 = 0xFFFF;
pub const BTOFF_GHOST: u16 = 0xFFFE;

// OMAP Constants
pub const OMAP_MANUALLY_MANAGED: u32 = 0x0000_0001;
pub const OMAP_VAL_DELETED: u32 = 0x0000_0001;
pub const OMAP_VAL_SAVED: u32 = 0x0000_0002;
pub const OMAP_VAL_ENCRYPTED: u32 = 0x0000_0004;
pub const OMAP_VAL_NOHEADER: u32 = 0x0000_0008;
pub const OMAP_VAL_CRYPTO_GENERATION: u32 = 0x0000_0010;

// Checkpoint Map Flags
pub const CHECKPOINT_MAP_LAST: u32 = 0x0000_0001;

// Container Superblock Constants
pub const NX_MAX_FILE_SYSTEMS: usize = 100;
pub const NX_FEATURE_DEFRAG: u64 = 0x0000_0000_0000_0001;
pub const NX_FEATURE_LCFD: u64 = 0x0000_0000_0000_0002;
pub const NX_SUPPORTED_FEATURES_MASK: u64 = NX_FEATURE_DEFRAG | NX_FEATURE_LCFD;
pub const NX_ROCOMPAT_MASK: u64 = 0;
pub const NX_INCOMPAT_VERSION1: u64 = 0x0000_0000_0000_0001;
pub const NX_INCOMPAT_VERSION2: u64 = 0x0000_0000_0000_0002;
pub const NX_INCOMPAT_FUSION: u64 = 0x0000_0000_0000_0100;
pub const NX_SUPPORTED_INCOMPAT_MASK: u64 = NX_INCOMPAT_VERSION2 | NX_INCOMPAT_FUSION;
pub const NX_RESERVED_1: u64 = 0x0000_0000_0000_0001;
pub const NX_RESERVED_2: u64 = 0x0000_0000_0000_0002;
pub const NX_CRYPTO_SW: u64 = 0x0000_0000_0000_0004;
pub const NX_CNTR_OBJ_CKSUM_SET: usize = 0;
pub const NX_CNTR_OBJ_CKSUM_FAIL: usize = 1;
pub const NX_NUM_COUNTERS: usize = 32;
pub const NX_EPH_MIN_BLOCK_COUNT: u32 = 4;
pub const NX_XP_DESC_IS_BTREE_FLAG: u32 = 0x8000_0000;
pub const NX_EPH_INFO_VERSION_1: u64 = 1;
pub const NX_REAPER_STATE_BUF_SIZE: u32 = (APFS_BLOCK_SIZE - 0x70) as u32; // 0x0F90

// Spaceman Constants
pub const SM_FLAG_VERSIONED: u32 = 0x0000_0001;
pub const SM_BLOCKS_PER_CHUNK: u32 = (APFS_BLOCK_SIZE * 8) as u32; // 32768
pub const SM_CHUNKS_PER_CIB: u32 = ((APFS_BLOCK_SIZE - 0x28) / 32) as u32; // 126
pub const SM_CIBS_PER_CAB: u32 = ((APFS_BLOCK_SIZE - 0x28) / 8) as u32; // 507
pub const SM_STRUCT_SIZE: u32 = 0x09D8;
pub const SM_IP_BM_TX_MULTIPLIER: u32 = 16;
pub const SM_IP_BM_FREE_SENTINEL: u16 = 0xFFFF;
pub const SM_VERSION: u32 = 1;

// FS Tree Record Types (high 4 bits of j_key_t.obj_id_and_type)
pub const APFS_TYPE_SNAP_METADATA: u8 = 1;
pub const APFS_TYPE_EXTENT: u8 = 2;
pub const APFS_TYPE_INODE: u8 = 3;
pub const APFS_TYPE_XATTR: u8 = 4;
pub const APFS_TYPE_SIBLING_LINK: u8 = 5;
pub const APFS_TYPE_DSTREAM_ID: u8 = 6;
pub const APFS_TYPE_CRYPTO_STATE: u8 = 7;
pub const APFS_TYPE_FILE_EXTENT: u8 = 8;
pub const APFS_TYPE_DIR_REC: u8 = 9;
pub const APFS_TYPE_DIR_STATS: u8 = 10;
/// Legacy RXNU-APFS-Lite symlink record type (real Apple APFS stores symlinks in
/// `APFS_TYPE_XATTR` named `com.apple.fs.symlink`, while type 10 is `DIR_STATS`).
pub const APFS_TYPE_SYMLINK_TARGET: u8 = 10;
pub const APFS_TYPE_SNAP_NAME: u8 = 11;
pub const APFS_TYPE_SIBLING_MAP: u8 = 12;
pub const APFS_TYPE_FILE_INFO: u8 = 13;

pub const OBJ_ID_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
pub const OBJ_TYPE_SHIFT: u32 = 60;

// Inode Extended Field Types (xf_blob_t / x_field_t)
pub const INO_EXT_TYPE_SNAP_XID: u8 = 1;
pub const INO_EXT_TYPE_DELTA_TREE_OID: u8 = 2;
pub const INO_EXT_TYPE_DOCUMENT_ID: u8 = 3;
pub const INO_EXT_TYPE_NAME: u8 = 4;
pub const INO_EXT_TYPE_PREV_FSIZE: u8 = 5;
pub const INO_EXT_TYPE_RESERVED_6: u8 = 6;
pub const INO_EXT_TYPE_FINDER_INFO: u8 = 7;
pub const INO_EXT_TYPE_DSTREAM: u8 = 8;
pub const INO_EXT_TYPE_RESERVED_9: u8 = 9;
pub const INO_EXT_TYPE_DIR_STATS_KEY: u8 = 10;
pub const INO_EXT_TYPE_FS_UUID: u8 = 11;
pub const INO_EXT_TYPE_RESERVED_12: u8 = 12;
pub const INO_EXT_TYPE_SPARSE_BYTES: u8 = 13;
pub const INO_EXT_TYPE_RDEV: u8 = 14;
pub const INO_EXT_TYPE_PURGEABLE_FLAGS: u8 = 15;
pub const INO_EXT_TYPE_ORIG_SYNC_ROOT_ID: u8 = 16;

// x_field_t flags
pub const XF_DATA_DEPENDENT: u8 = 0x01;
pub const XF_DO_NOT_COPY: u8 = 0x02;
pub const XF_RESERVED_4: u8 = 0x04;
pub const XF_CHILDREN_INHERIT: u8 = 0x08;
pub const XF_USER_FIELD: u8 = 0x10;
pub const XF_SYSTEM_FIELD: u8 = 0x20;
pub const XF_RESERVED_40: u8 = 0x40;
pub const XF_RESERVED_80: u8 = 0x80;

// Directory Record Extended Field Types
pub const DREC_EXT_TYPE_SIBLING_ID: u8 = 1;

// Xattr Flags & Built-in Names
pub const XATTR_DATA_STREAM: u16 = 0x0001;
pub const XATTR_DATA_EMBEDDED: u16 = 0x0002;
pub const XATTR_FILE_SYSTEM_OWNED: u16 = 0x0004;
pub const XATTR_RESERVED_8: u16 = 0x0008;
pub const XATTR_MAX_EMBEDDED_SIZE: usize = 3804;
pub const APFS_SYMLINK_XATTR_NAME: &str = "com.apple.fs.symlink";
pub const APFS_DECMPFS_XATTR_NAME: &str = "com.apple.decmpfs";
pub const APFS_RSRC_FORK_XATTR_NAME: &str = "com.apple.ResourceFork";

// BSD Flags & Apple `com.apple.decmpfs` Transparent Decompression Constants
pub const APFS_UF_COMPRESSED: u32 = 0x0000_0020;
pub const DECMPFS_MAGIC: u32 = 0x636D_7066; // "cmpf" LE
pub const DECMPFS_CHUNK_SIZE: usize = 65_536;
/// Compressed files `<= 256 KiB` decompress in 1 batched ResourceFork read into `full_files` LRU;
/// larger files (`256 KiB..4 GiB` Mach-O frameworks & `dyld_shared_cache`) stream lazily per `64 KiB` chunk!
pub const DECMPFS_EAGER_FILE_MAX_BYTES: u64 = 256 * 1024;
/// Upper bound on uncompressed logical file size (`4 GiB`) so split `dyld_shared_cache` files load cleanly.
pub const DECMPFS_MAX_UNCOMPRESSED: u64 = 4 * 1024 * 1024 * 1024;
pub const DECMPFS_FULL_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DECMPFS_CHUNK_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
pub const DECMPFS_TABLE_CACHE_CAPACITY: usize = 256;
pub const DECMPFS_HEADER_CACHE_CAPACITY: usize = 4_096;
pub const EXTENT_CACHE_CAPACITY: usize = 16_384;
pub const PATH_CACHE_CAPACITY: usize = 16_384;
pub const DIR_CACHE_CAPACITY: usize = 4_096;
pub const OMAP_CACHE_CAPACITY: usize = 16_384;
pub const DENTRY_CACHE_CAPACITY: usize = 16_384;
pub const INODE_CACHE_CAPACITY: usize = 16_384;

// Physical Extent Kinds (high 4 bits of phys_ext_val.len_and_kind)
pub const APFS_KIND_NEW: u64 = 1;
pub const APFS_KIND_UPDATE: u64 = 2;
pub const APFS_KIND_DEAD: u64 = 3;
pub const PEXT_LEN_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
pub const FILE_EXTENT_LEN_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

// Volume Superblock (`apfs_superblock_t`) Offsets & Flags
/// Exact Apple APFS spec offset of `apfs_role` (`u16`) inside `apfs_superblock_t`.
pub const APSB_ROLE_OFFSET: usize = 0x3C4;
/// Legacy `RXNU-APFS-Lite` role offset (retained for backward compatibility with old test fixtures).
pub const LEGACY_APSB_ROLE_OFFSET: usize = 0x2BC;
pub const APSB_VOLNAME_OFFSET: usize = 0x2C0;
pub const APSB_VOLNAME_LEN: usize = 256;
pub const APFS_MODIFIED_NAMELEN: usize = 32;
pub const APFS_MAX_HIST: usize = 8;
pub const APFS_VOLNAME_LEN: usize = 256;

pub const APFS_FEATURE_DEFRAG_PRERELEASE: u64 = 0x0000_0001;
pub const APFS_FEATURE_HARDLINK_MAP_RECORDS: u64 = 0x0000_0002;
pub const APFS_FEATURE_DEFRAG: u64 = 0x0000_0004;
pub const APFS_FEATURE_STRICTATIME: u64 = 0x0000_0008;
pub const APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE: u64 = 0x0000_0010;
pub const APFS_ROCOMPAT_MASK: u64 = 0;
pub const APFS_SUPPORTED_FEATURES_MASK: u64 = APFS_FEATURE_DEFRAG_PRERELEASE
    | APFS_FEATURE_HARDLINK_MAP_RECORDS
    | APFS_FEATURE_DEFRAG
    | APFS_FEATURE_STRICTATIME
    | APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE;

pub const APFS_INCOMPAT_CASE_INSENSITIVE: u64 = 0x0000_0001;
pub const APFS_INCOMPAT_DATALESS_SNAPS: u64 = 0x0000_0002;
pub const APFS_INCOMPAT_ENC_ROLLED: u64 = 0x0000_0004;
pub const APFS_INCOMPAT_NORMALIZATION_INSENSITIVE: u64 = 0x0000_0008;
pub const APFS_INCOMPAT_INCOMPLETE_RESTORE: u64 = 0x0000_0010;
pub const APFS_INCOMPAT_SEALED_VOLUME: u64 = 0x0000_0020;
pub const APFS_SUPPORTED_INCOMPAT_MASK: u64 = APFS_INCOMPAT_CASE_INSENSITIVE
    | APFS_INCOMPAT_DATALESS_SNAPS
    | APFS_INCOMPAT_ENC_ROLLED
    | APFS_INCOMPAT_NORMALIZATION_INSENSITIVE
    | APFS_INCOMPAT_INCOMPLETE_RESTORE
    | APFS_INCOMPAT_SEALED_VOLUME;

pub const APFS_FS_UNENCRYPTED: u64 = 0x0000_0001;
pub const APFS_FS_RESERVED_2: u64 = 0x0000_0002;
pub const APFS_FS_RESERVED_4: u64 = 0x0000_0004;
pub const APFS_FS_ONEKEY: u64 = 0x0000_0008;
pub const APFS_FS_SPILLEDOVER: u64 = 0x0000_0010;
pub const APFS_FS_RUN_SPILLOVER_CLEANER: u64 = 0x0000_0020;
pub const APFS_FS_ALWAYS_CHECK_EXTENTREF: u64 = 0x0000_0040;
pub const APFS_FS_SECONDARY_CRYPTO: u64 = 0x0000_0080;
pub const APFS_FS_CRYPTOFLAGS: u64 = APFS_FS_UNENCRYPTED | APFS_FS_ONEKEY;

// Inode Internal Flags (Apple APFS Reference)
pub const INODE_IS_APFS_PRIVATE: u64 = 0x0000_0001;
pub const INODE_MAINTAIN_DIR_STATS: u64 = 0x0000_0002;
pub const INODE_DIR_STATS_ORIGIN: u64 = 0x0000_0004;
pub const INODE_PROT_CLASS_EXPLICIT: u64 = 0x0000_0008;
pub const INODE_WAS_CLONED: u64 = 0x0000_0010;
pub const INODE_HAS_SECURITY_EA: u64 = 0x0000_0040;
pub const INODE_BEING_TRUNCATED: u64 = 0x0000_0080;
pub const INODE_HAS_FINDER_INFO: u64 = 0x0000_0100;
pub const INODE_IS_SPARSE: u64 = 0x0000_0200;
pub const INODE_WAS_EVER_CLONED: u64 = 0x0000_0400;
pub const INODE_ACTIVE_FILE_TRIMMED: u64 = 0x0000_0800;
pub const INODE_PINNED_TO_MAIN: u64 = 0x0000_1000;
pub const INODE_PINNED_TO_TIER2: u64 = 0x0000_2000;
pub const INODE_HAS_RSRC_FORK: u64 = 0x0000_4000;
pub const INODE_NO_RSRC_FORK: u64 = 0x0000_8000;
pub const INODE_FAST_PROMOTE: u64 = 0x0002_0000;
pub const INODE_HAS_UNCOMPRESSED_SIZE: u64 = 0x0004_0000;
pub const INODE_IS_PURGEABLE: u64 = 0x0008_0000;
pub const INODE_WANTS_TO_BE_PURGEABLE: u64 = 0x0010_0000;
pub const INODE_IS_SYNC_ROOT: u64 = 0x0020_0000;
pub const INODE_SNAPSHOT_COW_EXEMPTION: u64 = 0x0040_0000;
pub const INODE_HAS_ATTRIBUTION_TAG: u64 = 0x1000_0000;
pub const INODE_INHERITED_INTERNAL_FLAGS: u64 =
    INODE_MAINTAIN_DIR_STATS | INODE_SNAPSHOT_COW_EXEMPTION;
pub const INODE_CLONED_INTERNAL_FLAGS: u64 = INODE_HAS_RSRC_FORK
    | INODE_NO_RSRC_FORK
    | INODE_HAS_FINDER_INFO
    | INODE_SNAPSHOT_COW_EXEMPTION;

// Snapshot Meta Flags
pub const SNAP_META_PENDING_DATALESS: u32 = 0x0000_0001;
pub const SNAP_META_MERGE_IN_PROGRESS: u32 = 0x0000_0002;

// File Extent Flags
pub const FEXT_CRYPTO_ID_IS_TWEAK: u64 = 0x01;

// File Info Data Hash Types (`j_file_info_t`)
pub const APFS_FILE_INFO_DATA_HASH: u8 = 1;
pub const APFS_HASH_INVALID: u8 = 0;
pub const APFS_HASH_SHA256: u8 = 0x1;
pub const APFS_HASH_SHA512_256: u8 = 0x2;
pub const APFS_HASH_SHA384: u8 = 0x3;
pub const APFS_HASH_SHA512: u8 = 0x4;

// Content Protection Classes (`cp_key_class_t`)
pub const PROTECTION_CLASS_DIR_NONE: u32 = 0;
pub const PROTECTION_CLASS_A: u32 = 1;
pub const PROTECTION_CLASS_B: u32 = 2;
pub const PROTECTION_CLASS_C: u32 = 3;
pub const PROTECTION_CLASS_D: u32 = 4;
pub const PROTECTION_CLASS_F: u32 = 6;
pub const PROTECTION_CLASS_M: u32 = 14;

// Volume Roles
pub const APFS_VOLUME_ENUM_SHIFT: u16 = 6;
pub const APFS_VOL_ROLE_NONE: u16 = 0x0000;
pub const APFS_VOL_ROLE_SYSTEM: u16 = 0x0001;
pub const APFS_VOL_ROLE_USER: u16 = 0x0002;
pub const APFS_VOL_ROLE_RECOVERY: u16 = 0x0004;
pub const APFS_VOL_ROLE_VM: u16 = 0x0008;
pub const APFS_VOL_ROLE_PREBOOT: u16 = 0x0010;
pub const APFS_VOL_ROLE_INSTALLER: u16 = 0x0020;
pub const APFS_VOL_ROLE_DATA: u16 = 0x0040;
pub const APFS_VOL_ROLE_BASEBAND: u16 = 0x0080;
pub const APFS_VOL_ROLE_UPDATE: u16 = 0x00C0;
pub const APFS_VOL_ROLE_XART: u16 = 0x0100;
pub const APFS_VOL_ROLE_HARDWARE: u16 = 0x0140;
pub const APFS_VOL_ROLE_BACKUP: u16 = 0x0180;
pub const APFS_VOL_ROLE_RESERVED_200: u16 = 0x0200;
pub const APFS_VOL_ROLE_ENTERPRISE: u16 = 0x0240;
pub const APFS_VOL_ROLE_PRELOGIN: u16 = 11 << APFS_VOLUME_ENUM_SHIFT; // 0x02C0
pub const APFS_VOL_ROLES_VALID_MASK: u16 = APFS_VOL_ROLE_SYSTEM
    | APFS_VOL_ROLE_USER
    | APFS_VOL_ROLE_RECOVERY
    | APFS_VOL_ROLE_VM
    | APFS_VOL_ROLE_PREBOOT
    | APFS_VOL_ROLE_INSTALLER
    | APFS_VOL_ROLE_DATA
    | APFS_VOL_ROLE_BASEBAND
    | APFS_VOL_ROLE_UPDATE
    | APFS_VOL_ROLE_XART
    | APFS_VOL_ROLE_HARDWARE
    | APFS_VOL_ROLE_BACKUP
    | APFS_VOL_ROLE_ENTERPRISE
    | APFS_VOL_ROLE_PRELOGIN;

/// Returns the human-readable Apple APFS role name for `role`.
pub const fn apfs_volume_role_name(role: u16) -> &'static str {
    match role {
        APFS_VOL_ROLE_NONE => "None",
        APFS_VOL_ROLE_SYSTEM => "System",
        APFS_VOL_ROLE_USER => "User",
        APFS_VOL_ROLE_RECOVERY => "Recovery",
        APFS_VOL_ROLE_VM => "VM",
        APFS_VOL_ROLE_PREBOOT => "Preboot",
        APFS_VOL_ROLE_INSTALLER => "Installer",
        APFS_VOL_ROLE_DATA => "Data",
        APFS_VOL_ROLE_BASEBAND => "Baseband",
        APFS_VOL_ROLE_UPDATE => "Update",
        APFS_VOL_ROLE_XART => "xART",
        APFS_VOL_ROLE_HARDWARE => "Hardware",
        APFS_VOL_ROLE_BACKUP => "Backup",
        APFS_VOL_ROLE_ENTERPRISE => "Enterprise",
        APFS_VOL_ROLE_PRELOGIN => "Prelogin",
        _ => "Unknown",
    }
}

// Reserved Inode Numbers (Apple APFS Spec)
pub const APFS_ROOT_DIR_PARENT_OID: u64 = 1;
pub const APFS_ROOT_DIR_OID: u64 = 2;
pub const APFS_PRIVATE_DIR_OID: u64 = 3;
pub const APFS_MIN_USER_INO_NUM: u64 = 16;

// POSIX Mode & Directory Entry Type Constants
pub const S_IFMT: u16 = 0o170000;
pub const S_IFIFO: u16 = 0o010000;
pub const S_IFCHR: u16 = 0o020000;
pub const S_IFDIR: u16 = 0o040000;
pub const S_IFBLK: u16 = 0o060000;
pub const S_IFREG: u16 = 0o100000;
pub const S_IFLNK: u16 = 0o120000;
pub const S_IFSOCK: u16 = 0o140000;

pub const DT_UNKNOWN: u16 = 0;
pub const DT_FIFO: u16 = 1;
pub const DT_CHR: u16 = 2;
pub const DT_DIR: u16 = 4;
pub const DT_BLK: u16 = 6;
pub const DT_REG: u16 = 8;
pub const DT_LNK: u16 = 10;
pub const DT_SOCK: u16 = 12;
pub const DREC_TYPE_MASK: u16 = 0x000F;

// Default Bounded Block Cache Capacity (blocks * 4 KiB = 2 MiB)
pub const DEFAULT_BLOCK_CACHE_CAPACITY: usize = 512;
/// Minimum partition size (in 4 KiB blocks) required to format a full native Apple APFS container
/// (checkpoint desc/data rings + internal pool + bitmaps + metadata + user data).
pub const MIN_NATIVE_APFS_BLOCKS: u64 = 256;

// Wave 24 Track 3 (Phase 142): Extended Object Types, EFI Jumpstart, Fusion, Reaper & Integrity
// Combined Storage + Type Constants (Wave 24 additions; low 16 bits match OBJ_TYPE_*)
pub const OBJECT_TYPE_NX_REAP_LIST: u32 = OBJ_PHYSICAL | OBJ_TYPE_NX_REAP_LIST;
pub const OBJECT_TYPE_OMAP_SNAPSHOT: u32 = OBJ_PHYSICAL | OBJ_TYPE_OMAP_SNAPSHOT;
pub const OBJECT_TYPE_EFI_JUMPSTART: u32 = OBJ_PHYSICAL | OBJ_TYPE_EFI_JUMPSTART;
pub const OBJECT_TYPE_FUSION_MIDDLE_TREE: u32 = OBJ_PHYSICAL | OBJ_TYPE_FUSION_MIDDLE_TREE;
pub const OBJECT_TYPE_NX_FUSION_WBC: u32 = OBJ_EPHEMERAL | OBJ_TYPE_NX_FUSION_WBC;
pub const OBJECT_TYPE_NX_FUSION_WBC_LIST: u32 = OBJ_PHYSICAL | OBJ_TYPE_NX_FUSION_WBC_LIST;
pub const OBJECT_TYPE_ER_STATE: u32 = OBJ_EPHEMERAL | OBJ_TYPE_ER_STATE;
pub const OBJECT_TYPE_GBITMAP: u32 = OBJ_PHYSICAL | OBJ_TYPE_GBITMAP;
pub const OBJECT_TYPE_GBITMAP_TREE: u32 = OBJ_PHYSICAL | OBJ_TYPE_GBITMAP_TREE;
pub const OBJECT_TYPE_GBITMAP_BLOCK: u32 = OBJ_PHYSICAL | OBJ_TYPE_GBITMAP_BLOCK;
pub const OBJECT_TYPE_ER_RECOVERY_BLOCK: u32 = OBJ_PHYSICAL | OBJ_TYPE_ER_RECOVERY_BLOCK;
pub const OBJECT_TYPE_SNAP_META_EXT: u32 = OBJ_PHYSICAL | OBJ_TYPE_SNAP_META_EXT;
pub const OBJECT_TYPE_INTEGRITY_META: u32 = OBJ_PHYSICAL | OBJ_TYPE_INTEGRITY_META;
pub const OBJECT_TYPE_FEXT_TREE: u32 = OBJ_PHYSICAL | OBJ_TYPE_FEXT_TREE;
pub const OBJECT_TYPE_RESERVED_20: u32 = OBJ_TYPE_RESERVED_20;

// EFI Jumpstart
pub const NX_EFI_JUMPSTART_MAGIC: u32 = 0x5244_534A; // 'JSDR' LE
pub const NX_EFI_JUMPSTART_VERSION: u32 = 1;

// Snapshot & OMAP Snapshot Flags
pub const OMAP_SNAPSHOT_DELETED: u32 = 0x0000_0001;
pub const OMAP_SNAPSHOT_REVERTED: u32 = 0x0000_0002;
pub const SNAP_META_MERGED: u32 = SNAP_META_MERGE_IN_PROGRESS;

// Extent Reference & File Extent Bitfields (preserving existing APFS_KIND_NEW=1, UPDATE=2, DEAD=3)
pub const APFS_KIND_ANY: u64 = 0;
pub const APFS_KIND_UPDATE_REFCNT: u64 = 4;
pub const PEXT_KIND_MASK: u64 = 0xF000_0000_0000_0000;
pub const PEXT_KIND_SHIFT: u32 = 60;
pub const J_FILE_EXTENT_LEN_MASK: u64 = FILE_EXTENT_LEN_MASK;
pub const J_FILE_EXTENT_CRYPTO_FLAG: u64 = 0x0100_0000_0000_0000;
pub const J_FILE_EXTENT_FLAGS_SHIFT: u32 = 56;

/// Unpacks `(length_bytes, flags)` from a `j_file_extent_val_t.len_and_flags` field.
#[inline]
pub const fn apfs_unpack_file_extent_len_flags(len_and_flags: u64) -> (u64, u8) {
    (
        len_and_flags & J_FILE_EXTENT_LEN_MASK,
        (len_and_flags >> J_FILE_EXTENT_FLAGS_SHIFT) as u8,
    )
}

/// Unpacks `(length_blocks, kind)` from a `j_phys_ext_val_t.len_and_kind` field.
#[inline]
pub const fn apfs_unpack_pext_len_kind(len_and_kind: u64) -> (u64, u8) {
    (
        len_and_kind & PEXT_LEN_MASK,
        ((len_and_kind & PEXT_KIND_MASK) >> PEXT_KIND_SHIFT) as u8,
    )
}

// Reaper & Sealed Volume Integrity Meta
pub const NR_BHM_FLAG: u32 = 0x0000_0001;
pub const NR_CONTINUE: u32 = 0x0000_0002;
pub const NRL_INDEX_INVALID: u32 = 0xFFFF_FFFF;
pub const INTEGRITY_META_VERSION_1: u32 = 1;
pub const INTEGRITY_META_VERSION_2: u32 = 2;
pub const APFS_SEAL_BROKEN: u32 = 0x0000_0001;

// Spaceman Cib/Cab Counts
pub const CI_COUNT_MASK: u32 = 0x000F_FFFF;
pub const CI_COUNT_RESERVED_MASK: u32 = 0xFFF0_0000;
