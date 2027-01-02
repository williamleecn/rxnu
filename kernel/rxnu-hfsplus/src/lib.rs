#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-hfsplus` — 100% `#![forbid(unsafe_code)]` Read-Only Apple TN1150 HFS Plus (`H+` v4 & `HX` v5)
//! Filesystem Driver (`Stages M33 & M36`, `Waves 13 & 15`) with Zero-Copy `Arc<[u8]>` B-Tree Node Cache,
//! Zero-Alloc Positive/Negative Dentry & Dual-Mode Path Caches, `64 KiB` Contiguous Extent Cluster
//! Read-Ahead, and `256 KiB`-Threshold Lazy `decmpfs` Demand-Paged `HfsPlusPageSource` mounting
//! official Apple `BaseSystem_15.2_24C101.dmg` (`54,920` files, `12,466` folders).

extern crate alloc;

pub mod alloc_bitmap_spec;
pub mod attr_btree_spec;
pub mod btree;
pub mod btree_node_header_map_spec;
pub mod btree_split_merge_spec;
pub mod catalog_record_spec;
mod cache;
pub mod consts;
pub mod deflate_lzvn;
pub mod extents_overflow_spec;
pub mod badblocks_startup_extent_spill_spec;
pub mod finder_info_posix_perm_spec;
pub mod hardlink_private_dir_spec;
pub mod hotfiles_journal_spec;
pub mod hfsx_binary_casefold_catalog_spec;
pub mod journal_replay_engine_spec;
pub mod mdb_wrapper_fsck_spec;
mod path_io;
pub mod unicode;
pub mod unicode_decomp_keycmp_spec;
pub mod symlink_alias_filesec_acl_spec;
mod volume_io;
pub mod xattr_decmpfs;
pub mod decmpfs_hfs_transparent_spec;
pub use self::cache::{
    shard_idx_pair_u32, shard_idx_parent_name, shard_idx_str, shard_idx_u64,
    HfsPlusCacheShardLayout, HFSPLUS_CACHE_SHARDS,
};
pub use self::path_io::HfsPlusPageSource;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use btree::{BtHeader, HfsCatalogRecord, HfsForkData};
use cache::{
    ShardedBTreeNodeCache, ShardedBlockCache, ShardedDecmpfsCache, ShardedDecmpfsChunkCache,
    ShardedDecmpfsRsrcIndex, ShardedDecmpfsScratchPool, ShardedDentryCache, ShardedDirCache,
    ShardedPathCache,
};
pub use self::consts::*;
use rxnu_mach::vm::alloc_file_page_cache_id;
use rxnu_storage::{parse_gpt_from_device, BlockDevice, PartitionSlice, StorageError, SECTOR_SIZE};
use unicode::utf8_component_to_hfs_utf16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfsError {
    Storage(StorageError),
    InvalidSignature,
    UnsupportedBlockSize,
    CorruptBTree,
    NotFound,
    NotADirectory,
    NotASymlink,
    IsADirectory,
    SymlinkLoop,
}

impl From<StorageError> for HfsError {
    fn from(e: StorageError) -> Self {
        Self::Storage(e)
    }
}

pub type HfsResult<T> = Result<T, HfsError>;

#[derive(Debug, Clone)]
pub enum HfsNodeKind {
    Directory {
        valence: u32,
    },
    RegularFile {
        data_fork: HfsForkData,
        resource_fork: HfsForkData,
        is_decmpfs: bool,
    },
    Symlink {
        target: String,
    },
}

#[derive(Debug, Clone)]
pub struct HfsNodeInfo {
    pub cnid: u32,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime_unix: i64,
    pub kind: HfsNodeKind,
}

#[derive(Debug, Clone)]
pub struct HfsDirEntry {
    pub name: String,
    pub cnid: u32,
    pub dtype: u8,
    pub size: u64,
}

/// Mounted Read-Only HFS+ v4 / HFSX v5 Volume backed by any `Arc<dyn BlockDevice>`.
pub struct HfsPlusVolume {
    dev: Arc<dyn BlockDevice>,
    volume_cache_ns: u64,
    volume_name: String,
    signature: u16,
    version: u16,
    attributes: u32,
    block_size: usize,
    sectors_per_block: u64,
    total_blocks: u32,
    free_blocks: u32,
    file_count: u32,
    folder_count: u32,
    catalog_fork: HfsForkData,
    extents_fork: HfsForkData,
    attributes_fork: HfsForkData,
    catalog_bt: BtHeader,
    extents_bt: Option<BtHeader>,
    attributes_bt: Option<BtHeader>,
    private_meta_dir_cnid: Option<u32>,
    private_file_dir_cnid: Option<u32>,
    block_cache: ShardedBlockCache,
    btree_cache: ShardedBTreeNodeCache,
    dentry_cache: ShardedDentryCache,
    path_cache: ShardedPathCache,
    pub(crate) dir_cache: ShardedDirCache,
    pub(crate) decmpfs_has_eager: core::sync::atomic::AtomicBool,
    pub(crate) decmpfs_cache: ShardedDecmpfsCache,
    pub(crate) decmpfs_chunk_cache: ShardedDecmpfsChunkCache,
    pub(crate) decmpfs_scratch: ShardedDecmpfsScratchPool,
    pub(crate) decmpfs_rsrc_index: ShardedDecmpfsRsrcIndex,
}

impl HfsPlusVolume {
    /// Mounts an HFS+ volume either directly from a partition `BlockDevice` OR by discovering
    /// the Apple HFS+ partition (`48465300-0000-11AA-AA11-00306543ECAC`) inside a GPT disk!
    pub fn mount_auto(disk_or_part: Arc<dyn BlockDevice>) -> HfsResult<Arc<Self>> {
        if let Ok(gpt) = parse_gpt_from_device(disk_or_part.as_ref()) {
            if let Some(part) = gpt.partitions.iter().find(|p| p.is_apple_hfsplus()) {
                let slice =
                    PartitionSlice::new(Arc::clone(&disk_or_part), part.first_lba, part.last_lba)?;
                return Self::mount_partition(slice);
            }
        }
        Self::mount_partition(disk_or_part)
    }

    /// Mounts a raw HFS+ / HFSX partition whose `HFSPlusVolumeHeader` begins at byte `+1024` (LBA `2`).
    pub fn mount_partition(dev: Arc<dyn BlockDevice>) -> HfsResult<Arc<Self>> {
        if dev.total_sectors() < 4 {
            return Err(HfsError::Storage(StorageError::OutOfBounds));
        }
        let mut vh = [0u8; VOLUME_HEADER_SIZE];
        dev.read_sectors(VOLUME_HEADER_BYTE_OFFSET / (SECTOR_SIZE as u64), &mut vh)?;

        let signature = u16::from_be_bytes([vh[0], vh[1]]);
        let version = u16::from_be_bytes([vh[2], vh[3]]);
        let attributes = u32::from_be_bytes(vh[4..8].try_into().unwrap());
        if !((signature == HFS_PLUS_SIGNATURE && version == HFS_PLUS_VERSION)
            || (signature == HFSX_SIGNATURE && version == HFSX_VERSION))
        {
            return Err(HfsError::InvalidSignature);
        }

        let file_count = u32::from_be_bytes(vh[32..36].try_into().unwrap());
        let folder_count = u32::from_be_bytes(vh[36..40].try_into().unwrap());
        let block_size = u32::from_be_bytes(vh[40..44].try_into().unwrap()) as usize;
        if block_size < SECTOR_SIZE
            || (block_size % SECTOR_SIZE) != 0
            || block_size > 65536
            || (block_size & (block_size - 1)) != 0
        {
            return Err(HfsError::UnsupportedBlockSize);
        }
        let total_blocks = u32::from_be_bytes(vh[44..48].try_into().unwrap());
        let free_blocks = u32::from_be_bytes(vh[48..52].try_into().unwrap());

        let extents_fork = HfsForkData::parse_be(&vh[192..272])?;
        let catalog_fork = HfsForkData::parse_be(&vh[272..352])?;
        let attributes_fork = HfsForkData::parse_be(&vh[352..432])?;

        let volume_cache_ns = (alloc_file_page_cache_id() & 0x7FFF_FFFF) << 32;
        let mut tmp_vol = Self {
            dev,
            volume_cache_ns,
            volume_name: String::from("macOS Base System"),
            signature,
            version,
            attributes,
            block_size,
            sectors_per_block: (block_size / SECTOR_SIZE) as u64,
            total_blocks,
            free_blocks,
            file_count,
            folder_count,
            catalog_fork,
            extents_fork,
            attributes_fork,
            catalog_bt: BtHeader {
                tree_depth: 0,
                root_node: 0,
                leaf_records: 0,
                first_leaf_node: 0,
                last_leaf_node: 0,
                node_size: 4096,
                max_key_len: 0,
                total_nodes: 0,
                key_compare_type: KEY_COMPARE_CASE_FOLDING,
                attributes: BT_BIG_KEYS_MASK,
            },
            extents_bt: None,
            attributes_bt: None,
            private_meta_dir_cnid: None,
            private_file_dir_cnid: None,
            block_cache: ShardedBlockCache::new(),
            btree_cache: ShardedBTreeNodeCache::new(),
            dentry_cache: ShardedDentryCache::new(),
            path_cache: ShardedPathCache::new(),
            dir_cache: ShardedDirCache::new(),
            decmpfs_has_eager: core::sync::atomic::AtomicBool::new(false),
            decmpfs_cache: ShardedDecmpfsCache::new(),
            decmpfs_chunk_cache: ShardedDecmpfsChunkCache::new(
                consts::DECMPFS_VOLUME_CHUNK_CACHE_MAX_BYTES,
            ),
            decmpfs_scratch: ShardedDecmpfsScratchPool::new(),
            decmpfs_rsrc_index: ShardedDecmpfsRsrcIndex::new(),
        };

        let mut cat_n0 = vec![0u8; 512];
        tmp_vol.read_fork_range(CNID_CATALOG_FILE, &catalog_fork, 0, &mut cat_n0)?;
        tmp_vol.catalog_bt = BtHeader::parse_from_node0(&cat_n0)?;

        if extents_fork.logical_size >= 512 {
            let mut ext_n0 = vec![0u8; 512];
            if tmp_vol.read_fork_range(CNID_EXTENTS_FILE, &extents_fork, 0, &mut ext_n0).is_ok() {
                tmp_vol.extents_bt = BtHeader::parse_from_node0(&ext_n0).ok();
            }
        }

        if attributes_fork.logical_size >= 512 {
            let mut attr_n0 = vec![0u8; 512];
            if tmp_vol
                .read_fork_range(CNID_ATTRIBUTES_FILE, &attributes_fork, 0, &mut attr_n0)
                .is_ok()
            {
                tmp_vol.attributes_bt = BtHeader::parse_from_node0(&attr_n0).ok();
            }
        }

        if let Ok(Some((_, HfsCatalogRecord::Thread { name, .. }))) =
            tmp_vol.lookup_catalog_raw(CNID_ROOT_FOLDER, &[])
        {
            if !name.is_empty() {
                tmp_vol.volume_name = name;
            }
        }

        let meta_u16 = utf8_component_to_hfs_utf16(HFS_PRIVATE_METADATA_DIR_NAME);
        if let Ok(Some((_, HfsCatalogRecord::Folder { cnid, .. }))) =
            tmp_vol.lookup_catalog_raw(CNID_ROOT_FOLDER, &meta_u16)
        {
            tmp_vol.private_meta_dir_cnid = Some(cnid);
        }
        let file_meta_u16 = utf8_component_to_hfs_utf16(HFS_PRIVATE_FILE_DATA_DIR_NAME);
        if let Ok(Some((_, HfsCatalogRecord::Folder { cnid, .. }))) =
            tmp_vol.lookup_catalog_raw(CNID_ROOT_FOLDER, &file_meta_u16)
        {
            tmp_vol.private_file_dir_cnid = Some(cnid);
        }

        Ok(Arc::new(tmp_vol))
    }

    #[inline]
    pub fn volume_name(&self) -> &str {
        &self.volume_name
    }

    #[inline]
    pub const fn signature(&self) -> u16 {
        self.signature
    }

    #[inline]
    pub const fn version(&self) -> u16 {
        self.version
    }

    #[inline]
    pub const fn is_hfsx(&self) -> bool {
        self.signature == HFSX_SIG_WORD && self.version == HFSX_VERSION
    }

    #[inline]
    pub const fn is_journaled(&self) -> bool {
        (self.attributes & HFS_VOL_JOURNALED_MASK) != 0
    }

    #[inline]
    pub const fn is_cleanly_unmounted(&self) -> bool {
        (self.attributes & HFS_VOL_UNMOUNTED_MASK) != 0
    }

    #[inline]
    pub const fn is_software_locked(&self) -> bool {
        (self.attributes & HFS_VOL_SOFTWARE_LOCK_MASK) != 0
    }

    #[inline]
    pub const fn is_hardware_locked(&self) -> bool {
        (self.attributes & HFS_VOL_HARDWARE_LOCK_MASK) != 0
    }

    #[inline]
    pub const fn volume_attributes(&self) -> u32 {
        self.attributes
    }

    #[inline]
    pub const fn volume_signature(&self) -> u16 {
        self.signature
    }

    #[inline]
    pub const fn block_size(&self) -> usize {
        self.block_size
    }

    #[inline]
    pub const fn total_blocks(&self) -> u32 {
        self.total_blocks
    }

    #[inline]
    pub const fn free_blocks(&self) -> u32 {
        self.free_blocks
    }

    #[inline]
    pub const fn file_count(&self) -> u32 {
        self.file_count
    }

    #[inline]
    pub const fn folder_count(&self) -> u32 {
        self.folder_count
    }

    /// Returns runtime shard alignment and per-shard base addresses for all 9 sharded caches.
    pub fn cache_shard_layout(&self) -> HfsPlusCacheShardLayout {
        HfsPlusCacheShardLayout {
            align: core::mem::align_of::<cache::AlignedCacheShard<u8>>(),
            block_cache: self.block_cache.shard_addrs(),
            btree_cache: self.btree_cache.shard_addrs(),
            dentry_cache: self.dentry_cache.shard_addrs(),
            path_cache: self.path_cache.shard_addrs(),
            dir_cache: self.dir_cache.shard_addrs(),
            decmpfs_cache: self.decmpfs_cache.shard_addrs(),
            decmpfs_chunk_cache: self.decmpfs_chunk_cache.shard_addrs(),
            decmpfs_scratch: self.decmpfs_scratch.shard_addrs(),
            decmpfs_rsrc_index: self.decmpfs_rsrc_index.shard_addrs(),
        }
    }

    /// Resolves a Catalog Node ID (`CNID`) back to its canonical POSIX path in `O(depth * log N)`
    /// by walking HFS+ Catalog `Thread` records (`kHFSPlusFolderThreadRecord` / `kHFSPlusFileThreadRecord`).
    pub fn resolve_cnid_to_path(&self, cnid: u32) -> HfsResult<Option<String>> {
        if cnid == CNID_ROOT_FOLDER {
            return Ok(Some(String::from("/")));
        }
        if cnid < CNID_ROOT_FOLDER {
            return Ok(None);
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = cnid;
        for _ in 0..64 {
            let Some((_, HfsCatalogRecord::Thread { parent_cnid, name, .. })) =
                self.lookup_catalog_raw(cur, &[])?
            else {
                return Ok(None);
            };
            if parent_cnid == CNID_ROOT_PARENT {
                break;
            }
            if Some(parent_cnid) == self.private_meta_dir_cnid || name.contains('\0') {
                return Ok(None);
            }
            if !name.is_empty() {
                parts.push(name);
            }
            if parent_cnid == CNID_ROOT_FOLDER {
                let mut out = String::new();
                for seg in parts.iter().rev() {
                    out.push('/');
                    out.push_str(seg);
                }
                return Ok(Some(if out.is_empty() { String::from("/") } else { out }));
            }
            cur = parent_cnid;
        }
        Ok(None)
    }
}
