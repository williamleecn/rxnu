#![forbid(unsafe_code)]
//! Native Apple APFS Streaming Volume (`NativeApfsVolume`, extracted from `native_volume.rs`).

use alloc::string::String;
use alloc::sync::Arc;

use rxnu_storage::BlockDevice;

use super::{ApfsDirEntry, ApfsNodeInfo, NativeApfsContainer, NativeApsb};
use crate::block_cache::StreamingBlockCache;
use crate::consts::{
    DENTRY_CACHE_CAPACITY, DIR_CACHE_CAPACITY, EXTENT_CACHE_CAPACITY, INODE_CACHE_CAPACITY,
    OMAP_CACHE_CAPACITY, PATH_CACHE_CAPACITY,
};
use crate::hash::drec_mode_from_incompat;
use crate::native_btree::{omap_lookup, parse_omap_header, ChildAddressing};
use crate::native_fs_records::{FsFileExtent, FsInodeVal};
use crate::native_spaceman::{
    format_native_apfs_container, CheckpointState, NativeSpaceman, NxSuperblock,
};
use crate::native_volume_cache::{CachedDentry, ShardedMetaCache};
use crate::ApfsError;

pub struct NativeApfsVolume {
    pub(crate) cache: StreamingBlockCache,
    pub(crate) nxsb: NxSuperblock,
    pub(crate) spaceman: NativeSpaceman,
    pub(crate) nx_omap_tree_pbn: u64,
    pub(crate) apsb: NativeApsb,
    pub(crate) vol_omap_tree_pbn: u64,
    pub(crate) root_tree_pbn: u64,
    pub(crate) hashed_drec: bool,
    pub(crate) case_insensitive: bool,
    pub(crate) cow_commits: u64,
    pub(crate) reclaimed_blocks: u64,
    pub(crate) decmpfs_cache: crate::decmpfs::ApfsDecmpfsCache,
    pub(crate) extent_cache: ShardedMetaCache<u64, Arc<[FsFileExtent]>>,
    pub(crate) path_cache: ShardedMetaCache<(bool, String), Option<(String, ApfsNodeInfo)>>,
    pub(crate) dir_cache: ShardedMetaCache<u64, Arc<[ApfsDirEntry]>>,
    pub(crate) omap_cache: ShardedMetaCache<u64, u64>,
    pub(crate) dentry_cache: ShardedMetaCache<(u64, String), CachedDentry>,
    pub(crate) inode_cache: ShardedMetaCache<u64, FsInodeVal>,
}

impl NativeApfsVolume {
    /// Open volume `vol_index` (typically `0`) from a Native Apple APFS container on `device`.
    pub fn open(
        device: Arc<dyn BlockDevice>,
        partition_start_lba: u64,
        vol_index: usize,
    ) -> Result<Self, ApfsError> {
        let container = NativeApfsContainer::open(device, partition_start_lba)?;
        container.open_volume(vol_index)
    }

    /// Format a brand-new Native Apple APFS container (1 volume) on `device` and open it RW.
    pub fn format_on_device(
        device: Arc<dyn BlockDevice>,
        partition_start_lba: u64,
        total_blocks: u64,
        volume_name: &str,
        role: u16,
        case_insensitive: bool,
    ) -> Result<Self, ApfsError> {
        let mut cache =
            StreamingBlockCache::with_default_capacity(device.clone(), partition_start_lba);
        format_native_apfs_container(&mut cache, total_blocks, volume_name, role, case_insensitive)?;
        Self::open(device, partition_start_lba, 0)
    }

    /// Open an existing Native Apple APFS volume if valid on disk; otherwise format a fresh one.
    pub fn open_or_format_rw(
        device: Arc<dyn BlockDevice>,
        partition_start_lba: u64,
        total_blocks: u64,
        volume_name: &str,
        role: u16,
        case_insensitive: bool,
    ) -> Result<(Self, bool), ApfsError> {
        if NativeApfsContainer::probe(&device, partition_start_lba) {
            if let Ok(vol) = Self::open(device.clone(), partition_start_lba, 0) {
                return Ok((vol, false));
            }
        }
        let vol = Self::format_on_device(
            device,
            partition_start_lba,
            total_blocks,
            volume_name,
            role,
            case_insensitive,
        )?;
        Ok((vol, true))
    }

    pub(crate) fn from_container_parts(
        mut cache: StreamingBlockCache,
        ckpt: CheckpointState,
        nx_omap_tree_pbn: u64,
        fs_oid: u64,
    ) -> Result<Self, ApfsError> {
        let spaceman = NativeSpaceman::load(&mut cache, &ckpt)?;
        let xid = ckpt.nxsb.xid;
        let apsb_val =
            omap_lookup(&mut cache, nx_omap_tree_pbn, fs_oid, xid)?.ok_or(ApfsError::NotFound)?;
        let apsb_blk = cache.read_block_owned(apsb_val.paddr)?;
        let apsb = NativeApsb::parse(&apsb_blk, apsb_val.paddr)?;

        let vol_omap = parse_omap_header(&mut cache, apsb.omap_oid)?;
        let root_val = omap_lookup(&mut cache, vol_omap.tree_oid, apsb.root_tree_oid, xid)?
            .ok_or(ApfsError::CorruptBTree)?;
        let (hashed_drec, case_insensitive) = drec_mode_from_incompat(apsb.incompat_features);

        Ok(Self {
            cache,
            nxsb: ckpt.nxsb,
            spaceman,
            nx_omap_tree_pbn,
            apsb,
            vol_omap_tree_pbn: vol_omap.tree_oid,
            root_tree_pbn: root_val.paddr,
            hashed_drec,
            case_insensitive,
            cow_commits: 0,
            reclaimed_blocks: 0,
            decmpfs_cache: crate::decmpfs::ApfsDecmpfsCache::new(),
            extent_cache: ShardedMetaCache::new(EXTENT_CACHE_CAPACITY),
            path_cache: ShardedMetaCache::new(PATH_CACHE_CAPACITY),
            dir_cache: ShardedMetaCache::new(DIR_CACHE_CAPACITY),
            omap_cache: ShardedMetaCache::new(OMAP_CACHE_CAPACITY),
            dentry_cache: ShardedMetaCache::new(DENTRY_CACHE_CAPACITY),
            inode_cache: ShardedMetaCache::new(INODE_CACHE_CAPACITY),
        })
    }

    // -----------------------------------------------------------------------
    // Telemetry & Metadata Accessors
    // -----------------------------------------------------------------------

    #[inline]
    pub fn volume_name(&self) -> &str {
        &self.apsb.volname
    }

    #[inline]
    pub fn volume_role(&self) -> u16 {
        self.apsb.role
    }

    #[inline]
    pub fn xid(&self) -> u64 {
        self.nxsb.xid
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.nxsb.block_size as usize
    }

    #[inline]
    pub fn total_blocks(&self) -> u64 {
        self.nxsb.block_count
    }

    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.spaceman.main_free_count
    }

    #[inline]
    pub fn used_blocks(&self) -> u64 {
        self.nxsb
            .block_count
            .saturating_sub(self.spaceman.main_free_count)
    }

    #[inline]
    pub fn inode_count(&self) -> u64 {
        self.apsb
            .num_files
            .saturating_add(self.apsb.num_directories)
            .saturating_add(self.apsb.num_symlinks)
            .saturating_add(self.apsb.num_other)
            .saturating_add(2)
    }

    #[inline]
    pub fn is_sealed(&self) -> bool {
        self.apsb.is_sealed()
    }

    #[inline]
    pub fn apsb(&self) -> &NativeApsb {
        &self.apsb
    }

    #[inline]
    pub fn nxsb(&self) -> &NxSuperblock {
        &self.nxsb
    }

    #[inline]
    pub fn cached_block_count(&self) -> usize {
        self.cache.cached_block_count()
    }

    /// Resize the bounded metadata block LRU cache (e.g. `2048` blocks = `8 MiB` for root volumes).
    pub fn set_cache_capacity(&mut self, capacity: usize) {
        self.cache.set_capacity(capacity);
    }

    /// Enable contiguous metadata readahead on cold B-Tree misses (e.g. `8` blocks = `32 KiB`).
    pub fn set_readahead_blocks(&mut self, blocks: usize) {
        self.cache.set_readahead_blocks(blocks);
    }

    #[inline]
    pub fn readahead_prefetched_blocks(&self) -> u64 {
        self.cache.readahead_prefetched_blocks()
    }

    /// Invalidates all derived read/metadata/decompression caches after a CoW tree mutation.
    pub fn invalidate_read_caches(&mut self) {
        self.decmpfs_cache.clear();
        self.extent_cache.clear();
        self.path_cache.clear();
        self.dir_cache.clear();
        self.omap_cache.clear();
        self.dentry_cache.clear();
        self.inode_cache.clear();
    }

    #[inline]
    pub fn cow_commit_count(&self) -> u64 {
        self.cow_commits
    }

    #[inline]
    pub fn reclaimed_blocks_total(&self) -> u64 {
        self.reclaimed_blocks
    }

    #[inline]
    pub fn flush(&self) -> Result<(), ApfsError> {
        self.cache.flush()
    }

    #[inline]
    pub(crate) fn fs_addr(&self) -> ChildAddressing {
        ChildAddressing::Virtual {
            omap_tree_pbn: self.vol_omap_tree_pbn,
            max_xid: self.nxsb.xid,
        }
    }
}
