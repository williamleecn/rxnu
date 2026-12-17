#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-hfsplus` — 100% `#![forbid(unsafe_code)]` Read-Only Apple TN1150 HFS Plus (`H+` v4 & `HX` v5)
//! Filesystem Driver (`Stages M33 & M36`, `Waves 13 & 15`) with Zero-Copy `Arc<[u8]>` B-Tree Node Cache,
//! Zero-Alloc Positive/Negative Dentry & Dual-Mode Path Caches, `64 KiB` Contiguous Extent Cluster
//! Read-Ahead, and `256 KiB`-Threshold Lazy `decmpfs` Demand-Paged `HfsPlusPageSource` mounting
//! official Apple `BaseSystem_15.2_24C101.dmg` (`54,920` files, `12,466` folders).

extern crate alloc;

pub mod btree;
mod cache;
pub mod consts;
pub mod deflate_lzvn;
pub mod unicode;
pub mod xattr_decmpfs;
mod path_io;
pub use self::path_io::HfsPlusPageSource;

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use btree::{
    btree_lookup_catalog, btree_lookup_overflow_extents, BtHeader, HfsCatalogRecord, HfsForkData,
};
use cache::{
    BTreeNodeLruCache, BlockLruCache, DecmpfsLruCache, DentryLruCache, DirLruCache, PathLruCache,
};
use consts::*;
use rxnu_hal::sync::IrqSpinLock;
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
    block_cache: IrqSpinLock<BlockLruCache>,
    btree_cache: IrqSpinLock<BTreeNodeLruCache>,
    dentry_cache: IrqSpinLock<DentryLruCache>,
    path_cache: IrqSpinLock<PathLruCache>,
    pub(crate) dir_cache: IrqSpinLock<DirLruCache>,
    pub(crate) decmpfs_has_eager: core::sync::atomic::AtomicBool,
    pub(crate) decmpfs_cache: IrqSpinLock<DecmpfsLruCache>,
    pub(crate) decmpfs_chunk_cache: IrqSpinLock<cache::DecmpfsChunkLruCache>,
    pub(crate) decmpfs_scratch: IrqSpinLock<cache::DecmpfsScratchPool>,
    pub(crate) decmpfs_rsrc_tables:
        IrqSpinLock<alloc::collections::BTreeMap<u32, (xattr_decmpfs::DecmpfsCodec, usize, Arc<[(u64, u32)]>)>>,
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
            block_cache: IrqSpinLock::new(BlockLruCache::new()),
            btree_cache: IrqSpinLock::new(BTreeNodeLruCache::new()),
            dentry_cache: IrqSpinLock::new(DentryLruCache::new()),
            path_cache: IrqSpinLock::new(PathLruCache::new()),
            dir_cache: IrqSpinLock::new(DirLruCache::new()),
            decmpfs_has_eager: core::sync::atomic::AtomicBool::new(false),
            decmpfs_cache: IrqSpinLock::new(DecmpfsLruCache::new()),
            decmpfs_chunk_cache: IrqSpinLock::new(cache::DecmpfsChunkLruCache::with_max_bytes(
                consts::DECMPFS_VOLUME_CHUNK_CACHE_MAX_BYTES,
            )),
            decmpfs_scratch: IrqSpinLock::new(cache::DecmpfsScratchPool::new()),
            decmpfs_rsrc_tables: IrqSpinLock::new(alloc::collections::BTreeMap::new()),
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

    /// Reads `alloc_block` with opportunistic `run_blocks` (`1..=16`, up to `64 KiB`) contiguous SG-DMA cluster read-ahead!
    fn read_alloc_block_cluster(&self, alloc_block: u32, run_blocks: u32) -> HfsResult<Arc<[u8]>> {
        if let Some(hit) = self.block_cache.lock().get(alloc_block) {
            return Ok(hit);
        }
        if alloc_block >= self.total_blocks {
            return Err(HfsError::Storage(StorageError::OutOfBounds));
        }
        let max_avail = self.total_blocks - alloc_block;
        let cluster = run_blocks.clamp(1, MAX_CLUSTER_READAHEAD_BLOCKS).min(max_avail) as usize;
        let bsz = self.block_size;
        let lba = (alloc_block as u64) * self.sectors_per_block;
        let mut buf = vec![0u8; cluster * bsz];
        self.dev.read_sectors(lba, &mut buf)?;

        let first_arc: Arc<[u8]> = Arc::from(&buf[0..bsz]);
        {
            let mut cache = self.block_cache.lock();
            cache.insert(alloc_block, Arc::clone(&first_arc));
            for idx in 1..cluster {
                let slice_arc: Arc<[u8]> = Arc::from(&buf[idx * bsz..(idx + 1) * bsz]);
                cache.insert(alloc_block + (idx as u32), slice_arc);
            }
        }
        Ok(first_arc)
    }

    /// Returns `(physical_alloc_block, remaining_contiguous_blocks_in_extent)` for `file_block_idx`.
    fn resolve_file_alloc_run(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &HfsForkData,
        file_block_idx: u32,
    ) -> HfsResult<(u32, u32)> {
        let mut cursor = 0u32;
        for ext in &fork.extents {
            if ext.block_count == 0 {
                break;
            }
            if file_block_idx < cursor + ext.block_count {
                let off = file_block_idx - cursor;
                return Ok((ext.start_block + off, ext.block_count - off));
            }
            cursor += ext.block_count;
        }
        let Some(ref ext_hdr) = self.extents_bt else {
            return Err(HfsError::CorruptBTree);
        };
        if cnid == CNID_EXTENTS_FILE {
            return Err(HfsError::CorruptBTree);
        }
        while cursor <= file_block_idx {
            let Some(ov_exts) = btree_lookup_overflow_extents(
                ext_hdr,
                |node_num| {
                    self.read_btree_node(CNID_EXTENTS_FILE, &self.extents_fork, ext_hdr, node_num)
                },
                cnid,
                fork_type,
                cursor,
            )?
            else {
                return Err(HfsError::CorruptBTree);
            };
            let mut progressed = false;
            for ext in &ov_exts {
                if ext.block_count == 0 {
                    break;
                }
                progressed = true;
                if file_block_idx < cursor + ext.block_count {
                    let off = file_block_idx - cursor;
                    return Ok((ext.start_block + off, ext.block_count - off));
                }
                cursor += ext.block_count;
            }
            if !progressed {
                break;
            }
        }
        Err(HfsError::CorruptBTree)
    }

    /// Reads up to `dst.len()` bytes starting at `offset` from `fork` (clamped to `fork.logical_size`).
    pub fn read_fork_range(
        &self,
        cnid: u32,
        fork: &HfsForkData,
        offset: u64,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        self.read_fork_range_typed(cnid, FORK_TYPE_DATA, fork, offset, dst)
    }

    pub fn read_fork_range_typed(
        &self,
        cnid: u32,
        fork_type: u8,
        fork: &HfsForkData,
        offset: u64,
        dst: &mut [u8],
    ) -> HfsResult<usize> {
        if offset >= fork.logical_size || dst.is_empty() {
            return Ok(0);
        }
        let max_avail = (fork.logical_size - offset).min(dst.len() as u64) as usize;
        let bsz = self.block_size;
        let total_fork_blks = ((fork.logical_size + (bsz as u64) - 1) / (bsz as u64)) as u32;
        let mut copied = 0usize;

        while copied < max_avail {
            let cur_off = offset + (copied as u64);
            let file_blk = (cur_off / (bsz as u64)) as u32;
            let in_blk_off = (cur_off % (bsz as u64)) as usize;
            let chunk = (bsz - in_blk_off).min(max_avail - copied);

            let (alloc_blk, ext_rem) =
                self.resolve_file_alloc_run(cnid, fork_type, fork, file_blk)?;
            let fork_rem = total_fork_blks.saturating_sub(file_blk).max(1);
            let run = ext_rem.min(fork_rem).min(MAX_CLUSTER_READAHEAD_BLOCKS);
            let blk = self.read_alloc_block_cluster(alloc_blk, run)?;
            dst[copied..copied + chunk].copy_from_slice(&blk[in_blk_off..in_blk_off + chunk]);
            copied += chunk;
        }
        Ok(copied)
    }

    fn read_btree_node(
        &self,
        cnid: u32,
        fork: &HfsForkData,
        hdr: &BtHeader,
        node_num: u32,
    ) -> HfsResult<Arc<[u8]>> {
        if let Some(hit) = self.btree_cache.lock().get((cnid, node_num)) {
            return Ok(hit);
        }
        let byte_off = (node_num as u64) * (hdr.node_size as u64);
        let mut buf = vec![0u8; hdr.node_size];
        let n = self.read_fork_range(cnid, fork, byte_off, &mut buf)?;
        if n != hdr.node_size {
            return Err(HfsError::CorruptBTree);
        }
        let arc_node: Arc<[u8]> = Arc::from(buf);
        self.btree_cache.lock().insert((cnid, node_num), Arc::clone(&arc_node));
        Ok(arc_node)
    }

    fn lookup_catalog_raw(
        &self,
        parent_cnid: u32,
        name_u16: &[u16],
    ) -> HfsResult<Option<(String, HfsCatalogRecord)>> {
        btree_lookup_catalog(
            &self.catalog_bt,
            |node_num| {
                self.read_btree_node(
                    CNID_CATALOG_FILE,
                    &self.catalog_fork,
                    &self.catalog_bt,
                    node_num,
                )
            },
            parent_cnid,
            name_u16,
        )
    }

    fn lookup_dentry_cached(
        &self,
        parent_cnid: u32,
        seg: &str,
    ) -> HfsResult<Option<(String, HfsNodeInfo)>> {
        if let Some(cached) = self.dentry_cache.lock().get(parent_cnid, seg) {
            return Ok(cached);
        }
        let u16_seg = utf8_component_to_hfs_utf16(seg);
        let res = match self.lookup_catalog_raw(parent_cnid, &u16_seg)? {
            Some((disk_name, rec)) => {
                let node = self.record_to_node_info(rec)?;
                Some((disk_name, node))
            }
            None => None,
        };
        self.dentry_cache.lock().insert(parent_cnid, String::from(seg), res.clone());
        Ok(res)
    }

    fn record_to_node_info(&self, mut rec: HfsCatalogRecord) -> HfsResult<HfsNodeInfo> {
        if let HfsCatalogRecord::File {
            inode_or_special,
            finder_type,
            finder_creator,
            ..
        } = rec
        {
            if finder_type == HARD_LINK_FILE_TYPE
                && finder_creator == HARD_LINK_CREATOR
                && inode_or_special != 0
            {
                if let Some(meta_dir) = self.private_meta_dir_cnid {
                    let target_name = format!("iNode{}", inode_or_special);
                    let u16_name = utf8_component_to_hfs_utf16(&target_name);
                    if let Some((_, resolved_rec)) = self.lookup_catalog_raw(meta_dir, &u16_name)? {
                        rec = resolved_rec;
                    }
                }
            }
        }

        match rec {
            HfsCatalogRecord::Folder {
                cnid,
                valence,
                uid,
                gid,
                mode,
                mtime_hfs,
            } => Ok(HfsNodeInfo {
                cnid,
                mode,
                uid,
                gid,
                size: 0,
                mtime_unix: (mtime_hfs as i64).saturating_sub(2_082_844_800).max(0),
                kind: HfsNodeKind::Directory { valence },
            }),
            HfsCatalogRecord::File {
                cnid,
                uid,
                gid,
                mode,
                bsd_user_flags,
                mtime_hfs,
                data_fork,
                resource_fork,
                ..
            } => {
                let mtime_unix = (mtime_hfs as i64).saturating_sub(2_082_844_800).max(0);
                if (mode & S_IFMT) == S_IFLNK {
                    let len = (data_fork.logical_size as usize).min(4096);
                    let mut raw = vec![0u8; len];
                    let n = self.read_fork_range(cnid, &data_fork, 0, &mut raw)?;
                    let target = String::from_utf8_lossy(&raw[..n]).into_owned();
                    Ok(HfsNodeInfo {
                        cnid,
                        mode,
                        uid,
                        gid,
                        size: target.len() as u64,
                        mtime_unix,
                        kind: HfsNodeKind::Symlink { target },
                    })
                } else {
                    let decmpfs_opt = if (bsd_user_flags & xattr_decmpfs::UF_COMPRESSED) != 0 {
                        self.probe_decmpfs_header(cnid)
                    } else {
                        None
                    };
                    let (eff_size, is_decmpfs) = match decmpfs_opt {
                        Some((_, uncomp_sz)) => (uncomp_sz, true),
                        None => (data_fork.logical_size, false),
                    };
                    Ok(HfsNodeInfo {
                        cnid,
                        mode,
                        uid,
                        gid,
                        size: eff_size,
                        mtime_unix,
                        kind: HfsNodeKind::RegularFile {
                            data_fork,
                            resource_fork,
                            is_decmpfs,
                        },
                    })
                }
            }
            HfsCatalogRecord::Thread { .. } => Err(HfsError::NotFound),
        }
    }
}
