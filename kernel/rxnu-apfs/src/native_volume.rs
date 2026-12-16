//! Native Apple APFS Container & Streaming Volume Read Engine.
//!
//! Reads real Apple `hdiutil` / `newfs_apfs` containers and RXNU-formatted native
//! APFS containers with zero full-disk RAM preload: all B-Tree lookups and file
//! extent reads stream on demand through `StreamingBlockCache`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;

use rxnu_storage::BlockDevice;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{
    apfs_drec_hash22, apfs_names_equal, drec_mode_from_incompat, rd_u16, rd_u32, rd_u64,
    verify_obj_checksum,
};
use crate::native_btree::{
    btree_collect_all, btree_scan_range, omap_lookup, parse_omap_header, ChildAddressing,
};
use crate::native_fs_records::{
    decode_sibling_link, pack_jkey_hdr, trim_nul_utf8, unpack_jkey_hdr, FsDirRec, FsFileExtent,
    FsInodeVal, FsXattr, FsXattrPayload,
};
use crate::native_spaceman::{
    format_native_apfs_container, is_native_apfs_block0, scan_latest_checkpoint, CheckpointState,
    NativeSpaceman, NxSuperblock,
};
use crate::{ApfsCatalogEntry, ApfsError};

// ---------------------------------------------------------------------------
// Parsed Volume Superblock (`apfs_superblock_t`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct NativeApsb {
    pub pbn: u64,
    pub oid: u64,
    pub xid: u64,
    pub fs_index: u32,
    pub features: u64,
    pub ro_compat_features: u64,
    pub incompat_features: u64,
    pub fs_alloc_count: u64,
    pub omap_oid: u64,
    pub root_tree_oid: u64,
    pub extentref_tree_oid: u64,
    pub snap_meta_tree_oid: u64,
    pub next_obj_id: u64,
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub num_other: u64,
    pub num_snapshots: u64,
    pub total_blocks_alloced: u64,
    pub total_blocks_freed: u64,
    pub vol_uuid: [u8; 16],
    pub create_time: u64,
    pub last_mod_time: u64,
    pub formatted_by_xid: u64,
    pub fs_flags: u64,
    pub volname: String,
    pub next_doc_id: u32,
    pub role: u16,
    pub vol_group_id: [u8; 16],
    pub fext_tree_oid: u64,
}

impl NativeApsb {
    pub fn parse(blk: &[u8], pbn: u64) -> Result<Self, ApfsError> {
        if blk.len() < 0x410 {
            return Err(ApfsError::InvalidImageSize);
        }
        verify_obj_checksum(blk, pbn)?;
        let o_type = rd_u32(blk, 0x18)?;
        if (o_type & OBJECT_TYPE_MASK) != OBJ_TYPE_FS {
            return Err(ApfsError::BadVolumeMagic);
        }
        if rd_u32(blk, 0x20)? != APFS_MAGIC {
            return Err(ApfsError::BadVolumeMagic);
        }
        let mut vol_uuid = [0u8; 16];
        vol_uuid.copy_from_slice(&blk[0xF0..0x100]);
        let mut vol_group_id = [0u8; 16];
        vol_group_id.copy_from_slice(&blk[0x3F0..0x400]);

        let volname = trim_nul_utf8(&blk[APSB_VOLNAME_OFFSET..APSB_VOLNAME_OFFSET + APSB_VOLNAME_LEN]);
        Ok(Self {
            pbn,
            oid: rd_u64(blk, 0x08)?,
            xid: rd_u64(blk, 0x10)?,
            fs_index: rd_u32(blk, 0x24)?,
            features: rd_u64(blk, 0x28)?,
            ro_compat_features: rd_u64(blk, 0x30)?,
            incompat_features: rd_u64(blk, 0x38)?,
            fs_alloc_count: rd_u64(blk, 0x58)?,
            omap_oid: rd_u64(blk, 0x80)?,
            root_tree_oid: rd_u64(blk, 0x88)?,
            extentref_tree_oid: rd_u64(blk, 0x90)?,
            snap_meta_tree_oid: rd_u64(blk, 0x98)?,
            next_obj_id: rd_u64(blk, 0xB0)?,
            num_files: rd_u64(blk, 0xB8)?,
            num_directories: rd_u64(blk, 0xC0)?,
            num_symlinks: rd_u64(blk, 0xC8)?,
            num_other: rd_u64(blk, 0xD0)?,
            num_snapshots: rd_u64(blk, 0xD8)?,
            total_blocks_alloced: rd_u64(blk, 0xE0)?,
            total_blocks_freed: rd_u64(blk, 0xE8)?,
            vol_uuid,
            create_time: rd_u64(blk, 0x130)?,
            last_mod_time: rd_u64(blk, 0x100)?,
            formatted_by_xid: rd_u64(blk, 0x138)?,
            fs_flags: rd_u64(blk, 0x108)?,
            volname,
            next_doc_id: rd_u32(blk, 0x3C0)?,
            role: rd_u16(blk, APSB_ROLE_OFFSET)?,
            vol_group_id,
            fext_tree_oid: rd_u64(blk, 0x408)?,
        })
    }

    #[inline]
    pub fn is_sealed(&self) -> bool {
        (self.incompat_features & APFS_INCOMPAT_SEALED_VOLUME) != 0
    }
}

/// Summary descriptor for a volume inside an APFS Container (`nx_fs_oid[0..100]`).
#[derive(Debug, Clone)]
pub struct NativeApfsVolumeInfo {
    pub index: usize,
    pub fs_oid: u64,
    pub volname: String,
    pub role: u16,
    pub vol_uuid: [u8; 16],
    pub vol_group_id: [u8; 16],
    pub num_files: u64,
    pub num_directories: u64,
    pub num_symlinks: u64,
    pub incompat_features: u64,
    pub sealed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApfsNodeKind {
    Directory,
    Symlink { target: String },
    RegularFile { is_compressed: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsNodeInfo {
    pub oid: u64,
    pub mode: u16,
    pub size: u64,
    pub mtime_unix: i64,
    pub bsd_flags: u32,
    pub kind: ApfsNodeKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApfsDirEntry {
    pub name: String,
    pub oid: u64,
    pub dtype: u8,
}

// ---------------------------------------------------------------------------
// Multi-Volume Native APFS Container Inspector
// ---------------------------------------------------------------------------

pub struct NativeApfsContainer {
    cache: StreamingBlockCache,
    ckpt: CheckpointState,
    nx_omap_tree_pbn: u64,
}

impl NativeApfsContainer {
    /// Probe whether `device` at `partition_start_lba` starts with a Native Apple APFS container.
    pub fn probe(device: &Arc<dyn BlockDevice>, partition_start_lba: u64) -> bool {
        let mut blk = vec![0u8; APFS_BLOCK_SIZE];
        if device.read_sectors(partition_start_lba, &mut blk).is_err() {
            return false;
        }
        is_native_apfs_block0(&blk)
    }

    /// Open a Native Apple APFS container by scanning its Checkpoint Descriptor Ring.
    pub fn open(
        device: Arc<dyn BlockDevice>,
        partition_start_lba: u64,
    ) -> Result<Self, ApfsError> {
        let mut cache = StreamingBlockCache::with_default_capacity(device, partition_start_lba);
        let ckpt = scan_latest_checkpoint(&mut cache)?;
        let nx_omap = parse_omap_header(&mut cache, ckpt.nxsb.omap_oid)?;
        Ok(Self {
            cache,
            ckpt,
            nx_omap_tree_pbn: nx_omap.tree_oid,
        })
    }

    pub fn nxsb(&self) -> &NxSuperblock {
        &self.ckpt.nxsb
    }

    /// Enumerate all volumes registered in `nx_superblock_t.nx_fs_oid[0..100]`.
    pub fn list_volumes(&mut self) -> Result<Vec<NativeApfsVolumeInfo>, ApfsError> {
        let xid = self.ckpt.nxsb.xid;
        let oids = self.ckpt.nxsb.fs_oids.clone();
        let mut out = Vec::with_capacity(oids.len());
        for (idx, fs_oid) in oids.into_iter().enumerate() {
            let Some(ov) = omap_lookup(&mut self.cache, self.nx_omap_tree_pbn, fs_oid, xid)? else {
                continue;
            };
            let blk = self.cache.read_block_owned(ov.paddr)?;
            let apsb = NativeApsb::parse(&blk, ov.paddr)?;
            out.push(NativeApfsVolumeInfo {
                index: idx,
                fs_oid,
                volname: apsb.volname.clone(),
                role: apsb.role,
                vol_uuid: apsb.vol_uuid,
                vol_group_id: apsb.vol_group_id,
                num_files: apsb.num_files,
                num_directories: apsb.num_directories,
                num_symlinks: apsb.num_symlinks,
                incompat_features: apsb.incompat_features,
                sealed: apsb.is_sealed(),
            });
        }
        Ok(out)
    }

    /// Open volume by 0-based index in `nx_fs_oid`.
    pub fn open_volume(self, index: usize) -> Result<NativeApfsVolume, ApfsError> {
        let fs_oid = *self
            .ckpt
            .nxsb
            .fs_oids
            .get(index)
            .ok_or(ApfsError::NotFound)?;
        NativeApfsVolume::from_container_parts(self.cache, self.ckpt, self.nx_omap_tree_pbn, fs_oid)
    }

    /// Open first volume matching `role` (e.g. `APFS_VOL_ROLE_SYSTEM` or `APFS_VOL_ROLE_DATA`).
    pub fn open_volume_by_role(mut self, role: u16) -> Result<NativeApfsVolume, ApfsError> {
        let vols = self.list_volumes()?;
        let found = vols
            .iter()
            .find(|v| v.role == role)
            .ok_or(ApfsError::NotFound)?;
        let fs_oid = found.fs_oid;
        NativeApfsVolume::from_container_parts(self.cache, self.ckpt, self.nx_omap_tree_pbn, fs_oid)
    }

    /// Open first volume matching `role`, falling back to volume index `0` if none matches.
    pub fn open_volume_by_role_or_first(mut self, role: u16) -> Result<NativeApfsVolume, ApfsError> {
        let vols = self.list_volumes()?;
        let fs_oid = vols
            .iter()
            .find(|v| v.role == role)
            .or_else(|| vols.first())
            .map(|v| v.fs_oid)
            .ok_or(ApfsError::NotFound)?;
        NativeApfsVolume::from_container_parts(self.cache, self.ckpt, self.nx_omap_tree_pbn, fs_oid)
    }

    /// Open first volume matching `volname`.
    pub fn open_volume_by_name(mut self, name: &str) -> Result<NativeApfsVolume, ApfsError> {
        let vols = self.list_volumes()?;
        let found = vols
            .iter()
            .find(|v| v.volname == name)
            .ok_or(ApfsError::NotFound)?;
        let fs_oid = found.fs_oid;
        NativeApfsVolume::from_container_parts(self.cache, self.ckpt, self.nx_omap_tree_pbn, fs_oid)
    }
}

// ---------------------------------------------------------------------------
// Native Apple APFS Streaming Volume (Read + CoW Write Foundation)
// ---------------------------------------------------------------------------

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
    pub(crate) extent_cache: BTreeMap<u64, Arc<[FsFileExtent]>>,
    pub(crate) path_cache: BTreeMap<(bool, String), Option<(String, ApfsNodeInfo)>>,
    pub(crate) dir_cache: BTreeMap<u64, Arc<[ApfsDirEntry]>>,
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
        let mut cache = StreamingBlockCache::with_default_capacity(device.clone(), partition_start_lba);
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
        let apsb_val = omap_lookup(&mut cache, nx_omap_tree_pbn, fs_oid, xid)?
            .ok_or(ApfsError::NotFound)?;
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
            extent_cache: BTreeMap::new(),
            path_cache: BTreeMap::new(),
            dir_cache: BTreeMap::new(),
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
        self.nxsb.block_count.saturating_sub(self.spaceman.main_free_count)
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

    /// Invalidates all derived read/metadata/decompression caches after a CoW tree mutation.
    pub fn invalidate_read_caches(&mut self) {
        self.decmpfs_cache.clear();
        self.extent_cache.clear();
        self.path_cache.clear();
        self.dir_cache.clear();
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

    // -----------------------------------------------------------------------
    // Streaming On-Demand FS Tree Queries (Zero Full-Tree / Full-Disk Load)
    // -----------------------------------------------------------------------

    /// Stream all FS tree records sharing `(obj_id, rec_type)`.
    pub(crate) fn scan_fs_type(
        &mut self,
        obj_id: u64,
        rec_type: u8,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ApfsError> {
        let mut out = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_scan_range(
            &mut self.cache,
            root_pbn,
            addr,
            &|k| {
                if k.len() < 8 {
                    return Ordering::Less;
                }
                let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
                let (id, rt) = unpack_jkey_hdr(hdr);
                (id, rt).cmp(&(obj_id, rec_type))
            },
            &mut out,
        )?;
        Ok(out)
    }

    /// Look up a single child entry `name` inside directory `parent_oid` in `O(log N)` B-Tree steps.
    pub fn lookup_child(&mut self, parent_oid: u64, name: &str) -> Result<FsDirRec, ApfsError> {
        let mut matches = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        let hashed = self.hashed_drec;
        let ci = self.case_insensitive;

        if hashed {
            let target_hash = apfs_drec_hash22(name, ci);
            btree_scan_range(
                &mut self.cache,
                root_pbn,
                addr,
                &|k| {
                    if k.len() < 8 {
                        return Ordering::Less;
                    }
                    let hdr = u64::from_le_bytes([k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]]);
                    let (id, rt) = unpack_jkey_hdr(hdr);
                    match (id, rt).cmp(&(parent_oid, APFS_TYPE_DIR_REC)) {
                        Ordering::Equal => {
                            if k.len() < 12 {
                                return Ordering::Less;
                            }
                            let nl = u32::from_le_bytes([k[8], k[9], k[10], k[11]]);
                            (nl >> 10).cmp(&target_hash)
                        }
                        ord => ord,
                    }
                },
                &mut matches,
            )?;
        } else {
            matches = self.scan_fs_type(parent_oid, APFS_TYPE_DIR_REC)?;
        }

        for (k, v) in matches {
            let drec = FsDirRec::decode(&k, &v, hashed)?;
            if apfs_names_equal(&drec.name, name, ci) {
                return Ok(drec);
            }
        }
        Err(ApfsError::NotFound)
    }

    /// Read inode metadata (`APFS_TYPE_INODE`) by OID.
    pub fn stat_oid(&mut self, oid: u64) -> Result<FsInodeVal, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_INODE)?;
        let (_, val) = rows.first().ok_or(ApfsError::NotFound)?;
        FsInodeVal::decode(val)
    }

    /// List all directory entries under `dir_oid`.
    pub fn readdir_oid(&mut self, dir_oid: u64) -> Result<Vec<FsDirRec>, ApfsError> {
        let rows = self.scan_fs_type(dir_oid, APFS_TYPE_DIR_REC)?;
        let hashed = self.hashed_drec;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            out.push(FsDirRec::decode(&k, &v, hashed)?);
        }
        Ok(out)
    }

    /// Read symlink target string from Apple spec `com.apple.fs.symlink` xattr.
    pub fn read_symlink_oid(&mut self, oid: u64) -> Result<String, ApfsError> {
        let raw = self.get_xattr_by_oid(oid, APFS_SYMLINK_XATTR_NAME)?;
        Ok(trim_nul_utf8(&raw))
    }

    /// Resolve an absolute or relative POSIX path to `(canonical_path, inode_oid)`.
    /// Follows intermediate symlinks automatically; follows the final component's
    /// symlink iff `follow_final` is `true`.
    pub fn resolve_path_with_canon(
        &mut self,
        path: &str,
        follow_final: bool,
    ) -> Result<(String, u64), ApfsError> {
        self.resolve_path_oid_depth(path, follow_final, 0)
    }

    /// Resolve an absolute or relative POSIX path to its inode OID.
    /// Follows intermediate symlinks automatically; follows the final component's
    /// symlink iff `follow_final` is `true`.
    pub fn resolve_path_oid(&mut self, path: &str, follow_final: bool) -> Result<u64, ApfsError> {
        self.resolve_path_oid_depth(path, follow_final, 0)
            .map(|(_, oid)| oid)
    }

    fn resolve_path_oid_depth(
        &mut self,
        path: &str,
        follow_final: bool,
        depth: usize,
    ) -> Result<(String, u64), ApfsError> {
        if depth > 40 {
            return Err(ApfsError::InvalidPath);
        }
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .collect();
        if parts.is_empty() {
            return Ok((String::from("/"), APFS_ROOT_DIR_OID));
        }
        let mut cur_oid = APFS_ROOT_DIR_OID;
        let mut resolved_stack: Vec<String> = Vec::new();

        for (idx, &comp) in parts.iter().enumerate() {
            if comp == ".." {
                resolved_stack.pop();
                if cur_oid != APFS_ROOT_DIR_OID {
                    let ino = self.stat_oid(cur_oid)?;
                    cur_oid = if ino.parent_id == APFS_ROOT_DIR_PARENT_OID {
                        APFS_ROOT_DIR_OID
                    } else {
                        ino.parent_id
                    };
                }
                continue;
            }
            let drec = self.lookup_child(cur_oid, comp)?;
            let is_last = idx + 1 == parts.len();
            let is_symlink = (drec.flags & DREC_TYPE_MASK) == DT_LNK;
            if is_symlink && (!is_last || follow_final) {
                let target = self.read_symlink_oid(drec.file_id)?;
                let mut next_path = if target.starts_with('/') {
                    target
                } else {
                    let mut p = String::from("/");
                    for s in &resolved_stack {
                        p.push_str(s);
                        p.push('/');
                    }
                    p.push_str(&target);
                    p
                };
                if !is_last {
                    for rem in &parts[idx + 1..] {
                        next_path.push('/');
                        next_path.push_str(rem);
                    }
                }
                return self.resolve_path_oid_depth(&next_path, follow_final, depth + 1);
            }
            resolved_stack.push(drec.name);
            cur_oid = drec.file_id;
        }
        let canon = if resolved_stack.is_empty() {
            String::from("/")
        } else {
            let mut p = String::new();
            for s in &resolved_stack {
                p.push('/');
                p.push_str(s);
            }
            p
        };
        Ok((canon, cur_oid))
    }

    /// Cached lazy path lookup returning `(canonical_path, ApfsNodeInfo)` for VFS mounts.
    /// Caches both positive and `NotFound` results up to `PATH_CACHE_CAPACITY`.
    pub fn lookup_path(
        &mut self,
        path: &str,
        follow_leaf: bool,
    ) -> Result<(String, ApfsNodeInfo), ApfsError> {
        let key = (follow_leaf, String::from(path));
        if let Some(cached) = self.path_cache.get(&key) {
            return cached.clone().ok_or(ApfsError::NotFound);
        }
        let resolved = match self.resolve_path_with_canon(path, follow_leaf) {
            Ok(v) => v,
            Err(ApfsError::NotFound) => {
                if self.path_cache.len() >= PATH_CACHE_CAPACITY {
                    if let Some(first) = self.path_cache.keys().next().cloned() {
                        self.path_cache.remove(&first);
                    }
                }
                self.path_cache.insert(key, None);
                return Err(ApfsError::NotFound);
            }
            Err(e) => return Err(e),
        };
        let (canon, oid) = resolved;
        let ino = self.stat_oid(oid)?;
        let mtime_unix = (ino.mod_time / 1_000_000_000) as i64;
        let (size, kind) = if ino.is_dir() {
            (0, ApfsNodeKind::Directory)
        } else if ino.is_symlink() {
            let target = self.read_symlink_oid(oid).unwrap_or_default();
            (target.len() as u64, ApfsNodeKind::Symlink { target })
        } else {
            let eff_sz = self.effective_file_size(oid, &ino);
            (
                eff_sz,
                ApfsNodeKind::RegularFile {
                    is_compressed: ino.is_compressed(),
                },
            )
        };
        let info = ApfsNodeInfo {
            oid,
            mode: ino.mode,
            size,
            mtime_unix,
            bsd_flags: ino.bsd_flags,
            kind,
        };
        if self.path_cache.len() >= PATH_CACHE_CAPACITY {
            if let Some(first) = self.path_cache.keys().next().cloned() {
                self.path_cache.remove(&first);
            }
        }
        self.path_cache.insert(key, Some((canon.clone(), info.clone())));
        Ok((canon, info))
    }

    /// Cached lazy `readdir` returning `Arc<[ApfsDirEntry]>` without stat'ing each child inode.
    pub fn readdir_entries(&mut self, path: &str) -> Result<Arc<[ApfsDirEntry]>, ApfsError> {
        let (_, info) = self.lookup_path(path, true)?;
        if !matches!(info.kind, ApfsNodeKind::Directory) {
            return Err(ApfsError::NotADirectory);
        }
        if let Some(cached) = self.dir_cache.get(&info.oid) {
            return Ok(Arc::clone(cached));
        }
        let drecs = self.readdir_oid(info.oid)?;
        let entries: Vec<ApfsDirEntry> = drecs
            .into_iter()
            .map(|d| ApfsDirEntry {
                name: d.name,
                oid: d.file_id,
                dtype: (d.flags & DREC_TYPE_MASK) as u8,
            })
            .collect();
        let arc_entries: Arc<[ApfsDirEntry]> = Arc::from(entries);
        if self.dir_cache.len() >= DIR_CACHE_CAPACITY {
            if let Some(&first) = self.dir_cache.keys().next() {
                self.dir_cache.remove(&first);
            }
        }
        self.dir_cache.insert(info.oid, Arc::clone(&arc_entries));
        Ok(arc_entries)
    }

    /// Reconstructs the POSIX path of `oid` by walking `FsInodeVal.parent_id` + `INO_EXT_TYPE_NAME`.
    pub fn resolve_oid_to_path(&mut self, oid: u64) -> Result<Option<String>, ApfsError> {
        if oid == APFS_ROOT_DIR_OID {
            return Ok(Some(String::from("/")));
        }
        let mut parts: Vec<String> = Vec::new();
        let mut cur = oid;
        for _ in 0..64 {
            if cur == APFS_ROOT_DIR_OID {
                break;
            }
            let ino = match self.stat_oid(cur) {
                Ok(v) => v,
                Err(ApfsError::NotFound) => return Ok(None),
                Err(e) => return Err(e),
            };
            let Some(name) = ino.name else {
                return Ok(None);
            };
            parts.push(name);
            if ino.parent_id == APFS_ROOT_DIR_PARENT_OID || ino.parent_id == cur {
                break;
            }
            cur = ino.parent_id;
        }
        if parts.is_empty() {
            return Ok(None);
        }
        parts.reverse();
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(&p);
        }
        Ok(Some(out))
    }

    pub fn stat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let ino = self.stat_oid(oid)?;
        Ok((oid, ino))
    }

    pub fn lstat_path(&mut self, path: &str) -> Result<(u64, FsInodeVal), ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        let ino = self.stat_oid(oid)?;
        Ok((oid, ino))
    }

    pub fn readdir(&mut self, path: &str) -> Result<Vec<FsDirRec>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        let ino = self.stat_oid(oid)?;
        if !ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        self.readdir_oid(oid)
    }

    pub fn read_symlink(&mut self, path: &str) -> Result<String, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.read_symlink_oid(oid)
    }

    /// List all `APFS_TYPE_FILE_EXTENT` extents belonging to `private_id` (or `xattr_obj_id`).
    pub fn read_extents(&mut self, data_oid: u64) -> Result<Vec<FsFileExtent>, ApfsError> {
        let rows = self.scan_fs_type(data_oid, APFS_TYPE_FILE_EXTENT)?;
        let mut exts = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            exts.push(FsFileExtent::decode(&k, &v)?);
        }
        Ok(exts)
    }

    /// Cached list of all `APFS_TYPE_FILE_EXTENT` extents belonging to `data_oid`.
    fn read_extents_cached(&mut self, data_oid: u64) -> Result<Arc<[FsFileExtent]>, ApfsError> {
        if let Some(hit) = self.extent_cache.get(&data_oid) {
            return Ok(Arc::clone(hit));
        }
        let exts = self.read_extents(data_oid)?;
        let arc_exts: Arc<[FsFileExtent]> = Arc::from(exts);
        if self.extent_cache.len() >= EXTENT_CACHE_CAPACITY {
            if let Some(&first) = self.extent_cache.keys().next() {
                self.extent_cache.remove(&first);
            }
        }
        self.extent_cache.insert(data_oid, Arc::clone(&arc_exts));
        Ok(arc_exts)
    }

    /// Stream bytes `[offset .. offset + out.len())` directly from disk extents of `data_oid`
    /// clamped to `logical_size`. Fills sparse holes (`phys_block_num == 0`) with zeros and
    /// batches contiguous aligned 4 KiB blocks in `<= 64 KiB` DMA requests.
    pub fn read_dstream_range(
        &mut self,
        data_oid: u64,
        logical_size: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if offset >= logical_size || out.is_empty() {
            return Ok(0);
        }
        let to_read = ((logical_size - offset) as usize).min(out.len());
        // Pre-zero so sparse holes / unmapped regions automatically read as 0.
        out[..to_read].fill(0);
        let block_sz = self.block_size();
        let bs = block_sz as u64;
        let end_off = offset + to_read as u64;
        let extents = self.read_extents_cached(data_oid)?;
        let first_idx =
            extents.partition_point(|ext| ext.logical_addr.saturating_add(ext.length) <= offset);
        let mut blk_buf: Option<Vec<u8>> = None;

        for ext in &extents[first_idx..] {
            let ext_start = ext.logical_addr;
            if ext_start >= end_off {
                break;
            }
            let ext_end = ext.logical_addr.saturating_add(ext.length);
            if ext_end <= offset {
                continue;
            }
            if ext.phys_block_num == 0 {
                // Sparse hole: already zero-filled.
                continue;
            }
            let ov_start = offset.max(ext_start);
            let ov_end = end_off.min(ext_end);
            let mut cur = ov_start;
            while cur < ov_end {
                let rel_in_ext = cur - ext_start;
                let blk_idx = rel_in_ext / bs;
                let blk_off = (rel_in_ext % bs) as usize;
                let rem = (ov_end - cur) as usize;
                let dst_off = (cur - offset) as usize;
                if blk_off == 0 && rem >= block_sz {
                    let full_blocks = rem / block_sz;
                    let batch_bytes = full_blocks * block_sz;
                    self.cache.read_blocks_uncached(
                        ext.phys_block_num + blk_idx,
                        &mut out[dst_off..dst_off + batch_bytes],
                    )?;
                    cur += batch_bytes as u64;
                } else {
                    let take = rem.min(block_sz - blk_off);
                    let scratch = blk_buf.get_or_insert_with(|| vec![0u8; block_sz]);
                    self.cache
                        .read_block_uncached(ext.phys_block_num + blk_idx, scratch)?;
                    out[dst_off..dst_off + take]
                        .copy_from_slice(&scratch[blk_off..blk_off + take]);
                    cur += take as u64;
                }
            }
        }
        Ok(to_read)
    }

    /// Streaming range read for a regular file by OID (transparently decompressing `UF_COMPRESSED`
    /// `com.apple.decmpfs` files across Types `1`/`3`/`4`/`7`/`8`/`9`!).
    pub fn read_file_range_by_oid(
        &mut self,
        oid: u64,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        if let Some(full) = self.decmpfs_cache.get_full(oid) {
            let off = offset as usize;
            if off >= full.len() {
                return Ok(0);
            }
            let take = (full.len() - off).min(out.len());
            out[..take].copy_from_slice(&full[off..off + take]);
            return Ok(take);
        }
        if let Some(table) = self.decmpfs_cache.get_table(oid) {
            return self.read_compressed_file_range_with_table(oid, &table, offset, out);
        }
        let ino = self.stat_oid(oid)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        if ino.is_compressed() {
            return self.read_compressed_file_range(oid, &ino, offset, out);
        }
        let size = ino.file_size();
        self.read_dstream_range(ino.private_id, size, offset, out)
    }

    /// Read an entire file by POSIX path (transparently decompressing `com.apple.decmpfs` files).
    pub fn read_file(&mut self, path: &str) -> Result<Vec<u8>, ApfsError> {
        let (oid, ino) = self.stat_path(path)?;
        if ino.is_dir() {
            return Err(ApfsError::IsADirectory);
        }
        let size = self.effective_file_size(oid, &ino) as usize;
        let mut buf = vec![0u8; size];
        if size > 0 {
            let got = self.read_file_range_by_oid(oid, 0, &mut buf)?;
            buf.truncate(got);
        }
        Ok(buf)
    }

    /// Look up raw `FsXattr` metadata by OID without eagerly reading a `Dstream` payload.
    pub fn lookup_xattr_raw_by_oid(&mut self, oid: u64, name: &str) -> Result<FsXattr, ApfsError> {
        let target_key = FsXattr::encode_key(oid, name);
        let mut matches = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_scan_range(
            &mut self.cache,
            root_pbn,
            addr,
            &|k| crate::native_fs_records::cmp_fs_key(k, &target_key, self.hashed_drec),
            &mut matches,
        )?;
        let (k, v) = matches.first().ok_or(ApfsError::NotFound)?;
        FsXattr::decode(k, v)
    }

    /// Stream bytes `[offset .. offset + out.len())` from either an inline or dstream xattr payload.
    pub fn read_xattr_payload_range(
        &mut self,
        payload: &FsXattrPayload,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, ApfsError> {
        if out.is_empty() {
            return Ok(0);
        }
        match payload {
            FsXattrPayload::Inline(data) => {
                let off = offset as usize;
                if off >= data.len() {
                    return Ok(0);
                }
                let take = (data.len() - off).min(out.len());
                out[..take].copy_from_slice(&data[off..off + take]);
                Ok(take)
            }
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            } => self.read_dstream_range(*xattr_obj_id, dstream.size, offset, out),
        }
    }

    /// Read an extended attribute by OID (transparently handling both inline and external dstream xattrs).
    pub fn get_xattr_by_oid(&mut self, oid: u64, name: &str) -> Result<Vec<u8>, ApfsError> {
        let xa = self.lookup_xattr_raw_by_oid(oid, name)?;
        match xa.payload {
            FsXattrPayload::Inline(data) => Ok(data),
            FsXattrPayload::Dstream {
                xattr_obj_id,
                dstream,
            } => {
                const MAX_DIRECT_XATTR_READ: u64 = 16 * 1024 * 1024;
                if dstream.size > MAX_DIRECT_XATTR_READ {
                    return Err(ApfsError::InvalidImageSize);
                }
                let mut buf = vec![0u8; dstream.size as usize];
                if !buf.is_empty() {
                    let _ = self.read_dstream_range(xattr_obj_id, dstream.size, 0, &mut buf)?;
                }
                Ok(buf)
            }
        }
    }

    pub fn get_xattr(&mut self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        self.get_xattr_by_oid(oid, name)
    }

    pub fn get_xattr_nofollow(&mut self, path: &str, name: &str) -> Result<Vec<u8>, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.get_xattr_by_oid(oid, name)
    }

    /// List all user extended attribute names on `oid` (omitting internal `com.apple.fs.symlink`).
    pub fn list_xattrs_by_oid(&mut self, oid: u64) -> Result<Vec<String>, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_XATTR)?;
        let mut names = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let xa = FsXattr::decode(&k, &v)?;
            if xa.name != APFS_SYMLINK_XATTR_NAME {
                names.push(xa.name);
            }
        }
        Ok(names)
    }

    pub fn list_xattrs(&mut self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid(path, true)?;
        self.list_xattrs_by_oid(oid)
    }

    pub fn list_xattrs_nofollow(&mut self, path: &str) -> Result<Vec<String>, ApfsError> {
        let oid = self.resolve_path_oid(path, false)?;
        self.list_xattrs_by_oid(oid)
    }

    /// Export all user extended attributes `(rel_path, attr_name, value)` across the volume
    /// (excluding internal `com.apple.fs.symlink`) for VFS hydration on cold mount.
    pub fn export_all_xattrs(&mut self) -> Result<Vec<(String, String, Vec<u8>)>, ApfsError> {
        let catalog = self.export_catalog_entries()?;
        let mut out = Vec::new();
        for entry in catalog {
            let (path, oid) = match entry {
                ApfsCatalogEntry::Directory { path, oid }
                | ApfsCatalogEntry::Symlink { path, oid, .. }
                | ApfsCatalogEntry::RegularFile { path, oid, .. } => (path, oid),
            };
            let names = self.list_xattrs_by_oid(oid)?;
            for name in names {
                if let Ok(val) = self.get_xattr_by_oid(oid, &name) {
                    out.push((path.clone(), name, val));
                }
            }
        }
        Ok(out)
    }

    /// List hardlink sibling records `(sibling_id, parent_id, name)` for `oid`.
    pub fn list_hardlinks(&mut self, oid: u64) -> Result<Vec<(u64, u64, String)>, ApfsError> {
        let rows = self.scan_fs_type(oid, APFS_TYPE_SIBLING_LINK)?;
        let mut out = Vec::with_capacity(rows.len());
        for (k, v) in rows {
            let (_, sid, par, name) = decode_sibling_link(&k, &v)?;
            out.push((sid, par, name));
        }
        Ok(out)
    }

    /// Look up `DSTREAM_ID` refcount for `private_id` (defaults to `1` if omitted).
    pub fn dstream_refcnt(&mut self, private_id: u64) -> Result<u32, ApfsError> {
        let rows = self.scan_fs_type(private_id, APFS_TYPE_DSTREAM_ID)?;
        if let Some((_, v)) = rows.first() {
            if v.len() >= 4 {
                return rd_u32(v, 0);
            }
        }
        Ok(1)
    }

    /// Walk only the FS tree metadata (ZERO file data reads!) to export a flat catalog
    /// compatible with RXNU's VFS lazy-backed directory tree hydration.
    pub fn export_catalog_entries(&mut self) -> Result<Vec<ApfsCatalogEntry>, ApfsError> {
        let mut node_pbns = Vec::new();
        let mut all_kvs = Vec::new();
        let addr = self.fs_addr();
        let root_pbn = self.root_tree_pbn;
        btree_collect_all(&mut self.cache, root_pbn, addr, &mut node_pbns, &mut all_kvs)?;

        let mut inodes: BTreeMap<u64, FsInodeVal> = BTreeMap::new();
        let mut children: BTreeMap<u64, Vec<FsDirRec>> = BTreeMap::new();
        let mut symlinks: BTreeMap<u64, String> = BTreeMap::new();

        for (k, v) in &all_kvs {
            if k.len() < 8 {
                continue;
            }
            let (id, rt) = unpack_jkey_hdr(rd_u64(k, 0)?);
            match rt {
                APFS_TYPE_INODE => {
                    if let Ok(ino) = FsInodeVal::decode(v) {
                        inodes.insert(id, ino);
                    }
                }
                APFS_TYPE_DIR_REC => {
                    if let Ok(drec) = FsDirRec::decode(k, v, self.hashed_drec) {
                        children.entry(drec.parent_id).or_default().push(drec);
                    }
                }
                APFS_TYPE_XATTR => {
                    if let Ok(xa) = FsXattr::decode(k, v) {
                        if xa.name == APFS_SYMLINK_XATTR_NAME {
                            if let FsXattrPayload::Inline(data) = xa.payload {
                                symlinks.insert(id, trim_nul_utf8(&data));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut out = Vec::new();
        let mut stack: Vec<(u64, String)> = vec![(APFS_ROOT_DIR_OID, String::from("/"))];
        while let Some((dir_oid, dir_path)) = stack.pop() {
            if let Some(entries) = children.get(&dir_oid) {
                for drec in entries {
                    let full_path = if dir_path == "/" {
                        let mut p = String::from("/");
                        p.push_str(&drec.name);
                        p
                    } else {
                        let mut p = dir_path.clone();
                        p.push('/');
                        p.push_str(&drec.name);
                        p
                    };
                    let Some(ino) = inodes.get(&drec.file_id) else {
                        continue;
                    };
                    if ino.is_dir() {
                        out.push(ApfsCatalogEntry::Directory {
                            path: full_path.clone(),
                            oid: drec.file_id,
                        });
                        stack.push((drec.file_id, full_path));
                    } else if ino.is_symlink() {
                        let target = symlinks.get(&drec.file_id).cloned().unwrap_or_default();
                        out.push(ApfsCatalogEntry::Symlink {
                            path: full_path,
                            oid: drec.file_id,
                            target,
                        });
                    } else {
                        out.push(ApfsCatalogEntry::RegularFile {
                            path: full_path,
                            oid: drec.file_id,
                            mode: ino.mode,
                            size_bytes: ino.file_size(),
                        });
                    }
                }
            }
        }
        Ok(out)
    }

    /// Helper: split POSIX path into `(parent_oid, leaf_name)`.
    pub(crate) fn split_parent_and_name(&mut self, path: &str) -> Result<(u64, String), ApfsError> {
        let trimmed = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return Err(ApfsError::InvalidPath);
        }
        let (parent_str, leaf) = match trimmed.rfind('/') {
            Some(0) => ("/", &trimmed[1..]),
            Some(pos) => (&trimmed[..pos], &trimmed[pos + 1..]),
            None => ("/", trimmed),
        };
        if leaf.is_empty() || leaf == "." || leaf == ".." {
            return Err(ApfsError::InvalidPath);
        }
        let parent_oid = self.resolve_path_oid(parent_str, true)?;
        let parent_ino = self.stat_oid(parent_oid)?;
        if !parent_ino.is_dir() {
            return Err(ApfsError::NotADirectory);
        }
        Ok((parent_oid, String::from(leaf)))
    }
}

/// Helper to build a single `(obj_id, rec_type)` 8-byte key prefix for fast comparisons.
#[allow(dead_code)]
#[inline]
pub(crate) fn jkey_prefix(oid: u64, rec_type: u8) -> u64 {
    pack_jkey_hdr(oid, rec_type)
}
