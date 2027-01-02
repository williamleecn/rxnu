#![forbid(unsafe_code)]
//! Native Apple APFS Container & Streaming Volume Read Engine.
//!
//! Reads real Apple `hdiutil` / `newfs_apfs` containers and RXNU-formatted native
//! APFS containers with zero full-disk RAM preload: all B-Tree lookups and file
//! extent reads stream on demand through `StreamingBlockCache`.
//!
//! 100% Safe Rust (`#![forbid(unsafe_code)]`), `#![no_std]` + `alloc`.

#[path = "native_volume_p63.rs"]
mod native_volume_p63;
pub use self::native_volume_p63::*;
pub use crate::native_volume_cache::{ApfsShardedCacheStats, APFS_CACHE_SHARDS};

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rxnu_storage::BlockDevice;

use crate::block_cache::StreamingBlockCache;
use crate::consts::*;
use crate::hash::{rd_u16, rd_u32, rd_u64, verify_obj_checksum};
use crate::native_btree::{omap_lookup, parse_omap_header};
use crate::native_fs_records::{pack_jkey_hdr, trim_nul_utf8};
use crate::native_spaceman::{
    is_native_apfs_block0, scan_latest_checkpoint, CheckpointState, NxSuperblock,
};
use crate::ApfsError;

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

/// Helper to build a single `(obj_id, rec_type)` 8-byte key prefix for fast comparisons.
#[allow(dead_code)]
#[inline]
pub(crate) fn jkey_prefix(oid: u64, rec_type: u8) -> u64 {
    pack_jkey_hdr(oid, rec_type)
}

impl NativeApfsVolume {
    /// Human-readable Apple APFS role name for this volume (`apfs_superblock_t.apfs_role`).
    #[inline]
    pub fn volume_role_name(&self) -> &'static str {
        apfs_volume_role_name(self.apsb.role)
    }

    /// Returns `true` if `APFS_INCOMPAT_SEALED_VOLUME` is set on this volume.
    #[inline]
    pub fn is_sealed_volume(&self) -> bool {
        (self.apsb.incompat_features & APFS_INCOMPAT_SEALED_VOLUME) != 0
    }

    /// Returns `true` if `APFS_INCOMPAT_CASE_INSENSITIVE` is set on this volume.
    #[inline]
    pub fn is_case_insensitive(&self) -> bool {
        (self.apsb.incompat_features & APFS_INCOMPAT_CASE_INSENSITIVE) != 0
    }

    /// Returns `true` if `APFS_INCOMPAT_NORMALIZATION_INSENSITIVE` is set on this volume.
    #[inline]
    pub fn is_normalization_insensitive(&self) -> bool {
        (self.apsb.incompat_features & APFS_INCOMPAT_NORMALIZATION_INSENSITIVE) != 0
    }

    /// Returns `true` if `APFS_FS_UNENCRYPTED` is set in `apfs_fs_flags`.
    #[inline]
    pub fn is_unencrypted(&self) -> bool {
        (self.apsb.fs_flags & APFS_FS_UNENCRYPTED) != 0
    }

    /// Returns `true` if this volume carries the `APFS_VOL_ROLE_SYSTEM` role.
    #[inline]
    pub fn is_system_role(&self) -> bool {
        self.apsb.role == APFS_VOL_ROLE_SYSTEM
    }

    /// Returns `true` if this volume carries the `APFS_VOL_ROLE_DATA` role.
    #[inline]
    pub fn is_data_role(&self) -> bool {
        self.apsb.role == APFS_VOL_ROLE_DATA
    }

    /// Returns `true` if `APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE` is set on this volume.
    #[inline]
    pub fn supports_volgroup_system_ino_space(&self) -> bool {
        (self.apsb.features & APFS_FEATURE_VOLGRP_SYSTEM_INO_SPACE) != 0
    }
}
