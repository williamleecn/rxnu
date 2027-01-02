#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-fat32` — 100% `#![forbid(unsafe_code)]` Read-Write Microsoft FAT32 & VFAT Long File Name (`LFN`)
//! Filesystem Driver over `rxnu_storage::BlockDevice` (Stage M28 `v4.2.0`).

extern crate alloc;

pub mod bpb_fsinfo_dirty_spec;
pub mod fsck_cluster_chain_spec;
pub mod consts;
pub mod exfat_appledouble_darwin25;
pub mod exfat_fileset_stream_spec;
pub mod exfat_upcase_dir_mut_spec;
pub mod exfat_path_walker_spec;
pub mod iso9660_eltorito_spec;
pub mod iso9660_joliet_rockridge_spec;
pub mod iso_udf_hybrid_bridge_spec;
pub mod gpt_hybrid_mbr_sync_spec;
pub mod lfn;
pub mod udf_ecma167_spec;
pub mod vfat_lfn_ucs2_shortname_spec;
pub mod disktab_dkstat_appleraid_spec;
pub mod ntfs_mft_runlist_readonly_spec;
pub mod ext4_extent_tree_readonly_spec;

mod cluster_dir;

mod dir_mut_p65;

pub use consts::*;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use cluster_dir::{mark_dir_span_deleted, split_rel_path, write_short_entry_cluster_and_size};
use rxnu_hal::sync::IrqRwLock;
use rxnu_storage::{BlockDevice, StorageError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fat32Error {
    IoError,
    InvalidBpb,
    NotFound,
    AlreadyExists,
    NotADirectory,
    IsADirectory,
    DirectoryNotEmpty,
    NoSpace,
    CorruptFatChain,
    InvalidPath,
}

impl From<StorageError> for Fat32Error {
    fn from(_: StorageError) -> Self {
        Self::IoError
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fat32NodeStat {
    pub name: String,
    pub is_dir: bool,
    pub size_bytes: u32,
    pub first_cluster: u32,
    pub attr: u8,
}

#[derive(Clone)]
struct ParsedDirRecord {
    stat: Fat32NodeStat,
    short_name: [u8; 11],
    /// Byte offset of the 8.3 short entry within the serialized directory cluster stream.
    short_entry_offset: usize,
    /// Byte offset of the first preceding LFN entry (or `short_entry_offset` if none).
    span_start_offset: usize,
}

struct Fat32Inner {
    dev: Arc<dyn BlockDevice>,
    sectors_per_cluster: u32,
    reserved_sectors: u32,
    num_fats: u32,
    sectors_per_fat: u32,
    root_cluster: u32,
    data_start_lba: u64,
    total_clusters: u32,
    next_alloc_hint: u32,
}

/// Thread-safe Read-Write FAT32 + VFAT volume mounted over a `BlockDevice`.
pub struct Fat32Volume {
    label: String,
    inner: IrqRwLock<Fat32Inner>,
}

/// Formats `dev` as a standards-compliant FAT32 filesystem with BPB, FSInfo, backup boot sector,
/// mirrored FAT1/FAT2 tables, and an initialized root directory cluster (`cluster = 2`).
pub fn format_fat32_volume(dev: &dyn BlockDevice, volume_label: &str) -> Result<(), Fat32Error> {
    let total_sectors = dev.total_sectors();
    if total_sectors < 2048 {
        return Err(Fat32Error::InvalidBpb);
    }
    let spc: u32 = if total_sectors >= 262_144 { 8 } else { 1 };
    let reserved_sectors: u32 = 32;
    let num_fats: u32 = 2;
    let total_sec32 = total_sectors.min(u32::MAX as u64) as u32;
    let usable_after_res = total_sec32.saturating_sub(reserved_sectors);
    let est_clusters = usable_after_res / spc + 2;
    let sectors_per_fat = (est_clusters * 4).div_ceil(FAT32_SECTOR_SIZE as u32).max(1);

    let mut bpb = [0u8; FAT32_SECTOR_SIZE];
    bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
    bpb[3..11].copy_from_slice(b"RXNUFAT ");
    bpb[11..13].copy_from_slice(&(FAT32_SECTOR_SIZE as u16).to_le_bytes());
    bpb[13] = spc as u8;
    bpb[14..16].copy_from_slice(&(reserved_sectors as u16).to_le_bytes());
    bpb[16] = num_fats as u8;
    bpb[21] = 0xF8; // Fixed disk media
    bpb[32..36].copy_from_slice(&total_sec32.to_le_bytes());
    bpb[36..40].copy_from_slice(&sectors_per_fat.to_le_bytes());
    bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // Root cluster = 2
    bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector = 1
    bpb[50..52].copy_from_slice(&6u16.to_le_bytes()); // Backup boot sector = 6
    bpb[66] = 0x29;
    bpb[67..71].copy_from_slice(&0x5258_4E55u32.to_le_bytes());

    let mut lbl = [b' '; 11];
    for (i, b) in volume_label.bytes().take(11).enumerate() {
        lbl[i] = b.to_ascii_uppercase();
    }
    bpb[71..82].copy_from_slice(&lbl);
    bpb[82..90].copy_from_slice(b"FAT32   ");
    bpb[510..512].copy_from_slice(&FAT32_BOOT_SIG.to_le_bytes());

    let mut fsinfo = [0u8; FAT32_SECTOR_SIZE];
    fsinfo[0..4].copy_from_slice(&FAT32_FSINFO_LEAD_SIG.to_le_bytes());
    fsinfo[484..488].copy_from_slice(&FAT32_FSINFO_STRUC_SIG.to_le_bytes());
    fsinfo[488..492].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    fsinfo[492..496].copy_from_slice(&3u32.to_le_bytes());
    fsinfo[508..512].copy_from_slice(&FAT32_FSINFO_TRAIL_SIG.to_le_bytes());

    dev.write_sectors(0, &bpb)?;
    dev.write_sectors(1, &fsinfo)?;
    dev.write_sectors(6, &bpb)?;
    dev.write_sectors(7, &fsinfo)?;

    let zero_sec = [0u8; FAT32_SECTOR_SIZE];
    let mut fat_sec0 = [0u8; FAT32_SECTOR_SIZE];
    fat_sec0[0..4].copy_from_slice(&0x0FFF_FFF8u32.to_le_bytes());
    fat_sec0[4..8].copy_from_slice(&FAT32_CLUSTER_EOC.to_le_bytes());
    fat_sec0[8..12].copy_from_slice(&FAT32_CLUSTER_EOC.to_le_bytes()); // Root cluster 2 EOC

    for f in 0..num_fats {
        let fat_base = (reserved_sectors + f * sectors_per_fat) as u64;
        dev.write_sectors(fat_base, &fat_sec0)?;
        for s in 1..sectors_per_fat {
            dev.write_sectors(fat_base + (s as u64), &zero_sec)?;
        }
    }

    let data_start_lba = (reserved_sectors + num_fats * sectors_per_fat) as u64;
    let zero_cluster = vec![0u8; (spc as usize) * FAT32_SECTOR_SIZE];
    dev.write_sectors(data_start_lba, &zero_cluster)?;
    dev.flush()?;
    Ok(())
}

impl Fat32Volume {
    pub fn mount(dev: Arc<dyn BlockDevice>) -> Result<Arc<Self>, Fat32Error> {
        let mut bpb = [0u8; FAT32_SECTOR_SIZE];
        dev.read_sectors(0, &mut bpb)?;
        if u16::from_le_bytes([bpb[510], bpb[511]]) != FAT32_BOOT_SIG {
            return Err(Fat32Error::InvalidBpb);
        }
        let bps = u16::from_le_bytes([bpb[11], bpb[12]]) as usize;
        let spc = bpb[13] as u32;
        let reserved_sectors = u16::from_le_bytes([bpb[14], bpb[15]]) as u32;
        let num_fats = bpb[16] as u32;
        let root_ent_cnt_16 = u16::from_le_bytes([bpb[17], bpb[18]]);
        let total_sec16 = u16::from_le_bytes([bpb[19], bpb[20]]) as u32;
        let total_sec32 = u32::from_le_bytes([bpb[32], bpb[33], bpb[34], bpb[35]]);
        let total_sectors = if total_sec16 != 0 { total_sec16 } else { total_sec32 };
        let sectors_per_fat = u32::from_le_bytes([bpb[36], bpb[37], bpb[38], bpb[39]]);
        let root_cluster = u32::from_le_bytes([bpb[44], bpb[45], bpb[46], bpb[47]]) & FAT32_ENTRY_MASK;

        if bps != FAT32_SECTOR_SIZE
            || spc == 0
            || !spc.is_power_of_two()
            || reserved_sectors == 0
            || num_fats == 0
            || root_ent_cnt_16 != 0
            || sectors_per_fat == 0
            || root_cluster < FAT32_CLUSTER_MIN_VALID
            || (total_sectors as u64) > dev.total_sectors()
        {
            return Err(Fat32Error::InvalidBpb);
        }

        let fat_total_secs = num_fats.saturating_mul(sectors_per_fat);
        let data_start_sec = reserved_sectors.saturating_add(fat_total_secs);
        if total_sectors <= data_start_sec {
            return Err(Fat32Error::InvalidBpb);
        }
        let total_clusters = (total_sectors - data_start_sec) / spc;
        let raw_lbl = core::str::from_utf8(&bpb[71..82]).unwrap_or("FAT32").trim_end();
        let label = String::from(if raw_lbl.is_empty() { "FAT32" } else { raw_lbl });

        Ok(Arc::new(Self {
            label,
            inner: IrqRwLock::new(Fat32Inner {
                dev,
                sectors_per_cluster: spc,
                reserved_sectors,
                num_fats,
                sectors_per_fat,
                root_cluster,
                data_start_lba: data_start_sec as u64,
                total_clusters,
                next_alloc_hint: 3,
            }),
        }))
    }

    pub fn volume_label(&self) -> &str {
        &self.label
    }

    #[inline]
    pub fn bytes_per_sector(&self) -> u16 {
        FAT32_SECTOR_SIZE as u16
    }

    pub fn sectors_per_cluster(&self) -> u8 {
        self.inner.read().sectors_per_cluster as u8
    }

    pub fn bytes_per_cluster(&self) -> u32 {
        let g = self.inner.read();
        g.sectors_per_cluster.saturating_mul(FAT32_SECTOR_SIZE as u32)
    }

    pub fn root_dir_cluster(&self) -> u32 {
        self.inner.read().root_cluster
    }

    pub fn total_clusters(&self) -> u32 {
        self.inner.read().total_clusters
    }

    pub fn stat_path(&self, path: &str) -> Result<Fat32NodeStat, Fat32Error> {
        let g = self.inner.read();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Ok(Fat32NodeStat {
                name: String::from("/"),
                is_dir: true,
                size_bytes: 0,
                first_cluster: g.root_cluster,
                attr: ATTR_DIRECTORY,
            });
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (_, recs) = g.read_dir_records(parent_clus)?;
        recs.into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .map(|r| r.stat)
            .ok_or(Fat32Error::NotFound)
    }

    pub fn list_dir(&self, path: &str) -> Result<Vec<Fat32NodeStat>, Fat32Error> {
        let g = self.inner.read();
        let dir_clus = g.resolve_dir_cluster(path)?;
        let (_, recs) = g.read_dir_records(dir_clus)?;
        Ok(recs
            .into_iter()
            .filter(|r| r.stat.name != "." && r.stat.name != "..")
            .map(|r| r.stat)
            .collect())
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, Fat32Error> {
        let g = self.inner.read();
        Self::read_file_locked(&g, path)
    }

    pub(crate) fn read_file_locked(g: &Fat32Inner, path: &str) -> Result<Vec<u8>, Fat32Error> {
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::IsADirectory);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (_, recs) = g.read_dir_records(parent_clus)?;
        let rec = recs
            .into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .ok_or(Fat32Error::NotFound)?;
        if rec.stat.is_dir {
            return Err(Fat32Error::IsADirectory);
        }
        if rec.stat.size_bytes == 0 || rec.stat.first_cluster < FAT32_CLUSTER_MIN_VALID {
            return Ok(Vec::new());
        }
        let mut raw = g.read_cluster_chain(rec.stat.first_cluster)?;
        raw.truncate(rec.stat.size_bytes as usize);
        Ok(raw)
    }

    pub fn read_range(&self, path: &str, offset: u64, dst: &mut [u8]) -> Result<usize, Fat32Error> {
        if dst.is_empty() {
            return Ok(0);
        }
        let data = self.read_file(path)?;
        let off = offset as usize;
        if off >= data.len() {
            return Ok(0);
        }
        let take = (data.len() - off).min(dst.len());
        dst[..take].copy_from_slice(&data[off..off + take]);
        Ok(take)
    }

    pub fn write_file(&self, path: &str, data: &[u8]) -> Result<(), Fat32Error> {
        let mut g = self.inner.write();
        Self::write_file_locked(&mut g, path, data)
    }

    pub(crate) fn write_file_locked(
        g: &mut Fat32Inner,
        path: &str,
        data: &[u8],
    ) -> Result<(), Fat32Error> {
        if data.len() > u32::MAX as usize {
            return Err(Fat32Error::NoSpace);
        }
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::IsADirectory);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;

        if let Some(existing) = recs.iter().find(|r| r.stat.name.eq_ignore_ascii_case(leaf)) {
            if existing.stat.is_dir {
                return Err(Fat32Error::IsADirectory);
            }
            let new_first = if data.is_empty() {
                0
            } else {
                g.alloc_and_write_chain(data)?
            };
            let old_first = existing.stat.first_cluster;
            write_short_entry_cluster_and_size(
                &mut dir_bytes[existing.short_entry_offset..existing.short_entry_offset + 32],
                new_first,
                data.len() as u32,
            );
            if let Err(e) = g.overwrite_cluster_chain(parent_clus, &dir_bytes) {
                if new_first >= FAT32_CLUSTER_MIN_VALID {
                    let _ = g.free_cluster_chain(new_first);
                }
                return Err(e);
            }
            if old_first >= FAT32_CLUSTER_MIN_VALID {
                let _ = g.free_cluster_chain(old_first);
            }
            return Ok(());
        }

        let new_first = if data.is_empty() {
            0
        } else {
            g.alloc_and_write_chain(data)?
        };
        if let Err(e) = g.insert_new_dir_record(
            parent_clus,
            &mut dir_bytes,
            &recs,
            leaf,
            ATTR_ARCHIVE,
            new_first,
            data.len() as u32,
        ) {
            if new_first >= FAT32_CLUSTER_MIN_VALID {
                let _ = g.free_cluster_chain(new_first);
            }
            return Err(e);
        }
        Ok(())
    }

    pub fn write_range(&self, path: &str, offset: u64, src: &[u8]) -> Result<usize, Fat32Error> {
        let mut g = self.inner.write();
        let mut cur = match Self::read_file_locked(&g, path) {
            Ok(b) => b,
            Err(Fat32Error::NotFound) => Vec::new(),
            Err(e) => return Err(e),
        };
        let off = usize::try_from(offset).map_err(|_| Fat32Error::NoSpace)?;
        let end = off.checked_add(src.len()).ok_or(Fat32Error::NoSpace)?;
        if cur.len() < end {
            cur.resize(end, 0);
        }
        cur[off..end].copy_from_slice(src);
        Self::write_file_locked(&mut g, path, &cur)?;
        Ok(src.len())
    }

    pub fn truncate_file(&self, path: &str, new_len: u64) -> Result<(), Fat32Error> {
        let mut g = self.inner.write();
        let mut cur = Self::read_file_locked(&g, path)?;
        let target = (new_len as usize).min(u32::MAX as usize);
        cur.resize(target, 0);
        Self::write_file_locked(&mut g, path, &cur)
    }

}
