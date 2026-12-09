#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-fat32` — 100% `#![forbid(unsafe_code)]` Read-Write Microsoft FAT32 & VFAT Long File Name (`LFN`)
//! Filesystem Driver over `rxnu_storage::BlockDevice` (Stage M28 `v4.2.0`).

extern crate alloc;

pub mod consts;
pub mod lfn;

pub use consts::*;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use lfn::{
    decode_lfn_entry_utf16, decode_short_name_8_3, encode_lfn_entries, generate_short_name_8_3,
    vfat_short_name_checksum,
};
use rxnu_hal::sync::IrqSpinLock;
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
    inner: IrqSpinLock<Fat32Inner>,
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
            inner: IrqSpinLock::new(Fat32Inner {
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

    pub fn stat_path(&self, path: &str) -> Result<Fat32NodeStat, Fat32Error> {
        let g = self.inner.lock();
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
        let g = self.inner.lock();
        let dir_clus = g.resolve_dir_cluster(path)?;
        let (_, recs) = g.read_dir_records(dir_clus)?;
        Ok(recs
            .into_iter()
            .filter(|r| r.stat.name != "." && r.stat.name != "..")
            .map(|r| r.stat)
            .collect())
    }

    pub fn read_file(&self, path: &str) -> Result<Vec<u8>, Fat32Error> {
        let g = self.inner.lock();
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
        if data.len() > u32::MAX as usize {
            return Err(Fat32Error::NoSpace);
        }
        let mut g = self.inner.lock();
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
            if existing.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
                g.free_cluster_chain(existing.stat.first_cluster)?;
            }
            let new_first = if data.is_empty() {
                0
            } else {
                g.alloc_and_write_chain(data)?
            };
            write_short_entry_cluster_and_size(
                &mut dir_bytes[existing.short_entry_offset..existing.short_entry_offset + 32],
                new_first,
                data.len() as u32,
            );
            g.overwrite_cluster_chain(parent_clus, &dir_bytes)?;
            return Ok(());
        }

        let new_first = if data.is_empty() {
            0
        } else {
            g.alloc_and_write_chain(data)?
        };
        g.insert_new_dir_record(parent_clus, &mut dir_bytes, &recs, leaf, ATTR_ARCHIVE, new_first, data.len() as u32)
    }

    pub fn write_range(&self, path: &str, offset: u64, src: &[u8]) -> Result<usize, Fat32Error> {
        let mut cur = match self.read_file(path) {
            Ok(b) => b,
            Err(Fat32Error::NotFound) => Vec::new(),
            Err(e) => return Err(e),
        };
        let off = offset as usize;
        let end = off.checked_add(src.len()).ok_or(Fat32Error::NoSpace)?;
        if cur.len() < end {
            cur.resize(end, 0);
        }
        cur[off..end].copy_from_slice(src);
        self.write_file(path, &cur)?;
        Ok(src.len())
    }

    pub fn truncate_file(&self, path: &str, new_len: u64) -> Result<(), Fat32Error> {
        let mut cur = self.read_file(path)?;
        let target = (new_len as usize).min(u32::MAX as usize);
        cur.resize(target, 0);
        self.write_file(path, &cur)
    }

    pub fn mkdir(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::AlreadyExists);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        if recs.iter().any(|r| r.stat.name.eq_ignore_ascii_case(leaf)) {
            return Err(Fat32Error::AlreadyExists);
        }

        let dir_clus = g.alloc_single_zeroed_cluster()?;
        let mut init_dir = vec![0u8; g.cluster_bytes()];
        init_dir[0..11].copy_from_slice(b".          ");
        init_dir[11] = ATTR_DIRECTORY;
        write_short_entry_cluster_and_size(&mut init_dir[0..32], dir_clus, 0);

        init_dir[32..43].copy_from_slice(b"..         ");
        init_dir[43] = ATTR_DIRECTORY;
        let dotdot_clus = if parent_clus == g.root_cluster { 0 } else { parent_clus };
        write_short_entry_cluster_and_size(&mut init_dir[32..64], dotdot_clus, 0);

        g.write_cluster_bytes(dir_clus, &init_dir)?;
        g.insert_new_dir_record(parent_clus, &mut dir_bytes, &recs, leaf, ATTR_DIRECTORY, dir_clus, 0)
    }

    pub fn unlink(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::IsADirectory);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        let rec = recs
            .into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .ok_or(Fat32Error::NotFound)?;
        if rec.stat.is_dir {
            return Err(Fat32Error::IsADirectory);
        }
        if rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
            g.free_cluster_chain(rec.stat.first_cluster)?;
        }
        mark_dir_span_deleted(&mut dir_bytes, rec.span_start_offset, rec.short_entry_offset);
        g.overwrite_cluster_chain(parent_clus, &dir_bytes)
    }

    pub fn rmdir(&self, path: &str) -> Result<(), Fat32Error> {
        let mut g = self.inner.lock();
        let parts = split_rel_path(path)?;
        if parts.is_empty() {
            return Err(Fat32Error::InvalidPath);
        }
        let (parent_clus, leaf) = g.resolve_parent_dir(&parts)?;
        let (mut dir_bytes, recs) = g.read_dir_records(parent_clus)?;
        let rec = recs
            .into_iter()
            .find(|r| r.stat.name.eq_ignore_ascii_case(leaf))
            .ok_or(Fat32Error::NotFound)?;
        if !rec.stat.is_dir {
            return Err(Fat32Error::NotADirectory);
        }
        let (_, child_recs) = g.read_dir_records(rec.stat.first_cluster)?;
        if child_recs.iter().any(|c| c.stat.name != "." && c.stat.name != "..") {
            return Err(Fat32Error::DirectoryNotEmpty);
        }
        if rec.stat.first_cluster >= FAT32_CLUSTER_MIN_VALID {
            g.free_cluster_chain(rec.stat.first_cluster)?;
        }
        mark_dir_span_deleted(&mut dir_bytes, rec.span_start_offset, rec.short_entry_offset);
        g.overwrite_cluster_chain(parent_clus, &dir_bytes)
    }

    pub fn rename(&self, src_path: &str, dst_path: &str) -> Result<(), Fat32Error> {
        let st = self.stat_path(src_path)?;
        if st.is_dir {
            let children = self.list_dir(src_path)?;
            if !children.is_empty() {
                return Err(Fat32Error::DirectoryNotEmpty);
            }
            if self.stat_path(dst_path).is_ok() {
                let _ = self.rmdir(dst_path);
            }
            self.mkdir(dst_path)?;
            return self.rmdir(src_path);
        }
        let payload = self.read_file(src_path)?;
        self.write_file(dst_path, &payload)?;
        self.unlink(src_path)
    }

    pub fn flush(&self) -> Result<(), Fat32Error> {
        self.inner.lock().dev.flush().map_err(Fat32Error::from)
    }
}

fn split_rel_path(path: &str) -> Result<Vec<&str>, Fat32Error> {
    let mut out = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(Fat32Error::InvalidPath);
        }
        out.push(seg);
    }
    Ok(out)
}

fn write_short_entry_cluster_and_size(entry: &mut [u8], first_cluster: u32, size_bytes: u32) {
    let hi = ((first_cluster >> 16) as u16).to_le_bytes();
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    entry[20..22].copy_from_slice(&hi);
    entry[26..28].copy_from_slice(&lo);
    entry[28..32].copy_from_slice(&size_bytes.to_le_bytes());
}

fn mark_dir_span_deleted(dir_bytes: &mut [u8], span_start: usize, short_off: usize) {
    let mut off = span_start;
    while off <= short_off && off + DIR_ENTRY_SIZE <= dir_bytes.len() {
        dir_bytes[off] = DIR_ENTRY_FREE;
        off += DIR_ENTRY_SIZE;
    }
}

impl Fat32Inner {
    #[inline]
    fn cluster_bytes(&self) -> usize {
        (self.sectors_per_cluster as usize) * FAT32_SECTOR_SIZE
    }

    #[inline]
    fn cluster_to_lba(&self, cluster: u32) -> u64 {
        self.data_start_lba + ((cluster - 2) as u64) * (self.sectors_per_cluster as u64)
    }

    fn read_fat_entry(&self, cluster: u32) -> Result<u32, Fat32Error> {
        let byte_off = (cluster as u64) * 4;
        let sec_lba = (self.reserved_sectors as u64) + (byte_off / (FAT32_SECTOR_SIZE as u64));
        let in_sec = (byte_off % (FAT32_SECTOR_SIZE as u64)) as usize;
        let mut sec = [0u8; FAT32_SECTOR_SIZE];
        self.dev.read_sectors(sec_lba, &mut sec)?;
        let raw = u32::from_le_bytes([sec[in_sec], sec[in_sec + 1], sec[in_sec + 2], sec[in_sec + 3]]);
        Ok(raw & FAT32_ENTRY_MASK)
    }

    fn write_fat_entry(&self, cluster: u32, val: u32) -> Result<(), Fat32Error> {
        let byte_off = (cluster as u64) * 4;
        let rel_sec = byte_off / (FAT32_SECTOR_SIZE as u64);
        let in_sec = (byte_off % (FAT32_SECTOR_SIZE as u64)) as usize;
        let masked = val & FAT32_ENTRY_MASK;

        for f in 0..self.num_fats {
            let lba = (self.reserved_sectors as u64) + (f as u64) * (self.sectors_per_fat as u64) + rel_sec;
            let mut sec = [0u8; FAT32_SECTOR_SIZE];
            self.dev.read_sectors(lba, &mut sec)?;
            let old_hi = u32::from_le_bytes([sec[in_sec], sec[in_sec + 1], sec[in_sec + 2], sec[in_sec + 3]]) & 0xF000_0000;
            let merged = (old_hi | masked).to_le_bytes();
            sec[in_sec..in_sec + 4].copy_from_slice(&merged);
            self.dev.write_sectors(lba, &sec)?;
        }
        Ok(())
    }

    fn alloc_free_cluster(&mut self) -> Result<u32, Fat32Error> {
        let max_clus = self.total_clusters + 2;
        let start = self.next_alloc_hint.clamp(2, max_clus - 1);
        for step in 0..(self.total_clusters as usize) {
            let c = 2 + (((start - 2) as usize + step) % (self.total_clusters as usize)) as u32;
            if self.read_fat_entry(c)? == FAT32_CLUSTER_FREE {
                self.write_fat_entry(c, FAT32_CLUSTER_EOC)?;
                self.next_alloc_hint = if c + 1 < max_clus { c + 1 } else { 2 };
                return Ok(c);
            }
        }
        Err(Fat32Error::NoSpace)
    }

    fn alloc_single_zeroed_cluster(&mut self) -> Result<u32, Fat32Error> {
        let c = self.alloc_free_cluster()?;
        let zero = vec![0u8; self.cluster_bytes()];
        self.write_cluster_bytes(c, &zero)?;
        Ok(c)
    }

    fn free_cluster_chain(&mut self, start_cluster: u32) -> Result<(), Fat32Error> {
        let mut cur = start_cluster;
        let mut hops = 0usize;
        while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN {
            hops += 1;
            if hops > MAX_FAT_CHAIN_CLUSTERS {
                return Err(Fat32Error::CorruptFatChain);
            }
            let next = self.read_fat_entry(cur)?;
            self.write_fat_entry(cur, FAT32_CLUSTER_FREE)?;
            cur = next;
        }
        Ok(())
    }

    fn follow_chain(&self, start_cluster: u32) -> Result<Vec<u32>, Fat32Error> {
        let mut out = Vec::new();
        let mut cur = start_cluster;
        while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN {
            if out.len() >= MAX_FAT_CHAIN_CLUSTERS {
                return Err(Fat32Error::CorruptFatChain);
            }
            out.push(cur);
            cur = self.read_fat_entry(cur)?;
        }
        Ok(out)
    }

    fn write_cluster_bytes(&self, cluster: u32, buf: &[u8]) -> Result<(), Fat32Error> {
        self.dev.write_sectors(self.cluster_to_lba(cluster), buf)?;
        Ok(())
    }

    fn read_cluster_chain(&self, start_cluster: u32) -> Result<Vec<u8>, Fat32Error> {
        let chain = self.follow_chain(start_cluster)?;
        let cb = self.cluster_bytes();
        let mut out = vec![0u8; chain.len() * cb];
        for (i, &c) in chain.iter().enumerate() {
            self.dev
                .read_sectors(self.cluster_to_lba(c), &mut out[i * cb..(i + 1) * cb])?;
        }
        Ok(out)
    }

    fn alloc_and_write_chain(&mut self, data: &[u8]) -> Result<u32, Fat32Error> {
        let cb = self.cluster_bytes();
        let needed = data.len().div_ceil(cb).max(1);
        let mut chain = Vec::with_capacity(needed);
        for _ in 0..needed {
            let c = self.alloc_free_cluster()?;
            if let Some(&prev) = chain.last() {
                self.write_fat_entry(prev, c)?;
            }
            chain.push(c);
        }
        let mut block = vec![0u8; cb];
        for (i, &c) in chain.iter().enumerate() {
            block.fill(0);
            let s = i * cb;
            let take = (data.len().saturating_sub(s)).min(cb);
            if take > 0 {
                block[..take].copy_from_slice(&data[s..s + take]);
            }
            self.write_cluster_bytes(c, &block)?;
        }
        Ok(chain[0])
    }

    fn overwrite_cluster_chain(&mut self, start_cluster: u32, data: &[u8]) -> Result<(), Fat32Error> {
        let cb = self.cluster_bytes();
        let needed = data.len().div_ceil(cb).max(1);
        let mut chain = self.follow_chain(start_cluster)?;
        while chain.len() < needed {
            let c = self.alloc_free_cluster()?;
            if let Some(&prev) = chain.last() {
                self.write_fat_entry(prev, c)?;
            }
            chain.push(c);
        }
        let mut block = vec![0u8; cb];
        for (i, &c) in chain.iter().take(needed).enumerate() {
            block.fill(0);
            let s = i * cb;
            let take = (data.len().saturating_sub(s)).min(cb);
            if take > 0 {
                block[..take].copy_from_slice(&data[s..s + take]);
            }
            self.write_cluster_bytes(c, &block)?;
        }
        Ok(())
    }

    fn read_dir_records(&self, dir_cluster: u32) -> Result<(Vec<u8>, Vec<ParsedDirRecord>), Fat32Error> {
        let raw = self.read_cluster_chain(dir_cluster)?;
        let mut out = Vec::new();
        let mut lfn_parts: Vec<(u8, Vec<u16>)> = Vec::new();
        let mut lfn_checksum: Option<u8> = None;
        let mut lfn_span_start: Option<usize> = None;

        let mut off = 0usize;
        while off + DIR_ENTRY_SIZE <= raw.len() {
            let ent: &[u8; 32] = raw[off..off + 32].try_into().unwrap();
            if ent[0] == DIR_ENTRY_END {
                break;
            }
            if ent[0] == DIR_ENTRY_FREE {
                lfn_parts.clear();
                lfn_checksum = None;
                lfn_span_start = None;
                off += DIR_ENTRY_SIZE;
                continue;
            }
            let attr = ent[11];
            if (attr & ATTR_LONG_NAME_MASK) == ATTR_LONG_NAME {
                let ord = ent[0] & 0x3F;
                if (ent[0] & LFN_LAST_LONG_ENTRY) != 0 {
                    lfn_parts.clear();
                    lfn_checksum = Some(ent[13]);
                    lfn_span_start = Some(off);
                }
                lfn_parts.push((ord, decode_lfn_entry_utf16(ent)));
                off += DIR_ENTRY_SIZE;
                continue;
            }
            if (attr & ATTR_VOLUME_ID) != 0 {
                lfn_parts.clear();
                lfn_checksum = None;
                lfn_span_start = None;
                off += DIR_ENTRY_SIZE;
                continue;
            }

            let short_name: [u8; 11] = ent[0..11].try_into().unwrap();
            let expected_sum = vfat_short_name_checksum(&short_name);
            let name = if lfn_checksum == Some(expected_sum) && !lfn_parts.is_empty() {
                lfn_parts.sort_by_key(|(ord, _)| *ord);
                let mut units = Vec::new();
                for (_, part) in &lfn_parts {
                    units.extend_from_slice(part);
                }
                String::from_utf16_lossy(&units)
            } else {
                decode_short_name_8_3(&short_name, ent[12])
            };
            let span_start_offset = if lfn_checksum == Some(expected_sum) {
                lfn_span_start.unwrap_or(off)
            } else {
                off
            };

            let hi = u16::from_le_bytes([ent[20], ent[21]]) as u32;
            let lo = u16::from_le_bytes([ent[26], ent[27]]) as u32;
            let first_cluster = ((hi << 16) | lo) & FAT32_ENTRY_MASK;
            let size_bytes = u32::from_le_bytes([ent[28], ent[29], ent[30], ent[31]]);

            out.push(ParsedDirRecord {
                stat: Fat32NodeStat {
                    name,
                    is_dir: (attr & ATTR_DIRECTORY) != 0,
                    size_bytes,
                    first_cluster,
                    attr,
                },
                short_name,
                short_entry_offset: off,
                span_start_offset,
            });

            lfn_parts.clear();
            lfn_checksum = None;
            lfn_span_start = None;
            off += DIR_ENTRY_SIZE;
        }
        Ok((raw, out))
    }

    fn resolve_dir_cluster(&self, path: &str) -> Result<u32, Fat32Error> {
        let parts = split_rel_path(path)?;
        let mut cur = self.root_cluster;
        for seg in parts {
            let (_, recs) = self.read_dir_records(cur)?;
            let found = recs
                .into_iter()
                .find(|r| r.stat.name.eq_ignore_ascii_case(seg))
                .ok_or(Fat32Error::NotFound)?;
            if !found.stat.is_dir {
                return Err(Fat32Error::NotADirectory);
            }
            cur = found.stat.first_cluster;
        }
        Ok(cur)
    }

    fn resolve_parent_dir<'a>(&self, parts: &'a [&'a str]) -> Result<(u32, &'a str), Fat32Error> {
        let mut cur = self.root_cluster;
        for &seg in &parts[..parts.len() - 1] {
            let (_, recs) = self.read_dir_records(cur)?;
            let found = recs
                .into_iter()
                .find(|r| r.stat.name.eq_ignore_ascii_case(seg))
                .ok_or(Fat32Error::NotFound)?;
            if !found.stat.is_dir {
                return Err(Fat32Error::NotADirectory);
            }
            cur = found.stat.first_cluster;
        }
        Ok((cur, parts[parts.len() - 1]))
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_new_dir_record(
        &mut self,
        dir_clus: u32,
        dir_bytes: &mut Vec<u8>,
        existing_recs: &[ParsedDirRecord],
        name: &str,
        attr: u8,
        first_cluster: u32,
        size_bytes: u32,
    ) -> Result<(), Fat32Error> {
        let existing_shorts: Vec<[u8; 11]> = existing_recs.iter().map(|r| r.short_name).collect();
        let (short_name, needs_lfn) = generate_short_name_8_3(name, &existing_shorts);
        let checksum = vfat_short_name_checksum(&short_name);
        let lfn_entries = if needs_lfn {
            encode_lfn_entries(name, checksum)
        } else {
            Vec::new()
        };
        let slots_needed = lfn_entries.len() + 1;

        let insert_off = loop {
            if let Some(off) = find_contiguous_free_dir_slots(dir_bytes, slots_needed) {
                break off;
            }
            let cb = self.cluster_bytes();
            dir_bytes.resize(dir_bytes.len() + cb, 0);
        };

        let mut cursor = insert_off;
        for lfn_ent in &lfn_entries {
            dir_bytes[cursor..cursor + 32].copy_from_slice(lfn_ent);
            cursor += 32;
        }
        let mut short_ent = [0u8; 32];
        short_ent[0..11].copy_from_slice(&short_name);
        short_ent[11] = attr;
        // Encode deterministic 2026-12-09 FAT date (`((2026-1980)<<9)|(12<<5)|9 = 0x5D89`)
        short_ent[16..18].copy_from_slice(&0x5D89u16.to_le_bytes());
        short_ent[18..20].copy_from_slice(&0x5D89u16.to_le_bytes());
        short_ent[24..26].copy_from_slice(&0x5D89u16.to_le_bytes());
        write_short_entry_cluster_and_size(&mut short_ent, first_cluster, size_bytes);
        dir_bytes[cursor..cursor + 32].copy_from_slice(&short_ent);

        self.overwrite_cluster_chain(dir_clus, dir_bytes)
    }
}

fn find_contiguous_free_dir_slots(dir_bytes: &[u8], slots_needed: usize) -> Option<usize> {
    let total_slots = dir_bytes.len() / DIR_ENTRY_SIZE;
    let mut run_start = 0usize;
    let mut run_len = 0usize;

    for slot in 0..total_slots {
        let b0 = dir_bytes[slot * DIR_ENTRY_SIZE];
        if b0 == DIR_ENTRY_END || b0 == DIR_ENTRY_FREE {
            if run_len == 0 {
                run_start = slot;
            }
            run_len += 1;
            if run_len >= slots_needed {
                return Some(run_start * DIR_ENTRY_SIZE);
            }
            if b0 == DIR_ENTRY_END && (total_slots - run_start) >= slots_needed {
                return Some(run_start * DIR_ENTRY_SIZE);
            }
        } else {
            run_len = 0;
        }
    }
    None
}
