#![forbid(unsafe_code)]

//! FAT32 Cluster Chain Allocation/Traversal and VFAT Directory Entry Stream Parsers & Mutators.

use super::*;
use crate::lfn::{
    decode_lfn_entry_utf16, decode_short_name_8_3, encode_lfn_entries, generate_short_name_8_3,
    vfat_short_name_checksum,
};

pub(super) fn split_rel_path(path: &str) -> Result<Vec<&str>, Fat32Error> {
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

pub(super) fn write_short_entry_cluster_and_size(entry: &mut [u8], first_cluster: u32, size_bytes: u32) {
    let hi = ((first_cluster >> 16) as u16).to_le_bytes();
    let lo = ((first_cluster & 0xFFFF) as u16).to_le_bytes();
    entry[20..22].copy_from_slice(&hi);
    entry[26..28].copy_from_slice(&lo);
    entry[28..32].copy_from_slice(&size_bytes.to_le_bytes());
}

pub(super) fn mark_dir_span_deleted(dir_bytes: &mut [u8], span_start: usize, short_off: usize) {
    let mut off = span_start;
    while off <= short_off && off + DIR_ENTRY_SIZE <= dir_bytes.len() {
        dir_bytes[off] = DIR_ENTRY_FREE;
        off += DIR_ENTRY_SIZE;
    }
}

impl Fat32Inner {
    #[inline]
    pub(super) fn cluster_bytes(&self) -> usize {
        (self.sectors_per_cluster as usize) * FAT32_SECTOR_SIZE
    }

    #[inline]
    fn cluster_to_lba(&self, cluster: u32) -> u64 {
        self.data_start_lba + ((cluster - 2) as u64) * (self.sectors_per_cluster as u64)
    }

    fn read_fat_entry(&self, cluster: u32) -> Result<u32, Fat32Error> {
        if cluster < FAT32_CLUSTER_MIN_VALID || cluster >= self.total_clusters.saturating_add(2) {
            return Err(Fat32Error::CorruptFatChain);
        }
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

    pub(super) fn alloc_single_zeroed_cluster(&mut self) -> Result<u32, Fat32Error> {
        let c = self.alloc_free_cluster()?;
        let zero = vec![0u8; self.cluster_bytes()];
        self.write_cluster_bytes(c, &zero)?;
        Ok(c)
    }

    pub(super) fn free_cluster_chain(&mut self, start_cluster: u32) -> Result<(), Fat32Error> {
        let mut cur = start_cluster;
        let mut hops = 0usize;
        let max_hops = (self.total_clusters as usize).min(MAX_FAT_CHAIN_CLUSTERS);
        while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN {
            hops += 1;
            if hops > max_hops {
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
        let max_hops = (self.total_clusters as usize).min(MAX_FAT_CHAIN_CLUSTERS);
        while cur >= FAT32_CLUSTER_MIN_VALID && cur < FAT32_CLUSTER_EOC_MIN {
            if out.len() >= max_hops {
                return Err(Fat32Error::CorruptFatChain);
            }
            out.push(cur);
            cur = self.read_fat_entry(cur)?;
        }
        Ok(out)
    }

    pub(super) fn write_cluster_bytes(&self, cluster: u32, buf: &[u8]) -> Result<(), Fat32Error> {
        self.dev.write_sectors(self.cluster_to_lba(cluster), buf)?;
        Ok(())
    }

    pub(super) fn read_cluster_chain(&self, start_cluster: u32) -> Result<Vec<u8>, Fat32Error> {
        let chain = self.follow_chain(start_cluster)?;
        let cb = self.cluster_bytes();
        let mut out = vec![0u8; chain.len() * cb];
        for (i, &c) in chain.iter().enumerate() {
            self.dev
                .read_sectors(self.cluster_to_lba(c), &mut out[i * cb..(i + 1) * cb])?;
        }
        Ok(out)
    }

    pub(super) fn alloc_and_write_chain(&mut self, data: &[u8]) -> Result<u32, Fat32Error> {
        let cb = self.cluster_bytes();
        let needed = data.len().div_ceil(cb).max(1);
        let mut chain = Vec::with_capacity(needed);
        for _ in 0..needed {
            let Ok(c) = self.alloc_free_cluster() else {
                if let Some(&first) = chain.first() { let _ = self.free_cluster_chain(first); }
                return Err(Fat32Error::NoSpace);
            };
            if let Some(&prev) = chain.last() { self.write_fat_entry(prev, c)?; }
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

    pub(super) fn overwrite_cluster_chain(&mut self, start_cluster: u32, data: &[u8]) -> Result<(), Fat32Error> {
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
        if chain.len() > needed {
            self.write_fat_entry(chain[needed - 1], FAT32_CLUSTER_EOC)?;
            for &extra in &chain[needed..] { self.write_fat_entry(extra, FAT32_CLUSTER_FREE)?; }
        }
        Ok(())
    }

    pub(super) fn read_dir_records(&self, dir_cluster: u32) -> Result<(Vec<u8>, Vec<ParsedDirRecord>), Fat32Error> {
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
                let (ord, valid) = (ent[0] & 0x3F, ent[12] == 0 && ent[26] == 0 && ent[27] == 0);
                if valid && ord >= 1 && (ent[0] & LFN_LAST_LONG_ENTRY) != 0 {
                    lfn_parts.clear();
                    (lfn_checksum, lfn_span_start) = (Some(ent[13]), Some(off));
                    lfn_parts.push((ord, decode_lfn_entry_utf16(ent)));
                } else if valid && lfn_checksum == Some(ent[13]) && lfn_parts.last().is_some_and(|&(p, _)| p == ord + 1) {
                    lfn_parts.push((ord, decode_lfn_entry_utf16(ent)));
                } else {
                    lfn_parts.clear();
                    (lfn_checksum, lfn_span_start) = (None, None);
                }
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
            let has_valid_lfn = lfn_checksum == Some(expected_sum)
                && lfn_parts.last().is_some_and(|&(ord, _)| ord == 1);
            let name = if has_valid_lfn {
                lfn_parts.sort_by_key(|(ord, _)| *ord);
                let mut units = Vec::new();
                for (_, part) in &lfn_parts {
                    units.extend_from_slice(part);
                }
                String::from_utf16_lossy(&units)
            } else {
                decode_short_name_8_3(&short_name, ent[12])
            };
            let span_start_offset = if has_valid_lfn {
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

    pub(super) fn resolve_dir_cluster(&self, path: &str) -> Result<u32, Fat32Error> {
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

    pub(super) fn resolve_parent_dir<'a>(&self, parts: &'a [&'a str]) -> Result<(u32, &'a str), Fat32Error> {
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
    pub(super) fn insert_new_dir_record(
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
