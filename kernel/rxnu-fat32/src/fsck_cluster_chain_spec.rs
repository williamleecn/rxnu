#![forbid(unsafe_code)]

//! Non-destructive `fsck_msdos` / `fsck_exfat` cluster-chain integrity analyzer
//! covering Floyd tortoise-and-hare cycle detection, cross-linked cluster detection,
//! orphan (lost-chain) reporting, bad/premature-free entries, declared-size audits,
//! and ExFAT allocation-bitmap (`Cluster 2 => bit 0`) reconciliation.

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

pub const FAT12_BAD_CLUSTER: u32 = 0x0FF7;
pub const FAT12_EOC_MIN: u32 = 0x0FF8;
pub const FAT12_MASK: u32 = 0x0FFF;

pub const FAT16_BAD_CLUSTER: u32 = 0xFFF7;
pub const FAT16_EOC_MIN: u32 = 0xFFF8;
pub const FAT16_MASK: u32 = 0xFFFF;

pub const FAT32_BAD_CLUSTER: u32 = 0x0FFF_FFF7;
pub const FAT32_EOC_MIN: u32 = 0x0FFF_FFF8;
pub const FAT32_MASK: u32 = 0x0FFF_FFFF;

pub const EXFAT_BAD_CLUSTER: u32 = 0xFFFF_FFF7;
pub const EXFAT_EOC_MIN: u32 = 0xFFFF_FFF8;
pub const EXFAT_MASK: u32 = 0xFFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsckFatKind {
    Fat12,
    Fat16,
    Fat32,
    ExFat,
}

impl FsckFatKind {
    pub const fn mask(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_MASK,
            Self::Fat16 => FAT16_MASK,
            Self::Fat32 => FAT32_MASK,
            Self::ExFat => EXFAT_MASK,
        }
    }

    pub const fn bad_cluster(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_BAD_CLUSTER,
            Self::Fat16 => FAT16_BAD_CLUSTER,
            Self::Fat32 => FAT32_BAD_CLUSTER,
            Self::ExFat => EXFAT_BAD_CLUSTER,
        }
    }

    pub const fn eoc_min(self) -> u32 {
        match self {
            Self::Fat12 => FAT12_EOC_MIN,
            Self::Fat16 => FAT16_EOC_MIN,
            Self::Fat32 => FAT32_EOC_MIN,
            Self::ExFat => EXFAT_EOC_MIN,
        }
    }

    pub const fn is_free(self, raw: u32) -> bool {
        (raw & self.mask()) == 0
    }

    pub const fn is_bad(self, raw: u32) -> bool {
        (raw & self.mask()) == self.bad_cluster()
    }

    pub const fn is_eoc(self, raw: u32) -> bool {
        (raw & self.mask()) >= self.eoc_min()
    }
}

/// Directory-entry metadata describing a file or directory chain to audit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckFileSpec {
    pub id: u32,
    pub name: String,
    pub first_cluster: u32,
    pub declared_size: u64,
    pub is_dir: bool,
    /// When `true` (ExFAT `StreamExtension` flag `NoFatChain`), the file occupies
    /// contiguous clusters starting at `first_cluster` rather than following the FAT.
    pub no_fat_chain: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsckFinding {
    InvalidStartCluster {
        file_id: u32,
        cluster: u32,
    },
    CycleDetected {
        file_id: u32,
        loop_cluster: u32,
    },
    CrossLinkedCluster {
        cluster: u32,
        owner_file_id: u32,
        other_file_id: u32,
    },
    BadClusterInChain {
        file_id: u32,
        cluster: u32,
    },
    PrematureFreeEntry {
        file_id: u32,
        cluster: u32,
    },
    OutOfRangeEntry {
        file_id: u32,
        cluster: u32,
        next_value: u32,
    },
    SizeMismatch {
        file_id: u32,
        declared_size: u64,
        chain_bytes: u64,
    },
    OrphanCluster {
        cluster: u32,
    },
    ExFatBitmapAllocatedNotReferenced {
        cluster: u32,
    },
    ExFatBitmapFreeButReferenced {
        cluster: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsckReport {
    pub findings: Vec<FsckFinding>,
    pub chains_checked: usize,
    pub clusters_referenced: usize,
    pub orphan_clusters: usize,
    pub bad_clusters_seen: usize,
}

impl FsckReport {
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Returns the ExFAT allocation bitmap bit for `cluster` (`Cluster 2 => bit 0`, LSB-first).
pub fn exfat_bitmap_is_allocated(bitmap: &[u8], cluster: u32) -> Option<bool> {
    if cluster < 2 {
        return None;
    }
    let bit_idx = (cluster - 2) as usize;
    let byte_idx = bit_idx / 8;
    let bit_off = bit_idx % 8;
    bitmap.get(byte_idx).map(|&b| ((b >> bit_off) & 1) != 0)
}

#[inline]
fn fat_next(fat: &[u32], kind: FsckFatKind, cluster: u32, max_cluster: u32) -> Option<u32> {
    if cluster < 2 || cluster > max_cluster {
        return None;
    }
    let raw = *fat.get(cluster as usize)? & kind.mask();
    if kind.is_free(raw) || kind.is_bad(raw) || kind.is_eoc(raw) {
        return None;
    }
    if raw < 2 || raw > max_cluster {
        return None;
    }
    Some(raw)
}

/// Floyd tortoise-and-hare O(1)-space cycle detector over a FAT cluster chain.
/// Returns `Some(loop_cluster)` if a cycle is reachable from `start_cluster`.
pub fn detect_cycle_floyd(
    fat: &[u32],
    kind: FsckFatKind,
    start_cluster: u32,
    max_cluster: u32,
) -> Option<u32> {
    if start_cluster < 2 || start_cluster > max_cluster {
        return None;
    }
    let mut slow = start_cluster;
    let mut fast = start_cluster;
    loop {
        slow = fat_next(fat, kind, slow, max_cluster)?;
        let step1 = fat_next(fat, kind, fast, max_cluster)?;
        fast = fat_next(fat, kind, step1, max_cluster)?;
        if slow == fast {
            let mut ptr = start_cluster;
            while ptr != slow {
                ptr = fat_next(fat, kind, ptr, max_cluster)?;
                slow = fat_next(fat, kind, slow, max_cluster)?;
            }
            return Some(ptr);
        }
    }
}

/// Performs a full non-destructive audit of FAT12/16/32 or ExFAT cluster chains.
///
/// `total_clusters` is the count of data clusters starting at cluster `2`, so valid
/// cluster indices lie in `2..=(total_clusters + 1)`.
pub fn audit_cluster_chains(
    kind: FsckFatKind,
    fat: &[u32],
    total_clusters: u32,
    bytes_per_cluster: u64,
    files: &[FsckFileSpec],
    exfat_bitmap: Option<&[u8]>,
) -> FsckReport {
    let mut findings = Vec::new();
    let max_cluster = total_clusters.saturating_add(1);
    let mut owner_map: BTreeMap<u32, u32> = BTreeMap::new();
    let mut chains_checked = 0usize;
    let mut bad_clusters_seen = 0usize;

    for file in files {
        if file.declared_size == 0 && file.first_cluster == 0 {
            continue;
        }
        chains_checked += 1;
        if file.first_cluster < 2 || file.first_cluster > max_cluster {
            findings.push(FsckFinding::InvalidStartCluster {
                file_id: file.id,
                cluster: file.first_cluster,
            });
            continue;
        }

        if kind == FsckFatKind::ExFat && file.no_fat_chain {
            let needed_clusters = if file.declared_size == 0 || bytes_per_cluster == 0 {
                0u64
            } else {
                file.declared_size.div_ceil(bytes_per_cluster)
            };
            let mut walked = 0u64;
            for i in 0..needed_clusters {
                let Some(c) = file.first_cluster.checked_add(i as u32) else {
                    findings.push(FsckFinding::OutOfRangeEntry {
                        file_id: file.id,
                        cluster: max_cluster,
                        next_value: u32::MAX,
                    });
                    break;
                };
                if c > max_cluster {
                    findings.push(FsckFinding::OutOfRangeEntry {
                        file_id: file.id,
                        cluster: c,
                        next_value: c,
                    });
                    break;
                }
                walked += 1;
                if let Some(&prev_owner) = owner_map.get(&c) {
                    if prev_owner != file.id {
                        findings.push(FsckFinding::CrossLinkedCluster {
                            cluster: c,
                            owner_file_id: prev_owner,
                            other_file_id: file.id,
                        });
                    }
                } else {
                    owner_map.insert(c, file.id);
                }
            }
            if !file.is_dir && bytes_per_cluster > 0 {
                let chain_bytes = walked.saturating_mul(bytes_per_cluster);
                let min_needed = if file.declared_size == 0 {
                    0
                } else {
                    file.declared_size.div_ceil(bytes_per_cluster)
                };
                if walked != min_needed {
                    findings.push(FsckFinding::SizeMismatch {
                        file_id: file.id,
                        declared_size: file.declared_size,
                        chain_bytes,
                    });
                }
            }
            continue;
        }

        if let Some(loop_cluster) = detect_cycle_floyd(fat, kind, file.first_cluster, max_cluster) {
            findings.push(FsckFinding::CycleDetected {
                file_id: file.id,
                loop_cluster,
            });
        }

        let mut cur = file.first_cluster;
        let mut local_seen: BTreeMap<u32, ()> = BTreeMap::new();
        let mut chain_len = 0u64;
        let mut hit_fault = false;

        loop {
            if local_seen.contains_key(&cur) {
                hit_fault = true;
                break;
            }
            local_seen.insert(cur, ());
            chain_len += 1;

            if let Some(&prev_owner) = owner_map.get(&cur) {
                if prev_owner != file.id {
                    findings.push(FsckFinding::CrossLinkedCluster {
                        cluster: cur,
                        owner_file_id: prev_owner,
                        other_file_id: file.id,
                    });
                }
            } else {
                owner_map.insert(cur, file.id);
            }

            let Some(&raw_entry) = fat.get(cur as usize) else {
                findings.push(FsckFinding::OutOfRangeEntry {
                    file_id: file.id,
                    cluster: cur,
                    next_value: 0,
                });
                hit_fault = true;
                break;
            };
            let entry = raw_entry & kind.mask();
            if kind.is_eoc(entry) {
                break;
            }
            if kind.is_bad(entry) {
                bad_clusters_seen += 1;
                findings.push(FsckFinding::BadClusterInChain {
                    file_id: file.id,
                    cluster: cur,
                });
                hit_fault = true;
                break;
            }
            if kind.is_free(entry) {
                findings.push(FsckFinding::PrematureFreeEntry {
                    file_id: file.id,
                    cluster: cur,
                });
                hit_fault = true;
                break;
            }
            if entry < 2 || entry > max_cluster {
                findings.push(FsckFinding::OutOfRangeEntry {
                    file_id: file.id,
                    cluster: cur,
                    next_value: entry,
                });
                hit_fault = true;
                break;
            }
            cur = entry;
        }

        if !file.is_dir && !hit_fault && bytes_per_cluster > 0 {
            let expected_clusters = if file.declared_size == 0 {
                0
            } else {
                file.declared_size.div_ceil(bytes_per_cluster)
            };
            if chain_len != expected_clusters {
                findings.push(FsckFinding::SizeMismatch {
                    file_id: file.id,
                    declared_size: file.declared_size,
                    chain_bytes: chain_len.saturating_mul(bytes_per_cluster),
                });
            }
        }
    }

    let mut orphan_clusters = 0usize;
    if total_clusters > 0 {
        for c in 2..=max_cluster {
            if let Some(&raw_entry) = fat.get(c as usize) {
                let entry = raw_entry & kind.mask();
                if kind.is_bad(entry) {
                    if !owner_map.contains_key(&c) {
                        bad_clusters_seen += 1;
                    }
                    continue;
                }
                if !kind.is_free(entry) && !owner_map.contains_key(&c) {
                    orphan_clusters += 1;
                    findings.push(FsckFinding::OrphanCluster { cluster: c });
                }
            }
        }
    }

    if kind == FsckFatKind::ExFat {
        if let Some(bitmap) = exfat_bitmap {
            for c in 2..=max_cluster {
                if let Some(allocated) = exfat_bitmap_is_allocated(bitmap, c) {
                    let referenced = owner_map.contains_key(&c);
                    if allocated && !referenced {
                        findings.push(FsckFinding::ExFatBitmapAllocatedNotReferenced { cluster: c });
                    } else if !allocated && referenced {
                        findings.push(FsckFinding::ExFatBitmapFreeButReferenced { cluster: c });
                    }
                }
            }
        }
    }

    FsckReport {
        findings,
        chains_checked,
        clusters_referenced: owner_map.len(),
        orphan_clusters,
        bad_clusters_seen,
    }
}
