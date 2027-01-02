#![forbid(unsafe_code)]

//! UEFI 2.10 Pure Protective MBR (`0xEE`) & Apple Bootcamp Dual-Boot Hybrid MBR
//! synchronizer, legacy CHS clamping encoder `(1023, 254, 63)`, and GPT/MBR
//! consistency auditor.

use alloc::vec::Vec;

pub const MBR_SECTOR_SIZE: usize = 512;
pub const MBR_TABLE_OFFSET: usize = 446;
pub const MBR_ENTRY_SIZE: usize = 16;
pub const MBR_SLOT_COUNT: usize = 4;
pub const MBR_BOOT_SIG: u16 = 0xAA55;

pub const MBR_STATUS_INACTIVE: u8 = 0x00;
pub const MBR_STATUS_BOOTABLE: u8 = 0x80;

pub const MBR_TYPE_EMPTY: u8 = 0x00;
pub const MBR_TYPE_EXFAT_NTFS: u8 = 0x07;
pub const MBR_TYPE_FAT32_LBA: u8 = 0x0C;
pub const MBR_TYPE_APPLE_BOOT: u8 = 0xAB;
pub const MBR_TYPE_APPLE_HFS: u8 = 0xAF;
pub const MBR_TYPE_PROTECTIVE_GPT: u8 = 0xEE;

pub const MBR_CHS_MAX_BYTES: [u8; 3] = [0xFE, 0xFF, 0xFF]; // (1023, 254, 63)

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HybridMbrError {
    TooManyHybridPartitions,
    DiskTooSmall,
    PartitionOutOfBounds,
    InvalidPartitionSpan,
    OverlappingPartitions,
    InvalidMbrType,
}

/// GPT partition descriptor to mirror into a Bootcamp Hybrid MBR slot (`1..=3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptSyncPartition {
    pub first_lba: u64,
    pub last_lba: u64,
    pub mbr_type: u8,
    pub bootable: bool,
}

/// Parsed single 16-byte MBR partition table entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbrEntry {
    pub status: u8,
    pub start_chs: [u8; 3],
    pub part_type: u8,
    pub end_chs: [u8; 3],
    pub start_lba: u32,
    pub sector_count: u32,
}

impl MbrEntry {
    pub const fn empty() -> Self {
        Self {
            status: 0,
            start_chs: [0; 3],
            part_type: MBR_TYPE_EMPTY,
            end_chs: [0; 3],
            start_lba: 0,
            sector_count: 0,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.part_type == MBR_TYPE_EMPTY && self.sector_count == 0
    }

    pub fn end_lba(&self) -> u64 {
        if self.sector_count == 0 {
            0
        } else {
            (self.start_lba as u64) + (self.sector_count as u64) - 1
        }
    }

    pub fn to_bytes(&self) -> [u8; MBR_ENTRY_SIZE] {
        let mut b = [0u8; MBR_ENTRY_SIZE];
        b[0] = self.status;
        b[1..4].copy_from_slice(&self.start_chs);
        b[4] = self.part_type;
        b[5..8].copy_from_slice(&self.end_chs);
        b[8..12].copy_from_slice(&self.start_lba.to_le_bytes());
        b[12..16].copy_from_slice(&self.sector_count.to_le_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Self {
        Self {
            status: b[0],
            start_chs: [b[1], b[2], b[3]],
            part_type: b[4],
            end_chs: [b[5], b[6], b[7]],
            start_lba: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
            sector_count: u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
        }
    }
}

/// Converts an LBA to legacy 3-byte CHS using standard `255` heads / `63` sectors,
/// clamping to `(1023, 254, 63)` (`[0xFE, 0xFF, 0xFF]`) when out of range.
pub const fn lba_to_chs_clamped(lba: u64) -> [u8; 3] {
    let spt: u64 = 63;
    let hpc: u64 = 255;
    let cyl = lba / (spt * hpc);
    if cyl > 1023 {
        return MBR_CHS_MAX_BYTES;
    }
    let rem = lba % (spt * hpc);
    let head = rem / spt;
    let sector = (rem % spt) + 1;
    let c = cyl as u16;
    [
        head as u8,
        ((c >> 2) & 0xC0) as u8 | (sector as u8 & 0x3F),
        (c & 0xFF) as u8,
    ]
}

fn encode_mbr(entries: &[MbrEntry; MBR_SLOT_COUNT]) -> [u8; MBR_SECTOR_SIZE] {
    let mut mbr = [0u8; MBR_SECTOR_SIZE];
    for (i, e) in entries.iter().enumerate() {
        let off = MBR_TABLE_OFFSET + i * MBR_ENTRY_SIZE;
        mbr[off..off + MBR_ENTRY_SIZE].copy_from_slice(&e.to_bytes());
    }
    mbr[510..512].copy_from_slice(&MBR_BOOT_SIG.to_le_bytes());
    mbr
}

/// Parses all 4 partition entries from a 512-byte MBR sector.
pub fn parse_mbr_entries(mbr: &[u8; MBR_SECTOR_SIZE]) -> [MbrEntry; MBR_SLOT_COUNT] {
    let mut out = [MbrEntry::empty(); MBR_SLOT_COUNT];
    for (i, slot) in out.iter_mut().enumerate() {
        let off = MBR_TABLE_OFFSET + i * MBR_ENTRY_SIZE;
        *slot = MbrEntry::from_bytes(&mbr[off..off + MBR_ENTRY_SIZE]);
    }
    out
}

/// Builds a UEFI 2.10 pure Protective MBR (`0xEE` covering `1..min(total_lbas - 1, u32::MAX)`).
pub fn build_protective_mbr(total_lbas: u64) -> [u8; MBR_SECTOR_SIZE] {
    let span = total_lbas.saturating_sub(1).min(u32::MAX as u64) as u32;
    let end_lba = span as u64;
    let mut entries = [MbrEntry::empty(); MBR_SLOT_COUNT];
    entries[0] = MbrEntry {
        status: MBR_STATUS_INACTIVE,
        start_chs: [0x00, 0x02, 0x00],
        part_type: MBR_TYPE_PROTECTIVE_GPT,
        end_chs: lba_to_chs_clamped(end_lba),
        start_lba: 1,
        sector_count: span,
    };
    encode_mbr(&entries)
}

/// Builds an Apple Bootcamp Hybrid MBR:
/// - Slot 0: `0xEE` Protective GPT guard covering `1..(first_hybrid_lba - 1)`.
/// - Slots 1..=3: up to 3 synced GPT partitions mapped to legacy MBR types.
pub fn build_hybrid_mbr_from_gpt(
    total_lbas: u64,
    gpt_parts: &[GptSyncPartition],
) -> Result<[u8; MBR_SECTOR_SIZE], HybridMbrError> {
    if gpt_parts.is_empty() || gpt_parts.len() > 3 {
        return Err(HybridMbrError::TooManyHybridPartitions);
    }
    if total_lbas < 35 {
        return Err(HybridMbrError::DiskTooSmall);
    }

    let mut min_start = u64::MAX;
    for p in gpt_parts {
        if p.first_lba <= 1 || p.last_lba < p.first_lba {
            return Err(HybridMbrError::InvalidPartitionSpan);
        }
        if p.last_lba >= total_lbas || p.first_lba > u32::MAX as u64 {
            return Err(HybridMbrError::PartitionOutOfBounds);
        }
        let count = p.last_lba - p.first_lba + 1;
        if count > u32::MAX as u64 {
            return Err(HybridMbrError::PartitionOutOfBounds);
        }
        if p.mbr_type == MBR_TYPE_EMPTY || p.mbr_type == MBR_TYPE_PROTECTIVE_GPT {
            return Err(HybridMbrError::InvalidMbrType);
        }
        min_start = min_start.min(p.first_lba);
    }

    // Ensure no overlaps among requested hybrid GPT partitions.
    let mut spans: Vec<(u64, u64)> = gpt_parts.iter().map(|p| (p.first_lba, p.last_lba)).collect();
    spans.sort_unstable();
    for w in spans.windows(2) {
        if w[0].1 >= w[1].0 {
            return Err(HybridMbrError::OverlappingPartitions);
        }
    }

    let guard_end = min_start - 1;
    let guard_count = guard_end.min(u32::MAX as u64) as u32;
    let mut entries = [MbrEntry::empty(); MBR_SLOT_COUNT];
    entries[0] = MbrEntry {
        status: MBR_STATUS_INACTIVE,
        start_chs: [0x00, 0x02, 0x00],
        part_type: MBR_TYPE_PROTECTIVE_GPT,
        end_chs: lba_to_chs_clamped(guard_end),
        start_lba: 1,
        sector_count: guard_count,
    };

    for (i, p) in gpt_parts.iter().enumerate() {
        let count = (p.last_lba - p.first_lba + 1) as u32;
        entries[1 + i] = MbrEntry {
            status: if p.bootable { MBR_STATUS_BOOTABLE } else { MBR_STATUS_INACTIVE },
            start_chs: lba_to_chs_clamped(p.first_lba),
            part_type: p.mbr_type,
            end_chs: lba_to_chs_clamped(p.last_lba),
            start_lba: p.first_lba as u32,
            sector_count: count,
        };
    }
    Ok(encode_mbr(&entries))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbrAuditFinding {
    InvalidBootSignature,
    MissingProtectiveEeGuard,
    OverlappingEntries { slot_a: usize, slot_b: usize },
    OutOfBoundsEntry { slot: usize },
    MultipleActiveFlags,
    InvalidStatusByte { slot: usize, status: u8 },
    GptLbaMismatch { slot: usize, mbr_start: u32, mbr_count: u32 },
    ActiveFlagOnProtectiveGuard { slot: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridMbrAuditReport {
    pub findings: Vec<MbrAuditFinding>,
    pub has_protective_ee: bool,
    pub non_empty_slots: usize,
}

impl HybridMbrAuditReport {
    pub fn is_consistent(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Audits a 512-byte MBR sector against `total_lbas` and optional synced GPT partitions.
pub fn audit_gpt_mbr_consistency(
    mbr: &[u8; MBR_SECTOR_SIZE],
    total_lbas: u64,
    gpt_parts: &[GptSyncPartition],
) -> HybridMbrAuditReport {
    let mut findings = Vec::new();
    let sig = u16::from_le_bytes([mbr[510], mbr[511]]);
    if sig != MBR_BOOT_SIG {
        findings.push(MbrAuditFinding::InvalidBootSignature);
    }

    let entries = parse_mbr_entries(mbr);
    let mut has_ee = false;
    let mut active_count = 0usize;
    let mut non_empty = 0usize;

    for (i, e) in entries.iter().enumerate() {
        if e.is_empty() {
            continue;
        }
        non_empty += 1;
        if e.status != MBR_STATUS_INACTIVE && e.status != MBR_STATUS_BOOTABLE {
            findings.push(MbrAuditFinding::InvalidStatusByte { slot: i, status: e.status });
        }
        if e.status == MBR_STATUS_BOOTABLE {
            active_count += 1;
            if e.part_type == MBR_TYPE_PROTECTIVE_GPT {
                findings.push(MbrAuditFinding::ActiveFlagOnProtectiveGuard { slot: i });
            }
        }
        if e.part_type == MBR_TYPE_PROTECTIVE_GPT && e.start_lba == 1 {
            has_ee = true;
        }
        if e.sector_count == 0 || e.end_lba() >= total_lbas {
            findings.push(MbrAuditFinding::OutOfBoundsEntry { slot: i });
        }
    }

    if !has_ee {
        findings.push(MbrAuditFinding::MissingProtectiveEeGuard);
    }
    if active_count > 1 {
        findings.push(MbrAuditFinding::MultipleActiveFlags);
    }

    for i in 0..MBR_SLOT_COUNT {
        if entries[i].is_empty() {
            continue;
        }
        for j in (i + 1)..MBR_SLOT_COUNT {
            if entries[j].is_empty() {
                continue;
            }
            let (s1, e1) = (entries[i].start_lba as u64, entries[i].end_lba());
            let (s2, e2) = (entries[j].start_lba as u64, entries[j].end_lba());
            if s1 <= e2 && s2 <= e1 {
                findings.push(MbrAuditFinding::OverlappingEntries { slot_a: i, slot_b: j });
            }
        }
    }

    // Verify every non-EE MBR slot matches one of the declared GPT partitions when provided.
    if !gpt_parts.is_empty() {
        for (i, e) in entries.iter().enumerate() {
            if e.is_empty() || e.part_type == MBR_TYPE_PROTECTIVE_GPT {
                continue;
            }
            let matched = gpt_parts.iter().any(|p| {
                p.first_lba == e.start_lba as u64
                    && (p.last_lba - p.first_lba + 1) == e.sector_count as u64
                    && p.mbr_type == e.part_type
            });
            if !matched {
                findings.push(MbrAuditFinding::GptLbaMismatch {
                    slot: i,
                    mbr_start: e.start_lba,
                    mbr_count: e.sector_count,
                });
            }
        }
    }

    HybridMbrAuditReport {
        findings,
        has_protective_ee: has_ee,
        non_empty_slots: non_empty,
    }
}
