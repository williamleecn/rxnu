#![forbid(unsafe_code)]

//! Microsoft `FAT12`/`FAT16`/`FAT32` unified BPB classifier, `FSInfo` sector
//! codec, `FAT[1]` clean-shutdown / hard-error bit codec, and DOS date/time codec.

/// `FAT32` `FSInfo` signatures and unknown sentinel.
pub const FSI_LEAD_SIG: u32 = 0x4161_5252;
pub const FSI_STRUC_SIG: u32 = 0x6141_7272;
pub const FSI_TRAIL_SIG: u32 = 0xAA55_0000;
pub const FSI_UNKNOWN: u32 = 0xFFFF_FFFF;

/// `FAT[1]` volume health bits for `FAT32` and `FAT16`.
pub const FAT32_CLN_SHUT_BIT: u32 = 0x0800_0000;
pub const FAT32_HRD_ERR_BIT: u32 = 0x0400_0000;
pub const FAT16_CLN_SHUT_BIT: u16 = 0x8000;
pub const FAT16_HRD_ERR_BIT: u16 = 0x4000;

/// Canonical cluster-count thresholds from the Microsoft FAT EFI Specification.
pub const FAT12_MAX_CLUSTERS: u32 = 4084;
pub const FAT16_MAX_CLUSTERS: u32 = 65_524;

/// Classified FAT filesystem width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FatVariant {
    Fat12,
    Fat16,
    Fat32,
}

/// Classifies a FAT volume strictly from its data cluster count (`CountOfClusters`).
#[inline]
pub const fn classify_fat_variant(data_clusters: u32) -> FatVariant {
    if data_clusters < 4085 {
        FatVariant::Fat12
    } else if data_clusters < 65_525 {
        FatVariant::Fat16
    } else {
        FatVariant::Fat32
    }
}

#[inline]
fn read_le_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

#[inline]
fn read_le_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// Unified `FAT12`/`FAT16`/`FAT32` BIOS Parameter Block (`BPB`) summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnifiedFatBpb {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub reserved_sectors: u16,
    pub num_fats: u8,
    pub root_entry_count: u16,
    pub total_sectors: u32,
    pub fat_size_sectors: u32,
    pub root_cluster: u32,
    pub fs_info_sector: u16,
    pub backup_boot_sector: u16,
    pub first_data_sector: u32,
    pub data_clusters: u32,
    pub variant: FatVariant,
}

/// Parses and validates a 512-byte `FAT12`, `FAT16`, or `FAT32` boot sector BPB.
pub fn parse_unified_fat_bpb(sector: &[u8]) -> Option<UnifiedFatBpb> {
    if sector.len() < 512 || read_le_u16(sector, 510) != 0xAA55 {
        return None;
    }
    let bytes_per_sector = read_le_u16(sector, 11);
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096) {
        return None;
    }
    let sectors_per_cluster = sector[13];
    if sectors_per_cluster == 0 || !sectors_per_cluster.is_power_of_two() {
        return None;
    }
    let reserved_sectors = read_le_u16(sector, 14);
    let num_fats = sector[16];
    if reserved_sectors == 0 || num_fats == 0 {
        return None;
    }
    let root_entry_count = read_le_u16(sector, 17);
    let tot16 = read_le_u16(sector, 19) as u32;
    let tot32 = read_le_u32(sector, 32);
    let total_sectors = if tot16 != 0 { tot16 } else { tot32 };
    if total_sectors == 0 {
        return None;
    }
    let fatsz16 = read_le_u16(sector, 22) as u32;
    let fatsz32 = read_le_u32(sector, 36);
    let fat_size_sectors = if fatsz16 != 0 { fatsz16 } else { fatsz32 };
    if fat_size_sectors == 0 {
        return None;
    }
    let root_dir_sectors =
        ((root_entry_count as u32) * 32).div_ceil(bytes_per_sector as u32);
    let fat_total = (num_fats as u32).checked_mul(fat_size_sectors)?;
    let first_data_sector = (reserved_sectors as u32)
        .checked_add(fat_total)?
        .checked_add(root_dir_sectors)?;
    if total_sectors <= first_data_sector {
        return None;
    }
    let data_sectors = total_sectors - first_data_sector;
    let data_clusters = data_sectors / (sectors_per_cluster as u32);
    let variant = classify_fat_variant(data_clusters);

    let (root_cluster, fs_info_sector, backup_boot_sector) = if variant == FatVariant::Fat32 {
        (
            read_le_u32(sector, 44),
            read_le_u16(sector, 48),
            read_le_u16(sector, 50),
        )
    } else {
        (0, 0, 0)
    };

    Some(UnifiedFatBpb {
        bytes_per_sector,
        sectors_per_cluster,
        reserved_sectors,
        num_fats,
        root_entry_count,
        total_sectors,
        fat_size_sectors,
        root_cluster,
        fs_info_sector,
        backup_boot_sector,
        first_data_sector,
        data_clusters,
        variant,
    })
}

/// 512-byte `FAT32` `FSInfo` sector wire representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fat32FsInfoWire {
    pub lead_sig: u32,
    pub struc_sig: u32,
    pub free_count: u32,
    pub next_free: u32,
    pub trail_sig: u32,
}

impl Fat32FsInfoWire {
    /// Returns `true` when all three `FSInfo` signatures match the FAT32 specification.
    #[inline]
    pub const fn has_valid_signatures(&self) -> bool {
        self.lead_sig == FSI_LEAD_SIG
            && self.struc_sig == FSI_STRUC_SIG
            && self.trail_sig == FSI_TRAIL_SIG
    }

    #[inline]
    pub const fn known_free_count(&self) -> Option<u32> {
        if self.free_count == FSI_UNKNOWN {
            None
        } else {
            Some(self.free_count)
        }
    }

    #[inline]
    pub const fn known_next_free(&self) -> Option<u32> {
        if self.next_free == FSI_UNKNOWN {
            None
        } else {
            Some(self.next_free)
        }
    }
}

/// Parses and signature-verifies a 512-byte `FAT32` `FSInfo` sector.
pub fn parse_fat32_fsinfo(sector: &[u8]) -> Option<Fat32FsInfoWire> {
    if sector.len() < 512 {
        return None;
    }
    let fsi = Fat32FsInfoWire {
        lead_sig: read_le_u32(sector, 0),
        struc_sig: read_le_u32(sector, 484),
        free_count: read_le_u32(sector, 488),
        next_free: read_le_u32(sector, 492),
        trail_sig: read_le_u32(sector, 508),
    };
    fsi.has_valid_signatures().then_some(fsi)
}

/// Encodes a [`Fat32FsInfoWire`] into a 512-byte `FSInfo` sector.
pub fn encode_fat32_fsinfo_512(free_count: u32, next_free: u32) -> [u8; 512] {
    let mut out = [0u8; 512];
    out[0..4].copy_from_slice(&FSI_LEAD_SIG.to_le_bytes());
    out[484..488].copy_from_slice(&FSI_STRUC_SIG.to_le_bytes());
    out[488..492].copy_from_slice(&free_count.to_le_bytes());
    out[492..496].copy_from_slice(&next_free.to_le_bytes());
    out[508..512].copy_from_slice(&FSI_TRAIL_SIG.to_le_bytes());
    out
}

/// Clean-shutdown & hard-error status bits stored in `FAT[1]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FatVolumeHealth {
    pub clean_shutdown: bool,
    pub hard_error: bool,
}

#[inline]
pub const fn decode_fat32_fat1_health(fat1: u32) -> FatVolumeHealth {
    FatVolumeHealth {
        clean_shutdown: (fat1 & FAT32_CLN_SHUT_BIT) != 0,
        hard_error: (fat1 & FAT32_HRD_ERR_BIT) == 0,
    }
}

#[inline]
pub const fn encode_fat32_fat1_health(base_eoc: u32, health: FatVolumeHealth) -> u32 {
    let mut v = base_eoc & !(FAT32_CLN_SHUT_BIT | FAT32_HRD_ERR_BIT);
    if health.clean_shutdown {
        v |= FAT32_CLN_SHUT_BIT;
    }
    if !health.hard_error {
        v |= FAT32_HRD_ERR_BIT;
    }
    v
}

#[inline]
pub const fn decode_fat16_fat1_health(fat1: u16) -> FatVolumeHealth {
    FatVolumeHealth {
        clean_shutdown: (fat1 & FAT16_CLN_SHUT_BIT) != 0,
        hard_error: (fat1 & FAT16_HRD_ERR_BIT) == 0,
    }
}

#[inline]
pub const fn encode_fat16_fat1_health(base_eoc: u16, health: FatVolumeHealth) -> u16 {
    let mut v = base_eoc & !(FAT16_CLN_SHUT_BIT | FAT16_HRD_ERR_BIT);
    if health.clean_shutdown {
        v |= FAT16_CLN_SHUT_BIT;
    }
    if !health.hard_error {
        v |= FAT16_HRD_ERR_BIT;
    }
    v
}

/// Decoded MS-DOS FAT directory entry date/time with 10ms `tenth_sec` precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DosDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub tenth_sec: u8,
}

/// Encodes `(year >= 1980, month 1..=12, day 1..=31)` into a 16-bit DOS date.
pub const fn encode_dos_date(year: u16, month: u8, day: u8) -> Option<u16> {
    if year < 1980 || year > 2107 || month < 1 || month > 12 || day < 1 || day > 31 {
        return None;
    }
    Some(((year - 1980) << 9) | ((month as u16) << 5) | (day as u16))
}

/// Decodes a 16-bit DOS date into `(year, month, day)`.
pub const fn decode_dos_date(raw: u16) -> Option<(u16, u8, u8)> {
    let year = 1980 + (raw >> 9);
    let month = ((raw >> 5) & 0x0F) as u8;
    let day = (raw & 0x1F) as u8;
    if month < 1 || month > 12 || day < 1 || day > 31 {
        return None;
    }
    Some((year, month, day))
}

/// Encodes `(hour 0..=23, minute 0..=59, second 0..=59)` into `(dos_time, tenth_sec)`.
pub const fn encode_dos_time(hour: u8, minute: u8, second: u8) -> Option<(u16, u8)> {
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let dos_time = ((hour as u16) << 11) | ((minute as u16) << 5) | ((second / 2) as u16);
    let tenth_sec = if (second & 1) != 0 { 100 } else { 0 };
    Some((dos_time, tenth_sec))
}

/// Decodes `(dos_time, tenth_sec 0..=199)` into `(hour, minute, second, rem_tenth)`.
pub const fn decode_dos_time(dos_time: u16, tenth_sec: u8) -> Option<(u8, u8, u8, u8)> {
    if tenth_sec > 199 {
        return None;
    }
    let hour = (dos_time >> 11) as u8;
    let minute = ((dos_time >> 5) & 0x3F) as u8;
    let sec_pair = ((dos_time & 0x1F) as u8) * 2;
    let add_sec = tenth_sec / 100;
    let rem_tenth = tenth_sec % 100;
    let second = sec_pair + add_sec;
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some((hour, minute, second, rem_tenth))
}
