//! Microsoft FAT32 & VFAT Long File Name (`LFN`) On-Disk Format Constants.

pub const FAT32_SECTOR_SIZE: usize = 512;
pub const FAT32_BOOT_SIG: u16 = 0xAA55;
pub const FAT32_FSINFO_LEAD_SIG: u32 = 0x4161_5252;
pub const FAT32_FSINFO_STRUC_SIG: u32 = 0x6141_7272;
pub const FAT32_FSINFO_TRAIL_SIG: u32 = 0xAA55_0000;

pub const FAT32_ENTRY_MASK: u32 = 0x0FFF_FFFF;
pub const FAT32_CLUSTER_FREE: u32 = 0x0000_0000;
pub const FAT32_CLUSTER_MIN_VALID: u32 = 2;
pub const FAT32_CLUSTER_EOC_MIN: u32 = 0x0FFF_FFF8;
pub const FAT32_CLUSTER_EOC: u32 = 0x0FFF_FFFF;

pub const DIR_ENTRY_SIZE: usize = 32;
pub const DIR_ENTRY_FREE: u8 = 0xE5;
pub const DIR_ENTRY_END: u8 = 0x00;

pub const ATTR_READ_ONLY: u8 = 0x01;
pub const ATTR_HIDDEN: u8 = 0x02;
pub const ATTR_SYSTEM: u8 = 0x04;
pub const ATTR_VOLUME_ID: u8 = 0x08;
pub const ATTR_DIRECTORY: u8 = 0x10;
pub const ATTR_ARCHIVE: u8 = 0x20;
pub const ATTR_LONG_NAME: u8 = 0x0F;
pub const ATTR_LONG_NAME_MASK: u8 = 0x3F;

pub const LFN_LAST_LONG_ENTRY: u8 = 0x40;
pub const LFN_CHARS_PER_ENTRY: usize = 13;
pub const MAX_FAT_CHAIN_CLUSTERS: usize = 262_144;
