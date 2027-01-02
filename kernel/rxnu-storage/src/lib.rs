#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-storage` — 100% `#![forbid(unsafe_code)]` generic block storage layer (`BlockDevice`),
//! `RamBlockDevice`, bounds-enforced `PartitionSlice`, and CRC32-verified UEFI GUID Partition Table
//! (`GPT`) parser & single/multi-partition image builder (`ESP` + `APFS` + `FAT32`).

extern crate alloc;

mod gpt_p63;
pub use self::gpt_p63::*;

pub mod block_proto_consts;
pub use self::block_proto_consts::*;

pub mod apm_hybrid_dmg_spec;
pub mod udif_koly_mish_spec;
pub mod qcow2_v3_spec;
pub mod vhd_vhdx_spec;
pub mod vmdk_sparse_spec;
pub mod apple_sparseimage_sparsebundle_spec;
pub mod parallels_hdd_diskcopy42_spec;
pub mod xar_pkg_archive_spec;
pub mod applesingle_macbinary_spec;
pub mod pbzx_cpio_odc_payload_spec;
pub mod udif_adc_blkx_chunk_spec;
pub mod lzvn_lzfse_bvx_stream_spec;
pub mod deflate_zlib_udzo_stream_spec;
pub mod gzip_udbz_bwt_mtf_stream_spec;
pub mod xz_lzma2_pbzx_range_decoder_spec;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqRwLock;

pub const SECTOR_SIZE: usize = 512;
pub const GPT_HEADER_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const GPT_HEADER_REVISION_1_0: u32 = 0x0001_0000;

/// Mixed-endian wire bytes for Microsoft Basic Data Partition Type GUID `EBD0A0A2-B9E5-4433-87C0-68B6B72699C7` (FAT32/exFAT/NTFS).
pub const MSFT_BASIC_DATA_PART_TYPE_GUID: [u8; 16] = [
    0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7,
];

/// Mixed-endian wire bytes for UEFI System Partition (`ESP`) Type GUID `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`.
pub const EFI_SYSTEM_PART_TYPE_GUID: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Mixed-endian wire bytes for Apple APFS Partition Type GUID `7C3457EF-0000-11AA-AA11-00306543ECAC`.
pub const APPLE_APFS_PART_TYPE_GUID: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Mixed-endian wire bytes for Apple HFS+ Partition Type GUID `48465300-0000-11AA-AA11-00306543ECAC`.
pub const APPLE_HFS_PLUS_PART_TYPE_GUID: [u8; 16] = [
    0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Mixed-endian wire bytes for RXNU RootFS Overlay (`RXNUOVL1`) Partition Type GUID `52584E55-4F56-4C59-8000-000000000001`.
pub const RXNU_OVERLAY_PART_TYPE_GUID: [u8; 16] = [
    0x55, 0x4E, 0x58, 0x52, 0x56, 0x4F, 0x59, 0x4C, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];

// Protective MBR constants.
pub const MBR_PROTECTIVE_OSTYPE: u8 = 0xEE;
pub const MBR_BOOT_SIGNATURE: u16 = 0xAA55;

// UEFI GPT Partition Entry Attribute bits (bytes +48..+56 LE).
pub const GPT_ATTR_REQUIRED_PARTITION: u64 = 1 << 0;
pub const GPT_ATTR_NO_BLOCK_IO_PROTOCOL: u64 = 1 << 1;
pub const GPT_ATTR_LEGACY_BIOS_BOOTABLE: u64 = 1 << 2;

// Complete UEFI & Apple GPT Partition Type GUIDs (mixed-endian on-disk `[u8; 16]`).
/// Unused GPT partition entry (`00000000-0000-0000-0000-000000000000`).
pub const GPT_TYPE_UNUSED: [u8; 16] = [0u8; 16];

/// EFI System Partition (`C12A7328-F81F-11D2-BA4B-00A0C93EC93B`).
pub const GPT_TYPE_EFI_SYSTEM: [u8; 16] = EFI_SYSTEM_PART_TYPE_GUID;

/// BIOS Boot Partition (`21686148-6449-6E6F-744E-656564454649`).
pub const GPT_TYPE_BIOS_BOOT: [u8; 16] = [
    0x48, 0x61, 0x68, 0x21, 0x49, 0x64, 0x6F, 0x6E, 0x74, 0x4E, 0x65, 0x65, 0x64, 0x45, 0x46, 0x49,
];

/// Apple APFS Container (`7C3457EF-0000-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_APFS: [u8; 16] = APPLE_APFS_PART_TYPE_GUID;

/// Apple APFS iBoot System Container (`69646961-6700-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_APFS_ISC: [u8; 16] = [
    0x61, 0x69, 0x64, 0x69, 0x00, 0x67, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple APFS Recovery (`52637672-7900-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_APFS_RECOVERY: [u8; 16] = [
    0x72, 0x76, 0x63, 0x52, 0x00, 0x79, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple HFS/HFS+ (`48465300-0000-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_HFS: [u8; 16] = APPLE_HFS_PLUS_PART_TYPE_GUID;

/// Apple Boot (`426F6F74-0000-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_BOOT: [u8; 16] = [
    0x74, 0x6F, 0x6F, 0x42, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple UFS (`55465300-0000-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_UFS: [u8; 16] = [
    0x00, 0x53, 0x46, 0x55, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple RAID (`52414944-0000-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_RAID: [u8; 16] = [
    0x44, 0x49, 0x41, 0x52, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple RAID Offline (`52414944-5F4F-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_RAID_OFFLINE: [u8; 16] = [
    0x44, 0x49, 0x41, 0x52, 0x4F, 0x5F, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple Label (`4C616265-6C00-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_LABEL: [u8; 16] = [
    0x65, 0x62, 0x61, 0x4C, 0x00, 0x6C, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple TV Recovery (`5265636F-7665-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_TV_RECOVERY: [u8; 16] = [
    0x6F, 0x63, 0x65, 0x52, 0x65, 0x76, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Apple Core Storage (`53746F72-6167-11AA-AA11-00306543ECAC`).
pub const GPT_TYPE_APPLE_CORE_STORAGE: [u8; 16] = [
    0x72, 0x6F, 0x74, 0x53, 0x67, 0x61, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

/// Microsoft Basic Data Partition (`EBD0A0A2-B9E5-4433-87C0-68B6B72699C7`).
pub const GPT_TYPE_MICROSOFT_BASIC_DATA: [u8; 16] = MSFT_BASIC_DATA_PART_TYPE_GUID;

/// Linux Filesystem Data (`0FC63DAF-8483-4772-8E79-3D69D8477DE4`).
pub const GPT_TYPE_LINUX_FILESYSTEM: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];

/// Returns a human-readable static name for a mixed-endian GPT partition type GUID.
pub const fn gpt_partition_type_name(guid: &[u8; 16]) -> &'static str {
    match *guid {
        GPT_TYPE_UNUSED => "Unused",
        GPT_TYPE_EFI_SYSTEM => "EFI System",
        GPT_TYPE_BIOS_BOOT => "BIOS Boot",
        GPT_TYPE_APPLE_APFS => "Apple APFS",
        GPT_TYPE_APPLE_APFS_ISC => "Apple APFS iBoot System Container",
        GPT_TYPE_APPLE_APFS_RECOVERY => "Apple APFS Recovery",
        GPT_TYPE_APPLE_HFS => "Apple HFS/HFS+",
        GPT_TYPE_APPLE_BOOT => "Apple Boot",
        GPT_TYPE_APPLE_UFS => "Apple UFS",
        GPT_TYPE_APPLE_RAID => "Apple RAID",
        GPT_TYPE_APPLE_RAID_OFFLINE => "Apple RAID Offline",
        GPT_TYPE_APPLE_LABEL => "Apple Label",
        GPT_TYPE_APPLE_TV_RECOVERY => "Apple TV Recovery",
        GPT_TYPE_APPLE_CORE_STORAGE => "Apple Core Storage",
        GPT_TYPE_MICROSOFT_BASIC_DATA => "Microsoft Basic Data",
        GPT_TYPE_LINUX_FILESYSTEM => "Linux Filesystem",
        RXNU_OVERLAY_PART_TYPE_GUID => "RXNU Overlay",
        _ => "Unknown",
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    IoError,
    OutOfBounds,
    UnalignedBuffer,
    ReadOnly,
    InvalidArgument,
    NotFound,
    UnsupportedFormat,
    InvalidProtectiveMbr,
    InvalidGptSignature,
    HeaderCrcMismatch,
    EntriesCrcMismatch,
    PartitionNotFound,
}

/// Core 512-byte sector-addressable block device trait implemented by AHCI, NVMe, USB BOT, or RAM disks.
pub trait BlockDevice: Send + Sync {
    fn total_sectors(&self) -> u64;
    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError>;
    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError>;
    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Thread-safe in-memory `BlockDevice` for unit tests, image builders, and RAM disk overlays.
pub struct RamBlockDevice {
    sectors: u64,
    data: IrqRwLock<Vec<u8>>,
}

impl RamBlockDevice {
    pub fn from_bytes(mut raw: Vec<u8>) -> Arc<Self> {
        let rem = raw.len() % SECTOR_SIZE;
        if rem != 0 {
            raw.resize(raw.len() + (SECTOR_SIZE - rem), 0);
        }
        let sectors = (raw.len() / SECTOR_SIZE) as u64;
        Arc::new(Self {
            sectors,
            data: IrqRwLock::new(raw),
        })
    }

    pub fn try_new_zeroed(sectors: u64) -> Result<Arc<Self>, StorageError> {
        let total = sectors
            .checked_mul(SECTOR_SIZE as u64)
            .ok_or(StorageError::OutOfBounds)?;
        let len = usize::try_from(total).map_err(|_| StorageError::OutOfBounds)?;
        Ok(Self::from_bytes(vec![0u8; len]))
    }

    pub fn new_zeroed(sectors: u64) -> Arc<Self> {
        Self::try_new_zeroed(sectors).expect("RamBlockDevice::new_zeroed size overflow")
    }

    pub fn snapshot_bytes(&self) -> Vec<u8> {
        self.data.read().clone()
    }
}

impl BlockDevice for RamBlockDevice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        self.sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sectors {
            return Err(StorageError::OutOfBounds);
        }
        let off = (lba as usize) * SECTOR_SIZE;
        let g = self.data.read();
        dst.copy_from_slice(&g[off..off + dst.len()]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (src.len() / SECTOR_SIZE) as u64;
        if lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sectors {
            return Err(StorageError::OutOfBounds);
        }
        let off = (lba as usize) * SECTOR_SIZE;
        let mut g = self.data.write();
        g[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }
}

/// Capability-bounded partition view restricting I/O strictly to `[first_lba..=last_lba]`.
pub struct PartitionSlice {
    parent: Arc<dyn BlockDevice>,
    first_lba: u64,
    sector_count: u64,
}

impl PartitionSlice {
    pub fn new(
        parent: Arc<dyn BlockDevice>,
        first_lba: u64,
        last_lba: u64,
    ) -> Result<Arc<Self>, StorageError> {
        if last_lba < first_lba || last_lba >= parent.total_sectors() {
            return Err(StorageError::OutOfBounds);
        }
        Ok(Arc::new(Self {
            parent,
            first_lba,
            sector_count: (last_lba - first_lba) + 1,
        }))
    }

    #[inline]
    pub const fn first_lba(&self) -> u64 {
        self.first_lba
    }
}

impl BlockDevice for PartitionSlice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        self.sector_count
    }

    fn read_sectors(&self, rel_lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (dst.len() / SECTOR_SIZE) as u64;
        if rel_lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sector_count {
            return Err(StorageError::OutOfBounds);
        }
        self.parent.read_sectors(self.first_lba + rel_lba, dst)
    }

    fn write_sectors(&self, rel_lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let secs = (src.len() / SECTOR_SIZE) as u64;
        if rel_lba.checked_add(secs).ok_or(StorageError::OutOfBounds)? > self.sector_count {
            return Err(StorageError::OutOfBounds);
        }
        self.parent.write_sectors(self.first_lba + rel_lba, src)
    }

    fn flush(&self) -> Result<(), StorageError> {
        self.parent.flush()
    }
}

/// Standard IEEE 802.3 CRC-32 (`0xEDB8_8320`) used by UEFI GPT headers & partition arrays.
pub fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
