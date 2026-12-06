#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-storage` — 100% `#![forbid(unsafe_code)]` generic block storage layer (`BlockDevice`),
//! `RamBlockDevice`, bounds-enforced `PartitionSlice`, and CRC32-verified UEFI GUID Partition Table
//! (`GPT`) parser & image builder (supporting Apple APFS Partition Type GUID `7C3457EF-0000-11AA-AA11-00306543ECAC`).

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::sync::IrqSpinLock;

pub const SECTOR_SIZE: usize = 512;
pub const GPT_HEADER_SIGNATURE: &[u8; 8] = b"EFI PART";
pub const GPT_HEADER_REVISION_1_0: u32 = 0x0001_0000;

/// Mixed-endian wire bytes for Apple APFS Partition Type GUID `7C3457EF-0000-11AA-AA11-00306543ECAC`.
pub const APPLE_APFS_PART_TYPE_GUID: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageError {
    IoError,
    OutOfBounds,
    UnalignedBuffer,
    ReadOnly,
    InvalidProtectiveMbr,
    InvalidGptSignature,
    HeaderCrcMismatch,
    EntriesCrcMismatch,
    PartitionNotFound,
}

/// Core 512-byte sector-addressable block device trait implemented by `.rkext` AHCI/NVMe bridges or RAM disks.
pub trait BlockDevice: Send + Sync {
    fn total_sectors(&self) -> u64;
    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError>;
    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError>;
    fn flush(&self) -> Result<(), StorageError> {
        Ok(())
    }
}

/// Thread-safe in-memory `BlockDevice` for unit tests and RAM disk overlays.
pub struct RamBlockDevice {
    sectors: u64,
    data: IrqSpinLock<Vec<u8>>,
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
            data: IrqSpinLock::new(raw),
        })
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
        let g = self.data.lock();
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
        let mut g = self.data.lock();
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptPartitionInfo {
    pub index: u32,
    pub type_guid: [u8; 16],
    pub unique_guid: [u8; 16],
    pub first_lba: u64,
    pub last_lba: u64,
    pub attributes: u64,
    pub name: String,
}

impl GptPartitionInfo {
    #[inline]
    pub fn is_apple_apfs(&self) -> bool {
        self.type_guid == APPLE_APFS_PART_TYPE_GUID
    }

    #[inline]
    pub const fn size_bytes(&self) -> u64 {
        ((self.last_lba - self.first_lba) + 1) * (SECTOR_SIZE as u64)
    }
}

#[derive(Debug, Clone)]
pub struct GptDiskLayout {
    pub disk_guid: [u8; 16],
    pub first_usable_lba: u64,
    pub last_usable_lba: u64,
    pub partitions: Vec<GptPartitionInfo>,
}

/// Reads and verifies the Protective MBR (LBA `0`), Primary GPT Header (LBA `1`, CRC32),
/// and Partition Entry Array (CRC32) from any `BlockDevice`!
pub fn parse_gpt_from_device(dev: &dyn BlockDevice) -> Result<GptDiskLayout, StorageError> {
    if dev.total_sectors() < 68 {
        return Err(StorageError::OutOfBounds);
    }

    let mut mbr = [0u8; SECTOR_SIZE];
    dev.read_sectors(0, &mut mbr)?;
    if mbr[510] != 0x55 || mbr[511] != 0xAA || mbr[446 + 4] != 0xEE {
        return Err(StorageError::InvalidProtectiveMbr);
    }

    let mut hdr = [0u8; SECTOR_SIZE];
    dev.read_sectors(1, &mut hdr)?;
    if &hdr[0..8] != GPT_HEADER_SIGNATURE {
        return Err(StorageError::InvalidGptSignature);
    }
    let header_size = u32::from_le_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]) as usize;
    if !(92..=SECTOR_SIZE).contains(&header_size) {
        return Err(StorageError::InvalidGptSignature);
    }
    let stored_hdr_crc = u32::from_le_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
    let mut hdr_for_crc = hdr;
    hdr_for_crc[16..20].copy_from_slice(&0u32.to_le_bytes());
    if crc32_ieee(&hdr_for_crc[..header_size]) != stored_hdr_crc {
        return Err(StorageError::HeaderCrcMismatch);
    }

    let first_usable_lba = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
    let mut disk_guid = [0u8; 16];
    disk_guid.copy_from_slice(&hdr[56..72]);

    let entries_lba = u64::from_le_bytes(hdr[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(hdr[80..84].try_into().unwrap()) as usize;
    let entry_size = u32::from_le_bytes(hdr[84..88].try_into().unwrap()) as usize;
    let stored_entries_crc = u32::from_le_bytes(hdr[88..92].try_into().unwrap());

    if entry_size < 128 || num_entries == 0 || num_entries > 256 {
        return Err(StorageError::InvalidGptSignature);
    }

    let array_bytes_len = num_entries * entry_size;
    let array_sectors = (array_bytes_len + SECTOR_SIZE - 1) / SECTOR_SIZE;
    let mut raw_entries = vec![0u8; array_sectors * SECTOR_SIZE];
    dev.read_sectors(entries_lba, &mut raw_entries)?;

    if crc32_ieee(&raw_entries[..array_bytes_len]) != stored_entries_crc {
        return Err(StorageError::EntriesCrcMismatch);
    }

    let mut partitions = Vec::new();
    for idx in 0..num_entries {
        let base = idx * entry_size;
        let ent = &raw_entries[base..base + entry_size];
        if ent[0..16].iter().all(|&b| b == 0) {
            continue;
        }
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&ent[0..16]);
        let mut unique_guid = [0u8; 16];
        unique_guid.copy_from_slice(&ent[16..32]);
        let first_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let last_lba = u64::from_le_bytes(ent[40..48].try_into().unwrap());
        let attributes = u64::from_le_bytes(ent[48..56].try_into().unwrap());

        let mut utf16_units = Vec::with_capacity(36);
        for pair in ent[56..128].chunks_exact(2) {
            let u = u16::from_le_bytes([pair[0], pair[1]]);
            if u == 0 {
                break;
            }
            utf16_units.push(u);
        }
        let name = String::from_utf16_lossy(&utf16_units);
        partitions.push(GptPartitionInfo {
            index: idx as u32,
            type_guid,
            unique_guid,
            first_lba,
            last_lba,
            attributes,
            name,
        });
    }

    Ok(GptDiskLayout {
        disk_guid,
        first_usable_lba,
        last_usable_lba,
        partitions,
    })
}

/// Builds a complete standard GPT disk image (Protective MBR + CRC32-signed Primary & Backup GPT +
/// aligned LBA `64` Apple APFS partition payload with trailing free space for CoW transactions!).
pub fn build_gpt_disk_with_apfs_partition(
    part_name: &str,
    apfs_payload: &[u8],
    extra_cow_blocks_4k: usize,
) -> Vec<u8> {
    let payload_4k_aligned = ((apfs_payload.len() + 4095) / 4096 + extra_cow_blocks_4k) * 4096;
    let part_sectors = (payload_4k_aligned / SECTOR_SIZE) as u64;
    let first_usable_lba: u64 = 64;
    let part_last_lba: u64 = first_usable_lba + part_sectors - 1;
    let last_usable_lba: u64 = part_last_lba;
    let total_sectors: u64 = last_usable_lba + 34;

    let mut disk = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];

    let pmbr_part = &mut disk[446..462];
    pmbr_part[4] = 0xEE;
    pmbr_part[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_span = (total_sectors - 1).min(0xFFFF_FFFF) as u32;
    pmbr_part[12..16].copy_from_slice(&mbr_span.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let mut entries = vec![0u8; 128 * 128];
    entries[0..16].copy_from_slice(&APPLE_APFS_PART_TYPE_GUID);
    entries[16..32].copy_from_slice(&[
        0x52, 0x58, 0x4E, 0x55, 0x07, 0x00, 0x4D, 0x37, 0xAA, 0xBB, 0x01, 0x02, 0x03, 0x04, 0x05,
        0x06,
    ]);
    entries[32..40].copy_from_slice(&first_usable_lba.to_le_bytes());
    entries[40..48].copy_from_slice(&part_last_lba.to_le_bytes());
    for (i, ch) in part_name.encode_utf16().take(35).enumerate() {
        entries[56 + i * 2..58 + i * 2].copy_from_slice(&ch.to_le_bytes());
    }
    let entries_crc = crc32_ieee(&entries);
    disk[2 * SECTOR_SIZE..34 * SECTOR_SIZE].copy_from_slice(&entries);

    let backup_entries_lba = total_sectors - 33;
    let backup_hdr_lba = total_sectors - 1;
    disk[(backup_entries_lba as usize) * SECTOR_SIZE
        ..((backup_entries_lba as usize) + 32) * SECTOR_SIZE]
        .copy_from_slice(&entries);

    let disk_guid: [u8; 16] = [
        0x44, 0x49, 0x53, 0x4B, 0x52, 0x58, 0x4E, 0x55, 0x00, 0x07, 0x10, 0x20, 0x30, 0x40, 0x50,
        0x60,
    ];

    let write_gpt_hdr = |dst: &mut [u8], my_lba: u64, alt_lba: u64, ent_lba: u64| {
        dst[0..8].copy_from_slice(GPT_HEADER_SIGNATURE);
        dst[8..12].copy_from_slice(&GPT_HEADER_REVISION_1_0.to_le_bytes());
        dst[12..16].copy_from_slice(&92u32.to_le_bytes());
        dst[16..20].copy_from_slice(&0u32.to_le_bytes());
        dst[24..32].copy_from_slice(&my_lba.to_le_bytes());
        dst[32..40].copy_from_slice(&alt_lba.to_le_bytes());
        dst[40..48].copy_from_slice(&first_usable_lba.to_le_bytes());
        dst[48..56].copy_from_slice(&last_usable_lba.to_le_bytes());
        dst[56..72].copy_from_slice(&disk_guid);
        dst[72..80].copy_from_slice(&ent_lba.to_le_bytes());
        dst[80..84].copy_from_slice(&128u32.to_le_bytes());
        dst[84..88].copy_from_slice(&128u32.to_le_bytes());
        dst[88..92].copy_from_slice(&entries_crc.to_le_bytes());
        let h_crc = crc32_ieee(&dst[..92]);
        dst[16..20].copy_from_slice(&h_crc.to_le_bytes());
    };

    write_gpt_hdr(&mut disk[SECTOR_SIZE..2 * SECTOR_SIZE], 1, backup_hdr_lba, 2);
    write_gpt_hdr(
        &mut disk[(backup_hdr_lba as usize) * SECTOR_SIZE..],
        backup_hdr_lba,
        1,
        backup_entries_lba,
    );

    let p_off = (first_usable_lba as usize) * SECTOR_SIZE;
    disk[p_off..p_off + apfs_payload.len()].copy_from_slice(apfs_payload);

    disk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gpt_crc32_apfs_partition_and_slice_bounds() {
        let sample = vec![0xA5u8; 8192];
        let raw_disk = build_gpt_disk_with_apfs_partition("RXNU APFS Data", &sample, 8);
        let dev = RamBlockDevice::from_bytes(raw_disk);

        let gpt = parse_gpt_from_device(dev.as_ref()).expect("parse GPT");
        assert_eq!(gpt.partitions.len(), 1);
        let p0 = &gpt.partitions[0];
        assert!(p0.is_apple_apfs());
        assert_eq!(p0.name, "RXNU APFS Data");
        assert_eq!(p0.first_lba, 64);

        let slice = PartitionSlice::new(dev.clone(), p0.first_lba, p0.last_lba).unwrap();
        let mut read_back = [0u8; 512];
        slice.read_sectors(0, &mut read_back).unwrap();
        assert!(read_back.iter().all(|&b| b == 0xA5));
        assert_eq!(
            slice.read_sectors(slice.total_sectors(), &mut read_back),
            Err(StorageError::OutOfBounds)
        );
    }
}
