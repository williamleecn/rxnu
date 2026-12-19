#![forbid(unsafe_code)]

//! CRC32-Verified UEFI GUID Partition Table (`GPT`) Parser & Single/Multi-Partition Disk Image Builder.

use super::*;
use alloc::string::String;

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
    pub fn is_apple_hfsplus(&self) -> bool {
        self.type_guid == APPLE_HFS_PLUS_PART_TYPE_GUID
    }

    #[inline]
    pub fn is_rxnu_overlay(&self) -> bool {
        self.type_guid == RXNU_OVERLAY_PART_TYPE_GUID
    }

    #[inline]
    pub fn is_fat32_data(&self) -> bool {
        self.type_guid == MSFT_BASIC_DATA_PART_TYPE_GUID
    }

    #[inline]
    pub fn is_efi_system(&self) -> bool {
        self.type_guid == EFI_SYSTEM_PART_TYPE_GUID
    }

    #[inline]
    pub const fn sector_count(&self) -> u64 {
        (self.last_lba - self.first_lba) + 1
    }

    #[inline]
    pub const fn size_bytes(&self) -> u64 {
        self.sector_count() * (SECTOR_SIZE as u64)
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

/// Specification for one partition in `build_multi_partition_gpt_disk`.
pub struct GptPartitionBuildSpec<'a> {
    pub name: &'a str,
    pub type_guid: [u8; 16],
    pub payload: &'a [u8],
    pub extra_blocks_4k: usize,
}

/// Builds a CRC32-signed UEFI GPT disk image with 1..=128 4KiB-aligned partitions (Protective MBR +
/// Primary GPT + Partition Payloads + Backup GPT).
pub fn build_multi_partition_gpt_disk(specs: &[GptPartitionBuildSpec<'_>]) -> Vec<u8> {
    let first_usable_lba: u64 = 64;
    let mut cur_lba = first_usable_lba;
    let mut spans: Vec<(u64, u64)> = Vec::with_capacity(specs.len());

    for sp in specs.iter().take(128) {
        let aligned_bytes = ((sp.payload.len() + 4095) / 4096 + sp.extra_blocks_4k)
            .max(1)
            * 4096;
        let secs = (aligned_bytes / SECTOR_SIZE) as u64;
        let last = cur_lba + secs - 1;
        spans.push((cur_lba, last));
        cur_lba = last + 1;
        // Align next partition start to 8 sectors (4 KiB)
        if (cur_lba % 8) != 0 {
            cur_lba = (cur_lba + 7) & !7;
        }
    }

    let last_usable_lba = cur_lba.max(first_usable_lba + 7) - 1;
    let total_sectors = last_usable_lba + 34;
    let mut disk = vec![0u8; (total_sectors as usize) * SECTOR_SIZE];

    let pmbr_part = &mut disk[446..462];
    pmbr_part[4] = 0xEE;
    pmbr_part[8..12].copy_from_slice(&1u32.to_le_bytes());
    let mbr_span = (total_sectors - 1).min(0xFFFF_FFFF) as u32;
    pmbr_part[12..16].copy_from_slice(&mbr_span.to_le_bytes());
    disk[510] = 0x55;
    disk[511] = 0xAA;

    let mut entries = vec![0u8; 128 * 128];
    for (idx, (sp, &(p_first, p_last))) in specs.iter().take(128).zip(spans.iter()).enumerate() {
        let base = idx * 128;
        entries[base..base + 16].copy_from_slice(&sp.type_guid);
        let uniq: [u8; 16] = [
            0x52,
            0x58,
            0x4E,
            0x55,
            0x07,
            idx as u8,
            0x4D,
            0x30,
            0xAA,
            0xBB,
            0x01,
            0x02,
            0x03,
            0x04,
            0x05,
            (0x06 + idx as u8),
        ];
        entries[base + 16..base + 32].copy_from_slice(&uniq);
        entries[base + 32..base + 40].copy_from_slice(&p_first.to_le_bytes());
        entries[base + 40..base + 48].copy_from_slice(&p_last.to_le_bytes());
        for (i, ch) in sp.name.encode_utf16().take(35).enumerate() {
            entries[base + 56 + i * 2..base + 58 + i * 2].copy_from_slice(&ch.to_le_bytes());
        }
        let p_off = (p_first as usize) * SECTOR_SIZE;
        disk[p_off..p_off + sp.payload.len()].copy_from_slice(sp.payload);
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

    disk
}

/// Builds a complete standard GPT disk image with a single Apple APFS partition at LBA `64`.
pub fn build_gpt_disk_with_apfs_partition(
    part_name: &str,
    apfs_payload: &[u8],
    extra_cow_blocks_4k: usize,
) -> Vec<u8> {
    build_multi_partition_gpt_disk(&[GptPartitionBuildSpec {
        name: part_name,
        type_guid: APPLE_APFS_PART_TYPE_GUID,
        payload: apfs_payload,
        extra_blocks_4k: extra_cow_blocks_4k,
    }])
}

/// Wraps a raw FAT32 partition image into a CRC32-signed UEFI GPT disk with `MSFT_BASIC_DATA_PART_TYPE_GUID`.
pub fn build_gpt_disk_with_fat32_partition(
    part_name: &str,
    fat32_image: &[u8],
    extra_blocks_4k: usize,
) -> Vec<u8> {
    build_multi_partition_gpt_disk(&[GptPartitionBuildSpec {
        name: part_name,
        type_guid: MSFT_BASIC_DATA_PART_TYPE_GUID,
        payload: fat32_image,
        extra_blocks_4k,
    }])
}
