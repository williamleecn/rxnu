#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`), Stage M48 (`v8.3.0`), Stage M56 (`v10.1.0`), Phase LIII (`M261`, `v52.0.0`) &
//! Phase LVII (`M282a`, `v56.0.0`) — `/dev/[r]disk*` Storage Nodes (`disk0*`, `disk1*`, `disk2*`,
//! Data APFS `disk3*`, Boot APFS `disk4*`, Dynamic `hdik` RAMDisks `disk5+`) with On-the-Fly IEEE
//! CRC-32 Protective MBR + Primary/Backup GPT Envelope, Live SATA/RAM `PartitionView` Backing,
//! VirtIO-Blk (`disk2`), and `DKIOC*` (`DKIOCEJECT`, `DKIOCUNMAP`) `ioctl` Support.

#[path = "disk_dev_ops.rs"]
mod disk_dev_ops;

use super::disk_consts::*;
use crate::vfs::{RamFs, VfsEntry};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicUsize, Ordering};
use rxnu_storage::BlockDevice;

pub use super::disk_dev_apfs::{
    register_iostorage_hierarchy, register_iostorage_hierarchy_for_root,
    register_iostorage_hierarchy_for_root_ex, register_iostorage_hierarchy_with_data,
    register_virtio_blk_iostorage_hierarchy, BootApfsDualDataSpec,
};

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

#[derive(Clone, Copy)]
struct GptPartSpec {
    type_guid: [u8; 16],
    unique_guid: [u8; 16],
    first_lba: u64,
    last_lba: u64,
    label: &'static str,
}

fn encode_gpt_entry_array(parts: &[GptPartSpec]) -> Vec<u8> {
    let mut table = alloc::vec![0u8; 128 * 128];
    for (idx, p) in parts.iter().take(128).enumerate() {
        let base = idx * 128;
        table[base..base + 16].copy_from_slice(&p.type_guid);
        table[base + 16..base + 32].copy_from_slice(&p.unique_guid);
        table[base + 32..base + 40].copy_from_slice(&p.first_lba.to_le_bytes());
        table[base + 40..base + 48].copy_from_slice(&p.last_lba.to_le_bytes());
        table[base + 48..base + 56].copy_from_slice(&0u64.to_le_bytes());
        for (ci, ch) in p.label.encode_utf16().take(36).enumerate() {
            let off = base + 56 + ci * 2;
            table[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
    }
    table
}

fn encode_protective_mbr(total_lbas: u64) -> [u8; 512] {
    let mut mbr = [0u8; 512];
    let p0 = 446usize;
    mbr[p0 + 1..p0 + 4].copy_from_slice(&[0x00, 0x02, 0x00]);
    mbr[p0 + 4] = 0xEE;
    mbr[p0 + 5..p0 + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF]);
    mbr[p0 + 8..p0 + 12].copy_from_slice(&1u32.to_le_bytes());
    let span = total_lbas.saturating_sub(1).min(0xFFFF_FFFF) as u32;
    mbr[p0 + 12..p0 + 16].copy_from_slice(&span.to_le_bytes());
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    mbr
}

fn encode_gpt_header_sector(
    my_lba: u64,
    alt_lba: u64,
    total_lbas: u64,
    disk_guid: [u8; 16],
    entry_lba: u64,
    entries_crc32: u32,
) -> [u8; 512] {
    let mut sec = [0u8; 512];
    sec[0..8].copy_from_slice(b"EFI PART");
    sec[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    sec[12..16].copy_from_slice(&92u32.to_le_bytes());
    sec[24..32].copy_from_slice(&my_lba.to_le_bytes());
    sec[32..40].copy_from_slice(&alt_lba.to_le_bytes());
    sec[40..48].copy_from_slice(&34u64.to_le_bytes());
    sec[48..56].copy_from_slice(&total_lbas.saturating_sub(34).to_le_bytes());
    sec[56..72].copy_from_slice(&disk_guid);
    sec[72..80].copy_from_slice(&entry_lba.to_le_bytes());
    sec[80..84].copy_from_slice(&128u32.to_le_bytes());
    sec[84..88].copy_from_slice(&128u32.to_le_bytes());
    sec[88..92].copy_from_slice(&entries_crc32.to_le_bytes());
    let hdr_crc = ieee_crc32(&sec[0..92]);
    sec[16..20].copy_from_slice(&hdr_crc.to_le_bytes());
    sec
}

pub enum DiskBackingKind {
    WholeGptEnvelope {
        total_lbas: u64,
        payload_start_lba: u64,
        payload_lbas: u64,
        payload_dev: Option<Arc<dyn BlockDevice>>,
        mbr: [u8; 512],
        pri_hdr: [u8; 512],
        sec_hdr: [u8; 512],
        entry_table: Vec<u8>,
    },
    PartitionView {
        block_count: u64,
        payload_dev: Option<Arc<dyn BlockDevice>>,
        synthetic_magic: Option<[u8; 4]>,
    },
}

pub struct VirtualDiskDevice {
    pub bsd_name: String,
    pub dev_path: String,
    pub unit: u32,
    pub minor: u32,
    pub is_char_raw: bool,
    pub writable: bool,
    pub is_virtual: bool,
    pub block_size: u32,
    pub block_count: u64,
    pub base_bytes: u64,
    backing: Arc<DiskBackingKind>,
    physical_extents_lock_depth: AtomicUsize,
}

struct DiskNodeSpec<'a> {
    bsd: &'a str,
    unit: u32,
    minor: u32,
    writable: bool,
    is_virtual: bool,
    block_size: u32,
    block_count: u64,
    base_bytes: u64,
    backing: Arc<DiskBackingKind>,
}

impl VirtualDiskDevice {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_node(
        bsd_name: String,
        dev_path: String,
        unit: u32,
        minor: u32,
        is_char_raw: bool,
        writable: bool,
        is_virtual: bool,
        block_size: u32,
        block_count: u64,
        base_bytes: u64,
        backing: Arc<DiskBackingKind>,
    ) -> Arc<Self> {
        Arc::new(Self {
            bsd_name,
            dev_path,
            unit,
            minor,
            is_char_raw,
            writable,
            is_virtual,
            block_size,
            block_count,
            base_bytes,
            backing,
            physical_extents_lock_depth: AtomicUsize::new(0),
        })
    }

    /// Returns `(Arc<dyn BlockDevice>, start_lba)` (`0` for `PartitionView` and payload-sliced devices).
    pub fn backing_block_device_and_start_lba(&self) -> Option<(Arc<dyn BlockDevice>, u64)> {
        match self.backing.as_ref() {
            DiskBackingKind::PartitionView {
                payload_dev: Some(dev),
                ..
            } => Some((Arc::clone(dev), 0)),
            DiskBackingKind::WholeGptEnvelope {
                payload_dev: Some(dev),
                ..
            } => Some((Arc::clone(dev), 0)),
            _ => None,
        }
    }

    #[inline]
    pub fn rdev(&self) -> u32 {
        (DISK_MAJOR_DARWIN << 24) | (self.minor & 0x00FF_FFFF)
    }

    #[inline]
    pub fn stat_mode(&self) -> u16 {
        let perm = if self.writable { 0o660 } else { 0o640 };
        if self.is_char_raw {
            S_IFCHR_MODE | perm
        } else {
            S_IFBLK_MODE | perm
        }
    }

    #[inline]
    pub fn total_bytes(&self) -> u64 {
        self.block_count.saturating_mul(self.block_size as u64)
    }

    #[inline]
    pub fn physical_extents_lock_depth(&self) -> usize {
        self.physical_extents_lock_depth.load(Ordering::Acquire)
    }
}

fn build_whole_gpt_backing(
    unit: u8,
    part_lbas: u64,
    part_type_guid: [u8; 16],
    part_label: &'static str,
    payload_dev: Option<Arc<dyn BlockDevice>>,
    include_efi_s1: bool,
) -> (u64, Arc<DiskBackingKind>) {
    let total_lbas = GPT_PAYLOAD_START_LBA + part_lbas + GPT_FOOTER_LBAS;
    let disk_guid = [
        0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, unit,
        0x00,
    ];
    let mut specs = Vec::new();
    if include_efi_s1 {
        specs.push(GptPartSpec {
            type_guid: GUID_EFI_SYSTEM_PARTITION,
            unique_guid: [
                0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
                unit, 0x01,
            ],
            first_lba: 34,
            last_lba: 63,
            label: "EFI System Partition",
        });
    }
    specs.push(GptPartSpec {
        type_guid: part_type_guid,
        unique_guid: [
            0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
            unit, 0x02,
        ],
        first_lba: GPT_PAYLOAD_START_LBA,
        last_lba: GPT_PAYLOAD_START_LBA + part_lbas - 1,
        label: part_label,
    });
    let entry_table = encode_gpt_entry_array(&specs);
    let entries_crc = ieee_crc32(&entry_table);
    let mbr = encode_protective_mbr(total_lbas);
    let pri_hdr = encode_gpt_header_sector(1, total_lbas - 1, total_lbas, disk_guid, 2, entries_crc);
    let sec_hdr = encode_gpt_header_sector(
        total_lbas - 1,
        1,
        total_lbas,
        disk_guid,
        total_lbas - 33,
        entries_crc,
    );
    (
        total_lbas,
        Arc::new(DiskBackingKind::WholeGptEnvelope {
            total_lbas,
            payload_start_lba: GPT_PAYLOAD_START_LBA,
            payload_lbas: part_lbas,
            payload_dev,
            mbr,
            pri_hdr,
            sec_hdr,
            entry_table,
        }),
    )
}

#[path = "disk_dev_provision_p65.rs"]
mod disk_dev_provision_p65;
