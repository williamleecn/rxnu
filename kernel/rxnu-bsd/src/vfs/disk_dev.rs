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
use rxnu_storage::BlockDevice;

pub use super::disk_dev_apfs::{
    register_iostorage_hierarchy, register_iostorage_hierarchy_for_root,
    register_iostorage_hierarchy_with_data, register_virtio_blk_iostorage_hierarchy,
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

impl RamFs {
    /// Provisions `/dev/disk0*`, `/dev/disk1*` & synthesized APFS `/dev/disk3*` nodes.
    pub fn provision_disk_devices(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
    ) {
        self.provision_disk_devices_with_data(disk0s2_dev, disk0s2_lbas, None, 4_194_304);
    }

    /// Provisions `/dev/[r]disk0`, `/dev/[r]disk0s1`, `/dev/[r]disk0s2`, `/dev/[r]disk1`,
    /// `/dev/[r]disk1s1`, plus synthesized APFS Container `/dev/[r]disk3` & Volume `/dev/[r]disk3s1`.
    pub fn provision_disk_devices_with_data(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
    ) {
        self.provision_disk_devices_for_root(
            disk0s2_dev,
            disk0s2_lbas,
            disk1s1_dev,
            disk1s1_lbas,
            false,
        );
    }

    /// Dual-OS root storage device provisioner: preserves HFS+ `/dev/[r]disk0s2` when
    /// `is_apfs_root == false`, and adds read-only boot APFS `/dev/[r]disk4` (`minor = 64`)
    /// + `/dev/[r]disk4s1` (`minor = 65`) backed by `disk0s2` when `is_apfs_root == true`.
    pub fn provision_disk_devices_for_root(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
        is_apfs_root: bool,
    ) {
        let part0_lbas = if is_apfs_root && disk0s2_lbas > 0 {
            disk0s2_lbas
        } else {
            disk0s2_lbas.max(4_194_304)
        };
        let part0_type_guid = if is_apfs_root {
            GUID_APPLE_APFS
        } else {
            GUID_APPLE_HFS_PLUS
        };
        let (disk0_lbas, disk0_whole) = build_whole_gpt_backing(
            0,
            part0_lbas,
            part0_type_guid,
            "macOS Base System",
            disk0s2_dev.clone(),
            true,
        );
        let disk0s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: 30,
            payload_dev: None,
            synthetic_magic: None,
        });
        let disk0s2_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part0_lbas,
            payload_dev: disk0s2_dev,
            synthetic_magic: if is_apfs_root { Some(*b"NXSB") } else { None },
        });

        let part1_lbas = if disk1s1_dev.is_some() {
            disk1s1_lbas.max(1024)
        } else {
            disk1s1_lbas.max(4_194_304)
        };
        let (disk1_lbas, disk1_whole) = build_whole_gpt_backing(
            1,
            part1_lbas,
            GUID_APPLE_APFS,
            "Macintosh HD - Data",
            disk1s1_dev.clone(),
            false,
        );
        let disk1s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part1_lbas,
            payload_dev: disk1s1_dev,
            synthetic_magic: Some(*b"NXSB"),
        });
        let apfs_4k_blocks = (part1_lbas / 8).max(1);
        let gpt_base = GPT_PAYLOAD_START_LBA * 512;

        let mut specs = Vec::with_capacity(9);
        specs.push(DiskNodeSpec { bsd: "disk0", unit: 0, minor: 0, writable: false, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk0_lbas, base_bytes: 0, backing: disk0_whole });
        specs.push(DiskNodeSpec { bsd: "disk0s1", unit: 0, minor: 1, writable: false, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: 30, base_bytes: 34 * 512, backing: disk0s1_back });
        specs.push(DiskNodeSpec { bsd: "disk0s2", unit: 0, minor: 2, writable: false, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part0_lbas, base_bytes: gpt_base, backing: Arc::clone(&disk0s2_back) });
        specs.push(DiskNodeSpec { bsd: "disk1", unit: 1, minor: 16, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk1_lbas, base_bytes: 0, backing: disk1_whole });
        specs.push(DiskNodeSpec { bsd: "disk1s1", unit: 1, minor: 17, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part1_lbas, base_bytes: gpt_base, backing: Arc::clone(&disk1s1_back) });
        specs.push(DiskNodeSpec { bsd: "disk3", unit: 3, minor: 48, writable: true, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: apfs_4k_blocks, base_bytes: 0, backing: Arc::clone(&disk1s1_back) });
        specs.push(DiskNodeSpec { bsd: "disk3s1", unit: 3, minor: 49, writable: true, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: apfs_4k_blocks, base_bytes: 0, backing: disk1s1_back });
        if is_apfs_root {
            let boot_apfs_4k_blocks = (part0_lbas / 8).max(1);
            specs.push(DiskNodeSpec { bsd: "disk4", unit: 4, minor: 64, writable: false, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: boot_apfs_4k_blocks, base_bytes: 0, backing: Arc::clone(&disk0s2_back) });
            specs.push(DiskNodeSpec { bsd: "disk4s1", unit: 4, minor: 65, writable: false, is_virtual: true, block_size: APFS_CONTAINER_BLOCK_SIZE, block_count: boot_apfs_4k_blocks, base_bytes: 0, backing: disk0s2_back });
        }
        self.insert_disk_node_specs(&specs);
    }

    /// Stage M56 (`v10.1.0`): Provisions `/dev/[r]disk2` & `/dev/[r]disk2s1` backed by PCIe `virtio-blk-pci`.
    pub fn provision_virtio_blk_disk2_devices(
        &self,
        disk2s1_dev: Arc<dyn BlockDevice>,
        disk2s1_lbas: u64,
    ) {
        let part2_lbas = disk2s1_lbas.max(64);
        let (disk2_lbas, disk2_whole) = build_whole_gpt_backing(
            2,
            part2_lbas,
            GUID_MSFT_BASIC_DATA,
            "VirtIO Block Data",
            Some(Arc::clone(&disk2s1_dev)),
            false,
        );
        let disk2s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part2_lbas,
            payload_dev: Some(disk2s1_dev),
            synthetic_magic: None,
        });
        let specs = [
            DiskNodeSpec { bsd: "disk2", unit: 2, minor: 32, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: disk2_lbas, base_bytes: 0, backing: disk2_whole },
            DiskNodeSpec { bsd: "disk2s1", unit: 2, minor: 33, writable: true, is_virtual: false, block_size: GPT_SECTOR_SIZE, block_count: part2_lbas, base_bytes: GPT_PAYLOAD_START_LBA * 512, backing: disk2s1_back },
        ];
        self.insert_disk_node_specs(&specs);
    }

    fn insert_disk_node_specs(&self, specs: &[DiskNodeSpec<'_>]) {
        let mut g = self.files.lock();
        for sp in specs {
            for is_raw in [false, true] {
                let path = if is_raw {
                    format!("/dev/r{}", sp.bsd)
                } else {
                    format!("/dev/{}", sp.bsd)
                };
                let dev = VirtualDiskDevice::new_node(
                    String::from(sp.bsd),
                    path.clone(),
                    sp.unit,
                    sp.minor,
                    is_raw,
                    sp.writable,
                    sp.is_virtual,
                    sp.block_size,
                    sp.block_count,
                    sp.base_bytes,
                    Arc::clone(&sp.backing),
                );
                g.insert(path, VfsEntry::DiskDevice(dev));
            }
        }
    }
}
