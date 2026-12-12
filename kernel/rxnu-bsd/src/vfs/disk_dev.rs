//! Stage M43 (`v7.3.0`), Stage M48 (`v8.3.0`) & Stage M56 (`v10.1.0`) — Apple `IOStorageFamily`
//! `IORegistry` Tree & `/dev/disk*` + `/dev/rdisk*` Block/Character Storage Nodes with On-the-Fly
//! IEEE CRC-32 Protective MBR + Primary/Backup GPT Envelope, Live SATA APFS Data Volume Backing,
//! PCIe VirtIO-Blk (`disk2` / `disk2s1`) Multi-Sector Read/Write/Flush Persistence, and Full `DKIOC*` `ioctl` Support.

use super::disk_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::{RamFs, VfsEntry};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use rio_kit::{IoRegistry, RegistryEntry};
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::BlockDevice;

fn ieee_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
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
    mbr[p0] = 0x00;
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
    sec[16..20].copy_from_slice(&0u32.to_le_bytes());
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
    pub block_size: u32,
    pub block_count: u64,
    backing: Arc<DiskBackingKind>,
}

impl VirtualDiskDevice {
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

    /// Resolves `(payload_dev, sub_lba, contiguous_avail_sectors)` when `lba` maps directly onto `payload_dev`.
    fn resolve_payload_span(&self, lba: u64) -> Option<(&Arc<dyn BlockDevice>, u64, u64)> {
        match self.backing.as_ref() {
            DiskBackingKind::WholeGptEnvelope {
                payload_start_lba,
                payload_lbas,
                payload_dev: Some(dev),
                ..
            } => {
                if lba >= *payload_start_lba && lba < payload_start_lba + payload_lbas {
                    let sub_lba = lba - payload_start_lba;
                    Some((dev, sub_lba, payload_lbas - sub_lba))
                } else {
                    None
                }
            }
            DiskBackingKind::PartitionView {
                block_count,
                payload_dev: Some(dev),
                ..
            } => {
                if lba < *block_count {
                    Some((dev, lba, block_count - lba))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn read_single_sector(&self, lba: u64, out512: &mut [u8; 512]) -> BsdResult<()> {
        if lba >= self.block_count {
            out512.fill(0);
            return Ok(());
        }
        match self.backing.as_ref() {
            DiskBackingKind::WholeGptEnvelope {
                total_lbas,
                payload_start_lba,
                payload_lbas,
                payload_dev,
                mbr,
                pri_hdr,
                sec_hdr,
                entry_table,
            } => {
                let sec_table_start = total_lbas.saturating_sub(33);
                let sec_hdr_lba = total_lbas.saturating_sub(1);
                if lba == 0 {
                    out512.copy_from_slice(mbr);
                } else if lba == 1 {
                    out512.copy_from_slice(pri_hdr);
                } else if (2..34).contains(&lba) {
                    let idx = ((lba - 2) as usize) * 512;
                    out512.copy_from_slice(&entry_table[idx..idx + 512]);
                } else if lba >= *payload_start_lba && lba < payload_start_lba + payload_lbas {
                    let sub_lba = lba - payload_start_lba;
                    if let Some(dev) = payload_dev {
                        if dev.read_sectors(sub_lba, out512).is_err() {
                            out512.fill(0);
                        }
                    } else {
                        out512.fill(0);
                        if sub_lba == 0 {
                            out512[32..36].copy_from_slice(b"NXSB");
                        }
                    }
                } else if lba >= sec_table_start && lba < sec_hdr_lba {
                    let idx = ((lba - sec_table_start) as usize) * 512;
                    out512.copy_from_slice(&entry_table[idx..idx + 512]);
                } else if lba == sec_hdr_lba {
                    out512.copy_from_slice(sec_hdr);
                } else {
                    out512.fill(0);
                }
            }
            DiskBackingKind::PartitionView {
                payload_dev,
                synthetic_magic,
                ..
            } => {
                if let Some(dev) = payload_dev {
                    if dev.read_sectors(lba, out512).is_err() {
                        out512.fill(0);
                    }
                } else {
                    out512.fill(0);
                    if lba == 0 {
                        if let Some(m) = synthetic_magic {
                            out512[32..36].copy_from_slice(m);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn write_single_sector(&self, lba: u64, src512: &[u8; 512]) -> BsdResult<()> {
        if !self.writable {
            return Err(Errno::Erofs);
        }
        if let Some((dev, sub_lba, _)) = self.resolve_payload_span(lba) {
            dev.write_sectors(sub_lba, src512)
                .map_err(|_| Errno::Eio)?;
        }
        Ok(())
    }

    pub fn read_bytes_at(&self, byte_offset: u64, dst: &mut [u8]) -> BsdResult<usize> {
        let cap = self.total_bytes();
        if byte_offset >= cap || dst.is_empty() {
            return Ok(0);
        }
        let max_take = ((cap - byte_offset) as usize).min(dst.len());
        let mut copied = 0usize;
        let mut cur_off = byte_offset;
        let mut sec_buf = [0u8; 512];
        while copied < max_take {
            let lba = cur_off / 512;
            let in_sec = (cur_off % 512) as usize;
            let rem = max_take - copied;
            if in_sec == 0 && rem >= 512 {
                if let Some((dev, sub_lba, avail_secs)) = self.resolve_payload_span(lba) {
                    let batch_secs = ((rem / 512) as u64).min(avail_secs).min(64) as usize;
                    if batch_secs > 0 {
                        let batch_bytes = batch_secs * 512;
                        dev.read_sectors(sub_lba, &mut dst[copied..copied + batch_bytes])
                            .map_err(|_| Errno::Eio)?;
                        copied += batch_bytes;
                        cur_off += batch_bytes as u64;
                        continue;
                    }
                }
            }
            self.read_single_sector(lba, &mut sec_buf)?;
            let chunk = (512 - in_sec).min(rem);
            dst[copied..copied + chunk].copy_from_slice(&sec_buf[in_sec..in_sec + chunk]);
            copied += chunk;
            cur_off += chunk as u64;
        }
        Ok(copied)
    }

    pub fn write_bytes_at(&self, byte_offset: u64, src: &[u8]) -> BsdResult<usize> {
        if !self.writable {
            return Err(Errno::Erofs);
        }
        let cap = self.total_bytes();
        if byte_offset >= cap || src.is_empty() {
            return Ok(0);
        }
        let max_take = ((cap - byte_offset) as usize).min(src.len());
        let mut written = 0usize;
        let mut cur_off = byte_offset;
        let mut sec_buf = [0u8; 512];
        while written < max_take {
            let lba = cur_off / 512;
            let in_sec = (cur_off % 512) as usize;
            let rem = max_take - written;
            if in_sec == 0 && rem >= 512 {
                if let Some((dev, sub_lba, avail_secs)) = self.resolve_payload_span(lba) {
                    let batch_secs = ((rem / 512) as u64).min(avail_secs).min(64) as usize;
                    if batch_secs > 0 {
                        let batch_bytes = batch_secs * 512;
                        dev.write_sectors(sub_lba, &src[written..written + batch_bytes])
                            .map_err(|_| Errno::Eio)?;
                        written += batch_bytes;
                        cur_off += batch_bytes as u64;
                        continue;
                    }
                }
            }
            let chunk = (512 - in_sec).min(rem);
            if chunk < 512 {
                self.read_single_sector(lba, &mut sec_buf)?;
            }
            sec_buf[in_sec..in_sec + chunk].copy_from_slice(&src[written..written + chunk]);
            self.write_single_sector(lba, &sec_buf)?;
            written += chunk;
            cur_off += chunk as u64;
        }
        Ok(written)
    }

    pub fn flush_backing(&self) -> BsdResult<()> {
        let dev_opt = match self.backing.as_ref() {
            DiskBackingKind::WholeGptEnvelope { payload_dev, .. }
            | DiskBackingKind::PartitionView { payload_dev, .. } => payload_dev.as_ref(),
        };
        if let Some(dev) = dev_opt {
            dev.flush().map_err(|_| Errno::Eio)?;
        }
        Ok(())
    }

    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        let write_u32 = |val: u32| -> BsdResult<i64> {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &val.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        };
        let write_u64 = |val: u64| -> BsdResult<i64> {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, &val.to_le_bytes())
                .map_err(Errno::from_kern_return)?;
            Ok(0)
        };

        match cmd {
            DKIOCGETBLOCKSIZE | DKIOCGETPHYSICALBLOCKSIZE => write_u32(self.block_size),
            DKIOCSETBLOCKSIZE => Ok(0),
            DKIOCGETBLOCKCOUNT => write_u64(self.block_count),
            DKIOCISFORMATTED => write_u32(1),
            DKIOCISWRITABLE => write_u32(u32::from(self.writable)),
            DKIOCISVIRTUAL => write_u32(0),
            DKIOCGETBSDUNIT => write_u32(self.unit),
            DKIOCGETFEATURES => write_u32(DK_FEATURE_BARRIER | DK_FEATURE_UNMAP),
            DKIOCGETCOMMANDPOOLSIZE => write_u32(32),
            DKIOCGETLOCATION => write_u64(0),
            DKIOCGETMAXBLOCKCOUNTREAD | DKIOCGETMAXBLOCKCOUNTWRITE => write_u64(2048),
            DKIOCGETMAXBYTECOUNTREAD | DKIOCGETMAXBYTECOUNTWRITE => write_u64(1_048_576),
            DKIOCGETMAXSEGMENTCOUNTREAD | DKIOCGETMAXSEGMENTCOUNTWRITE => write_u64(256),
            DKIOCGETMAXSEGMENTBYTECOUNTREAD | DKIOCGETMAXSEGMENTBYTECOUNTWRITE => {
                write_u64(1_048_576)
            }
            DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT => write_u64(4),
            DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT => write_u64(64),
            DKIOCSYNCHRONIZE | DKIOCSYNCHRONIZECACHE => {
                self.flush_backing()?;
                Ok(0)
            }
            DKIOCREQUESTIDLE | DKIOCUNMAP | DKIOCEJECT => Ok(0),
            _ => Err(Errno::Enotty),
        }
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
                0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00,
                0x00, unit, 0x01,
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
    let pri_hdr = encode_gpt_header_sector(
        1,
        total_lbas - 1,
        total_lbas,
        disk_guid,
        2,
        entries_crc,
    );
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
    /// Provisions `/dev/disk0*` & `/dev/disk1*` with default synthetic Data disk backing.
    pub fn provision_disk_devices(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
    ) {
        self.provision_disk_devices_with_data(disk0s2_dev, disk0s2_lbas, None, 4_194_304);
    }

    /// Provisions `/dev/disk0`, `/dev/rdisk0`, `/dev/disk0s1`, `/dev/rdisk0s1`, `/dev/disk0s2`,
    /// `/dev/rdisk0s2`, `/dev/disk1`, `/dev/rdisk1`, `/dev/disk1s1`, `/dev/rdisk1s1`, wiring
    /// `disk1s1` directly to the live SATA/NVMe APFS Data partition when present!
    pub fn provision_disk_devices_with_data(
        &self,
        disk0s2_dev: Option<Arc<dyn BlockDevice>>,
        disk0s2_lbas: u64,
        disk1s1_dev: Option<Arc<dyn BlockDevice>>,
        disk1s1_lbas: u64,
    ) {
        let part0_lbas = disk0s2_lbas.max(4_194_304);
        let (disk0_lbas, disk0_whole) = build_whole_gpt_backing(
            0,
            part0_lbas,
            GUID_APPLE_HFS_PLUS,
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
            synthetic_magic: None,
        });

        let part1_lbas: u64 = if disk1s1_dev.is_some() {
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

        let specs: [(&str, u32, u32, bool, u64, Arc<DiskBackingKind>); 5] = [
            ("disk0", 0, 0, false, disk0_lbas, disk0_whole),
            ("disk0s1", 0, 1, false, 30, disk0s1_back),
            ("disk0s2", 0, 2, false, part0_lbas, disk0s2_back),
            ("disk1", 1, 16, true, disk1_lbas, disk1_whole),
            ("disk1s1", 1, 17, true, part1_lbas, disk1s1_back),
        ];

        self.insert_disk_node_specs(&specs);
    }

    /// Stage M56 (`v10.1.0`): Provisions `/dev/disk2`, `/dev/rdisk2`, `/dev/disk2s1`, `/dev/rdisk2s1`
    /// backed by a live PCIe `virtio-blk-pci` (`1af4:1042`, Intel VT-d Domain `14`) partition slice!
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
        let specs: [(&str, u32, u32, bool, u64, Arc<DiskBackingKind>); 2] = [
            ("disk2", 2, 32, true, disk2_lbas, disk2_whole),
            ("disk2s1", 2, 33, true, part2_lbas, disk2s1_back),
        ];
        self.insert_disk_node_specs(&specs);
    }

    fn insert_disk_node_specs(&self, specs: &[(&str, u32, u32, bool, u64, Arc<DiskBackingKind>)]) {
        let mut g = self.files.lock();
        for (bsd, unit, minor, writable, blks, back) in specs {
            for is_raw in [false, true] {
                let path = if is_raw {
                    format!("/dev/r{}", bsd)
                } else {
                    format!("/dev/{}", bsd)
                };
                let dev = Arc::new(VirtualDiskDevice {
                    bsd_name: String::from(*bsd),
                    dev_path: path.clone(),
                    unit: *unit,
                    minor: *minor,
                    is_char_raw: is_raw,
                    writable: *writable,
                    block_size: GPT_SECTOR_SIZE,
                    block_count: *blks,
                    backing: Arc::clone(back),
                });
                g.insert(path, VfsEntry::DiskDevice(dev));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_iomedia_entry(
    node_name: &str,
    bsd_name: &str,
    unit: u64,
    minor: u64,
    part_id: Option<u64>,
    base_bytes: u64,
    size_bytes: u64,
    content: &str,
    whole: bool,
    leaf: bool,
    writable: bool,
    uuid: &str,
    apfs_data_role: bool,
) -> Arc<RegistryEntry> {
    let mut p = PropMap::new();
    p.insert("BSD Name", OsValue::string(bsd_name));
    p.insert("BSD Major", OsValue::u64(DISK_MAJOR_DARWIN as u64));
    p.insert("BSD Minor", OsValue::u64(minor));
    p.insert("BSD Unit", OsValue::u64(unit));
    if let Some(pid) = part_id {
        p.insert("Partition ID", OsValue::u64(pid));
    }
    p.insert("Base", OsValue::u64(base_bytes));
    p.insert("Size", OsValue::u64(size_bytes));
    p.insert("Preferred Block Size", OsValue::u64(GPT_SECTOR_SIZE as u64));
    p.insert("Content", OsValue::string(content));
    p.insert("Content Hint", OsValue::string(if whole { "" } else { content }));
    p.insert("Whole", OsValue::Bool(whole));
    p.insert("Leaf", OsValue::Bool(leaf));
    p.insert("Writable", OsValue::Bool(writable));
    p.insert("Ejectable", OsValue::Bool(false));
    p.insert("Removable", OsValue::Bool(false));
    p.insert("Open", OsValue::Bool(true));
    p.insert("UUID", OsValue::string(uuid));
    if apfs_data_role {
        p.insert("FullName", OsValue::string("Macintosh HD - Data"));
        p.insert("Role", OsValue::Array(vec![OsValue::string("Data")]));
        p.insert(
            "VolGroupUUID",
            OsValue::string("52584E55-1502-6000-8000-001122334455"),
        );
    }
    let mut icon = PropMap::new();
    icon.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    icon.insert("IOBundleResourceFile", OsValue::string("Internal.icns"));
    p.insert("IOMediaIcon", icon.into_os_value());
    p.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    RegistryEntry::new(node_name, "IOMedia", p)
}

#[allow(clippy::too_many_arguments)]
fn attach_single_disk_chain_with_bus(
    parent: &Arc<RegistryEntry>,
    dev_node_name: &str,
    product_name: &str,
    interconnect: &str,
    serial_opt: Option<&str>,
    whole_media_name: &str,
    bsd_disk: &str,
    unit: u64,
    minor_base: u64,
    writable: bool,
    part_bytes: u64,
    whole_uuid: &str,
    partitions: &[(&str, &str, u64, u64, u64, u64, &str, &str, bool)],
) {
    let mut dev_chars = PropMap::new();
    dev_chars.insert("Vendor Name", OsValue::string("QEMU"));
    dev_chars.insert("Product Name", OsValue::string(product_name));
    dev_chars.insert("Product Revision Level", OsValue::string("2.5+"));
    if let Some(sn) = serial_opt {
        dev_chars.insert("Serial Number", OsValue::string(sn));
    }
    dev_chars.insert("Physical Block Size", OsValue::u64(512));
    dev_chars.insert("Logical Block Size", OsValue::u64(512));
    dev_chars.insert("Medium Type", OsValue::string("Solid State"));

    let mut proto_chars = PropMap::new();
    proto_chars.insert("Physical Interconnect", OsValue::string(interconnect));
    proto_chars.insert("Physical Interconnect Location", OsValue::string("Internal"));

    let mut blk_dev_props = PropMap::new();
    blk_dev_props.insert("Device Characteristics", dev_chars.into_os_value());
    blk_dev_props.insert("Protocol Characteristics", proto_chars.into_os_value());
    blk_dev_props.insert("autodiskmount", OsValue::Bool(false));
    blk_dev_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let blk_dev = RegistryEntry::new(dev_node_name, "IOBlockStorageDevice", blk_dev_props);
    RegistryEntry::attach_child(parent, Arc::clone(&blk_dev));

    let mut stats = PropMap::new();
    stats.insert("Bytes (Read)", OsValue::u64(part_bytes / 16));
    stats.insert("Bytes (Write)", OsValue::u64(0));
    stats.insert("Operations (Read)", OsValue::u64(1024));
    stats.insert("Operations (Write)", OsValue::u64(0));
    let mut drv_props = PropMap::new();
    drv_props.insert("Statistics", stats.into_os_value());
    drv_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let blk_drv = RegistryEntry::new("IOBlockStorageDriver", "IOBlockStorageDriver", drv_props);
    RegistryEntry::attach_child(&blk_dev, Arc::clone(&blk_drv));

    let whole_bytes = part_bytes + ((GPT_PAYLOAD_START_LBA + GPT_FOOTER_LBAS) * 512);
    let whole_media = make_iomedia_entry(
        whole_media_name,
        bsd_disk,
        unit,
        minor_base,
        None,
        0,
        whole_bytes,
        "GUID_partition_scheme",
        true,
        false,
        writable,
        whole_uuid,
        false,
    );
    RegistryEntry::attach_child(&blk_drv, Arc::clone(&whole_media));

    let mut gpt_props = PropMap::new();
    gpt_props.insert("Content Mask", OsValue::string("GUID_partition_scheme"));
    gpt_props.insert(
        "CFBundleIdentifier",
        OsValue::string("com.apple.iokit.IOStorageFamily"),
    );
    let gpt_scheme = RegistryEntry::new(
        "AppleGUIDPartitionScheme",
        "AppleGUIDPartitionScheme",
        gpt_props,
    );
    RegistryEntry::attach_child(&whole_media, Arc::clone(&gpt_scheme));

    for &(p_node, p_bsd, p_minor, p_id, p_base, p_sz, p_content, p_uuid, apfs_data_role) in partitions {
        let pm = make_iomedia_entry(
            p_node,
            p_bsd,
            unit,
            p_minor,
            Some(p_id),
            p_base,
            p_sz,
            p_content,
            false,
            true,
            writable,
            p_uuid,
            apfs_data_role,
        );
        RegistryEntry::attach_child(&gpt_scheme, pm);
    }
}

pub fn register_iostorage_hierarchy(registry: &Arc<IoRegistry>, disk0s2_bytes: u64) {
    register_iostorage_hierarchy_with_data(registry, disk0s2_bytes, 2_147_483_648);
}

pub fn register_iostorage_hierarchy_with_data(
    registry: &Arc<IoRegistry>,
    disk0s2_bytes: u64,
    disk1s1_bytes: u64,
) {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("Q35AhciController"));
    let parent = registry
        .find_matching_services(&mm.into_os_value())
        .next()
        .unwrap_or_else(|| Arc::clone(registry.root()));

    let p0_bytes = disk0s2_bytes.max(2_147_483_648);
    let p1_bytes = disk1s1_bytes.max(524_288);
    attach_single_disk_chain_with_bus(
        &parent,
        "IOAHCIBlockStorageDevice@3",
        "QEMU HARDDISK",
        "SATA",
        None,
        "QEMU HARDDISK Media",
        "disk0",
        0,
        0,
        false,
        p0_bytes,
        "52584E55-D150-4000-8000-000000000000",
        &[
            (
                "EFI System Partition@1",
                "disk0s1",
                1,
                1,
                34 * 512,
                30 * 512,
                UUID_STR_EFI,
                "52584E55-D150-4000-8000-000000000001",
                false,
            ),
            (
                "macOS Base System@2",
                "disk0s2",
                2,
                2,
                GPT_PAYLOAD_START_LBA * 512,
                p0_bytes,
                UUID_STR_HFS_PLUS,
                "52584E55-D150-4000-8000-000000000002",
                false,
            ),
        ],
    );

    attach_single_disk_chain_with_bus(
        &parent,
        "IOAHCIBlockStorageDevice@1",
        "QEMU DATA SSD",
        "SATA",
        None,
        "QEMU DATA SSD Media",
        "disk1",
        1,
        16,
        true,
        p1_bytes,
        "52584E55-D150-4000-8000-000000000100",
        &[(
            "Macintosh HD - Data@1",
            "disk1s1",
            17,
            1,
            GPT_PAYLOAD_START_LBA * 512,
            p1_bytes,
            UUID_STR_APFS,
            "52584E55-D150-4000-8000-000000000102",
            true,
        )],
    );
}

/// Stage M56 (`v10.1.0`): Attaches the `IOStorageFamily` `disk2` (`disk2s1`) `IORegistry` hierarchy
/// under `AppleVirtIOBlockStorage` (`PCI-Express` interconnect, hardware `Serial Number`).
pub fn register_virtio_blk_iostorage_hierarchy(
    registry: &Arc<IoRegistry>,
    disk2s1_bytes: u64,
    serial_id: &str,
) {
    let mut mm = PropMap::new();
    mm.insert("IOProviderClass", OsValue::sym("AppleVirtIOBlockStorage"));
    let parent = registry
        .find_matching_services(&mm.into_os_value())
        .next()
        .unwrap_or_else(|| Arc::clone(registry.root()));

    let p2_bytes = disk2s1_bytes.max(32_768);
    attach_single_disk_chain_with_bus(
        &parent,
        "VirtIOBlockStorageDevice@0",
        "QEMU VIRTIO-BLK SSD",
        "PCI-Express",
        Some(serial_id),
        "QEMU VIRTIO-BLK SSD Media",
        "disk2",
        2,
        32,
        true,
        p2_bytes,
        "52584E55-D150-4000-8000-000000000200",
        &[(
            "VirtIO Block Data@1",
            "disk2s1",
            33,
            1,
            GPT_PAYLOAD_START_LBA * 512,
            p2_bytes,
            UUID_STR_MSFT_BASIC_DATA,
            "52584E55-D150-4000-8000-000000000202",
            false,
        )],
    );
}
