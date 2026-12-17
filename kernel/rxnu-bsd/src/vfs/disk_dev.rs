#![forbid(unsafe_code)]

//! Stage M43 (`v7.3.0`), Stage M48 (`v8.3.0`), Stage M56 (`v10.1.0`), Phase LIII (`M261`, `v52.0.0`) &
//! Phase LVII (`M282a`, `v56.0.0`) — `/dev/[r]disk*` Storage Nodes (`disk0*`, `disk1*`, `disk2*`,
//! Data APFS `disk3*`, Boot APFS `disk4*`, Dynamic `hdik` RAMDisks `disk5+`) with On-the-Fly IEEE
//! CRC-32 Protective MBR + Primary/Backup GPT Envelope, Live SATA/RAM `PartitionView` Backing,
//! VirtIO-Blk (`disk2`), and `DKIOC*` (`DKIOCEJECT`, `DKIOCUNMAP`) `ioctl` Support.

use super::disk_consts::*;
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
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
            crc = if (crc & 1) != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 };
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
        if self.is_char_raw { S_IFCHR_MODE | perm } else { S_IFBLK_MODE | perm }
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
                    let avail = (payload_lbas - sub_lba).min(dev.total_sectors().saturating_sub(sub_lba));
                    (avail > 0).then_some((dev, sub_lba, avail))
                } else {
                    None
                }
            }
            DiskBackingKind::PartitionView { block_count, payload_dev: Some(dev), .. } => {
                let sector_cap = (*block_count).max(self.total_bytes() / 512);
                let limit = sector_cap.min(dev.total_sectors());
                (lba < limit).then_some((dev, lba, limit - lba))
            }
            _ => None,
        }
    }

    fn read_single_sector(&self, lba: u64, out512: &mut [u8; 512]) -> BsdResult<()> {
        if lba >= self.total_bytes() / 512 {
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
            DiskBackingKind::PartitionView { payload_dev, synthetic_magic, .. } => {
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
            dev.write_sectors(sub_lba, src512).map_err(|_| Errno::Eio)?;
        }
        Ok(())
    }

    pub fn read_bytes_at(&self, byte_offset: u64, dst: &mut [u8]) -> BsdResult<usize> {
        let cap = self.total_bytes();
        if byte_offset >= cap || dst.is_empty() {
            return Ok(0);
        }
        let max_take = ((cap - byte_offset) as usize).min(dst.len());
        let (mut copied, mut cur_off) = (0usize, byte_offset);
        let mut sec_buf = [0u8; 512];
        while copied < max_take {
            let (lba, in_sec, rem) = (cur_off / 512, (cur_off % 512) as usize, max_take - copied);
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
        let (mut written, mut cur_off) = (0usize, byte_offset);
        let mut sec_buf = [0u8; 512];
        while written < max_take {
            let (lba, in_sec, rem) = (cur_off / 512, (cur_off % 512) as usize, max_take - written);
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

    fn handle_unmap_ioctl(&self, proc: &BsdProcess, arg_uptr: u64) -> BsdResult<i64> {
        if !self.writable {
            return Err(Errno::Erofs);
        }
        if arg_uptr == 0 {
            return Ok(0);
        }
        if !matches!(
            self.backing.as_ref(),
            DiskBackingKind::PartitionView { payload_dev: Some(_), .. }
        ) {
            return Ok(0);
        }
        let (extents_va, extents_cnt) = {
            let mut vm = proc.task.vm.lock();
            let hdr = vm
                .read_user_bytes(arg_uptr, 16)
                .map_err(Errno::from_kern_return)?;
            let ptr = u64::from_le_bytes(hdr[0..8].try_into().unwrap());
            let cnt = u32::from_le_bytes(hdr[8..12].try_into().unwrap());
            (ptr, cnt)
        };
        if extents_cnt > 65_536 {
            return Err(Errno::Einval);
        }
        if extents_va == 0 || extents_cnt == 0 {
            return Ok(0);
        }
        let capped_cnt = (extents_cnt as usize).min(4096);
        let raw_extents = proc
            .task
            .vm
            .lock()
            .read_user_bytes(extents_va, capped_cnt * 16)
            .map_err(Errno::from_kern_return)?;
        let cap = self.total_bytes();
        let zeros = [0u8; 4096];
        for i in 0..capped_cnt {
            let base = i * 16;
            let off = u64::from_le_bytes(raw_extents[base..base + 8].try_into().unwrap());
            let len = u64::from_le_bytes(raw_extents[base + 8..base + 16].try_into().unwrap());
            if off >= cap || len == 0 {
                continue;
            }
            let mut rem = len.min(cap - off);
            let mut cur = off;
            while rem > 0 {
                let step = (rem as usize).min(zeros.len());
                let _ = self.write_bytes_at(cur, &zeros[..step])?;
                cur += step as u64;
                rem -= step as u64;
            }
        }
        Ok(0)
    }

    pub fn handle_ioctl(&self, proc: &BsdProcess, cmd: u64, arg_uptr: u64) -> BsdResult<i64> {
        let write_bytes = |bytes: &[u8]| -> BsdResult<i64> {
            if arg_uptr == 0 {
                return Err(Errno::Efault);
            }
            proc.task.vm.lock().write_user_bytes(arg_uptr, bytes).map_err(Errno::from_kern_return)?;
            Ok(0)
        };
        let write_u32 = |val: u32| write_bytes(&val.to_le_bytes());
        let write_u64 = |val: u64| write_bytes(&val.to_le_bytes());

        match cmd {
            DKIOCGETBLOCKSIZE | DKIOCGETPHYSICALBLOCKSIZE => write_u32(self.block_size),
            DKIOCSETBLOCKSIZE => Ok(0),
            DKIOCGETBLOCKCOUNT => write_u64(self.block_count),
            DKIOCGETBASE => write_u64(self.base_bytes),
            DKIOCISFORMATTED | DKIOCISSOLIDSTATE => write_u32(1),
            DKIOCISWRITABLE => write_u32(u32::from(self.writable)),
            DKIOCISVIRTUAL => write_u32(u32::from(self.is_virtual)),
            DKIOCGETBSDUNIT => write_u32(self.unit),
            DKIOCGETFEATURES => write_u32(DK_FEATURE_BARRIER | DK_FEATURE_UNMAP),
            DKIOCGETCOMMANDPOOLSIZE => write_u32(32),
            DKIOCGETENCRYPTIONTYPE | DKIOCISLOWPOWERMODE => write_u32(0),
            DKIOCGETIOMINSATURATIONBYTECOUNT => write_u32(4096),
            DKIOCGETLOCATION | DKIOCGETTHROTTLEMASK => write_u64(0),
            DKIOCGETFORMATCAPACITIES => {
                if arg_uptr == 0 {
                    return Err(Errno::Efault);
                }
                let mut vm = proc.task.vm.lock();
                let mut req = vm.read_user_bytes(arg_uptr, 16).map_err(Errno::from_kern_return)?;
                let caps_ptr = u64::from_le_bytes(req[0..8].try_into().unwrap());
                let caps_cnt = u32::from_le_bytes(req[8..12].try_into().unwrap());
                if caps_ptr != 0 && caps_cnt >= 1 {
                    let mut cap_ent = [0u8; 16];
                    cap_ent[0..8].copy_from_slice(&self.block_count.to_le_bytes());
                    cap_ent[8..12].copy_from_slice(&self.block_size.to_le_bytes());
                    vm.write_user_bytes(caps_ptr, &cap_ent).map_err(Errno::from_kern_return)?;
                }
                req[8..12].copy_from_slice(&1u32.to_le_bytes());
                vm.write_user_bytes(arg_uptr, &req).map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            DKIOCGETFIRMWAREPATH => {
                let fw = format!("IODeviceTree:/PCI0@0/SATA@1F,2/PRT{}@0/PMP@0/@0:{}", self.unit, self.minor & 0xF);
                let mut out = [0u8; 128];
                let n = fw.len().min(127);
                out[..n].copy_from_slice(&fw.as_bytes()[..n]);
                write_bytes(&out)
            }
            DKIOCGETMAXBLOCKCOUNTREAD | DKIOCGETMAXBLOCKCOUNTWRITE => write_u64(2048),
            DKIOCGETMAXBYTECOUNTREAD | DKIOCGETMAXBYTECOUNTWRITE => write_u64(1_048_576),
            DKIOCGETMAXSEGMENTCOUNTREAD | DKIOCGETMAXSEGMENTCOUNTWRITE => write_u64(256),
            DKIOCGETMAXSEGMENTBYTECOUNTREAD | DKIOCGETMAXSEGMENTBYTECOUNTWRITE => write_u64(1_048_576),
            DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT => write_u64(4),
            DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT => write_u64(64),
            DKIOCSYNCHRONIZE | DKIOCSYNCHRONIZE_LP64 | DKIOCSYNCHRONIZECACHE => {
                self.flush_backing()?;
                Ok(0)
            }
            DKIOCUNMAP => self.handle_unmap_ioctl(proc, arg_uptr),
            DKIOCEJECT => {
                if proc.vfs.is_dynamic_ramdisk_unit(self.unit) {
                    super::hdix_ramdisk::eject_dynamic_ramdisk_in_vfs(&proc.vfs, self.unit)?;
                }
                Ok(0)
            }
            DKIOCREQUESTIDLE | DKIOCQUIESCE_NOOP => Ok(0),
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
    let disk_guid = [0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, unit, 0x00];
    let mut specs = Vec::new();
    if include_efi_s1 {
        specs.push(GptPartSpec {
            type_guid: GUID_EFI_SYSTEM_PARTITION,
            unique_guid: [0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, unit, 0x01],
            first_lba: 34,
            last_lba: 63,
            label: "EFI System Partition",
        });
    }
    specs.push(GptPartSpec {
        type_guid: part_type_guid,
        unique_guid: [0x52, 0x58, 0x4E, 0x55, 0xD1, 0x50, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, unit, 0x02],
        first_lba: GPT_PAYLOAD_START_LBA,
        last_lba: GPT_PAYLOAD_START_LBA + part_lbas - 1,
        label: part_label,
    });
    let entry_table = encode_gpt_entry_array(&specs);
    let entries_crc = ieee_crc32(&entry_table);
    let mbr = encode_protective_mbr(total_lbas);
    let pri_hdr = encode_gpt_header_sector(1, total_lbas - 1, total_lbas, disk_guid, 2, entries_crc);
    let sec_hdr = encode_gpt_header_sector(total_lbas - 1, 1, total_lbas, disk_guid, total_lbas - 33, entries_crc);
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
    pub fn provision_disk_devices(&self, disk0s2_dev: Option<Arc<dyn BlockDevice>>, disk0s2_lbas: u64) {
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
        let part0_type_guid = if is_apfs_root { GUID_APPLE_APFS } else { GUID_APPLE_HFS_PLUS };
        let (disk0_lbas, disk0_whole) = build_whole_gpt_backing(
            0, part0_lbas, part0_type_guid, "macOS Base System", disk0s2_dev.clone(), true,
        );
        let disk0s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: 30, payload_dev: None, synthetic_magic: None,
        });
        let disk0s2_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part0_lbas,
            payload_dev: disk0s2_dev,
            synthetic_magic: if is_apfs_root { Some(*b"NXSB") } else { None },
        });

        let part1_lbas = if disk1s1_dev.is_some() { disk1s1_lbas.max(1024) } else { disk1s1_lbas.max(4_194_304) };
        let (disk1_lbas, disk1_whole) = build_whole_gpt_backing(
            1, part1_lbas, GUID_APPLE_APFS, "Macintosh HD - Data", disk1s1_dev.clone(), false,
        );
        let disk1s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part1_lbas, payload_dev: disk1s1_dev, synthetic_magic: Some(*b"NXSB"),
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
    pub fn provision_virtio_blk_disk2_devices(&self, disk2s1_dev: Arc<dyn BlockDevice>, disk2s1_lbas: u64) {
        let part2_lbas = disk2s1_lbas.max(64);
        let (disk2_lbas, disk2_whole) = build_whole_gpt_backing(
            2, part2_lbas, GUID_MSFT_BASIC_DATA, "VirtIO Block Data", Some(Arc::clone(&disk2s1_dev)), false,
        );
        let disk2s1_back = Arc::new(DiskBackingKind::PartitionView {
            block_count: part2_lbas, payload_dev: Some(disk2s1_dev), synthetic_magic: None,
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
                let path = if is_raw { format!("/dev/r{}", sp.bsd) } else { format!("/dev/{}", sp.bsd) };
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
