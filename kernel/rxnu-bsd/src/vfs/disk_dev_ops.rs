//! `VirtualDiskDevice` Sector/Byte Stream I/O (`read_bytes_at`, `write_bytes_at`, `flush_backing`)
//! and Darwin `DKIOC*` (`DKIOCGET*`, `DKIOCSYNCHRONIZE*`, `DKIOCUNMAP`, `DKIOCEJECT`) `ioctl` Dispatch.

use super::{DiskBackingKind, VirtualDiskDevice};
use crate::errno::{BsdResult, Errno};
use crate::proc::BsdProcess;
use crate::vfs::disk_consts::*;
use alloc::{format, sync::Arc};
use rxnu_storage::BlockDevice;

impl VirtualDiskDevice {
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
                    let avail =
                        (payload_lbas - sub_lba).min(dev.total_sectors().saturating_sub(sub_lba));
                    (avail > 0).then_some((dev, sub_lba, avail))
                } else {
                    None
                }
            }
            DiskBackingKind::PartitionView {
                block_count,
                payload_dev: Some(dev),
                ..
            } => {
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
        if !self.writable {
            return Ok(());
        }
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
            DiskBackingKind::PartitionView {
                payload_dev: Some(_),
                ..
            }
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
            proc.task
                .vm
                .lock()
                .write_user_bytes(arg_uptr, bytes)
                .map_err(Errno::from_kern_return)?;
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
                let mut req = vm
                    .read_user_bytes(arg_uptr, 16)
                    .map_err(Errno::from_kern_return)?;
                let caps_ptr = u64::from_le_bytes(req[0..8].try_into().unwrap());
                let caps_cnt = u32::from_le_bytes(req[8..12].try_into().unwrap());
                if caps_ptr != 0 && caps_cnt >= 1 {
                    let mut cap_ent = [0u8; 16];
                    cap_ent[0..8].copy_from_slice(&self.block_count.to_le_bytes());
                    cap_ent[8..12].copy_from_slice(&self.block_size.to_le_bytes());
                    vm.write_user_bytes(caps_ptr, &cap_ent)
                        .map_err(Errno::from_kern_return)?;
                }
                req[8..12].copy_from_slice(&1u32.to_le_bytes());
                vm.write_user_bytes(arg_uptr, &req)
                    .map_err(Errno::from_kern_return)?;
                Ok(0)
            }
            DKIOCGETFIRMWAREPATH => {
                let fw = format!(
                    "IODeviceTree:/PCI0@0/SATA@1F,2/PRT{}@0/PMP@0/@0:{}",
                    self.unit,
                    self.minor & 0xF
                );
                let mut out = [0u8; 128];
                let n = fw.len().min(127);
                out[..n].copy_from_slice(&fw.as_bytes()[..n]);
                write_bytes(&out)
            }
            DKIOCGETMAXBLOCKCOUNTREAD | DKIOCGETMAXBLOCKCOUNTWRITE => write_u64(2048),
            DKIOCGETMAXBYTECOUNTREAD | DKIOCGETMAXBYTECOUNTWRITE => write_u64(1_048_576),
            DKIOCGETMAXSEGMENTCOUNTREAD | DKIOCGETMAXSEGMENTCOUNTWRITE => write_u64(256),
            DKIOCGETMAXSEGMENTBYTECOUNTREAD | DKIOCGETMAXSEGMENTBYTECOUNTWRITE => {
                write_u64(1_048_576)
            }
            DKIOCGETMINSEGMENTALIGNMENTBYTECOUNT => write_u64(4),
            DKIOCGETMAXSEGMENTADDRESSABLEBITCOUNT => write_u64(64),
            DKIOCSYNCHRONIZE | DKIOCSYNCHRONIZE_LP64 | DKIOCSYNCHRONIZECACHE => {
                self.flush_backing()?;
                Ok(0)
            }
            DKIOCUNMAP => self.handle_unmap_ioctl(proc, arg_uptr),
            DKIOCEJECT => {
                if crate::vfs::diskimages2_bridge::try_eject_diskimages2_unit(
                    &proc.vfs,
                    None,
                    self.unit,
                )? {
                    return Ok(0);
                }
                if proc.vfs.is_dynamic_ramdisk_unit(self.unit) {
                    crate::vfs::hdix_ramdisk::eject_dynamic_ramdisk_in_vfs(&proc.vfs, self.unit)?;
                }
                Ok(0)
            }
            DKIOCREQUESTIDLE | DKIOCQUIESCE_NOOP => Ok(0),
            _ => Err(Errno::Enotty),
        }
    }
}
