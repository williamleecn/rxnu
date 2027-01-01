#![forbid(unsafe_code)]

//! `VirtioBlkDevice` Serial-ID Query, Bounce-Page Batch Transfer, `rxnu_storage::BlockDevice`,
//! and `AppleVirtIOBlockStorage` `ServiceInstance` (extracted from `lib.rs`).

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use rio_kit::ServiceInstance;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, StorageError};

use crate::consts::*;
use crate::{parse_virtio_blk_serial_id, plan_sector_chunks, VirtioBlkDevice};

impl VirtioBlkDevice {
    /// Queries the 20-byte VirtIO Block hardware serial string via `VIRTIO_BLK_T_GET_ID` (`type = 8`).
    pub fn query_device_serial_id(&self) -> Result<String, StorageError> {
        let mut hw = self.hw.write();
        for i in 0..VIRTIO_BLK_ID_BYTES {
            hw.ctrl_io
                .write_u8(VIRTIO_BLK_CTRL_ID_OFF + i, 0)
                .map_err(|_| StorageError::IoError)?;
        }
        let id_addr = hw.ctrl_dev_addr + (VIRTIO_BLK_CTRL_ID_OFF as u64);
        let seg = [(id_addr, VIRTIO_BLK_ID_BYTES as u32, true)];
        Self::submit_locked_chain(&mut hw, VIRTIO_BLK_T_GET_ID, 0, &seg)?;

        let mut raw = [0u8; VIRTIO_BLK_ID_BYTES];
        for (i, slot) in raw.iter_mut().enumerate() {
            *slot = hw
                .ctrl_io
                .read_u8(VIRTIO_BLK_CTRL_ID_OFF + i)
                .map_err(|_| StorageError::IoError)?;
        }
        drop(hw);
        let parsed = parse_virtio_blk_serial_id(&raw);
        if !parsed.is_empty() {
            *self.serial_id.write() = parsed.clone();
        }
        Ok(parsed)
    }

    fn transfer_batch_locked(
        &self,
        lba: u64,
        buf: &mut [u8],
        is_write: bool,
    ) -> Result<(), StorageError> {
        let mut hw = self.hw.write();
        let page_cnt = (buf.len() + VIRTIO_BLK_PAGE_BYTES - 1) / VIRTIO_BLK_PAGE_BYTES;
        if page_cnt > hw.bounce_pages.len() {
            return Err(StorageError::InvalidArgument);
        }
        let mut segs: Vec<(u64, u32, bool)> = Vec::with_capacity(page_cnt);
        let mut rem = buf.len();
        let mut off = 0usize;
        for pidx in 0..page_cnt {
            let take = rem.min(VIRTIO_BLK_PAGE_BYTES);
            if is_write {
                for i in 0..take {
                    hw.bounce_pages[pidx]
                        .io
                        .write_u8(i, buf[off + i])
                        .map_err(|_| StorageError::IoError)?;
                }
            }
            segs.push((hw.bounce_pages[pidx].dev_addr, take as u32, !is_write));
            off += take;
            rem -= take;
        }

        let req_type = if is_write {
            VIRTIO_BLK_T_OUT
        } else {
            VIRTIO_BLK_T_IN
        };
        Self::submit_locked_chain(&mut hw, req_type, lba, &segs)?;

        if !is_write {
            let mut r_rem = buf.len();
            let mut r_off = 0usize;
            for pidx in 0..page_cnt {
                let take = r_rem.min(VIRTIO_BLK_PAGE_BYTES);
                for i in 0..take {
                    buf[r_off + i] = hw.bounce_pages[pidx]
                        .io
                        .read_u8(i)
                        .map_err(|_| StorageError::IoError)?;
                }
                r_off += take;
                r_rem -= take;
            }
        }
        Ok(())
    }
}

impl BlockDevice for VirtioBlkDevice {
    #[inline]
    fn total_sectors(&self) -> u64 {
        self.capacity_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let max_pages = VIRTIO_BLK_BOUNCE_PAGES.min(self.max_seg_count.max(1) as usize);
        let max_secs = (max_pages * VIRTIO_BLK_PAGE_BYTES) / VIRTIO_BLK_SECTOR_BYTES;
        let plan = plan_sector_chunks(lba, self.capacity_sectors, dst.len(), max_secs)?;
        let mut byte_off = 0usize;
        for (chunk_lba, chunk_bytes) in plan {
            self.transfer_batch_locked(
                chunk_lba,
                &mut dst[byte_off..byte_off + chunk_bytes],
                false,
            )?;
            let secs = (chunk_bytes / VIRTIO_BLK_SECTOR_BYTES) as u64;
            self.read_ops.fetch_add(1, Ordering::Relaxed);
            self.sectors_read.fetch_add(secs, Ordering::Relaxed);
            byte_off += chunk_bytes;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if self.read_only {
            return Err(StorageError::ReadOnly);
        }
        let max_pages = VIRTIO_BLK_BOUNCE_PAGES.min(self.max_seg_count.max(1) as usize);
        let max_secs = (max_pages * VIRTIO_BLK_PAGE_BYTES) / VIRTIO_BLK_SECTOR_BYTES;
        let plan = plan_sector_chunks(lba, self.capacity_sectors, src.len(), max_secs)?;
        let mut scratch = Vec::new();
        let mut byte_off = 0usize;
        for (chunk_lba, chunk_bytes) in plan {
            scratch.clear();
            scratch.extend_from_slice(&src[byte_off..byte_off + chunk_bytes]);
            self.transfer_batch_locked(chunk_lba, &mut scratch, true)?;
            let secs = (chunk_bytes / VIRTIO_BLK_SECTOR_BYTES) as u64;
            self.write_ops.fetch_add(1, Ordering::Relaxed);
            self.sectors_written.fetch_add(secs, Ordering::Relaxed);
            byte_off += chunk_bytes;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), StorageError> {
        if !self.flush_supported || self.read_only {
            return Ok(());
        }
        let mut hw = self.hw.write();
        Self::submit_locked_chain(&mut hw, VIRTIO_BLK_T_FLUSH, 0, &[])?;
        self.flush_ops.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl ServiceInstance for VirtioBlkDevice {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOBlockStorage"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let tel = self.telemetry();
        out.insert("Transport", OsValue::string("PCIe-VirtIO-Blk"));
        out.insert("VtdIovaActive", OsValue::Bool(tel.vtd_iova_active));
        out.insert("VtdDomainId", OsValue::u64(tel.vtd_domain_id as u64));
        out.insert("VtdIovaBase", OsValue::u64(tel.vtd_iova_base));
        out.insert("CapacitySectors", OsValue::u64(tel.capacity_sectors));
        out.insert(
            "CapacityBytes",
            OsValue::u64(tel.capacity_sectors * (VIRTIO_BLK_SECTOR_BYTES as u64)),
        );
        out.insert(
            "LogicalBlockSize",
            OsValue::u64(tel.logical_block_size as u64),
        );
        out.insert("FlushSupported", OsValue::Bool(tel.flush_supported));
        out.insert("ReadOnly", OsValue::Bool(tel.read_only));
        out.insert("SerialNumber", OsValue::string(&tel.serial_id));
        out.insert("ReadOperations", OsValue::u64(tel.read_ops));
        out.insert("WriteOperations", OsValue::u64(tel.write_ops));
        out.insert("FlushOperations", OsValue::u64(tel.flush_ops));
        out.insert("SectorsRead", OsValue::u64(tel.sectors_read));
        out.insert("SectorsWritten", OsValue::u64(tel.sectors_written));
    }
}
