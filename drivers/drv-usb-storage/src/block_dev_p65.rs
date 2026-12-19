#![forbid(unsafe_code)]

use super::*;

impl<T: UsbBulkTransport + 'static> BlockDevice for UsbMassStorageDevice<T> {
    fn total_sectors(&self) -> u64 {
        self.total_sectors
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        if dst.is_empty() || (dst.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let total_secs = (dst.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(total_secs) > self.total_sectors {
            return Err(StorageError::OutOfBounds);
        }

        let mut off = 0usize;
        while off < dst.len() {
            let chunk = (dst.len() - off).min(USB_BOT_MAX_IO_BYTES);
            let cur_lba = lba + ((off / SECTOR_SIZE) as u64);
            if cur_lba > (u32::MAX as u64) {
                return Err(StorageError::OutOfBounds);
            }
            let lba32 = (cur_lba as u32).to_be_bytes();
            let blks16 = ((chunk / SECTOR_SIZE) as u16).to_be_bytes();
            let cdb = [
                SCSI_OPC_READ_10,
                0,
                lba32[0],
                lba32[1],
                lba32[2],
                lba32[3],
                0,
                blks16[0],
                blks16[1],
                0,
            ];
            let got = self.exec_bot_data_in(&cdb, &mut dst[off..off + chunk])?;
            if got != chunk {
                return Err(StorageError::IoError);
            }
            self.io_reads.fetch_add(1, Ordering::Relaxed);
            off += chunk;
        }
        Ok(())
    }

    fn write_sectors(&self, lba: u64, src: &[u8]) -> Result<(), StorageError> {
        if src.is_empty() || (src.len() % SECTOR_SIZE) != 0 {
            return Err(StorageError::UnalignedBuffer);
        }
        let total_secs = (src.len() / SECTOR_SIZE) as u64;
        if lba.saturating_add(total_secs) > self.total_sectors {
            return Err(StorageError::OutOfBounds);
        }

        let mut off = 0usize;
        while off < src.len() {
            let chunk = (src.len() - off).min(USB_BOT_MAX_IO_BYTES);
            let cur_lba = lba + ((off / SECTOR_SIZE) as u64);
            if cur_lba > (u32::MAX as u64) {
                return Err(StorageError::OutOfBounds);
            }
            let lba32 = (cur_lba as u32).to_be_bytes();
            let blks16 = ((chunk / SECTOR_SIZE) as u16).to_be_bytes();
            let cdb = [
                SCSI_OPC_WRITE_10,
                0,
                lba32[0],
                lba32[1],
                lba32[2],
                lba32[3],
                0,
                blks16[0],
                blks16[1],
                0,
            ];
            self.exec_bot_data_out(&cdb, &src[off..off + chunk])?;
            self.io_writes.fetch_add(1, Ordering::Relaxed);
            off += chunk;
        }
        Ok(())
    }

    fn flush(&self) -> Result<(), StorageError> {
        let cdb = [SCSI_OPC_SYNCHRONIZE_CACHE_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // Some virtualized/USB flash controllers reject SYNCHRONIZE CACHE(10) with Illegal Request; clear sense gracefully.
        if self.exec_bot_no_data(&cdb).is_err() {
            let _ = self.request_sense();
        }
        self.io_flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl<T: UsbBulkTransport + 'static> ServiceInstance for UsbMassStorageDevice<T> {
    fn class_name(&self) -> &'static str {
        "IOUSBMassStorageDriverNub"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("USBSlotID", OsValue::u32(self.slot_id as u32));
        out.insert("Vendor Identification", OsValue::string(&self.vendor));
        out.insert("Product Identification", OsValue::string(&self.product));
        out.insert("Product Revision Level", OsValue::string(&self.revision));
        out.insert("TotalSectors", OsValue::u64(self.total_sectors));
        out.insert("BlockSize", OsValue::u32(self.block_size));
    }
}
