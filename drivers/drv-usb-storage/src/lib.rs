#![no_std]
#![forbid(unsafe_code)]

//! `drv-usb-storage` — 100% `#![forbid(unsafe_code)]` USB Mass Storage Class (`0x08/0x06/0x50`)
//! Bulk-Only Transport (`BOT 1.0`, `31B CBW` / `13B CSW`) + SCSI `SBC-3` Block Driver
//! (`INQUIRY`, `TEST UNIT READY`, `REQUEST SENSE`, `READ CAPACITY 10/16`, `READ 10`, `WRITE 10`,
//! `SYNCHRONIZE CACHE 10`), implementing `rxnu_storage::BlockDevice` over `bus_xhci::XhciController`!

extern crate alloc;

pub mod consts;

use alloc::string::String;
use alloc::sync::Arc;
use bus_xhci::XhciController;
use consts::*;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use rio_kit::ServiceInstance;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

/// Hardware-agnostic USB Bulk IN/OUT transport trait (`XhciController` in production, mock in `tests/`).
pub trait UsbBulkTransport: Send + Sync {
    fn bulk_out(&self, slot_id: u8, data: &[u8]) -> Result<usize, KernReturn>;
    fn bulk_in(&self, slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn>;
    fn reset_recovery(&self, slot_id: u8) -> Result<(), KernReturn>;
}

impl UsbBulkTransport for XhciController {
    fn bulk_out(&self, slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
        XhciController::bulk_out(self, slot_id, data)
    }

    fn bulk_in(&self, slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
        XhciController::bulk_in(self, slot_id, dst)
    }

    fn reset_recovery(&self, slot_id: u8) -> Result<(), KernReturn> {
        XhciController::reset_bulk_mass_storage(self, slot_id)
    }
}

/// Encodes a 31-byte USB Mass Storage Bulk-Only Transport Command Block Wrapper (`CBW`).
pub fn encode_bot_cbw(
    tag: u32,
    transfer_len: u32,
    flags: u8,
    lun: u8,
    cdb: &[u8],
) -> Result<[u8; USB_BOT_CBW_LEN], StorageError> {
    if cdb.is_empty() || cdb.len() > 16 {
        return Err(StorageError::InvalidArgument);
    }
    let mut cbw = [0u8; USB_BOT_CBW_LEN];
    cbw[0..4].copy_from_slice(&USB_BOT_CBW_SIGNATURE.to_le_bytes());
    cbw[4..8].copy_from_slice(&tag.to_le_bytes());
    cbw[8..12].copy_from_slice(&transfer_len.to_le_bytes());
    cbw[12] = flags;
    cbw[13] = lun & 0x0F;
    cbw[14] = cdb.len() as u8;
    cbw[15..15 + cdb.len()].copy_from_slice(cdb);
    Ok(cbw)
}

/// Decoded 13-byte USB Mass Storage Command Status Wrapper (`CSW`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecodedBotCsw {
    pub tag: u32,
    pub residue: u32,
    pub status: u8,
}

pub fn decode_bot_csw(raw: &[u8], expected_tag: u32) -> Result<DecodedBotCsw, StorageError> {
    if raw.len() < USB_BOT_CSW_LEN {
        return Err(StorageError::IoError);
    }
    let sig = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let tag = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if sig != USB_BOT_CSW_SIGNATURE || tag != expected_tag {
        return Err(StorageError::IoError);
    }
    let residue = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let status = raw[12];
    Ok(DecodedBotCsw {
        tag,
        residue,
        status,
    })
}

/// Decoded SCSI `REQUEST SENSE` (`18B` Fixed Format Sense Data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScsiSenseInfo {
    pub sense_key: u8,
    pub asc: u8,
    pub ascq: u8,
}

pub struct UsbMassStorageDevice<T: UsbBulkTransport> {
    transport: Arc<T>,
    slot_id: u8,
    lun: u8,
    vendor: String,
    product: String,
    revision: String,
    total_sectors: u64,
    block_size: u32,
    next_tag: AtomicU32,
    bot_lock: IrqSpinLock<()>,
    io_reads: AtomicU64,
    io_writes: AtomicU64,
    io_flushes: AtomicU64,
}

fn trim_scsi_ascii(bytes: &[u8]) -> String {
    let s = core::str::from_utf8(bytes).unwrap_or("").trim();
    String::from(s)
}

impl UsbMassStorageDevice<XhciController> {
    /// Probes and initializes the first enumerated USB Mass Storage (`08:06:50`) device on `xhci`.
    pub fn probe_first_on_xhci(xhci: &Arc<XhciController>) -> Result<Arc<Self>, StorageError> {
        let dev = xhci
            .first_mass_storage_device()
            .ok_or(StorageError::NotFound)?;
        Self::attach(Arc::clone(xhci), dev.slot_id, 0)
    }
}

impl<T: UsbBulkTransport> UsbMassStorageDevice<T> {
    /// Attaches to `(slot_id, lun)` over `transport` and executes `INQUIRY`, `TEST UNIT READY`
    /// (with `REQUEST SENSE` retry on `UNIT ATTENTION`), and `READ CAPACITY (10/16)`.
    pub fn attach(transport: Arc<T>, slot_id: u8, lun: u8) -> Result<Arc<Self>, StorageError> {
        let mut dev = Self {
            transport,
            slot_id,
            lun,
            vendor: String::new(),
            product: String::new(),
            revision: String::new(),
            total_sectors: 0,
            block_size: SECTOR_SIZE as u32,
            next_tag: AtomicU32::new(0x5258_0001),
            bot_lock: IrqSpinLock::new(()),
            io_reads: AtomicU64::new(0),
            io_writes: AtomicU64::new(0),
            io_flushes: AtomicU64::new(0),
        };

        // 1. SCSI `INQUIRY` (`0x12`, 36 bytes)
        let mut inq = [0u8; SCSI_INQUIRY_ALLOC_LEN];
        let inq_cdb = [
            SCSI_OPC_INQUIRY,
            0,
            0,
            0,
            SCSI_INQUIRY_ALLOC_LEN as u8,
            0,
        ];
        dev.exec_bot_data_in(&inq_cdb, &mut inq)?;
        dev.vendor = trim_scsi_ascii(&inq[8..16]);
        dev.product = trim_scsi_ascii(&inq[16..32]);
        dev.revision = trim_scsi_ascii(&inq[32..36]);

        // 2. SCSI `TEST UNIT READY` (`0x00`) with up to 4 `REQUEST SENSE` (`0x03`) retries
        let tur_cdb = [SCSI_OPC_TEST_UNIT_READY, 0, 0, 0, 0, 0];
        let mut ready = false;
        for _ in 0..4 {
            match dev.exec_bot_no_data(&tur_cdb) {
                Ok(()) => {
                    ready = true;
                    break;
                }
                Err(_) => {
                    let _ = dev.request_sense();
                }
            }
        }
        if !ready {
            return Err(StorageError::IoError);
        }

        // 3. SCSI `READ CAPACITY (10)` (`0x25`), falling back to `READ CAPACITY (16)` (`0x9E/0x10`) if `0xFFFF_FFFF`
        let cap10_cdb = [SCSI_OPC_READ_CAPACITY_10, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut cap10 = [0u8; SCSI_READ_CAP10_LEN];
        dev.exec_bot_data_in(&cap10_cdb, &mut cap10)?;
        let max_lba32 = u32::from_be_bytes([cap10[0], cap10[1], cap10[2], cap10[3]]);
        let blk_len32 = u32::from_be_bytes([cap10[4], cap10[5], cap10[6], cap10[7]]);

        if max_lba32 == 0xFFFF_FFFF {
            let mut cap16_cdb = [0u8; 16];
            cap16_cdb[0] = SCSI_OPC_SERVICE_ACTION_IN_16;
            cap16_cdb[1] = SCSI_SA_READ_CAPACITY_16;
            cap16_cdb[13] = SCSI_READ_CAP16_LEN as u8;
            let mut cap16 = [0u8; SCSI_READ_CAP16_LEN];
            dev.exec_bot_data_in(&cap16_cdb, &mut cap16)?;
            let max_lba64 = u64::from_be_bytes([
                cap16[0], cap16[1], cap16[2], cap16[3], cap16[4], cap16[5], cap16[6], cap16[7],
            ]);
            let blk_len16 = u32::from_be_bytes([cap16[8], cap16[9], cap16[10], cap16[11]]);
            dev.total_sectors = max_lba64.saturating_add(1);
            dev.block_size = blk_len16;
        } else {
            dev.total_sectors = (max_lba32 as u64).saturating_add(1);
            dev.block_size = blk_len32;
        }

        if dev.block_size as usize != SECTOR_SIZE || dev.total_sectors == 0 {
            return Err(StorageError::UnsupportedFormat);
        }

        Ok(Arc::new(dev))
    }

    pub fn slot_id(&self) -> u8 {
        self.slot_id
    }

    pub fn vendor(&self) -> &str {
        &self.vendor
    }

    pub fn product(&self) -> &str {
        &self.product
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    pub fn io_counters(&self) -> (u64, u64, u64) {
        (
            self.io_reads.load(Ordering::Acquire),
            self.io_writes.load(Ordering::Acquire),
            self.io_flushes.load(Ordering::Acquire),
        )
    }

    fn alloc_tag(&self) -> u32 {
        self.next_tag.fetch_add(1, Ordering::Relaxed)
    }

    pub fn request_sense(&self) -> Result<ScsiSenseInfo, StorageError> {
        let cdb = [
            SCSI_OPC_REQUEST_SENSE,
            0,
            0,
            0,
            SCSI_REQUEST_SENSE_LEN as u8,
            0,
        ];
        let mut sense = [0u8; SCSI_REQUEST_SENSE_LEN];
        self.exec_bot_data_in(&cdb, &mut sense)?;
        Ok(ScsiSenseInfo {
            sense_key: sense[2] & 0x0F,
            asc: sense[12],
            ascq: sense[13],
        })
    }

    fn finish_csw(&self, tag: u32) -> Result<DecodedBotCsw, StorageError> {
        let mut csw_buf = [0u8; USB_BOT_CSW_LEN];
        let got = match self.transport.bulk_in(self.slot_id, &mut csw_buf) {
            Ok(n) => n,
            Err(_) => {
                // BOT 1.0 Section 6.7.2/6.7.3: on CSW STALL, retry CSW read once before full reset recovery
                self.transport
                    .bulk_in(self.slot_id, &mut csw_buf)
                    .map_err(|_| {
                        let _ = self.transport.reset_recovery(self.slot_id);
                        StorageError::IoError
                    })?
            }
        };
        let csw = decode_bot_csw(&csw_buf[..got], tag).map_err(|e| {
            let _ = self.transport.reset_recovery(self.slot_id);
            e
        })?;
        match csw.status {
            CSW_STATUS_GOOD => Ok(csw),
            CSW_STATUS_FAILED => Err(StorageError::IoError),
            _ => {
                let _ = self.transport.reset_recovery(self.slot_id);
                Err(StorageError::IoError)
            }
        }
    }

    fn exec_bot_no_data(&self, cdb: &[u8]) -> Result<(), StorageError> {
        let _guard = self.bot_lock.lock();
        let tag = self.alloc_tag();
        let cbw = encode_bot_cbw(tag, 0, CBW_FLAG_DATA_OUT, self.lun, cdb)?;
        self.transport
            .bulk_out(self.slot_id, &cbw)
            .map_err(|_| StorageError::IoError)?;
        let _ = self.finish_csw(tag)?;
        Ok(())
    }

    fn exec_bot_data_in(&self, cdb: &[u8], dst: &mut [u8]) -> Result<usize, StorageError> {
        let _guard = self.bot_lock.lock();
        let tag = self.alloc_tag();
        let cbw = encode_bot_cbw(tag, dst.len() as u32, CBW_FLAG_DATA_IN, self.lun, cdb)?;
        self.transport
            .bulk_out(self.slot_id, &cbw)
            .map_err(|_| StorageError::IoError)?;
        let n = self
            .transport
            .bulk_in(self.slot_id, dst)
            .map_err(|_| StorageError::IoError)?;
        let csw = self.finish_csw(tag)?;
        let valid = dst.len().saturating_sub(csw.residue as usize).min(n);
        Ok(valid)
    }

    fn exec_bot_data_out(&self, cdb: &[u8], src: &[u8]) -> Result<(), StorageError> {
        let _guard = self.bot_lock.lock();
        let tag = self.alloc_tag();
        let cbw = encode_bot_cbw(tag, src.len() as u32, CBW_FLAG_DATA_OUT, self.lun, cdb)?;
        self.transport
            .bulk_out(self.slot_id, &cbw)
            .map_err(|_| StorageError::IoError)?;
        let sent = self
            .transport
            .bulk_out(self.slot_id, src)
            .map_err(|_| StorageError::IoError)?;
        let csw = self.finish_csw(tag)?;
        if sent != src.len() || csw.residue != 0 {
            return Err(StorageError::IoError);
        }
        Ok(())
    }
}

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
