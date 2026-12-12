#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-blk` — 100% `#![forbid(unsafe_code)]` PCIe Modern `virtio-blk-pci` (`1af4:1042` / `1af4:1001`)
//! Block Storage Driver with Isolated Intel VT-d IOMMU (`Domain 14`, `IOVA 0x3700_0000`) Chained Virtqueue DMA,
//! `VIRTIO_BLK_T_IN`/`T_OUT`/`T_FLUSH`/`T_GET_ID` Support, `rxnu_storage::BlockDevice` Implementation,
//! and Darwin `AppleVirtIOBlockStorage` `IORegistry` Service (`Stage M56` — `v10.1.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{fence, AtomicU64, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, StorageError};

pub static VIRTIO_BLK_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BLK_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_BLK_TRANSITIONAL_DEV_ID),
];

/// Encodes the 16-byte little-endian `struct virtio_blk_outhdr { type, ioprio, sector }`.
#[inline]
pub fn encode_virtio_blk_outhdr(req_type: u32, ioprio: u32, sector: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&req_type.to_le_bytes());
    out[4..8].copy_from_slice(&ioprio.to_le_bytes());
    let eff_sector = if req_type == VIRTIO_BLK_T_FLUSH || req_type == VIRTIO_BLK_T_GET_ID {
        0
    } else {
        sector
    };
    out[8..16].copy_from_slice(&eff_sector.to_le_bytes());
    out
}

/// Decodes a 16-byte little-endian `struct virtio_blk_outhdr` into `(type, ioprio, sector)`.
#[inline]
pub fn decode_virtio_blk_outhdr(raw: &[u8; 16]) -> (u32, u32, u64) {
    let t = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let prio = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let sec = u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ]);
    (t, prio, sec)
}

/// Parses a `VIRTIO_BLK_T_GET_ID` 20-byte ASCII identifier buffer, trimming NUL and trailing whitespace.
pub fn parse_virtio_blk_serial_id(raw: &[u8]) -> String {
    let cap = raw.len().min(VIRTIO_BLK_ID_BYTES);
    let end = raw[..cap].iter().position(|&b| b == 0).unwrap_or(cap);
    let mut s = String::with_capacity(end);
    for &b in &raw[..end] {
        if (0x20..=0x7E).contains(&b) {
            s.push(b as char);
        }
    }
    String::from(s.trim())
}

/// Validates 512-byte sector alignment and device capacity bounds, splitting `[start_lba .. start_lba + secs)`
/// into `(batch_lba, batch_byte_len)` chunks of at most `max_batch_sectors` sectors.
pub fn plan_sector_chunks(
    start_lba: u64,
    capacity_sectors: u64,
    byte_len: usize,
    max_batch_sectors: usize,
) -> Result<Vec<(u64, usize)>, StorageError> {
    if (byte_len % VIRTIO_BLK_SECTOR_BYTES) != 0 {
        return Err(StorageError::UnalignedBuffer);
    }
    if byte_len == 0 {
        return Ok(Vec::new());
    }
    let total_secs = (byte_len / VIRTIO_BLK_SECTOR_BYTES) as u64;
    let end_lba = start_lba
        .checked_add(total_secs)
        .ok_or(StorageError::OutOfBounds)?;
    if end_lba > capacity_sectors {
        return Err(StorageError::OutOfBounds);
    }
    let step_secs = max_batch_sectors.max(1) as u64;
    let mut out = Vec::new();
    let mut cur_lba = start_lba;
    let mut rem_secs = total_secs;
    while rem_secs > 0 {
        let take = rem_secs.min(step_secs);
        out.push((cur_lba, (take as usize) * VIRTIO_BLK_SECTOR_BYTES));
        cur_lba += take;
        rem_secs -= take;
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtioBlkTelemetry {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub vtd_iova_base: u64,
    pub capacity_sectors: u64,
    pub logical_block_size: u32,
    pub max_seg_count: u32,
    pub read_only: bool,
    pub flush_supported: bool,
    pub serial_id: String,
    pub read_ops: u64,
    pub write_ops: u64,
    pub flush_ops: u64,
    pub sectors_read: u64,
    pub sectors_written: u64,
}

struct BouncePage {
    _dma: DmaCoherent<[u8; VIRTIO_BLK_PAGE_BYTES]>,
    io: IoMem,
    dev_addr: u64,
}

struct VirtioBlkHw {
    notify_bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    _ring_dma: DmaCoherent<[u8; VIRTIO_BLK_PAGE_BYTES]>,
    ring_io: IoMem,
    _ctrl_dma: DmaCoherent<[u8; VIRTIO_BLK_PAGE_BYTES]>,
    ctrl_io: IoMem,
    ctrl_dev_addr: u64,
    bounce_pages: Vec<BouncePage>,
    _vtd_domain: VtdDomain,
    queue_size: u16,
    last_used_idx: u16,
    avail_idx: u16,
}

pub struct VirtioBlkDevice {
    bdf: PciBdf,
    vtd_domain_id: u16,
    vtd_iova_base: u64,
    use_vtd_iova: bool,
    capacity_sectors: u64,
    logical_block_size: u32,
    max_seg_count: u32,
    read_only: bool,
    flush_supported: bool,
    serial_id: IrqSpinLock<String>,
    read_ops: AtomicU64,
    write_ops: AtomicU64,
    flush_ops: AtomicU64,
    sectors_read: AtomicU64,
    sectors_written: AtomicU64,
    hw: IrqSpinLock<VirtioBlkHw>,
}

impl VirtioBlkDevice {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn serial_id(&self) -> String {
        self.serial_id.lock().clone()
    }

    pub fn telemetry(&self) -> VirtioBlkTelemetry {
        VirtioBlkTelemetry {
            vtd_domain_id: self.vtd_domain_id,
            vtd_iova_active: self.use_vtd_iova,
            vtd_iova_base: self.vtd_iova_base,
            capacity_sectors: self.capacity_sectors,
            logical_block_size: self.logical_block_size,
            max_seg_count: self.max_seg_count,
            read_only: self.read_only,
            flush_supported: self.flush_supported,
            serial_id: self.serial_id.lock().clone(),
            read_ops: self.read_ops.load(Ordering::Acquire),
            write_ops: self.write_ops.load(Ordering::Acquire),
            flush_ops: self.flush_ops.load(Ordering::Acquire),
            sectors_read: self.sectors_read.load(Ordering::Acquire),
            sectors_written: self.sectors_written.load(Ordering::Acquire),
        }
    }

    fn write_vring_desc(
        ring_io: &IoMem,
        idx: usize,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) -> Result<(), StorageError> {
        let off = idx * 16;
        ring_io
            .write_u64(off, addr)
            .map_err(|_| StorageError::IoError)?;
        ring_io
            .write_u32(off + 8, len)
            .map_err(|_| StorageError::IoError)?;
        ring_io
            .write_u16(off + 12, flags)
            .map_err(|_| StorageError::IoError)?;
        ring_io
            .write_u16(off + 14, next)
            .map_err(|_| StorageError::IoError)?;
        Ok(())
    }

    fn submit_locked_chain(
        hw: &mut VirtioBlkHw,
        req_type: u32,
        sector: u64,
        data_segs: &[(u64, u32, bool)],
    ) -> Result<(), StorageError> {
        if 2 + data_segs.len() > (hw.queue_size as usize) {
            return Err(StorageError::InvalidArgument);
        }
        let hdr = encode_virtio_blk_outhdr(req_type, 0, sector);
        for (i, &b) in hdr.iter().enumerate() {
            hw.ctrl_io
                .write_u8(VIRTIO_BLK_CTRL_HDR_OFF + i, b)
                .map_err(|_| StorageError::IoError)?;
        }
        hw.ctrl_io
            .write_u8(VIRTIO_BLK_CTRL_STATUS_OFF, VIRTIO_BLK_S_PENDING_SENTINEL)
            .map_err(|_| StorageError::IoError)?;

        Self::write_vring_desc(
            &hw.ring_io,
            0,
            hw.ctrl_dev_addr + (VIRTIO_BLK_CTRL_HDR_OFF as u64),
            VIRTIO_BLK_CTRL_HDR_BYTES as u32,
            VRING_DESC_F_NEXT,
            1,
        )?;

        for (seg_idx, &(seg_addr, seg_len, dev_writable)) in data_segs.iter().enumerate() {
            let desc_idx = 1 + seg_idx;
            let next_idx = (desc_idx + 1) as u16;
            let flags = if dev_writable {
                VRING_DESC_F_NEXT | VRING_DESC_F_WRITE
            } else {
                VRING_DESC_F_NEXT
            };
            Self::write_vring_desc(&hw.ring_io, desc_idx, seg_addr, seg_len, flags, next_idx)?;
        }

        let status_desc_idx = 1 + data_segs.len();
        Self::write_vring_desc(
            &hw.ring_io,
            status_desc_idx,
            hw.ctrl_dev_addr + (VIRTIO_BLK_CTRL_STATUS_OFF as u64),
            1,
            VRING_DESC_F_WRITE,
            0,
        )?;

        let avail_slot = (hw.avail_idx % hw.queue_size) as usize;
        hw.ring_io
            .write_u16(0x404 + avail_slot * 2, 0)
            .map_err(|_| StorageError::IoError)?;
        fence(Ordering::SeqCst);
        hw.avail_idx = hw.avail_idx.wrapping_add(1);
        hw.ring_io
            .write_u16(0x402, hw.avail_idx)
            .map_err(|_| StorageError::IoError)?;
        fence(Ordering::SeqCst);

        if let Some(n_mmio) = hw.notify_bar_mmio.try_access() {
            n_mmio
                .write_u16(hw.notify_off_bytes, 0)
                .map_err(|_| StorageError::IoError)?;
        } else {
            return Err(StorageError::IoError);
        }

        let target_used = hw.last_used_idx.wrapping_add(1);
        let mut done = false;
        for _ in 0..VIRTIO_BLK_POLL_SPINS {
            let cur_used = hw
                .ring_io
                .read_u16(0x802)
                .map_err(|_| StorageError::IoError)?;
            if cur_used == target_used || cur_used.wrapping_sub(hw.last_used_idx) >= 1 {
                done = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !done {
            return Err(StorageError::IoError);
        }
        fence(Ordering::SeqCst);
        hw.last_used_idx = hw.last_used_idx.wrapping_add(1);

        let status = hw
            .ctrl_io
            .read_u8(VIRTIO_BLK_CTRL_STATUS_OFF)
            .map_err(|_| StorageError::IoError)?;
        if status != VIRTIO_BLK_S_OK {
            return Err(StorageError::IoError);
        }
        Ok(())
    }

    /// Queries the 20-byte VirtIO Block hardware serial string via `VIRTIO_BLK_T_GET_ID` (`type = 8`).
    pub fn query_device_serial_id(&self) -> Result<String, StorageError> {
        let mut hw = self.hw.lock();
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
            *self.serial_id.lock() = parsed.clone();
        }
        Ok(parsed)
    }

    fn transfer_batch_locked(
        &self,
        lba: u64,
        buf: &mut [u8],
        is_write: bool,
    ) -> Result<(), StorageError> {
        let mut hw = self.hw.lock();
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
        let mut hw = self.hw.lock();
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

pub struct VirtioBlkDriver {
    vtd: Arc<IntelVtdEngine>,
    controller: IrqSpinLock<Option<Arc<VirtioBlkDevice>>>,
}

impl VirtioBlkDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            controller: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioBlkDevice>> {
        self.controller.lock().clone()
    }
}

impl Driver<PciBus> for VirtioBlkDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOBlockDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioBlockStorage"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_BLK_PCI_MATCH_RULES
    }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        dev.enable_bus_master_and_mem()
            .map_err(|_| KernReturn::Failure)?;

        let common_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_COMMON_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let notify_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_NOTIFY_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;
        let device_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let device_bar_mmio = dev
            .map_bar_mmio(device_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;
        let d_off = device_cap.offset as usize;

        let ring_dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ctrl_dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
            .map_err(|_| KernReturn::NoSpace)?;
        let ring_io = IoMem::from_phys_range(ring_dma.iova(), VIRTIO_BLK_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;
        let ctrl_io = IoMem::from_phys_range(ctrl_dma.iova(), VIRTIO_BLK_PAGE_BYTES)
            .map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_BLK_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_BLK_IOVA_BASE, ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_BLK_IOVA_BASE + 0x1000, ctrl_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;

        let mut raw_bounce: Vec<(DmaCoherent<[u8; VIRTIO_BLK_PAGE_BYTES]>, IoMem, u64)> =
            Vec::with_capacity(VIRTIO_BLK_BOUNCE_PAGES);
        for idx in 0..VIRTIO_BLK_BOUNCE_PAGES {
            let dma = DmaCoherent::<[u8; VIRTIO_BLK_PAGE_BYTES]>::alloc_zeroed()
                .map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(dma.iova(), VIRTIO_BLK_PAGE_BYTES)
                .map_err(|_| KernReturn::Failure)?;
            let page_iova = VIRTIO_BLK_IOVA_BASE + 0x2000 + ((idx as u64) * 0x1000);
            domain
                .map_iova_4k(page_iova, dma.iova(), true, true)
                .map_err(|_| KernReturn::Failure)?;
            raw_bounce.push((dma, io, page_iova));
        }

        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (
            notify_bytes,
            use_vtd_iova,
            q_sz,
            capacity_sectors,
            logical_block_size,
            max_seg_count,
            read_only,
            flush_supported,
        ) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let dmmio = device_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 0).map_err(|_| KernReturn::Failure)?;
            let feat_lo = mmio
                .read_u32(c_off + 0x04)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio
                .read_u32(c_off + 0x04)
                .map_err(|_| KernReturn::Failure)?;

            let ro = (feat_lo & VIRTIO_BLK_F_RO) != 0;
            let neg_lo = feat_lo
                & (VIRTIO_BLK_F_SIZE_MAX
                    | VIRTIO_BLK_F_SEG_MAX
                    | VIRTIO_BLK_F_RO
                    | VIRTIO_BLK_F_BLK_SIZE
                    | VIRTIO_BLK_F_FLUSH);
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_lo)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_hi)
                .map_err(|_| KernReturn::Failure)?;

            let status_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio.write_u8(c_off + 0x14, status_feat)
                .map_err(|_| KernReturn::Failure)?;
            if (mmio.read_u8(c_off + 0x14).map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::NotSupported);
            }

            let cap_lo = dmmio
                .read_u32(d_off + VIRTIO_BLK_CFG_CAPACITY_LO_OFF)
                .map_err(|_| KernReturn::Failure)? as u64;
            let cap_hi = dmmio
                .read_u32(d_off + VIRTIO_BLK_CFG_CAPACITY_HI_OFF)
                .map_err(|_| KernReturn::Failure)? as u64;
            let cap_secs = cap_lo | (cap_hi << 32);
            let blk_sz = if (neg_lo & VIRTIO_BLK_F_BLK_SIZE) != 0
                && (device_cap.length as usize) >= VIRTIO_BLK_CFG_BLK_SIZE_OFF + 4
            {
                dmmio
                    .read_u32(d_off + VIRTIO_BLK_CFG_BLK_SIZE_OFF)
                    .unwrap_or(512)
                    .max(512)
            } else {
                512
            };
            let seg_max = if (neg_lo & VIRTIO_BLK_F_SEG_MAX) != 0
                && (device_cap.length as usize) >= VIRTIO_BLK_CFG_SEG_MAX_OFF + 4
            {
                dmmio
                    .read_u32(d_off + VIRTIO_BLK_CFG_SEG_MAX_OFF)
                    .unwrap_or(VIRTIO_BLK_BOUNCE_PAGES as u32)
                    .max(1)
            } else {
                VIRTIO_BLK_BOUNCE_PAGES as u32
            };

            mmio.write_u16(c_off + 0x16, 0)
                .map_err(|_| KernReturn::Failure)?;
            let max_q = mmio
                .read_u16(c_off + 0x18)
                .map_err(|_| KernReturn::Failure)?;
            if max_q < 4 {
                return Err(KernReturn::NotSupported);
            }
            let neg_q = max_q.min(VIRTIO_BLK_QUEUE_SIZE);
            mmio.write_u16(c_off + 0x18, neg_q)
                .map_err(|_| KernReturn::Failure)?;
            let noff = mmio
                .read_u16(c_off + 0x1E)
                .map_err(|_| KernReturn::Failure)?;

            let ring_addr = if iova_active {
                VIRTIO_BLK_IOVA_BASE
            } else {
                ring_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, status_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            let n_bytes = (notify_cap.offset as usize)
                + (noff as usize) * (notify_cap.notify_off_multiplier as usize);
            (
                n_bytes,
                iova_active,
                neg_q,
                cap_secs,
                blk_sz,
                seg_max,
                ro,
                (neg_lo & VIRTIO_BLK_F_FLUSH) != 0,
            )
        };

        let ctrl_dev_addr = if use_vtd_iova {
            VIRTIO_BLK_IOVA_BASE + 0x1000
        } else {
            ctrl_dma.iova()
        };
        let bounce_pages: Vec<BouncePage> = raw_bounce
            .into_iter()
            .map(|(dma, io, page_iova)| {
                let dev_addr = if use_vtd_iova { page_iova } else { dma.iova() };
                BouncePage {
                    _dma: dma,
                    io,
                    dev_addr,
                }
            })
            .collect();

        let blk_dev = Arc::new(VirtioBlkDevice {
            bdf: dev.bdf,
            vtd_domain_id: VIRTIO_BLK_VTD_DOMAIN_ID,
            vtd_iova_base: VIRTIO_BLK_IOVA_BASE,
            use_vtd_iova,
            capacity_sectors,
            logical_block_size,
            max_seg_count,
            read_only,
            flush_supported,
            serial_id: IrqSpinLock::new(String::from("VIRTIO-BLK")),
            read_ops: AtomicU64::new(0),
            write_ops: AtomicU64::new(0),
            flush_ops: AtomicU64::new(0),
            sectors_read: AtomicU64::new(0),
            sectors_written: AtomicU64::new(0),
            hw: IrqSpinLock::new(VirtioBlkHw {
                notify_bar_mmio,
                notify_off_bytes: notify_bytes,
                _ring_dma: ring_dma,
                ring_io,
                _ctrl_dma: ctrl_dma,
                ctrl_io,
                ctrl_dev_addr,
                bounce_pages,
                _vtd_domain: domain,
                queue_size: q_sz,
                last_used_idx: 0,
                avail_idx: 0,
            }),
        });
        let _ = blk_dev.query_device_serial_id();
        *self.controller.lock() = Some(Arc::clone(&blk_dev));
        Ok(blk_dev)
    }
}
