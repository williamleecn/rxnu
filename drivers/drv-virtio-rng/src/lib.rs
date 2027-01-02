#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-rng` — 100% `#![forbid(unsafe_code)]` PCIe `virtio-rng-pci` (`1af4:1044` / `1af4:1005`)
//! Hardware True Random Number Generator Driver with Isolated Intel VT-d IOMMU (`Domain 12`) DMA
//! & Darwin `AppleVirtIORNG` (`IORandomGenerator`) CSPRNG Reseeding (`Stage M51` — `v9.1.0`).

extern crate alloc;

pub mod consts;
pub use consts::*;
pub mod consts_v12;
pub use consts_v12::*;

use alloc::sync::Arc;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::csprng::mix_external_hw_entropy;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqRwLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

pub static VIRTIO_RNG_PCI_MATCH_RULES: [PciMatchRule; 2] = [
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_RNG_MODERN_DEV_ID),
    PciMatchRule::vendor_device(VIRTIO_VENDOR_ID, VIRTIO_RNG_TRANSITIONAL_DEV_ID),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioRngTelemetry {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub vtd_iova_base: u64,
    pub requests_completed: u64,
    pub entropy_bytes_harvested: u64,
    pub csprng_reseeds: u64,
}

/// Pure helper computing exact non-triviality check on a harvested entropy sample:
/// rejects all-zero or single-repeated-byte pathological buffers (`>= 8` bytes).
pub fn validate_entropy_sample(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if sample.len() < 8 {
        return sample.iter().any(|&b| b != 0);
    }
    let first = sample[0];
    sample.iter().any(|&b| b != first)
}

struct VirtioRngHw {
    notify_bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    _ring_dma: DmaCoherent<[u8; 4096]>,
    ring_io: IoMem,
    _buf_dma: DmaCoherent<[u8; 4096]>,
    buf_io: IoMem,
    _vtd_domain: VtdDomain,
    buf_iova: u64,
    last_used_idx: u16,
    avail_idx: u16,
}

pub struct VirtioRngDevice {
    bdf: PciBdf,
    vtd_domain_id: u16,
    vtd_iova_base: u64,
    use_vtd_iova: bool,
    requests_completed: AtomicU64,
    entropy_bytes_harvested: AtomicU64,
    csprng_reseeds: AtomicU64,
    hw: IrqRwLock<VirtioRngHw>,
}

impl VirtioRngDevice {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn telemetry(&self) -> VirtioRngTelemetry {
        VirtioRngTelemetry {
            vtd_domain_id: self.vtd_domain_id,
            vtd_iova_active: self.use_vtd_iova,
            vtd_iova_base: self.vtd_iova_base,
            requests_completed: self.requests_completed.load(Ordering::Acquire),
            entropy_bytes_harvested: self.entropy_bytes_harvested.load(Ordering::Acquire),
            csprng_reseeds: self.csprng_reseeds.load(Ordering::Acquire),
        }
    }

    /// Requests up to `dst.len()` true random bytes directly from `virtio-rng-pci` Virtqueue `0` (`requestq`).
    pub fn request_entropy(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        if dst.is_empty() {
            return Ok(0);
        }
        let mut total = 0usize;
        while total < dst.len() {
            let want = (dst.len() - total).min(VIRTIO_RNG_CHUNK_BYTES);
            let got = self.request_single_chunk(&mut dst[total..total + want])?;
            if got == 0 {
                break;
            }
            total += got;
            if got < want {
                break;
            }
        }
        Ok(total)
    }

    /// Non-blocking single-chunk entropy request returning `None` if the virtqueue lock is busy.
    pub fn try_request_entropy(&self, dst: &mut [u8]) -> Option<Result<usize, KernReturn>> {
        if dst.is_empty() {
            return Some(Ok(0));
        }
        let mut hw = self.hw.try_write()?;
        Some(self.request_single_chunk_locked(&mut hw, dst))
    }

    fn request_single_chunk(&self, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let mut hw = self.hw.write();
        self.request_single_chunk_locked(&mut hw, dst)
    }

    fn request_single_chunk_locked(
        &self,
        hw: &mut VirtioRngHw,
        dst: &mut [u8],
    ) -> Result<usize, KernReturn> {
        let req_len = dst.len().min(VIRTIO_RNG_CHUNK_BYTES);
        let slot = (hw.avail_idx % VIRTIO_RNG_QUEUE_SIZE) as usize;
        let desc_off = slot * 16;
        let chunk_off = slot * VIRTIO_RNG_CHUNK_BYTES;
        let chunk_iova = hw.buf_iova + (chunk_off as u64);

        for i in 0..req_len {
            hw.buf_io
                .write_u8(chunk_off + i, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        hw.ring_io
            .write_u64(desc_off, chunk_iova)
            .map_err(|_| KernReturn::Failure)?;
        hw.ring_io
            .write_u32(desc_off + 8, req_len as u32)
            .map_err(|_| KernReturn::Failure)?;
        hw.ring_io
            .write_u16(desc_off + 12, VRING_DESC_F_WRITE)
            .map_err(|_| KernReturn::Failure)?;
        hw.ring_io
            .write_u16(desc_off + 14, 0)
            .map_err(|_| KernReturn::Failure)?;

        let avail_ring_off = 0x404 + slot * 2;
        hw.ring_io
            .write_u16(avail_ring_off, slot as u16)
            .map_err(|_| KernReturn::Failure)?;
        hw.avail_idx = hw.avail_idx.wrapping_add(1);
        hw.ring_io
            .write_u16(0x402, hw.avail_idx)
            .map_err(|_| KernReturn::Failure)?;

        if let Some(n_mmio) = hw.notify_bar_mmio.try_access() {
            let _ = n_mmio.write_u16(hw.notify_off_bytes, 0);
        } else {
            return Err(KernReturn::Failure);
        }

        let target_used = hw.last_used_idx.wrapping_add(1);
        let mut completed = false;
        for _ in 0..VIRTIO_RNG_POLL_SPINS {
            let cur_used = hw.ring_io.read_u16(0x802).map_err(|_| KernReturn::Failure)?;
            if cur_used == target_used || cur_used.wrapping_sub(hw.last_used_idx) >= 1 {
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed {
            return Err(KernReturn::Failure);
        }

        let used_slot = (hw.last_used_idx % VIRTIO_RNG_QUEUE_SIZE) as usize;
        let used_elem_off = 0x804 + used_slot * 8;
        let written_len = (hw
            .ring_io
            .read_u32(used_elem_off + 4)
            .map_err(|_| KernReturn::Failure)? as usize)
            .min(req_len);
        hw.last_used_idx = hw.last_used_idx.wrapping_add(1);

        for (i, out_b) in dst.iter_mut().take(written_len).enumerate() {
            *out_b = hw
                .buf_io
                .read_u8(chunk_off + i)
                .map_err(|_| KernReturn::Failure)?;
        }

        self.requests_completed.fetch_add(1, Ordering::Relaxed);
        self.entropy_bytes_harvested
            .fetch_add(written_len as u64, Ordering::Relaxed);
        Ok(written_len)
    }

    /// Harvests `bytes` (`<= 256`) from `virtio-rng-pci` and mixes them directly into `rxnu_hal::csprng`!
    pub fn harvest_and_reseed_csprng(&self, bytes: usize) -> Result<usize, KernReturn> {
        let cap = bytes.clamp(16, 256);
        let mut seed = [0u8; 256];
        let got = self.request_entropy(&mut seed[..cap])?;
        if got > 0 {
            mix_external_hw_entropy(&seed[..got]);
            seed[..got].fill(0);
            self.csprng_reseeds.fetch_add(1, Ordering::Relaxed);
        }
        Ok(got)
    }
}

impl ServiceInstance for VirtioRngDevice {
    fn class_name(&self) -> &'static str {
        "AppleVirtIORNG"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let tel = self.telemetry();
        out.insert("IORandomGenerator", OsValue::Bool(true));
        out.insert("Transport", OsValue::string("PCIe-VirtIO"));
        out.insert("VtdIovaActive", OsValue::Bool(tel.vtd_iova_active));
        out.insert("VtdDomainId", OsValue::u64(tel.vtd_domain_id as u64));
        out.insert("VtdIovaBase", OsValue::u64(tel.vtd_iova_base));
        out.insert("EntropyRequests", OsValue::u64(tel.requests_completed));
        out.insert(
            "EntropyBytesHarvested",
            OsValue::u64(tel.entropy_bytes_harvested),
        );
        out.insert("CsprngReseeds", OsValue::u64(tel.csprng_reseeds));
    }
}

pub struct VirtioRngDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_count: AtomicUsize,
    controller: IrqRwLock<Option<Arc<VirtioRngDevice>>>,
}

impl VirtioRngDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_count: AtomicUsize::new(0),
            controller: IrqRwLock::new(None),
        })
    }

    pub fn bound_count(&self) -> usize {
        self.bound_count.load(Ordering::Acquire)
    }

    pub fn controller(&self) -> Option<Arc<VirtioRngDevice>> {
        if self.bound_count.load(Ordering::Acquire) == 0 {
            return None;
        }
        self.controller.read().clone()
    }
}

impl Driver<PciBus> for VirtioRngDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIORNGDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioRNG"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_RNG_PCI_MATCH_RULES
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

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let c_off = common_cap.offset as usize;

        let ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let ring_io =
            IoMem::from_phys_range(ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let buf_io =
            IoMem::from_phys_range(buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_RNG_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_RNG_IOVA_BASE, ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_RNG_IOVA_BASE + 0x1000, buf_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (notify_bytes, use_vtd_iova, buf_iova) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)
                .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1).map_err(|_| KernReturn::Failure)?;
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

            mmio.write_u16(c_off + 0x16, 0).map_err(|_| KernReturn::Failure)?;
            let max_q = mmio.read_u16(c_off + 0x18).map_err(|_| KernReturn::Failure)?;
            if max_q == 0 {
                return Err(KernReturn::NotSupported);
            }
            let q_sz = max_q.min(VIRTIO_RNG_QUEUE_SIZE);
            mmio.write_u16(c_off + 0x18, q_sz)
                .map_err(|_| KernReturn::Failure)?;
            let noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;

            let ring_addr = if iova_active {
                VIRTIO_RNG_IOVA_BASE
            } else {
                ring_dma.iova()
            };
            let b_addr = if iova_active {
                VIRTIO_RNG_IOVA_BASE + 0x1000
            } else {
                buf_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring_addr)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring_addr + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring_addr + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, status_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            let n_bytes = (notify_cap.offset as usize)
                + (noff as usize) * (notify_cap.notify_off_multiplier as usize);
            (n_bytes, iova_active, b_addr)
        };

        let rng_dev = Arc::new(VirtioRngDevice {
            bdf: dev.bdf,
            vtd_domain_id: VIRTIO_RNG_VTD_DOMAIN_ID,
            vtd_iova_base: VIRTIO_RNG_IOVA_BASE,
            use_vtd_iova,
            requests_completed: AtomicU64::new(0),
            entropy_bytes_harvested: AtomicU64::new(0),
            csprng_reseeds: AtomicU64::new(0),
            hw: IrqRwLock::new(VirtioRngHw {
                notify_bar_mmio,
                notify_off_bytes: notify_bytes,
                _ring_dma: ring_dma,
                ring_io,
                _buf_dma: buf_dma,
                buf_io,
                _vtd_domain: domain,
                buf_iova,
                last_used_idx: 0,
                avail_idx: 0,
            }),
        });
        let _ = rng_dev.harvest_and_reseed_csprng(VIRTIO_RNG_CHUNK_BYTES);
        *self.controller.write() = Some(Arc::clone(&rng_dev));
        self.bound_count.store(1, Ordering::Release);
        Ok(rng_dev)
    }
}
