#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-virtio-mem` — Secondary PCIe `Bus 3` (`03:00.0` behind `00:1e.2` `pcie-root-port` `rp3`
//! `1b36:000c`) OASIS VirtIO 1.2 Dynamic Sub-Block NUMA Memory Hotplug Controller
//! (`virtio-mem-pci` `1af4:1058`, Class `0x00/0xFF/0x00`, `BAR4` `16 KiB` 64-bit MMIO +
//! `guest-request` Virtqueue `0` Bus-Master DMA under Intel VT-d Domain `36`,
//! `IOVA = 0x4D00_0000`, Stage M179 `v34.4.0`).

extern crate alloc;

pub mod consts;
pub mod sim;
pub use consts::*;
pub use sim::{SimulatedVirtioMemBar4, VirtioMemAperture, VirtioMemBarLayout};

use crate::sim::{
    map_virtio_mem_bar4, process_shadow_virtqueue0, read_pci_aer_and_ats_offsets,
    seed_compact_4k_bar4_window, PassiveRamVirtioState, ShadowDmaPages,
};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use core::sync::atomic::{fence, Ordering};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY OASIS VirtIO 1.2 `virtio-mem-pci` (`1af4:1058`).
pub static VIRTIO_MEM_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, VIRTIO_MEM_PCI_DEVICE_ID)];

#[inline]
fn kfail<T, E>(res: Result<T, E>) -> Result<T, KernReturn> {
    res.map_err(|_| KernReturn::Failure)
}

struct VirtioMemHwState {
    bar4: VirtioMemAperture,
    separate_notify_bar: Option<Revocable<IoMem>>,
    layout: VirtioMemBarLayout,
    _dma_pages: Vec<DmaCoherent<[u8; VIRTIO_MEM_DMA_PAGE_BYTES]>>,
    dma_ios: Option<[IoMem; VIRTIO_MEM_DMA_PAGES]>,
    shadow_dma: Option<Box<ShadowDmaPages>>,
    passive_ram: Option<PassiveRamVirtioState>,
    _vtd_domain: Option<VtdDomain>,
    page_bus_addrs: [u64; VIRTIO_MEM_DMA_PAGES],
    qsize: u16,
    q_notify_off: u16,
    avail_idx: u16,
    last_used_idx: u16,
    next_pair_idx: usize,
    last_cfg: VirtioMemConfigWire,
    last_vtd_fsts: u32,
    snap: VirtioMemTelemetry,
}

impl VirtioMemHwState {
    fn write_dma_page(&mut self, page: usize, off: usize, src: &[u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_MEM_DMA_PAGES || off.saturating_add(src.len()) > VIRTIO_MEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, &b) in src.iter().enumerate() { kfail(ios[page].write_u8(off + i, b))?; }
        } else if let Some(ref mut shadow) = self.shadow_dma {
            shadow[page][off..off + src.len()].copy_from_slice(src);
        }
        Ok(())
    }

    fn read_dma_page(&self, page: usize, off: usize, dst: &mut [u8]) -> Result<(), KernReturn> {
        if page >= VIRTIO_MEM_DMA_PAGES || off.saturating_add(dst.len()) > VIRTIO_MEM_DMA_PAGE_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        if let Some(ref ios) = self.dma_ios {
            for (i, byte) in dst.iter_mut().enumerate() { *byte = kfail(ios[page].read_u8(off + i))?; }
        } else if let Some(ref shadow) = self.shadow_dma {
            dst.copy_from_slice(&shadow[page][off..off + dst.len()]);
        } else {
            dst.fill(0);
        }
        Ok(())
    }

    fn read_dma_u16(&self, page: usize, off: usize) -> Result<u16, KernReturn> {
        let mut b = [0u8; 2];
        self.read_dma_page(page, off, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }

    fn write_dma_u16(&mut self, page: usize, off: usize, val: u16) -> Result<(), KernReturn> {
        self.write_dma_page(page, off, &val.to_le_bytes())
    }

    fn clear_dma_page(&mut self, page: usize) -> Result<(), KernReturn> {
        let zeros = [0u8; 64];
        for off in (0..VIRTIO_MEM_DMA_PAGE_BYTES).step_by(64) {
            self.write_dma_page(page, off, &zeros)?;
        }
        Ok(())
    }

    fn write_desc(&mut self, slot: u16, addr: u64, len: u32, flags: u16, next: u16) -> Result<(), KernReturn> {
        let mut raw = [0u8; VRING_DESC_STRIDE];
        raw[0..8].copy_from_slice(&addr.to_le_bytes());
        raw[8..12].copy_from_slice(&len.to_le_bytes());
        raw[12..14].copy_from_slice(&flags.to_le_bytes());
        raw[14..16].copy_from_slice(&next.to_le_bytes());
        self.write_dma_page(VIRTIO_MEM_DMA_DESC_PAGE_IDX, (slot as usize) * VRING_DESC_STRIDE, &raw)
    }

    fn read_device_config_consistent(&mut self) -> Result<VirtioMemConfigWire, KernReturn> {
        let (c_off, d_off) = (self.layout.common_off, self.layout.device_off);
        let mut raw = [0u8; VIRTIO_MEM_CONFIG_BYTES];
        for _ in 0..8 {
            let gen0 = self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)?;
            for off in (0..VIRTIO_MEM_CONFIG_BYTES).step_by(4) {
                raw[off..off + 4].copy_from_slice(&self.bar4.read_u32(d_off + off)?.to_le_bytes());
            }
            if gen0 == self.bar4.read_u8(c_off + COMMON_CFG_CFGGEN)? { break; }
        }
        let cfg = VirtioMemConfigWire::decode(&raw).ok_or(KernReturn::Failure)?;
        self.last_cfg = cfg;
        self.write_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_CFG_MIRROR_DMA_OFFSET, &raw)?;
        Ok(cfg)
    }

    fn sync_snap_from_cfg(&mut self, cfg: &VirtioMemConfigWire) {
        self.snap.node_id = cfg.node_id;
        self.snap.block_size_bytes = cfg.block_size_u32();
        self.snap.plugged_mb = cfg.plugged_mb();
        self.snap.requested_mb = cfg.requested_mb();
        self.snap.region_base_pa = cfg.addr;
        self.snap.region_size_bytes = cfg.region_size;
        self.snap.usable_region_size_bytes = cfg.usable_region_size;
        self.snap.plugged_bytes = cfg.plugged_size;
        self.snap.requested_bytes = cfg.requested_size;
    }

    fn ring_doorbell_and_emulate(&mut self) -> Result<(), KernReturn> {
        let n_off = self.layout.notify_off + (self.q_notify_off as usize) * self.layout.notify_mult;
        if let Some(ref sep) = self.separate_notify_bar {
            kfail(sep.try_access().ok_or(KernReturn::Failure)?.write_u16(n_off, VIRTIO_MEM_VQ_GUEST_REQUEST))?;
        } else {
            self.bar4.write_u16(n_off, VIRTIO_MEM_VQ_GUEST_REQUEST)?;
        }

        let page3_bus = self.page_bus_addrs[VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX];
        if let (VirtioMemAperture::Simulated(ref mut sim), Some(ref mut shadow)) =
            (&mut self.bar4, &mut self.shadow_dma)
        {
            if sim.doorbell_pending {
                sim.doorbell_pending = false;
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut sim.dev_used_idx, &mut sim.cfg, &mut sim.plugged_bitmap,
                )?;
                if n > 0 {
                    sim.regs[VIRTIO_MEM_ISR_CFG_OFFSET] |= 0x01;
                    sim.sync_device_cfg_regs(true);
                }
            }
        } else if let (Some(ref mut pram), Some(ref mut shadow)) = (&mut self.passive_ram, &mut self.shadow_dma) {
            if self.bar4.read_u16(n_off)? == VIRTIO_MEM_VQ_GUEST_REQUEST {
                let n = process_shadow_virtqueue0(
                    shadow, page3_bus, self.qsize, &mut pram.dev_used_idx, &mut pram.cfg, &mut pram.plugged_bitmap,
                )?;
                if n > 0 {
                    let p_off = self.layout.device_off + VIRTIO_MEM_CFG_PLUGGED_SIZE_OFFSET;
                    self.bar4.write_u32(p_off, pram.cfg.plugged_size as u32)?;
                    self.bar4.write_u32(p_off + 4, (pram.cfg.plugged_size >> 32) as u32)?;
                    self.bar4.write_u8(self.layout.isr_off, 1)?;
                }
                self.bar4.write_u16(n_off, VIRTIO_MEM_NOTIFY_DOORBELL_IDLE)?;
            }
        }
        Ok(())
    }

    fn execute_guest_request(
        &mut self,
        req: &VirtioMemReqWire,
    ) -> Result<(VirtioMemRespWire, VirtioMemConfigWire), KernReturn> {
        if self.qsize < 2 { return Err(KernReturn::NotSupported); }
        self.last_used_idx = self.read_dma_u16(VIRTIO_MEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
        let num_pairs = (self.qsize as usize) / 2;
        let pair = self.next_pair_idx % num_pairs;
        self.next_pair_idx = (pair + 1) % num_pairs;
        let (head, resp_slot) = ((pair * 2) as u16, (pair * 2 + 1) as u16);

        self.write_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_REQ_DMA_OFFSET, &req.encode())?;
        self.write_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_RESP_DMA_OFFSET, &[0xFFu8; VIRTIO_MEM_RESP_BYTES])?;

        let p3_bus = self.page_bus_addrs[VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX];
        self.write_desc(head, p3_bus + (VIRTIO_MEM_REQ_DMA_OFFSET as u64), VIRTIO_MEM_REQ_BYTES as u32, VRING_DESC_F_NEXT, resp_slot)?;
        self.write_desc(resp_slot, p3_bus + (VIRTIO_MEM_RESP_DMA_OFFSET as u64), VIRTIO_MEM_RESP_BYTES as u32, VRING_DESC_F_WRITE, 0)?;

        let avail_slot = (self.avail_idx % self.qsize) as usize;
        self.write_dma_u16(VIRTIO_MEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_RING_OFF + avail_slot * 2, head)?;
        fence(Ordering::SeqCst);
        self.avail_idx = self.avail_idx.wrapping_add(1);
        self.write_dma_u16(VIRTIO_MEM_DMA_AVAIL_PAGE_IDX, VRING_AVAIL_IDX_OFF, self.avail_idx)?;
        fence(Ordering::SeqCst);

        self.ring_doorbell_and_emulate()?;

        let mut completed = false;
        for _ in 0..VIRTIO_MEM_POLL_MAX_SPINS {
            fence(Ordering::SeqCst);
            let cur_used = self.read_dma_u16(VIRTIO_MEM_DMA_USED_PAGE_IDX, VRING_USED_IDX_OFF)?;
            if cur_used != self.last_used_idx {
                self.last_used_idx = cur_used;
                completed = true;
                break;
            }
            core::hint::spin_loop();
        }
        if !completed { return Err(KernReturn::OperationTimedOut); }

        fence(Ordering::SeqCst);
        let mut resp_raw = [0u8; VIRTIO_MEM_RESP_BYTES];
        self.read_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_RESP_DMA_OFFSET, &mut resp_raw)?;
        let resp = VirtioMemRespWire::decode(&resp_raw).ok_or(KernReturn::Failure)?;
        let cfg = self.read_device_config_consistent()?;
        self.sync_snap_from_cfg(&cfg);
        Ok((resp, cfg))
    }

    fn init_hardware(
        &mut self,
        pci_bus: u8,
        aer_cap_offset: u16,
        ats_cap_offset: u16,
        passthrough_phys_addrs: Option<[u64; VIRTIO_MEM_DMA_PAGES]>,
    ) -> Result<bool, KernReturn> {
        for page in 0..VIRTIO_MEM_DMA_PAGES { self.clear_dma_page(page)?; }
        let c_off = self.layout.common_off;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, 0)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER)?;

        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 0)?;
        let feat_lo = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        self.bar4.write_u32(c_off + COMMON_CFG_DFSELECT, 1)?;
        let feat_hi = self.bar4.read_u32(c_off + COMMON_CFG_DF)?;
        if (feat_hi & VIRTIO_F_VERSION_1_HI) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }

        let neg_lo = feat_lo & (VIRTIO_MEM_F_ACPI_PXM | VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE);
        let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 0)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_lo)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GFSELECT, 1)?;
        self.bar4.write_u32(c_off + COMMON_CFG_GF, neg_hi)?;

        let st_feat = VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat)?;
        if (self.bar4.read_u8(c_off + COMMON_CFG_STATUS)? & VIRTIO_STATUS_FEATURES_OK) == 0 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::Failure);
        }

        let access_platform = (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;
        if let Some(phys) = passthrough_phys_addrs {
            if !access_platform || self._vtd_domain.is_some() { self.page_bus_addrs = phys; }
        }

        self.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_MEM_VQ_GUEST_REQUEST)?;
        let max_q = self.bar4.read_u16(c_off + COMMON_CFG_Q_SIZE)?;
        if max_q < 2 {
            self.bar4.write_u8(c_off + COMMON_CFG_STATUS, VIRTIO_STATUS_FAILED)?;
            return Err(KernReturn::NotSupported);
        }
        let q_size = max_q.min(VIRTIO_MEM_QUEUE_SIZE_DEFAULT);
        self.bar4.write_u16(c_off + COMMON_CFG_Q_SIZE, q_size)?;
        let noff = self.bar4.read_u16(c_off + COMMON_CFG_Q_NOFF)?;

        let [desc_bus, avail_bus, used_bus, _] = self.page_bus_addrs;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCLO, desc_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_DESCHI, (desc_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILLO, avail_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_AVAILHI, (avail_bus >> 32) as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDLO, used_bus as u32)?;
        self.bar4.write_u32(c_off + COMMON_CFG_Q_USEDHI, (used_bus >> 32) as u32)?;
        self.bar4.write_u16(c_off + COMMON_CFG_Q_ENABLE, 1)?;
        self.bar4.write_u8(c_off + COMMON_CFG_STATUS, st_feat | VIRTIO_STATUS_DRIVER_OK)?;

        self.qsize = q_size;
        self.q_notify_off = noff;
        self.avail_idx = 0;
        self.last_used_idx = 0;
        self.next_pair_idx = 0;

        let cfg = self.read_device_config_consistent()?;
        if cfg.block_size < (VIRTIO_MEM_DMA_PAGE_BYTES as u64)
            || !cfg.block_size.is_power_of_two()
            || cfg.region_size < cfg.block_size
        {
            return Err(KernReturn::NotSupported);
        }

        let effective_bus = if pci_bus == 0 { VIRTIO_MEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        self.snap = VirtioMemTelemetry::zeroed();
        self.snap.online = true;
        self.snap.vtd_domain_id = VTD_VIRTIO_MEM_DOMAIN_ID;
        self.snap.pci_bus = effective_bus;
        self.snap.aer_cap_offset = aer_cap_offset;
        self.snap.ats_cap_offset = ats_cap_offset;
        self.snap.acpi_pxm = (neg_lo & VIRTIO_MEM_F_ACPI_PXM) != 0;
        self.snap.unplugged_inaccessible = (neg_lo & VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE) != 0;
        self.snap.iova_base = VIRTIO_MEM_DMA_IOVA_BASE;
        self.sync_snap_from_cfg(&cfg);
        Ok(access_platform)
    }
}

impl Drop for VirtioMemHwState {
    fn drop(&mut self) {
        if self._vtd_domain.is_some() {
            let _ = self.bar4.write_u8(self.layout.common_off + COMMON_CFG_STATUS, 0);
        }
    }
}

/// Hardware controller for Secondary PCIe `Bus 3` (`03:00.0` behind `00:1e.2` `pcie-root-port` `rp3`)
/// OASIS VirtIO 1.2 Dynamic Sub-Block NUMA Memory Hotplug (`virtio-mem-pci` `1af4:1058`) isolated
/// in Intel VT-d Domain `36` (`IOVA = 0x4D00_0000`) and published as `AppleVirtIOMemController`.
pub struct PciVirtioMemController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<VirtioMemTelemetry>,
    state: IrqSpinLock<VirtioMemHwState>,
}

pub type VirtioMemPciController = PciVirtioMemController;
pub type VirtioMemController = PciVirtioMemController;

impl PciVirtioMemController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; VIRTIO_MEM_DMA_PAGES] {
        [VIRTIO_MEM_DESC_DMA_IOVA, VIRTIO_MEM_AVAIL_DMA_IOVA, VIRTIO_MEM_USED_DMA_IOVA, VIRTIO_MEM_PAYLOAD_DMA_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8,
        bar4: VirtioMemAperture,
        layout: VirtioMemBarLayout,
        passive_ram: Option<PassiveRamVirtioState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { VIRTIO_MEM_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; VIRTIO_MEM_DMA_PAGE_BYTES]; VIRTIO_MEM_DMA_PAGES]);
        let mut hw = VirtioMemHwState {
            bar4, separate_notify_bar: None, layout, _dma_pages: Vec::new(), dma_ios: None,
            shadow_dma: Some(shadow), passive_ram, _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(), qsize: 0, q_notify_off: 0,
            avail_idx: 0, last_used_idx: 0, next_pair_idx: 0,
            last_cfg: VirtioMemConfigWire::qemu_default(), last_vtd_fsts: 0, snap: VirtioMemTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus, VIRTIO_MEM_QEMU_AER_CAP_OFFSET_DEFAULT, VIRTIO_MEM_QEMU_ATS_CAP_OFFSET_DEFAULT, None)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: VIRTIO_MEM_BAR4_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciVirtioMemDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_virtio_mem(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != VIRTIO_MEM_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar4_mmio, separate_notify_bar, layout) = map_virtio_mem_bar4(dev)?;
        let (aer_cap_offset, ats_cap_offset) = read_pci_aer_and_ats_offsets(dev);

        let mut dma_pages = Vec::with_capacity(VIRTIO_MEM_DMA_PAGES);
        for _ in 0..VIRTIO_MEM_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; VIRTIO_MEM_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), VIRTIO_MEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), VIRTIO_MEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), VIRTIO_MEM_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), VIRTIO_MEM_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_VIRTIO_MEM_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = VIRTIO_MEM_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_MEM_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let slpt_verified = !vtd.is_passthrough()
            && (0..VIRTIO_MEM_DMA_PAGES).all(|idx| {
                let iova = VIRTIO_MEM_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_MEM_DMA_PAGE_BYTES as u64);
                domain.translate_iova(iova) == Some(dma_pages[idx].iova())
            });
        let phys_addrs = [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()];
        let passthrough_opt = if vtd.is_passthrough() { Some(phys_addrs) } else { None };

        let mut hw = VirtioMemHwState {
            bar4: VirtioMemAperture::Mmio(bar4_mmio), separate_notify_bar, layout,
            _dma_pages: dma_pages, dma_ios: Some(dma_ios), shadow_dma: None, passive_ram: None,
            _vtd_domain: Some(domain), page_bus_addrs: Self::default_vtd_bus_addrs(),
            qsize: 0, q_notify_off: 0, avail_idx: 0, last_used_idx: 0, next_pair_idx: 0,
            last_cfg: VirtioMemConfigWire::qemu_default(), last_vtd_fsts: 0, snap: VirtioMemTelemetry::zeroed(),
        };
        let access_platform = hw.init_hardware(dev.bdf.bus, aer_cap_offset, ats_cap_offset, passthrough_opt)?;
        if !vtd.is_passthrough() && !access_platform { return Err(KernReturn::NotSupported); }
        let post_fsts = kfail(vtd.fault_status())?;
        if post_fsts != 0 { return Err(KernReturn::Failure); }
        hw.last_vtd_fsts = post_fsts;
        let vtd_iova_active = slpt_verified && access_platform;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: Some(Arc::clone(dev)), vtd: Some(Arc::clone(vtd)), bdf: dev.bdf, bar_index,
            vtd_iova_active, telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    #[inline]
    pub fn probe_pci_device(dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>) -> Result<Arc<Self>, KernReturn> {
        Self::probe_and_init_virtio_mem(dev, vtd)
    }

    pub fn from_mmio_for_test(bar4: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar4.len() < VIRTIO_MEM_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let mut layout = if bar4.len() >= VIRTIO_MEM_BAR4_MMIO_BYTES {
            VirtioMemBarLayout::full_16k()
        } else {
            VirtioMemBarLayout::compact_4k()
        };
        layout.bar_bytes = bar4.len();
        let default_cfg = VirtioMemConfigWire::qemu_default();
        if kfail(bar4.read_u32(layout.device_off + VIRTIO_MEM_CFG_BLOCK_SIZE_OFFSET))? == 0 {
            seed_compact_4k_bar4_window(&bar4, &default_cfg)?;
        }
        Self::from_test_aperture(
            VIRTIO_MEM_SECONDARY_BUS_DEFAULT,
            VirtioMemAperture::Mmio(Revocable::new(bar4)),
            layout,
            Some(PassiveRamVirtioState::new(default_cfg)),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedVirtioMemBar4::new(VirtioMemConfigWire::qemu_default())?;
        Self::from_test_aperture(pci_bus, VirtioMemAperture::Simulated(sim), VirtioMemBarLayout::full_16k(), None)
    }

    pub fn from_simulated_with_config_for_test(
        pci_bus: u8, region_base_pa: u64, region_size_bytes: u64,
        block_size_bytes: u64, requested_size_bytes: u64, node_id: u16,
    ) -> Result<Arc<Self>, KernReturn> {
        let cfg = VirtioMemConfigWire::with_geometry(
            region_base_pa, region_size_bytes, block_size_bytes, requested_size_bytes, node_id,
        );
        let sim = SimulatedVirtioMemBar4::new(cfg)?;
        Self::from_test_aperture(pci_bus, VirtioMemAperture::Simulated(sim), VirtioMemBarLayout::full_16k(), None)
    }

    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus(&self) -> u8 { self.pci_bus_number() }
    #[inline] pub fn region_base_pa(&self) -> u64 { self.telemetry_seqlock.read().region_base_pa }
    #[inline] pub fn region_size_bytes(&self) -> u64 { self.telemetry_seqlock.read().region_size_bytes }
    #[inline] pub fn usable_region_size_bytes(&self) -> u64 { self.telemetry_seqlock.read().usable_region_size_bytes }
    #[inline] pub fn block_size_bytes(&self) -> u32 { self.telemetry_seqlock.read().block_size_bytes }
    #[inline] pub fn plugged_mb(&self) -> u32 { self.telemetry_seqlock.read().plugged_mb }
    #[inline] pub fn plugged_bytes(&self) -> u64 { self.telemetry_seqlock.read().plugged_bytes }
    #[inline] pub fn requested_mb(&self) -> u32 { self.telemetry_seqlock.read().requested_mb }
    #[inline] pub fn requested_bytes(&self) -> u64 { self.telemetry_seqlock.read().requested_bytes }
    #[inline] pub fn node_id(&self) -> u16 { self.telemetry_seqlock.read().node_id }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn bar4_len_bytes(&self) -> usize { self.state.lock().bar4.len().unwrap_or(0) }
    #[inline] pub fn is_compact_4k_mmio(&self) -> bool { self.state.lock().layout.compact_4k }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn acpi_pxm_negotiated(&self) -> bool { self.telemetry_seqlock.read().acpi_pxm }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn last_config(&self) -> VirtioMemConfigWire { self.state.lock().last_cfg }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; VIRTIO_MEM_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> VirtioMemTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    #[inline]
    pub fn controller_info(&self) -> (u8, u64, u64, u32, u32, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.region_base_pa, t.region_size_bytes, t.block_size_bytes, t.plugged_mb, t.iova_base)
    }

    pub fn read_reg_u32(&self, reg_offset: usize) -> Result<u32, KernReturn> { self.state.lock().bar4.read_u32(reg_offset) }
    pub fn read_reg_u64(&self, reg_offset: usize) -> Result<u64, KernReturn> { self.state.lock().bar4.read_u64(reg_offset) }

    pub fn read_config_dma_mirror(&self) -> Result<VirtioMemConfigWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_MEM_CONFIG_BYTES];
        self.state.lock().read_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_CFG_MIRROR_DMA_OFFSET, &mut raw)?;
        VirtioMemConfigWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_req_dma_mirror(&self) -> Result<VirtioMemReqWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_MEM_REQ_BYTES];
        self.state.lock().read_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_REQ_DMA_OFFSET, &mut raw)?;
        VirtioMemReqWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_resp_dma_mirror(&self) -> Result<VirtioMemRespWire, KernReturn> {
        let mut raw = [0u8; VIRTIO_MEM_RESP_BYTES];
        self.state.lock().read_dma_page(VIRTIO_MEM_DMA_PAYLOAD_PAGE_IDX, VIRTIO_MEM_RESP_DMA_OFFSET, &mut raw)?;
        VirtioMemRespWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn set_simulated_requested_size_bytes(&self, requested_bytes: u64) -> Result<(), KernReturn> {
        let mut st = self.state.lock();
        let blk = st.last_cfg.block_size;
        if blk == 0 || requested_bytes > st.last_cfg.usable_region_size || (requested_bytes % blk) != 0 {
            return Err(KernReturn::InvalidArgument);
        }
        if let VirtioMemAperture::Simulated(ref mut sim) = st.bar4 {
            sim.cfg.requested_size = requested_bytes;
            sim.sync_device_cfg_regs(true);
        } else if let Some(ref mut pram) = st.passive_ram {
            pram.cfg.requested_size = requested_bytes;
            let r_off = st.layout.device_off + VIRTIO_MEM_CFG_REQUESTED_SIZE_OFFSET;
            st.bar4.write_u32(r_off, requested_bytes as u32)?;
            st.bar4.write_u32(r_off + 4, (requested_bytes >> 32) as u32)?;
        } else {
            return Err(KernReturn::NotSupported);
        }
        let cfg = st.read_device_config_consistent()?;
        st.sync_snap_from_cfg(&cfg);
        self.telemetry_seqlock.write(st.snap);
        Ok(())
    }

    fn audit_vtd_clean(&self, st: &mut VirtioMemHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    pub fn submit_raw_request(&self, req: &VirtioMemReqWire) -> Result<(VirtioMemRespWire, u64, u64), KernReturn> {
        let mut st = self.state.lock();
        let (resp, cfg) = st.execute_guest_request(req)?;
        self.audit_vtd_clean(&mut st)?;
        st.snap.guest_requests = st.snap.guest_requests.saturating_add(1);
        match req.req_type {
            VIRTIO_MEM_REQ_PLUG if resp.resp_type == VIRTIO_MEM_RESP_ACK => {
                st.snap.plug_ops = st.snap.plug_ops.saturating_add(1);
            }
            VIRTIO_MEM_REQ_UNPLUG | VIRTIO_MEM_REQ_UNPLUG_ALL if resp.resp_type == VIRTIO_MEM_RESP_ACK => {
                st.snap.unplug_ops = st.snap.unplug_ops.saturating_add(1);
            }
            VIRTIO_MEM_REQ_STATE if resp.resp_type == VIRTIO_MEM_RESP_ACK => {
                st.snap.state_queries = st.snap.state_queries.saturating_add(1);
            }
            _ => {}
        }
        st.snap.last_req_type = req.req_type;
        st.snap.last_resp_type = resp.resp_type as u32;
        st.snap.last_state = resp.state as u32;
        self.telemetry_seqlock.write(st.snap);
        Ok((resp, cfg.plugged_size, cfg.requested_size))
    }

    /// Submits a `VirtioMemReqWire` (`0=PLUG, 1=UNPLUG, 2=UNPLUG_ALL, 3=STATE`) across Virtqueue `0`
    /// (`guest-request`), returning `Ok((resp_type, state, plugged_bytes, requested_bytes))`.
    pub fn submit_plug_request(
        &self, req_type: u16, nb_blocks: u16, block_offset_idx: u32,
    ) -> Result<(u32, u32, u64, u64), KernReturn> {
        let (region_base, block_size) = {
            let st = self.state.lock();
            (st.last_cfg.addr, st.last_cfg.block_size)
        };
        let req = VirtioMemReqWire::from_block_offset(req_type, region_base, block_size, block_offset_idx, nb_blocks)
            .ok_or(KernReturn::InvalidArgument)?;
        let (resp, plugged_bytes, requested_bytes) = self.submit_raw_request(&req)?;
        Ok((resp.resp_type as u32, resp.state as u32, plugged_bytes, requested_bytes))
    }

    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let dev = self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?;
        let (cap_off, bir) = kfail(dev.enable_msix_entry(0, apic_id, vector))?;
        let mut st = self.state.lock();
        let c_off = st.layout.common_off;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_MEM_VQ_GUEST_REQUEST)?;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_MSIX, 0)?;
        if st.bar4.read_u16(c_off + COMMON_CFG_Q_MSIX)? == VIRTIO_MSI_NO_VECTOR {
            return Err(KernReturn::Failure);
        }
        Ok((cap_off, bir))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        format!(
            "online={} vtd_domain={} iova_active={} pci_bus={} node={} iova_base=0x{:x} region_pa=0x{:x} region_bytes={} block_bytes={} plugged_mb={} requested_mb={} reqs={} last_req={} last_resp={} last_state={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, u8::from(self.vtd_iova_active), t.pci_bus, t.node_id,
            t.iova_base, t.region_base_pa, t.region_size_bytes, t.block_size_bytes, t.plugged_mb,
            t.requested_mb, t.guest_requests, t.last_req_type, t.last_resp_type, t.last_state, self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_virtio_mem(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciVirtioMemController>, KernReturn> {
    PciVirtioMemController::probe_and_init_virtio_mem(dev, vtd)
}

impl ServiceInstance for PciVirtioMemController {
    fn class_name(&self) -> &'static str { IOREG_VIRTIO_MEM_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_VIRTIO_MEM_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_VIRTIO_MEM_CLASS));
        out.insert("Transport", OsValue::string(IOREG_VIRTIO_MEM_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("NumaNodeId", OsValue::u64(t.node_id as u64));
        out.insert("AcpiPxm", OsValue::Bool(t.acpi_pxm));
        out.insert("RegionBasePA", OsValue::u64(t.region_base_pa));
        out.insert("RegionSizeBytes", OsValue::u64(t.region_size_bytes));
        out.insert("UsableRegionSizeBytes", OsValue::u64(t.usable_region_size_bytes));
        out.insert("BlockSizeBytes", OsValue::u64(t.block_size_bytes as u64));
        out.insert("PluggedBytes", OsValue::u64(t.plugged_bytes));
        out.insert("PluggedMB", OsValue::u64(t.plugged_mb as u64));
        out.insert("RequestedBytes", OsValue::u64(t.requested_bytes));
        out.insert("RequestedMB", OsValue::u64(t.requested_mb as u64));
        out.insert("GuestRequests", OsValue::u64(t.guest_requests));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` wrapper binding OASIS VirtIO 1.2 `virtio-mem-pci` (`1af4:1058`)
/// and publishing `AppleVirtIOMemController` in `IoRegistry`.
pub struct PciVirtioMemDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciVirtioMemController>>>,
}

pub type VirtioMemPciDriver = PciVirtioMemDriver;

impl PciVirtioMemDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciVirtioMemController>> {
        self.bound_ctrl.lock().clone()
    }
}

impl Driver<PciBus> for PciVirtioMemDriver {
    fn driver_name(&self) -> &'static str { IOREG_VIRTIO_MEM_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_VIRTIO_MEM_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &VIRTIO_MEM_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVirtioMemController::probe_and_init_virtio_mem(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
