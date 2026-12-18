#![no_std]
#![forbid(unsafe_code)]

//! `drv-pci-virtio-9p` — Secondary PCIe `Bus 8` (`08:00.0` behind `00:1e.7` `pcie-root-port` `rp8`
//! `1b36:000c`, completing the full 8-function root-port cluster `00:1e.0..00:1e.7`) OASIS VirtIO
//! 1.2 Shared `9P2000.L` IPC Tag RPC Transport Controller (`virtio-9p-pci` `1af4:1049`, Darwin
//! `AppleVirtIO9PTransport`, pure Modern `BAR4` `16 KiB` 64-bit MMIO + `BAR1` `4 KiB` MSI-X + Split
//! Virtqueue `0` `9P2000.L` RPC Bus-Master DMA under Intel VT-d Domain `41`, `SID = 0x0800`,
//! `IOVA = 0x5200_0000`, Stage M204 `v39.4.0`).

extern crate alloc;

pub mod consts;
mod hw;
pub mod sim;
pub use consts::*;
pub use rio_kit::Driver as BusDriver;
pub use sim::{
    seed_compact_4k_bar4_window, PassiveRamVirtio9pState, ShadowDmaPages, SimP9ServerState,
    SimulatedVirtio9pBar4, Virtio9pAperture, Virtio9pBarLayout,
};

use crate::hw::{kfail, Virtio9pHwState};
use crate::sim::{map_virtio_9p_bar4, read_pci_aer_and_ats_offsets};
use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciBus, PciDevice, PciMatchRule};
use rio_kit::{BusManager, Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{IrqSpinLock, Revocable, SeqLock};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

/// Exact PCI match rule table binding ONLY OASIS VirtIO 1.2 `virtio-9p-pci` (`1af4:1049`).
pub static VIRTIO_9P_PCI_MATCH_RULES: [PciMatchRule; 1] =
    [PciMatchRule::vendor_device(PCI_VENDOR_ID, VIRTIO_9P_PCI_DEVICE_ID)];

/// Hardware controller for Secondary PCIe `Bus 8` (`08:00.0` behind `00:1e.7` `pcie-root-port` `rp8`,
/// completing the 8-function root-port cluster `00:1e.0..00:1e.7`) OASIS VirtIO 1.2 Shared `9P2000.L`
/// IPC Tag RPC Transport (`virtio-9p-pci` `1af4:1049`) isolated in Intel VT-d Domain `41`
/// (`SID = 0x0800`, `IOVA = 0x5200_0000`) and published as Darwin `AppleVirtIO9PTransport`.
pub struct PciVirtio9pController {
    pci_dev: Option<Arc<PciDevice>>,
    vtd: Option<Arc<IntelVtdEngine>>,
    bdf: PciBdf,
    bar_index: usize,
    vtd_iova_active: bool,
    telemetry_seqlock: SeqLock<Virtio9pTelemetry>,
    state: IrqSpinLock<Virtio9pHwState>,
}

pub type Virtio9pPciController = PciVirtio9pController;
pub type Virtio9pController = PciVirtio9pController;

impl PciVirtio9pController {
    #[inline]
    pub const fn default_vtd_bus_addrs() -> [u64; VIRTIO_9P_DMA_PAGES] {
        [VIRTIO_9P_DESC_DMA_IOVA, VIRTIO_9P_AVAIL_DMA_IOVA, VIRTIO_9P_USED_DMA_IOVA, VIRTIO_9P_PAYLOAD_DMA_IOVA]
    }

    fn from_test_aperture(
        pci_bus: u8,
        bar4: Virtio9pAperture,
        layout: Virtio9pBarLayout,
        passive_ram: Option<PassiveRamVirtio9pState>,
    ) -> Result<Arc<Self>, KernReturn> {
        let effective_bus = if pci_bus == 0 { VIRTIO_9P_SECONDARY_BUS_DEFAULT } else { pci_bus };
        let shadow = Box::new([[0u8; VIRTIO_9P_DMA_PAGE_BYTES]; VIRTIO_9P_DMA_PAGES]);
        let mut hw = Virtio9pHwState {
            bar4, separate_notify_bar: None, layout, _dma_pages: Vec::new(), dma_ios: None,
            shadow_dma: Some(shadow), passive_ram, _vtd_domain: None,
            page_bus_addrs: Self::default_vtd_bus_addrs(), qsize: 0, q_notify_off: 0,
            avail_idx: 0, last_used_idx: 0, next_pair_idx: 0, next_rpc_tag: 1,
            last_cfg: Virtio9pConfigWire::qemu_default(), last_vtd_fsts: 0, snap: Virtio9pTelemetry::zeroed(),
        };
        hw.init_hardware(effective_bus, VIRTIO_9P_QEMU_AER_CAP_OFFSET_DEFAULT, VIRTIO_9P_QEMU_ATS_CAP_OFFSET_DEFAULT, None)?;
        let snap = hw.snap;
        Ok(Arc::new(Self {
            pci_dev: None, vtd: None, bdf: PciBdf { bus: effective_bus, device: 0, function: 0 },
            bar_index: VIRTIO_9P_BAR4_MMIO_INDEX, vtd_iova_active: false,
            telemetry_seqlock: SeqLock::new(snap), state: IrqSpinLock::new(hw),
        }))
    }

    pub fn probe_on_pci_bus(pci_mgr: &BusManager<PciBus>, vtd: Arc<IntelVtdEngine>) -> Option<Arc<Self>> {
        let drv = PciVirtio9pDriver::new(vtd);
        let _ = pci_mgr.register_driver(Arc::clone(&drv) as Arc<dyn Driver<PciBus>>);
        drv.controller()
    }

    pub fn probe_and_init_virtio_9p(
        dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
    ) -> Result<Arc<Self>, KernReturn> {
        if dev.vendor_id != PCI_VENDOR_ID || dev.device_id != VIRTIO_9P_PCI_DEVICE_ID {
            return Err(KernReturn::NotSupported);
        }
        kfail(dev.enable_bus_master_and_mem())?;
        let (bar_index, bar4_mmio, separate_notify_bar, layout) = map_virtio_9p_bar4(dev)?;
        let (aer_cap_offset, ats_cap_offset) = read_pci_aer_and_ats_offsets(dev);

        let mut dma_pages = Vec::with_capacity(VIRTIO_9P_DMA_PAGES);
        for _ in 0..VIRTIO_9P_DMA_PAGES {
            dma_pages.push(DmaCoherent::<[u8; VIRTIO_9P_DMA_PAGE_BYTES]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?);
        }
        let dma_ios = [
            kfail(IoMem::from_phys_range(dma_pages[0].iova(), VIRTIO_9P_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[1].iova(), VIRTIO_9P_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[2].iova(), VIRTIO_9P_DMA_PAGE_BYTES))?,
            kfail(IoMem::from_phys_range(dma_pages[3].iova(), VIRTIO_9P_DMA_PAGE_BYTES))?,
        ];

        let domain = kfail(vtd.create_domain(VTD_VIRTIO_9P_DOMAIN_ID))?;
        for (idx, page) in dma_pages.iter().enumerate() {
            let page_iova = VIRTIO_9P_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_9P_DMA_PAGE_BYTES as u64);
            kfail(domain.map_iova_4k(page_iova, page.iova(), true, true))?;
        }
        kfail(vtd.attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain))?;
        if kfail(vtd.fault_status())? != 0 { return Err(KernReturn::Failure); }

        let slpt_verified = !vtd.is_passthrough() && (0..VIRTIO_9P_DMA_PAGES).all(|idx| {
            domain.translate_iova(VIRTIO_9P_DMA_IOVA_BASE + (idx as u64) * (VIRTIO_9P_DMA_PAGE_BYTES as u64))
                == Some(dma_pages[idx].iova())
        });
        let phys_addrs = [dma_pages[0].iova(), dma_pages[1].iova(), dma_pages[2].iova(), dma_pages[3].iova()];
        let passthrough_opt = if vtd.is_passthrough() { Some(phys_addrs) } else { None };

        let mut hw = Virtio9pHwState {
            bar4: Virtio9pAperture::Mmio(bar4_mmio), separate_notify_bar, layout,
            _dma_pages: dma_pages, dma_ios: Some(dma_ios), shadow_dma: None, passive_ram: None,
            _vtd_domain: Some(domain), page_bus_addrs: Self::default_vtd_bus_addrs(),
            qsize: 0, q_notify_off: 0, avail_idx: 0, last_used_idx: 0, next_pair_idx: 0,
            next_rpc_tag: 1, last_cfg: Virtio9pConfigWire::qemu_default(),
            last_vtd_fsts: 0, snap: Virtio9pTelemetry::zeroed(),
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
        Self::probe_and_init_virtio_9p(dev, vtd)
    }

    pub fn from_mmio_for_test(bar4: IoMem) -> Result<Arc<Self>, KernReturn> {
        if bar4.len() < VIRTIO_9P_MIN_MMIO_BYTES { return Err(KernReturn::NotSupported); }
        let mut layout = if bar4.len() >= VIRTIO_9P_BAR4_MMIO_BYTES {
            Virtio9pBarLayout::full_16k()
        } else {
            Virtio9pBarLayout::compact_4k()
        };
        layout.bar_bytes = bar4.len();
        let default_cfg = Virtio9pConfigWire::qemu_default();
        if kfail(bar4.read_u16(layout.device_off + VIRTIO_9P_CFG_TAG_LEN_OFFSET))? == 0 {
            seed_compact_4k_bar4_window(&bar4, &default_cfg, layout.device_off, layout.notify_off)?;
        }
        let mut buf = [0u8; Virtio9pConfigWire::SIZE];
        for (i, dst) in buf.iter_mut().enumerate() {
            *dst = kfail(bar4.read_u8(layout.device_off + i))?;
        }
        let seeded_cfg = Virtio9pConfigWire::decode(&buf).unwrap_or(default_cfg);
        Self::from_test_aperture(
            VIRTIO_9P_SECONDARY_BUS_DEFAULT,
            Virtio9pAperture::Mmio(Revocable::new(bar4)),
            layout,
            Some(PassiveRamVirtio9pState::new(seeded_cfg)),
        )
    }

    pub fn from_simulated_for_test(pci_bus: u8) -> Result<Arc<Self>, KernReturn> {
        let sim = SimulatedVirtio9pBar4::new(Virtio9pConfigWire::qemu_default(), None);
        Self::from_test_aperture(pci_bus, Virtio9pAperture::Simulated(sim), Virtio9pBarLayout::full_16k(), None)
    }

    pub fn from_simulated_with_mode_for_test(
        pci_bus: u8, mount_tag: &[u8], attach_lerror: Option<u32>,
    ) -> Result<Arc<Self>, KernReturn> {
        let cfg = Virtio9pConfigWire::from_tag_bytes(mount_tag);
        let sim = SimulatedVirtio9pBar4::new(cfg, attach_lerror);
        Self::from_test_aperture(pci_bus, Virtio9pAperture::Simulated(sim), Virtio9pBarLayout::full_16k(), None)
    }

    #[inline] pub fn bdf(&self) -> PciBdf { self.bdf }
    #[inline] pub fn pci_bus(&self) -> u8 { self.telemetry_seqlock.read().pci_bus }
    #[inline] pub fn pci_bus_number(&self) -> u8 { self.pci_bus() }
    #[inline] pub fn pci_source_id(&self) -> u16 { ((self.bdf.bus as u16) << 8) | ((self.bdf.device as u16) << 3) | (self.bdf.function as u16) }
    #[inline] pub fn mount_tag_bytes(&self) -> [u8; VIRTIO_9P_MOUNT_TAG_BUF_BYTES] { self.telemetry_seqlock.read().mount_tag }
    #[inline] pub fn mount_tag_len(&self) -> u8 { self.telemetry_seqlock.read().mount_tag_len }
    #[inline] pub fn negotiated_msize(&self) -> u32 { self.telemetry_seqlock.read().negotiated_msize }
    #[inline] pub fn bar4_len_bytes(&self) -> u64 { self.telemetry_seqlock.read().bar4_len_bytes }
    #[inline] pub fn dma_iova_base(&self) -> u64 { self.telemetry_seqlock.read().iova_base }
    #[inline] pub fn vtd_domain_id(&self) -> u16 { self.telemetry_seqlock.read().vtd_domain_id }
    #[inline] pub fn completed_rpcs(&self) -> u32 { self.telemetry_seqlock.read().completed_rpcs }
    #[inline] pub fn rpcs_completed(&self) -> u32 { self.completed_rpcs() }
    #[inline] pub fn mapped_bar_index(&self) -> usize { self.bar_index }
    #[inline] pub fn is_compact_4k_mmio(&self) -> bool { self.state.lock().layout.compact_4k }
    #[inline] pub fn is_vtd_iova_active(&self) -> bool { self.vtd_iova_active }
    #[inline] pub fn last_vtd_fsts(&self) -> u32 { self.state.lock().last_vtd_fsts }
    #[inline] pub fn last_root_qid(&self) -> P9QidWire { self.telemetry_seqlock.read().last_root_qid }
    #[inline] pub fn page_bus_addrs(&self) -> [u64; VIRTIO_9P_DMA_PAGES] { self.state.lock().page_bus_addrs }
    #[inline] pub fn telemetry_snapshot(&self) -> Virtio9pTelemetry { self.telemetry_seqlock.read() }
    #[inline] pub fn telemetry_sequence(&self) -> u64 { self.telemetry_seqlock.sequence() }

    pub fn mount_tag_str(&self) -> String {
        let t = self.telemetry_seqlock.read();
        let len = (t.mount_tag_len as usize).min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
        String::from_utf8_lossy(&t.mount_tag[..len]).into_owned()
    }

    /// Returns `(pci_bus, mount_tag_16b, mount_tag_len, negotiated_msize, bar4_len_bytes, dma_iova_base)`.
    #[inline]
    pub fn controller_info(&self) -> (u8, [u8; 16], u8, u32, u64, u64) {
        let t = self.telemetry_seqlock.read();
        (t.pci_bus, t.mount_tag, t.mount_tag_len, t.negotiated_msize, t.bar4_len_bytes, t.iova_base)
    }

    pub fn read_config_dma_mirror(&self) -> Result<Virtio9pConfigWire, KernReturn> {
        let mut raw = [0u8; Virtio9pConfigWire::SIZE];
        self.state.lock().read_dma_page(VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX, VIRTIO_9P_CFG_MIRROR_DMA_OFFSET, &mut raw)?;
        Virtio9pConfigWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_req_header_dma(&self) -> Result<P9HeaderWire, KernReturn> {
        let mut raw = [0u8; P9HeaderWire::SIZE];
        self.state.lock().read_dma_page(VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX, VIRTIO_9P_REQ_DMA_OFFSET, &mut raw)?;
        P9HeaderWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    pub fn read_last_resp_header_dma(&self) -> Result<P9HeaderWire, KernReturn> {
        let mut raw = [0u8; P9HeaderWire::SIZE];
        self.state.lock().read_dma_page(VIRTIO_9P_DMA_PAYLOAD_PAGE_IDX, VIRTIO_9P_RESP_DMA_OFFSET, &mut raw)?;
        P9HeaderWire::decode(&raw).ok_or(KernReturn::Failure)
    }

    fn audit_vtd_clean(&self, st: &mut Virtio9pHwState) -> Result<(), KernReturn> {
        if let Some(ref vtd) = self.vtd {
            let fsts = kfail(vtd.fault_status())?;
            st.last_vtd_fsts = fsts;
            if fsts != 0 { return Err(KernReturn::Failure); }
        }
        Ok(())
    }

    /// Executes live `9P2000.L` IPC Tag RPC probes over Split Virtqueue `0` under VT-d Domain `41`:
    /// - `op == 1`: `P9_TVERSION` -> `P9_RVERSION` (`msize <= 8192`, `"9P2000.L"`).
    /// - `op == 2`: `P9_TVERSION` + `P9_TATTACH` (`fid = 1`) + conditional `P9_TCLUNK` (`fid = 1`).
    /// Returns `Ok((negotiated_msize, completed_rpcs, non_zero_digest64))`.
    pub fn submit_rpc_probe(
        &self, op: u32, requested_msize: u32, probe_cookie: u64,
    ) -> Result<(u32, u32, u64), KernReturn> {
        let wire_msize = normalize_requested_msize(requested_msize).ok_or(KernReturn::InvalidArgument)?;
        match op {
            VIRTIO_9P_PROBE_OP_TVERSION => {
                let mut st = self.state.lock();
                let mut rver_buf = [0u8; VIRTIO_9P_RESP_MAX_BYTES];
                let (rver, rver_len) = st.execute_tversion_vq0(wire_msize, &mut rver_buf)?;
                self.audit_vtd_clean(&mut st)?;

                let tag_len = (st.snap.mount_tag_len as usize).min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
                let digest = compute_p9_rpc_digest(&st.snap.mount_tag[..tag_len], &[&rver_buf[..rver_len]], probe_cookie);
                st.snap.negotiated_msize = rver.msize;
                st.snap.completed_rpcs = st.snap.completed_rpcs.saturating_add(1);
                st.snap.last_probe_op = op;
                st.snap.last_reply_ptype = P9_RVERSION;
                st.snap.last_probe_digest = digest;
                self.telemetry_seqlock.write(st.snap);
                Ok((rver.msize, st.snap.completed_rpcs, digest))
            }
            VIRTIO_9P_PROBE_OP_ATTACH_CLUNK => {
                let mut st = self.state.lock();
                let mut rver_buf = [0u8; VIRTIO_9P_RESP_MAX_BYTES];
                let (rver, rver_len) = st.execute_tversion_vq0(wire_msize, &mut rver_buf)?;
                self.audit_vtd_clean(&mut st)?;
                let mut added_rpcs = 1u32;

                let attach_tag = st.alloc_rpc_tag();
                let tatt = P9TattachWire::new_root(attach_tag, P9_DEFAULT_ROOT_FID);
                let mut ratt_buf = [0u8; VIRTIO_9P_RESP_MAX_BYTES];
                let (ratt_hdr, ratt_len) = st.execute_p9_pdu_vq0(&tatt.encode(), attach_tag, &mut ratt_buf)?;
                self.audit_vtd_clean(&mut st)?;
                added_rpcs += 1;

                let mut last_ptype = ratt_hdr.ptype;
                let mut rclk_buf = [0u8; VIRTIO_9P_RESP_MAX_BYTES];
                let mut rclk_len = 0usize;
                if ratt_hdr.ptype == P9_RATTACH {
                    if ratt_len >= P9_RATTACH_WIRE_BYTES {
                        if let Some(qid) = P9QidWire::decode(&ratt_buf[P9_HEADER_BYTES..P9_RATTACH_WIRE_BYTES]) {
                            st.snap.last_root_qid = qid;
                        }
                    }
                    let clunk_tag = st.alloc_rpc_tag();
                    let tclk = P9TclunkWire::new(clunk_tag, P9_DEFAULT_ROOT_FID);
                    let (rclk_hdr, clen) = st.execute_p9_pdu_vq0(&tclk.encode(), clunk_tag, &mut rclk_buf)?;
                    self.audit_vtd_clean(&mut st)?;
                    added_rpcs += 1;
                    rclk_len = clen;
                    last_ptype = rclk_hdr.ptype;
                }

                let tag_len = (st.snap.mount_tag_len as usize).min(VIRTIO_9P_MOUNT_TAG_BUF_BYTES);
                let digest = compute_p9_rpc_digest(
                    &st.snap.mount_tag[..tag_len],
                    &[&rver_buf[..rver_len], &ratt_buf[..ratt_len], &rclk_buf[..rclk_len]],
                    probe_cookie,
                );
                st.snap.negotiated_msize = rver.msize;
                st.snap.completed_rpcs = st.snap.completed_rpcs.saturating_add(added_rpcs);
                st.snap.last_probe_op = op;
                st.snap.last_reply_ptype = last_ptype;
                st.snap.last_probe_digest = digest;
                self.telemetry_seqlock.write(st.snap);
                Ok((rver.msize, st.snap.completed_rpcs, digest))
            }
            _ => Err(KernReturn::InvalidArgument),
        }
    }

    pub fn enable_msix_interrupt_vector(&self, apic_id: u8, vector: u8) -> Result<(usize, u8), KernReturn> {
        let dev = self.pci_dev.as_ref().ok_or(KernReturn::NotSupported)?;
        let (cap_off, bir) = kfail(dev.enable_msix_entry(0, apic_id, vector))?;
        let mut st = self.state.lock();
        let c_off = st.layout.common_off;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_SELECT, VIRTIO_9P_VQ_REQUESTS)?;
        st.bar4.write_u16(c_off + COMMON_CFG_Q_MSIX, 0)?;
        if st.bar4.read_u16(c_off + COMMON_CFG_Q_MSIX)? == VIRTIO_MSI_NO_VECTOR {
            return Err(KernReturn::Failure);
        }
        Ok((cap_off, bir))
    }

    pub fn format_summary(&self) -> String {
        let t = self.telemetry_snapshot();
        let tag_s = self.mount_tag_str();
        format!(
            "online={} vtd_domain={} sid=0x{:04x} iova_active={} pci_bus={} iova_base=0x{:x} bar4_bytes={} mount_tag={} tag_len={} msize={} rpcs={} last_op={} last_ptype={} seqlock_seq={}",
            u8::from(t.online), t.vtd_domain_id, self.pci_source_id(),
            u8::from(self.vtd_iova_active), t.pci_bus, t.iova_base, t.bar4_len_bytes,
            tag_s, t.mount_tag_len, t.negotiated_msize, t.completed_rpcs, t.last_probe_op,
            t.last_reply_ptype, self.telemetry_sequence(),
        )
    }
}

#[inline]
pub fn probe_and_init_virtio_9p(
    dev: &Arc<PciDevice>, vtd: &Arc<IntelVtdEngine>,
) -> Result<Arc<PciVirtio9pController>, KernReturn> {
    PciVirtio9pController::probe_and_init_virtio_9p(dev, vtd)
}

impl ServiceInstance for PciVirtio9pController {
    fn class_name(&self) -> &'static str { IOREG_VIRTIO_9P_CLASS }

    fn export_properties(&self, out: &mut PropMap) {
        let t = self.telemetry_snapshot();
        out.insert("CFBundleIdentifier", OsValue::string(IOREG_VIRTIO_9P_BUNDLE_ID));
        out.insert("IOClass", OsValue::string(IOREG_VIRTIO_9P_CLASS));
        out.insert("Transport", OsValue::string(IOREG_VIRTIO_9P_TRANSPORT));
        out.insert("Online", OsValue::Bool(t.online));
        out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        out.insert("VtdIovaActive", OsValue::Bool(self.vtd_iova_active));
        out.insert("VtdIovaBase", OsValue::u64(t.iova_base));
        out.insert("PciSecondaryBus", OsValue::u64(t.pci_bus as u64));
        out.insert("PciSourceId", OsValue::u64(self.pci_source_id() as u64));
        out.insert("Bar4LenBytes", OsValue::u64(t.bar4_len_bytes));
        out.insert("MountTag", OsValue::string(&self.mount_tag_str()));
        out.insert("MountTagLen", OsValue::u64(t.mount_tag_len as u64));
        out.insert("NegotiatedMsize", OsValue::u64(t.negotiated_msize as u64));
        out.insert("CompletedRpcs", OsValue::u64(t.completed_rpcs as u64));
        out.insert("LastProbeDigest", OsValue::u64(t.last_probe_digest));
    }
}

/// `rio-kit` PCIe `Driver<PciBus>` (`BusDriver<PciBus>`) binding OASIS VirtIO 1.2 `virtio-9p-pci`
/// (`1af4:1049`) and publishing `AppleVirtIO9PTransport` in `IoRegistry`.
pub struct PciVirtio9pDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_ctrl: IrqSpinLock<Option<Arc<PciVirtio9pController>>>,
}

pub type Virtio9pPciDriver = PciVirtio9pDriver;

impl PciVirtio9pDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self { vtd, bound_ctrl: IrqSpinLock::new(None) })
    }

    pub fn controller(&self) -> Option<Arc<PciVirtio9pController>> { self.bound_ctrl.lock().clone() }
}

impl Driver<PciBus> for PciVirtio9pDriver {
    fn driver_name(&self) -> &'static str { IOREG_VIRTIO_9P_DRIVER_NAME }
    fn bundle_id(&self) -> &'static str { IOREG_VIRTIO_9P_BUNDLE_ID }
    fn match_rules(&self) -> &[PciMatchRule] { &VIRTIO_9P_PCI_MATCH_RULES }

    fn probe(&self, dev: &Arc<PciDevice>) -> Result<Arc<dyn ServiceInstance>, KernReturn> {
        let ctrl = PciVirtio9pController::probe_and_init_virtio_9p(dev, &self.vtd)?;
        *self.bound_ctrl.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
