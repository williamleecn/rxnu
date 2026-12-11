//! Stage M45 (`v8.0.0` GA) — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern Capabilities + ControlQ Virtqueue over Intel VT-d IOVA DMA + Zero-Copy
//! `IOSurface` 2D Hardware Scanout Engine!

use crate::{
    decode_display_info_primary, encode_get_display_info, encode_resource_attach_backing,
    encode_resource_create_2d, encode_resource_flush, encode_set_scanout,
    encode_transfer_to_host_2d, VirtioGpuCtrlHdr, VIRTIO_F_ACCESS_PLATFORM_HI,
    VIRTIO_F_VERSION_1_HI, VIRTIO_GPU_DISPLAY_INFO_RESP_LEN, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_IOVA_BASE, VIRTIO_GPU_PCI_MATCH_TABLE, VIRTIO_GPU_RESP_OK_DISPLAY_INFO,
    VIRTIO_GPU_RESP_OK_NODATA, VIRTIO_GPU_SURFACE_IOVA_BASE, VIRTIO_GPU_VTD_DOMAIN_ID,
    VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK,
    VIRTIO_STATUS_FEATURES_OK, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{
    PciBdf, PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::{IntelVtdEngine, VtdDomain};
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;
use rxnu_osserialize::{OsValue, PropMap};

struct VirtioGpuHwState {
    notify_bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    _ctrl_ring_dma: DmaCoherent<[u8; 4096]>,
    ctrl_ring_io: IoMem,
    cmd_dma_addr: u64,
    _cmd_buf_dma: DmaCoherent<[u8; 4096]>,
    cmd_buf_io: IoMem,
    resp_dma_addr: u64,
    _resp_buf_dma: DmaCoherent<[u8; 4096]>,
    resp_buf_io: IoMem,
    vtd_domain: VtdDomain,
    use_vtd_iova: bool,
    queue_size: u16,
    avail_idx: u16,
    last_used_idx: u16,
    controlq_commands: u64,
    scanout_flushes: u64,
    active_resource_id: u32,
    display_width: u32,
    display_height: u32,
    display_enabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuTelemetry {
    pub bdf: PciBdf,
    pub num_scanouts: u32,
    pub display_width: u32,
    pub display_height: u32,
    pub display_enabled: bool,
    pub use_vtd_iova: bool,
    pub controlq_commands: u64,
    pub scanout_flushes: u64,
    pub active_resource_id: u32,
}

pub struct VirtioGpuController {
    bdf: PciBdf,
    num_scanouts: u32,
    state: IrqSpinLock<VirtioGpuHwState>,
}

impl VirtioGpuController {
    pub fn bdf(&self) -> PciBdf {
        self.bdf
    }

    pub fn telemetry(&self) -> VirtioGpuTelemetry {
        let g = self.state.lock();
        VirtioGpuTelemetry {
            bdf: self.bdf,
            num_scanouts: self.num_scanouts,
            display_width: g.display_width,
            display_height: g.display_height,
            display_enabled: g.display_enabled,
            use_vtd_iova: g.use_vtd_iova,
            controlq_commands: g.controlq_commands,
            scanout_flushes: g.scanout_flushes,
            active_resource_id: g.active_resource_id,
        }
    }

    fn submit_controlq_locked(
        st: &mut VirtioGpuHwState,
        cmd_bytes: &[u8],
        resp_len: usize,
    ) -> Result<Vec<u8>, KernReturn> {
        if cmd_bytes.is_empty() || cmd_bytes.len() > 4096 || resp_len < 24 || resp_len > 4096 {
            return Err(KernReturn::IoBadArgument);
        }
        for (i, &b) in cmd_bytes.iter().enumerate() {
            st.cmd_buf_io
                .write_u8(i, b)
                .map_err(|_| KernReturn::Failure)?;
        }
        for i in 0..resp_len {
            st.resp_buf_io
                .write_u8(i, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        // Descriptor 0: outgoing command buffer (`VRING_DESC_F_NEXT -> 1`)
        st.ctrl_ring_io
            .write_u64(0, st.cmd_dma_addr)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u32(8, cmd_bytes.len() as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(12, VRING_DESC_F_NEXT)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(14, 1)
            .map_err(|_| KernReturn::Failure)?;

        // Descriptor 1: device-writable response buffer (`VRING_DESC_F_WRITE`)
        st.ctrl_ring_io
            .write_u64(16, st.resp_dma_addr)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u32(24, resp_len as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(28, VRING_DESC_F_WRITE)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(30, 0)
            .map_err(|_| KernReturn::Failure)?;

        let qsz = st.queue_size.max(2);
        let slot = (st.avail_idx % qsz) as usize;
        st.ctrl_ring_io
            .write_u16(0x404 + slot * 2, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.avail_idx = st.avail_idx.wrapping_add(1);
        let next_avail = st.avail_idx;
        st.ctrl_ring_io
            .write_u16(0x402, next_avail)
            .map_err(|_| KernReturn::Failure)?;

        {
            let mmio = st
                .notify_bar_mmio
                .try_access()
                .ok_or(KernReturn::Failure)?;
            mmio.write_u16(st.notify_off_bytes, 0)
                .map_err(|_| KernReturn::Failure)?;
        }

        for _ in 0..400_000 {
            let used_idx = st
                .ctrl_ring_io
                .read_u16(0x802)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.last_used_idx {
                st.last_used_idx = used_idx;
                st.controlq_commands += 1;
                let mut out = vec![0u8; resp_len];
                for (i, slot_b) in out.iter_mut().enumerate() {
                    *slot_b = st
                        .resp_buf_io
                        .read_u8(i)
                        .map_err(|_| KernReturn::Failure)?;
                }
                return Ok(out);
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn submit_expect_ok_nodata_locked(
        st: &mut VirtioGpuHwState,
        cmd_bytes: &[u8],
    ) -> Result<(), KernReturn> {
        let resp = Self::submit_controlq_locked(st, cmd_bytes, VirtioGpuCtrlHdr::SIZE)?;
        let hdr = VirtioGpuCtrlHdr::decode(&resp)?;
        if hdr.cmd_type != VIRTIO_GPU_RESP_OK_NODATA {
            return Err(KernReturn::Failure);
        }
        Ok(())
    }

    /// Maps `phys_pages` zero-copy into Intel VT-d Domain 7 and executes the complete 5-command
    /// VirtIO-GPU 2D hardware scanout pipeline:
    /// `RESOURCE_CREATE_2D -> RESOURCE_ATTACH_BACKING -> SET_SCANOUT -> TRANSFER_TO_HOST_2D -> RESOURCE_FLUSH`!
    pub fn present_iosurface_zero_copy(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
    ) -> Result<u64, KernReturn> {
        if width == 0 || height == 0 || phys_pages.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);
        let slot_window = ((resource_id as u64 - 1) & 0x1F) * 0x0100_0000;
        let base_iova = VIRTIO_GPU_SURFACE_IOVA_BASE + slot_window;

        let mut st = self.state.lock();
        for (idx, &pa) in phys_pages.iter().enumerate() {
            let page_iova = base_iova + (idx as u64) * (PAGE_SIZE as u64);
            st.vtd_domain
                .map_iova_4k(page_iova, pa & !0xFFFu64, true, false)
                .map_err(|_| KernReturn::Failure)?;
        }

        let sg_entries: Vec<(u64, u32)> = if st.use_vtd_iova {
            if phys_pages.len() <= 240 {
                phys_pages
                    .iter()
                    .enumerate()
                    .map(|(i, _)| (base_iova + (i as u64) * (PAGE_SIZE as u64), PAGE_SIZE as u32))
                    .collect()
            } else {
                vec![(base_iova, (phys_pages.len() * PAGE_SIZE) as u32)]
            }
        } else {
            phys_pages
                .iter()
                .take(240)
                .map(|&pa| (pa & !0xFFFu64, PAGE_SIZE as u32))
                .collect()
        };

        let create_cmd = encode_resource_create_2d(
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            pitch_pixels,
            height,
        );
        Self::submit_expect_ok_nodata_locked(&mut st, &create_cmd)?;

        let attach_cmd = encode_resource_attach_backing(resource_id, &sg_entries);
        Self::submit_expect_ok_nodata_locked(&mut st, &attach_cmd)?;

        let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;

        let transfer_cmd = encode_transfer_to_host_2d(resource_id, 0, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        let flush_cmd = encode_resource_flush(resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;

        st.active_resource_id = resource_id;
        st.scanout_flushes += 1;
        Ok(st.scanout_flushes)
    }
}

impl ServiceInstance for VirtioGpuController {
    fn class_name(&self) -> &'static str {
        "AppleVirtIOGPU"
    }

    fn export_properties(&self, out: &mut PropMap) {
        let tel = self.telemetry();
        out.insert("IOName", OsValue::string("virtio-gpu-2d"));
        out.insert("NumScanouts", OsValue::u64(tel.num_scanouts as u64));
        out.insert("DisplayWidth", OsValue::u64(tel.display_width as u64));
        out.insert("DisplayHeight", OsValue::u64(tel.display_height as u64));
        out.insert("DisplayEnabled", OsValue::Bool(tel.display_enabled));
        out.insert("VtdIovaActive", OsValue::Bool(tel.use_vtd_iova));
        out.insert("VtdDomainId", OsValue::u64(VIRTIO_GPU_VTD_DOMAIN_ID as u64));
        out.insert("VtdIovaBase", OsValue::u64(VIRTIO_GPU_IOVA_BASE));
        out.insert("ControlqCommands", OsValue::u64(tel.controlq_commands));
        out.insert("ScanoutFlushes", OsValue::u64(tel.scanout_flushes));
        out.insert("ActiveResourceId", OsValue::u64(tel.active_resource_id as u64));
    }
}

pub struct VirtioGpuDriver {
    vtd: Arc<IntelVtdEngine>,
    bound_gpu: IrqSpinLock<Option<Arc<VirtioGpuController>>>,
}

impl VirtioGpuDriver {
    pub fn new(vtd: Arc<IntelVtdEngine>) -> Arc<Self> {
        Arc::new(Self {
            vtd,
            bound_gpu: IrqSpinLock::new(None),
        })
    }

    pub fn controller(&self) -> Option<Arc<VirtioGpuController>> {
        self.bound_gpu.lock().clone()
    }
}

impl Driver<PciBus> for VirtioGpuDriver {
    fn driver_name(&self) -> &'static str {
        "AppleVirtIOGPUDriver"
    }

    fn bundle_id(&self) -> &'static str {
        "org.rxnu.driver.VirtioGpu2D"
    }

    fn match_rules(&self) -> &[PciMatchRule] {
        &VIRTIO_GPU_PCI_MATCH_TABLE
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
        let dev_cap = dev
            .find_virtio_pci_cap(VIRTIO_PCI_CAP_DEVICE_CFG)
            .map_err(|_| KernReturn::Failure)?
            .ok_or(KernReturn::NotSupported)?;

        let common_bar_mmio = dev
            .map_bar_mmio(common_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let notify_bar_mmio = dev
            .map_bar_mmio(notify_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;
        let dev_bar_mmio = dev
            .map_bar_mmio(dev_cap.bar as usize)
            .map_err(|_| KernReturn::Failure)?;

        let c_off = common_cap.offset as usize;
        let d_off = dev_cap.offset as usize;

        let ctrl_ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cmd_buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let resp_buf_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let ctrl_ring_io =
            IoMem::from_phys_range(ctrl_ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let cmd_buf_io =
            IoMem::from_phys_range(cmd_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let resp_buf_io =
            IoMem::from_phys_range(resp_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

        let domain = self
            .vtd
            .create_domain(VIRTIO_GPU_VTD_DOMAIN_ID)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_GPU_IOVA_BASE, ctrl_ring_dma.iova(), true, true)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_GPU_IOVA_BASE + 0x1000, cmd_buf_dma.iova(), true, false)
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(VIRTIO_GPU_IOVA_BASE + 0x2000, resp_buf_dma.iova(), false, true)
            .map_err(|_| KernReturn::Failure)?;
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (num_scanouts, q0_notify_off, eff_qsz, use_vtd_iova) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(
                c_off + 0x14,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            )
            .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active = (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x08, 1).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_hi)
                .map_err(|_| KernReturn::Failure)?;

            let st_feat =
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER | VIRTIO_STATUS_FEATURES_OK;
            mmio.write_u8(c_off + 0x14, st_feat)
                .map_err(|_| KernReturn::Failure)?;
            if (mmio.read_u8(c_off + 0x14).map_err(|_| KernReturn::Failure)?
                & VIRTIO_STATUS_FEATURES_OK)
                == 0
            {
                return Err(KernReturn::Failure);
            }

            // Configure Queue 0 (`controlq`) over Intel VT-d IOVA (when `VIRTIO_F_ACCESS_PLATFORM`) or physical DMA
            mmio.write_u16(c_off + 0x16, 0).map_err(|_| KernReturn::Failure)?;
            let hw_max_q = mmio.read_u16(c_off + 0x18).map_err(|_| KernReturn::Failure)?;
            let req_q = hw_max_q.clamp(2, 64);
            mmio.write_u16(c_off + 0x18, req_q)
                .map_err(|_| KernReturn::Failure)?;
            let qsz = mmio
                .read_u16(c_off + 0x18)
                .map_err(|_| KernReturn::Failure)?
                .clamp(2, 64);
            let noff = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            let ring_base = if iova_active {
                VIRTIO_GPU_IOVA_BASE
            } else {
                ctrl_ring_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring_base)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring_base + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring_base + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            mmio.write_u8(c_off + 0x14, st_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            let d_mmio = dev_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let scanouts = d_mmio
                .read_u32(d_off + 0x08)
                .map_err(|_| KernReturn::Failure)?
                .max(1);
            (scanouts, noff, qsz, iova_active)
        };

        let notify_off_bytes = (notify_cap.offset as usize)
            + (q0_notify_off as usize) * (notify_cap.notify_off_multiplier as usize);
        let cmd_dma_addr = if use_vtd_iova {
            VIRTIO_GPU_IOVA_BASE + 0x1000
        } else {
            cmd_buf_dma.iova()
        };
        let resp_dma_addr = if use_vtd_iova {
            VIRTIO_GPU_IOVA_BASE + 0x2000
        } else {
            resp_buf_dma.iova()
        };

        let mut hw_state = VirtioGpuHwState {
            notify_bar_mmio,
            notify_off_bytes,
            _ctrl_ring_dma: ctrl_ring_dma,
            ctrl_ring_io,
            cmd_dma_addr,
            _cmd_buf_dma: cmd_buf_dma,
            cmd_buf_io,
            resp_dma_addr,
            _resp_buf_dma: resp_buf_dma,
            resp_buf_io,
            vtd_domain: domain,
            use_vtd_iova,
            queue_size: eff_qsz,
            avail_idx: 0,
            last_used_idx: 0,
            controlq_commands: 0,
            scanout_flushes: 0,
            active_resource_id: 0,
            display_width: 1280,
            display_height: 800,
            display_enabled: false,
        };

        let disp_cmd = encode_get_display_info();
        if let Ok(resp) = VirtioGpuController::submit_controlq_locked(
            &mut hw_state,
            &disp_cmd,
            VIRTIO_GPU_DISPLAY_INFO_RESP_LEN,
        ) {
            if let Ok(hdr) = VirtioGpuCtrlHdr::decode(&resp) {
                if hdr.cmd_type == VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
                    if let Ok((w, h, en)) = decode_display_info_primary(&resp) {
                        hw_state.display_width = w;
                        hw_state.display_height = h;
                        hw_state.display_enabled = en;
                    }
                }
            }
        }

        let ctrl = Arc::new(VirtioGpuController {
            bdf: dev.bdf,
            num_scanouts,
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_gpu.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
