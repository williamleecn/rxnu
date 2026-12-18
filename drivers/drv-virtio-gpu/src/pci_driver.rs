//! PCIe `Driver<PciBus>` probe & Intel VT-d DMA ring initialization for `virtio-gpu-pci` (`1af4:1050`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use bus_pcie::{
    PciBus, PciDevice, PciMatchRule, VIRTIO_PCI_CAP_COMMON_CFG, VIRTIO_PCI_CAP_DEVICE_CFG,
    VIRTIO_PCI_CAP_NOTIFY_CFG,
};
use rio_kit::{Driver, ServiceInstance};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::mm::{alloc_frame, PAGE_SIZE};
use rxnu_hal::sync::IrqSpinLock;
use rxnu_mach::KernReturn;

use crate::edid::{
    decode_edid_response, encode_get_edid, parse_vesa_edid, synthesize_vesa_edid_128,
};
use crate::hw::{VirtioGpuController, VirtioGpuHwState};
use crate::{
    decode_display_info_primary, encode_get_display_info, VirtioGpuCtrlHdr,
    VIRTIO_F_ACCESS_PLATFORM_HI, VIRTIO_F_VERSION_1_HI, VIRTIO_GPU_CONTROLQ_INDEX,
    VIRTIO_GPU_CURSORQ_INDEX, VIRTIO_GPU_CURSOR_IOVA_BASE, VIRTIO_GPU_CURSOR_PAGES,
    VIRTIO_GPU_DISPLAY_INFO_RESP_LEN, VIRTIO_GPU_EDID_RESP_LEN, VIRTIO_GPU_EXTRA_CMD_PAGES,
    VIRTIO_GPU_F_EDID_LO, VIRTIO_GPU_IOVA_BASE, VIRTIO_GPU_PCI_MATCH_TABLE,
    VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_VTD_DOMAIN_ID, VIRTIO_STATUS_ACKNOWLEDGE,
    VIRTIO_STATUS_DRIVER, VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK,
};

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
        let cursor_ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cursor_cmd_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let mut cursor_img_frames = Vec::with_capacity(VIRTIO_GPU_CURSOR_PAGES);
        for _ in 0..VIRTIO_GPU_CURSOR_PAGES {
            cursor_img_frames.push(alloc_frame().map_err(|_| KernReturn::NoSpace)?);
        }
        let mut cmd_extra_frames = Vec::with_capacity(VIRTIO_GPU_EXTRA_CMD_PAGES);
        let mut cmd_extra_ios = Vec::with_capacity(VIRTIO_GPU_EXTRA_CMD_PAGES);
        for _ in 0..VIRTIO_GPU_EXTRA_CMD_PAGES {
            let f = alloc_frame().map_err(|_| KernReturn::NoSpace)?;
            let io = IoMem::from_phys_range(f.phys_addr(), PAGE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            cmd_extra_frames.push(f);
            cmd_extra_ios.push(io);
        }

        let ctrl_ring_io =
            IoMem::from_phys_range(ctrl_ring_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let cmd_buf_io =
            IoMem::from_phys_range(cmd_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let resp_buf_io =
            IoMem::from_phys_range(resp_buf_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;
        let cursor_ring_io = IoMem::from_phys_range(cursor_ring_dma.iova(), 4096)
            .map_err(|_| KernReturn::Failure)?;
        let cursor_cmd_io =
            IoMem::from_phys_range(cursor_cmd_dma.iova(), 4096).map_err(|_| KernReturn::Failure)?;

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
        domain
            .map_iova_4k(
                VIRTIO_GPU_CURSOR_IOVA_BASE,
                cursor_ring_dma.iova(),
                true,
                true,
            )
            .map_err(|_| KernReturn::Failure)?;
        domain
            .map_iova_4k(
                VIRTIO_GPU_CURSOR_IOVA_BASE + 0x1000,
                cursor_cmd_dma.iova(),
                true,
                false,
            )
            .map_err(|_| KernReturn::Failure)?;
        for (idx, frame) in cmd_extra_frames.iter().enumerate() {
            domain
                .map_iova_4k(
                    VIRTIO_GPU_IOVA_BASE + 0x3000 + (idx as u64) * (PAGE_SIZE as u64),
                    frame.phys_addr(),
                    true,
                    false,
                )
                .map_err(|_| KernReturn::Failure)?;
        }
        for (idx, frame) in cursor_img_frames.iter().enumerate() {
            domain
                .map_iova_4k(
                    VIRTIO_GPU_CURSOR_IOVA_BASE + 0x2000 + (idx as u64) * (PAGE_SIZE as u64),
                    frame.phys_addr(),
                    true,
                    false,
                )
                .map_err(|_| KernReturn::Failure)?;
        }
        self.vtd
            .attach_pci_device(dev.bdf.bus, dev.bdf.device, dev.bdf.function, &domain)
            .map_err(|_| KernReturn::Failure)?;

        let (
            num_scanouts,
            q0_notify_off,
            eff_qsz,
            cursorq_enabled,
            q1_notify_off,
            cursor_qsz,
            use_vtd_iova,
            edid_negotiated,
        ) = {
            let mmio = common_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(c_off + 0x14, VIRTIO_STATUS_ACKNOWLEDGE)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u8(
                c_off + 0x14,
                VIRTIO_STATUS_ACKNOWLEDGE | VIRTIO_STATUS_DRIVER,
            )
            .map_err(|_| KernReturn::Failure)?;

            mmio.write_u32(c_off, 0).map_err(|_| KernReturn::Failure)?;
            let feat_lo = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            let neg_lo = feat_lo & VIRTIO_GPU_F_EDID_LO;
            mmio.write_u32(c_off, 1).map_err(|_| KernReturn::Failure)?;
            let feat_hi = mmio.read_u32(c_off + 0x04).map_err(|_| KernReturn::Failure)?;
            let neg_hi = feat_hi & (VIRTIO_F_VERSION_1_HI | VIRTIO_F_ACCESS_PLATFORM_HI);
            let iova_active =
                !self.vtd.is_passthrough() && (neg_hi & VIRTIO_F_ACCESS_PLATFORM_HI) != 0;

            mmio.write_u32(c_off + 0x08, 0).map_err(|_| KernReturn::Failure)?;
            mmio.write_u32(c_off + 0x0C, neg_lo)
                .map_err(|_| KernReturn::Failure)?;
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

            // Configure Queue 0 (`controlq`)
            mmio.write_u16(c_off + 0x16, VIRTIO_GPU_CONTROLQ_INDEX)
                .map_err(|_| KernReturn::Failure)?;
            let hw_max_q0 = mmio.read_u16(c_off + 0x18).map_err(|_| KernReturn::Failure)?;
            let req_q0 = hw_max_q0.clamp(2, 64);
            mmio.write_u16(c_off + 0x18, req_q0)
                .map_err(|_| KernReturn::Failure)?;
            let qsz0 = mmio
                .read_u16(c_off + 0x18)
                .map_err(|_| KernReturn::Failure)?
                .clamp(2, 64);
            let noff0 = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
            let ring0_base = if iova_active {
                VIRTIO_GPU_IOVA_BASE
            } else {
                ctrl_ring_dma.iova()
            };
            mmio.write_u64(c_off + 0x20, ring0_base)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x28, ring0_base + 0x400)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u64(c_off + 0x30, ring0_base + 0x800)
                .map_err(|_| KernReturn::Failure)?;
            mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;

            // Configure Queue 1 (`cursorq`)
            let num_queues = mmio.read_u16(c_off + 0x12).unwrap_or(1);
            let mut has_q1 = false;
            let mut noff1 = 0u16;
            let mut qsz1 = 8u16;
            if num_queues > VIRTIO_GPU_CURSORQ_INDEX {
                mmio.write_u16(c_off + 0x16, VIRTIO_GPU_CURSORQ_INDEX)
                    .map_err(|_| KernReturn::Failure)?;
                let hw_max_q1 = mmio.read_u16(c_off + 0x18).map_err(|_| KernReturn::Failure)?;
                if hw_max_q1 >= 2 {
                    let req_q1 = hw_max_q1.clamp(2, 64);
                    mmio.write_u16(c_off + 0x18, req_q1)
                        .map_err(|_| KernReturn::Failure)?;
                    qsz1 = mmio
                        .read_u16(c_off + 0x18)
                        .map_err(|_| KernReturn::Failure)?
                        .clamp(2, 64);
                    noff1 = mmio.read_u16(c_off + 0x1E).map_err(|_| KernReturn::Failure)?;
                    let ring1_base = if iova_active {
                        VIRTIO_GPU_CURSOR_IOVA_BASE
                    } else {
                        cursor_ring_dma.iova()
                    };
                    mmio.write_u64(c_off + 0x20, ring1_base)
                        .map_err(|_| KernReturn::Failure)?;
                    mmio.write_u64(c_off + 0x28, ring1_base + 0x400)
                        .map_err(|_| KernReturn::Failure)?;
                    mmio.write_u64(c_off + 0x30, ring1_base + 0x800)
                        .map_err(|_| KernReturn::Failure)?;
                    mmio.write_u16(c_off + 0x1C, 1).map_err(|_| KernReturn::Failure)?;
                    has_q1 = true;
                }
            }

            mmio.write_u8(c_off + 0x14, st_feat | VIRTIO_STATUS_DRIVER_OK)
                .map_err(|_| KernReturn::Failure)?;

            let d_mmio = dev_bar_mmio.try_access().ok_or(KernReturn::Failure)?;
            let scanouts = d_mmio
                .read_u32(d_off + 0x08)
                .map_err(|_| KernReturn::Failure)?
                .max(1);
            (
                scanouts,
                noff0,
                qsz0,
                has_q1,
                noff1,
                qsz1,
                iova_active,
                (neg_lo & VIRTIO_GPU_F_EDID_LO) != 0,
            )
        };

        let notify_off_bytes = (notify_cap.offset as usize)
            + (q0_notify_off as usize) * (notify_cap.notify_off_multiplier as usize);
        let cursor_notify_off_bytes = (notify_cap.offset as usize)
            + (q1_notify_off as usize) * (notify_cap.notify_off_multiplier as usize);
        let cmd_dma_addr = if use_vtd_iova {
            VIRTIO_GPU_IOVA_BASE + 0x1000
        } else {
            cmd_buf_dma.iova()
        };
        let cmd_extra_dma_addrs: Vec<u64> = cmd_extra_frames
            .iter()
            .enumerate()
            .map(|(idx, f)| {
                if use_vtd_iova {
                    VIRTIO_GPU_IOVA_BASE + 0x3000 + (idx as u64) * (PAGE_SIZE as u64)
                } else {
                    f.phys_addr()
                }
            })
            .collect();
        let resp_dma_addr = if use_vtd_iova {
            VIRTIO_GPU_IOVA_BASE + 0x2000
        } else {
            resp_buf_dma.iova()
        };
        let cursor_cmd_dma_addr = if use_vtd_iova {
            VIRTIO_GPU_CURSOR_IOVA_BASE + 0x1000
        } else {
            cursor_cmd_dma.iova()
        };

        let default_edid = synthesize_vesa_edid_128(1280, 800);
        let mut hw_state = VirtioGpuHwState {
            notify_bar_mmio,
            notify_off_bytes,
            cursor_notify_off_bytes,
            _ctrl_ring_dma: ctrl_ring_dma,
            ctrl_ring_io,
            cmd_dma_addr,
            _cmd_buf_dma: cmd_buf_dma,
            cmd_buf_io,
            _cmd_extra_frames: cmd_extra_frames,
            cmd_extra_dma_addrs,
            cmd_extra_ios,
            resp_dma_addr,
            _resp_buf_dma: resp_buf_dma,
            resp_buf_io,
            _cursor_ring_dma: cursor_ring_dma,
            cursor_ring_io,
            cursor_cmd_dma_addr,
            _cursor_cmd_dma: cursor_cmd_dma,
            cursor_cmd_io,
            cursor_img_frames,
            cursorq_enabled,
            cursor_queue_size: cursor_qsz,
            cursor_avail_idx: 0,
            cursor_last_used_idx: 0,
            vtd_domain: domain,
            use_vtd_iova,
            queue_size: eff_qsz,
            avail_idx: 0,
            last_used_idx: 0,
            controlq_commands: 0,
            cursorq_commands: 0,
            scanout_flushes: 0,
            damage_rect_flushes: 0,
            dirty_flushes: 0,
            transferred_bytes: 0,
            saved_bytes: 0,
            page_flips: 0,
            active_resource_id: 0,
            backbuffer_resource_id: 0,
            double_buffered: false,
            cursor_resource_id: 0,
            cursor_x: 0,
            cursor_y: 0,
            registered_resources: BTreeMap::new(),
            display_width: 1280,
            display_height: 800,
            display_enabled: false,
            edid_negotiated,
            raw_edid: default_edid.to_vec(),
            parsed_edid: parse_vesa_edid(&default_edid).unwrap(),
            mode_switches: 0,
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
        if edid_negotiated {
            let edid_cmd = encode_get_edid(0);
            if let Ok(eresp) = VirtioGpuController::submit_controlq_locked(
                &mut hw_state,
                &edid_cmd,
                VIRTIO_GPU_EDID_RESP_LEN,
            ) {
                if let Ok(blob) = decode_edid_response(&eresp) {
                    if let Ok(parsed) = parse_vesa_edid(&blob) {
                        hw_state.raw_edid = blob;
                        hw_state.parsed_edid = parsed;
                    }
                }
            }
        }

        let ctrl = VirtioGpuController::from_probed(dev.bdf, num_scanouts, hw_state);
        *self.bound_gpu.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
