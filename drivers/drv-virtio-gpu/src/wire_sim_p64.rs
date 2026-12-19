#![forbid(unsafe_code)]

//! VirtIO-GPU 2D Resource/Scanout Wire Command Encoders & `SimulatedVirtioGpuRings`
//! Test Harness (extracted from `lib.rs`).

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::PciBdf;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

use crate::consts::*;
use crate::{edid, hw, VirtioGpuController, VirtioGpuCtrlHdr};

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D` (`40` bytes).
pub fn encode_resource_create_2d(
    resource_id: u32,
    format: u32,
    width: u32,
    height: u32,
) -> [u8; 40] {
    let mut out = [0u8; 40];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_CREATE_2D,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&resource_id.to_le_bytes());
    out[28..32].copy_from_slice(&format.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_UNREF` (`32` bytes).
pub fn encode_resource_unref(resource_id: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_UNREF,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING` (`32 + entries.len() * 16` bytes).
pub fn encode_resource_attach_backing(resource_id: u32, entries: &[(u64, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + entries.len() * 16);
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_ATTACH_BACKING,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(&resource_id.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for &(iova_addr, byte_len) in entries {
        out.extend_from_slice(&iova_addr.to_le_bytes());
        out.extend_from_slice(&byte_len.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }
    out
}

/// Encodes `VIRTIO_GPU_CMD_SET_SCANOUT` (`48` bytes).
pub fn encode_set_scanout(
    scanout_id: u32,
    resource_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_SET_SCANOUT,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..44].copy_from_slice(&scanout_id.to_le_bytes());
    out[44..48].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D` (`56` bytes).
pub fn encode_transfer_to_host_2d(
    resource_id: u32,
    offset: u64,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 56] {
    let mut out = [0u8; 56];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_TRANSFER_TO_HOST_2D,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..48].copy_from_slice(&offset.to_le_bytes());
    out[48..52].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_FLUSH` (`48` bytes).
pub fn encode_resource_flush(
    resource_id: u32,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
) -> [u8; 48] {
    let mut out = [0u8; 48];
    let hdr = VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_RESOURCE_FLUSH,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    };
    out[0..24].copy_from_slice(&hdr.encode());
    out[24..28].copy_from_slice(&x.to_le_bytes());
    out[28..32].copy_from_slice(&y.to_le_bytes());
    out[32..36].copy_from_slice(&width.to_le_bytes());
    out[36..40].copy_from_slice(&height.to_le_bytes());
    out[40..44].copy_from_slice(&resource_id.to_le_bytes());
    out
}

/// Computes the exact byte offset in a 2D BGRA backing surface for a damage rectangle `(rx, ry)`.
#[inline]
pub const fn compute_damage_rect_byte_offset(stride_bytes: u32, rx: u32, ry: u32) -> u64 {
    (ry as u64) * (stride_bytes as u64) + (rx as u64) * 4
}

/// Shared virtqueue DMA windows for external integration testing against a real `VirtioGpuController`.
pub struct SimulatedVirtioGpuRings {
    pub gpu: Arc<VirtioGpuController>,
    pub notify_io: IoMem,
    pub ctrl_ring_io: IoMem,
    pub cmd_page_ios: Vec<IoMem>,
    pub resp_io: IoMem,
    pub cursor_ring_io: IoMem,
    pub cursor_cmd_io: IoMem,
    _notify_frame: PhysFrame,
}

impl SimulatedVirtioGpuRings {
    pub fn new(display_width: u32, display_height: u32) -> Result<Self, KernReturn> {
        let map_page =
            |pa: u64| IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure);
        let notify_frame = alloc_frame().map_err(|_| KernReturn::NoSpace)?;
        let notify_bar = Revocable::new(map_page(notify_frame.phys_addr())?);
        let notify_io = map_page(notify_frame.phys_addr())?;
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
        let (mut cmd_extra_frames, mut cmd_extra_dma_addrs, mut cmd_extra_ios) =
            (Vec::new(), Vec::new(), Vec::new());
        let mut cmd_page_ios = vec![map_page(cmd_buf_dma.iova())?];
        for _ in 0..VIRTIO_GPU_EXTRA_CMD_PAGES {
            let f = alloc_frame().map_err(|_| KernReturn::NoSpace)?;
            cmd_extra_ios.push(map_page(f.phys_addr())?);
            cmd_page_ios.push(map_page(f.phys_addr())?);
            cmd_extra_dma_addrs.push(f.phys_addr());
            cmd_extra_frames.push(f);
        }
        let (ctrl_ring_dev, resp_dev) = (
            map_page(ctrl_ring_dma.iova())?,
            map_page(resp_buf_dma.iova())?,
        );
        let (cursor_ring_dev, cursor_cmd_dev) = (
            map_page(cursor_ring_dma.iova())?,
            map_page(cursor_cmd_dma.iova())?,
        );
        let default_edid = edid::synthesize_vesa_edid_128(display_width, display_height);
        let hw_state = hw::VirtioGpuHwState {
            notify_bar_mmio: notify_bar,
            notify_off_bytes: 0,
            cursor_notify_off_bytes: 4,
            ctrl_ring_io: map_page(ctrl_ring_dma.iova())?,
            cmd_dma_addr: cmd_buf_dma.iova(),
            cmd_buf_io: map_page(cmd_buf_dma.iova())?,
            resp_dma_addr: resp_buf_dma.iova(),
            resp_buf_io: map_page(resp_buf_dma.iova())?,
            cursor_ring_io: map_page(cursor_ring_dma.iova())?,
            cursor_cmd_dma_addr: cursor_cmd_dma.iova(),
            cursor_cmd_io: map_page(cursor_cmd_dma.iova())?,
            _ctrl_ring_dma: ctrl_ring_dma,
            _cmd_buf_dma: cmd_buf_dma,
            _cmd_extra_frames: cmd_extra_frames,
            cmd_extra_dma_addrs,
            cmd_extra_ios,
            _resp_buf_dma: resp_buf_dma,
            _cursor_ring_dma: cursor_ring_dma,
            _cursor_cmd_dma: cursor_cmd_dma,
            cursor_img_frames,
            cursorq_enabled: true,
            cursor_queue_size: 8,
            cursor_avail_idx: 0,
            cursor_last_used_idx: 0,
            vtd_domain: VtdDomain::new(VIRTIO_GPU_VTD_DOMAIN_ID, 4)
                .map_err(|_| KernReturn::Failure)?,
            use_vtd_iova: false,
            queue_size: 16,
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
            display_width,
            display_height,
            display_enabled: true,
            edid_negotiated: true,
            raw_edid: default_edid.to_vec(),
            parsed_edid: edid::parse_vesa_edid(&default_edid).unwrap(),
            mode_switches: 0,
        };
        let gpu = VirtioGpuController::from_probed(
            PciBdf {
                bus: 0,
                device: 3,
                function: 0,
            },
            1,
            hw_state,
        );
        Ok(Self {
            gpu,
            notify_io,
            ctrl_ring_io: ctrl_ring_dev,
            cmd_page_ios,
            resp_io: resp_dev,
            cursor_ring_io: cursor_ring_dev,
            cursor_cmd_io: cursor_cmd_dev,
            _notify_frame: notify_frame,
        })
    }
}
