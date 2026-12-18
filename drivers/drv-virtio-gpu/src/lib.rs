#![no_std]
#![forbid(unsafe_code)]

//! `drv-virtio-gpu` — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern `controlq` + `cursorq` Hardware Cursor, Double-Buffered Dirty-Tile
//! Compositor, Dual-Head UEFI GOP Live Scanout Mirror & Cross-Process Zero-Copy `IOSurfaceRoot` Service.

extern crate alloc;

pub mod consts;
pub mod dirty_rect;
pub mod edid;
pub mod gop_mirror;
pub mod hw;
pub mod iographics_bridge;
pub mod iosurface_legacy;
pub mod pci_driver;

pub use consts::*;
pub use dirty_rect::{
    coalesce_damage_rects_cap, diff_vram_words_dirty_rect, diff_vram_words_dirty_rects,
    DirtyBandAccumulator, TileSpanBoundingBoxBuilder, DIRTY_TILES_PER_ROW, DIRTY_TILE_WIDTH_PX,
};
pub use gop_mirror::{
    GopMirrorTelemetry, VirtioGopScanoutMirror, GOP_MIRROR_ACTIVE_VBL_STRIDE,
    GOP_MIRROR_IDLE_VBL_STRIDE, GOP_MIRROR_MAX_DAMAGE_RECTS,
};
pub use hw::{VirtioGpuController, VirtioGpuDriver, VirtioGpuTelemetry};
pub use iographics_bridge::{
    register_virtio_framebuffer_primary, register_virtio_iographics_stack, PublishedVirtioGraphics,
    VirtioAcceleratorBackend, VirtioFramebufferBackend,
};
pub use iosurface_legacy::{
    register_iosurface_root, register_iosurface_root_with_service, IoSurfaceRootService,
    IoSurfaceRootUserClient,
};

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::{PciBdf, PciMatchRule};
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::Revocable;
use rxnu_mach::KernReturn;

/// PCIe match table for modern VirtIO-GPU 2D adapters (`1af4:1050`).
pub const VIRTIO_GPU_PCI_MATCH_TABLE: [PciMatchRule; 1] = [PciMatchRule {
    vendor_id: Some(VIRTIO_GPU_VENDOR_ID),
    device_id: Some(VIRTIO_GPU_DEVICE_ID),
    class_code: None,
    subclass: None,
    prog_if: None,
}];

/// 24-byte `virtio_gpu_ctrl_hdr` wire header (`VirtIO 1.2 §5.7.6.7`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuCtrlHdr {
    pub cmd_type: u32,
    pub flags: u32,
    pub fence_id: u64,
    pub ctx_id: u32,
    pub ring_idx: u8,
}

impl VirtioGpuCtrlHdr {
    pub const SIZE: usize = 24;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut b = [0u8; Self::SIZE];
        b[0..4].copy_from_slice(&self.cmd_type.to_le_bytes());
        b[4..8].copy_from_slice(&self.flags.to_le_bytes());
        b[8..16].copy_from_slice(&self.fence_id.to_le_bytes());
        b[16..20].copy_from_slice(&self.ctx_id.to_le_bytes());
        b[20] = self.ring_idx;
        b
    }

    pub fn decode(b: &[u8]) -> Result<Self, KernReturn> {
        if b.len() < Self::SIZE {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Self {
            cmd_type: u32::from_le_bytes(b[0..4].try_into().unwrap()),
            flags: u32::from_le_bytes(b[4..8].try_into().unwrap()),
            fence_id: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            ctx_id: u32::from_le_bytes(b[16..20].try_into().unwrap()),
            ring_idx: b[20],
        })
    }
}

/// 16-byte `virtio_gpu_cursor_pos` wire structure (`VirtIO 1.2 §5.7.6.10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuCursorPos {
    pub scanout_id: u32,
    pub x: u32,
    pub y: u32,
}

/// 56-byte `virtio_gpu_update_cursor` wire structure (`VIRTIO_GPU_CMD_UPDATE_CURSOR` / `MOVE_CURSOR`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuUpdateCursor {
    pub hdr: VirtioGpuCtrlHdr,
    pub pos: VirtioGpuCursorPos,
    pub resource_id: u32,
    pub hot_x: u32,
    pub hot_y: u32,
}

impl VirtioGpuUpdateCursor {
    pub const SIZE: usize = VIRTIO_GPU_CURSOR_CMD_LEN;

    pub fn encode(&self) -> [u8; Self::SIZE] {
        let mut out = [0u8; Self::SIZE];
        out[0..24].copy_from_slice(&self.hdr.encode());
        out[24..28].copy_from_slice(&self.pos.scanout_id.to_le_bytes());
        out[28..32].copy_from_slice(&self.pos.x.to_le_bytes());
        out[32..36].copy_from_slice(&self.pos.y.to_le_bytes());
        out[40..44].copy_from_slice(&self.resource_id.to_le_bytes());
        out[44..48].copy_from_slice(&self.hot_x.to_le_bytes());
        out[48..52].copy_from_slice(&self.hot_y.to_le_bytes());
        out
    }

    pub fn decode(b: &[u8]) -> Result<Self, KernReturn> {
        if b.len() < Self::SIZE {
            return Err(KernReturn::IoBadArgument);
        }
        Ok(Self {
            hdr: VirtioGpuCtrlHdr::decode(&b[0..24])?,
            pos: VirtioGpuCursorPos {
                scanout_id: u32::from_le_bytes(b[24..28].try_into().unwrap()),
                x: u32::from_le_bytes(b[28..32].try_into().unwrap()),
                y: u32::from_le_bytes(b[32..36].try_into().unwrap()),
            },
            resource_id: u32::from_le_bytes(b[40..44].try_into().unwrap()),
            hot_x: u32::from_le_bytes(b[44..48].try_into().unwrap()),
            hot_y: u32::from_le_bytes(b[48..52].try_into().unwrap()),
        })
    }
}

/// Encodes `VIRTIO_GPU_CMD_UPDATE_CURSOR` (`56` bytes) for `cursorq` (`queue #1`).
pub fn encode_update_cursor(
    scanout_id: u32,
    x: u32,
    y: u32,
    resource_id: u32,
    hot_x: u32,
    hot_y: u32,
) -> [u8; 56] {
    VirtioGpuUpdateCursor {
        hdr: VirtioGpuCtrlHdr {
            cmd_type: VIRTIO_GPU_CMD_UPDATE_CURSOR,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            ring_idx: 0,
        },
        pos: VirtioGpuCursorPos { scanout_id, x, y },
        resource_id,
        hot_x,
        hot_y,
    }
    .encode()
}

/// Encodes `VIRTIO_GPU_CMD_MOVE_CURSOR` (`56` bytes) for `cursorq` (`queue #1`).
pub fn encode_move_cursor(scanout_id: u32, x: u32, y: u32, resource_id: u32) -> [u8; 56] {
    VirtioGpuUpdateCursor {
        hdr: VirtioGpuCtrlHdr {
            cmd_type: VIRTIO_GPU_CMD_MOVE_CURSOR,
            flags: 0,
            fence_id: 0,
            ctx_id: 0,
            ring_idx: 0,
        },
        pos: VirtioGpuCursorPos { scanout_id, x, y },
        resource_id,
        hot_x: 0,
        hot_y: 0,
    }
    .encode()
}

/// Synthesizes a `64x64` (`16,384`-byte) `B8G8R8A8_UNORM` hardware arrow cursor with alpha outline.
pub fn synthesize_arrow_cursor_64x64_bgra() -> Vec<u8> {
    let mut buf = vec![0u8; VIRTIO_GPU_CURSOR_BYTES];
    for y in 0..24usize {
        let span = if y < 17 { y + 1 } else { (24 - y).max(2) };
        for x in 0..span.min(18) {
            let is_border = x == 0 || x + 1 == span.min(18) || y == 0 || (y == 16 && x > 6);
            let px: [u8; 4] = if is_border {
                [0x10, 0x10, 0x10, 0xFF]
            } else {
                [0xFF, 0xFF, 0xFF, 0xFF]
            };
            let off = (y * 64 + x) * 4;
            buf[off..off + 4].copy_from_slice(&px);
        }
    }
    buf
}

/// Packs an arbitrary `width x height` `B8G8R8A8` cursor bitmap into a transparent-padded
/// `64x64` (`16,384`-byte) VirtIO-GPU hardware cursor buffer.
pub fn pack_cursor_64x64_bgra(width: u32, height: u32, bgra_pixels: &[u8]) -> Vec<u8> {
    if width == 0 || height == 0 || bgra_pixels.is_empty() {
        return synthesize_arrow_cursor_64x64_bgra();
    }
    let mut out = vec![0u8; VIRTIO_GPU_CURSOR_BYTES];
    let src_stride = (width as usize).saturating_mul(4);
    let copy_w = (width as usize).min(VIRTIO_GPU_CURSOR_WIDTH as usize);
    let copy_h = (height as usize).min(VIRTIO_GPU_CURSOR_HEIGHT as usize);
    let copy_row_bytes = copy_w.saturating_mul(4);
    let dst_stride = (VIRTIO_GPU_CURSOR_WIDTH as usize) * 4;
    for row in 0..copy_h {
        let src_start = row.saturating_mul(src_stride);
        if src_start >= bgra_pixels.len() {
            break;
        }
        let avail = (bgra_pixels.len() - src_start).min(copy_row_bytes);
        let dst_start = row * dst_stride;
        out[dst_start..dst_start + avail]
            .copy_from_slice(&bgra_pixels[src_start..src_start + avail]);
    }
    out
}

/// Encodes `VIRTIO_GPU_CMD_GET_DISPLAY_INFO` (`24` bytes).
pub fn encode_get_display_info() -> [u8; 24] {
    VirtioGpuCtrlHdr {
        cmd_type: VIRTIO_GPU_CMD_GET_DISPLAY_INFO,
        flags: 0,
        fence_id: 0,
        ctx_id: 0,
        ring_idx: 0,
    }
    .encode()
}

/// Decodes primary scanout `(width, height, enabled)` from `VIRTIO_GPU_RESP_OK_DISPLAY_INFO` (`408` bytes).
pub fn decode_display_info_primary(resp: &[u8]) -> Result<(u32, u32, bool), KernReturn> {
    if resp.len() < 48 {
        return Err(KernReturn::IoBadArgument);
    }
    let hdr = VirtioGpuCtrlHdr::decode(resp)?;
    if hdr.cmd_type != VIRTIO_GPU_RESP_OK_DISPLAY_INFO {
        return Err(KernReturn::Failure);
    }
    let raw_w = u32::from_le_bytes(resp[32..36].try_into().unwrap());
    let raw_h = u32::from_le_bytes(resp[36..40].try_into().unwrap());
    let enabled = u32::from_le_bytes(resp[40..44].try_into().unwrap()) != 0;
    let width = if raw_w > 0 { raw_w } else { 1280 };
    let height = if raw_h > 0 { raw_h } else { 800 };
    Ok((width, height, enabled))
}

/// Encodes `VIRTIO_GPU_CMD_RESOURCE_CREATE_2D` (`40` bytes).
pub fn encode_resource_create_2d(resource_id: u32, format: u32, width: u32, height: u32) -> [u8; 40] {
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
pub fn encode_resource_flush(resource_id: u32, x: u32, y: u32, width: u32, height: u32) -> [u8; 48] {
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
        let map_page = |pa: u64| IoMem::from_phys_range(pa, PAGE_SIZE).map_err(|_| KernReturn::Failure);
        let notify_frame = alloc_frame().map_err(|_| KernReturn::NoSpace)?;
        let notify_bar = Revocable::new(map_page(notify_frame.phys_addr())?);
        let notify_io = map_page(notify_frame.phys_addr())?;
        let ctrl_ring_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cmd_buf_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let resp_buf_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cursor_ring_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cursor_cmd_dma = DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let mut cursor_img_frames = Vec::with_capacity(VIRTIO_GPU_CURSOR_PAGES);
        for _ in 0..VIRTIO_GPU_CURSOR_PAGES {
            cursor_img_frames.push(alloc_frame().map_err(|_| KernReturn::NoSpace)?);
        }
        let (mut cmd_extra_frames, mut cmd_extra_dma_addrs, mut cmd_extra_ios) = (Vec::new(), Vec::new(), Vec::new());
        let mut cmd_page_ios = vec![map_page(cmd_buf_dma.iova())?];
        for _ in 0..VIRTIO_GPU_EXTRA_CMD_PAGES {
            let f = alloc_frame().map_err(|_| KernReturn::NoSpace)?;
            cmd_extra_ios.push(map_page(f.phys_addr())?);
            cmd_page_ios.push(map_page(f.phys_addr())?);
            cmd_extra_dma_addrs.push(f.phys_addr());
            cmd_extra_frames.push(f);
        }
        let (ctrl_ring_dev, resp_dev) = (map_page(ctrl_ring_dma.iova())?, map_page(resp_buf_dma.iova())?);
        let (cursor_ring_dev, cursor_cmd_dev) = (map_page(cursor_ring_dma.iova())?, map_page(cursor_cmd_dma.iova())?);
        let default_edid = edid::synthesize_vesa_edid_128(display_width, display_height);
        let hw_state = hw::VirtioGpuHwState {
            notify_bar_mmio: notify_bar, notify_off_bytes: 0, cursor_notify_off_bytes: 4,
            ctrl_ring_io: map_page(ctrl_ring_dma.iova())?, cmd_dma_addr: cmd_buf_dma.iova(),
            cmd_buf_io: map_page(cmd_buf_dma.iova())?, resp_dma_addr: resp_buf_dma.iova(),
            resp_buf_io: map_page(resp_buf_dma.iova())?, cursor_ring_io: map_page(cursor_ring_dma.iova())?,
            cursor_cmd_dma_addr: cursor_cmd_dma.iova(), cursor_cmd_io: map_page(cursor_cmd_dma.iova())?,
            _ctrl_ring_dma: ctrl_ring_dma, _cmd_buf_dma: cmd_buf_dma, _cmd_extra_frames: cmd_extra_frames,
            cmd_extra_dma_addrs, cmd_extra_ios, _resp_buf_dma: resp_buf_dma, _cursor_ring_dma: cursor_ring_dma,
            _cursor_cmd_dma: cursor_cmd_dma, cursor_img_frames, cursorq_enabled: true, cursor_queue_size: 8,
            cursor_avail_idx: 0, cursor_last_used_idx: 0,
            vtd_domain: VtdDomain::new(VIRTIO_GPU_VTD_DOMAIN_ID, 4).map_err(|_| KernReturn::Failure)?,
            use_vtd_iova: false, queue_size: 16, avail_idx: 0, last_used_idx: 0,
            controlq_commands: 0, cursorq_commands: 0, scanout_flushes: 0, damage_rect_flushes: 0,
            dirty_flushes: 0, transferred_bytes: 0, saved_bytes: 0,
            page_flips: 0, active_resource_id: 0, backbuffer_resource_id: 0, double_buffered: false,
            cursor_resource_id: 0, cursor_x: 0, cursor_y: 0, registered_resources: BTreeMap::new(),
            display_width, display_height, display_enabled: true, edid_negotiated: true,
            raw_edid: default_edid.to_vec(), parsed_edid: edid::parse_vesa_edid(&default_edid).unwrap(),
            mode_switches: 0,
        };
        let gpu = VirtioGpuController::from_probed(PciBdf { bus: 0, device: 3, function: 0 }, 1, hw_state);
        Ok(Self { gpu, notify_io, ctrl_ring_io: ctrl_ring_dev, cmd_page_ios, resp_io: resp_dev,
            cursor_ring_io: cursor_ring_dev, cursor_cmd_io: cursor_cmd_dev, _notify_frame: notify_frame })
    }
}
