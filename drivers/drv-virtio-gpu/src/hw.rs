//! Stage M45..M49 (`v8.4.0`) — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern `controlq` (Queue #0) + `cursorq` (Queue #1) over Intel VT-d IOVA DMA,
//! Hardware `64x64` BGRA Arrow Cursor, & Tear-Free Double-Buffered Damage-Rect `IOSurface` Compositor!

use crate::edid::{
    coalesce_sg_page_runs, decode_edid_response, encode_get_edid, parse_vesa_edid,
    synthesize_vesa_edid_128, ParsedVesaEdid,
};
use crate::{
    compute_damage_rect_byte_offset, decode_display_info_primary, encode_get_display_info,
    encode_move_cursor, encode_resource_attach_backing, encode_resource_create_2d,
    encode_resource_flush, encode_resource_unref, encode_set_scanout, encode_transfer_to_host_2d,
    encode_update_cursor, synthesize_arrow_cursor_64x64_bgra, VirtioGpuCtrlHdr,
    VIRTIO_F_ACCESS_PLATFORM_HI, VIRTIO_F_VERSION_1_HI, VIRTIO_GPU_CONTROLQ_INDEX,
    VIRTIO_GPU_CURSORQ_INDEX, VIRTIO_GPU_CURSOR_CMD_LEN, VIRTIO_GPU_CURSOR_HEIGHT,
    VIRTIO_GPU_CURSOR_IOVA_BASE, VIRTIO_GPU_CURSOR_PAGES, VIRTIO_GPU_CURSOR_WIDTH,
    VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID, VIRTIO_GPU_DISPLAY_INFO_RESP_LEN,
    VIRTIO_GPU_EDID_RESP_LEN, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_F_EDID_LO, VIRTIO_GPU_IOVA_BASE, VIRTIO_GPU_PCI_MATCH_TABLE,
    VIRTIO_GPU_RESP_OK_DISPLAY_INFO, VIRTIO_GPU_RESP_OK_NODATA, VIRTIO_GPU_SURFACE_IOVA_BASE,
    VIRTIO_GPU_VTD_DOMAIN_ID, VIRTIO_STATUS_ACKNOWLEDGE, VIRTIO_STATUS_DRIVER,
    VIRTIO_STATUS_DRIVER_OK, VIRTIO_STATUS_FEATURES_OK, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
use alloc::collections::BTreeMap;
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
use rxnu_hal::mm::{alloc_frame, PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;

struct VirtioGpuHwState {
    notify_bar_mmio: Revocable<IoMem>,
    notify_off_bytes: usize,
    cursor_notify_off_bytes: usize,
    _ctrl_ring_dma: DmaCoherent<[u8; 4096]>,
    ctrl_ring_io: IoMem,
    cmd_dma_addr: u64,
    _cmd_buf_dma: DmaCoherent<[u8; 4096]>,
    cmd_buf_io: IoMem,
    resp_dma_addr: u64,
    _resp_buf_dma: DmaCoherent<[u8; 4096]>,
    resp_buf_io: IoMem,
    _cursor_ring_dma: DmaCoherent<[u8; 4096]>,
    cursor_ring_io: IoMem,
    cursor_cmd_dma_addr: u64,
    _cursor_cmd_dma: DmaCoherent<[u8; 4096]>,
    cursor_cmd_io: IoMem,
    cursor_img_frames: Vec<PhysFrame>,
    cursorq_enabled: bool,
    cursor_queue_size: u16,
    cursor_avail_idx: u16,
    cursor_last_used_idx: u16,
    vtd_domain: VtdDomain,
    use_vtd_iova: bool,
    queue_size: u16,
    avail_idx: u16,
    last_used_idx: u16,
    controlq_commands: u64,
    cursorq_commands: u64,
    scanout_flushes: u64,
    damage_rect_flushes: u64,
    page_flips: u64,
    active_resource_id: u32,
    backbuffer_resource_id: u32,
    double_buffered: bool,
    cursor_resource_id: u32,
    cursor_x: u32,
    cursor_y: u32,
    registered_resources: BTreeMap<u32, (u32, u32)>,
    display_width: u32,
    display_height: u32,
    display_enabled: bool,
    edid_negotiated: bool,
    raw_edid: Vec<u8>,
    parsed_edid: ParsedVesaEdid,
    mode_switches: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VirtioGpuTelemetry {
    pub bdf: PciBdf,
    pub num_scanouts: u32,
    pub display_width: u32,
    pub display_height: u32,
    pub display_enabled: bool,
    pub use_vtd_iova: bool,
    pub cursorq_enabled: bool,
    pub double_buffered: bool,
    pub controlq_commands: u64,
    pub cursorq_commands: u64,
    pub scanout_flushes: u64,
    pub damage_rect_flushes: u64,
    pub page_flips: u64,
    pub active_resource_id: u32,
    pub backbuffer_resource_id: u32,
    pub cursor_resource_id: u32,
    pub cursor_x: u32,
    pub cursor_y: u32,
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
            cursorq_enabled: g.cursorq_enabled,
            double_buffered: g.double_buffered,
            controlq_commands: g.controlq_commands,
            cursorq_commands: g.cursorq_commands,
            scanout_flushes: g.scanout_flushes,
            damage_rect_flushes: g.damage_rect_flushes,
            page_flips: g.page_flips,
            active_resource_id: g.active_resource_id,
            backbuffer_resource_id: g.backbuffer_resource_id,
            cursor_resource_id: g.cursor_resource_id,
            cursor_x: g.cursor_x,
            cursor_y: g.cursor_y,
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
            mmio.write_u16(st.notify_off_bytes, VIRTIO_GPU_CONTROLQ_INDEX)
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

    /// Submits a 56-byte `virtio_gpu_update_cursor` command on `cursorq` (`queue #1`):
    /// per VirtIO 1.2 §5.7.6.10 / QEMU `virtio_gpu_handle_cursor`, `cursorq` uses a single
    /// device-readable `out_sg` descriptor with no response descriptor!
    fn submit_cursorq_locked(
        st: &mut VirtioGpuHwState,
        cmd_56: &[u8; VIRTIO_GPU_CURSOR_CMD_LEN],
    ) -> Result<u64, KernReturn> {
        if !st.cursorq_enabled {
            return Err(KernReturn::NotSupported);
        }
        for (i, &b) in cmd_56.iter().enumerate() {
            st.cursor_cmd_io
                .write_u8(i, b)
                .map_err(|_| KernReturn::Failure)?;
        }

        st.cursor_ring_io
            .write_u64(0, st.cursor_cmd_dma_addr)
            .map_err(|_| KernReturn::Failure)?;
        st.cursor_ring_io
            .write_u32(8, VIRTIO_GPU_CURSOR_CMD_LEN as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.cursor_ring_io
            .write_u16(12, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.cursor_ring_io
            .write_u16(14, 0)
            .map_err(|_| KernReturn::Failure)?;

        let qsz = st.cursor_queue_size.max(2);
        let slot = (st.cursor_avail_idx % qsz) as usize;
        st.cursor_ring_io
            .write_u16(0x404 + slot * 2, 0)
            .map_err(|_| KernReturn::Failure)?;
        st.cursor_avail_idx = st.cursor_avail_idx.wrapping_add(1);
        let next_avail = st.cursor_avail_idx;
        st.cursor_ring_io
            .write_u16(0x402, next_avail)
            .map_err(|_| KernReturn::Failure)?;

        {
            let mmio = st
                .notify_bar_mmio
                .try_access()
                .ok_or(KernReturn::Failure)?;
            mmio.write_u16(st.cursor_notify_off_bytes, VIRTIO_GPU_CURSORQ_INDEX)
                .map_err(|_| KernReturn::Failure)?;
        }

        for _ in 0..400_000 {
            let used_idx = st
                .cursor_ring_io
                .read_u16(0x802)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.cursor_last_used_idx {
                st.cursor_last_used_idx = used_idx;
                st.cursorq_commands += 1;
                return Ok(st.cursorq_commands);
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn ensure_iosurface_resource_locked(
        st: &mut VirtioGpuHwState,
        resource_id: u32,
        pitch_pixels: u32,
        height: u32,
        phys_pages: &[u64],
    ) -> Result<(), KernReturn> {
        if let Some(&(prev_pitch, prev_h)) = st.registered_resources.get(&resource_id) {
            if prev_pitch == pitch_pixels && prev_h == height {
                return Ok(());
            }
            let unref_cmd = encode_resource_unref(resource_id);
            let _ = Self::submit_expect_ok_nodata_locked(st, &unref_cmd);
            st.registered_resources.remove(&resource_id);
        }

        let slot_window = ((resource_id as u64 - 1) & 0x1F) * 0x0100_0000;
        let base_iova = VIRTIO_GPU_SURFACE_IOVA_BASE + slot_window;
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
            coalesce_sg_page_runs(phys_pages, PAGE_SIZE as u32)
        };

        let create_cmd = encode_resource_create_2d(
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            pitch_pixels,
            height,
        );
        Self::submit_expect_ok_nodata_locked(st, &create_cmd)?;

        let attach_cmd = encode_resource_attach_backing(resource_id, &sg_entries);
        Self::submit_expect_ok_nodata_locked(st, &attach_cmd)?;
        st.registered_resources
            .insert(resource_id, (pitch_pixels, height));
        Ok(())
    }

    /// Maps `phys_pages` zero-copy into Intel VT-d Domain 7 and executes the full-frame
    /// VirtIO-GPU 2D hardware scanout pipeline!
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

        let mut st = self.state.lock();
        Self::ensure_iosurface_resource_locked(&mut st, resource_id, pitch_pixels, height, phys_pages)?;

        let prev_active = st.active_resource_id;
        let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;

        let transfer_cmd = encode_transfer_to_host_2d(resource_id, 0, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        let flush_cmd = encode_resource_flush(resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;

        if prev_active != 0 && prev_active != resource_id {
            st.backbuffer_resource_id = prev_active;
            st.double_buffered = true;
            st.page_flips += 1;
        }
        st.active_resource_id = resource_id;
        st.scanout_flushes += 1;
        Ok(st.scanout_flushes)
    }

    /// Double-buffered damage-rect compositor path: transfers only the clipped rectangle
    /// `(rx, ry, rw, rh)` to host resource `surface_id`, atomically page-flips `SET_SCANOUT`
    /// if switching front/back `IOSurface` buffers, and flushes only the damaged rectangle!
    #[allow(clippy::too_many_arguments)]
    pub fn present_iosurface_damage_rect(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
        rx: u32,
        ry: u32,
        rw: u32,
        rh: u32,
    ) -> Result<(u64, u64), KernReturn> {
        if width == 0
            || height == 0
            || phys_pages.is_empty()
            || rx >= width
            || ry >= height
            || rw == 0
            || rh == 0
        {
            return Err(KernReturn::IoBadArgument);
        }
        let eff_w = rw.min(width - rx);
        let eff_h = rh.min(height - ry);
        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);
        let byte_off = compute_damage_rect_byte_offset(stride_bytes, rx, ry);

        let mut st = self.state.lock();
        Self::ensure_iosurface_resource_locked(&mut st, resource_id, pitch_pixels, height, phys_pages)?;

        let transfer_cmd =
            encode_transfer_to_host_2d(resource_id, byte_off, rx, ry, eff_w, eff_h);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        if st.active_resource_id != resource_id {
            let prev = st.active_resource_id;
            let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
            Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;
            if prev != 0 {
                st.backbuffer_resource_id = prev;
                st.double_buffered = true;
                st.page_flips += 1;
            }
            st.active_resource_id = resource_id;
        }

        let flush_cmd = encode_resource_flush(resource_id, rx, ry, eff_w, eff_h);
        Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;

        st.scanout_flushes += 1;
        st.damage_rect_flushes += 1;
        Ok((st.damage_rect_flushes, st.page_flips))
    }

    /// Creates/uploads the `64x64` `B8G8R8A8_UNORM` hardware arrow cursor resource on `controlq`
    /// and binds it to Scanout 0 via `VIRTIO_GPU_CMD_UPDATE_CURSOR` on `cursorq` (`queue #1`)!
    pub fn install_default_cursor(
        &self,
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let arrow = synthesize_arrow_cursor_64x64_bgra();
        let mut st = self.state.lock();
        if st.cursor_img_frames.len() < VIRTIO_GPU_CURSOR_PAGES {
            return Err(KernReturn::NoSpace);
        }
        for (p_idx, frame) in st.cursor_img_frames.iter().enumerate() {
            let io = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let slice = &arrow[p_idx * PAGE_SIZE..(p_idx + 1) * PAGE_SIZE];
            for (off, &b) in slice.iter().enumerate() {
                io.write_u8(off, b).map_err(|_| KernReturn::Failure)?;
            }
        }

        let res_id = VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID;
        if !st.registered_resources.contains_key(&res_id) {
            let create_cmd = encode_resource_create_2d(
                res_id,
                VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
                VIRTIO_GPU_CURSOR_WIDTH,
                VIRTIO_GPU_CURSOR_HEIGHT,
            );
            Self::submit_expect_ok_nodata_locked(&mut st, &create_cmd)?;

            let sg: Vec<(u64, u32)> = if st.use_vtd_iova {
                (0..VIRTIO_GPU_CURSOR_PAGES)
                    .map(|i| {
                        (
                            VIRTIO_GPU_CURSOR_IOVA_BASE + 0x2000 + (i as u64) * (PAGE_SIZE as u64),
                            PAGE_SIZE as u32,
                        )
                    })
                    .collect()
            } else {
                st.cursor_img_frames
                    .iter()
                    .map(|f| (f.phys_addr(), PAGE_SIZE as u32))
                    .collect()
            };
            let attach_cmd = encode_resource_attach_backing(res_id, &sg);
            Self::submit_expect_ok_nodata_locked(&mut st, &attach_cmd)?;
            st.registered_resources
                .insert(res_id, (VIRTIO_GPU_CURSOR_WIDTH, VIRTIO_GPU_CURSOR_HEIGHT));
        }

        let xfer_cmd = encode_transfer_to_host_2d(
            res_id,
            0,
            0,
            0,
            VIRTIO_GPU_CURSOR_WIDTH,
            VIRTIO_GPU_CURSOR_HEIGHT,
        );
        Self::submit_expect_ok_nodata_locked(&mut st, &xfer_cmd)?;

        let clamped_x = x.min(st.display_width.saturating_sub(1));
        let clamped_y = y.min(st.display_height.saturating_sub(1));
        let hx = hot_x.min(63);
        let hy = hot_y.min(63);
        let upd_cmd = encode_update_cursor(0, clamped_x, clamped_y, res_id, hx, hy);
        let cnt = Self::submit_cursorq_locked(&mut st, &upd_cmd)?;
        st.cursor_resource_id = res_id;
        st.cursor_x = clamped_x;
        st.cursor_y = clamped_y;
        Ok(cnt)
    }

    /// Moves the active hardware cursor to `(x, y)` over `cursorq` (`queue #1`) in zero `controlq` round-trips!
    pub fn move_cursor(&self, x: u32, y: u32) -> Result<u64, KernReturn> {
        let mut st = self.state.lock();
        if st.cursor_resource_id == 0 {
            return Err(KernReturn::InvalidArgument);
        }
        let clamped_x = x.min(st.display_width.saturating_sub(1));
        let clamped_y = y.min(st.display_height.saturating_sub(1));
        let mv_cmd = encode_move_cursor(0, clamped_x, clamped_y, st.cursor_resource_id);
        let cnt = Self::submit_cursorq_locked(&mut st, &mv_cmd)?;
        st.cursor_x = clamped_x;
        st.cursor_y = clamped_y;
        Ok(cnt)
    }

    pub fn edid_blob(&self) -> Vec<u8> {
        self.state.lock().raw_edid.clone()
    }

    pub fn parsed_edid(&self) -> ParsedVesaEdid {
        self.state.lock().parsed_edid.clone()
    }

    pub fn mode_switches(&self) -> u64 {
        self.state.lock().mode_switches
    }
    pub fn edid_negotiated(&self) -> bool {
        self.state.lock().edid_negotiated
    }

    pub fn unref_resource(&self, resource_id: u32) {
        let mut st = self.state.lock();
        if st.registered_resources.remove(&resource_id).is_some() {
            let cmd = encode_resource_unref(resource_id);
            let _ = Self::submit_expect_ok_nodata_locked(&mut st, &cmd);
        }
    }

    pub fn commit_display_mode(&self, width: u32, height: u32) -> Result<u64, KernReturn> {
        let mut st = self.state.lock();
        if !st.parsed_edid.supports_mode(width, height) {
            return Err(KernReturn::InvalidArgument);
        }
        st.display_width = width;
        st.display_height = height;
        st.display_enabled = true;
        st.mode_switches += 1;
        if st.cursor_resource_id != 0 && st.cursorq_enabled {
            let cx = st.cursor_x.min(width.saturating_sub(1));
            let cy = st.cursor_y.min(height.saturating_sub(1));
            let mv = encode_move_cursor(0, cx, cy, st.cursor_resource_id);
            if Self::submit_cursorq_locked(&mut st, &mv).is_ok() {
                st.cursor_x = cx;
                st.cursor_y = cy;
            }
        }
        Ok(st.mode_switches)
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
        let cursor_ring_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;
        let cursor_cmd_dma =
            DmaCoherent::<[u8; 4096]>::alloc_zeroed().map_err(|_| KernReturn::NoSpace)?;

        let mut cursor_img_frames = Vec::with_capacity(VIRTIO_GPU_CURSOR_PAGES);
        for _ in 0..VIRTIO_GPU_CURSOR_PAGES {
            cursor_img_frames.push(alloc_frame().map_err(|_| KernReturn::NoSpace)?);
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

        let mut hw_state = VirtioGpuHwState {
            notify_bar_mmio,
            notify_off_bytes,
            cursor_notify_off_bytes,
            _ctrl_ring_dma: ctrl_ring_dma,
            ctrl_ring_io,
            cmd_dma_addr,
            _cmd_buf_dma: cmd_buf_dma,
            cmd_buf_io,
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
            raw_edid: synthesize_vesa_edid_128(1280, 800).to_vec(),
            parsed_edid: parse_vesa_edid(&synthesize_vesa_edid_128(1280, 800)).unwrap(),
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

        let ctrl = Arc::new(VirtioGpuController {
            bdf: dev.bdf,
            num_scanouts,
            state: IrqSpinLock::new(hw_state),
        });
        *self.bound_gpu.lock() = Some(Arc::clone(&ctrl));
        Ok(ctrl)
    }
}
