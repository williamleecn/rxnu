//! Stage M45..M57 (`v8.4.0 -> v56.0.0`) — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern `controlq` (Queue #0) + `cursorq` (Queue #1) over Intel VT-d IOVA DMA,
//! Hardware `64x64` BGRA Arrow Cursor, & Tear-Free Double-Buffered Damage-Rect `IOSurface` Compositor!

use crate::edid::{coalesce_sg_page_runs, ParsedVesaEdid};
pub use crate::pci_driver::VirtioGpuDriver;
use crate::{
    compute_damage_rect_byte_offset, encode_move_cursor, encode_resource_attach_backing,
    encode_resource_create_2d, encode_resource_flush, encode_resource_unref, encode_set_scanout,
    encode_transfer_to_host_2d, encode_update_cursor, pack_cursor_64x64_bgra,
    synthesize_arrow_cursor_64x64_bgra, VirtioGpuCtrlHdr, VIRTIO_GPU_CONTROLQ_INDEX,
    VIRTIO_GPU_CURSORQ_INDEX, VIRTIO_GPU_CURSOR_CMD_LEN, VIRTIO_GPU_CURSOR_HEIGHT,
    VIRTIO_GPU_CURSOR_IOVA_BASE, VIRTIO_GPU_CURSOR_PAGES, VIRTIO_GPU_CURSOR_WIDTH,
    VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID, VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
    VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM, VIRTIO_GPU_RESP_OK_NODATA, VIRTIO_GPU_SURFACE_IOVA_BASE,
    VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::PciBdf;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::mm::{PhysFrame, PAGE_SIZE};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;

const VIRTIO_RING_POLL_SPINS: usize = if cfg!(all(target_arch = "x86_64", target_os = "none")) {
    400_000
} else {
    50_000_000
};

pub(crate) struct VirtioGpuHwState {
    pub(crate) notify_bar_mmio: Revocable<IoMem>,
    pub(crate) notify_off_bytes: usize,
    pub(crate) cursor_notify_off_bytes: usize,
    pub(crate) _ctrl_ring_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) ctrl_ring_io: IoMem,
    pub(crate) cmd_dma_addr: u64,
    pub(crate) _cmd_buf_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) cmd_buf_io: IoMem,
    pub(crate) _cmd_extra_frames: Vec<PhysFrame>,
    pub(crate) cmd_extra_dma_addrs: Vec<u64>,
    pub(crate) cmd_extra_ios: Vec<IoMem>,
    pub(crate) resp_dma_addr: u64,
    pub(crate) _resp_buf_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) resp_buf_io: IoMem,
    pub(crate) _cursor_ring_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) cursor_ring_io: IoMem,
    pub(crate) cursor_cmd_dma_addr: u64,
    pub(crate) _cursor_cmd_dma: DmaCoherent<[u8; 4096]>,
    pub(crate) cursor_cmd_io: IoMem,
    pub(crate) cursor_img_frames: Vec<PhysFrame>,
    pub(crate) cursorq_enabled: bool,
    pub(crate) cursor_queue_size: u16,
    pub(crate) cursor_avail_idx: u16,
    pub(crate) cursor_last_used_idx: u16,
    pub(crate) vtd_domain: VtdDomain,
    pub(crate) use_vtd_iova: bool,
    pub(crate) queue_size: u16,
    pub(crate) avail_idx: u16,
    pub(crate) last_used_idx: u16,
    pub(crate) controlq_commands: u64,
    pub(crate) cursorq_commands: u64,
    pub(crate) scanout_flushes: u64,
    pub(crate) damage_rect_flushes: u64,
    pub(crate) page_flips: u64,
    pub(crate) active_resource_id: u32,
    pub(crate) backbuffer_resource_id: u32,
    pub(crate) double_buffered: bool,
    pub(crate) cursor_resource_id: u32,
    pub(crate) cursor_x: u32,
    pub(crate) cursor_y: u32,
    pub(crate) registered_resources: BTreeMap<u32, (u32, u32)>,
    pub(crate) display_width: u32,
    pub(crate) display_height: u32,
    pub(crate) display_enabled: bool,
    pub(crate) edid_negotiated: bool,
    pub(crate) raw_edid: Vec<u8>,
    pub(crate) parsed_edid: ParsedVesaEdid,
    pub(crate) mode_switches: u64,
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
    pub(crate) fn from_probed(
        bdf: PciBdf,
        num_scanouts: u32,
        hw_state: VirtioGpuHwState,
    ) -> Arc<Self> {
        Arc::new(Self {
            bdf,
            num_scanouts,
            state: IrqSpinLock::new(hw_state),
        })
    }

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

    fn write_bytes_to_iomem(io: &IoMem, bytes: &[u8]) -> Result<(), KernReturn> {
        let mut off = 0usize;
        while off + 8 <= bytes.len() {
            let word = u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap());
            io.write_u64(off, word).map_err(|_| KernReturn::Failure)?;
            off += 8;
        }
        while off < bytes.len() {
            io.write_u8(off, bytes[off])
                .map_err(|_| KernReturn::Failure)?;
            off += 1;
        }
        Ok(())
    }

    pub(crate) fn submit_controlq_locked(
        st: &mut VirtioGpuHwState,
        cmd_bytes: &[u8],
        resp_len: usize,
    ) -> Result<Vec<u8>, KernReturn> {
        let total_cmd_pages = 1 + st.cmd_extra_ios.len().min(st.cmd_extra_dma_addrs.len());
        let max_cmd_bytes = total_cmd_pages * PAGE_SIZE;
        if cmd_bytes.is_empty()
            || cmd_bytes.len() > max_cmd_bytes
            || resp_len < 24
            || resp_len > 4096
        {
            return Err(KernReturn::IoBadArgument);
        }
        let num_out_descs = cmd_bytes.len().div_ceil(PAGE_SIZE);
        let qsz = st.queue_size.max(2);
        if num_out_descs + 1 > qsz as usize {
            return Err(KernReturn::IoBadArgument);
        }

        for desc_idx in 0..num_out_descs {
            let start = desc_idx * PAGE_SIZE;
            let end = (start + PAGE_SIZE).min(cmd_bytes.len());
            let chunk = &cmd_bytes[start..end];
            let (io_ref, dma_addr) = if desc_idx == 0 {
                (&st.cmd_buf_io, st.cmd_dma_addr)
            } else {
                (
                    &st.cmd_extra_ios[desc_idx - 1],
                    st.cmd_extra_dma_addrs[desc_idx - 1],
                )
            };
            Self::write_bytes_to_iomem(io_ref, chunk)?;
            let d_off = desc_idx * 16;
            st.ctrl_ring_io
                .write_u64(d_off, dma_addr)
                .map_err(|_| KernReturn::Failure)?;
            st.ctrl_ring_io
                .write_u32(d_off + 8, chunk.len() as u32)
                .map_err(|_| KernReturn::Failure)?;
            st.ctrl_ring_io
                .write_u16(d_off + 12, VRING_DESC_F_NEXT)
                .map_err(|_| KernReturn::Failure)?;
            st.ctrl_ring_io
                .write_u16(d_off + 14, (desc_idx + 1) as u16)
                .map_err(|_| KernReturn::Failure)?;
        }

        let mut z_off = 0usize;
        while z_off + 8 <= resp_len {
            st.resp_buf_io
                .write_u64(z_off, 0)
                .map_err(|_| KernReturn::Failure)?;
            z_off += 8;
        }
        while z_off < resp_len {
            st.resp_buf_io
                .write_u8(z_off, 0)
                .map_err(|_| KernReturn::Failure)?;
            z_off += 1;
        }

        let resp_desc_off = num_out_descs * 16;
        st.ctrl_ring_io
            .write_u64(resp_desc_off, st.resp_dma_addr)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u32(resp_desc_off + 8, resp_len as u32)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(resp_desc_off + 12, VRING_DESC_F_WRITE)
            .map_err(|_| KernReturn::Failure)?;
        st.ctrl_ring_io
            .write_u16(resp_desc_off + 14, 0)
            .map_err(|_| KernReturn::Failure)?;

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

        for _ in 0..VIRTIO_RING_POLL_SPINS {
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

    /// Submits a 56-byte `virtio_gpu_update_cursor` command on `cursorq` (`queue #1`).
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

        for _ in 0..VIRTIO_RING_POLL_SPINS {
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
        if cfg!(all(target_arch = "x86_64", target_os = "none")) || st.use_vtd_iova {
            for (idx, &pa) in phys_pages.iter().enumerate() {
                let page_iova = base_iova + (idx as u64) * (PAGE_SIZE as u64);
                st.vtd_domain
                    .map_iova_4k(page_iova, pa & !0xFFFu64, true, false)
                    .map_err(|_| KernReturn::Failure)?;
            }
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
        let transfer_cmd = encode_transfer_to_host_2d(resource_id, 0, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;

        let scanout_cmd = encode_set_scanout(0, resource_id, 0, 0, width, height);
        Self::submit_expect_ok_nodata_locked(&mut st, &scanout_cmd)?;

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

    /// Batches multiple disjoint damage rectangles `(rx, ry, rw, rh)` for `surface_id` under a
    /// single `state` lock acquisition, transferring all dirty regions via `TRANSFER_TO_HOST_2D`
    /// **before** any `SET_SCANOUT(0, resource_id, ...)` switch, followed by `RESOURCE_FLUSH`.
    #[allow(clippy::too_many_arguments)]
    pub fn present_iosurface_damage_rects(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        stride_bytes: u32,
        phys_pages: &[u64],
        rects: &[(u32, u32, u32, u32)],
    ) -> Result<(u64, u64), KernReturn> {
        if width == 0 || height == 0 || phys_pages.is_empty() || rects.is_empty() {
            return Err(KernReturn::IoBadArgument);
        }
        let mut clipped: Vec<(u32, u32, u32, u32)> = Vec::with_capacity(rects.len());
        for &(rx, ry, rw, rh) in rects {
            if rx >= width || ry >= height || rw == 0 || rh == 0 {
                continue;
            }
            clipped.push((rx, ry, rw.min(width - rx), rh.min(height - ry)));
        }
        if clipped.is_empty() {
            let st = self.state.lock();
            return Ok((st.damage_rect_flushes, st.page_flips));
        }

        let pitch_pixels = (stride_bytes / 4).max(width);
        let resource_id = surface_id.max(1);

        let mut st = self.state.lock();
        Self::ensure_iosurface_resource_locked(
            &mut st,
            resource_id,
            pitch_pixels,
            height,
            phys_pages,
        )?;

        for &(rx, ry, eff_w, eff_h) in &clipped {
            let byte_off = compute_damage_rect_byte_offset(stride_bytes, rx, ry);
            let transfer_cmd =
                encode_transfer_to_host_2d(resource_id, byte_off, rx, ry, eff_w, eff_h);
            Self::submit_expect_ok_nodata_locked(&mut st, &transfer_cmd)?;
        }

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

        for &(rx, ry, eff_w, eff_h) in &clipped {
            let flush_cmd = encode_resource_flush(resource_id, rx, ry, eff_w, eff_h);
            Self::submit_expect_ok_nodata_locked(&mut st, &flush_cmd)?;
        }
        st.scanout_flushes += 1;
        st.damage_rect_flushes += 1;
        Ok((st.damage_rect_flushes, st.page_flips))
    }

    /// Uploads an arbitrary `width x height` `B8G8R8A8_UNORM` cursor bitmap (padded to `64x64`)
    /// onto `controlq` and binds it to Scanout `0` via `VIRTIO_GPU_CMD_UPDATE_CURSOR` on `cursorq`.
    #[allow(clippy::too_many_arguments)]
    pub fn install_cursor_bgra(
        &self,
        width: u32,
        height: u32,
        bgra_pixels: &[u8],
        x: u32,
        y: u32,
        hot_x: u32,
        hot_y: u32,
    ) -> Result<u64, KernReturn> {
        let packed = pack_cursor_64x64_bgra(width, height, bgra_pixels);
        let mut st = self.state.lock();
        if st.cursor_img_frames.len() < VIRTIO_GPU_CURSOR_PAGES {
            return Err(KernReturn::NoSpace);
        }
        for (p_idx, frame) in st.cursor_img_frames.iter().enumerate() {
            let io = IoMem::from_phys_range(frame.phys_addr(), PAGE_SIZE)
                .map_err(|_| KernReturn::Failure)?;
            let slice = &packed[p_idx * PAGE_SIZE..(p_idx + 1) * PAGE_SIZE];
            Self::write_bytes_to_iomem(&io, slice)?;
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
        self.install_cursor_bgra(
            VIRTIO_GPU_CURSOR_WIDTH,
            VIRTIO_GPU_CURSOR_HEIGHT,
            &arrow,
            x,
            y,
            hot_x,
            hot_y,
        )
    }

    /// Hides the hardware cursor on Scanout `0` by submitting `UPDATE_CURSOR` with `resource_id = 0`.
    pub fn hide_cursor(&self) -> Result<u64, KernReturn> {
        let mut st = self.state.lock();
        if st.cursor_resource_id == 0 {
            return Ok(st.cursorq_commands);
        }
        let upd_cmd = encode_update_cursor(0, st.cursor_x, st.cursor_y, 0, 0, 0);
        let cnt = Self::submit_cursorq_locked(&mut st, &upd_cmd)?;
        st.cursor_resource_id = 0;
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
            if st.backbuffer_resource_id == resource_id {
                st.backbuffer_resource_id = 0;
            }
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
