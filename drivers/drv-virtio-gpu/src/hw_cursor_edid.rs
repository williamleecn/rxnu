//! VirtIO-GPU `cursorq` (`queue #1`) hardware cursor upload/move/hide, EDID inspection,
//! resource unreference, and display mode commit methods on `VirtioGpuController`.

use alloc::vec::Vec;
use rxnu_hal::io::IoMem;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::KernReturn;

use super::{VirtioGpuController, VirtioGpuHwState, VIRTIO_RING_POLL_SPINS};
use crate::edid::ParsedVesaEdid;
use crate::{
    encode_move_cursor, encode_resource_attach_backing, encode_resource_create_2d,
    encode_resource_unref, encode_transfer_to_host_2d, encode_update_cursor,
    pack_cursor_64x64_bgra, synthesize_arrow_cursor_64x64_bgra, VIRTIO_GPU_CURSORQ_INDEX,
    VIRTIO_GPU_CURSOR_CMD_LEN, VIRTIO_GPU_CURSOR_HEIGHT, VIRTIO_GPU_CURSOR_IOVA_BASE,
    VIRTIO_GPU_CURSOR_PAGES, VIRTIO_GPU_CURSOR_WIDTH, VIRTIO_GPU_DEFAULT_CURSOR_RESOURCE_ID,
    VIRTIO_GPU_FORMAT_B8G8R8A8_UNORM,
};

impl VirtioGpuController {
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        let mut st = self.state.write();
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
        self.state.read().raw_edid.clone()
    }

    pub fn parsed_edid(&self) -> ParsedVesaEdid {
        self.state.read().parsed_edid.clone()
    }

    pub fn mode_switches(&self) -> u64 {
        self.state.read().mode_switches
    }

    pub fn edid_negotiated(&self) -> bool {
        self.state.read().edid_negotiated
    }

    pub fn unref_resource(&self, resource_id: u32) {
        let mut st = self.state.write();
        if st.registered_resources.remove(&resource_id).is_some() {
            if st.backbuffer_resource_id == resource_id {
                st.backbuffer_resource_id = 0;
            }
            let cmd = encode_resource_unref(resource_id);
            let _ = Self::submit_expect_ok_nodata_locked(&mut st, &cmd);
        }
    }

    pub fn commit_display_mode(&self, width: u32, height: u32) -> Result<u64, KernReturn> {
        let mut st = self.state.write();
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
