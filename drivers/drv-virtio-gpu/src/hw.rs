#![forbid(unsafe_code)]

//! Stage M45..M286a (`v8.4.0 -> v57.0.0`) — 100% `#![forbid(unsafe_code)]` PCIe `virtio-gpu-pci` (`1af4:1050`)
//! VirtIO 1.0 Modern `controlq` (Queue #0) + `cursorq` (Queue #1) over Intel VT-d IOVA DMA,
//! Hardware `64x64` BGRA Arrow Cursor, & Tear-Free Double-Buffered Dirty-Tile `IOSurface` Compositor!

#[path = "hw_cursor_edid.rs"]
mod hw_cursor_edid;
#[path = "hw_p63.rs"]
mod hw_p63;

use crate::edid::{coalesce_sg_page_runs, ParsedVesaEdid};
pub use crate::pci_driver::VirtioGpuDriver;
use crate::{
    encode_resource_attach_backing, encode_resource_create_2d, encode_resource_unref,
    VirtioGpuCtrlHdr, VIRTIO_GPU_CONTROLQ_INDEX, VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
    VIRTIO_GPU_RESP_OK_NODATA, VIRTIO_GPU_SURFACE_IOVA_BASE, VRING_DESC_F_NEXT, VRING_DESC_F_WRITE,
};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use bus_pcie::PciBdf;
use rxnu_hal::io::{DmaCoherent, IoMem};
use rxnu_hal::iommu::VtdDomain;
use rxnu_hal::mm::{PhysFrame, PAGE_SIZE};
use rxnu_hal::smp_tlb::{
    any_tlb_shootdown_pending, current_cpu_slot, service_local_tlb_shootdown_if_pending,
};
use rxnu_hal::sync::{IrqSpinLock, Revocable};
use rxnu_mach::KernReturn;

const VIRTIO_RING_POLL_SPINS: usize = if cfg!(all(target_arch = "x86_64", target_os = "none")) {
    20_000_000
} else {
    50_000_000
};

static CTRL_ERR_LOG_COUNT: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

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
    pub(crate) dirty_flushes: u64,
    pub(crate) transferred_bytes: u64,
    pub(crate) saved_bytes: u64,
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
    pub dirty_flushes: u64,
    pub transferred_bytes: u64,
    pub saved_bytes: u64,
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
            dirty_flushes: g.dirty_flushes,
            transferred_bytes: g.transferred_bytes,
            saved_bytes: g.saved_bytes,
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

        // Resync `last_used_idx` with the hardware ring before ringing the doorbell so any prior
        // timed-out completion cannot desynchronize subsequent responses.
        if let Ok(cur_used) = st.ctrl_ring_io.read_u16(0x802) {
            st.last_used_idx = cur_used;
        }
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

        for poll_iter in 0..VIRTIO_RING_POLL_SPINS {
            let used_idx = st
                .ctrl_ring_io
                .read_u16(0x802)
                .map_err(|_| KernReturn::Failure)?;
            if used_idx != st.last_used_idx {
                st.last_used_idx = used_idx;
                st.controlq_commands += 1;
                let mut out = vec![0u8; resp_len];
                let mut off = 0usize;
                while off + 8 <= resp_len {
                    let word = st
                        .resp_buf_io
                        .read_u64(off)
                        .map_err(|_| KernReturn::Failure)?;
                    out[off..off + 8].copy_from_slice(&word.to_le_bytes());
                    off += 8;
                }
                if off + 4 <= resp_len {
                    let word = st
                        .resp_buf_io
                        .read_u32(off)
                        .map_err(|_| KernReturn::Failure)?;
                    out[off..off + 4].copy_from_slice(&word.to_le_bytes());
                    off += 4;
                }
                while off < resp_len {
                    out[off] = st
                        .resp_buf_io
                        .read_u8(off)
                        .map_err(|_| KernReturn::Failure)?;
                    off += 1;
                }
                return Ok(out);
            }
            if (poll_iter & 63) == 0 && any_tlb_shootdown_pending() {
                let _ = service_local_tlb_shootdown_if_pending(current_cpu_slot());
            }
            core::hint::spin_loop();
        }
        Err(KernReturn::OperationTimedOut)
    }

    fn submit_expect_ok_nodata_locked(
        st: &mut VirtioGpuHwState,
        cmd_bytes: &[u8],
    ) -> Result<(), KernReturn> {
        let cmd_type = if cmd_bytes.len() >= 4 {
            u32::from_le_bytes([cmd_bytes[0], cmd_bytes[1], cmd_bytes[2], cmd_bytes[3]])
        } else {
            0
        };
        let resp = match Self::submit_controlq_locked(st, cmd_bytes, VirtioGpuCtrlHdr::SIZE) {
            Ok(r) => r,
            Err(err) => {
                if CTRL_ERR_LOG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 8 {
                    rxnu_hal::kprintln!(
                        "[virtio-gpu] controlq submit err={:?} cmd=0x{:x} len={} qsz={} avail={} used={}",
                        err,
                        cmd_type,
                        cmd_bytes.len(),
                        st.queue_size,
                        st.avail_idx,
                        st.last_used_idx
                    );
                }
                return Err(err);
            }
        };
        let hdr = VirtioGpuCtrlHdr::decode(&resp)?;
        if hdr.cmd_type != VIRTIO_GPU_RESP_OK_NODATA {
            if CTRL_ERR_LOG_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 8 {
                rxnu_hal::kprintln!(
                    "[virtio-gpu] controlq non-OK resp=0x{:x} for cmd=0x{:x} len={}",
                    hdr.cmd_type,
                    cmd_type,
                    cmd_bytes.len()
                );
            }
            return Err(KernReturn::Failure);
        }
        Ok(())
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

        if resource_id == 0 {
            return Err(KernReturn::IoBadArgument);
        }
        let active_bytes = (pitch_pixels as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4);
        let active_pages = active_bytes.div_ceil(PAGE_SIZE).max(1).min(phys_pages.len());
        let backing_pages = &phys_pages[..active_pages];

        let slot_window = ((resource_id as u64 - 1) & 0x1F) * 0x0200_0000;
        let base_iova = VIRTIO_GPU_SURFACE_IOVA_BASE + slot_window;
        if cfg!(all(target_arch = "x86_64", target_os = "none")) || st.use_vtd_iova {
            for (idx, &pa) in backing_pages.iter().enumerate() {
                let page_iova = base_iova + (idx as u64) * (PAGE_SIZE as u64);
                st.vtd_domain
                    .map_iova_4k(page_iova, pa & !0xFFFu64, true, false)
                    .map_err(|_| KernReturn::Failure)?;
            }
        }

        let sg_entries: Vec<(u64, u32)> = if st.use_vtd_iova {
            if backing_pages.len() <= 240 {
                backing_pages
                    .iter()
                    .enumerate()
                    .map(|(i, _)| (base_iova + (i as u64) * (PAGE_SIZE as u64), PAGE_SIZE as u32))
                    .collect()
            } else {
                vec![(base_iova, (backing_pages.len() * PAGE_SIZE) as u32)]
            }
        } else {
            coalesce_sg_page_runs(backing_pages, PAGE_SIZE as u32)
        };

        let create_cmd = encode_resource_create_2d(
            resource_id,
            VIRTIO_GPU_FORMAT_B8G8R8X8_UNORM,
            pitch_pixels,
            height,
        );
        Self::submit_expect_ok_nodata_locked(st, &create_cmd)?;

        let attach_cmd = encode_resource_attach_backing(resource_id, &sg_entries);
        if let Err(err) = Self::submit_expect_ok_nodata_locked(st, &attach_cmd) {
            // Never leave an unattached resource_id alive in QEMU or every subsequent retry fails
            // with VIRTIO_GPU_RESP_ERR_INVALID_RESOURCE_ID.
            let unref_cmd = encode_resource_unref(resource_id);
            let _ = Self::submit_expect_ok_nodata_locked(st, &unref_cmd);
            return Err(err);
        }
        st.registered_resources
            .insert(resource_id, (pitch_pixels, height));
        Ok(())
    }
}
