#![forbid(unsafe_code)]

use super::*;

pub(super) fn configure_cursorq_locked(
    mmio: &IoMem,
    c_off: usize,
    iova_active: bool,
    fallback_ring_iova: u64,
) -> Result<(bool, u16, u16), KernReturn> {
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
                fallback_ring_iova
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
    Ok((has_q1, noff1, qsz1))
}

pub(super) fn probe_display_and_edid(hw_state: &mut VirtioGpuHwState, edid_negotiated: bool) {
        let disp_cmd = encode_get_display_info();
        if let Ok(resp) = VirtioGpuController::submit_controlq_locked(
            hw_state,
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
                hw_state,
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
        if !hw_state
            .parsed_edid
            .supports_mode(hw_state.display_width, hw_state.display_height)
            && (640..=4096).contains(&hw_state.display_width)
            && (400..=2400).contains(&hw_state.display_height)
        {
            hw_state.parsed_edid.modes.push(crate::edid::DisplayMode {
                width: hw_state.display_width,
                height: hw_state.display_height,
                refresh_hz: 60,
                preferred: true,
            });
            hw_state
                .parsed_edid
                .modes
                .sort_by_key(|m| (m.width, m.height));
        }
}
