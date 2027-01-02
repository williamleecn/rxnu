#![forbid(unsafe_code)]

//! Wave 29 Track 2 (Phase 176) — OASIS VirtIO 1.2 §5.15 `virtio-mem` Device ID,
//! Feature Bit Positions, Padding/Layout Constants, and Pure Validation Helpers.

use super::*;

/// OASIS VirtIO 1.2 Device ID for `virtio-mem` (`24`).
pub const VIRTIO_ID_MEM: u32 = 24;
/// OASIS VirtIO 1.2 §5.15.3 feature bit positions.
pub const VIRTIO_MEM_F_ACPI_PXM_BIT: u32 = 0;
pub const VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE_BIT: u32 = 1;

/// Padding layout inside `56`-byte `virtio_mem_config`, `24`-byte `virtio_mem_req`,
/// and `10`-byte `virtio_mem_resp`.
pub const VIRTIO_MEM_CFG_PADDING_BYTES: usize = 6;
pub const VIRTIO_MEM_REQ_PADDING_OFFSET: usize = 2;
pub const VIRTIO_MEM_REQ_PADDING_BYTES: usize = 6;
pub const VIRTIO_MEM_RESP_PADDING_BYTES: usize = 6;

/// Upper bounds for `virtio_mem_req.type`, `virtio_mem_resp.type`, and `state`.
pub const VIRTIO_MEM_MAX_REQ_TYPE: u16 = VIRTIO_MEM_REQ_STATE;
pub const VIRTIO_MEM_MAX_RESP_TYPE: u16 = VIRTIO_MEM_RESP_ERROR;
pub const VIRTIO_MEM_MAX_STATE_TYPE: u16 = VIRTIO_MEM_STATE_MIXED;

/// Returns `true` if `req_type` is one of `PLUG..=STATE` (`0..=3`).
#[inline]
pub const fn virtio_mem_req_is_valid(req_type: u16) -> bool {
    req_type <= VIRTIO_MEM_REQ_STATE
}

/// Returns `true` if `req_type` carries `(addr, nb_blocks)` (`PLUG`, `UNPLUG`, `STATE`).
#[inline]
pub const fn virtio_mem_req_uses_addr_range(req_type: u16) -> bool {
    matches!(
        req_type,
        VIRTIO_MEM_REQ_PLUG | VIRTIO_MEM_REQ_UNPLUG | VIRTIO_MEM_REQ_STATE
    )
}

/// Returns `true` if `resp_type` is one of `ACK..=ERROR` (`0..=3`).
#[inline]
pub const fn virtio_mem_resp_is_valid(resp_type: u16) -> bool {
    resp_type <= VIRTIO_MEM_RESP_ERROR
}

/// Returns `true` if `state` is one of `PLUGGED..=MIXED` (`0..=2`).
#[inline]
pub const fn virtio_mem_state_is_valid(state: u16) -> bool {
    state <= VIRTIO_MEM_STATE_MIXED
}

/// Checks whether `(addr, nb_blocks)` is block-aligned and within `[cfg.addr, cfg.addr + usable)`.
#[inline]
pub const fn virtio_mem_range_in_usable(
    cfg: &VirtioMemConfigWire,
    addr: u64,
    nb_blocks: u16,
) -> bool {
    if cfg.block_size == 0 || nb_blocks == 0 || addr < cfg.addr {
        return false;
    }
    let rel = addr - cfg.addr;
    if (rel % cfg.block_size) != 0 {
        return false;
    }
    match (nb_blocks as u64).checked_mul(cfg.block_size) {
        Some(len) => match rel.checked_add(len) {
            Some(end) => end <= cfg.usable_region_size,
            None => false,
        },
        None => false,
    }
}
