#![forbid(unsafe_code)]

//! Wave 29 Track 2 (Phase 176) — OASIS VirtIO 1.2 §5.13 `virtio-pmem` Device ID,
//! Feature Bit Position, Shared Memory Region ID, Type Aliases, and Validation Helpers.

use super::*;

/// OASIS VirtIO 1.2 Device ID for `virtio-pmem` (`27`).
pub const VIRTIO_ID_PMEM: u32 = 27;
/// OASIS VirtIO 1.2 §5.13.3 `VIRTIO_PMEM_F_SHMEM_REGION` feature bit position (`0`).
pub const VIRTIO_PMEM_F_SHMEM_REGION_BIT: u32 = 0;
/// OASIS VirtIO 1.2 §5.13.3.1 Shared memory region identifier (`0`).
pub const VIRTIO_PMEM_SHMEM_REGION_ID: u8 = 0;

/// Spec-named aliases for `virtio_pmem_resp.ret` status codes (`OK = 0`, `EIO = 1`).
pub const VIRTIO_PMEM_RESP_TYPE_OK: u32 = VIRTIO_PMEM_RESP_RET_OK;
pub const VIRTIO_PMEM_RESP_TYPE_EIO: u32 = VIRTIO_PMEM_RESP_RET_EIO;

/// Spec-named aliases for `virtio_pmem` wire sizes.
pub const VIRTIO_PMEM_CONFIG_SIZE: usize = VIRTIO_PMEM_CONFIG_BYTES;
pub const VIRTIO_PMEM_REQ_SIZE: usize = VIRTIO_PMEM_REQ_BYTES;
pub const VIRTIO_PMEM_RESP_SIZE: usize = VIRTIO_PMEM_RESP_BYTES;

/// Returns `true` if `req_type` is `VIRTIO_PMEM_REQ_TYPE_FLUSH` (`0`).
#[inline]
pub const fn virtio_pmem_req_type_is_valid(req_type: u32) -> bool {
    req_type == VIRTIO_PMEM_REQ_TYPE_FLUSH
}

/// Returns `true` if `resp_type` is `OK` (`0`) or `EIO` (`1`).
#[inline]
pub const fn virtio_pmem_resp_type_is_valid(resp_type: u32) -> bool {
    resp_type == VIRTIO_PMEM_RESP_TYPE_OK || resp_type == VIRTIO_PMEM_RESP_TYPE_EIO
}

/// Checks whether `[offset, offset + len)` lies entirely within the configured PMEM region.
#[inline]
pub const fn virtio_pmem_range_contained(
    cfg: &VirtioPmemConfigWire,
    offset: u64,
    len: u64,
) -> bool {
    match offset.checked_add(len) {
        Some(end) => end <= cfg.size,
        None => false,
    }
}
