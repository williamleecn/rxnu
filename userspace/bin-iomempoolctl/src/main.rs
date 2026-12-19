#![no_std]
#![no_main]

//! `/usr/bin/iomempoolctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `IOBufferMemoryDescriptor` Subrange Slice Permission Guard & `IODMACommand`
//! Scatter-Gather Pinning Lifecycle (`/dev/iomempool`) Verification Utility (Stage M188, `v36.3.0`):
//! 1. Opens `/dev/iomempool` (`O_RDWR = 2`).
//! 2. Exercises `IOMPOOL_IOC_ALLOC_SLICE` (`0xC030_4901`, `48` bytes):
//!    - Allocates `16 KiB` `IN_RO (1)` root buffer (`op = 1`, `dir_flags = 1`,
//!      `length_bytes = 16384`), saving `root_id`.
//!    - Attempts writable `INOUT_RW (3)` subslice on read-only parent (`op = 2`, `dir_flags = 3`,
//!      `parent_desc_id = root_id`, `offset_bytes = 4096`, `length_bytes = 4096`), verifying
//!      `ioctl < 0` (`EPERM` RO guard).
//!    - Creates valid `IN_RO (1)` subslice (`op = 2`, `dir_flags = 1`, `parent_desc_id = root_id`,
//!      `offset_bytes = 4096`, `length_bytes = 8192`), saving `sub_id`.
//! 3. Exercises `IOMPOOL_IOC_DMA_PREPARE` (`0xC028_4902`, `40` bytes):
//!    - Calls `PREPARE_PIN` (`op = 1`, `desc_id = sub_id`, `align_mask = 0xFFF`,
//!      `max_seg_len = 4096`), verifying `out_segment_count == 2` and `out_pinned_descs == 1`.
//!    - Attempts `RELEASE_DESC` while pinned (`IOMPOOL_IOC_ALLOC_SLICE`, `op = 3`,
//!      `desc_id_in = sub_id`), verifying `ioctl < 0` (`EBUSY`).
//!    - Calls `COMPLETE_UNPIN` (`op = 2`, `desc_id = sub_id`), then releases `sub_id` and
//!      `root_id` (`op = 3`).
//! 4. Queries `sysctlbyname("kern.iokit_iomem_pool_summary")` (`[1, 269]` fallback), closes `fd`,
//!    prints:
//!    `iomempoolctl: subslice_ro_guard=EPERM dma_pin=OK <sysctl_summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

mod p65_ext;
use p65_ext::*;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_IOKIT_IOMEM_POOL_SUMMARY_OID: i32 = 269;
const SYSCTL_IOKIT_IOMEM_POOL_SUMMARY: &[u8] = b"kern.iokit_iomem_pool_summary";

const DEV_IOMEMPOOL_CSTR: &[u8] = b"/dev/iomempool\0";

const IOMPOOL_IOC_ALLOC_SLICE: u64 = 0xC030_4901;
const IOMPOOL_IOC_DMA_PREPARE: u64 = 0xC028_4902;

const IOMPOOL_ALLOC_SLICE_WIRE_LEN: usize = 48;
const IOMPOOL_DMA_PREPARE_WIRE_LEN: usize = 40;

const IOMPOOL_OP_ALLOC_ROOT: u32 = 1;
const IOMPOOL_OP_CREATE_SUBSLICE: u32 = 2;
const IOMPOOL_OP_RELEASE_DESC: u32 = 3;

const IOMPOOL_DMA_OP_PREPARE_PIN: u32 = 1;
const IOMPOOL_DMA_OP_COMPLETE_UNPIN: u32 = 2;

const DIR_FLAGS_IN_RO: u32 = 1;
const DIR_FLAGS_INOUT_RW: u32 = 3;

const ROOT_LENGTH_BYTES: u64 = 16_384;
const SUBSLICE_OFFSET_BYTES: u64 = 4_096;
const BAD_SUBSLICE_LEN_BYTES: u64 = 4_096;
const VALID_SUBSLICE_LEN_BYTES: u64 = 8_192;

const DMA_PAGE_ALIGN_MASK: u32 = 0xFFF;
const DMA_MAX_SEG_LEN: u32 = 4_096;
const EXPECTED_SEGMENT_COUNT: u32 = 2;
const EXPECTED_PINNED_DESCS: u32 = 1;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iomempoolctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn iomempoolctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/iomempool (O_RDWR = 2).
    let fd = match open_dev(DEV_IOMEMPOOL_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"iomempoolctl: open /dev/iomempool failed\n");
            return 1;
        }
    };

    // 2.1 Allocate 16 KiB IN_RO (1) root buffer (op = 1, dir_flags = 1, length_bytes = 16384).
    let mut alloc_root = encode_alloc_slice_wire(
        IOMPOOL_OP_ALLOC_ROOT,
        DIR_FLAGS_IN_RO,
        0,
        0,
        0,
        ROOT_LENGTH_BYTES,
    );
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut alloc_root) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: allocate 16 KiB IN_RO root buffer failed\n");
        return 2;
    }
    let root_id = decode_alloc_out_desc_id(&alloc_root);
    if root_id == 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: allocated invalid root_id == 0\n");
        return 3;
    }

    // 2.2 Attempt writable INOUT_RW (3) subslice on read-only parent -> verify ioctl < 0 (EPERM RO guard).
    let mut bad_sub = encode_alloc_slice_wire(
        IOMPOOL_OP_CREATE_SUBSLICE,
        DIR_FLAGS_INOUT_RW,
        root_id,
        0,
        SUBSLICE_OFFSET_BYTES,
        BAD_SUBSLICE_LEN_BYTES,
    );
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut bad_sub) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iomempoolctl: writable subslice on RO parent was not rejected\n",
        );
        return 4;
    }

    // 2.3 Create valid IN_RO (1) subslice (op = 2, dir_flags = 1, parent_desc_id = root_id, offset = 4096, len = 8192).
    let mut good_sub = encode_alloc_slice_wire(
        IOMPOOL_OP_CREATE_SUBSLICE,
        DIR_FLAGS_IN_RO,
        root_id,
        0,
        SUBSLICE_OFFSET_BYTES,
        VALID_SUBSLICE_LEN_BYTES,
    );
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut good_sub) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: create valid IN_RO subslice failed\n");
        return 5;
    }
    let sub_id = decode_alloc_out_desc_id(&good_sub);
    if sub_id == 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: allocated invalid sub_id == 0\n");
        return 6;
    }

    // 3.1 PREPARE_PIN (op = 1, desc_id = sub_id, align_mask = 0xFFF, max_seg_len = 4096) -> segs == 2, pinned == 1.
    let mut pin_req = encode_dma_prepare_wire(
        IOMPOOL_DMA_OP_PREPARE_PIN,
        sub_id,
        DMA_PAGE_ALIGN_MASK,
        DMA_MAX_SEG_LEN,
    );
    if ioctl_rc(fd, IOMPOOL_IOC_DMA_PREPARE, &mut pin_req) != 0
        || decode_dma_out_segment_count(&pin_req) != EXPECTED_SEGMENT_COUNT
        || decode_dma_out_pinned_descs(&pin_req) != EXPECTED_PINNED_DESCS
    {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: PREPARE_PIN scatter-gather check failed\n");
        return 7;
    }

    // 3.2 Attempt RELEASE_DESC while pinned (IOMPOOL_IOC_ALLOC_SLICE op = 3, desc_id_in = sub_id) -> verify ioctl < 0 (EBUSY).
    let mut rel_busy = encode_alloc_slice_wire(IOMPOOL_OP_RELEASE_DESC, 0, 0, sub_id, 0, 0);
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_busy) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iomempoolctl: releasing pinned subslice did not fail with EBUSY\n",
        );
        return 8;
    }

    // 3.3 COMPLETE_UNPIN (op = 2, desc_id = sub_id), then release sub_id and root_id (op = 3).
    let mut unpin_req = encode_dma_prepare_wire(
        IOMPOOL_DMA_OP_COMPLETE_UNPIN,
        sub_id,
        DMA_PAGE_ALIGN_MASK,
        DMA_MAX_SEG_LEN,
    );
    if ioctl_rc(fd, IOMPOOL_IOC_DMA_PREPARE, &mut unpin_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: COMPLETE_UNPIN failed\n");
        return 9;
    }

    let mut rel_sub = encode_alloc_slice_wire(IOMPOOL_OP_RELEASE_DESC, 0, 0, sub_id, 0, 0);
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_sub) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: release unpinned sub_id failed\n");
        return 10;
    }

    let mut rel_root = encode_alloc_slice_wire(IOMPOOL_OP_RELEASE_DESC, 0, 0, root_id, 0, 0);
    if ioctl_rc(fd, IOMPOOL_IOC_ALLOC_SLICE, &mut rel_root) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomempoolctl: release root_id failed\n");
        return 11;
    }

    // 4. Read sysctlbyname("kern.iokit_iomem_pool_summary") ([1, 269] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_IOKIT_IOMEM_POOL_SUMMARY,
        KERN_IOKIT_IOMEM_POOL_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"iomempoolctl: sysctlbyname kern.iokit_iomem_pool_summary failed\n",
            );
            return 12;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"iomempoolctl: close /dev/iomempool failed\n");
        return 13;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"iomempoolctl: empty iokit_iomem_pool_summary telemetry\n",
        );
        return 14;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iomempoolctl: subslice_ro_guard=EPERM dma_pin=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
