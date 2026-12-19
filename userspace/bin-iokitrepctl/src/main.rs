#![no_std]
#![no_main]

//! `/usr/bin/iokitrepctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! I/O Kit `IOReporter` (`IOREPORT_FMT_HISTOGRAM = 3`, `DMA_IOMMU`) & `IOService` Interest
//! Notification (`IOMSG_DEVICE_HAS_POWERED_ON = 0xE000_0230`, `/dev/ioreport`) Verification
//! Utility (Stage M168, `v32.3.0`):
//! 1. Opens `/dev/ioreport` (`O_RDWR = 2`).
//! 2. Records two `IOREPORT_FMT_HISTOGRAM = 3` latency samples (`8` us in `b0`, `42` us in `b1`)
//!    via `IOREP_IOC_UPDATE_SAMPLE` (`0xC040_4901`, `op = 1`, `category = 2`,
//!    `channel_id = 0x5654_4433_3448_4953`, `registry_entry_id = 0x1000_0034`), then reads
//!    snapshot (`op = 2`), verifying `out_total_count == 2`, `b0 == 1`, `b1 == 1`.
//! 3. Subscribes to `IOService` interest (`IOREP_IOC_INTEREST_NOTIFY = 0xC020_4902`, `op = 1`,
//!    `interest_type = 1`, `registry_entry_id = 0x1000_0034`), verifies `sub_id >= 1`, posts
//!    `IOMSG_DEVICE_HAS_POWERED_ON = 0xE000_0230` (`op = 2`), verifies `fanout >= 1`, and
//!    dequeues (`op = 3`), verifying popped `msg_type == 0xE000_0230`.
//! 4. Queries `sysctl [1, 249]` (`kern.iokit_reporter_summary`), closes `fd`, prints:
//!    `iokitrepctl: hist_64b=OK ioservice_interest=OK <summary> status=OK\n`
//!    and exits `0`.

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

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_IOKIT_REPORTER_SUMMARY_OID: i32 = 249;

const DEV_IOREPORT_CSTR: &[u8] = b"/dev/ioreport\0";

const IOREP_IOC_UPDATE_SAMPLE: u64 = 0xC040_4901;
const IOREP_IOC_INTEREST_NOTIFY: u64 = 0xC020_4902;

const IOREP_SAMPLE_WIRE_LEN: usize = 64;
const IOREP_INTEREST_WIRE_LEN: usize = 32;

const IOREP_SAMPLE_OP_RECORD: u32 = 1;
const IOREP_SAMPLE_OP_SNAPSHOT: u32 = 2;

const IOREPORT_FMT_HISTOGRAM: u8 = 3;
const IOREPORT_CAT_DMA_IOMMU: u16 = 2;

const TEST_CHANNEL_ID: u64 = 0x5654_4433_3448_4953;
const TEST_REGISTRY_ENTRY_ID: u64 = 0x1000_0034;

const TEST_SAMPLE_US_B0: u64 = 8;
const TEST_SAMPLE_US_B1: u64 = 42;

const IOREP_INTEREST_OP_SUBSCRIBE: u32 = 1;
const IOREP_INTEREST_OP_POST: u32 = 2;
const IOREP_INTEREST_OP_DEQUEUE: u32 = 3;

const IO_GENERAL_INTEREST_TYPE: u32 = 1;
const IOMSG_DEVICE_HAS_POWERED_ON: u32 = 0xE000_0230;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iokitrepctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn iokitrepctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/ioreport (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_IOREPORT_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"iokitrepctl: open /dev/ioreport failed\n");
            return 1;
        }
    };

    // 2. Record two IOREPORT_FMT_HISTOGRAM = 3 latency samples: 8 us (b0) and 42 us (b1).
    let mut sample1 = encode_update_sample_wire(
        IOREP_SAMPLE_OP_RECORD,
        IOREPORT_FMT_HISTOGRAM,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        TEST_CHANNEL_ID,
        TEST_REGISTRY_ENTRY_ID,
        TEST_SAMPLE_US_B0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_UPDATE_SAMPLE,
        sample1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: record histogram sample 8us failed\n");
        return 2;
    }

    let mut sample2 = encode_update_sample_wire(
        IOREP_SAMPLE_OP_RECORD,
        IOREPORT_FMT_HISTOGRAM,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        TEST_CHANNEL_ID,
        TEST_REGISTRY_ENTRY_ID,
        TEST_SAMPLE_US_B1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_UPDATE_SAMPLE,
        sample2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: record histogram sample 42us failed\n");
        return 3;
    }

    // 3. Read histogram snapshot (op = 2), verifying out_total_count == 2, b0 == 1, b1 == 1.
    let mut snap = encode_update_sample_wire(
        IOREP_SAMPLE_OP_SNAPSHOT,
        IOREPORT_FMT_HISTOGRAM,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        TEST_CHANNEL_ID,
        TEST_REGISTRY_ENTRY_ID,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_UPDATE_SAMPLE,
        snap.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_sample_out_total_count(&snap) != 2
        || decode_sample_bucket_b0(&snap) != 1
        || decode_sample_bucket_b1(&snap) != 1
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: histogram snapshot verification failed\n");
        return 4;
    }

    // 4. Subscribe to IOService interest (op = 1), post IOMSG_DEVICE_HAS_POWERED_ON (op = 2), dequeue (op = 3).
    let mut sub_req = encode_interest_notify_wire(
        IOREP_INTEREST_OP_SUBSCRIBE,
        IO_GENERAL_INTEREST_TYPE,
        TEST_REGISTRY_ENTRY_ID,
        0,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_INTEREST_NOTIFY,
        sub_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: IOService interest subscribe failed\n");
        return 5;
    }
    let sub_id = decode_interest_sub_id(&sub_req);
    if sub_id < 1 {
        close_fd(fd);
        write_all(2, b"iokitrepctl: invalid sub_id returned\n");
        return 6;
    }

    let mut post_req = encode_interest_notify_wire(
        IOREP_INTEREST_OP_POST,
        IO_GENERAL_INTEREST_TYPE,
        TEST_REGISTRY_ENTRY_ID,
        0,
        IOMSG_DEVICE_HAS_POWERED_ON,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_INTEREST_NOTIFY,
        post_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_interest_msg_or_fanout(&post_req) < 1
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: IOService interest post failed\n");
        return 7;
    }

    let mut deq_req = encode_interest_notify_wire(
        IOREP_INTEREST_OP_DEQUEUE,
        IO_GENERAL_INTEREST_TYPE,
        TEST_REGISTRY_ENTRY_ID,
        sub_id,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOREP_IOC_INTEREST_NOTIFY,
        deq_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_interest_msg_or_fanout(&deq_req) != IOMSG_DEVICE_HAS_POWERED_ON
    {
        close_fd(fd);
        write_all(2, b"iokitrepctl: IOService interest dequeue mismatch\n");
        return 8;
    }

    // 5. Query sysctl [1, 249] (kern.iokit_reporter_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_IOKIT_REPORTER_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(
            2,
            b"iokitrepctl: sysctl kern.iokit_reporter_summary [1, 249] failed\n",
        );
        return 9;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"iokitrepctl: close /dev/ioreport failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"iokitrepctl: empty iokit_reporter_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iokitrepctl: hist_64b=OK ioservice_interest=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
