#![no_std]
#![no_main]

//! `/usr/bin/machnotifyctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Mach Port Notifications (`MACH_NOTIFY_NO_SENDERS = 70`, `MACH_NOTIFY_DEAD_NAME = 72`) &
//! Bounded `mpl_qlimit` Non-Blocking Queue Backpressure (`EAGAIN = 35`) Verification Utility
//! (Stage M166, `v32.1.0`):
//! 1. Opens `/dev/machnotify` (`O_RDWR = 2`).
//! 2. Allocates port #1 (`op = 1`, `sync_or_srights = 1`) via `MNOTIFY_IOC_REQUEST`
//!    (`0xC020_4D01`), verifying `port1 >= 0xA101` and `out_mscount == 1`.
//! 3. Arms `MACH_NOTIFY_NO_SENDERS = 70` (`op = 2`, `notify_port = 0xB001`, `sync = 1`), drops
//!    send right (`op = 3`), and verifies `out_delivered_msgid == 70` and `out_srights_rem == 0`.
//! 4. Arms `MACH_NOTIFY_DEAD_NAME = 72` (`op = 2`, `notify_port = 0xB002`), allocates port #2
//!    (`op = 1`, `sync_or_srights = 1`), destroys port #1 (`op = 4`), and verifies
//!    `out_delivered_msgid == 72`.
//! 5. Sets `mpl_qlimit = 1` on `port2` via `MNOTIFY_IOC_QUEUE_OP` (`0xC018_4D02`, `op = 1`),
//!    enqueues 1 message (`op = 2`, `out_queued_msgs == 1`), verifies a 2nd non-blocking enqueue
//!    fails with `ERRNO_EAGAIN` (`35`), and destroys `port2` (`op = 4`).
//! 6. Queries `sysctl [1, 247]` (`kern.mach_port_notify_summary`), closes `fd`, prints:
//!    `machnotifyctl: no_senders=OK dead_name=OK qlimit_backpressure=EAGAIN <summary> status=OK\n`
//!    and exits `0`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machnotifyctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn machnotifyctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machnotify (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHNOTIFY_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machnotifyctl: open /dev/machnotify failed\n");
            return 1;
        }
    };

    // 2. Allocate port #1 (op = 1, sync_or_srights = 1), verify port1 >= 0xA101 and out_mscount == 1.
    let mut alloc1 = encode_notify_request_wire(MNOTIFY_REQ_OP_ALLOC_PORT, 0, 0, 0, 1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        alloc1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: allocate port #1 failed\n");
        return 2;
    }
    let port1 = decode_req_port_name(&alloc1);
    if port1 < MACH_NOTIFY_PORT_BASE || decode_req_out_mscount(&alloc1) != 1 {
        close_fd(fd);
        write_all(2, b"machnotifyctl: unexpected port #1 or mscount\n");
        return 3;
    }

    // 3. Arm MACH_NOTIFY_NO_SENDERS = 70 (op = 2, port_name = port1, notify_port = 0xB001, notify_msgid = 70, sync = 1).
    let mut arm_ns = encode_notify_request_wire(
        MNOTIFY_REQ_OP_ARM_NOTIFY,
        port1,
        NOTIFY_DEST_NO_SENDERS,
        MACH_NOTIFY_NO_SENDERS,
        1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        arm_ns.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: arm MACH_NOTIFY_NO_SENDERS failed\n");
        return 4;
    }

    // 4. Drop send right (op = 3, port_name = port1), verify out_delivered_msgid == 70 and out_srights_rem == 0.
    let mut drop_sr = encode_notify_request_wire(MNOTIFY_REQ_OP_DROP_SRIGHT, port1, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        drop_sr.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_req_out_delivered_msgid(&drop_sr) != MACH_NOTIFY_NO_SENDERS
        || decode_req_out_srights_rem(&drop_sr) != 0
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: NO_SENDERS delivery check failed\n");
        return 5;
    }

    // 5. Arm MACH_NOTIFY_DEAD_NAME = 72 on port1, allocate port #2 for qlimit test, then destroy port #1.
    let mut arm_dn = encode_notify_request_wire(
        MNOTIFY_REQ_OP_ARM_NOTIFY,
        port1,
        NOTIFY_DEST_DEAD_NAME,
        MACH_NOTIFY_DEAD_NAME,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        arm_dn.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: arm MACH_NOTIFY_DEAD_NAME failed\n");
        return 6;
    }

    let mut alloc2 = encode_notify_request_wire(MNOTIFY_REQ_OP_ALLOC_PORT, 0, 0, 0, 1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        alloc2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: allocate port #2 failed\n");
        return 7;
    }
    let port2 = decode_req_port_name(&alloc2);
    if port2 < MACH_NOTIFY_PORT_BASE || decode_req_out_mscount(&alloc2) != 1 {
        close_fd(fd);
        write_all(2, b"machnotifyctl: unexpected port #2 or mscount\n");
        return 8;
    }

    let mut destroy1 = encode_notify_request_wire(MNOTIFY_REQ_OP_DESTROY_PORT, port1, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        destroy1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_req_out_delivered_msgid(&destroy1) != MACH_NOTIFY_DEAD_NAME
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: DEAD_NAME delivery check failed\n");
        return 9;
    }

    // 6. Set mpl_qlimit = 1 on port2, enqueue 1 msg, verify 2nd non-blocking enqueue returns ERRNO_EAGAIN (35), then destroy port2.
    let mut set_qlim = encode_queue_op_wire(MNOTIFY_QOP_SET_QLIMIT, port2, 1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_QUEUE_OP,
        set_qlim.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_qop_out_qlimit(&set_qlim) != 1
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: set mpl_qlimit=1 failed\n");
        return 10;
    }

    let mut enq1 = encode_queue_op_wire(MNOTIFY_QOP_ENQUEUE_NONBLOCK, port2, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_QUEUE_OP,
        enq1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_qop_out_queued_msgs(&enq1) != 1
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: 1st non-blocking enqueue failed\n");
        return 11;
    }

    let mut enq2 = encode_queue_op_wire(MNOTIFY_QOP_ENQUEUE_NONBLOCK, port2, 0);
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_QUEUE_OP,
        enq2.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == ERRNO_EAGAIN => {}
        _ => {
            close_fd(fd);
            write_all(2, b"machnotifyctl: 2nd enqueue did not return EAGAIN (35)\n");
            return 12;
        }
    }

    let mut destroy2 = encode_notify_request_wire(MNOTIFY_REQ_OP_DESTROY_PORT, port2, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MNOTIFY_IOC_REQUEST,
        destroy2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machnotifyctl: destroy port #2 failed\n");
        return 13;
    }

    // 7. Query sysctl [1, 247] (kern.mach_port_notify_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_PORT_NOTIFY_SUMMARY_OID];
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
            b"machnotifyctl: sysctl kern.mach_port_notify_summary [1, 247] failed\n",
        );
        return 14;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machnotifyctl: close /dev/machnotify failed\n");
        return 15;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"machnotifyctl: empty mach_port_notify_summary telemetry\n",
        );
        return 16;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machnotifyctl: no_senders=OK dead_name=OK qlimit_backpressure=EAGAIN ",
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
