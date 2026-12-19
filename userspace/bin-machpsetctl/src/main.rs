#![no_std]
#![no_main]

//! `/usr/bin/machpsetctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach `IKOT_PORT_SET` (`3`) Starvation-Free Round-Robin Multiplexer (`MIG 3201..3203`) &
//! `MACH_RCV_SYNC_WAIT` (`0x0000_4000`) Turnstile Receive-Side QoS Inheritance Handoff
//! (`/dev/machportset`) Verification Utility (Stage M171, `v33.1.0`):
//! 1. Opens `/dev/machportset` (`O_RDWR = 2`).
//! 2. Allocates 1 port set (`MPSET_IOC_MEMBER_OP = 0xC020_5301`, `op = 1`, `pset >= 0xB101`) and
//!    2 ports (`op = 2`, `port_a >= 0xC101`, `port_b > port_a`), moves both into `pset` (`op = 3`,
//!    `out_member_count == 2`), enqueues two messages on `port_a` (`op = 5`, tags `0x11`, `0x12`)
//!    and one message on `port_b` (`op = 5`, tag `0x21`).
//! 3. Dequeues three messages via `MPSET_IOC_MUX_SYNC_RCV` (`0xC020_5302`, `op = 1`), verifying
//!    starvation-free round-robin alternation: `(port_a, 0x11)`, `(port_b, 0x21)`, `(port_a, 0x12)`.
//! 4. Arms `MACH_RCV_SYNC_WAIT` (`op = 2`, `pset_or_port = port_a`, `receiver_qos = 33`,
//!    `sender_qos = 17`), verifies `out_boosted_qos == 33`, completes (`op = 3`), verifies
//!    `out_restored_qos == 17`.
//! 5. Queries `sysctl [1, 252]` (`kern.mach_port_set_summary`), closes `fd`, prints:
//!    `machpsetctl: rr_mux=OK sync_wait_qos=OK <summary> status=OK\n`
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
    "call machpsetctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn machpsetctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machportset (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHPORTSET_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machpsetctl: open /dev/machportset failed\n");
            return 1;
        }
    };

    // 2. Allocate 1 port set (op = 1, pset >= 0xB101) and 2 ports (op = 2, port_a >= 0xC101, port_b > port_a).
    let mut alloc_set = encode_member_op_wire(MPSET_OP_ALLOC_SET, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        alloc_set.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: allocate port set failed\n");
        return 2;
    }
    let pset = decode_member_pset_name(&alloc_set);
    if pset < MPSET_NAME_BASE {
        close_fd(fd);
        write_all(2, b"machpsetctl: unexpected pset_name\n");
        return 3;
    }

    let mut alloc_pa = encode_member_op_wire(MPSET_OP_ALLOC_PORT, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        alloc_pa.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: allocate port_a failed\n");
        return 4;
    }
    let port_a = decode_member_port_name(&alloc_pa);
    if port_a < MPSET_PORT_BASE {
        close_fd(fd);
        write_all(2, b"machpsetctl: unexpected port_a name\n");
        return 5;
    }

    let mut alloc_pb = encode_member_op_wire(MPSET_OP_ALLOC_PORT, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        alloc_pb.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: allocate port_b failed\n");
        return 6;
    }
    let port_b = decode_member_port_name(&alloc_pb);
    if port_b <= port_a {
        close_fd(fd);
        write_all(2, b"machpsetctl: unexpected port_b name\n");
        return 7;
    }

    // 3. Move both ports into pset (op = 3, out_member_count == 2).
    let mut mv_a = encode_member_op_wire(MPSET_OP_MOVE_MEMBER, pset, port_a, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        mv_a.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_member_out_count(&mv_a) != 1
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: move port_a into pset failed\n");
        return 8;
    }

    let mut mv_b = encode_member_op_wire(MPSET_OP_MOVE_MEMBER, pset, port_b, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        mv_b.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_member_out_count(&mv_b) != 2
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: move port_b into pset failed\n");
        return 9;
    }

    // 4. Enqueue 0x11, 0x12 on port_a and 0x21 on port_b (op = 5).
    let mut enq_a1 = encode_member_op_wire(MPSET_OP_ENQUEUE_MSG, 0, port_a, MSG_TAG_A1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        enq_a1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_member_out_port_queued(&enq_a1) != 1
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: enqueue 0x11 on port_a failed\n");
        return 10;
    }

    let mut enq_a2 = encode_member_op_wire(MPSET_OP_ENQUEUE_MSG, 0, port_a, MSG_TAG_A2);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        enq_a2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_member_out_port_queued(&enq_a2) != 2
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: enqueue 0x12 on port_a failed\n");
        return 11;
    }

    let mut enq_b1 = encode_member_op_wire(MPSET_OP_ENQUEUE_MSG, 0, port_b, MSG_TAG_B1);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MEMBER_OP,
        enq_b1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_member_out_port_queued(&enq_b1) != 1
        || decode_member_out_total_queued(&enq_b1) < 3
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: enqueue 0x21 on port_b failed\n");
        return 12;
    }

    // 5. Starvation-free round-robin dequeue (op = 1): (port_a, 0x11), (port_b, 0x21), (port_a, 0x12).
    let mut deq1 = encode_mux_sync_rcv_wire(MPSET_MUX_OP_DEQUEUE_RR, pset, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MUX_SYNC_RCV,
        deq1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_mux_out_selected_port(&deq1) != port_a
        || decode_mux_out_msg_tag(&deq1) != MSG_TAG_A1
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: 1st DEQUEUE_RR mismatch\n");
        return 13;
    }

    let mut deq2 = encode_mux_sync_rcv_wire(MPSET_MUX_OP_DEQUEUE_RR, pset, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MUX_SYNC_RCV,
        deq2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_mux_out_selected_port(&deq2) != port_b
        || decode_mux_out_msg_tag(&deq2) != MSG_TAG_B1
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: 2nd DEQUEUE_RR round-robin alternation failed\n");
        return 14;
    }

    let mut deq3 = encode_mux_sync_rcv_wire(MPSET_MUX_OP_DEQUEUE_RR, pset, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MUX_SYNC_RCV,
        deq3.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_mux_out_selected_port(&deq3) != port_a
        || decode_mux_out_msg_tag(&deq3) != MSG_TAG_A2
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: 3rd DEQUEUE_RR mismatch\n");
        return 15;
    }

    // 6. Arm MACH_RCV_SYNC_WAIT (op = 2, port_a, receiver_qos = 33, sender_qos = 17) and complete (op = 3).
    let mut arm_sw = encode_mux_sync_rcv_wire(
        MPSET_MUX_OP_ARM_SYNC_WAIT,
        port_a,
        TEST_RECEIVER_QOS,
        TEST_SENDER_QOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MUX_SYNC_RCV,
        arm_sw.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_mux_out_boosted_qos(&arm_sw) != TEST_RECEIVER_QOS
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: arm MACH_RCV_SYNC_WAIT QoS boost failed\n");
        return 16;
    }

    let mut done_sw = encode_mux_sync_rcv_wire(MPSET_MUX_OP_COMPLETE_SYNC_WAIT, port_a, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MPSET_IOC_MUX_SYNC_RCV,
        done_sw.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_mux_out_restored_qos(&done_sw) != TEST_SENDER_QOS
    {
        close_fd(fd);
        write_all(2, b"machpsetctl: complete MACH_RCV_SYNC_WAIT QoS restore failed\n");
        return 17;
    }

    // 7. Query sysctl [1, 252] (kern.mach_port_set_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_PORT_SET_SUMMARY_OID];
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
            b"machpsetctl: sysctl kern.mach_port_set_summary [1, 252] failed\n",
        );
        return 18;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machpsetctl: close /dev/machportset failed\n");
        return 19;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(2, b"machpsetctl: empty mach_port_set_summary telemetry\n");
        return 20;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machpsetctl: rr_mux=OK sync_wait_qos=OK ",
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
