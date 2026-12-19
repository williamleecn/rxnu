#![no_std]
#![no_main]

//! `/usr/bin/quicpacectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin `Network.framework` QUIC / UDP Generic Segmentation & Receive Offload (`UDP_GSO` /
//! `UDP_GRO` 64-Segment Batching) & `EDT` Earliest-Departure-Time Pacing Engine (`/dev/quicpace`)
//! Verification Utility (Stage M177, `v34.2.0`):
//! 1. Opens `/dev/quicpace` (`O_RDWR = 2`).
//! 2. Runs `GSO_SEGMENT` (`QPACE_IOC_GSO_GRO = 0xC028_5101`, `op = 1`, `flow_id = 1`,
//!    `total_payload_bytes = 12000`, `gso_segment_size = 1200`, `in_tos_tclass = 0x01` L4S
//!    `ECT(1)`), verifying `out_segment_count == 10`, `out_wire_packets == 10`, and
//!    `out_l4s_ect1 == 1`.
//! 3. Runs `GRO_COALESCE` (`op = 2`, `12000 / 1200`), verifying `out_segment_count == 10`,
//!    `out_wire_packets == 1`, and `out_l4s_ect1 == 1`.
//! 4. Configures `EDT` flow (`QPACE_IOC_EDT_PACE = 0xC030_5102`, `op = 1`, `flow_id = 1`,
//!    `rate_bps = 8_000_000`, `now_ns = 1_000_000`, `horizon_ns = 1_500_000`), schedules pkt #1
//!    (`op = 2`, `pkt_bytes = 1000`, `out_departure_ns == 1_000_000`) and pkt #2 (`op = 2`,
//!    `out_departure_ns == 2_000_000`), and verifies pkt #3 (`dep = 3_000_000 > 2_500_000`
//!    horizon cutoff) returns `Err(ERRNO_EAGAIN)` (`35`).
//! 5. Queries `sysctl [1, 258]` (`kern.net_quic_gso_pacing_summary`), closes `fd`, prints:
//!    `quicpacectl: udp_gso_gro=OK edt_horizon=EAGAIN <summary> status=OK\n`
//!    and exits `0`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn quicpacectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/quicpace (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_QUICPACE_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"quicpacectl: open /dev/quicpace failed\n");
            return 1;
        }
    };

    // 2. Run GSO_SEGMENT (op = 1, 12000 / 1200, in_tos_tclass = 0x01 L4S ECT(1)).
    let mut gso_wire = encode_gso_gro_wire(
        QUIC_OP_GSO_SEGMENT,
        TEST_FLOW_ID,
        TEST_TOTAL_PAYLOAD_BYTES,
        TEST_GSO_SEGMENT_SIZE,
        TEST_L4S_ECT1_TOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_GSO_GRO,
        gso_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_gso_out_segment_count(&gso_wire) != EXPECTED_SEGMENT_COUNT
        || decode_gso_out_wire_packets(&gso_wire) != EXPECTED_SEGMENT_COUNT
        || decode_gso_out_l4s_ect1(&gso_wire) != 1
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: GSO_SEGMENT verification failed\n");
        return 2;
    }

    // 3. Run GRO_COALESCE (op = 2, 12000 / 1200, in_tos_tclass = 0x01 L4S ECT(1)).
    let mut gro_wire = encode_gso_gro_wire(
        QUIC_OP_GRO_COALESCE,
        TEST_FLOW_ID,
        TEST_TOTAL_PAYLOAD_BYTES,
        TEST_GSO_SEGMENT_SIZE,
        TEST_L4S_ECT1_TOS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_GSO_GRO,
        gro_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_gso_out_segment_count(&gro_wire) != EXPECTED_SEGMENT_COUNT
        || decode_gso_out_wire_packets(&gro_wire) != 1
        || decode_gso_out_l4s_ect1(&gro_wire) != 1
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: GRO_COALESCE verification failed\n");
        return 3;
    }

    // 4. Configure EDT pacing flow (op = 1, 8 Mbps, now_ns = 1_000_000, horizon_ns = 1_500_000).
    let mut cfg_edt = encode_edt_pace_wire(
        EDT_OP_CONFIGURE_FLOW,
        TEST_FLOW_ID,
        TEST_EDT_RATE_BPS,
        TEST_EDT_NOW_NS,
        TEST_EDT_HORIZON_NS,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_EDT_PACE,
        cfg_edt.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: EDT_OP_CONFIGURE_FLOW failed\n");
        return 4;
    }

    // Schedule pkt #1 (op = 2, 1000B -> 1_000_000 ns tx_time -> dep = 1_000_000).
    let mut pkt1 = encode_edt_pace_wire(
        EDT_OP_SCHEDULE_PKT,
        TEST_FLOW_ID,
        TEST_EDT_RATE_BPS,
        TEST_EDT_NOW_NS,
        TEST_EDT_HORIZON_NS,
        TEST_EDT_PKT_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_EDT_PACE,
        pkt1.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_edt_out_departure_ns(&pkt1) != EXPECTED_PKT1_DEPARTURE_NS
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: EDT pkt #1 departure timestamp mismatch\n");
        return 5;
    }

    // Schedule pkt #2 (op = 2, 1000B -> dep = 2_000_000).
    let mut pkt2 = encode_edt_pace_wire(
        EDT_OP_SCHEDULE_PKT,
        TEST_FLOW_ID,
        TEST_EDT_RATE_BPS,
        TEST_EDT_NOW_NS,
        TEST_EDT_HORIZON_NS,
        TEST_EDT_PKT_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_EDT_PACE,
        pkt2.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_edt_out_departure_ns(&pkt2) != EXPECTED_PKT2_DEPARTURE_NS
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: EDT pkt #2 departure timestamp mismatch\n");
        return 6;
    }

    // Schedule pkt #3 (op = 2, dep = 3_000_000, 3.0 - 1.0 = 2.0 ms > 1.5 ms horizon -> EAGAIN = 35).
    let mut pkt3 = encode_edt_pace_wire(
        EDT_OP_SCHEDULE_PKT,
        TEST_FLOW_ID,
        TEST_EDT_RATE_BPS,
        TEST_EDT_NOW_NS,
        TEST_EDT_HORIZON_NS,
        TEST_EDT_PKT_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        QPACE_IOC_EDT_PACE,
        pkt3.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EAGAIN)
    {
        close_fd(fd);
        write_all(2, b"quicpacectl: EDT pkt #3 did not backpressure with EAGAIN (35)\n");
        return 7;
    }

    // 5. Query sysctl [1, 258] (kern.net_quic_gso_pacing_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_NET_QUIC_GSO_PACING_SUMMARY_OID];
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
            b"quicpacectl: sysctl kern.net_quic_gso_pacing_summary [1, 258] failed\n",
        );
        return 8;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"quicpacectl: close /dev/quicpace failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"quicpacectl: empty net_quic_gso_pacing_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"quicpacectl: udp_gso_gro=OK edt_horizon=EAGAIN ",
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
