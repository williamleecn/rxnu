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

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EAGAIN: u64 = 35;

const CTL_KERN: i32 = 1;
const KERN_NET_QUIC_GSO_PACING_SUMMARY_OID: i32 = 258;

const DEV_QUICPACE_CSTR: &[u8] = b"/dev/quicpace\0";

const QPACE_IOC_GSO_GRO: u64 = 0xC028_5101;
const QPACE_IOC_EDT_PACE: u64 = 0xC030_5102;

const QPACE_GSO_GRO_WIRE_LEN: usize = 40;
const QPACE_EDT_PACE_WIRE_LEN: usize = 48;

const QUIC_OP_GSO_SEGMENT: u32 = 1;
const QUIC_OP_GRO_COALESCE: u32 = 2;

const EDT_OP_CONFIGURE_FLOW: u32 = 1;
const EDT_OP_SCHEDULE_PKT: u32 = 2;

const TEST_FLOW_ID: u32 = 1;
const TEST_TOTAL_PAYLOAD_BYTES: u32 = 12_000;
const TEST_GSO_SEGMENT_SIZE: u32 = 1_200;
const TEST_L4S_ECT1_TOS: u8 = 0x01;
const EXPECTED_SEGMENT_COUNT: u32 = 10;

const TEST_EDT_RATE_BPS: u64 = 8_000_000;
const TEST_EDT_NOW_NS: u64 = 1_000_000;
const TEST_EDT_HORIZON_NS: u64 = 1_500_000;
const TEST_EDT_PKT_BYTES: u32 = 1_000;
const EXPECTED_PKT1_DEPARTURE_NS: u64 = 1_000_000;
const EXPECTED_PKT2_DEPARTURE_NS: u64 = 2_000_000;

fn encode_gso_gro_wire(
    op: u32,
    flow_id: u32,
    total_payload_bytes: u32,
    gso_segment_size: u32,
    in_tos_tclass: u8,
) -> [u8; QPACE_GSO_GRO_WIRE_LEN] {
    let mut out = [0u8; QPACE_GSO_GRO_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&flow_id.to_le_bytes());
    out[8..12].copy_from_slice(&total_payload_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&gso_segment_size.to_le_bytes());
    out[16] = in_tos_tclass;
    out
}

fn decode_gso_out_segment_count(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn decode_gso_out_wire_packets(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn decode_gso_out_l4s_ect1(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u8 {
    raw[33]
}

fn encode_edt_pace_wire(
    op: u32,
    flow_id: u32,
    rate_bps: u64,
    now_ns: u64,
    horizon_ns: u64,
    pkt_bytes: u32,
) -> [u8; QPACE_EDT_PACE_WIRE_LEN] {
    let mut out = [0u8; QPACE_EDT_PACE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&flow_id.to_le_bytes());
    out[8..16].copy_from_slice(&rate_bps.to_le_bytes());
    out[16..24].copy_from_slice(&now_ns.to_le_bytes());
    out[24..32].copy_from_slice(&horizon_ns.to_le_bytes());
    out[32..36].copy_from_slice(&pkt_bytes.to_le_bytes());
    out
}

fn decode_edt_out_departure_ns(raw: &[u8; QPACE_EDT_PACE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call quicpacectl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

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
