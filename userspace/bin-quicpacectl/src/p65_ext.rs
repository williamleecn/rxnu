//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const ERRNO_EAGAIN: u64 = 35;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_NET_QUIC_GSO_PACING_SUMMARY_OID: i32 = 258;

pub(super) const DEV_QUICPACE_CSTR: &[u8] = b"/dev/quicpace\0";

pub(super) const QPACE_IOC_GSO_GRO: u64 = 0xC028_5101;
pub(super) const QPACE_IOC_EDT_PACE: u64 = 0xC030_5102;

pub(super) const QPACE_GSO_GRO_WIRE_LEN: usize = 40;
pub(super) const QPACE_EDT_PACE_WIRE_LEN: usize = 48;

pub(super) const QUIC_OP_GSO_SEGMENT: u32 = 1;
pub(super) const QUIC_OP_GRO_COALESCE: u32 = 2;

pub(super) const EDT_OP_CONFIGURE_FLOW: u32 = 1;
pub(super) const EDT_OP_SCHEDULE_PKT: u32 = 2;

pub(super) const TEST_FLOW_ID: u32 = 1;
pub(super) const TEST_TOTAL_PAYLOAD_BYTES: u32 = 12_000;
pub(super) const TEST_GSO_SEGMENT_SIZE: u32 = 1_200;
pub(super) const TEST_L4S_ECT1_TOS: u8 = 0x01;
pub(super) const EXPECTED_SEGMENT_COUNT: u32 = 10;

pub(super) const TEST_EDT_RATE_BPS: u64 = 8_000_000;
pub(super) const TEST_EDT_NOW_NS: u64 = 1_000_000;
pub(super) const TEST_EDT_HORIZON_NS: u64 = 1_500_000;
pub(super) const TEST_EDT_PKT_BYTES: u32 = 1_000;
pub(super) const EXPECTED_PKT1_DEPARTURE_NS: u64 = 1_000_000;
pub(super) const EXPECTED_PKT2_DEPARTURE_NS: u64 = 2_000_000;

pub(super) fn encode_gso_gro_wire(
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

pub(super) fn decode_gso_out_segment_count(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(super) fn decode_gso_out_wire_packets(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

pub(super) fn decode_gso_out_l4s_ect1(raw: &[u8; QPACE_GSO_GRO_WIRE_LEN]) -> u8 {
    raw[33]
}

pub(super) fn encode_edt_pace_wire(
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

pub(super) fn decode_edt_out_departure_ns(raw: &[u8; QPACE_EDT_PACE_WIRE_LEN]) -> u64 {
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
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

