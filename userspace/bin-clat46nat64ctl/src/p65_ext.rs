//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-clat46nat64ctl`.

use super::*;

pub(super) fn encode_config_prefix_wire(
    op: u32,
    if_index: u32,
    prefix_len: u32,
    clat_v4: u32,
    nat64_hi64: u64,
    clat_v6_hi64: u64,
    clat_v6_lo64: u64,
) -> [u8; CLAT46_CONFIG_WIRE_LEN] {
    let mut out = [0u8; CLAT46_CONFIG_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&if_index.to_le_bytes());
    out[8..12].copy_from_slice(&prefix_len.to_le_bytes());
    out[12..16].copy_from_slice(&clat_v4.to_le_bytes());
    out[16..24].copy_from_slice(&nat64_hi64.to_le_bytes());
    out[24..32].copy_from_slice(&clat_v6_hi64.to_le_bytes());
    out[32..40].copy_from_slice(&clat_v6_lo64.to_le_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_xlat_packet_wire(
    if_index: u32,
    dir: u8,
    in_proto: u8,
    in_tos_tclass: u8,
    in_icmp_type: u8,
    in_v4: u32,
    payload_len: u32,
    in_v6_hi64: u64,
    in_v6_lo64: u64,
) -> [u8; CLAT46_XLAT_WIRE_LEN] {
    let mut out = [0u8; CLAT46_XLAT_WIRE_LEN];
    out[0..4].copy_from_slice(&if_index.to_le_bytes());
    out[4] = dir;
    out[5] = in_proto;
    out[6] = in_tos_tclass;
    out[7] = in_icmp_type;
    out[8..12].copy_from_slice(&in_v4.to_le_bytes());
    out[12..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..24].copy_from_slice(&in_v6_hi64.to_le_bytes());
    out[24..32].copy_from_slice(&in_v6_lo64.to_le_bytes());
    out
}

pub(super) fn decode_out_v6_hi64(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(super) fn decode_out_v4_or_lo32(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

pub(super) fn decode_out_proto(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[44]
}

pub(super) fn decode_out_icmp_type(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[46]
}

pub(super) fn decode_out_l4s_preserved(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[47]
}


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
