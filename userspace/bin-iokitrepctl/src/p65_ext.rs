//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-iokitrepctl`.

use super::*;

pub(super) fn encode_update_sample_wire(
    op: u32,
    format: u8,
    state_index: u8,
    category: u16,
    channel_id: u64,
    registry_entry_id: u64,
    value_or_delta: u64,
) -> [u8; IOREP_SAMPLE_WIRE_LEN] {
    let mut out = [0u8; IOREP_SAMPLE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4] = format;
    out[5] = state_index;
    out[6..8].copy_from_slice(&category.to_le_bytes());
    out[8..16].copy_from_slice(&channel_id.to_le_bytes());
    out[16..24].copy_from_slice(&registry_entry_id.to_le_bytes());
    out[24..32].copy_from_slice(&value_or_delta.to_le_bytes());
    out
}

pub(super) fn decode_sample_out_total_count(raw: &[u8; IOREP_SAMPLE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(super) fn decode_sample_bucket_b0(raw: &[u8; IOREP_SAMPLE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[48], raw[49], raw[50], raw[51]])
}

pub(super) fn decode_sample_bucket_b1(raw: &[u8; IOREP_SAMPLE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[52], raw[53], raw[54], raw[55]])
}

pub(super) fn encode_interest_notify_wire(
    op: u32,
    interest_type: u32,
    registry_entry_id: u64,
    sub_id: u32,
    msg_type_or_fanout: u32,
) -> [u8; IOREP_INTEREST_WIRE_LEN] {
    let mut out = [0u8; IOREP_INTEREST_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&interest_type.to_le_bytes());
    out[8..16].copy_from_slice(&registry_entry_id.to_le_bytes());
    out[16..20].copy_from_slice(&sub_id.to_le_bytes());
    out[20..24].copy_from_slice(&msg_type_or_fanout.to_le_bytes());
    out
}

pub(super) fn decode_interest_sub_id(raw: &[u8; IOREP_INTEREST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

pub(super) fn decode_interest_msg_or_fanout(raw: &[u8; IOREP_INTEREST_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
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
