//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-pmsetsmcctl`.

use super::*;

pub(super) fn encode_smc_read_wire(key_fourcc: u32) -> [u8; SMC_KEY_READ_WIRE_LEN] {
    let mut out = [0u8; SMC_KEY_READ_WIRE_LEN];
    out[0..4].copy_from_slice(&key_fourcc.to_le_bytes());
    out
}

pub(super) fn decode_smc_read_meta(raw: &[u8; SMC_KEY_READ_WIRE_LEN]) -> (u32, u32, u32) {
    let dtype = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let dlen = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let status = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (dtype, dlen, status)
}

pub(super) fn encode_iopm_assert_wire(op: u32, assertion_mask: u32, assertion_id: u32) -> [u8; IOPM_ASSERTION_WIRE_LEN] {
    let mut out = [0u8; IOPM_ASSERTION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&assertion_mask.to_le_bytes());
    out[8..12].copy_from_slice(&assertion_id.to_le_bytes());
    out
}

pub(super) fn decode_iopm_assert_out(raw: &[u8; IOPM_ASSERTION_WIRE_LEN]) -> (u32, u32) {
    let assertion_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let sleep_blocked = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (assertion_id, sleep_blocked)
}

pub(super) fn encode_thermal_wire(set_or_get: u32, level: u32) -> [u8; IOPM_THERMAL_WIRE_LEN] {
    let mut out = [0u8; IOPM_THERMAL_WIRE_LEN];
    out[0..4].copy_from_slice(&set_or_get.to_le_bytes());
    out[4..8].copy_from_slice(&level.to_le_bytes());
    out
}

pub(super) fn decode_thermal_level(raw: &[u8; IOPM_THERMAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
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

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}
