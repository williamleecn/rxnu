//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-netagentctl`.

use super::*;

pub(super) fn encode_control_wire(
    op: u32,
    agent_id: u32,
    flags: u32,
    if_index: u32,
    uuid: &[u8; 16],
) -> [u8; NAGENT_CONTROL_WIRE_LEN] {
    let mut out = [0u8; NAGENT_CONTROL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&agent_id.to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    out[12..16].copy_from_slice(&if_index.to_le_bytes());
    out[16..32].copy_from_slice(uuid);
    out
}

pub(super) fn decode_ctrl_agent_id(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(super) fn decode_ctrl_out_effective_flags(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(super) fn decode_ctrl_out_triggers(raw: &[u8; NAGENT_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

#[allow(clippy::too_many_arguments)]
pub(super) fn encode_eyeballs_race_wire(
    v6_if: u32,
    v4_if: u32,
    v6_srtt_us: u32,
    v4_srtt_us: u32,
    v6_reach: u8,
    v4_reach: u8,
    clat: u8,
    budget: u32,
) -> [u8; NAGENT_RACE_WIRE_LEN] {
    let mut out = [0u8; NAGENT_RACE_WIRE_LEN];
    out[0..4].copy_from_slice(&v6_if.to_le_bytes());
    out[4..8].copy_from_slice(&v4_if.to_le_bytes());
    out[8..12].copy_from_slice(&v6_srtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&v4_srtt_us.to_le_bytes());
    out[16] = v6_reach;
    out[17] = v4_reach;
    out[18] = clat;
    out[20..24].copy_from_slice(&budget.to_le_bytes());
    out
}

pub(super) fn decode_race_out_winner_family(raw: &[u8; NAGENT_RACE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(super) fn decode_race_out_v4_fb(raw: &[u8; NAGENT_RACE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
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
