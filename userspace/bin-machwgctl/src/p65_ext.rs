//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-machwgctl`.

use super::*;

pub(super) fn encode_membership_wire(
    op: u32,
    wg_id: u32,
    wg_type: u32,
    tid: u32,
    join_token: u64,
    target_qos: u32,
) -> [u8; MWG_MEMBERSHIP_WIRE_LEN] {
    let mut out = [0u8; MWG_MEMBERSHIP_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&wg_id.to_le_bytes());
    out[8..12].copy_from_slice(&wg_type.to_le_bytes());
    out[12..16].copy_from_slice(&tid.to_le_bytes());
    out[16..24].copy_from_slice(&join_token.to_le_bytes());
    out[24..28].copy_from_slice(&target_qos.to_le_bytes());
    out
}

pub(super) fn decode_membership_wg_id(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(super) fn decode_membership_join_token(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

pub(super) fn decode_membership_out_count(raw: &[u8; MWG_MEMBERSHIP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

pub(super) fn encode_frame_deadline_wire(
    wg_id: u32,
    frame_seq: u32,
    start_ns: u64,
    deadline_ns: u64,
    finish_ns: u64,
    consumer_waiting: u32,
) -> [u8; MWG_FRAME_DEADLINE_WIRE_LEN] {
    let mut out = [0u8; MWG_FRAME_DEADLINE_WIRE_LEN];
    out[0..4].copy_from_slice(&wg_id.to_le_bytes());
    out[4..8].copy_from_slice(&frame_seq.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&deadline_ns.to_le_bytes());
    out[24..32].copy_from_slice(&finish_ns.to_le_bytes());
    out[32..36].copy_from_slice(&consumer_waiting.to_le_bytes());
    out
}

pub(super) fn decode_frame_out_on_time(raw: &[u8; MWG_FRAME_DEADLINE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

pub(super) fn decode_frame_out_coop_boosted(raw: &[u8; MWG_FRAME_DEADLINE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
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
