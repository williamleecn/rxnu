//! Syscall wrappers, wire constants, and formatting helpers for `bin-darkwakectl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EBUSY: u64 = 16;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_IOKIT_DARKWAKE_SUMMARY_OID: i32 = 259;

pub(crate) const DEV_DARKWAKE_CSTR: &[u8] = b"/dev/darkwake\0";

pub(crate) const DWAKE_IOC_TRANSITION: u64 = 0xC030_4401;
pub(crate) const DWAKE_IOC_DRIVER_ACK: u64 = 0xC020_4402;

pub(crate) const DWAKE_TRANSITION_WIRE_LEN: usize = 48;
pub(crate) const DWAKE_DRIVER_ACK_WIRE_LEN: usize = 32;

pub(crate) const DWAKE_OP_TRANSITION: u32 = 1;

pub(crate) const DWAKE_ACK_OP_REGISTER: u32 = 1;
pub(crate) const DWAKE_ACK_OP_ACK_PREP: u32 = 2;

pub(crate) const PM_PHASE_FULL_WAKE: u32 = 1;
pub(crate) const PM_PHASE_SLEEP_PREP: u32 = 2;
pub(crate) const PM_PHASE_SYSTEM_SLEEP: u32 = 3;
pub(crate) const PM_PHASE_DARK_WAKE: u32 = 4;

pub(crate) const WAKE_REASON_NONE: u32 = 0;
pub(crate) const WAKE_REASON_MAGIC_PACKET_WOM: u32 = 2;

pub(crate) const THERMAL_LEVEL_NOMINAL: u32 = 0;
pub(crate) const THERMAL_LEVEL_SERIOUS: u32 = 2;

pub(crate) const TEST_DRIVER_TIMEOUT_MS: u32 = 2_000;

pub(crate) fn encode_driver_ack_wire(
    op: u32,
    driver_id: u32,
    ack_cookie: u64,
    elapsed_ms: u32,
    timeout_ms: u32,
) -> [u8; DWAKE_DRIVER_ACK_WIRE_LEN] {
    let mut out = [0u8; DWAKE_DRIVER_ACK_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&driver_id.to_le_bytes());
    out[8..16].copy_from_slice(&ack_cookie.to_le_bytes());
    out[16..20].copy_from_slice(&elapsed_ms.to_le_bytes());
    out[20..24].copy_from_slice(&timeout_ms.to_le_bytes());
    out
}

pub(crate) fn decode_driver_ack_id(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(crate) fn decode_driver_ack_cookie(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ])
}

pub(crate) fn decode_driver_out_remaining_acks(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn encode_transition_wire(
    op: u32,
    target_phase: u32,
    wake_reason: u32,
    thermal_level: u32,
) -> [u8; DWAKE_TRANSITION_WIRE_LEN] {
    let mut out = [0u8; DWAKE_TRANSITION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_phase.to_le_bytes());
    out[8..12].copy_from_slice(&wake_reason.to_le_bytes());
    out[12..16].copy_from_slice(&thermal_level.to_le_bytes());
    out
}

pub(crate) fn decode_trans_out_effective_phase(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

pub(crate) fn decode_trans_out_thermal_aborts(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

pub(crate) fn decode_trans_out_pending_acks(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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
