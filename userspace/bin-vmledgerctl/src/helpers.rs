//! Syscall wrappers, wire constants, and formatting helpers for `bin-vmledgerctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID: i32 = 254;

pub(crate) const DEV_VMLEDGER_CSTR: &[u8] = b"/dev/vmledger\0";

pub(crate) const VMLEDGER_IOC_UPDATE_QUERY: u64 = 0xC030_4C01;
pub(crate) const VMLEDGER_IOC_WATERMARK_SWEEP: u64 = 0xC020_4C02;

pub(crate) const VMLEDGER_UPDATE_WIRE_LEN: usize = 48;
pub(crate) const VMLEDGER_SWEEP_WIRE_LEN: usize = 32;

pub(crate) const VMLEDGER_OP_CONFIGURE_PROC: u32 = 1;
pub(crate) const VMLEDGER_OP_ACCOUNT_DELTA: u32 = 2;
pub(crate) const VMLEDGER_OP_QUERY: u32 = 3;

pub(crate) const VMLEDGER_TAG_INTERNAL_DIRTY: u8 = 1;
pub(crate) const VMLEDGER_TAG_PURGEABLE_VOLATILE: u8 = 4;

pub(crate) const JETSAM_BAND_BACKGROUND: u8 = 4;
pub(crate) const JETSAM_BAND_FOREGROUND: u32 = 18;

pub(crate) const MEMSTAT_SWEEP_FREEZE_COMPRESS: u32 = 2;

pub(crate) const FALLBACK_TARGET_PID: u32 = 200;
pub(crate) const BG_PID_OFFSET: u32 = 50;

pub(crate) const TEST_DIRTY_BYTES: u64 = 65_536;
pub(crate) const TEST_VOLATILE_BYTES: u64 = 32_768;
pub(crate) const TEST_TARGET_RECLAIM_BYTES: u64 = 49_152;
pub(crate) const EXPECTED_RECLAIMED_BYTES: u64 = 65_536;

pub(crate) fn encode_update_query_wire(
    op: u32,
    target_pid: u32,
    tag: u8,
    is_debit: u8,
    jetsam_band: u8,
    rbs_fg: u8,
    delta_or_limit: u64,
) -> [u8; VMLEDGER_UPDATE_WIRE_LEN] {
    let mut out = [0u8; VMLEDGER_UPDATE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8] = tag;
    out[9] = is_debit;
    out[10] = jetsam_band;
    out[11] = rbs_fg;
    out[16..24].copy_from_slice(&delta_or_limit.to_le_bytes());
    out
}

pub(crate) fn decode_out_phys_footprint(raw: &[u8; VMLEDGER_UPDATE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

pub(crate) fn decode_out_purgeable_volatile(raw: &[u8; VMLEDGER_UPDATE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

pub(crate) fn decode_out_effective_band(raw: &[u8; VMLEDGER_UPDATE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

pub(crate) fn encode_watermark_sweep_wire(
    target_reclaim: u64,
    max_band: u32,
    action_mode: u32,
) -> [u8; VMLEDGER_SWEEP_WIRE_LEN] {
    let mut out = [0u8; VMLEDGER_SWEEP_WIRE_LEN];
    out[0..8].copy_from_slice(&target_reclaim.to_le_bytes());
    out[8..12].copy_from_slice(&max_band.to_le_bytes());
    out[12..16].copy_from_slice(&action_mode.to_le_bytes());
    out
}

pub(crate) fn decode_sweep_out_reclaimed(raw: &[u8; VMLEDGER_SWEEP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

pub(crate) fn decode_sweep_out_frozen(raw: &[u8; VMLEDGER_SWEEP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

pub(crate) fn decode_sweep_out_purged(raw: &[u8; VMLEDGER_SWEEP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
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
