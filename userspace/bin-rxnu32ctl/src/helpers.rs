//! Syscall wrappers, wire constants, and formatting helpers for `bin-rxnu32ctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EPERM: u64 = 1;

pub(crate) const RBS_OP_ACQUIRE: u32 = 1;
pub(crate) const RBS_OP_INVALIDATE: u32 = 2;

pub(crate) const RBS_ROLE_BACKGROUND: u8 = 1;
pub(crate) const RBS_ROLE_USER_INTERACTIVE_FOCAL: u8 = 4;

pub(crate) const RBS_GRANT_CPU_UNTHROTTLED: u32 = 1 << 0;
pub(crate) const RBS_GRANT_GPU_ACCESS: u32 = 1 << 1;
pub(crate) const RBS_GRANT_JETSAM_FOREGROUND: u32 = 1 << 2;

pub(crate) const ENT_OP_GRANT_DYNAMIC: u32 = 1;
pub(crate) const ENT_OP_SEAL_IRREVERSIBLE: u32 = 2;
pub(crate) const ENT_SEAL_UNSEALED: u32 = 0;
pub(crate) const ENT_SEAL_IRREVERSIBLE: u32 = 1;

pub(crate) const ENT_DYNAMIC_INITIAL_MASK: u32 = 1 << 0;
pub(crate) const ENT_DYNAMIC_POST_SEAL_MASK: u32 = 1 << 1;

pub(crate) const RBS_IOC_ASSERTION: u64 = 0xC018_5201;
pub(crate) const RBS_IOC_ENTITLEMENT_SEAL: u64 = 0xC010_5202;

pub(crate) const RBS_ASSERTION_WIRE_LEN: usize = 24;
pub(crate) const ENTITLEMENT_SEAL_WIRE_LEN: usize = 16;

pub(crate) const FALLBACK_TARGET_PID: u32 = 200;

pub(crate) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(crate) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(crate) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(crate) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_RUNNINGBOARD_V32_SUMMARY_OID: i32 = 246;

pub(crate) const EXPECTED_SMP_CPUS: i32 = 4;
pub(crate) const EXPECTED_MILESTONES: u64 = 165;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 33;
pub(crate) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(crate) const DEV_RUNNINGBOARD_CSTR: &[u8] = b"/dev/runningboard\0";

pub(crate) fn encode_rbs_assertion_wire(
    op: u32,
    target_pid: u32,
    role: u8,
    grant_mask: u32,
    assertion_id: u32,
) -> [u8; RBS_ASSERTION_WIRE_LEN] {
    let mut out = [0u8; RBS_ASSERTION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8] = role;
    out[12..16].copy_from_slice(&grant_mask.to_le_bytes());
    out[16..20].copy_from_slice(&assertion_id.to_le_bytes());
    out
}

pub(crate) fn decode_assertion_id(raw: &[u8; RBS_ASSERTION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

pub(crate) fn decode_effective_role(raw: &[u8; RBS_ASSERTION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn encode_entitlement_seal_wire(
    op: u32,
    target_pid: u32,
    entitlement_mask: u32,
) -> [u8; ENTITLEMENT_SEAL_WIRE_LEN] {
    let mut out = [0u8; ENTITLEMENT_SEAL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8..12].copy_from_slice(&entitlement_mask.to_le_bytes());
    out
}

pub(crate) fn decode_entitlement_sealed(raw: &[u8; ENTITLEMENT_SEAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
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

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
