//! `/dev/sbxext` wire codecs, telemetry parsers, and Darwin BSD `#![no_std]` syscall helpers for `rxnu33ctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EPERM: u64 = 1;

pub(crate) const SBXEXT_IOC_ISSUE_CONSUME: u64 = 0xC028_5801;
pub(crate) const SBXEXT_IOC_MACF_EVAL: u64 = 0xC018_5802;

const SBXEXT_ISSUE_CONSUME_WIRE_LEN: usize = 40;
const SBXEXT_MACF_EVAL_WIRE_LEN: usize = 24;

pub(crate) const SBX_OP_ISSUE: u32 = 1;
pub(crate) const SBX_OP_CONSUME: u32 = 2;
pub(crate) const SBX_OP_REVOKE: u32 = 3;

pub(crate) const SBX_EXT_CLASS_MACH_BOOTSTRAP: u8 = 1;
pub(crate) const SBX_FLAGS_PID_BOUND_ONE_SHOT: u32 = 0x3;
pub(crate) const SBX_RESOURCE_HASH_V33: u64 = 0x5258_4E55_0000_0033;

pub(crate) const MACF_ALL_FOUR_POLICIES_MASK: u32 = 0x0F;
pub(crate) const MACF_POL_ENDPOINT_SEC: u32 = 1 << 2;
pub(crate) const MACF_ALLOW_EXCEPT_ENDPOINT_SEC: u32 = 0x0B;

pub(crate) const FALLBACK_TARGET_PID: u32 = 200;

pub(crate) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(crate) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(crate) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(crate) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_SBX_EXT_V33_SUMMARY_OID: i32 = 251;

pub(crate) const EXPECTED_SMP_CPUS: i32 = 4;
pub(crate) const EXPECTED_MILESTONES: u64 = 170;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 34;
pub(crate) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(crate) const DEV_SBXEXT_CSTR: &[u8] = b"/dev/sbxext\0";

pub(crate) fn encode_sbxext_issue_consume_wire(
    op: u32,
    ext_class: u8,
    target_pid: u32,
    flags: u32,
    resource_hash_or_token_id: u64,
    hmac_tag: u64,
) -> [u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN] {
    let mut out = [0u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4] = ext_class;
    out[8..12].copy_from_slice(&target_pid.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&resource_hash_or_token_id.to_le_bytes());
    out[24..32].copy_from_slice(&hmac_tag.to_le_bytes());
    out
}

pub(crate) fn decode_sbx_token_id(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

pub(crate) fn decode_sbx_hmac_tag(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

pub(crate) fn decode_sbx_consumed_ok(raw: &[u8; SBXEXT_ISSUE_CONSUME_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

pub(crate) fn encode_macf_eval_wire(
    active_policies_mask: u32,
    allow_votes_mask: u32,
    explicit_veto_mask: u32,
    hook_op_id: u32,
) -> [u8; SBXEXT_MACF_EVAL_WIRE_LEN] {
    let mut out = [0u8; SBXEXT_MACF_EVAL_WIRE_LEN];
    out[0..4].copy_from_slice(&active_policies_mask.to_le_bytes());
    out[4..8].copy_from_slice(&allow_votes_mask.to_le_bytes());
    out[8..12].copy_from_slice(&explicit_veto_mask.to_le_bytes());
    out[12..16].copy_from_slice(&hook_op_id.to_le_bytes());
    out
}

pub(crate) fn decode_macf_unanimous_allow(raw: &[u8; SBXEXT_MACF_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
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

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let end = haystack.len() - needle.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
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
