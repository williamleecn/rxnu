//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const ERRNO_EPERM: u64 = 1;
pub(super) const ERRNO_EEXIST: u64 = 17;

pub(super) const CDHASH_LEN: usize = 20;
pub(super) const TC_CATEGORY_STATIC_BASE: u8 = 1;
pub(super) const TC_CATEGORY_ENGINEERING_LOADABLE: u8 = 2;
pub(super) const TC_FLAG_AMFID_BYPASS: u8 = 1 << 0;

pub(super) const CS_VALID_DARWIN: u32 = 0x0000_0001;
pub(super) const CS_PLATFORM_BINARY_DARWIN: u32 = 0x0400_0000;
pub(super) const TC_VERDICT_ALLOW: u32 = 1;

pub(super) const TC_IOC_LOAD_MODULE: u64 = 0xC020_5401;
pub(super) const TC_IOC_EVAL_EXEC: u64 = 0xC01C_5402;

pub(super) const TC_LOAD_WIRE_LEN: usize = 32;
pub(super) const TC_EVAL_WIRE_LEN: usize = 28;

pub(super) const TC_TEST_STATIC_MODULE_ID: u32 = 0x2900_0150;
pub(super) const TC_TEST_ENG_MODULE_ID: u32 = 0x2900_0151;

pub(super) const TRUSTED_STATIC_CDHASH: [u8; CDHASH_LEN] = [
    0xB4, 0x29, 0x01, 0x50, 0x7A, 0xE3, 0x91, 0xC2, 0x4D, 0x88, 0x10, 0x5F, 0x6B, 0x3C, 0x9E,
    0xD1, 0x22, 0x47, 0xA5, 0x0F,
];

pub(super) const TRUSTED_LOADABLE_CDHASH: [u8; CDHASH_LEN] = [
    0x3A, 0x15, 0x00, 0x29, 0xC8, 0x64, 0xE2, 0x19, 0x5B, 0x73, 0x8D, 0xA1, 0xF0, 0x46, 0x2C,
    0x93, 0x71, 0x0E, 0xBD, 0x55,
];

pub(super) const UNTRUSTED_ROGUE_CDHASH: [u8; CDHASH_LEN] = [
    0xDE, 0xAD, 0xBA, 0xD0, 0x13, 0x37, 0x99, 0xFE, 0x44, 0x02, 0x81, 0x7C, 0x6A, 0x5E, 0x3B,
    0x20, 0x11, 0x9F, 0xC4, 0xE8,
];

pub(super) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(super) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(super) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(super) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const CTL_HW: i32 = 6;
pub(super) const HW_ACTIVECPU_OID: i32 = 25;
pub(super) const KERN_TRUSTCACHE_V29_SUMMARY_OID: i32 = 231;

pub(super) const EXPECTED_SMP_CPUS: i32 = 4;
pub(super) const EXPECTED_MILESTONES: u64 = 150;
pub(super) const EXPECTED_VTD_DOMAINS: u64 = 30;
pub(super) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(super) const DEV_TRUSTCACHE_CSTR: &[u8] = b"/dev/trustcache\0";

pub(super) fn encode_load_wire(
    category: u8,
    flags: u8,
    module_id: u32,
    cdhash: &[u8; CDHASH_LEN],
) -> [u8; TC_LOAD_WIRE_LEN] {
    let mut out = [0u8; TC_LOAD_WIRE_LEN];
    out[0] = category;
    out[1] = flags;
    out[4..8].copy_from_slice(&module_id.to_le_bytes());
    out[8..28].copy_from_slice(cdhash);
    out
}

pub(super) fn decode_load_total_entries(raw: &[u8; TC_LOAD_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

pub(super) fn encode_eval_wire(cdhash: &[u8; CDHASH_LEN], cs_flags: u32) -> [u8; TC_EVAL_WIRE_LEN] {
    let mut out = [0u8; TC_EVAL_WIRE_LEN];
    out[0..20].copy_from_slice(cdhash);
    out[20..24].copy_from_slice(&cs_flags.to_le_bytes());
    out
}

pub(super) fn decode_eval_verdict(raw: &[u8; TC_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu29ctl_entry",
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

