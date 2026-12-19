//! Syscall wrappers, wire constants, and formatting helpers for `bin-rxnu31ctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EPERM: u64 = 1;

pub(crate) const LC_REQ_SELF_PLATFORM: u32 = 1 << 0;
pub(crate) const LC_REQ_PARENT_LAUNCHD: u32 = 1 << 1;
pub(crate) const LC_REQ_RESP_SIGNED: u32 = 1 << 2;
pub(crate) const LC_VERDICT_ALLOW: u32 = 1;

pub(crate) const GUARD_TYPE_VIRT_MEMORY: u32 = 5;
pub(crate) const VMA_GUARD_OP_INSTALL: u32 = 1;
pub(crate) const VMA_GUARD_OP_MUNMAP_ATTEMPT: u32 = 2;
pub(crate) const VMA_GUARD_OP_UNINSTALL: u32 = 3;

pub(crate) const LC_IOC_EVAL_LINEAGE: u64 = 0xC018_4701;
pub(crate) const LC_IOC_VMA_GUARD: u64 = 0xC020_4702;

pub(crate) const LC_EVAL_WIRE_LEN: usize = 24;
pub(crate) const VMA_GUARD_WIRE_LEN: usize = 32;

pub(crate) const LAUNCHD_PID: u32 = 1;
pub(crate) const TEST_RESPONSIBLE_PID: u32 = 100;
pub(crate) const TEST_SELF_PID: u32 = 200;
pub(crate) const TEST_NON_LAUNCHD_PPID: u32 = 99;

pub(crate) const TEST_VMA_BASE_VA: u64 = 0x1000_0000;
pub(crate) const TEST_VMA_LENGTH: u64 = 4096;
pub(crate) const TEST_VMA_GUARD_TOKEN: u64 = ((GUARD_TYPE_VIRT_MEMORY as u64) << 56) | 0x5258_4E55_0031;

pub(crate) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(crate) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(crate) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(crate) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID: i32 = 241;

pub(crate) const EXPECTED_SMP_CPUS: i32 = 4;
pub(crate) const EXPECTED_MILESTONES: u64 = 160;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 32;
pub(crate) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(crate) const DEV_LAUNCHCONS_CSTR: &[u8] = b"/dev/launchcons\0";

pub(crate) fn encode_eval_lineage_wire(
    self_pid: u32,
    parent_pid: u32,
    responsible_pid: u32,
    required_mask: u32,
    actual_lineage_mask: u32,
) -> [u8; LC_EVAL_WIRE_LEN] {
    let mut out = [0u8; LC_EVAL_WIRE_LEN];
    out[0..4].copy_from_slice(&self_pid.to_le_bytes());
    out[4..8].copy_from_slice(&parent_pid.to_le_bytes());
    out[8..12].copy_from_slice(&responsible_pid.to_le_bytes());
    out[12..16].copy_from_slice(&required_mask.to_le_bytes());
    out[16..20].copy_from_slice(&actual_lineage_mask.to_le_bytes());
    out
}

pub(crate) fn decode_eval_verdict(raw: &[u8; LC_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn encode_vma_guard_wire(
    op: u32,
    base_va: u64,
    length: u64,
    guard_token: u64,
) -> [u8; VMA_GUARD_WIRE_LEN] {
    let mut out = [0u8; VMA_GUARD_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[8..16].copy_from_slice(&base_va.to_le_bytes());
    out[16..24].copy_from_slice(&length.to_le_bytes());
    out[24..32].copy_from_slice(&guard_token.to_le_bytes());
    out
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
