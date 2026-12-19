//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const ERRNO_EACCES: u64 = 13;

pub(super) const HV_MEMORY_READ: u64 = 1 << 0;
pub(super) const HV_MEMORY_WRITE: u64 = 1 << 1;
pub(super) const HV_MEMORY_EXEC: u64 = 1 << 2;

pub(super) const HV_X86_RIP: u32 = 0;

pub(super) const HV_IOC_VM_CREATE: u64 = 0x8008_4801;
pub(super) const HV_IOC_VM_MAP: u64 = 0x8020_4802;
pub(super) const HV_IOC_VCPU_CREATE: u64 = 0xC008_4803;
pub(super) const HV_IOC_VCPU_REG_RW: u64 = 0xC018_4804;
pub(super) const HV_IOC_VM_DESTROY: u64 = 0x2000_4805;

pub(super) const HV_VM_MAP_WIRE_LEN: usize = 32;
pub(super) const HV_VCPU_CREATE_WIRE_LEN: usize = 8;
pub(super) const HV_VCPU_REG_WIRE_LEN: usize = 24;

pub(super) const GUEST_RAM_GPA: u64 = 0x1000_0000;
pub(super) const GUEST_RAM_SIZE: u64 = 16 * 1024;
pub(super) const GUEST_WX_TEST_GPA: u64 = 0x2000_0000;
pub(super) const GUEST_WX_TEST_SIZE: u64 = 4096;
pub(super) const GUEST_TEST_RIP: u64 = 0x1000_0040;

pub(super) const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
pub(super) const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
pub(super) const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
pub(super) const EXPECTED_COMMPAGE_VERSION: u16 = 14;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const CTL_HW: i32 = 6;
pub(super) const HW_ACTIVECPU_OID: i32 = 25;
pub(super) const KERN_HYPERVISOR_HV_V26_SUMMARY_OID: i32 = 216;

pub(super) const EXPECTED_SMP_CPUS: i32 = 4;
pub(super) const EXPECTED_MILESTONES: u64 = 135;
pub(super) const EXPECTED_VTD_DOMAINS: u64 = 27;
pub(super) const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

pub(super) const DEV_HV_CSTR: &[u8] = b"/dev/hv\0";

#[repr(C, align(4096))]
pub(super) struct PageAlignedGuestRam(pub(super) [u8; GUEST_RAM_SIZE as usize]);

pub(super) static GUEST_RAM_BACKING: PageAlignedGuestRam = PageAlignedGuestRam([0u8; GUEST_RAM_SIZE as usize]);

pub(super) fn encode_vm_map_wire(uva: u64, gpa: u64, size: u64, flags: u64) -> [u8; HV_VM_MAP_WIRE_LEN] {
    let mut out = [0u8; HV_VM_MAP_WIRE_LEN];
    out[0..8].copy_from_slice(&uva.to_le_bytes());
    out[8..16].copy_from_slice(&gpa.to_le_bytes());
    out[16..24].copy_from_slice(&size.to_le_bytes());
    out[24..32].copy_from_slice(&flags.to_le_bytes());
    out
}

pub(super) fn encode_vcpu_create_wire(flags: u32, out_vcpu_id: u32) -> [u8; HV_VCPU_CREATE_WIRE_LEN] {
    let mut out = [0u8; HV_VCPU_CREATE_WIRE_LEN];
    out[0..4].copy_from_slice(&flags.to_le_bytes());
    out[4..8].copy_from_slice(&out_vcpu_id.to_le_bytes());
    out
}

pub(super) fn decode_vcpu_create_id(raw: &[u8; HV_VCPU_CREATE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

pub(super) fn encode_vcpu_reg_wire(
    vcpu_id: u32,
    reg_id: u32,
    is_write: u32,
    value: u64,
) -> [u8; HV_VCPU_REG_WIRE_LEN] {
    let mut out = [0u8; HV_VCPU_REG_WIRE_LEN];
    out[0..4].copy_from_slice(&vcpu_id.to_le_bytes());
    out[4..8].copy_from_slice(&reg_id.to_le_bytes());
    out[8..12].copy_from_slice(&is_write.to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes());
    out[16..24].copy_from_slice(&value.to_le_bytes());
    out
}

pub(super) fn decode_vcpu_reg_value(raw: &[u8; HV_VCPU_REG_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu26ctl_entry",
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

