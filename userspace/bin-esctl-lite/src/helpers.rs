//! Syscall wrappers, wire constants, and formatting helpers for `bin-esctl-lite`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_TASK_INSPECT_FOR_PID: u32 = 538;
pub(crate) const SYS_TASK_READ_FOR_PID: u32 = 539;
pub(crate) const SYS_RECORD_SYSTEM_EVENT: u32 = 552;

pub(crate) const MACH_TRAP_TASK_SELF: u32 = 28;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const O_CREAT: u64 = 0x0200;

pub(crate) const EPERM: u64 = 1;
pub(crate) const EAGAIN: u64 = 35;

pub(crate) const ES_EVENT_TYPE_AUTH_EXEC: u32 = 0;
pub(crate) const ES_EVENT_TYPE_AUTH_OPEN: u32 = 1;
pub(crate) const ES_AUTH_RESULT_DENY: u32 = 1;

pub(crate) const ES_IOC_SUBSCRIBE: u64 = 0x8004_4501;
pub(crate) const ES_IOC_SET_PATH_RULE: u64 = 0x8048_4502;
pub(crate) const ES_IOC_CLEAR_RULES: u64 = 0x2000_4503;
pub(crate) const ES_IOC_POP_EVENT: u64 = 0x4050_4504;

pub(crate) const KERN_ENDPOINT_SEC_SUMMARY_OID: i32 = 166;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EsPathRuleWire {
    pub event_type: u32,
    pub auth_result: u32,
    pub cacheable: u32,
    pub reserved: u32,
    pub path_prefix: [u8; 56],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EsEventWire {
    pub seq: u64,
    pub event_type: u32,
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub auth_result: u32,
    pub cached_hit: u32,
    pub target_path: [u8; 48],
}

const _: () = assert!(core::mem::size_of::<EsPathRuleWire>() == 72);
const _: () = assert!(core::mem::size_of::<EsEventWire>() == 80);

#[inline(always)]
pub(crate) unsafe fn mach_trap0(trap_no: u32) -> u64 {
    let mut rax: u64 = 0x0100_0000u64 | (trap_no as u64);
    asm!(
        "syscall",
        inout("rax") rax,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax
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
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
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
