//! Syscall wrappers, wire constants, and formatting helpers for `bin-sfictl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_SFI_CTL: u32 = 456;
pub(crate) const SYS_SFI_PIDCTL: u32 = 457;

pub(crate) const EINVAL: u64 = 22;

pub(crate) const SFI_CTL_OPERATION_SFI_SET_WINDOW: u64 = 0x0000_0001;
pub(crate) const SFI_CTL_OPERATION_SFI_GET_WINDOW: u64 = 0x0000_0002;
pub(crate) const SFI_CTL_OPERATION_SET_CLASS_OFFTIME: u64 = 0x0000_0003;
pub(crate) const SFI_CTL_OPERATION_GET_CLASS_OFFTIME: u64 = 0x0000_0004;

pub(crate) const SFI_PIDCTL_OPERATION_PID_SET_FLAGS: u64 = 0x0000_0001;
pub(crate) const SFI_PIDCTL_OPERATION_PID_GET_FLAGS: u64 = 0x0000_0002;

pub(crate) const SFI_PROCESS_SET_MANAGED: u64 = 0x0000_0001;
pub(crate) const SFI_PROCESS_SET_UNMANAGED: u64 = 0x0000_0002;
pub(crate) const SFI_PROCESS_SET_MANAGED_MASK: u64 = 0x0000_0003;

pub(crate) const SFI_CLASS_UNSPECIFIED: u64 = 0;
pub(crate) const SFI_CLASS_DARWIN_BG: u64 = 1;
pub(crate) const SFI_CLASS_APP_NAP: u64 = 2;
pub(crate) const SFI_CLASS_MANAGED_FOCAL: u64 = 3;

pub(crate) const KERN_SFI_POLICY_SUMMARY_OID: i32 = 158;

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
