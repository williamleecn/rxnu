//! Syscall wrappers, wire constants, and formatting helpers for `bin-guardfdctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_DUP: u32 = 41;
pub(crate) const SYS_PREAD: u32 = 153;
pub(crate) const SYS_LSEEK: u32 = 199;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_FILEPORT_MAKEPORT: u32 = 430;
pub(crate) const SYS_GUARDED_OPEN_NP: u32 = 441;
pub(crate) const SYS_GUARDED_CLOSE_NP: u32 = 442;
pub(crate) const SYS_GUARDED_KQUEUE_NP: u32 = 443;
pub(crate) const SYS_CHANGE_FDGUARD_NP: u32 = 444;
pub(crate) const SYS_GUARDED_WRITE_NP: u32 = 485;
pub(crate) const SYS_GUARDED_PWRITE_NP: u32 = 486;
pub(crate) const SYS_GUARDED_WRITEV_NP: u32 = 487;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const O_CREAT: u64 = 0x0200;
pub(crate) const O_TRUNC: u64 = 0x0400;
pub(crate) const SEEK_SET: u64 = 0;

pub(crate) const EPERM: u64 = 1;
pub(crate) const EBADF: u64 = 9;

pub(crate) const GUARD_CLOSE: u64 = 1 << 0;
pub(crate) const GUARD_DUP: u64 = 1 << 1;
pub(crate) const GUARD_FILEPORT: u64 = 1 << 3;
pub(crate) const GUARD_WRITE: u64 = 1 << 4;

pub(crate) const GUARD1: u64 = 0x5258_4E55_4752_4431;
pub(crate) const GUARD2: u64 = 0x5258_4E55_4752_4432;
pub(crate) const WRONG_GUARD: u64 = 0xBAD0_4755_4152_4400;

#[repr(C)]
pub(crate) struct IoVec {
    pub(crate) iov_base: u64,
    pub(crate) iov_len: u64,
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
