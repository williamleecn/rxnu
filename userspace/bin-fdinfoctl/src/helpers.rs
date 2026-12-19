//! Syscall wrappers, wire constants, and formatting helpers for `bin-fdinfoctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_PIPE: u32 = 42;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_FILEPORT_MAKEPORT: u32 = 430;
pub(crate) const SYS_GUARDED_CLOSE_NP: u32 = 442;
pub(crate) const SYS_GUARDED_KQUEUE_NP: u32 = 443;
pub(crate) const SYS_PROC_INFO_EXTENDED_ID: u32 = 545;

pub(crate) const MACH_TRAP_PORT_DEALLOCATE: u32 = 18;
pub(crate) const MACH_TRAP_TASK_SELF: u32 = 28;

pub(crate) const PROC_INFO_CALL_PIDINFO: u64 = 2;
pub(crate) const PROC_INFO_CALL_PIDFDINFO: u64 = 3;

pub(crate) const PROC_PIDLISTFILEPORTS: u64 = 14;
pub(crate) const PROC_PIDFDGUARDINFO: u64 = 12;

pub(crate) const PIF_COMPARE_UNIQUEID: u64 = 0x02;
pub(crate) const PID_UNIQUEID_PREFIX: u64 = 0x5258_4E55_0000_0000;
pub(crate) const MISMATCHED_EXT_ID: u64 = 0xDEAD_BEEF;

pub(crate) const PROX_FDTYPE_PIPE: u32 = 6;
pub(crate) const SIZEOF_PROC_FILEPORTINFO: usize = 8;
pub(crate) const SIZEOF_PROC_FDGUARDINFO: usize = 24;

pub(crate) const GUARD_CLOSE: u64 = 1 << 0;
pub(crate) const GUARD_DUP: u64 = 1 << 1;
pub(crate) const TEST_GUARD_ID: u64 = 0x5258_4E55_8181_0001;

pub(crate) const ESRCH: u64 = 3;
pub(crate) const KERN_PROC_FDINFO_SUMMARY_OID: i32 = 162;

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

/// 8-argument Darwin `x86_64` BSD `syscall` stub (`[rsp + 8] = a6`, `[rsp + 16] = a7`).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) unsafe fn bsd_syscall8(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "sub rsp, 24",
        "mov qword ptr [rsp + 0], 0",
        "mov [rsp + 8], {a6}",
        "mov [rsp + 16], {a7}",
        "syscall",
        "setc {cf}",
        "add rsp, 24",
        a6 = in(reg) a6,
        a7 = in(reg) a7,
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
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

#[inline(always)]
pub(crate) unsafe fn mach_trap2(trap_num: u32, a0: u64, a1: u64) -> u64 {
    let mut rax: u64 = 0x0100_0000u64 | (trap_num as u64);
    asm!(
        "syscall",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax
}

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn append_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut len = 0usize;
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    while val > 0 {
        tmp[len] = b'0' + (val % 10) as u8;
        val /= 10;
        len += 1;
    }
    while len > 0 {
        len -= 1;
        append_bytes(buf, pos, &tmp[len..len + 1]);
    }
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
