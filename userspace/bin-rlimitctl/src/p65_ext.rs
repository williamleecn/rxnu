//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::asm;

pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_UNLINK: u32 = 10;
pub(super) const SYS_GETPID: u32 = 20;
pub(super) const SYS_SIGPROCMASK: u32 = 48;
pub(super) const SYS_SIGPENDING: u32 = 52;
pub(super) const SYS_GETRLIMIT: u32 = 194;
pub(super) const SYS_SETRLIMIT: u32 = 195;
pub(super) const SYS_MMAP: u32 = 197;
pub(super) const SYS_PROC_INFO: u32 = 336;
pub(super) const SYS_LEDGER: u32 = 373;
pub(super) const SYS_MEMORYSTATUS_CONTROL: u32 = 440;
pub(super) const SYS_MEMORYSTATUS_GET_LEVEL: u32 = 453;
pub(super) const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u32 = 534;

pub(super) const O_RDONLY: u64 = 0x0000;
pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const O_CREAT: u64 = 0x0200;
pub(super) const O_TRUNC: u64 = 0x0400;

pub(super) const RLIMIT_FSIZE: u64 = 1 | 0x1000;
pub(super) const RLIMIT_AS: u64 = 5 | 0x1000;
pub(super) const RLIMIT_NOFILE: u64 = 8 | 0x1000;
pub(super) const RLIM_INFINITY: u64 = 0x7FFF_FFFF_FFFF_FFFF;

pub(super) const SIG_BLOCK: u64 = 1;
pub(super) const SIGXFSZ_BIT: u32 = 1 << (25 - 1);

pub(super) const ERRNO_ENOMEM: u64 = 12;
pub(super) const ERRNO_EMFILE: u64 = 24;
pub(super) const ERRNO_EFBIG: u64 = 27;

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
        in("rdx") a2,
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

#[inline(always)]
pub(super) unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

pub(super) fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

pub(super) unsafe fn get_rlim(res: u64) -> Result<(u64, u64), i32> {
    let mut rl = [0u8; 16];
    bsd_syscall6(SYS_GETRLIMIT, res, rl.as_mut_ptr() as u64, 0, 0, 0, 0).map_err(|_| 1)?;
    Ok((
        u64::from_le_bytes([rl[0], rl[1], rl[2], rl[3], rl[4], rl[5], rl[6], rl[7]]),
        u64::from_le_bytes([rl[8], rl[9], rl[10], rl[11], rl[12], rl[13], rl[14], rl[15]]),
    ))
}

pub(super) unsafe fn set_rlim(res: u64, cur: u64, max: u64) -> Result<(), i32> {
    let mut rl = [0u8; 16];
    rl[0..8].copy_from_slice(&cur.to_le_bytes());
    rl[8..16].copy_from_slice(&max.to_le_bytes());
    bsd_syscall6(SYS_SETRLIMIT, res, rl.as_ptr() as u64, 0, 0, 0, 0)
        .map(|_| ())
        .map_err(|_| 2)
}

