#![no_std]

//! `/usr/lib/libSystem.B.dylib` — Pure-Rust Darwin `x86_64` system library for RXNU,
//! issuing real Class `0x02` BSD `syscall` instructions with `RFLAGS.CF` carry error decoding
//! and exporting C-ABI `_`-prefixed symbols via `LC_DYLD_EXPORTS_TRIE`.

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_GETPID: u32 = 20;
const SYS_PIPE: u32 = 42;
const SYS_DUP2: u32 = 90;
const SYS_SYSCTL: u32 = 202;
const SYS_POSIX_SPAWN: u32 = 244;

#[inline(always)]
unsafe fn bsd_syscall4(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, i32> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let err: u8;
    asm!(
        "syscall",
        "setc {err}",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        out("rcx") _,
        out("r11") _,
        err = out(reg_byte) err,
        options(nostack),
    );
    if err != 0 {
        Err(rax as i32)
    } else {
        Ok(rax)
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _exit(code: i32) -> ! {
    let _ = bsd_syscall4(SYS_EXIT, code as u64, 0, 0, 0);
    loop {
        asm!("ud2", options(nomem, nostack));
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _write(fd: i32, buf: *const u8, len: usize) -> isize {
    match bsd_syscall4(SYS_WRITE, fd as u64, buf as u64, len as u64, 0) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _read(fd: i32, buf: *mut u8, len: usize) -> isize {
    match bsd_syscall4(SYS_READ, fd as u64, buf as u64, len as u64, 0) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _open(path: *const u8, flags: i32, mode: i32) -> i32 {
    match bsd_syscall4(SYS_OPEN, path as u64, flags as u64, mode as u64, 0) {
        Ok(fd) => fd as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _close(fd: i32) -> i32 {
    match bsd_syscall4(SYS_CLOSE, fd as u64, 0, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _dup2(oldfd: i32, newfd: i32) -> i32 {
    match bsd_syscall4(SYS_DUP2, oldfd as u64, newfd as u64, 0, 0) {
        Ok(fd) => fd as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _getpid() -> i32 {
    match bsd_syscall4(SYS_GETPID, 0, 0, 0, 0) {
        Ok(p) => p as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _pipe2(fds_out: *mut i32) -> i32 {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_PIPE as u64);
    let rdx_out: u64;
    let err: u8;
    asm!(
        "syscall",
        "setc {err}",
        inout("rax") rax,
        in("rdi") 0u64,
        out("rdx") rdx_out,
        out("rcx") _,
        out("r11") _,
        err = out(reg_byte) err,
        options(nostack),
    );
    if err != 0 {
        -(rax as i32)
    } else {
        *fds_out = rax as i32;
        *fds_out.add(1) = rdx_out as i32;
        0
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _sysctl(
    name: *const i32,
    namelen: u32,
    oldp: *mut u8,
    oldlenp: *mut usize,
) -> i32 {
    match bsd_syscall4(
        SYS_SYSCTL,
        name as u64,
        namelen as u64,
        oldp as u64,
        oldlenp as u64,
    ) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _posix_spawn_stdout(
    pid_out: *mut i32,
    path: *const u8,
    stdout_fd: i32,
    argv: *const *const u8,
) -> i32 {
    match bsd_syscall4(
        SYS_POSIX_SPAWN,
        pid_out as u64,
        path as u64,
        stdout_fd as u64,
        argv as u64,
    ) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _wait4(pid: i32, status_out: *mut i32, options: i32) -> i32 {
    match bsd_syscall4(SYS_WAIT4, pid as u64, status_out as u64, options as u64, 0) {
        Ok(reaped) => reaped as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _puts(s: *const u8, len: usize) -> isize {
    let w1 = _write(1, s, len);
    if w1 < 0 {
        return w1;
    }
    let nl = b"\n";
    let w2 = _write(1, nl.as_ptr(), 1);
    if w2 < 0 {
        return w2;
    }
    w1 + 1
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { _exit(127) }
}
