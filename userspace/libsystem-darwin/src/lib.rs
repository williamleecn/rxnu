#![no_std]

//! `/usr/lib/libSystem.B.dylib` (v3.0.0) — Production Pure-Rust Darwin `x86_64` System Library:
//! - Thread-safe `AtomicU32` + `_mmap` Arena Free-List Heap Allocator (`_malloc`, `_calloc`, `_realloc`, `_free`)
//! - Full POSIX File/Directory/Metadata I/O, `termios` (`_tcgetattr`, `_tcsetattr`, `_tcgetpgrp`, `_tcsetpgrp`),
//!   Job Control (`_getpgrp`, `_setpgid`, `_setsid`), Signals (`_kill`, `_sigaction`, `_sigreturn`),
//!   `fork`/`execve`/`wait4`/`posix_spawn`, `kqueue`/`kevent64`, and `AF_INET` BSD Sockets (`62` exports).

use core::arch::asm;
use core::panic::PanicInfo;

pub mod heap;
pub mod net_vm;

pub use heap::*;
pub use net_vm::*;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_CHDIR: u32 = 12;
pub(crate) const SYS_CHMOD: u32 = 15;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_RECVFROM: u32 = 29;
pub(crate) const SYS_ACCEPT: u32 = 30;
pub(crate) const SYS_ACCESS: u32 = 33;
pub(crate) const SYS_KILL: u32 = 37;
pub(crate) const SYS_PIPE: u32 = 42;
pub(crate) const SYS_SIGACTION: u32 = 46;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_EXECVE: u32 = 59;
pub(crate) const SYS_MUNMAP: u32 = 73;
pub(crate) const SYS_MPROTECT: u32 = 74;
pub(crate) const SYS_GETPGRP: u32 = 81;
pub(crate) const SYS_SETPGID: u32 = 82;
pub(crate) const SYS_DUP2: u32 = 90;
pub(crate) const SYS_FCNTL: u32 = 92;
pub(crate) const SYS_SOCKET: u32 = 97;
pub(crate) const SYS_CONNECT: u32 = 98;
pub(crate) const SYS_BIND: u32 = 104;
pub(crate) const SYS_LISTEN: u32 = 106;
pub(crate) const SYS_GETTIMEOFDAY: u32 = 116;
pub(crate) const SYS_RENAME: u32 = 128;
pub(crate) const SYS_SENDTO: u32 = 133;
pub(crate) const SYS_SHUTDOWN: u32 = 134;
pub(crate) const SYS_MKDIR: u32 = 136;
pub(crate) const SYS_RMDIR: u32 = 137;
pub(crate) const SYS_SETSID: u32 = 147;
pub(crate) const SYS_PREAD: u32 = 153;
pub(crate) const SYS_PWRITE: u32 = 154;
pub(crate) const SYS_SIGRETURN: u32 = 184;
pub(crate) const SYS_MMAP: u32 = 197;
pub(crate) const SYS_LSEEK: u32 = 199;
pub(crate) const SYS_FTRUNCATE: u32 = 201;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_POLL: u32 = 230;
pub(crate) const SYS_NANOSLEEP: u32 = 240;
pub(crate) const SYS_POSIX_SPAWN: u32 = 244;
pub(crate) const SYS_GETCWD: u32 = 304;
pub(crate) const SYS_STAT64: u32 = 338;
pub(crate) const SYS_FSTAT64: u32 = 339;
pub(crate) const SYS_GETDIRENTRIES64: u32 = 344;
pub(crate) const SYS_KQUEUE: u32 = 362;
pub(crate) const SYS_KEVENT64: u32 = 369;
pub(crate) const SYS_GETENTROPY: u32 = 500;

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, i32> {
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
        in("r8") a4,
        in("r9") a5,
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

#[inline(always)]
pub(crate) unsafe fn bsd_syscall4(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, i32> {
    bsd_syscall6(num, a0, a1, a2, a3, 0, 0)
}

#[no_mangle]
pub unsafe extern "sysv64" fn _exit(code: i32) -> ! {
    let _ = bsd_syscall4(SYS_EXIT, code as u64, 0, 0, 0);
    loop {
        asm!("ud2", options(nomem, nostack));
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _fork() -> i32 {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_FORK as u64);
    let rdx_out: u64;
    let err: u8;
    asm!(
        "syscall",
        "setc {err}",
        inout("rax") rax,
        out("rdx") rdx_out,
        out("rcx") _,
        out("r11") _,
        err = out(reg_byte) err,
        options(nostack),
    );
    if err != 0 {
        -(rax as i32)
    } else if rdx_out != 0 {
        0
    } else {
        rax as i32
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
pub unsafe extern "sysv64" fn _lseek(fd: i32, offset: i64, whence: i32) -> i64 {
    match bsd_syscall4(SYS_LSEEK, fd as u64, offset as u64, whence as u64, 0) {
        Ok(pos) => pos as i64,
        Err(e) => -(e as i64),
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
pub unsafe extern "sysv64" fn _fcntl(fd: i32, cmd: i32, arg: u64) -> i32 {
    match bsd_syscall4(SYS_FCNTL, fd as u64, cmd as u64, arg, 0) {
        Ok(v) => v as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _poll(fds: *mut u8, nfds: u32, timeout: i32) -> i32 {
    match bsd_syscall4(SYS_POLL, fds as u64, nfds as u64, timeout as u64, 0) {
        Ok(n) => n as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _mkdir(path: *const u8, mode: i32) -> i32 {
    match bsd_syscall4(SYS_MKDIR, path as u64, mode as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _rmdir(path: *const u8) -> i32 {
    match bsd_syscall4(SYS_RMDIR, path as u64, 0, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _unlink(path: *const u8) -> i32 {
    match bsd_syscall4(SYS_UNLINK, path as u64, 0, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _access(path: *const u8, amode: i32) -> i32 {
    match bsd_syscall4(SYS_ACCESS, path as u64, amode as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _chmod(path: *const u8, mode: i32) -> i32 {
    match bsd_syscall4(SYS_CHMOD, path as u64, mode as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _rename(old_path: *const u8, new_path: *const u8) -> i32 {
    match bsd_syscall4(SYS_RENAME, old_path as u64, new_path as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _chdir(path: *const u8) -> i32 {
    match bsd_syscall4(SYS_CHDIR, path as u64, 0, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _getcwd(buf: *mut u8, size: usize) -> isize {
    match bsd_syscall4(SYS_GETCWD, buf as u64, size as u64, 0, 0) {
        Ok(v) => v as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _stat64(path: *const u8, buf: *mut u8) -> i32 {
    match bsd_syscall4(SYS_STAT64, path as u64, buf as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _fstat64(fd: i32, buf: *mut u8) -> i32 {
    match bsd_syscall4(SYS_FSTAT64, fd as u64, buf as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _getdirentries64(
    fd: i32,
    buf: *mut u8,
    nbytes: usize,
    basep: *mut u64,
) -> isize {
    match bsd_syscall4(
        SYS_GETDIRENTRIES64,
        fd as u64,
        buf as u64,
        nbytes as u64,
        basep as u64,
    ) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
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
pub unsafe extern "sysv64" fn _getpgrp() -> i32 {
    match bsd_syscall4(SYS_GETPGRP, 0, 0, 0, 0) {
        Ok(p) => p as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _setpgid(pid: i32, pgid: i32) -> i32 {
    match bsd_syscall4(SYS_SETPGID, pid as u64, pgid as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _setsid() -> i32 {
    match bsd_syscall4(SYS_SETSID, 0, 0, 0, 0) {
        Ok(s) => s as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _kill(pid: i32, sig: i32) -> i32 {
    match bsd_syscall4(SYS_KILL, pid as u64, sig as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _sigaction(sig: i32, act: *const u8, oact: *mut u8) -> i32 {
    match bsd_syscall4(SYS_SIGACTION, sig as u64, act as u64, oact as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _sigreturn(uctx: *const u8) -> i32 {
    match bsd_syscall4(SYS_SIGRETURN, uctx as u64, 0x1E, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { _exit(127) }
}
