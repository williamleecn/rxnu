//! BSD `AF_INET` Sockets, `kqueue`/`kevent64`, `termios`/TTY `ioctl`, `pipe2`, `sysctl`,
//! `posix_spawn`/`wait4`/`execve`, `mmap`/`munmap`/`mprotect`, `pread`/`pwrite`/`ftruncate`, and timers/entropy.

use core::arch::asm;

use crate::{
    bsd_syscall4, bsd_syscall6, _write, SYS_ACCEPT, SYS_BIND, SYS_CONNECT, SYS_EXECVE,
    SYS_FTRUNCATE, SYS_GETENTROPY, SYS_GETTIMEOFDAY, SYS_IOCTL, SYS_KEVENT64, SYS_KQUEUE,
    SYS_LISTEN, SYS_MMAP, SYS_MPROTECT, SYS_MUNMAP, SYS_NANOSLEEP, SYS_PIPE, SYS_POSIX_SPAWN,
    SYS_PREAD, SYS_PWRITE, SYS_RECVFROM, SYS_SENDTO, SYS_SHUTDOWN, SYS_SOCKET, SYS_SYSCTL,
    SYS_WAIT4,
};

const TIOCGWINSZ: u64 = 0x4008_7468;
const TIOCGETA: u64 = 0x4048_7413;
const TIOCSETA: u64 = 0x8048_7414;
const TIOCSETAW: u64 = 0x8048_7415;
const TIOCSETAF: u64 = 0x8048_7416;
const TIOCGPGRP: u64 = 0x4004_7477;
const TIOCSPGRP: u64 = 0x8004_7476;

#[no_mangle]
pub unsafe extern "sysv64" fn _ioctl(fd: i32, request: u64, argp: *mut u8) -> i32 {
    match bsd_syscall4(SYS_IOCTL, fd as u64, request, argp as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[inline(always)]
unsafe fn ioctl_internal(fd: i32, request: u64, argp: *mut u8) -> i32 {
    match bsd_syscall4(SYS_IOCTL, fd as u64, request, argp as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _isatty(fd: i32) -> i32 {
    let mut ws = [0u8; 8];
    if ioctl_internal(fd, TIOCGWINSZ, ws.as_mut_ptr()) == 0 {
        1
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _tcgetattr(fd: i32, termios_p: *mut u8) -> i32 {
    ioctl_internal(fd, TIOCGETA, termios_p)
}

#[no_mangle]
pub unsafe extern "sysv64" fn _tcsetattr(
    fd: i32,
    optional_actions: i32,
    termios_p: *const u8,
) -> i32 {
    let cmd = match optional_actions {
        1 => TIOCSETAW,
        2 => TIOCSETAF,
        _ => TIOCSETA,
    };
    ioctl_internal(fd, cmd, termios_p as *mut u8)
}

#[no_mangle]
pub unsafe extern "sysv64" fn _tcgetpgrp(fd: i32) -> i32 {
    let mut pgid: i32 = 0;
    let rc = ioctl_internal(fd, TIOCGPGRP, (&mut pgid as *mut i32) as *mut u8);
    if rc == 0 {
        pgid
    } else {
        rc
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _tcsetpgrp(fd: i32, pgrp_id: i32) -> i32 {
    let mut pg = pgrp_id;
    ioctl_internal(fd, TIOCSPGRP, (&mut pg as *mut i32) as *mut u8)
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

#[no_mangle]
pub unsafe extern "sysv64" fn _socket(domain: i32, sock_type: i32, proto: i32) -> i32 {
    match bsd_syscall4(SYS_SOCKET, domain as u64, sock_type as u64, proto as u64, 0) {
        Ok(fd) => fd as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _bind(fd: i32, addr: *const u8, addrlen: u32) -> i32 {
    match bsd_syscall4(SYS_BIND, fd as u64, addr as u64, addrlen as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _listen(fd: i32, backlog: i32) -> i32 {
    match bsd_syscall4(SYS_LISTEN, fd as u64, backlog as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _connect(fd: i32, addr: *const u8, addrlen: u32) -> i32 {
    match bsd_syscall4(SYS_CONNECT, fd as u64, addr as u64, addrlen as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _accept(fd: i32, addr: *mut u8, addrlen: *mut u32) -> i32 {
    match bsd_syscall4(SYS_ACCEPT, fd as u64, addr as u64, addrlen as u64, 0) {
        Ok(nfd) => nfd as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    flags: i32,
    to: *const u8,
    tolen: u32,
) -> isize {
    match bsd_syscall6(
        SYS_SENDTO,
        fd as u64,
        buf as u64,
        len as u64,
        flags as u64,
        to as u64,
        tolen as u64,
    ) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _recvfrom(
    fd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
    from: *mut u8,
    fromlen: *mut u32,
) -> isize {
    match bsd_syscall6(
        SYS_RECVFROM,
        fd as u64,
        buf as u64,
        len as u64,
        flags as u64,
        from as u64,
        fromlen as u64,
    ) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _shutdown(fd: i32, how: i32) -> i32 {
    match bsd_syscall4(SYS_SHUTDOWN, fd as u64, how as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _kqueue() -> i32 {
    match bsd_syscall4(SYS_KQUEUE, 0, 0, 0, 0) {
        Ok(fd) => fd as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _kevent64(
    kq: i32,
    changelist: *const u8,
    nchanges: i32,
    eventlist: *mut u8,
    nevents: i32,
    flags: u32,
) -> i32 {
    match bsd_syscall6(
        SYS_KEVENT64,
        kq as u64,
        changelist as u64,
        nchanges as u64,
        eventlist as u64,
        nevents as u64,
        flags as u64,
    ) {
        Ok(n) => n as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _execve(
    path: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> i32 {
    match bsd_syscall4(SYS_EXECVE, path as u64, argv as u64, envp as u64, 0) {
        Ok(v) => v as i32,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _mmap(
    addr: *mut u8,
    len: usize,
    prot: i32,
    flags: i32,
    fd: i32,
    offset: i64,
) -> isize {
    match bsd_syscall6(
        SYS_MMAP,
        addr as u64,
        len as u64,
        prot as u64,
        flags as u64,
        fd as u64,
        offset as u64,
    ) {
        Ok(va) => va as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _munmap(addr: *mut u8, len: usize) -> i32 {
    match bsd_syscall4(SYS_MUNMAP, addr as u64, len as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _mprotect(addr: *mut u8, len: usize, prot: i32) -> i32 {
    match bsd_syscall4(SYS_MPROTECT, addr as u64, len as u64, prot as u64, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _ftruncate(fd: i32, length: i64) -> i32 {
    match bsd_syscall4(SYS_FTRUNCATE, fd as u64, length as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _pread(fd: i32, buf: *mut u8, nbyte: usize, offset: i64) -> isize {
    match bsd_syscall4(SYS_PREAD, fd as u64, buf as u64, nbyte as u64, offset as u64) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _pwrite(
    fd: i32,
    buf: *const u8,
    nbyte: usize,
    offset: i64,
) -> isize {
    match bsd_syscall4(SYS_PWRITE, fd as u64, buf as u64, nbyte as u64, offset as u64) {
        Ok(n) => n as isize,
        Err(e) => -(e as isize),
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _nanosleep(req: *const u8, rem: *mut u8) -> i32 {
    match bsd_syscall4(SYS_NANOSLEEP, req as u64, rem as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _gettimeofday(tv: *mut u8, tz: *mut u8) -> i32 {
    match bsd_syscall4(SYS_GETTIMEOFDAY, tv as u64, tz as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn _getentropy(buf: *mut u8, len: usize) -> i32 {
    match bsd_syscall4(SYS_GETENTROPY, buf as u64, len as u64, 0, 0) {
        Ok(_) => 0,
        Err(e) => -e,
    }
}
