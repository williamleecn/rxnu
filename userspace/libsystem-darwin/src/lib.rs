#![no_std]

//! `/usr/lib/libSystem.B.dylib` (v3.0.0) — Production Pure-Rust Darwin `x86_64` System Library:
//! - Thread-safe `AtomicU32` + `_mmap` Arena Free-List Heap Allocator (`_malloc`, `_calloc`, `_realloc`, `_free`)
//! - Full POSIX File/Directory/Metadata I/O, `termios` (`_tcgetattr`, `_tcsetattr`, `_tcgetpgrp`, `_tcsetpgrp`),
//!   Job Control (`_getpgrp`, `_setpgid`, `_setsid`), Signals (`_kill`, `_sigaction`, `_sigreturn`),
//!   `fork`/`execve`/`wait4`/`posix_spawn`, `kqueue`/`kevent64`, and `AF_INET` BSD Sockets (`62` exports).

use core::arch::asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_UNLINK: u32 = 10;
const SYS_CHDIR: u32 = 12;
const SYS_CHMOD: u32 = 15;
const SYS_GETPID: u32 = 20;
const SYS_RECVFROM: u32 = 29;
const SYS_ACCEPT: u32 = 30;
const SYS_ACCESS: u32 = 33;
const SYS_KILL: u32 = 37;
const SYS_PIPE: u32 = 42;
const SYS_SIGACTION: u32 = 46;
const SYS_IOCTL: u32 = 54;
const SYS_EXECVE: u32 = 59;
const SYS_MUNMAP: u32 = 73;
const SYS_MPROTECT: u32 = 74;
const SYS_GETPGRP: u32 = 81;
const SYS_SETPGID: u32 = 82;
const SYS_DUP2: u32 = 90;
const SYS_FCNTL: u32 = 92;
const SYS_SOCKET: u32 = 97;
const SYS_CONNECT: u32 = 98;
const SYS_BIND: u32 = 104;
const SYS_LISTEN: u32 = 106;
const SYS_GETTIMEOFDAY: u32 = 116;
const SYS_RENAME: u32 = 128;
const SYS_SENDTO: u32 = 133;
const SYS_SHUTDOWN: u32 = 134;
const SYS_MKDIR: u32 = 136;
const SYS_RMDIR: u32 = 137;
const SYS_SETSID: u32 = 147;
const SYS_PREAD: u32 = 153;
const SYS_PWRITE: u32 = 154;
const SYS_SIGRETURN: u32 = 184;
const SYS_MMAP: u32 = 197;
const SYS_LSEEK: u32 = 199;
const SYS_FTRUNCATE: u32 = 201;
const SYS_SYSCTL: u32 = 202;
const SYS_POLL: u32 = 230;
const SYS_NANOSLEEP: u32 = 240;
const SYS_POSIX_SPAWN: u32 = 244;
const SYS_GETCWD: u32 = 304;
const SYS_STAT64: u32 = 338;
const SYS_FSTAT64: u32 = 339;
const SYS_GETDIRENTRIES64: u32 = 344;
const SYS_KQUEUE: u32 = 362;
const SYS_KEVENT64: u32 = 369;
const SYS_GETENTROPY: u32 = 500;

const TIOCGWINSZ: u64 = 0x4008_7468;
const TIOCGETA: u64 = 0x4048_7413;
const TIOCSETA: u64 = 0x8048_7414;
const TIOCSETAW: u64 = 0x8048_7415;
const TIOCSETAF: u64 = 0x8048_7416;
const TIOCGPGRP: u64 = 0x4004_7477;
const TIOCSPGRP: u64 = 0x8004_7476;

const HEAP_BLOCK_MAGIC_USED: usize = 0xA110_CA7E_55AA_2401;
const HEAP_BLOCK_MAGIC_FREE: usize = 0xF8EE_B10C_AA55_2400;

#[repr(C, align(16))]
struct HeapBlockHdr {
    payload_size: usize,
    magic: usize,
    next: *mut HeapBlockHdr,
    arena_end: usize,
}

static HEAP_SPINLOCK: AtomicU32 = AtomicU32::new(0);
static mut HEAP_HEAD: *mut HeapBlockHdr = core::ptr::null_mut();

#[inline(always)]
fn heap_lock() {
    while HEAP_SPINLOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

#[inline(always)]
fn heap_unlock() {
    HEAP_SPINLOCK.store(0, Ordering::Release);
}

#[inline(always)]
const fn align16(n: usize) -> usize {
    (n + 15) & !15usize
}

#[inline(always)]
unsafe fn bsd_syscall6(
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
unsafe fn bsd_syscall4(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> Result<u64, i32> {
    bsd_syscall6(num, a0, a1, a2, a3, 0, 0)
}

unsafe fn coalesce_free_blocks() {
    let mut cur = HEAP_HEAD;
    while !cur.is_null() {
        let nxt = (*cur).next;
        if !nxt.is_null()
            && (*cur).magic == HEAP_BLOCK_MAGIC_FREE
            && (*nxt).magic == HEAP_BLOCK_MAGIC_FREE
            && (*cur).arena_end == (*nxt).arena_end
        {
            let expected_adj = (cur as usize)
                + core::mem::size_of::<HeapBlockHdr>()
                + (*cur).payload_size;
            if expected_adj == (nxt as usize) {
                (*cur).payload_size +=
                    core::mem::size_of::<HeapBlockHdr>() + (*nxt).payload_size;
                (*cur).next = (*nxt).next;
                continue;
            }
        }
        cur = nxt;
    }
}

#[inline(always)]
unsafe fn mmap_internal(len: usize) -> isize {
    match bsd_syscall6(SYS_MMAP, 0, len as u64, 0x03, 0x1002, (-1i32) as u64, 0) {
        Ok(va) => va as isize,
        Err(e) => -(e as isize),
    }
}

#[inline(always)]
unsafe fn malloc_internal(size: usize) -> *mut u8 {
    let want = align16(size.max(16));
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();

    heap_lock();
    let mut cur = HEAP_HEAD;
    let mut last: *mut HeapBlockHdr = core::ptr::null_mut();
    while !cur.is_null() {
        if (*cur).magic == HEAP_BLOCK_MAGIC_FREE && (*cur).payload_size >= want {
            let rem = (*cur).payload_size - want;
            if rem >= hdr_sz + 16 {
                let split_addr = (cur as usize) + hdr_sz + want;
                let split = split_addr as *mut HeapBlockHdr;
                (*split).payload_size = rem - hdr_sz;
                (*split).magic = HEAP_BLOCK_MAGIC_FREE;
                (*split).next = (*cur).next;
                (*split).arena_end = (*cur).arena_end;
                (*cur).payload_size = want;
                (*cur).next = split;
            }
            (*cur).magic = HEAP_BLOCK_MAGIC_USED;
            heap_unlock();
            return ((cur as usize) + hdr_sz) as *mut u8;
        }
        last = cur;
        cur = (*cur).next;
    }

    let slab_len = ((hdr_sz + want + 0xFFFF) & !0xFFFFusize).max(65536);
    let va = mmap_internal(slab_len);
    if va <= 0 {
        heap_unlock();
        return core::ptr::null_mut();
    }
    let block = (va as usize) as *mut HeapBlockHdr;
    (*block).payload_size = slab_len - hdr_sz;
    (*block).magic = HEAP_BLOCK_MAGIC_FREE;
    (*block).next = core::ptr::null_mut();
    (*block).arena_end = (va as usize) + slab_len;
    if last.is_null() {
        HEAP_HEAD = block;
    } else {
        (*last).next = block;
    }

    let rem = (*block).payload_size - want;
    if rem >= hdr_sz + 16 {
        let split = ((block as usize) + hdr_sz + want) as *mut HeapBlockHdr;
        (*split).payload_size = rem - hdr_sz;
        (*split).magic = HEAP_BLOCK_MAGIC_FREE;
        (*split).next = core::ptr::null_mut();
        (*split).arena_end = (*block).arena_end;
        (*block).payload_size = want;
        (*block).next = split;
    }
    (*block).magic = HEAP_BLOCK_MAGIC_USED;
    heap_unlock();
    ((block as usize) + hdr_sz) as *mut u8
}

#[inline(always)]
unsafe fn free_internal(ptr: *mut u8) {
    if ptr.is_null() {
        return;
    }
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();
    let hdr = ((ptr as usize) - hdr_sz) as *mut HeapBlockHdr;
    heap_lock();
    if (*hdr).magic == HEAP_BLOCK_MAGIC_USED {
        (*hdr).magic = HEAP_BLOCK_MAGIC_FREE;
        coalesce_free_blocks();
    }
    heap_unlock();
}

#[no_mangle]
pub unsafe extern "sysv64" fn _malloc(size: usize) -> *mut u8 {
    malloc_internal(size)
}

#[no_mangle]
pub unsafe extern "sysv64" fn _free(ptr: *mut u8) {
    free_internal(ptr);
}

#[no_mangle]
pub unsafe extern "sysv64" fn _calloc(count: usize, size: usize) -> *mut u8 {
    let Some(total) = count.checked_mul(size) else {
        return core::ptr::null_mut();
    };
    let p = malloc_internal(total.max(1));
    if !p.is_null() {
        let mut i = 0usize;
        while i < total {
            core::ptr::write_volatile(p.add(i), 0);
            i += 1;
        }
    }
    p
}

#[no_mangle]
pub unsafe extern "sysv64" fn _realloc(ptr: *mut u8, new_size: usize) -> *mut u8 {
    if ptr.is_null() {
        return malloc_internal(new_size);
    }
    if new_size == 0 {
        free_internal(ptr);
        return core::ptr::null_mut();
    }
    let hdr_sz = core::mem::size_of::<HeapBlockHdr>();
    let hdr = ((ptr as usize) - hdr_sz) as *mut HeapBlockHdr;
    if (*hdr).magic != HEAP_BLOCK_MAGIC_USED {
        return core::ptr::null_mut();
    }
    let old_sz = (*hdr).payload_size;
    if old_sz >= new_size {
        return ptr;
    }
    let np = malloc_internal(new_size);
    if !np.is_null() {
        let mut i = 0usize;
        while i < old_sz {
            let b = core::ptr::read_volatile(ptr.add(i));
            core::ptr::write_volatile(np.add(i), b);
            i += 1;
        }
        free_internal(ptr);
    }
    np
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
pub unsafe extern "sysv64" fn _tcsetattr(fd: i32, optional_actions: i32, termios_p: *const u8) -> i32 {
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

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { _exit(127) }
}
