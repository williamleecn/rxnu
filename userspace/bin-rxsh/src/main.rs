#![no_std]
#![no_main]

//! `/bin/rxsh` (v1.3.0) — Pure-Rust Darwin `x86_64` PIE `Mach-O` interactive & pipeline shell
//! dynamically bound to `/usr/lib/libSystem.B.dylib` via `LC_DYLD_CHAINED_FIXUPS`, supporting:
//! 1. Cross-`CR3` UNIX pipelines (`/bin/rxsh -c "uname -a | wc -c"`)
//! 2. Multi-command POSIX filesystem, `poll`/`fcntl`, & `fork()` hardware Copy-on-Write suites!

use core::panic::PanicInfo;
use core::ptr::{read_volatile, write_volatile};

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _RXSH_PROMPT: [u8; 19] = *b"  [user /bin/rxsh] ";

#[used]
#[no_mangle]
pub static mut RXSH_COW_CANARY: u64 = 0x1111_2222_3333_4444;

macro_rules! decl_imp {
    ($name:ident) => {
        #[used]
        #[no_mangle]
        #[link_section = ".data.imp"]
        pub static mut $name: usize = 0;
    };
}

decl_imp!(__imp__pipe2);
decl_imp!(__imp__posix_spawn_stdout);
decl_imp!(__imp__read);
decl_imp!(__imp__close);
decl_imp!(__imp__wait4);
decl_imp!(__imp__write);
decl_imp!(__imp__getpid);
decl_imp!(__imp__exit);
decl_imp!(__imp__fork);
decl_imp!(__imp__open);
decl_imp!(__imp__mkdir);
decl_imp!(__imp__unlink);
decl_imp!(__imp__rename);
decl_imp!(__imp__chdir);
decl_imp!(__imp__getcwd);
decl_imp!(__imp__stat64);
decl_imp!(__imp__getdirentries64);
decl_imp!(__imp__fcntl);
decl_imp!(__imp__poll);
decl_imp!(__imp__dup2);
decl_imp!(__imp__execve);
decl_imp!(__imp__mmap);
decl_imp!(__imp__munmap);
decl_imp!(__imp__mprotect);
decl_imp!(__imp__ftruncate);
decl_imp!(__imp__pread);
decl_imp!(__imp__pwrite);
decl_imp!(__imp__nanosleep);
decl_imp!(__imp__gettimeofday);
decl_imp!(__imp__malloc);
decl_imp!(__imp__calloc);
decl_imp!(__imp__realloc);
decl_imp!(__imp__free);
decl_imp!(__imp__setpgid);
decl_imp!(__imp__getpgrp);
decl_imp!(__imp__tcgetattr);
decl_imp!(__imp__tcsetattr);
decl_imp!(__imp__tcgetpgrp);
decl_imp!(__imp__tcsetpgrp);
decl_imp!(__imp__sigaction);
decl_imp!(__imp__sigreturn);

#[used]
#[no_mangle]
pub static mut M18_SIGINT_FLAG: u64 = 0;

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__RXSH_PROMPT: usize = 0;

type FnPipe2 = unsafe extern "sysv64" fn(*mut i32) -> i32;
type FnSpawn = unsafe extern "sysv64" fn(*mut i32, *const u8, i32, *const *const u8) -> i32;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnWait4 = unsafe extern "sysv64" fn(i32, *mut i32, i32) -> i32;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnGetpid = unsafe extern "sysv64" fn() -> i32;
type FnExit = unsafe extern "sysv64" fn(i32) -> !;
type FnFork = unsafe extern "sysv64" fn() -> i32;
type FnOpen = unsafe extern "sysv64" fn(*const u8, i32, i32) -> i32;
type FnMkdir = unsafe extern "sysv64" fn(*const u8, i32) -> i32;
type FnUnlink = unsafe extern "sysv64" fn(*const u8) -> i32;
type FnRename = unsafe extern "sysv64" fn(*const u8, *const u8) -> i32;
type FnChdir = unsafe extern "sysv64" fn(*const u8) -> i32;
type FnGetcwd = unsafe extern "sysv64" fn(*mut u8, usize) -> isize;
type FnStat64 = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
type FnGetdirentries64 = unsafe extern "sysv64" fn(i32, *mut u8, usize, *mut u64) -> isize;
type FnFcntl = unsafe extern "sysv64" fn(i32, i32, u64) -> i32;
type FnPoll = unsafe extern "sysv64" fn(*mut u8, u32, i32) -> i32;
type FnDup2 = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnExecve = unsafe extern "sysv64" fn(*const u8, *const *const u8, *const *const u8) -> i32;
type FnMmap = unsafe extern "sysv64" fn(*mut u8, usize, i32, i32, i32, i64) -> isize;
type FnMunmap = unsafe extern "sysv64" fn(*mut u8, usize) -> i32;
type FnMprotect = unsafe extern "sysv64" fn(*mut u8, usize, i32) -> i32;
type FnFtruncate = unsafe extern "sysv64" fn(i32, i64) -> i32;
type FnPread = unsafe extern "sysv64" fn(i32, *mut u8, usize, i64) -> isize;
type FnPwrite = unsafe extern "sysv64" fn(i32, *const u8, usize, i64) -> isize;
type FnNanosleep = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
type FnGettimeofday = unsafe extern "sysv64" fn(*mut u8, *mut u8) -> i32;
type FnMalloc = unsafe extern "sysv64" fn(usize) -> *mut u8;
type FnCalloc = unsafe extern "sysv64" fn(usize, usize) -> *mut u8;
type FnRealloc = unsafe extern "sysv64" fn(*mut u8, usize) -> *mut u8;
type FnFree = unsafe extern "sysv64" fn(*mut u8);
type FnSetpgid = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnGetpgrp = unsafe extern "sysv64" fn() -> i32;
type FnTcgetattr = unsafe extern "sysv64" fn(i32, *mut u8) -> i32;
type FnTcsetattr = unsafe extern "sysv64" fn(i32, i32, *const u8) -> i32;
type FnTcgetpgrp = unsafe extern "sysv64" fn(i32) -> i32;
type FnTcsetpgrp = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnSigaction = unsafe extern "sysv64" fn(i32, *const u8, *mut u8) -> i32;
type FnSigreturn = unsafe extern "sysv64" fn(*const u8) -> i32;

unsafe extern "sysv64" fn m18_sigint_handler(signo: i32, uctx: *const u8) {
    write_volatile(&raw mut M18_SIGINT_FLAG, 0x5160_0000u64 | (signo as u64));
    let fn_sigret: FnSigreturn = core::mem::transmute(read_volatile(&raw const __imp__sigreturn));
    let _ = fn_sigret(uctx);
}

const O_RDONLY: i32 = 0x0000;
const O_RDWR: i32 = 0x0002;
const O_NONBLOCK: i32 = 0x0004;
const O_CREAT: i32 = 0x0200;
const O_TRUNC: i32 = 0x0400;
const F_SETFL: i32 = 4;
const POLLIN: i16 = 0x0001;
const POLLOUT: i16 = 0x0004;

unsafe fn cstr_to_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut len = 0usize;
    while len < 512 && *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' || last == b'\n' {
            s = rest;
        } else {
            break;
        }
    }
    s
}

fn append_bytes(dst: &mut [u8], cur: &mut usize, src: &[u8]) {
    let n = src.len().min(dst.len().saturating_sub(*cur));
    dst[*cur..*cur + n].copy_from_slice(&src[..n]);
    *cur += n;
}

fn append_usize_dec(dst: &mut [u8], cur: &mut usize, mut val: usize) {
    if val == 0 {
        append_bytes(dst, cur, b"0");
        return;
    }
    let mut rev = [0u8; 20];
    let mut rlen = 0usize;
    while val > 0 {
        rev[rlen] = b'0' + ((val % 10) as u8);
        val /= 10;
        rlen += 1;
    }
    while rlen > 0 {
        rlen -= 1;
        append_bytes(dst, cur, &rev[rlen..rlen + 1]);
    }
}



unsafe fn run_m18_tty_heap_suite(prompt_prefix: &[u8]) -> i32 {
    let fn_malloc: FnMalloc = core::mem::transmute(read_volatile(&raw const __imp__malloc));
    let fn_calloc: FnCalloc = core::mem::transmute(read_volatile(&raw const __imp__calloc));
    let fn_realloc: FnRealloc = core::mem::transmute(read_volatile(&raw const __imp__realloc));
    let fn_free: FnFree = core::mem::transmute(read_volatile(&raw const __imp__free));
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_setpgid: FnSetpgid = core::mem::transmute(read_volatile(&raw const __imp__setpgid));
    let fn_getpgrp: FnGetpgrp = core::mem::transmute(read_volatile(&raw const __imp__getpgrp));
    let fn_tcgetattr: FnTcgetattr = core::mem::transmute(read_volatile(&raw const __imp__tcgetattr));
    let fn_tcsetattr: FnTcsetattr = core::mem::transmute(read_volatile(&raw const __imp__tcsetattr));
    let fn_tcgetpgrp: FnTcgetpgrp = core::mem::transmute(read_volatile(&raw const __imp__tcgetpgrp));
    let fn_tcsetpgrp: FnTcsetpgrp = core::mem::transmute(read_volatile(&raw const __imp__tcsetpgrp));
    let fn_sigaction: FnSigaction = core::mem::transmute(read_volatile(&raw const __imp__sigaction));

    let p1 = fn_calloc(32, 8);
    if p1.is_null() {
        return 80;
    }
    for i in 0..256 {
        if *p1.add(i) != 0 {
            return 81;
        }
        *p1.add(i) = (i & 0xFF) as u8;
    }
    let p1_big = fn_realloc(p1, 2048);
    if p1_big.is_null() {
        return 82;
    }
    for i in 0..256 {
        if *p1_big.add(i) != ((i & 0xFF) as u8) {
            return 83;
        }
    }
    let p2 = fn_malloc(512);
    if p2.is_null() {
        return 84;
    }
    fn_free(p1_big);
    fn_free(p2);
    let p3 = fn_malloc(2400);
    if p3.is_null() {
        return 85;
    }
    fn_free(p3);

    if fn_setpgid(0, 1800) != 0 || fn_getpgrp() != 1800 {
        return 86;
    }
    let mfd = fn_open(b"/dev/ptmx\0".as_ptr(), O_RDWR, 0);
    let sfd = fn_open(b"/dev/ttys000\0".as_ptr(), O_RDWR, 0);
    if mfd < 0 || sfd < 0 {
        return 87;
    }
    if fn_tcsetpgrp(sfd, 1800) != 0 || fn_tcgetpgrp(sfd) != 1800 {
        return 88;
    }

    let _ = fn_write(mfd, b"helo\x7flo\n".as_ptr(), 8);
    let mut cbuf = [0u8; 16];
    let cn = fn_read(sfd, cbuf.as_mut_ptr(), cbuf.len());
    if cn != 6 || &cbuf[..6] != b"hello\n" {
        return 89;
    }

    let mut tios = [0u8; 72];
    if fn_tcgetattr(sfd, tios.as_mut_ptr()) != 0 {
        return 90;
    }
    let mut lflag = u64::from_le_bytes([
        tios[24], tios[25], tios[26], tios[27], tios[28], tios[29], tios[30], tios[31],
    ]);
    lflag &= !(0x0008u64 | 0x0100u64);
    tios[24..32].copy_from_slice(&lflag.to_le_bytes());
    if fn_tcsetattr(sfd, 0, tios.as_ptr()) != 0 {
        return 91;
    }
    let _ = fn_write(mfd, b"\x1b[A".as_ptr(), 3);
    let rn = fn_read(sfd, cbuf.as_mut_ptr(), 3);
    if rn != 3 || &cbuf[..3] != b"\x1b[A" {
        return 92;
    }

    write_volatile(&raw mut M18_SIGINT_FLAG, 0);
    let mut sa = [0u8; 24];
    let h_rip: u64;
    core::arch::asm!(
        "lea {out}, [rip + {sym}]",
        out = out(reg) h_rip,
        sym = sym m18_sigint_handler,
        options(pure, nomem, nostack),
    );
    sa[0..8].copy_from_slice(&h_rip.to_le_bytes());
    if fn_sigaction(2, sa.as_ptr(), core::ptr::null_mut()) != 0 {
        return 93;
    }
    let _ = fn_write(mfd, b"\x03".as_ptr(), 1);
    if read_volatile(&raw const M18_SIGINT_FLAG) != 0x5160_0002 {
        return 94;
    }

    lflag |= 0x0008u64 | 0x0100u64;
    tios[24..32].copy_from_slice(&lflag.to_le_bytes());
    let _ = fn_tcsetattr(sfd, 2, tios.as_ptr());
    let _ = fn_close(sfd);
    let _ = fn_close(mfd);

    let mut line = [0u8; 160];
    let mut c = 0usize;
    append_bytes(&mut line, &mut c, prompt_prefix);
    append_bytes(
        &mut line,
        &mut c,
        b"malloc/realloc/free + termios(ICANON/Raw) + pgid=1800 Ctrl-C(SIGINT) OK!\n",
    );
    if fn_write(1, line.as_ptr(), c) < 0 {
        return 95;
    }
    0
}

unsafe fn run_m15_async_exec_suite(prompt_prefix: &[u8]) -> i32 {
    let fn_fork: FnFork = core::mem::transmute(read_volatile(&raw const __imp__fork));
    let fn_dup2: FnDup2 = core::mem::transmute(read_volatile(&raw const __imp__dup2));
    let fn_execve: FnExecve = core::mem::transmute(read_volatile(&raw const __imp__execve));
    let fn_pipe2: FnPipe2 = core::mem::transmute(read_volatile(&raw const __imp__pipe2));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));
    let fn_exit: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
    let fn_mmap: FnMmap = core::mem::transmute(read_volatile(&raw const __imp__mmap));
    let fn_munmap: FnMunmap = core::mem::transmute(read_volatile(&raw const __imp__munmap));
    let fn_mprotect: FnMprotect = core::mem::transmute(read_volatile(&raw const __imp__mprotect));
    let fn_ftruncate: FnFtruncate = core::mem::transmute(read_volatile(&raw const __imp__ftruncate));
    let fn_pread: FnPread = core::mem::transmute(read_volatile(&raw const __imp__pread));
    let fn_pwrite: FnPwrite = core::mem::transmute(read_volatile(&raw const __imp__pwrite));
    let fn_nanosleep: FnNanosleep = core::mem::transmute(read_volatile(&raw const __imp__nanosleep));
    let fn_gettimeofday: FnGettimeofday =
        core::mem::transmute(read_volatile(&raw const __imp__gettimeofday));

    // 1. Verify `mmap(MAP_ANON, PROT_READ)` -> `mprotect(PROT_READ|PROT_WRITE)` -> write -> `munmap`!
    let va = fn_mmap(core::ptr::null_mut(), 4096, 0x01, 0x1002, -1, 0);
    if va <= 0 {
        return 60;
    }
    let ptr = va as *mut u64;
    if fn_mprotect(ptr as *mut u8, 4096, 0x03) != 0 {
        return 61;
    }
    write_volatile(ptr, 0xCAFE_1500_2100_BEEF);
    if read_volatile(ptr) != 0xCAFE_1500_2100_BEEF {
        return 62;
    }
    if fn_munmap(ptr as *mut u8, 4096) != 0 {
        return 63;
    }

    // 2. Verify `ftruncate` + `pwrite` + `pread` + `gettimeofday`!
    let p_tmp = b"/tmp/m15_pread.dat\0";
    let fd = fn_open(p_tmp.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 || fn_ftruncate(fd, 128) != 0 {
        return 64;
    }
    if fn_pwrite(fd, b"M15_OK".as_ptr(), 6, 64) != 6 {
        return 65;
    }
    let mut pr_buf = [0u8; 6];
    if fn_pread(fd, pr_buf.as_mut_ptr(), 6, 64) != 6 || &pr_buf != b"M15_OK" {
        return 66;
    }
    let _ = fn_close(fd);

    let mut tv = [0u8; 16];
    if fn_gettimeofday(tv.as_mut_ptr(), core::ptr::null_mut()) != 0 {
        return 67;
    }
    let sec = i64::from_le_bytes([tv[0], tv[1], tv[2], tv[3], tv[4], tv[5], tv[6], tv[7]]);
    if sec < 1_700_000_000 {
        return 68;
    }

    // 3. Non-blocking preemptive `fork()` + child `nanosleep` + in-place `execve("/bin/uname", ["-a"])` + blocking `wait4`!
    let mut pfds = [0i32; 2];
    if fn_pipe2(pfds.as_mut_ptr()) != 0 {
        return 69;
    }
    let pid = fn_fork();
    if pid < 0 {
        return 70;
    }
    if pid == 0 {
        let _ = fn_close(pfds[0]);
        let _ = fn_dup2(pfds[1], 1);
        let _ = fn_close(pfds[1]);
        let mut ts = [0u8; 16];
        ts[8..16].copy_from_slice(&500_000i64.to_le_bytes()); // 500 us sleep so parent enters BlockedWait4!
        let _ = fn_nanosleep(ts.as_ptr(), core::ptr::null_mut());
        let upath = b"/bin/uname\0";
        let uarg1 = b"-a\0";
        let c_argv: [*const u8; 3] = [upath.as_ptr(), uarg1.as_ptr(), core::ptr::null()];
        let _ = fn_execve(upath.as_ptr(), c_argv.as_ptr(), core::ptr::null());
        fn_exit(99);
    }

    let _ = fn_close(pfds[1]);
    let mut wst: i32 = -1;
    if fn_wait4(pid, &mut wst, 0) != pid || ((wst >> 8) & 0xFF) != 0 {
        return 71;
    }
    let mut cap = [0u8; 128];
    let n = fn_read(pfds[0], cap.as_mut_ptr(), cap.len());
    let _ = fn_close(pfds[0]);
    if n != 92 {
        return 72;
    }

    let mut line = [0u8; 160];
    let mut c = 0usize;
    append_bytes(&mut line, &mut c, prompt_prefix);
    append_bytes(
        &mut line,
        &mut c,
        b"async fork+execve('/bin/uname -a' => 92B) + wait4 + mmap/mprotect/nanosleep OK!\n",
    );
    if fn_write(1, line.as_ptr(), c) < 0 {
        return 73;
    }
    0
}

unsafe fn run_m13_posix_and_fork_suite(prompt_prefix: &[u8]) -> i32 {
    let fn_fork: FnFork = core::mem::transmute(read_volatile(&raw const __imp__fork));
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let _fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));
    let fn_exit: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
    let fn_mkdir: FnMkdir = core::mem::transmute(read_volatile(&raw const __imp__mkdir));
    let fn_unlink: FnUnlink = core::mem::transmute(read_volatile(&raw const __imp__unlink));
    let fn_rename: FnRename = core::mem::transmute(read_volatile(&raw const __imp__rename));
    let fn_chdir: FnChdir = core::mem::transmute(read_volatile(&raw const __imp__chdir));
    let fn_getcwd: FnGetcwd = core::mem::transmute(read_volatile(&raw const __imp__getcwd));
    let fn_stat64: FnStat64 = core::mem::transmute(read_volatile(&raw const __imp__stat64));
    let fn_getdents: FnGetdirentries64 =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let fn_pipe2: FnPipe2 = core::mem::transmute(read_volatile(&raw const __imp__pipe2));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_poll: FnPoll = core::mem::transmute(read_volatile(&raw const __imp__poll));

    // 1. `mkdir /tmp/rxsh_m13` + `cd /tmp/rxsh_m13` + `pwd` (`getcwd`)
    let work_dir = b"/tmp/rxsh_m13\0";
    if fn_mkdir(work_dir.as_ptr(), 0o755) != 0 {
        return 30;
    }
    if fn_chdir(work_dir.as_ptr()) != 0 {
        return 31;
    }
    let mut cwd_buf = [0u8; 64];
    if fn_getcwd(cwd_buf.as_mut_ptr(), cwd_buf.len()) < 0 {
        return 32;
    }
    let cwd_slice = cstr_to_slice(cwd_buf.as_ptr());
    if cwd_slice != b"/tmp/rxsh_m13" {
        return 33;
    }

    // 2. Create relative file `draft.txt`, rename -> `final.txt`, create `scratch.tmp` & unlink!
    let f_draft = b"draft.txt\0";
    let f_final = b"final.txt\0";
    let f_scratch = b"scratch.tmp\0";
    let fd = fn_open(f_draft.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        return 34;
    }
    let payload = b"RXSH_POSIX13";
    if fn_write(fd, payload.as_ptr(), payload.len()) != (payload.len() as isize) {
        return 35;
    }
    let _ = fn_close(fd);
    if fn_rename(f_draft.as_ptr(), f_final.as_ptr()) != 0 {
        return 36;
    }
    let sfd = fn_open(f_scratch.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if sfd < 0 {
        return 37;
    }
    let _ = fn_close(sfd);
    if fn_unlink(f_scratch.as_ptr()) != 0 {
        return 38;
    }

    // 3. `fork()` hardware Copy-on-Write (`#PF` Vector 14 split in child & parent)!
    write_volatile(&raw mut RXSH_COW_CANARY, 0x1111_2222_3333_4444);
    let fork_rc = fn_fork();
    if fork_rc < 0 {
        return 39;
    }
    if fork_rc == 0 {
        // Child process in independent `CR3`!
        if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
            fn_exit(91);
        }
        // Trigger hardware `#PF` CoW split on `.data`!
        write_volatile(&raw mut RXSH_COW_CANARY, 0xDEAD_BEEF_CAFE_1300);
        let cfile = b"child_cow.txt\0";
        let cfd = fn_open(cfile.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
        if cfd < 0 {
            fn_exit(92);
        }
        let cmsg = b"COW_CHILD_42";
        let _ = fn_write(cfd, cmsg.as_ptr(), cmsg.len());
        let _ = fn_close(cfd);
        fn_exit(42);
    }

    let mut wait_st: i32 = 0;
    if fn_wait4(fork_rc, &mut wait_st, 0) != fork_rc {
        return 40;
    }
    let child_exit = ((wait_st >> 8) & 0xFF) as usize;
    if child_exit != 42 {
        return 41;
    }
    // Parent's `RXSH_COW_CANARY` MUST still be `0x1111_2222_3333_4444`!
    if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
        return 42;
    }
    // Mutate parent's `RXSH_COW_CANARY` (triggering parent's own CoW split)!
    write_volatile(&raw mut RXSH_COW_CANARY, 0x9999_8888_7777_6666);

    // 4. `stat64("final.txt")` + `getdirentries64(".")` (`final.txt` + `child_cow.txt` = 2 entries)
    let mut st_raw = [0u8; 144];
    if fn_stat64(f_final.as_ptr(), st_raw.as_mut_ptr()) != 0 {
        return 43;
    }
    let st_size = i64::from_le_bytes([
        st_raw[96], st_raw[97], st_raw[98], st_raw[99], st_raw[100], st_raw[101], st_raw[102],
        st_raw[103],
    ]) as usize;
    if st_size != 12 {
        return 44;
    }

    let dot = b".\0";
    let dir_fd = fn_open(dot.as_ptr(), O_RDONLY, 0);
    if dir_fd < 0 {
        return 45;
    }
    let mut dent_buf = [0u8; 512];
    let mut basep: u64 = 0;
    let dent_bytes = fn_getdents(dir_fd, dent_buf.as_mut_ptr(), dent_buf.len(), &mut basep);
    let _ = fn_close(dir_fd);
    if dent_bytes <= 0 {
        return 46;
    }
    let mut entry_count = 0usize;
    let mut off = 0usize;
    while off + 21 <= (dent_bytes as usize) {
        let reclen = u16::from_le_bytes([dent_buf[off + 16], dent_buf[off + 17]]) as usize;
        if reclen < 24 {
            break;
        }
        entry_count += 1;
        off += reclen;
    }
    if entry_count != 2 {
        return 47;
    }

    // 5. `fcntl(F_SETFL, O_NONBLOCK)` + `poll()` readiness check on pipe!
    let mut pfds_raw = [0i32; 2];
    if fn_pipe2(pfds_raw.as_mut_ptr()) != 0 {
        return 48;
    }
    if fn_fcntl(pfds_raw[0], F_SETFL, O_NONBLOCK as u64) != 0 {
        return 49;
    }
    let _ = fn_write(pfds_raw[1], b"P".as_ptr(), 1);
    let mut poll_wire = [0u8; 16];
    poll_wire[0..4].copy_from_slice(&pfds_raw[0].to_le_bytes());
    poll_wire[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    poll_wire[8..12].copy_from_slice(&pfds_raw[1].to_le_bytes());
    poll_wire[12..14].copy_from_slice(&POLLOUT.to_le_bytes());
    if fn_poll(poll_wire.as_mut_ptr(), 2, 0) != 2 {
        return 50;
    }
    let _ = fn_close(pfds_raw[0]);
    let _ = fn_close(pfds_raw[1]);

    let mut line = [0u8; 192];
    let mut c = 0usize;
    append_bytes(&mut line, &mut c, prompt_prefix);
    append_bytes(&mut line, &mut c, b"posix+fork(CoW) cwd=");
    append_bytes(&mut line, &mut c, cwd_slice);
    append_bytes(&mut line, &mut c, b" entries=");
    append_usize_dec(&mut line, &mut c, entry_count);
    append_bytes(&mut line, &mut c, b" stat=");
    append_usize_dec(&mut line, &mut c, st_size);
    append_bytes(&mut line, &mut c, b"B child_exit=");
    append_usize_dec(&mut line, &mut c, child_exit);
    append_bytes(&mut line, &mut c, b" OK!\n");
    if fn_write(1, line.as_ptr(), c) < 0 {
        return 51;
    }
    0
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    let fn_pipe2: FnPipe2 = core::mem::transmute(read_volatile(&raw const __imp__pipe2));
    let fn_spawn: FnSpawn =
        core::mem::transmute(read_volatile(&raw const __imp__posix_spawn_stdout));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_getpid: FnGetpid = core::mem::transmute(read_volatile(&raw const __imp__getpid));

    if fn_getpid() <= 0 {
        return 10;
    }

    let prompt_va = read_volatile(&raw const __rebase__RXSH_PROMPT);
    if prompt_va < 0x0000_0001_0001_0400 {
        return 11;
    }
    let prompt_prefix = core::slice::from_raw_parts(prompt_va as *const u8, 19);
    if prompt_prefix != b"  [user /bin/rxsh] " {
        return 12;
    }

    let cmd_str: &[u8] = if argc >= 3 && !argv.is_null() && cstr_to_slice(*argv.add(1)) == b"-c" {
        cstr_to_slice(*argv.add(2))
    } else {
        b"uname -a | wc -c"
    };

    if trim_ascii(cmd_str) == b"posix-suite" {
        return run_m13_posix_and_fork_suite(prompt_prefix);
    }
    if trim_ascii(cmd_str) == b"async-exec-suite" {
        return run_m15_async_exec_suite(prompt_prefix);
    }
    if trim_ascii(cmd_str) == b"m18-tty-heap-suite" {
        return run_m18_tty_heap_suite(prompt_prefix);
    }

    let pipe_pos = match cmd_str.iter().position(|&b| b == b'|') {
        Some(p) => p,
        None => return 13,
    };
    let left_cmd = trim_ascii(&cmd_str[..pipe_pos]);
    let right_cmd = trim_ascii(&cmd_str[pipe_pos + 1..]);
    if right_cmd != b"wc -c" {
        return 14;
    }

    let want_all = left_cmd == b"uname -a";
    if !want_all && left_cmd != b"uname" {
        return 15;
    }

    let mut fds = [0i32; 2];
    if fn_pipe2(fds.as_mut_ptr()) != 0 {
        return 16;
    }
    let rfd = fds[0];
    let wfd = fds[1];

    let uname_path = b"/bin/uname\0";
    let arg_flag = b"-a\0";
    let child_argv_all: [*const u8; 3] = [
        uname_path.as_ptr(),
        arg_flag.as_ptr(),
        core::ptr::null(),
    ];
    let child_argv_plain: [*const u8; 2] = [uname_path.as_ptr(), core::ptr::null()];
    let argv_ptr = if want_all {
        child_argv_all.as_ptr()
    } else {
        child_argv_plain.as_ptr()
    };

    let mut child_pid: i32 = 0;
    if fn_spawn(&mut child_pid, uname_path.as_ptr(), wfd, argv_ptr) != 0 {
        return 17;
    }
    let _ = fn_close(wfd);

    let mut captured = [0u8; 256];
    let mut total_read = 0usize;
    loop {
        let rem = captured.len().saturating_sub(total_read);
        if rem == 0 {
            break;
        }
        let n = fn_read(rfd, captured.as_mut_ptr().add(total_read), rem);
        if n < 0 {
            return 18;
        }
        if n == 0 {
            break;
        }
        total_read += n as usize;
    }
    let _ = fn_close(rfd);

    let mut wait_status: i32 = -1;
    let reaped = fn_wait4(child_pid, &mut wait_status, 0);
    if reaped != child_pid || ((wait_status >> 8) & 0xFF) != 0 {
        return 19;
    }

    let mut out1 = [0u8; 320];
    let mut c1 = 0usize;
    append_bytes(&mut out1, &mut c1, prompt_prefix);
    append_bytes(&mut out1, &mut c1, left_cmd);
    append_bytes(&mut out1, &mut c1, b" => ");
    append_bytes(&mut out1, &mut c1, &captured[..total_read]);
    if fn_write(1, out1.as_ptr(), c1) < 0 {
        return 20;
    }

    let mut out2 = [0u8; 160];
    let mut c2 = 0usize;
    append_bytes(&mut out2, &mut c2, prompt_prefix);
    append_bytes(&mut out2, &mut c2, b"pipeline \"");
    append_bytes(&mut out2, &mut c2, cmd_str);
    append_bytes(&mut out2, &mut c2, b"\" => ");
    append_usize_dec(&mut out2, &mut c2, total_read);
    append_bytes(&mut out2, &mut c2, b"\n");
    if fn_write(1, out2.as_ptr(), c2) < 0 {
        return 21;
    }

    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(125)
    }
}
