//! Built-in RXNU Self-Test Suites (M13 POSIX/Fork, M15 Async Exec & M18 TTY/Heap).

use super::*;

#[path = "suites_p65.rs"]
mod suites_p65;
pub(super) use self::suites_p65::run_m13_posix_and_fork_suite;

pub(super) unsafe fn run_m18_tty_heap_suite(prompt_prefix: &[u8]) -> i32 {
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

pub(super) unsafe fn run_m15_async_exec_suite(prompt_prefix: &[u8]) -> i32 {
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
        ts[8..16].copy_from_slice(&500_000i64.to_le_bytes());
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

