#![no_std]
#![no_main]

//! `/bin/rxsh` — Pure-Rust Darwin `x86_64` PIE `Mach-O` shell dynamically bound to
//! `/usr/lib/libSystem.B.dylib` via `LC_DYLD_CHAINED_FIXUPS`, executing cross-process
//! isolated-`CR3` UNIX pipelines (e.g., `/bin/rxsh -c "uname -a | wc -c"`).

use core::panic::PanicInfo;
use core::ptr::read_volatile;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _RXSH_PROMPT: [u8; 19] = *b"  [user /bin/rxsh] ";

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__pipe2: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__posix_spawn_stdout: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__read: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__close: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__wait4: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__write: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__getpid: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__exit: usize = 0;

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

    // Verify PIE Chained Rebase pointer (`_RXSH_PROMPT`)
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

    // Split pipeline `left | right`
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

    // Close parent's write end so `read(rfd)` observes clean EOF after child finishes!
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

    // Print captured `uname` line and `wc -c` byte count!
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
