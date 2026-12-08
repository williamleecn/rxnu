#![no_std]
#![no_main]

//! `/bin/rxsh` (v2.5.0) — Production Pure-Rust Darwin `x86_64` PIE `Mach-O` Shell
//! dynamically bound to `/usr/lib/libSystem.B.dylib` via `LC_DYLD_CHAINED_FIXUPS`, supporting:
//! 1. Multi-stage preemptive `$PATH` & `/bin/corebox` pipelines (`cmd1 | cmd2 | cmd3`)
//! 2. Input/output file redirections (`<`, `>`, `>>`), quotes, comments, scripts & background jobs (`&` + `wait`)
//! 3. Full backward-compatible regression suites (`uname -a | wc -c`, `posix-suite`, `async-exec-suite`, `m18-tty-heap-suite`).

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
const O_APPEND: i32 = 0x0008;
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
    while len < 1024 && *p.add(len) != 0 {
        len += 1;
    }
    core::slice::from_raw_parts(p, len)
}

fn trim_ascii(mut s: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = s.split_first() {
        if first == b' ' || first == b'\t' || first == b'\r' {
            s = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = s.split_last() {
        if last == b' ' || last == b'\t' || last == b'\n' || last == b'\r' {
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

fn parse_i32_dec(s: &[u8]) -> i32 {
    let mut v = 0i32;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as i32);
        }
    }
    v
}

// ============================================================================
// General-Purpose Stage M19 Shell Engine (Pipelines, Redirections, Scripts, &)
// ============================================================================

const MAX_STAGES: usize = 6;
const MAX_STAGE_ARGS: usize = 14;

#[derive(Clone, Copy)]
struct StageSpec {
    args: [[u8; 128]; MAX_STAGE_ARGS],
    argc: usize,
    redir_in: [u8; 128],
    has_in: bool,
    redir_out: [u8; 128],
    has_out: bool,
    append_out: bool,
}

impl StageSpec {
    const fn empty() -> Self {
        Self {
            args: [[0u8; 128]; MAX_STAGE_ARGS],
            argc: 0,
            redir_in: [0u8; 128],
            has_in: false,
            redir_out: [0u8; 128],
            has_out: false,
            append_out: false,
        }
    }
}

fn cbuf_len(buf: &[u8; 128]) -> usize {
    let mut n = 0usize;
    while n < 128 && buf[n] != 0 {
        n += 1;
    }
    n
}

fn copy_cstr128(dst: &mut [u8; 128], src: &[u8]) {
    let n = src.len().min(127);
    dst[..n].copy_from_slice(&src[..n]);
    dst[n] = 0;
}

fn parse_stage_tokens(raw: &[u8], last_status: i32) -> StageSpec {
    let mut spec = StageSpec::empty();
    let mut tokens = [[0u8; 128]; 20];
    let mut is_op = [false; 20];
    let mut tcount = 0usize;

    let mut i = 0usize;
    while i < raw.len() && tcount < 20 {
        while i < raw.len() && (raw[i] == b' ' || raw[i] == b'\t' || raw[i] == b'\r') {
            i += 1;
        }
        if i >= raw.len() {
            break;
        }
        if raw[i] == b'<' {
            copy_cstr128(&mut tokens[tcount], b"<");
            is_op[tcount] = true;
            tcount += 1;
            i += 1;
            continue;
        }
        if raw[i] == b'>' {
            if i + 1 < raw.len() && raw[i + 1] == b'>' {
                copy_cstr128(&mut tokens[tcount], b">>");
                is_op[tcount] = true;
                tcount += 1;
                i += 2;
            } else {
                copy_cstr128(&mut tokens[tcount], b">");
                is_op[tcount] = true;
                tcount += 1;
                i += 1;
            }
            continue;
        }

        let mut cur = [0u8; 128];
        let mut clen = 0usize;
        while i < raw.len() {
            let b = raw[i];
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'<' || b == b'>' {
                break;
            }
            if b == b'\'' {
                i += 1;
                while i < raw.len() && raw[i] != b'\'' {
                    if clen < 127 {
                        cur[clen] = raw[i];
                        clen += 1;
                    }
                    i += 1;
                }
                if i < raw.len() && raw[i] == b'\'' {
                    i += 1;
                }
            } else if b == b'"' {
                i += 1;
                while i < raw.len() && raw[i] != b'"' {
                    if raw[i] == b'$' && i + 1 < raw.len() && raw[i + 1] == b'?' {
                        append_usize_dec(&mut cur, &mut clen, last_status.max(0) as usize);
                        i += 2;
                    } else {
                        if clen < 127 {
                            cur[clen] = raw[i];
                            clen += 1;
                        }
                        i += 1;
                    }
                }
                if i < raw.len() && raw[i] == b'"' {
                    i += 1;
                }
            } else if b == b'$' && i + 1 < raw.len() && raw[i + 1] == b'?' {
                append_usize_dec(&mut cur, &mut clen, last_status.max(0) as usize);
                i += 2;
            } else {
                if clen < 127 {
                    cur[clen] = b;
                    clen += 1;
                }
                i += 1;
            }
        }
        cur[clen.min(127)] = 0;
        tokens[tcount] = cur;
        tcount += 1;
    }

    let mut k = 0usize;
    while k < tcount {
        let sl = &tokens[k][..cbuf_len(&tokens[k])];
        if is_op[k] && sl == b"<" && k + 1 < tcount {
            spec.redir_in = tokens[k + 1];
            spec.has_in = true;
            k += 2;
        } else if is_op[k] && (sl == b">" || sl == b">>") && k + 1 < tcount {
            spec.redir_out = tokens[k + 1];
            spec.has_out = true;
            spec.append_out = sl == b">>";
            k += 2;
        } else {
            if spec.argc < MAX_STAGE_ARGS {
                spec.args[spec.argc] = tokens[k];
                spec.argc += 1;
            }
            k += 1;
        }
    }
    spec
}

unsafe fn file_exists_cstr(cpath: *const u8) -> bool {
    let fn_stat64: FnStat64 = core::mem::transmute(read_volatile(&raw const __imp__stat64));
    let mut st = [0u8; 144];
    fn_stat64(cpath, st.as_mut_ptr()) == 0
}

unsafe fn exec_stage_in_child(spec: &StageSpec) -> ! {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_dup2: FnDup2 = core::mem::transmute(read_volatile(&raw const __imp__dup2));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_execve: FnExecve = core::mem::transmute(read_volatile(&raw const __imp__execve));
    let fn_exit: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));

    if spec.has_in {
        let fd = fn_open(spec.redir_in.as_ptr(), O_RDONLY, 0);
        if fd < 0 {
            fn_exit(1);
        }
        let _ = fn_dup2(fd, 0);
        let _ = fn_close(fd);
    }
    if spec.has_out {
        let flags = if spec.append_out {
            O_CREAT | O_RDWR | O_APPEND
        } else {
            O_CREAT | O_RDWR | O_TRUNC
        };
        let fd = fn_open(spec.redir_out.as_ptr(), flags, 0o644);
        if fd < 0 {
            fn_exit(1);
        }
        let _ = fn_dup2(fd, 1);
        let _ = fn_close(fd);
    }

    if spec.argc == 0 {
        fn_exit(0);
    }

    let prog_len = cbuf_len(&spec.args[0]);
    let prog = &spec.args[0][..prog_len];
    let env_path = b"PATH=/bin:/sbin:/usr/bin\0";
    let envp: [*const u8; 2] = [env_path.as_ptr(), core::ptr::null()];

    let mut direct_argv: [*const u8; MAX_STAGE_ARGS + 1] = [core::ptr::null(); MAX_STAGE_ARGS + 1];
    for i in 0..spec.argc {
        direct_argv[i] = spec.args[i].as_ptr();
    }

    if prog.contains(&b'/') {
        let _ = fn_execve(spec.args[0].as_ptr(), direct_argv.as_ptr(), envp.as_ptr());
        fn_exit(127);
    }

    for prefix in [b"/bin/" as &[u8], b"/sbin/" as &[u8]] {
        let mut cand = [0u8; 160];
        let mut c = 0usize;
        append_bytes(&mut cand, &mut c, prefix);
        append_bytes(&mut cand, &mut c, prog);
        cand[c] = 0;
        if file_exists_cstr(cand.as_ptr()) {
            direct_argv[0] = cand.as_ptr();
            let _ = fn_execve(cand.as_ptr(), direct_argv.as_ptr(), envp.as_ptr());
            fn_exit(126);
        }
    }

    // Dispatch network utilities (`ping`, `ifconfig`, `dig`, `rxcurl`) via `/bin/netbox` when present!
    let is_net_applet = prog == b"ping" || prog == b"ifconfig" || prog == b"dig" || prog == b"rxcurl";
    let netbox_path = b"/bin/netbox\0";
    if is_net_applet && file_exists_cstr(netbox_path.as_ptr()) {
        let mut box_argv: [*const u8; MAX_STAGE_ARGS + 2] = [core::ptr::null(); MAX_STAGE_ARGS + 2];
        box_argv[0] = netbox_path.as_ptr();
        for i in 0..spec.argc {
            box_argv[i + 1] = spec.args[i].as_ptr();
        }
        let _ = fn_execve(netbox_path.as_ptr(), box_argv.as_ptr(), envp.as_ptr());
        fn_exit(126);
    }

    // Dispatch standard POSIX coreutils via multi-call `/bin/corebox`!
    let is_core_applet = prog == b"ls"
        || prog == b"cat"
        || prog == b"cp"
        || prog == b"mv"
        || prog == b"rm"
        || prog == b"mkdir"
        || prog == b"head"
        || prog == b"tail"
        || prog == b"wc"
        || prog == b"grep"
        || prog == b"find"
        || prog == b"tar"
        || prog == b"ps"
        || prog == b"top"
        || prog == b"df"
        || prog == b"free"
        || prog == b"kill"
        || prog == b"echo";
    let corebox_path = b"/bin/corebox\0";
    if is_core_applet && file_exists_cstr(corebox_path.as_ptr()) {
        let mut box_argv: [*const u8; MAX_STAGE_ARGS + 2] = [core::ptr::null(); MAX_STAGE_ARGS + 2];
        box_argv[0] = corebox_path.as_ptr();
        for i in 0..spec.argc {
            box_argv[i + 1] = spec.args[i].as_ptr();
        }
        let _ = fn_execve(corebox_path.as_ptr(), box_argv.as_ptr(), envp.as_ptr());
        fn_exit(126);
    }

    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let _ = fn_write(2, b"rxsh: command not found: ".as_ptr(), 25);
    let _ = fn_write(2, prog.as_ptr(), prog.len());
    let _ = fn_write(2, b"\n".as_ptr(), 1);
    fn_exit(127)
}

unsafe fn execute_statement(
    stmt_raw: &[u8],
    bg_pids: &mut [i32; 32],
    bg_count: &mut usize,
    last_status: &mut i32,
) -> Option<i32> {
    let mut stmt = trim_ascii(stmt_raw);
    if stmt.is_empty() {
        return None;
    }

    let mut run_in_bg = false;
    if stmt.last() == Some(&b'&') {
        run_in_bg = true;
        stmt = trim_ascii(&stmt[..stmt.len() - 1]);
    }
    if stmt.is_empty() {
        return None;
    }

    // Split on unquoted `|`
    let mut stage_slices: [&[u8]; MAX_STAGES] = [&[]; MAX_STAGES];
    let mut stage_count = 0usize;
    let mut seg_start = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    for (idx, &b) in stmt.iter().enumerate() {
        if b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if b == b'|' && !in_sq && !in_dq {
            if stage_count < MAX_STAGES {
                stage_slices[stage_count] = trim_ascii(&stmt[seg_start..idx]);
                stage_count += 1;
            }
            seg_start = idx + 1;
        }
    }
    if stage_count < MAX_STAGES {
        stage_slices[stage_count] = trim_ascii(&stmt[seg_start..]);
        stage_count += 1;
    }

    let mut specs = [StageSpec::empty(); MAX_STAGES];
    for s in 0..stage_count {
        specs[s] = parse_stage_tokens(stage_slices[s], *last_status);
    }

    // Built-ins when single-stage foreground without redirection
    if stage_count == 1 && !run_in_bg && !specs[0].has_in && !specs[0].has_out && specs[0].argc >= 1 {
        let cmd0 = &specs[0].args[0][..cbuf_len(&specs[0].args[0])];
        if cmd0 == b"cd" {
            let fn_chdir: FnChdir = core::mem::transmute(read_volatile(&raw const __imp__chdir));
            let target = if specs[0].argc >= 2 {
                specs[0].args[1].as_ptr()
            } else {
                b"/\0".as_ptr()
            };
            if fn_chdir(target) == 0 {
                *last_status = 0;
            } else {
                let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
                let _ = fn_write(2, b"rxsh: cd: no such directory\n".as_ptr(), 28);
                *last_status = 1;
            }
            return None;
        }
        if cmd0 == b"clear" {
            let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
            let _ = fn_write(1, b"\x1b[2J\x1b[H".as_ptr(), 7);
            *last_status = 0;
            return None;
        }
        if cmd0 == b"help" {
            let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
            let msg = b"Builtins: cd pwd wait true false clear help exit\n\
Coreutils: ls cat cp mv rm mkdir head tail wc grep find tar ps top df free kill echo\n\
System/Net: uname ifconfig ping dig rxcurl rxvi rxsshd rxsh\n\
Syntax: pipelines (|), redirects (< > >>), lists (;), background (&), $?\n";
            let _ = fn_write(1, msg.as_ptr(), msg.len());
            *last_status = 0;
            return None;
        }
        if cmd0 == b"pwd" {
            let fn_getcwd: FnGetcwd = core::mem::transmute(read_volatile(&raw const __imp__getcwd));
            let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
            let mut cbuf = [0u8; 256];
            if fn_getcwd(cbuf.as_mut_ptr(), cbuf.len()) >= 0 {
                let s = cstr_to_slice(cbuf.as_ptr());
                let _ = fn_write(1, s.as_ptr(), s.len());
                let _ = fn_write(1, b"\n".as_ptr(), 1);
                *last_status = 0;
            } else {
                *last_status = 1;
            }
            return None;
        }
        if cmd0 == b"wait" {
            let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));
            for i in 0..*bg_count {
                if bg_pids[i] > 0 {
                    let mut wst = 0i32;
                    let _ = fn_wait4(bg_pids[i], &mut wst, 0);
                    bg_pids[i] = 0;
                }
            }
            *bg_count = 0;
            *last_status = 0;
            return None;
        }
        if cmd0 == b"true" {
            *last_status = 0;
            return None;
        }
        if cmd0 == b"false" {
            *last_status = 1;
            return None;
        }
        if cmd0 == b"exit" {
            let code = if specs[0].argc >= 2 {
                let s = &specs[0].args[1][..cbuf_len(&specs[0].args[1])];
                parse_i32_dec(s)
            } else {
                *last_status
            };
            return Some(code);
        }
    }

    let fn_pipe2: FnPipe2 = core::mem::transmute(read_volatile(&raw const __imp__pipe2));
    let fn_fork: FnFork = core::mem::transmute(read_volatile(&raw const __imp__fork));
    let fn_dup2: FnDup2 = core::mem::transmute(read_volatile(&raw const __imp__dup2));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));

    let mut pipes = [[-1i32; 2]; MAX_STAGES];
    for p in 0..stage_count.saturating_sub(1) {
        if fn_pipe2(pipes[p].as_mut_ptr()) != 0 {
            *last_status = 1;
            return None;
        }
    }

    let mut pids = [0i32; MAX_STAGES];
    for s in 0..stage_count {
        let pid = fn_fork();
        if pid < 0 {
            *last_status = 1;
            break;
        }
        if pid == 0 {
            if s > 0 {
                let _ = fn_dup2(pipes[s - 1][0], 0);
            }
            if s + 1 < stage_count {
                let _ = fn_dup2(pipes[s][1], 1);
            }
            for p in 0..stage_count.saturating_sub(1) {
                let _ = fn_close(pipes[p][0]);
                let _ = fn_close(pipes[p][1]);
            }
            exec_stage_in_child(&specs[s]);
        }
        pids[s] = pid;
    }

    for p in 0..stage_count.saturating_sub(1) {
        let _ = fn_close(pipes[p][0]);
        let _ = fn_close(pipes[p][1]);
    }

    if run_in_bg {
        for s in 0..stage_count {
            if pids[s] > 0 && *bg_count < bg_pids.len() {
                bg_pids[*bg_count] = pids[s];
                *bg_count += 1;
            }
        }
        *last_status = 0;
    } else {
        for s in 0..stage_count {
            if pids[s] > 0 {
                let mut wst = 0i32;
                let _ = fn_wait4(pids[s], &mut wst, 0);
                if s + 1 == stage_count {
                    *last_status = (wst >> 8) & 0xFF;
                }
            }
        }
    }
    None
}

unsafe fn execute_script_with_state(
    script: &[u8],
    bg_pids: &mut [i32; 32],
    bg_count: &mut usize,
    last_status: &mut i32,
) -> Option<i32> {
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;

    while i <= script.len() {
        let at_end = i == script.len();
        let b = if at_end { b'\n' } else { script[i] };

        if !at_end && b == b'#' && !in_sq && !in_dq {
            let stmt = &script[start..i];
            if let Some(code) = execute_statement(stmt, bg_pids, bg_count, last_status) {
                return Some(code);
            }
            while i < script.len() && script[i] != b'\n' {
                i += 1;
            }
            start = i + 1;
            i += 1;
            continue;
        }

        if !at_end && b == b'\'' && !in_dq {
            in_sq = !in_sq;
        } else if !at_end && b == b'"' && !in_sq {
            in_dq = !in_dq;
        } else if at_end || ((b == b'\n' || b == b';') && !in_sq && !in_dq) {
            let stmt = &script[start..i];
            if let Some(code) = execute_statement(stmt, bg_pids, bg_count, last_status) {
                return Some(code);
            }
            start = i + 1;
        }
        i += 1;
    }

    None
}

unsafe fn run_general_shell_script(script: &[u8]) -> i32 {
    let mut bg_pids = [0i32; 32];
    let mut bg_count = 0usize;
    let mut last_status = 0i32;
    if let Some(code) = execute_script_with_state(script, &mut bg_pids, &mut bg_count, &mut last_status) {
        return code;
    }
    last_status
}

unsafe fn print_interactive_prompt(fn_write: FnWrite, fn_getcwd: FnGetcwd) {
    let mut cbuf = [0u8; 256];
    let _ = fn_write(1, b"root@rxnu:".as_ptr(), 10);
    if fn_getcwd(cbuf.as_mut_ptr(), cbuf.len()) >= 0 {
        let cwd = cstr_to_slice(cbuf.as_ptr());
        let _ = fn_write(1, cwd.as_ptr(), cwd.len());
    } else {
        let _ = fn_write(1, b"/".as_ptr(), 1);
    }
    let _ = fn_write(1, b"# ".as_ptr(), 2);
}

unsafe fn run_interactive_repl() -> i32 {
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_poll: FnPoll = core::mem::transmute(read_volatile(&raw const __imp__poll));
    let fn_nanosleep: FnNanosleep =
        core::mem::transmute(read_volatile(&raw const __imp__nanosleep));
    let fn_getcwd: FnGetcwd = core::mem::transmute(read_volatile(&raw const __imp__getcwd));

    let banner = b"\n================================================================\n\
 RXNU v3.0.0 Interactive Shell (/bin/rxsh - COM1 Serial)\n\
 Type 'help' for commands, 'exit' or Ctrl-D to power off QEMU.\n\
================================================================\n";
    let _ = fn_write(1, banner.as_ptr(), banner.len());

    let mut bg_pids = [0i32; 32];
    let mut bg_count = 0usize;
    let mut last_status = 0i32;

    let mut line_buf = [0u8; 512];
    let mut line_len = 0usize;
    let mut esc_state: u8 = 0;
    let mut last_was_cr = false;

    let mut ts = [0u8; 16];
    ts[8..16].copy_from_slice(&2_000_000i64.to_le_bytes()); // 2ms poll sleep

    print_interactive_prompt(fn_write, fn_getcwd);

    loop {
        let mut pfd = [0u8; 8];
        pfd[0..4].copy_from_slice(&0i32.to_le_bytes());
        pfd[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        let ready = fn_poll(pfd.as_mut_ptr(), 1, 0);
        if ready <= 0 {
            let _ = fn_nanosleep(ts.as_ptr(), core::ptr::null_mut());
            continue;
        }

        let mut ch = 0u8;
        let n = fn_read(0, &mut ch, 1);
        if n <= 0 {
            if line_len == 0 {
                let _ = fn_write(1, b"exit\n".as_ptr(), 5);
                return last_status;
            }
            continue;
        }

        if esc_state == 1 {
            if ch == b'[' || ch == b'O' {
                esc_state = 2;
            } else {
                esc_state = 0;
            }
            continue;
        }
        if esc_state == 2 {
            if (0x40..=0x7E).contains(&ch) {
                esc_state = 0;
            }
            continue;
        }
        if ch == 0x1B {
            esc_state = 1;
            continue;
        }

        if ch == b'\n' && last_was_cr {
            last_was_cr = false;
            continue;
        }
        last_was_cr = false;

        match ch {
            0x03 => {
                // Ctrl-C
                let _ = fn_write(1, b"^C\n".as_ptr(), 3);
                line_len = 0;
                last_status = 130;
                print_interactive_prompt(fn_write, fn_getcwd);
            }
            0x08 | 0x7F => {
                // Backspace / DEL
                if line_len > 0 {
                    line_len -= 1;
                    let _ = fn_write(1, b"\x08 \x08".as_ptr(), 3);
                }
            }
            b'\r' | b'\n' => {
                if ch == b'\r' {
                    last_was_cr = true;
                }
                let _ = fn_write(1, b"\n".as_ptr(), 1);
                if let Some(exit_code) = execute_script_with_state(
                    &line_buf[..line_len],
                    &mut bg_pids,
                    &mut bg_count,
                    &mut last_status,
                ) {
                    return exit_code;
                }
                line_len = 0;
                print_interactive_prompt(fn_write, fn_getcwd);
            }
            0x20..=0x7E | b'\t' => {
                if line_len + 1 < line_buf.len() {
                    line_buf[line_len] = ch;
                    line_len += 1;
                    let _ = fn_write(1, &ch, 1);
                }
            }
            _ => {}
        }
    }
}

// ============================================================================
// Historical Regression Verification Suites (M13, M15, M18)
// ============================================================================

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

    write_volatile(&raw mut RXSH_COW_CANARY, 0x1111_2222_3333_4444);
    let fork_rc = fn_fork();
    if fork_rc < 0 {
        return 39;
    }
    if fork_rc == 0 {
        if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
            fn_exit(91);
        }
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
    if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
        return 42;
    }
    write_volatile(&raw mut RXSH_COW_CANARY, 0x9999_8888_7777_6666);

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
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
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

    // Interactive COM1 serial REPL mode: `/bin/rxsh -i` (or invoked as `bash` / `sh` with no args)
    if argc >= 2 && !argv.is_null() && cstr_to_slice(*argv.add(1)) == b"-i" {
        return run_interactive_repl();
    }
    if argc == 1 && !argv.is_null() {
        let a0 = cstr_to_slice(*argv);
        if a0 == b"/bin/bash" || a0 == b"bash" || a0 == b"/bin/sh" || a0 == b"sh" {
            return run_interactive_repl();
        }
    }

    // Script file execution mode: `/bin/rxsh <script_path>`
    if argc >= 2 && !argv.is_null() && cstr_to_slice(*argv.add(1)) != b"-c" {
        let fd = fn_open(*argv.add(1), O_RDONLY, 0);
        if fd < 0 {
            return 2;
        }
        let mut sbuf = [0u8; 4096];
        let n = fn_read(fd, sbuf.as_mut_ptr(), sbuf.len());
        let _ = fn_close(fd);
        if n <= 0 {
            return 0;
        }
        return run_general_shell_script(&sbuf[..n as usize]);
    }

    let cmd_str: &[u8] = if argc >= 3 && !argv.is_null() && cstr_to_slice(*argv.add(1)) == b"-c" {
        cstr_to_slice(*argv.add(2))
    } else {
        b"uname -a | wc -c"
    };

    let trimmed = trim_ascii(cmd_str);
    if trimmed == b"posix-suite" {
        return run_m13_posix_and_fork_suite(prompt_prefix);
    }
    if trimmed == b"async-exec-suite" {
        return run_m15_async_exec_suite(prompt_prefix);
    }
    if trimmed == b"m18-tty-heap-suite" {
        return run_m18_tty_heap_suite(prompt_prefix);
    }

    // Preserve exact M9 legacy output format for `uname -a | wc -c` and `uname | wc -c`!
    if trimmed == b"uname -a | wc -c" || trimmed == b"uname | wc -c" {
        let pipe_pos = cmd_str.iter().position(|&b| b == b'|').unwrap();
        let left_cmd = trim_ascii(&cmd_str[..pipe_pos]);
        let want_all = left_cmd == b"uname -a";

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

        return 0;
    }

    // General-purpose POSIX shell execution (`-c "..."`)!
    run_general_shell_script(cmd_str)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(125)
    }
}
