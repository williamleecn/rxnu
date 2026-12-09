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

mod parser;
use parser::*;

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


mod suites;
use suites::*;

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
