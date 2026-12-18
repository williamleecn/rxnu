//! Shell Pipeline Stage Executor, Built-ins, Script Runner & Interactive COM1 Serial REPL.

use super::*;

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
    let is_net_applet =
        prog == b"ping" || prog == b"ifconfig" || prog == b"dig" || prog == b"rxcurl";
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
    if stage_count == 1
        && !run_in_bg
        && !specs[0].has_in
        && !specs[0].has_out
        && specs[0].argc >= 1
    {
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
                let fn_write: FnWrite =
                    core::mem::transmute(read_volatile(&raw const __imp__write));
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

pub(super) unsafe fn run_general_shell_script(script: &[u8]) -> i32 {
    let mut bg_pids = [0i32; 32];
    let mut bg_count = 0usize;
    let mut last_status = 0i32;
    if let Some(code) =
        execute_script_with_state(script, &mut bg_pids, &mut bg_count, &mut last_status)
    {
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

pub(super) unsafe fn run_interactive_repl() -> i32 {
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
