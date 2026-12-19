//! Multi-statement shell script driver and interactive COM1 serial REPL for `/bin/rxsh`.

use super::*;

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

pub(crate) unsafe fn run_general_shell_script(script: &[u8]) -> i32 {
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

pub(crate) unsafe fn run_interactive_repl() -> i32 {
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
