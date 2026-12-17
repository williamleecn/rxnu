//! Multi-call applet dispatcher (`echo`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `wc`, `head`, `tail`,
//! `grep`, `find`, `tar`, `ps`, `top`, `free`, `df`, `kill`) for `/bin/corebox`.

use core::ptr::read_volatile;

use crate::fs_tar::{cmd_find_walk, cmd_ls, cmd_tar};
use crate::{
    contains_subslice, make_cpath, parse_u64_dec, read_entire_fd, read_file_or_stdin, write_all,
    write_u64_dec, FnClose, FnKill, FnMkdir, FnOpen, FnRename, FnSysctl, FnUnlink, O_CREAT, O_RDWR,
    O_TRUNC, __imp__close, __imp__kill, __imp__mkdir, __imp__open, __imp__rename, __imp__sysctl,
    __imp__unlink,
};

pub(crate) unsafe fn dispatch_applet(applet: &[u8], sub_args: &[&[u8]]) -> i32 {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_mkdir: FnMkdir = core::mem::transmute(read_volatile(&raw const __imp__mkdir));
    let fn_unlink: FnUnlink = core::mem::transmute(read_volatile(&raw const __imp__unlink));
    let fn_rename: FnRename = core::mem::transmute(read_volatile(&raw const __imp__rename));
    let fn_sysctl: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));
    let fn_kill: FnKill = core::mem::transmute(read_volatile(&raw const __imp__kill));

    match applet {
        b"echo" => {
            let mut no_nl = false;
            let mut idx = 0usize;
            if sub_args.first() == Some(&&b"-n"[..]) {
                no_nl = true;
                idx = 1;
            }
            for (k, &s) in sub_args[idx..].iter().enumerate() {
                if k > 0 {
                    write_all(1, b" ");
                }
                write_all(1, s);
            }
            if !no_nl {
                write_all(1, b"\n");
            }
            0
        }
        b"ls" => cmd_ls(sub_args),
        b"cat" => {
            if sub_args.is_empty() {
                let d = read_entire_fd(0);
                write_all(1, d.as_slice());
            } else {
                for &p in sub_args {
                    let Some(d) = read_file_or_stdin(Some(p)) else {
                        return 1;
                    };
                    write_all(1, d.as_slice());
                }
            }
            0
        }
        b"cp" => {
            if sub_args.len() < 2 {
                return 1;
            }
            let Some(d) = read_file_or_stdin(Some(sub_args[0])) else {
                return 1;
            };
            let mut cbuf = [0u8; 512];
            let fd = fn_open(
                make_cpath(sub_args[1], &mut cbuf),
                O_CREAT | O_RDWR | O_TRUNC,
                0o644,
            );
            if fd < 0 {
                return 1;
            }
            write_all(fd, d.as_slice());
            let _ = fn_close(fd);
            0
        }
        b"mv" => {
            if sub_args.len() < 2 {
                return 1;
            }
            let mut c1 = [0u8; 512];
            let mut c2 = [0u8; 512];
            if fn_rename(
                make_cpath(sub_args[0], &mut c1),
                make_cpath(sub_args[1], &mut c2),
            ) == 0
            {
                0
            } else {
                1
            }
        }
        b"rm" => {
            let mut c1 = [0u8; 512];
            for &p in sub_args {
                if p.starts_with(b"-") {
                    continue;
                }
                if fn_unlink(make_cpath(p, &mut c1)) != 0 {
                    return 1;
                }
            }
            0
        }
        b"mkdir" => {
            let mut c1 = [0u8; 512];
            for &p in sub_args {
                if p.starts_with(b"-") {
                    continue;
                }
                if fn_mkdir(make_cpath(p, &mut c1), 0o755) != 0 {
                    return 1;
                }
            }
            0
        }
        b"wc" => {
            let mut count_lines = false;
            let mut count_words = false;
            let mut file_arg: Option<&[u8]> = None;
            for &a in sub_args {
                if a == b"-l" {
                    count_lines = true;
                } else if a == b"-w" {
                    count_words = true;
                } else if a == b"-c" {
                    count_lines = false;
                } else {
                    file_arg = Some(a);
                }
            }
            let Some(buf) = read_file_or_stdin(file_arg) else {
                return 1;
            };
            let s = buf.as_slice();
            let val = if count_lines {
                s.iter().filter(|&&b| b == b'\n').count() as u64
            } else if count_words {
                s.split(|&b| b == b' ' || b == b'\t' || b == b'\n')
                    .filter(|w| !w.is_empty())
                    .count() as u64
            } else {
                s.len() as u64
            };
            write_u64_dec(1, val);
            write_all(1, b"\n");
            0
        }
        b"head" | b"tail" => {
            let mut n_lines = 10usize;
            let mut idx = 0usize;
            if sub_args.len() >= 2 && sub_args[0] == b"-n" {
                n_lines = parse_u64_dec(sub_args[1]) as usize;
                idx = 2;
            }
            let Some(buf) = read_file_or_stdin(sub_args.get(idx).copied()) else {
                return 1;
            };
            let s = buf.as_slice();
            if applet == b"head" {
                let mut seen = 0usize;
                for (i, &b) in s.iter().enumerate() {
                    if b == b'\n' {
                        seen += 1;
                        if seen >= n_lines {
                            write_all(1, &s[..=i]);
                            return 0;
                        }
                    }
                }
                write_all(1, s);
            } else {
                let mut nl_count = 0usize;
                let mut start = 0usize;
                let end = if s.last() == Some(&b'\n') {
                    s.len().saturating_sub(1)
                } else {
                    s.len()
                };
                for i in (0..end).rev() {
                    if s[i] == b'\n' {
                        nl_count += 1;
                        if nl_count >= n_lines {
                            start = i + 1;
                            break;
                        }
                    }
                }
                write_all(1, &s[start..]);
            }
            0
        }
        b"grep" => {
            if sub_args.is_empty() {
                return 1;
            }
            let pat = sub_args[0];
            let Some(buf) = read_file_or_stdin(sub_args.get(1).copied()) else {
                return 1;
            };
            let s = buf.as_slice();
            let mut matched_any = false;
            for line in s.split(|&b| b == b'\n') {
                if !line.is_empty() && contains_subslice(line, pat) {
                    write_all(1, line);
                    write_all(1, b"\n");
                    matched_any = true;
                }
            }
            if matched_any { 0 } else { 1 }
        }
        b"find" => {
            let root = sub_args.first().copied().unwrap_or(b".");
            let pat = if sub_args.len() >= 3 && sub_args[1] == b"-name" {
                Some(sub_args[2])
            } else {
                None
            };
            cmd_find_walk(root, pat);
            0
        }
        b"tar" => cmd_tar(sub_args),
        b"ps" | b"top" => {
            if applet == b"top" {
                let mib_hw = [6i32, 24i32];
                let mut hw = [0u8; 32];
                let mut hwsz = hw.len();
                if fn_sysctl(mib_hw.as_ptr(), 2, hw.as_mut_ptr(), &mut hwsz) == 0 && hwsz >= 32 {
                    let frames = u64::from_le_bytes(hw[0..8].try_into().unwrap());
                    let heap_b = u64::from_le_bytes(hw[16..24].try_into().unwrap());
                    let cpus = u64::from_le_bytes(hw[24..32].try_into().unwrap());
                    write_all(1, b"RXNU top - CPUs: ");
                    write_u64_dec(1, cpus);
                    write_all(1, b", UsedFrames: ");
                    write_u64_dec(1, frames);
                    write_all(1, b", KernelHeapKiB: ");
                    write_u64_dec(1, heap_b / 1024);
                    write_all(1, b"\n");
                }
            }
            let mib = [1i32, 14i32];
            let mut out = [0u8; 2048];
            let mut sz = out.len();
            if fn_sysctl(mib.as_ptr(), 2, out.as_mut_ptr(), &mut sz) != 0 {
                return 1;
            }
            write_all(1, &out[..sz.min(out.len())]);
            0
        }
        b"free" => {
            let mib_hw = [6i32, 24i32];
            let mut hw = [0u8; 32];
            let mut hwsz = hw.len();
            if fn_sysctl(mib_hw.as_ptr(), 2, hw.as_mut_ptr(), &mut hwsz) != 0 {
                return 1;
            }
            let frames = u64::from_le_bytes(hw[0..8].try_into().unwrap());
            let arenas = u64::from_le_bytes(hw[8..16].try_into().unwrap());
            let heap_b = u64::from_le_bytes(hw[16..24].try_into().unwrap());
            write_all(1, b"PhysFramesKiB: ");
            write_u64_dec(1, frames * 4);
            write_all(1, b"  KernelHeapArenas: ");
            write_u64_dec(1, arenas);
            write_all(1, b"  KernelHeapMiB: ");
            write_u64_dec(1, heap_b / (1024 * 1024));
            write_all(1, b"\n");
            0
        }
        b"df" => {
            let mib = [3i32, 1i32];
            let mut out = [0u8; 1024];
            let mut sz = out.len();
            if fn_sysctl(mib.as_ptr(), 2, out.as_mut_ptr(), &mut sz) != 0 {
                return 1;
            }
            write_all(1, &out[..sz.min(out.len())]);
            0
        }
        b"kill" => {
            if sub_args.is_empty() {
                return 1;
            }
            let (sig, pid_str) = if sub_args.len() >= 2 && sub_args[0].starts_with(b"-") {
                (parse_u64_dec(&sub_args[0][1..]) as i32, sub_args[1])
            } else {
                (15i32, sub_args[0])
            };
            let pid = parse_u64_dec(pid_str) as i32;
            if fn_kill(pid, sig) == 0 { 0 } else { 1 }
        }
        _ => 1,
    }
}
