#![no_std]
#![no_main]

//! `/bin/corebox` (v2.5.0) — Pure-Rust Multi-Call Darwin `x86_64` PIE `Mach-O` Coreutils Suite
//! dynamically linked to `/usr/lib/libSystem.B.dylib`, providing:
//! `ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `head`, `tail`, `wc`, `grep`, `find`,
//! `tar` (IEEE POSIX.1 USTAR 512B create/list/extract), `ps`, `top`, `df`, `free`, `kill`, `echo`.

use core::panic::PanicInfo;
use core::ptr::read_volatile;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _COREBOX_TAG: [u8; 12] = *b"RXNU-COREBOX";

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__COREBOX_TAG: usize = 0;

macro_rules! decl_imp {
    ($name:ident) => {
        #[used]
        #[no_mangle]
        #[link_section = ".data.imp"]
        pub static mut $name: usize = 0;
    };
}

decl_imp!(__imp__exit);
decl_imp!(__imp__read);
decl_imp!(__imp__write);
decl_imp!(__imp__open);
decl_imp!(__imp__close);
decl_imp!(__imp__mkdir);
decl_imp!(__imp__unlink);
decl_imp!(__imp__rename);
decl_imp!(__imp__stat64);
decl_imp!(__imp__getdirentries64);
decl_imp!(__imp__sysctl);
decl_imp!(__imp__kill);
decl_imp!(__imp__nanosleep);
decl_imp!(__imp__malloc);
decl_imp!(__imp__realloc);
decl_imp!(__imp__free);

type FnExit = unsafe extern "sysv64" fn(i32) -> !;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnOpen = unsafe extern "sysv64" fn(*const u8, i32, i32) -> i32;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnMkdir = unsafe extern "sysv64" fn(*const u8, i32) -> i32;
type FnUnlink = unsafe extern "sysv64" fn(*const u8) -> i32;
type FnRename = unsafe extern "sysv64" fn(*const u8, *const u8) -> i32;
type FnStat64 = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
type FnGetdents = unsafe extern "sysv64" fn(i32, *mut u8, usize, *mut u64) -> isize;
type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
type FnKill = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnNanosleep = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
type FnMalloc = unsafe extern "sysv64" fn(usize) -> *mut u8;
type FnRealloc = unsafe extern "sysv64" fn(*mut u8, usize) -> *mut u8;
type FnFree = unsafe extern "sysv64" fn(*mut u8);

const O_RDONLY: i32 = 0x0000;
const O_RDWR: i32 = 0x0002;
const O_CREAT: i32 = 0x0200;
const O_TRUNC: i32 = 0x0400;

struct DynBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl DynBuf {
    unsafe fn new(init_cap: usize) -> Self {
        let fn_malloc: FnMalloc = core::mem::transmute(read_volatile(&raw const __imp__malloc));
        let cap = init_cap.max(256);
        let ptr = fn_malloc(cap);
        Self { ptr, len: 0, cap }
    }

    unsafe fn push_slice(&mut self, src: &[u8]) -> bool {
        if self.ptr.is_null() {
            return false;
        }
        if self.len + src.len() > self.cap {
            let fn_realloc: FnRealloc =
                core::mem::transmute(read_volatile(&raw const __imp__realloc));
            let new_cap = (self.cap * 2).max(self.len + src.len() + 256);
            let np = fn_realloc(self.ptr, new_cap);
            if np.is_null() {
                return false;
            }
            self.ptr = np;
            self.cap = new_cap;
        }
        for (i, &b) in src.iter().enumerate() {
            *self.ptr.add(self.len + i) = b;
        }
        self.len += src.len();
        true
    }

    unsafe fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(self.ptr, self.len)
        }
    }
}

impl Drop for DynBuf {
    fn drop(&mut self) {
        unsafe {
            if !self.ptr.is_null() {
                let fn_free: FnFree = core::mem::transmute(read_volatile(&raw const __imp__free));
                fn_free(self.ptr);
                self.ptr = core::ptr::null_mut();
            }
        }
    }
}

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while n < 1024 && *p.add(n) != 0 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

fn make_cpath(src: &[u8], out: &mut [u8; 512]) -> *const u8 {
    let n = src.len().min(511);
    out[..n].copy_from_slice(&src[..n]);
    out[n] = 0;
    out.as_ptr()
}

unsafe fn write_all(fd: i32, data: &[u8]) {
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let mut off = 0usize;
    while off < data.len() {
        let n = fn_write(fd, data.as_ptr().add(off), data.len() - off);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
}

unsafe fn write_u64_dec(fd: i32, mut val: u64) {
    if val == 0 {
        write_all(fd, b"0");
        return;
    }
    let mut rev = [0u8; 24];
    let mut n = 0usize;
    while val > 0 {
        rev[n] = b'0' + ((val % 10) as u8);
        val /= 10;
        n += 1;
    }
    let mut out = [0u8; 24];
    for i in 0..n {
        out[i] = rev[n - 1 - i];
    }
    write_all(fd, &out[..n]);
}

fn parse_u64_dec(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
    }
    v
}

unsafe fn read_entire_fd(fd: i32) -> DynBuf {
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_sleep: FnNanosleep = core::mem::transmute(read_volatile(&raw const __imp__nanosleep));
    let mut out = DynBuf::new(1024);
    let mut chunk = [0u8; 1024];
    let mut retries = 0u32;
    loop {
        let n = fn_read(fd, chunk.as_mut_ptr(), chunk.len());
        if n > 0 {
            let _ = out.push_slice(&chunk[..n as usize]);
            retries = 0;
        } else if n == 0 {
            break;
        } else if n == -35 && retries < 20_000 {
            // EAGAIN on pipe while upstream process is producing data!
            let mut ts = [0u8; 16];
            ts[8..16].copy_from_slice(&50_000i64.to_le_bytes());
            let _ = fn_sleep(ts.as_ptr(), core::ptr::null_mut());
            retries += 1;
        } else {
            break;
        }
    }
    out
}

unsafe fn read_file_or_stdin(path_opt: Option<&[u8]>) -> Option<DynBuf> {
    let Some(path) = path_opt else {
        return Some(read_entire_fd(0));
    };
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let mut cbuf = [0u8; 512];
    let fd = fn_open(make_cpath(path, &mut cbuf), O_RDONLY, 0);
    if fd < 0 {
        return None;
    }
    let data = read_entire_fd(fd);
    let _ = fn_close(fd);
    Some(data)
}

fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
}

unsafe fn cmd_ls(args: &[&[u8]]) -> i32 {
    let dir = args.first().copied().unwrap_or(b".");
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_getdents: FnGetdents =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let mut cbuf = [0u8; 512];
    let fd = fn_open(make_cpath(dir, &mut cbuf), O_RDONLY, 0);
    if fd < 0 {
        return 1;
    }
    let mut dbuf = [0u8; 2048];
    let mut basep = 0u64;
    let n = fn_getdents(fd, dbuf.as_mut_ptr(), dbuf.len(), &mut basep);
    let _ = fn_close(fd);
    if n > 0 {
        let mut off = 0usize;
        while off + 21 <= (n as usize) {
            let reclen = u16::from_le_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
            let namlen = u16::from_le_bytes([dbuf[off + 18], dbuf[off + 19]]) as usize;
            if reclen < 24 || off + 21 + namlen > (n as usize) {
                break;
            }
            write_all(1, &dbuf[off + 21..off + 21 + namlen]);
            write_all(1, b"\n");
            off += reclen;
        }
    }
    0
}

unsafe fn cmd_find_walk(dir: &[u8], pattern: Option<&[u8]>) {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_getdents: FnGetdents =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let fn_stat64: FnStat64 = core::mem::transmute(read_volatile(&raw const __imp__stat64));

    let mut cbuf = [0u8; 512];
    let fd = fn_open(make_cpath(dir, &mut cbuf), O_RDONLY, 0);
    if fd < 0 {
        return;
    }
    let mut dbuf = [0u8; 2048];
    let mut basep = 0u64;
    let n = fn_getdents(fd, dbuf.as_mut_ptr(), dbuf.len(), &mut basep);
    let _ = fn_close(fd);
    if n <= 0 {
        return;
    }
    let mut off = 0usize;
    while off + 21 <= (n as usize) {
        let reclen = u16::from_le_bytes([dbuf[off + 16], dbuf[off + 17]]) as usize;
        let namlen = u16::from_le_bytes([dbuf[off + 18], dbuf[off + 19]]) as usize;
        if reclen < 24 || off + 21 + namlen > (n as usize) {
            break;
        }
        let name = &dbuf[off + 21..off + 21 + namlen];
        let mut full = [0u8; 512];
        let mut flen = 0usize;
        let dcopy = dir.len().min(480);
        full[..dcopy].copy_from_slice(&dir[..dcopy]);
        flen += dcopy;
        if flen == 0 || full[flen - 1] != b'/' {
            full[flen] = b'/';
            flen += 1;
        }
        let ncopy = name.len().min(510 - flen);
        full[flen..flen + ncopy].copy_from_slice(&name[..ncopy]);
        flen += ncopy;
        full[flen] = 0;

        let matched = match pattern {
            Some(pat) => contains_subslice(name, pat),
            None => true,
        };
        if matched {
            write_all(1, &full[..flen]);
            write_all(1, b"\n");
        }

        let mut st = [0u8; 144];
        if fn_stat64(full.as_ptr(), st.as_mut_ptr()) == 0 {
            let mode = u16::from_le_bytes([st[4], st[5]]);
            if (mode & 0o170000) == 0o040000 {
                cmd_find_walk(&full[..flen], pattern);
            }
        }
        off += reclen;
    }
}

fn write_octal(field: &mut [u8], mut val: u64) {
    let width = field.len();
    field[width - 1] = 0;
    for i in (0..width - 1).rev() {
        field[i] = b'0' + ((val & 7) as u8);
        val >>= 3;
    }
}

fn parse_octal(field: &[u8]) -> usize {
    let mut val = 0usize;
    for &b in field {
        if (b'0'..=b'7').contains(&b) {
            val = (val << 3) | ((b - b'0') as usize);
        } else if b == 0 {
            break;
        }
    }
    val
}

unsafe fn ensure_parent_dirs(path: &[u8]) {
    let fn_mkdir: FnMkdir = core::mem::transmute(read_volatile(&raw const __imp__mkdir));
    let mut tmp = [0u8; 512];
    for i in 1..path.len().min(510) {
        if path[i] == b'/' {
            tmp[..i].copy_from_slice(&path[..i]);
            tmp[i] = 0;
            let _ = fn_mkdir(tmp.as_ptr(), 0o755);
        }
    }
}

unsafe fn cmd_tar(args: &[&[u8]]) -> i32 {
    if args.len() < 2 {
        return 1;
    }
    let mode = args[0];
    let archive_path = args[1];
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));

    if mode == b"-cf" {
        let mut out_tar = DynBuf::new(4096);
        for &member in &args[2..] {
            let Some(data) = read_file_or_stdin(Some(member)) else {
                return 2;
            };
            let bytes = data.as_slice();
            let mut hdr = [0u8; 512];
            let rel = if member.first() == Some(&b'/') {
                &member[1..]
            } else {
                member
            };
            let nlen = rel.len().min(99);
            hdr[..nlen].copy_from_slice(&rel[..nlen]);
            write_octal(&mut hdr[100..108], 0o644);
            write_octal(&mut hdr[108..116], 0);
            write_octal(&mut hdr[116..124], 0);
            write_octal(&mut hdr[124..136], bytes.len() as u64);
            write_octal(&mut hdr[136..148], 1_796_560_000);
            hdr[148..156].fill(b' ');
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let csum: u64 = hdr.iter().map(|&b| b as u64).sum();
            write_octal(&mut hdr[148..155], csum);
            hdr[155] = b' ';

            let _ = out_tar.push_slice(&hdr);
            let _ = out_tar.push_slice(bytes);
            let pad = (512 - (bytes.len() % 512)) % 512;
            if pad > 0 {
                let zeros = [0u8; 512];
                let _ = out_tar.push_slice(&zeros[..pad]);
            }
        }
        let eof_blocks = [0u8; 1024];
        let _ = out_tar.push_slice(&eof_blocks);

        let mut cbuf = [0u8; 512];
        let fd = fn_open(
            make_cpath(archive_path, &mut cbuf),
            O_CREAT | O_RDWR | O_TRUNC,
            0o644,
        );
        if fd < 0 {
            return 3;
        }
        write_all(fd, out_tar.as_slice());
        let _ = fn_close(fd);
        0
    } else if mode == b"-xf" || mode == b"-tf" {
        let mut dest_dir: &[u8] = b".";
        if args.len() >= 4 && args[2] == b"-C" {
            dest_dir = args[3];
        }
        let Some(tar_buf) = read_file_or_stdin(Some(archive_path)) else {
            return 2;
        };
        let raw = tar_buf.as_slice();
        let mut pos = 0usize;
        while pos + 512 <= raw.len() {
            let hdr = &raw[pos..pos + 512];
            if hdr[0] == 0 {
                break;
            }
            let mut nlen = 0usize;
            while nlen < 100 && hdr[nlen] != 0 {
                nlen += 1;
            }
            let name = &hdr[..nlen];
            let sz = parse_octal(&hdr[124..136]);
            pos += 512;
            if pos + sz > raw.len() {
                break;
            }
            if mode == b"-tf" {
                write_all(1, name);
                write_all(1, b"\n");
            } else {
                let mut full = [0u8; 512];
                let mut flen = 0usize;
                let dlen = dest_dir.len().min(240);
                full[..dlen].copy_from_slice(&dest_dir[..dlen]);
                flen += dlen;
                if flen == 0 || full[flen - 1] != b'/' {
                    full[flen] = b'/';
                    flen += 1;
                }
                let mlen = name.len().min(510 - flen);
                full[flen..flen + mlen].copy_from_slice(&name[..mlen]);
                flen += mlen;
                ensure_parent_dirs(&full[..flen]);
                let mut cbuf = [0u8; 512];
                let fd = fn_open(
                    make_cpath(&full[..flen], &mut cbuf),
                    O_CREAT | O_RDWR | O_TRUNC,
                    0o644,
                );
                if fd >= 0 {
                    write_all(fd, &raw[pos..pos + sz]);
                    let _ = fn_close(fd);
                }
            }
            pos += (sz + 511) & !511usize;
        }
        0
    } else {
        1
    }
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    if read_volatile(&raw const __rebase__COREBOX_TAG) < 0x1_0001_0000 {
        return 120;
    }
    if argc == 0 || argv.is_null() {
        return 1;
    }

    let mut all_args = [&[][..]; 24];
    let cap_argc = argc.min(24);
    for i in 0..cap_argc {
        all_args[i] = cstr_slice(*argv.add(i));
    }

    let prog = basename(all_args[0]);
    let (applet, sub_args): (&[u8], &[&[u8]]) =
        if (prog == b"corebox" || prog == b"bin-corebox") && cap_argc >= 2 {
            (all_args[1], &all_args[2..cap_argc])
        } else {
            (prog, &all_args[1..cap_argc])
        };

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
            if fn_rename(make_cpath(sub_args[0], &mut c1), make_cpath(sub_args[1], &mut c2)) == 0 {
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

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(124)
    }
}
