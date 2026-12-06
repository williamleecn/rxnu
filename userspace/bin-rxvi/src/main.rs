#![no_std]
#![no_main]

//! `/bin/rxvi` (v2.5.0) — Pure-Rust Modal Terminal Text Editor (`Normal` / `Insert` / `Ex :wq`)
//! dynamically bound to `/usr/lib/libSystem.B.dylib` (`_malloc`/`_realloc`/`_free`, `_tcgetattr`/`_tcsetattr`,
//! `_isatty`, `_open`/`_read`/`_write`), supporting interactive Raw TTY editing and scripted keystrokes!

use core::panic::PanicInfo;
use core::ptr::read_volatile;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _RXVI_BANNER: [u8; 8] = *b"RXVI-2.5";

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__RXVI_BANNER: usize = 0;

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
decl_imp!(__imp__isatty);
decl_imp!(__imp__tcgetattr);
decl_imp!(__imp__tcsetattr);
decl_imp!(__imp__malloc);
decl_imp!(__imp__realloc);
decl_imp!(__imp__free);

type FnExit = unsafe extern "sysv64" fn(i32) -> !;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnOpen = unsafe extern "sysv64" fn(*const u8, i32, i32) -> i32;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnIsatty = unsafe extern "sysv64" fn(i32) -> i32;
type FnTcgetattr = unsafe extern "sysv64" fn(i32, *mut u8) -> i32;
type FnTcsetattr = unsafe extern "sysv64" fn(i32, i32, *const u8) -> i32;
type FnMalloc = unsafe extern "sysv64" fn(usize) -> *mut u8;
type FnRealloc = unsafe extern "sysv64" fn(*mut u8, usize) -> *mut u8;
type FnFree = unsafe extern "sysv64" fn(*mut u8);

const O_RDONLY: i32 = 0x0000;
const O_RDWR: i32 = 0x0002;
const O_CREAT: i32 = 0x0200;
const O_TRUNC: i32 = 0x0400;

const MAX_LINES: usize = 256;

#[derive(Clone, Copy, PartialEq, Eq)]
enum EditorMode {
    Normal,
    Insert,
    Command,
}

struct LineBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl LineBuf {
    unsafe fn new() -> Self {
        let fn_malloc: FnMalloc = core::mem::transmute(read_volatile(&raw const __imp__malloc));
        let ptr = fn_malloc(64);
        Self { ptr, len: 0, cap: 64 }
    }

    unsafe fn from_bytes(src: &[u8]) -> Self {
        let mut l = Self::new();
        for (i, &b) in src.iter().enumerate() {
            l.insert(i, b);
        }
        l
    }

    unsafe fn ensure_cap(&mut self, needed: usize) {
        if needed <= self.cap {
            return;
        }
        let fn_realloc: FnRealloc = core::mem::transmute(read_volatile(&raw const __imp__realloc));
        let ncap = (self.cap * 2).max(needed + 32);
        let np = fn_realloc(self.ptr, ncap);
        if !np.is_null() {
            self.ptr = np;
            self.cap = ncap;
        }
    }

    unsafe fn insert(&mut self, idx: usize, ch: u8) {
        let pos = idx.min(self.len);
        self.ensure_cap(self.len + 1);
        if self.ptr.is_null() {
            return;
        }
        let mut k = self.len;
        while k > pos {
            *self.ptr.add(k) = *self.ptr.add(k - 1);
            k -= 1;
        }
        *self.ptr.add(pos) = ch;
        self.len += 1;
    }

    unsafe fn remove(&mut self, idx: usize) {
        if idx >= self.len || self.ptr.is_null() {
            return;
        }
        for k in idx..self.len - 1 {
            *self.ptr.add(k) = *self.ptr.add(k + 1);
        }
        self.len -= 1;
    }

    unsafe fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            core::slice::from_raw_parts(self.ptr, self.len)
        }
    }

    unsafe fn free_mem(&mut self) {
        if !self.ptr.is_null() {
            let fn_free: FnFree = core::mem::transmute(read_volatile(&raw const __imp__free));
            fn_free(self.ptr);
            self.ptr = core::ptr::null_mut();
            self.len = 0;
        }
    }
}

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while n < 512 && *p.add(n) != 0 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

unsafe fn save_lines_to_file(cpath: *const u8, lines: &[LineBuf], line_count: usize) -> bool {
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fd = fn_open(cpath, O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        return false;
    }
    for r in 0..line_count {
        let sl = lines[r].as_slice();
        if !sl.is_empty() {
            let _ = fn_write(fd, sl.as_ptr(), sl.len());
        }
        let _ = fn_write(fd, b"\n".as_ptr(), 1);
    }
    let _ = fn_close(fd);
    true
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    if read_volatile(&raw const __rebase__RXVI_BANNER) < 0x1_0001_0000 {
        return 121;
    }
    if argc < 2 || argv.is_null() {
        return 1;
    }

    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_isatty: FnIsatty = core::mem::transmute(read_volatile(&raw const __imp__isatty));
    let fn_tcgetattr: FnTcgetattr = core::mem::transmute(read_volatile(&raw const __imp__tcgetattr));
    let fn_tcsetattr: FnTcsetattr = core::mem::transmute(read_volatile(&raw const __imp__tcsetattr));

    let file_slice = cstr_slice(*argv.add(1));
    let mut cpath = [0u8; 512];
    let flen = file_slice.len().min(511);
    cpath[..flen].copy_from_slice(&file_slice[..flen]);
    cpath[flen] = 0;

    let mut script_override: Option<&[u8]> = None;
    if argc >= 4 && cstr_slice(*argv.add(2)) == b"-e" {
        script_override = Some(cstr_slice(*argv.add(3)));
    }

    let mut lines: [LineBuf; MAX_LINES] = core::mem::zeroed();
    let mut line_count = 0usize;

    let init_fd = fn_open(cpath.as_ptr(), O_RDONLY, 0);
    if init_fd >= 0 {
        let mut fbuf = [0u8; 4096];
        let n = fn_read(init_fd, fbuf.as_mut_ptr(), fbuf.len());
        let _ = fn_close(init_fd);
        if n > 0 {
            let raw = &fbuf[..n as usize];
            let trimmed = if raw.last() == Some(&b'\n') {
                &raw[..raw.len() - 1]
            } else {
                raw
            };
            for ln in trimmed.split(|&b| b == b'\n') {
                if line_count < MAX_LINES {
                    lines[line_count] = LineBuf::from_bytes(ln);
                    line_count += 1;
                }
            }
        }
    }
    if line_count == 0 {
        lines[0] = LineBuf::new();
        line_count = 1;
    }

    let is_tty = script_override.is_none() && fn_isatty(0) == 1;
    let mut orig_tios = [0u8; 72];
    if is_tty && fn_tcgetattr(0, orig_tios.as_mut_ptr()) == 0 {
        let mut raw_tios = orig_tios;
        let mut lflag = u64::from_le_bytes(raw_tios[24..32].try_into().unwrap());
        lflag &= !(0x0008u64 | 0x0100u64); // Clear ECHO | ICANON
        raw_tios[24..32].copy_from_slice(&lflag.to_le_bytes());
        let _ = fn_tcsetattr(0, 0, raw_tios.as_ptr());
    }

    let mut mode = EditorMode::Normal;
    let mut cur_row = 0usize;
    let mut cur_col = 0usize;
    let mut pending_d = false;
    let mut cmd_buf = [0u8; 64];
    let mut cmd_len = 0usize;
    let mut script_pos = 0usize;
    let mut quit_now = false;
    let mut exit_code = 0i32;

    while !quit_now {
        let ch: u8 = if let Some(sc) = script_override {
            if script_pos >= sc.len() {
                break;
            }
            let b = sc[script_pos];
            script_pos += 1;
            b
        } else {
            let mut b = 0u8;
            let n = fn_read(0, &mut b, 1);
            if n <= 0 {
                break;
            }
            b
        };

        match mode {
            EditorMode::Normal => {
                if pending_d {
                    pending_d = false;
                    if ch == b'd' {
                        lines[cur_row].free_mem();
                        if line_count == 1 {
                            lines[0] = LineBuf::new();
                            cur_col = 0;
                        } else {
                            for r in cur_row..line_count - 1 {
                                lines[r] = core::ptr::read(&lines[r + 1]);
                            }
                            line_count -= 1;
                            if cur_row >= line_count {
                                cur_row = line_count - 1;
                            }
                            cur_col = cur_col.min(lines[cur_row].len.saturating_sub(1));
                        }
                    }
                    continue;
                }
                match ch {
                    b'h' => cur_col = cur_col.saturating_sub(1),
                    b'l' => {
                        if cur_col + 1 < lines[cur_row].len {
                            cur_col += 1;
                        }
                    }
                    b'k' => {
                        cur_row = cur_row.saturating_sub(1);
                        cur_col = cur_col.min(lines[cur_row].len.saturating_sub(1));
                    }
                    b'j' => {
                        if cur_row + 1 < line_count {
                            cur_row += 1;
                            cur_col = cur_col.min(lines[cur_row].len.saturating_sub(1));
                        }
                    }
                    b'0' => cur_col = 0,
                    b'$' => cur_col = lines[cur_row].len.saturating_sub(1),
                    b'x' => {
                        lines[cur_row].remove(cur_col);
                        if cur_col >= lines[cur_row].len && cur_col > 0 {
                            cur_col -= 1;
                        }
                    }
                    b'd' => pending_d = true,
                    b'i' => mode = EditorMode::Insert,
                    b'a' => {
                        if cur_col < lines[cur_row].len {
                            cur_col += 1;
                        }
                        mode = EditorMode::Insert;
                    }
                    b'o' => {
                        if line_count < MAX_LINES {
                            for r in (cur_row + 1..line_count).rev() {
                                lines[r + 1] = core::ptr::read(&lines[r]);
                            }
                            cur_row += 1;
                            lines[cur_row] = LineBuf::new();
                            line_count += 1;
                            cur_col = 0;
                            mode = EditorMode::Insert;
                        }
                    }
                    b':' => {
                        cmd_len = 0;
                        mode = EditorMode::Command;
                    }
                    _ => {}
                }
            }
            EditorMode::Insert => match ch {
                0x1B => {
                    cur_col = cur_col.saturating_sub(1);
                    mode = EditorMode::Normal;
                }
                0x08 | 0x7F => {
                    if cur_col > 0 {
                        cur_col -= 1;
                        lines[cur_row].remove(cur_col);
                    }
                }
                b'\r' | b'\n' => {
                    if line_count < MAX_LINES {
                        let tail_slice = &lines[cur_row].as_slice()[cur_col..];
                        let new_ln = LineBuf::from_bytes(tail_slice);
                        lines[cur_row].len = cur_col;
                        for r in (cur_row + 1..line_count).rev() {
                            lines[r + 1] = core::ptr::read(&lines[r]);
                        }
                        cur_row += 1;
                        lines[cur_row] = new_ln;
                        line_count += 1;
                        cur_col = 0;
                    }
                }
                0x20..=0x7E | b'\t' => {
                    lines[cur_row].insert(cur_col, ch);
                    cur_col += 1;
                }
                _ => {}
            },
            EditorMode::Command => match ch {
                0x1B => {
                    mode = EditorMode::Normal;
                }
                b'\r' | b'\n' => {
                    let cmd = &cmd_buf[..cmd_len];
                    if cmd == b"w" {
                        if !save_lines_to_file(cpath.as_ptr(), &lines, line_count) {
                            exit_code = 2;
                        }
                        mode = EditorMode::Normal;
                    } else if cmd == b"wq" || cmd == b"x" {
                        if !save_lines_to_file(cpath.as_ptr(), &lines, line_count) {
                            exit_code = 2;
                        }
                        quit_now = true;
                    } else if cmd == b"q" || cmd == b"q!" {
                        quit_now = true;
                    } else {
                        mode = EditorMode::Normal;
                    }
                }
                0x20..=0x7E => {
                    if cmd_len < cmd_buf.len() {
                        cmd_buf[cmd_len] = ch;
                        cmd_len += 1;
                    }
                }
                _ => {}
            },
        }
    }

    if is_tty {
        let _ = fn_tcsetattr(0, 0, orig_tios.as_ptr());
        let _ = fn_write(1, b"\x1b[0m".as_ptr(), 4);
    }
    for r in 0..line_count {
        lines[r].free_mem();
    }
    exit_code
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(123)
    }
}
