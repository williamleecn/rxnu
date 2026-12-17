#![no_std]
#![no_main]

//! `/bin/corebox` (v2.5.0) — Pure-Rust Multi-Call Darwin `x86_64` PIE `Mach-O` Coreutils Suite
//! dynamically linked to `/usr/lib/libSystem.B.dylib`, providing:
//! `ls`, `cat`, `cp`, `mv`, `rm`, `mkdir`, `head`, `tail`, `wc`, `grep`, `find`,
//! `tar` (IEEE POSIX.1 USTAR 512B create/list/extract), `ps`, `top`, `df`, `free`, `kill`, `echo`.

use core::panic::PanicInfo;
use core::ptr::read_volatile;

mod applets;
mod fs_tar;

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

pub(crate) type FnExit = unsafe extern "sysv64" fn(i32) -> !;
pub(crate) type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
pub(crate) type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
pub(crate) type FnOpen = unsafe extern "sysv64" fn(*const u8, i32, i32) -> i32;
pub(crate) type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
pub(crate) type FnMkdir = unsafe extern "sysv64" fn(*const u8, i32) -> i32;
pub(crate) type FnUnlink = unsafe extern "sysv64" fn(*const u8) -> i32;
pub(crate) type FnRename = unsafe extern "sysv64" fn(*const u8, *const u8) -> i32;
pub(crate) type FnStat64 = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
pub(crate) type FnGetdents = unsafe extern "sysv64" fn(i32, *mut u8, usize, *mut u64) -> isize;
pub(crate) type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
pub(crate) type FnKill = unsafe extern "sysv64" fn(i32, i32) -> i32;
pub(crate) type FnNanosleep = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;
pub(crate) type FnMalloc = unsafe extern "sysv64" fn(usize) -> *mut u8;
pub(crate) type FnRealloc = unsafe extern "sysv64" fn(*mut u8, usize) -> *mut u8;
pub(crate) type FnFree = unsafe extern "sysv64" fn(*mut u8);

pub(crate) const O_RDONLY: i32 = 0x0000;
pub(crate) const O_RDWR: i32 = 0x0002;
pub(crate) const O_CREAT: i32 = 0x0200;
pub(crate) const O_TRUNC: i32 = 0x0400;

pub(crate) struct DynBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl DynBuf {
    pub(crate) unsafe fn new(init_cap: usize) -> Self {
        let fn_malloc: FnMalloc = core::mem::transmute(read_volatile(&raw const __imp__malloc));
        let cap = init_cap.max(256);
        let ptr = fn_malloc(cap);
        Self { ptr, len: 0, cap }
    }

    pub(crate) unsafe fn push_slice(&mut self, src: &[u8]) -> bool {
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

    pub(crate) unsafe fn as_slice(&self) -> &[u8] {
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

pub(crate) fn make_cpath(src: &[u8], out: &mut [u8; 512]) -> *const u8 {
    let n = src.len().min(511);
    out[..n].copy_from_slice(&src[..n]);
    out[n] = 0;
    out.as_ptr()
}

pub(crate) unsafe fn write_all(fd: i32, data: &[u8]) {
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

pub(crate) unsafe fn write_u64_dec(fd: i32, mut val: u64) {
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

pub(crate) fn parse_u64_dec(s: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u64);
        }
    }
    v
}

pub(crate) unsafe fn read_entire_fd(fd: i32) -> DynBuf {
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

pub(crate) unsafe fn read_file_or_stdin(path_opt: Option<&[u8]>) -> Option<DynBuf> {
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

pub(crate) fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len()).any(|w| w == needle)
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

    applets::dispatch_applet(applet, sub_args)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(124)
    }
}
