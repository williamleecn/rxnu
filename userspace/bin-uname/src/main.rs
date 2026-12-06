#![no_std]
#![no_main]

//! `/bin/uname` — Pure-Rust Darwin `x86_64` PIE `Mach-O` utility dynamically bound to
//! `/usr/lib/libSystem.B.dylib` via `LC_DYLD_CHAINED_FIXUPS` (`DYLD_CHAINED_PTR_64`).

use core::panic::PanicInfo;
use core::ptr::read_volatile;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _UNAME_ARCH_TAG: [u8; 6] = *b"x86_64";

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__sysctl: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__write: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__exit: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__UNAME_ARCH_TAG: usize = 0;

type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnExit = unsafe extern "sysv64" fn(i32) -> !;

#[inline(always)]
unsafe fn libsys_sysctl(mib0: i32, mib1: i32, out: &mut [u8]) -> usize {
    let f: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));
    let mib = [mib0, mib1];
    let mut sz = out.len();
    let rc = f(mib.as_ptr(), 2, out.as_mut_ptr(), &mut sz);
    if rc != 0 || sz == 0 {
        return 0;
    }
    let n = sz.min(out.len());
    if out[n - 1] == 0 {
        n - 1
    } else {
        n
    }
}

#[inline(always)]
unsafe fn libsys_write(fd: i32, bytes: &[u8]) -> isize {
    let f: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    f(fd, bytes.as_ptr(), bytes.len())
}

unsafe fn cstr_eq(mut p: *const u8, target: &[u8]) -> bool {
    if p.is_null() {
        return false;
    }
    for &b in target {
        if *p != b {
            return false;
        }
        p = p.add(1);
    }
    *p == 0
}

fn append_bytes(dst: &mut [u8], cursor: &mut usize, src: &[u8]) {
    let avail = dst.len().saturating_sub(*cursor);
    let n = src.len().min(avail);
    dst[*cursor..*cursor + n].copy_from_slice(&src[..n]);
    *cursor += n;
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    let mut flag_all = false;
    if argc >= 2 && !argv.is_null() {
        let arg1 = *argv.add(1);
        if cstr_eq(arg1, b"-a") {
            flag_all = true;
        }
    }

    let mut ostype = [0u8; 32];
    let os_len = libsys_sysctl(1, 1, &mut ostype);
    if os_len == 0 {
        return 2;
    }

    if !flag_all {
        let mut line = [0u8; 40];
        let mut cur = 0usize;
        append_bytes(&mut line, &mut cur, &ostype[..os_len]);
        append_bytes(&mut line, &mut cur, b"\n");
        let _ = libsys_write(1, &line[..cur]);
        return 0;
    }

    let mut host = [0u8; 48];
    let host_len = libsys_sysctl(1, 10, &mut host);
    let mut rel = [0u8; 32];
    let rel_len = libsys_sysctl(1, 2, &mut rel);
    let mut ver = [0u8; 96];
    let ver_len = libsys_sysctl(1, 4, &mut ver);

    // Verify PIE `DYLD_CHAINED_PTR_64` Rebase slot points to slid `_UNAME_ARCH_TAG` ("x86_64")!
    let rebased_arch_va = read_volatile(&raw const __rebase__UNAME_ARCH_TAG);
    if rebased_arch_va < 0x0000_0001_0001_0400 {
        return 3;
    }
    let arch_slice = core::slice::from_raw_parts(rebased_arch_va as *const u8, 6);
    if arch_slice != b"x86_64" {
        return 4;
    }

    let mut out = [0u8; 256];
    let mut cur = 0usize;
    append_bytes(&mut out, &mut cur, &ostype[..os_len]);
    append_bytes(&mut out, &mut cur, b" ");
    append_bytes(&mut out, &mut cur, &host[..host_len]);
    append_bytes(&mut out, &mut cur, b" ");
    append_bytes(&mut out, &mut cur, &rel[..rel_len]);
    append_bytes(&mut out, &mut cur, b" ");
    append_bytes(&mut out, &mut cur, &ver[..ver_len]);
    append_bytes(&mut out, &mut cur, b" ");
    append_bytes(&mut out, &mut cur, arch_slice);
    append_bytes(&mut out, &mut cur, b"\n");

    if libsys_write(1, &out[..cur]) < 0 {
        return 5;
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(126)
    }
}
