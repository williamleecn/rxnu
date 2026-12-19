#![no_std]
#![no_main]

//! `/bin/netbox` (v3.0.0 GA) — Pure-Rust Multi-Call Darwin `x86_64` PIE `Mach-O` Network Suite
//! dynamically linked to `/usr/lib/libSystem.B.dylib`, providing:
//! - `ifconfig`: Live interface configurations & packet counters (`lo0`, `en0` VirtIO-Net, `en1` Intel `e1000e`)
//! - `ping`: Live hardware ICMPv4 Echo Request/Reply over PCIe Intel `e1000e` (`10.0.3.2`)
//! - `rxcurl`: HTTP/1.1 TCP client (`GET http://host:port/path`)
//! - `dig`: RFC 1035 UDP DNS `A` record resolver

use core::panic::PanicInfo;
use core::ptr::read_volatile;

mod p65_ext;
use p65_ext::*;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _NETBOX_TAG: [u8; 11] = *b"RXNU-NETBOX";

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__NETBOX_TAG: usize = 0;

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
decl_imp!(__imp__close);
decl_imp!(__imp__fcntl);
decl_imp!(__imp__sysctl);
decl_imp!(__imp__socket);
decl_imp!(__imp__connect);
decl_imp!(__imp__sendto);
decl_imp!(__imp__recvfrom);
decl_imp!(__imp__nanosleep);

type FnExit = unsafe extern "sysv64" fn(i32) -> !;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnFcntl = unsafe extern "sysv64" fn(i32, i32, u64) -> i32;
type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
type FnSocket = unsafe extern "sysv64" fn(i32, i32, i32) -> i32;
type FnConnect = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
type FnSendto = unsafe extern "sysv64" fn(i32, *const u8, usize, i32, *const u8, u32) -> isize;
type FnRecvfrom = unsafe extern "sysv64" fn(i32, *mut u8, usize, i32, *mut u8, *mut u32) -> isize;
type FnNanosleep = unsafe extern "sysv64" fn(*const u8, *mut u8) -> i32;

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const F_SETFL: i32 = 4;
const O_NONBLOCK: u64 = 0x0004;
const EAGAIN_NEG: isize = -35;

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

fn basename(path: &[u8]) -> &[u8] {
    match path.iter().rposition(|&b| b == b'/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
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

fn parse_u16_dec(s: &[u8]) -> u16 {
    let mut v = 0u16;
    for &b in s {
        if b.is_ascii_digit() {
            v = v.saturating_mul(10).saturating_add((b - b'0') as u16);
        }
    }
    v
}

fn parse_ipv4(s: &[u8]) -> Option<[u8; 4]> {
    let mut octets = [0u8; 4];
    let mut idx = 0usize;
    let mut cur = 0u16;
    let mut has_digit = false;
    for &b in s {
        if b.is_ascii_digit() {
            cur = cur * 10 + ((b - b'0') as u16);
            if cur > 255 {
                return None;
            }
            has_digit = true;
        } else if b == b'.' {
            if !has_digit || idx >= 3 {
                return None;
            }
            octets[idx] = cur as u8;
            idx += 1;
            cur = 0;
            has_digit = false;
        } else {
            return None;
        }
    }
    if !has_digit || idx != 3 {
        return None;
    }
    octets[3] = cur as u8;
    Some(octets)
}

fn make_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET as u8;
    let p = port.to_be_bytes();
    sa[2] = p[0];
    sa[3] = p[1];
    sa[4..8].copy_from_slice(&ip);
    sa
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    if read_volatile(&raw const __rebase__NETBOX_TAG) < 0x1_0001_0000 {
        return 122;
    }
    if argc == 0 || argv.is_null() {
        return 1;
    }
    let mut all_args = [&[][..]; 16];
    let cap = argc.min(16);
    for i in 0..cap {
        all_args[i] = cstr_slice(*argv.add(i));
    }
    let prog = basename(all_args[0]);
    let (applet, sub): (&[u8], &[&[u8]]) =
        if (prog == b"netbox" || prog == b"bin-netbox") && cap >= 2 {
            (all_args[1], &all_args[2..cap])
        } else {
            (prog, &all_args[1..cap])
        };

    match applet {
        b"ifconfig" => cmd_ifconfig(),
        b"ping" => cmd_ping(sub),
        b"rxcurl" => cmd_rxcurl(sub),
        b"dig" => cmd_dig(sub),
        _ => 1,
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(123)
    }
}
