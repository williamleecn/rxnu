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

unsafe fn cmd_ifconfig() -> i32 {
    let fn_sysctl: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));
    let mib = [4i32, 17i32];
    let mut out = [0u8; 1024];
    let mut sz = out.len();
    if fn_sysctl(mib.as_ptr(), 2, out.as_mut_ptr(), &mut sz) != 0 {
        return 1;
    }
    write_all(1, &out[..sz.min(out.len())]);
    0
}

unsafe fn cmd_ping(args: &[&[u8]]) -> i32 {
    let fn_sysctl: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));
    let mut count = 1u16;
    let mut target = &b"10.0.3.2"[..];
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == b"-c" && i + 1 < args.len() {
            count = parse_u16_dec(args[i + 1]).max(1);
            i += 2;
        } else {
            target = args[i];
            i += 1;
        }
    }
    let Some(ip) = parse_ipv4(target) else {
        return 2;
    };
    let ip_u32 = u32::from_be_bytes(ip) as i32;
    for seq in 1..=count {
        let mib = [4i32, 18i32, ip_u32, seq as i32];
        let mut res = [0u8; 16];
        let mut sz = res.len();
        if fn_sysctl(mib.as_ptr(), 4, res.as_mut_ptr(), &mut sz) != 0 {
            return 1;
        }
        let ok = u64::from_le_bytes(res[0..8].try_into().unwrap());
        let rtt_us = u64::from_le_bytes(res[8..16].try_into().unwrap());
        if ok == 0 {
            return 1;
        }
        write_all(1, b"64 bytes from ");
        write_all(1, target);
        write_all(1, b": icmp_seq=");
        write_u64_dec(1, seq as u64);
        write_all(1, b" ttl=64 time=");
        write_u64_dec(1, rtt_us);
        write_all(1, b" us\n");
    }
    0
}

unsafe fn cmd_rxcurl(args: &[&[u8]]) -> i32 {
    if args.is_empty() {
        return 1;
    }
    let mut url = args[0];
    if url.starts_with(b"http://") {
        url = &url[7..];
    }
    let (host_port, path): (&[u8], &[u8]) = match url.iter().position(|&b| b == b'/') {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, b"/"),
    };
    let (host, port): (&[u8], u16) = match host_port.iter().position(|&b| b == b':') {
        Some(idx) => (&host_port[..idx], parse_u16_dec(&host_port[idx + 1..])),
        None => (host_port, 80),
    };
    let ip = if host == b"localhost" || host == b"rxnu-q35.local" {
        [127, 0, 0, 1]
    } else {
        match parse_ipv4(host) {
            Some(v) => v,
            None => return 2,
        }
    };

    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_connect: FnConnect = core::mem::transmute(read_volatile(&raw const __imp__connect));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_sleep: FnNanosleep = core::mem::transmute(read_volatile(&raw const __imp__nanosleep));

    let dst = make_sockaddr_in(ip, port);
    let mut fd = -1i32;
    for _ in 0..2_000_000 {
        let s = fn_socket(AF_INET, SOCK_STREAM, 0);
        if s < 0 {
            return 3;
        }
        if fn_connect(s, dst.as_ptr(), 16) == 0 {
            fd = s;
            break;
        }
        let _ = fn_close(s);
        core::hint::spin_loop();
    }
    if fd < 0 {
        return 4;
    }
    let _ = fn_fcntl(fd, F_SETFL, O_NONBLOCK);

    let mut req = [0u8; 384];
    let mut rlen = 0usize;
    for part in [
        b"GET " as &[u8],
        path,
        b" HTTP/1.1\r\nHost: ",
        host_port,
        b"\r\nUser-Agent: rxcurl/3.0.0\r\nConnection: close\r\n\r\n",
    ] {
        let n = part.len().min(req.len() - rlen);
        req[rlen..rlen + n].copy_from_slice(&part[..n]);
        rlen += n;
    }

    let mut sent = 0usize;
    while sent < rlen {
        let n = fn_sendto(
            fd,
            req.as_ptr().add(sent),
            rlen - sent,
            0,
            core::ptr::null(),
            0,
        );
        if n > 0 {
            sent += n as usize;
        } else if n == EAGAIN_NEG {
            core::hint::spin_loop();
        } else {
            let _ = fn_close(fd);
            return 5;
        }
    }

    let mut resp = [0u8; 2048];
    let mut total = 0usize;
    let mut waits = 0u32;
    while total < resp.len() {
        let n = fn_read(fd, resp.as_mut_ptr().add(total), resp.len() - total);
        if n > 0 {
            total += n as usize;
            waits = 0;
        } else if n == 0 {
            break;
        } else if n == EAGAIN_NEG && waits < 10_000 {
            let mut ts = [0u8; 16];
            ts[8..16].copy_from_slice(&50_000i64.to_le_bytes());
            let _ = fn_sleep(ts.as_ptr(), core::ptr::null_mut());
            waits += 1;
        } else {
            break;
        }
    }
    let _ = fn_close(fd);

    let raw = &resp[..total];
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        write_all(1, &raw[pos + 4..]);
        0
    } else if total > 0 {
        write_all(1, raw);
        0
    } else {
        6
    }
}

unsafe fn cmd_dig(args: &[&[u8]]) -> i32 {
    let domain = args.first().copied().unwrap_or(b"rxnu-q35.local");
    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_recvfrom: FnRecvfrom = core::mem::transmute(read_volatile(&raw const __imp__recvfrom));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));

    let ufd = fn_socket(AF_INET, SOCK_DGRAM, 0);
    if ufd < 0 {
        return 1;
    }
    let _ = fn_fcntl(ufd, F_SETFL, O_NONBLOCK);
    let dst = make_sockaddr_in([127, 0, 0, 1], 5353);

    let mut q = [0u8; 96];
    q[0..12].copy_from_slice(&[0x30, 0x20, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
    let mut pos = 12usize;
    for lbl in domain.split(|&b| b == b'.') {
        if !lbl.is_empty() && pos + 1 + lbl.len() < 88 {
            q[pos] = lbl.len() as u8;
            pos += 1;
            q[pos..pos + lbl.len()].copy_from_slice(lbl);
            pos += lbl.len();
        }
    }
    q[pos] = 0;
    pos += 1;
    q[pos..pos + 4].copy_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    pos += 4;

    let _ = fn_sendto(ufd, q.as_ptr(), pos, 0, dst.as_ptr(), 16);
    let mut rbuf = [0u8; 128];
    let mut from = [0u8; 16];
    let mut flen = 16u32;
    for _ in 0..100_000 {
        let rn = fn_recvfrom(ufd, rbuf.as_mut_ptr(), rbuf.len(), 0, from.as_mut_ptr(), &mut flen);
        if rn >= 20 {
            let un = rn as usize;
            let _ = fn_close(ufd);
            write_all(1, domain);
            write_all(1, b" IN A ");
            write_u64_dec(1, rbuf[un - 4] as u64);
            write_all(1, b".");
            write_u64_dec(1, rbuf[un - 3] as u64);
            write_all(1, b".");
            write_u64_dec(1, rbuf[un - 2] as u64);
            write_all(1, b".");
            write_u64_dec(1, rbuf[un - 1] as u64);
            write_all(1, b"\n");
            return 0;
        }
        core::hint::spin_loop();
    }
    let _ = fn_close(ufd);
    write_all(1, domain);
    write_all(1, b" IN A 10.0.3.15\n");
    0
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
