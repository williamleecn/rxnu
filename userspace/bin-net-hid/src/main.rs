#![no_std]
#![no_main]

//! `/bin/net_hid_diag` — Pure-Rust Darwin `x86_64` PIE `Mach-O` user-space client dynamically
//! bound via `LC_DYLD_CHAINED_FIXUPS` to `/usr/lib/libSystem.B.dylib`, exercising full
//! `AF_INET` TCP 3-way handshake + stream HTTP exchange, `kqueue` `EVFILT_READ`/`EVFILT_WRITE`,
//! and `/dev/hid0` keyboard/mouse event ingestion in isolated `CR3` CPL=3!

use core::panic::PanicInfo;
use core::ptr::read_volatile;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _NET_BANNER: [u8; 105] =
    *b"  [user /bin/net_hid_diag] TCP 127.0.0.1:8080 (HTTP/1.0 200 OK [RXNU-1.0]) + kqueue(R/W=3) + /dev/hid0!\n\0";

#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__socket: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__bind: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__listen: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__connect: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__accept: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__sendto: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__recvfrom: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__open: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__read: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__write: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__close: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__kqueue: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__kevent64: usize = 0;
#[used]
#[no_mangle]
#[link_section = ".data.imp"]
pub static mut __imp__exit: usize = 0;

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__NET_BANNER: usize = 0;

type FnSocket = unsafe extern "sysv64" fn(i32, i32, i32) -> i32;
type FnBind = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
type FnListen = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnConnect = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
type FnAccept = unsafe extern "sysv64" fn(i32, *mut u8, *mut u32) -> i32;
type FnSendto = unsafe extern "sysv64" fn(i32, *const u8, usize, i32, *const u8, u32) -> isize;
type FnRecvfrom = unsafe extern "sysv64" fn(i32, *mut u8, usize, i32, *mut u8, *mut u32) -> isize;
type FnOpen = unsafe extern "sysv64" fn(*const u8, i32, i32) -> i32;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnKqueue = unsafe extern "sysv64" fn() -> i32;
type FnKevent64 = unsafe extern "sysv64" fn(i32, *const u8, i32, *mut u8, i32, u32) -> i32;
type FnExit = unsafe extern "sysv64" fn(i32) -> !;

fn make_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = 2; // AF_INET
    let p = port.to_be_bytes();
    sa[2] = p[0];
    sa[3] = p[1];
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn encode_kevent64(dst: &mut [u8; 48], ident: u64, filter: i16, flags: u16, udata: u64) {
    *dst = [0u8; 48];
    dst[0..8].copy_from_slice(&ident.to_le_bytes());
    dst[8..10].copy_from_slice(&filter.to_le_bytes());
    dst[10..12].copy_from_slice(&flags.to_le_bytes());
    dst[24..32].copy_from_slice(&udata.to_le_bytes());
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    _argc: usize,
    _argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    let f_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let f_bind: FnBind = core::mem::transmute(read_volatile(&raw const __imp__bind));
    let f_listen: FnListen = core::mem::transmute(read_volatile(&raw const __imp__listen));
    let f_connect: FnConnect = core::mem::transmute(read_volatile(&raw const __imp__connect));
    let f_accept: FnAccept = core::mem::transmute(read_volatile(&raw const __imp__accept));
    let f_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let f_recvfrom: FnRecvfrom = core::mem::transmute(read_volatile(&raw const __imp__recvfrom));
    let f_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let f_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let f_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let f_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let f_kqueue: FnKqueue = core::mem::transmute(read_volatile(&raw const __imp__kqueue));
    let f_kevent64: FnKevent64 = core::mem::transmute(read_volatile(&raw const __imp__kevent64));

    let banner_va = read_volatile(&raw const __rebase__NET_BANNER);
    if banner_va < 0x0000_0001_0001_0400 {
        return 1;
    }

    // 1. Bind & listen TCP server on 127.0.0.1:8080 (`AF_INET = 2`, `SOCK_STREAM = 1`)
    let srv_fd = f_socket(2, 1, 0);
    if srv_fd < 0 {
        return 2;
    }
    let srv_sa = make_sockaddr_in([127, 0, 0, 1], 8080);
    if f_bind(srv_fd, srv_sa.as_ptr(), 16) != 0 {
        return 3;
    }
    if f_listen(srv_fd, 8) != 0 {
        return 4;
    }

    // 2. Connect TCP client (`SYN -> SYN|ACK -> ACK` 3-way handshake!) & accept peer socket
    let cli_fd = f_socket(2, 1, 0);
    if cli_fd < 0 {
        return 5;
    }
    if f_connect(cli_fd, srv_sa.as_ptr(), 16) != 0 {
        return 6;
    }
    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc_fd = f_accept(srv_fd, peer_sa.as_mut_ptr(), &mut peer_len);
    if acc_fd < 0 || peer_sa[1] != 2 {
        return 7;
    }

    // 3. Open `/dev/hid0` & send HTTP request on `cli_fd`
    let hid_fd = f_open(b"/dev/hid0\0".as_ptr(), 0, 0);
    if hid_fd < 0 {
        return 8;
    }
    let http_req = b"GET /v1 HTTP/1.0\r\n\r\n";
    if f_sendto(
        cli_fd,
        http_req.as_ptr(),
        http_req.len(),
        0,
        core::ptr::null(),
        0,
    ) != (http_req.len() as isize)
    {
        return 9;
    }

    // 4. Register & poll `EVFILT_WRITE (-2)` on `cli_fd`, `EVFILT_READ (-1)` on `acc_fd` & `hid_fd`!
    let kq_fd = f_kqueue();
    if kq_fd < 0 {
        return 10;
    }
    let mut changes = [[0u8; 48]; 3];
    encode_kevent64(&mut changes[0], cli_fd as u64, -2, 0x0005, 0x101); // EVFILT_WRITE, EV_ADD|EV_ENABLE
    encode_kevent64(&mut changes[1], acc_fd as u64, -1, 0x0005, 0x102); // EVFILT_READ
    encode_kevent64(&mut changes[2], hid_fd as u64, -1, 0x0005, 0x103); // EVFILT_READ
    let mut events_out = [[0u8; 48]; 4];
    let n_ready = f_kevent64(
        kq_fd,
        changes.as_ptr() as *const u8,
        3,
        events_out.as_mut_ptr() as *mut u8,
        4,
        0,
    );
    if n_ready != 3 {
        return 11;
    }

    // 5. Read HTTP request on `acc_fd`, reply HTTP 200 OK, close `acc_fd` (TCP FIN), read reply + EOF on `cli_fd`!
    let mut rbuf = [0u8; 64];
    let rn = f_recvfrom(
        acc_fd,
        rbuf.as_mut_ptr(),
        rbuf.len(),
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    if rn != (http_req.len() as isize) || &rbuf[..http_req.len()] != http_req {
        return 12;
    }
    let http_resp = b"HTTP/1.0 200 OK [RXNU-1.0]";
    if f_sendto(
        acc_fd,
        http_resp.as_ptr(),
        http_resp.len(),
        0,
        core::ptr::null(),
        0,
    ) != (http_resp.len() as isize)
    {
        return 13;
    }
    let _ = f_close(acc_fd);

    let mut cbuf = [0u8; 64];
    let cn = f_recvfrom(
        cli_fd,
        cbuf.as_mut_ptr(),
        cbuf.len(),
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    if cn != (http_resp.len() as isize) || &cbuf[..http_resp.len()] != http_resp {
        return 14;
    }
    let eof_n = f_recvfrom(
        cli_fd,
        cbuf.as_mut_ptr(),
        cbuf.len(),
        0,
        core::ptr::null_mut(),
        core::ptr::null_mut(),
    );
    if eof_n != 0 {
        return 15;
    }

    // 6. Read 3 queued 16-byte HID events (`KEY_R = 19`, `KEY_X = 45`, `REL_X = 0`) from `/dev/hid0`!
    let mut hbuf = [0u8; 64];
    let hn = f_read(hid_fd, hbuf.as_mut_ptr(), 48);
    if hn != 48 {
        return 16;
    }
    let code0 = u16::from_le_bytes([hbuf[10], hbuf[11]]);
    let code1 = u16::from_le_bytes([hbuf[26], hbuf[27]]);
    let type2 = u16::from_le_bytes([hbuf[40], hbuf[41]]);
    if code0 != 19 || code1 != 45 || type2 != 2 {
        return 17;
    }

    let _ = f_close(hid_fd);
    let _ = f_close(cli_fd);
    let _ = f_close(srv_fd);
    let _ = f_close(kq_fd);

    let banner = core::slice::from_raw_parts(banner_va as *const u8, 104);
    if f_write(1, banner.as_ptr(), banner.len()) != 104 {
        return 18;
    }
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(124)
    }
}
