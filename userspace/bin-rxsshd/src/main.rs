#![no_std]
#![no_main]

//! `/sbin/rxsshd` (v3.0.0 GA) — Pure-Rust Darwin `x86_64` PIE `Mach-O` Authenticated Remote Shell
//! & HTTP/1.1 Telemetry Daemon:
//! - Legacy M14 `RXSSH-2.0` (`:2222` + RFC 1035 UDP DNS `:5353`) preserved 100% intact.
//! - Production `RXSSH-3.0` (`--v3-daemon` / `--v3-client` on `:2223` + HTTP/1.1 `:8088`):
//!   - **RFC 7748 X25519** ephemeral forward-secret ECDH seeded via `_getentropy` (`#500`)
//!   - **RFC 8032 Ed25519** host public-key authentication & transcript signature verification
//!   - **RFC 5869 HKDF-SHA256** directional key derivation (`rxssh3-c2s` / `rxssh3-s2c`)
//!   - **RFC 8439 ChaCha20-Poly1305** AEAD authenticated payload encryption

use core::panic::PanicInfo;
use core::ptr::read_volatile;

mod v2_legacy;
mod v3_aead;

#[used]
#[no_mangle]
#[link_section = ".rodata.keep"]
pub static _RXSSHD_BANNER: [u8; 16] = *b"RXSSH-2.0-RXNU2\n";

macro_rules! decl_imp {
    ($name:ident) => {
        #[used]
        #[no_mangle]
        #[link_section = ".data.imp"]
        pub static mut $name: usize = 0;
    };
}

decl_imp!(__imp__socket);
decl_imp!(__imp__bind);
decl_imp!(__imp__listen);
decl_imp!(__imp__connect);
decl_imp!(__imp__accept);
decl_imp!(__imp__sendto);
decl_imp!(__imp__recvfrom);
decl_imp!(__imp__shutdown);
decl_imp!(__imp__read);
decl_imp!(__imp__write);
decl_imp!(__imp__close);
decl_imp!(__imp__fcntl);
decl_imp!(__imp__poll);
decl_imp!(__imp__sysctl);
decl_imp!(__imp__getentropy);
decl_imp!(__imp__exit);

#[used]
#[no_mangle]
#[link_section = ".data.rebase"]
pub static mut __rebase__RXSSHD_BANNER: usize = 0;

pub(crate) type FnSocket = unsafe extern "sysv64" fn(i32, i32, i32) -> i32;
pub(crate) type FnBind = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
pub(crate) type FnListen = unsafe extern "sysv64" fn(i32, i32) -> i32;
pub(crate) type FnConnect = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
pub(crate) type FnAccept = unsafe extern "sysv64" fn(i32, *mut u8, *mut u32) -> i32;
pub(crate) type FnSendto =
    unsafe extern "sysv64" fn(i32, *const u8, usize, i32, *const u8, u32) -> isize;
pub(crate) type FnRecvfrom =
    unsafe extern "sysv64" fn(i32, *mut u8, usize, i32, *mut u8, *mut u32) -> isize;
pub(crate) type FnShutdown = unsafe extern "sysv64" fn(i32, i32) -> i32;
pub(crate) type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
pub(crate) type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
pub(crate) type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
pub(crate) type FnFcntl = unsafe extern "sysv64" fn(i32, i32, u64) -> i32;
pub(crate) type FnPoll = unsafe extern "sysv64" fn(*mut u8, u32, i32) -> i32;
pub(crate) type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
pub(crate) type FnGetentropy = unsafe extern "sysv64" fn(*mut u8, usize) -> i32;
pub(crate) type FnExit = unsafe extern "sysv64" fn(i32) -> !;

pub(crate) const AF_INET: i32 = 2;
pub(crate) const SOCK_STREAM: i32 = 1;
pub(crate) const SOCK_DGRAM: i32 = 2;
pub(crate) const F_SETFL: i32 = 4;
pub(crate) const O_NONBLOCK: u64 = 0x0004;
pub(crate) const POLLIN: i16 = 0x0001;
pub(crate) const EAGAIN_NEG: isize = -35;
pub(crate) const HOST_SHARED_KEY: u64 = 0x5258_4E55_5353_4832;

/// Deterministic Ed25519 Host Identity Seed for `rxnu-q35.local` (verified by `--v3-client`).
pub(crate) const RXSSH3_HOST_SEED: [u8; 32] = *b"RXNU-v3.0.0-Ed25519-HostKeySeed!";

unsafe fn cstr_slice<'a>(p: *const u8) -> &'a [u8] {
    if p.is_null() {
        return &[];
    }
    let mut n = 0usize;
    while n < 256 && *p.add(n) != 0 {
        n += 1;
    }
    core::slice::from_raw_parts(p, n)
}

pub(crate) fn make_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET as u8;
    let p = port.to_be_bytes();
    sa[2] = p[0];
    sa[3] = p[1];
    sa[4..8].copy_from_slice(&ip);
    sa
}

pub(crate) fn rxssh_mac64(key: u64, data: &[u8]) -> u64 {
    let mut h = key ^ 0x736F_6D65_7073_6575;
    for (idx, &b) in data.iter().enumerate() {
        h ^= (b as u64).wrapping_shl(((idx & 7) * 8) as u32);
        h = h.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 29;
    }
    h ^ (data.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

pub(crate) fn rxssh_crypt(session_key: u64, dir_tag: u64, buf: &mut [u8]) {
    let mut ctr = 0u64;
    for chunk in buf.chunks_mut(8) {
        let mut z = session_key
            .wrapping_add(dir_tag.wrapping_mul(0x517C_C1B7_2722_0A95))
            .wrapping_add(ctr.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        let ks = z.to_le_bytes();
        for (i, b) in chunk.iter_mut().enumerate() {
            *b ^= ks[i];
        }
        ctr += 1;
    }
}

pub(crate) unsafe fn read_exact_nonblock(
    fn_read: FnRead,
    fd: i32,
    dst: &mut [u8],
) -> Result<(), i32> {
    let mut got = 0usize;
    let mut spins = 0usize;
    while got < dst.len() {
        let n = fn_read(fd, dst.as_mut_ptr().add(got), dst.len() - got);
        if n > 0 {
            got += n as usize;
        } else if n == EAGAIN_NEG {
            spins += 1;
            if spins > 8_000_000 {
                return Err(60);
            }
            core::hint::spin_loop();
        } else {
            return Err(61);
        }
    }
    Ok(())
}

pub(crate) unsafe fn write_all_nonblock(
    fn_sendto: FnSendto,
    fd: i32,
    src: &[u8],
) -> Result<(), i32> {
    let mut sent = 0usize;
    let mut spins = 0usize;
    while sent < src.len() {
        let n = fn_sendto(
            fd,
            src.as_ptr().add(sent),
            src.len() - sent,
            0,
            core::ptr::null(),
            0,
        );
        if n > 0 {
            sent += n as usize;
        } else if n == EAGAIN_NEG {
            spins += 1;
            if spins > 8_000_000 {
                return Err(62);
            }
            core::hint::spin_loop();
        } else {
            return Err(63);
        }
    }
    Ok(())
}

pub(crate) unsafe fn query_uname_all(
    fn_sysctl: FnSysctl,
    out: &mut [u8; 160],
) -> Result<usize, i32> {
    let mibs: [[i32; 2]; 5] = [[1, 1], [1, 10], [1, 2], [1, 4], [6, 1]];
    let mut pos = 0usize;
    for (idx, mib) in mibs.iter().enumerate() {
        let mut tmp = [0u8; 96];
        let mut sz = tmp.len();
        if fn_sysctl(mib.as_ptr(), 2, tmp.as_mut_ptr(), &mut sz) != 0 {
            return Err(70);
        }
        let end = tmp.iter().position(|&b| b == 0).unwrap_or(sz);
        out[pos..pos + end].copy_from_slice(&tmp[..end]);
        pos += end;
        out[pos] = if idx + 1 == mibs.len() { b'\n' } else { b' ' };
        pos += 1;
    }
    Ok(pos)
}

#[no_mangle]
pub unsafe extern "sysv64" fn main(
    argc: usize,
    argv: *const *const u8,
    _envp: *const *const u8,
) -> i32 {
    let banner_va = read_volatile(&raw const __rebase__RXSSHD_BANNER);
    if banner_va < 0x0000_0001_0001_0400 {
        return 9;
    }
    let banner = core::slice::from_raw_parts(banner_va as *const u8, 16);
    if argc >= 2 && !argv.is_null() {
        let arg1 = cstr_slice(*argv.add(1));
        if arg1 == b"--v3-daemon" {
            return v3_aead::run_v3_daemon_and_httpd();
        }
        if arg1 == b"--v3-client" {
            return v3_aead::run_v3_client();
        }
        return v2_legacy::run_client_mode(banner);
    }
    v2_legacy::run_daemon_mode(banner)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(126)
    }
}
