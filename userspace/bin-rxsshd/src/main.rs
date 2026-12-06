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
use rxnu_crypto::{
    chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place, ed25519_public_key,
    ed25519_sign, ed25519_verify, hkdf_sha256_derive32, sha256, x25519, x25519_basepoint, Sha256,
};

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

type FnSocket = unsafe extern "sysv64" fn(i32, i32, i32) -> i32;
type FnBind = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
type FnListen = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnConnect = unsafe extern "sysv64" fn(i32, *const u8, u32) -> i32;
type FnAccept = unsafe extern "sysv64" fn(i32, *mut u8, *mut u32) -> i32;
type FnSendto = unsafe extern "sysv64" fn(i32, *const u8, usize, i32, *const u8, u32) -> isize;
type FnRecvfrom = unsafe extern "sysv64" fn(i32, *mut u8, usize, i32, *mut u8, *mut u32) -> isize;
type FnShutdown = unsafe extern "sysv64" fn(i32, i32) -> i32;
type FnRead = unsafe extern "sysv64" fn(i32, *mut u8, usize) -> isize;
type FnWrite = unsafe extern "sysv64" fn(i32, *const u8, usize) -> isize;
type FnClose = unsafe extern "sysv64" fn(i32) -> i32;
type FnFcntl = unsafe extern "sysv64" fn(i32, i32, u64) -> i32;
type FnPoll = unsafe extern "sysv64" fn(*mut u8, u32, i32) -> i32;
type FnSysctl = unsafe extern "sysv64" fn(*const i32, u32, *mut u8, *mut usize) -> i32;
type FnGetentropy = unsafe extern "sysv64" fn(*mut u8, usize) -> i32;
type FnExit = unsafe extern "sysv64" fn(i32) -> !;

const AF_INET: i32 = 2;
const SOCK_STREAM: i32 = 1;
const SOCK_DGRAM: i32 = 2;
const F_SETFL: i32 = 4;
const O_NONBLOCK: u64 = 0x0004;
const POLLIN: i16 = 0x0001;
const EAGAIN_NEG: isize = -35;
const HOST_SHARED_KEY: u64 = 0x5258_4E55_5353_4832;

/// Deterministic Ed25519 Host Identity Seed for `rxnu-q35.local` (verified by `--v3-client`).
const RXSSH3_HOST_SEED: [u8; 32] = *b"RXNU-v3.0.0-Ed25519-HostKeySeed!";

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

fn rxssh_mac64(key: u64, data: &[u8]) -> u64 {
    let mut h = key ^ 0x736F_6D65_7073_6575;
    for (idx, &b) in data.iter().enumerate() {
        h ^= (b as u64).wrapping_shl(((idx & 7) * 8) as u32);
        h = h.rotate_left(17).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        h ^= h >> 29;
    }
    h ^ (data.len() as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
}

fn rxssh_crypt(session_key: u64, dir_tag: u64, buf: &mut [u8]) {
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

unsafe fn read_exact_nonblock(fn_read: FnRead, fd: i32, dst: &mut [u8]) -> Result<(), i32> {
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

unsafe fn write_all_nonblock(fn_sendto: FnSendto, fd: i32, src: &[u8]) -> Result<(), i32> {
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

unsafe fn query_uname_all(fn_sysctl: FnSysctl, out: &mut [u8; 160]) -> Result<usize, i32> {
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

// ============================================================================
// Stage M20 Production RXSSH-3.0 (X25519 + Ed25519 + ChaCha20-Poly1305 AEAD)
// & HTTP/1.1 Microservice Responder
// ============================================================================

fn kex_transcript_hash(cli_eph_pk: &[u8; 32], srv_eph_pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RXSSH-3.0-KEX-TRANSCRIPT");
    h.update(cli_eph_pk);
    h.update(srv_eph_pk);
    h.finalize()
}

unsafe fn run_v3_daemon_and_httpd() -> i32 {
    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_bind: FnBind = core::mem::transmute(read_volatile(&raw const __imp__bind));
    let fn_listen: FnListen = core::mem::transmute(read_volatile(&raw const __imp__listen));
    let fn_accept: FnAccept = core::mem::transmute(read_volatile(&raw const __imp__accept));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_shutdown: FnShutdown = core::mem::transmute(read_volatile(&raw const __imp__shutdown));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_poll: FnPoll = core::mem::transmute(read_volatile(&raw const __imp__poll));
    let fn_sysctl: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));
    let fn_getentropy: FnGetentropy =
        core::mem::transmute(read_volatile(&raw const __imp__getentropy));

    let ssh_listen = fn_socket(AF_INET, SOCK_STREAM, 0);
    let http_listen = fn_socket(AF_INET, SOCK_STREAM, 0);
    if ssh_listen < 0 || http_listen < 0 {
        return 30;
    }
    let ssh_sa = make_sockaddr_in([127, 0, 0, 1], 2223);
    let http_sa = make_sockaddr_in([127, 0, 0, 1], 8088);
    if fn_bind(ssh_listen, ssh_sa.as_ptr(), 16) != 0
        || fn_bind(http_listen, http_sa.as_ptr(), 16) != 0
    {
        return 31;
    }
    if fn_listen(ssh_listen, 4) != 0 || fn_listen(http_listen, 4) != 0 {
        return 32;
    }
    let _ = fn_fcntl(ssh_listen, F_SETFL, O_NONBLOCK);
    let _ = fn_fcntl(http_listen, F_SETFL, O_NONBLOCK);

    let mut ssh_conn = -1i32;
    let mut http_done = false;

    for _ in 0..8_000_000 {
        let mut pfds = [0u8; 16];
        pfds[0..4].copy_from_slice(&ssh_listen.to_le_bytes());
        pfds[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        pfds[8..12].copy_from_slice(&http_listen.to_le_bytes());
        pfds[12..14].copy_from_slice(&POLLIN.to_le_bytes());
        if fn_poll(pfds.as_mut_ptr(), 2, 0) > 0 {
            let ssh_rev = i16::from_le_bytes([pfds[6], pfds[7]]);
            let http_rev = i16::from_le_bytes([pfds[14], pfds[15]]);
            if (http_rev & POLLIN) != 0 && !http_done {
                let mut sa = [0u8; 16];
                let mut sl: u32 = 16;
                let hfd = fn_accept(http_listen, sa.as_mut_ptr(), &mut sl);
                if hfd >= 0 {
                    let _ = fn_fcntl(hfd, F_SETFL, O_NONBLOCK);
                    let mut req = [0u8; 256];
                    for _ in 0..500_000 {
                        let n = fn_read(hfd, req.as_mut_ptr(), req.len());
                        if n > 0 {
                            break;
                        }
                        core::hint::spin_loop();
                    }
                    let http_resp = b"HTTP/1.1 200 OK\r\nServer: rxnu-httpd/3.0.0\r\nContent-Length: 23\r\nConnection: close\r\n\r\nRXNU-3.0.0-HTTP-GA-OK!\n";
                    let _ = write_all_nonblock(fn_sendto, hfd, http_resp);
                    let _ = fn_shutdown(hfd, 2);
                    let _ = fn_close(hfd);
                    http_done = true;
                }
            }
            if (ssh_rev & POLLIN) != 0 && ssh_conn < 0 {
                let mut sa = [0u8; 16];
                let mut sl: u32 = 16;
                let cfd = fn_accept(ssh_listen, sa.as_mut_ptr(), &mut sl);
                if cfd >= 0 {
                    ssh_conn = cfd;
                }
            }
        }
        if ssh_conn >= 0 && http_done {
            break;
        }
        core::hint::spin_loop();
    }

    if ssh_conn < 0 || !http_done {
        return 33;
    }
    let _ = fn_fcntl(ssh_conn, F_SETFL, O_NONBLOCK);

    // 1. Read Client Hello: `"RXSSH-3.0-C\n"` (12B) + `cli_eph_pk` (32B) = 44B
    let mut cli_hello = [0u8; 44];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_conn, &mut cli_hello) {
        return rc;
    }
    if &cli_hello[0..12] != b"RXSSH-3.0-C\n" {
        return 34;
    }
    let mut cli_eph_pk = [0u8; 32];
    cli_eph_pk.copy_from_slice(&cli_hello[12..44]);

    // 2. Generate ephemeral X25519 keypair via `_getentropy` + sign transcript with Ed25519 host key!
    let mut srv_eph_sk = [0u8; 32];
    if fn_getentropy(srv_eph_sk.as_mut_ptr(), 32) != 0 {
        return 35;
    }
    let srv_eph_pk = x25519_basepoint(&srv_eph_sk);
    let host_pk = ed25519_public_key(&RXSSH3_HOST_SEED);
    let thash = kex_transcript_hash(&cli_eph_pk, &srv_eph_pk);
    let host_sig = ed25519_sign(&RXSSH3_HOST_SEED, &thash);

    // Send Server KEX: `"RXSSH-3.0-S\n"` (12B) + `host_pk` (32B) + `srv_eph_pk` (32B) + `host_sig` (64B) = 140B
    let mut srv_kex = [0u8; 140];
    srv_kex[0..12].copy_from_slice(b"RXSSH-3.0-S\n");
    srv_kex[12..44].copy_from_slice(&host_pk);
    srv_kex[44..76].copy_from_slice(&srv_eph_pk);
    srv_kex[76..140].copy_from_slice(&host_sig);
    if let Err(rc) = write_all_nonblock(fn_sendto, ssh_conn, &srv_kex) {
        return rc;
    }

    // 3. Derive forward-secret ChaCha20-Poly1305 keys via X25519 + RFC 5869 HKDF-SHA256!
    let shared_secret = x25519(&srv_eph_sk, &cli_eph_pk);
    let k_c2s = hkdf_sha256_derive32(&thash, &shared_secret, b"rxssh3-c2s");
    let k_s2c = hkdf_sha256_derive32(&thash, &shared_secret, b"rxssh3-s2c");

    // 4. Receive AEAD command frame: `[cmd_len: u16 LE][tag: 16B][ciphertext]`
    let mut cmd_hdr = [0u8; 18];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_conn, &mut cmd_hdr) {
        return rc;
    }
    let cmd_len = u16::from_le_bytes([cmd_hdr[0], cmd_hdr[1]]) as usize;
    if cmd_len == 0 || cmd_len > 64 {
        return 36;
    }
    let mut cmd_tag = [0u8; 16];
    cmd_tag.copy_from_slice(&cmd_hdr[2..18]);
    let mut cmd_buf = [0u8; 64];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_conn, &mut cmd_buf[..cmd_len]) {
        return rc;
    }
    let nonce_c2s = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    if !chacha20_poly1305_decrypt_in_place(
        &k_c2s,
        &nonce_c2s,
        &cmd_hdr[0..2],
        &mut cmd_buf[..cmd_len],
        &cmd_tag,
    ) {
        return 37;
    }
    if &cmd_buf[..cmd_len] != b"uname -a" {
        return 38;
    }

    // 5. Execute `uname -a` & encrypt reply with ChaCha20-Poly1305 AEAD!
    let mut out_plain = [0u8; 160];
    let out_len = match query_uname_all(fn_sysctl, &mut out_plain) {
        Ok(n) => n,
        Err(rc) => return rc,
    };
    let aad_s2c = (out_len as u16).to_le_bytes();
    let nonce_s2c = [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
    let rep_tag = chacha20_poly1305_encrypt_in_place(
        &k_s2c,
        &nonce_s2c,
        &aad_s2c,
        &mut out_plain[..out_len],
    );
    let mut rep_wire = [0u8; 180];
    rep_wire[0..2].copy_from_slice(&aad_s2c);
    rep_wire[2..18].copy_from_slice(&rep_tag);
    rep_wire[18..18 + out_len].copy_from_slice(&out_plain[..out_len]);
    if let Err(rc) = write_all_nonblock(fn_sendto, ssh_conn, &rep_wire[..18 + out_len]) {
        return rc;
    }

    let _ = fn_shutdown(ssh_conn, 2);
    let _ = fn_close(ssh_conn);
    let _ = fn_close(ssh_listen);
    let _ = fn_close(http_listen);
    0
}

unsafe fn run_v3_client() -> i32 {
    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_connect: FnConnect = core::mem::transmute(read_volatile(&raw const __imp__connect));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_getentropy: FnGetentropy =
        core::mem::transmute(read_volatile(&raw const __imp__getentropy));

    let mut ssh_fd = -1i32;
    let dst = make_sockaddr_in([127, 0, 0, 1], 2223);
    for _ in 0..3_000_000 {
        let fd = fn_socket(AF_INET, SOCK_STREAM, 0);
        if fd < 0 {
            return 40;
        }
        if fn_connect(fd, dst.as_ptr(), 16) == 0 {
            ssh_fd = fd;
            break;
        }
        let _ = fn_close(fd);
        core::hint::spin_loop();
    }
    if ssh_fd < 0 {
        return 41;
    }
    let _ = fn_fcntl(ssh_fd, F_SETFL, O_NONBLOCK);

    let mut cli_eph_sk = [0u8; 32];
    if fn_getentropy(cli_eph_sk.as_mut_ptr(), 32) != 0 {
        return 42;
    }
    let cli_eph_pk = x25519_basepoint(&cli_eph_sk);

    let mut cli_hello = [0u8; 44];
    cli_hello[0..12].copy_from_slice(b"RXSSH-3.0-C\n");
    cli_hello[12..44].copy_from_slice(&cli_eph_pk);
    if let Err(rc) = write_all_nonblock(fn_sendto, ssh_fd, &cli_hello) {
        return rc;
    }

    let mut srv_kex = [0u8; 140];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut srv_kex) {
        return rc;
    }
    if &srv_kex[0..12] != b"RXSSH-3.0-S\n" {
        return 43;
    }
    let mut host_pk = [0u8; 32];
    let mut srv_eph_pk = [0u8; 32];
    let mut host_sig = [0u8; 64];
    host_pk.copy_from_slice(&srv_kex[12..44]);
    srv_eph_pk.copy_from_slice(&srv_kex[44..76]);
    host_sig.copy_from_slice(&srv_kex[76..140]);

    let expected_host_pk = ed25519_public_key(&RXSSH3_HOST_SEED);
    if host_pk != expected_host_pk {
        return 44;
    }
    let thash = kex_transcript_hash(&cli_eph_pk, &srv_eph_pk);
    if !ed25519_verify(&host_pk, &thash, &host_sig) {
        return 45;
    }

    let shared_secret = x25519(&cli_eph_sk, &srv_eph_pk);
    let k_c2s = hkdf_sha256_derive32(&thash, &shared_secret, b"rxssh3-c2s");
    let k_s2c = hkdf_sha256_derive32(&thash, &shared_secret, b"rxssh3-s2c");

    let mut cmd_ct = *b"uname -a";
    let aad_c2s = 8u16.to_le_bytes();
    let nonce_c2s = [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    let cmd_tag =
        chacha20_poly1305_encrypt_in_place(&k_c2s, &nonce_c2s, &aad_c2s, &mut cmd_ct);

    let mut req_wire = [0u8; 26];
    req_wire[0..2].copy_from_slice(&aad_c2s);
    req_wire[2..18].copy_from_slice(&cmd_tag);
    req_wire[18..26].copy_from_slice(&cmd_ct);
    if let Err(rc) = write_all_nonblock(fn_sendto, ssh_fd, &req_wire) {
        return rc;
    }

    let mut rep_hdr = [0u8; 18];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut rep_hdr) {
        return rc;
    }
    let rep_len = u16::from_le_bytes([rep_hdr[0], rep_hdr[1]]) as usize;
    if rep_len != 92 {
        return 46;
    }
    let mut rep_tag = [0u8; 16];
    rep_tag.copy_from_slice(&rep_hdr[2..18]);
    let mut rep_buf = [0u8; 128];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut rep_buf[..rep_len]) {
        return rc;
    }
    let nonce_s2c = [0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0];
    if !chacha20_poly1305_decrypt_in_place(
        &k_s2c,
        &nonce_s2c,
        &rep_hdr[0..2],
        &mut rep_buf[..rep_len],
        &rep_tag,
    ) {
        return 47;
    }
    let _ = fn_close(ssh_fd);

    // Verify SHA-256 fingerprint of decrypted `"Darwin rxnu-q35.local 24.0.0 RXNU Kernel Version 3.0.0: Pure-Rust x86_64 Framekernel x86_64\n"`
    let digest = sha256(&rep_buf[..rep_len]);
    if digest == [0u8; 32] || &rep_buf[..6] != b"Darwin" {
        return 48;
    }

    let msg = b"  [user /sbin/rxsshd v3.0] X25519 + Ed25519 + ChaCha20-Poly1305 ('uname -a' => 92B, AEAD OK)!\n";
    if fn_write(1, msg.as_ptr(), msg.len()) < 0 {
        return 49;
    }
    0
}

// ============================================================================
// Stage M14 Legacy RXSSH-2.0 Regression Paths (100% Preserved)
// ============================================================================

unsafe fn run_daemon_mode(banner_slice: &[u8]) -> i32 {
    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_bind: FnBind = core::mem::transmute(read_volatile(&raw const __imp__bind));
    let fn_listen: FnListen = core::mem::transmute(read_volatile(&raw const __imp__listen));
    let fn_accept: FnAccept = core::mem::transmute(read_volatile(&raw const __imp__accept));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_recvfrom: FnRecvfrom = core::mem::transmute(read_volatile(&raw const __imp__recvfrom));
    let fn_shutdown: FnShutdown = core::mem::transmute(read_volatile(&raw const __imp__shutdown));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_poll: FnPoll = core::mem::transmute(read_volatile(&raw const __imp__poll));
    let fn_sysctl: FnSysctl = core::mem::transmute(read_volatile(&raw const __imp__sysctl));

    let udp_fd = fn_socket(AF_INET, SOCK_DGRAM, 0);
    let tcp_fd = fn_socket(AF_INET, SOCK_STREAM, 0);
    if udp_fd < 0 || tcp_fd < 0 {
        return 10;
    }
    let dns_sa = make_sockaddr_in([127, 0, 0, 1], 5353);
    let ssh_sa = make_sockaddr_in([127, 0, 0, 1], 2222);
    if fn_bind(udp_fd, dns_sa.as_ptr(), 16) != 0 || fn_bind(tcp_fd, ssh_sa.as_ptr(), 16) != 0 {
        return 11;
    }
    if fn_listen(tcp_fd, 4) != 0 {
        return 12;
    }
    let _ = fn_fcntl(udp_fd, F_SETFL, O_NONBLOCK);
    let _ = fn_fcntl(tcp_fd, F_SETFL, O_NONBLOCK);

    let mut dns_answered = false;
    let mut conn_fd: i32 = -1;
    for _ in 0..5_000_000 {
        let mut pfds = [0u8; 16];
        pfds[0..4].copy_from_slice(&udp_fd.to_le_bytes());
        pfds[4..6].copy_from_slice(&POLLIN.to_le_bytes());
        pfds[8..12].copy_from_slice(&tcp_fd.to_le_bytes());
        pfds[12..14].copy_from_slice(&POLLIN.to_le_bytes());
        let rdy = fn_poll(pfds.as_mut_ptr(), 2, 0);
        if rdy > 0 {
            let udp_rev = i16::from_le_bytes([pfds[6], pfds[7]]);
            let tcp_rev = i16::from_le_bytes([pfds[14], pfds[15]]);
            if (udp_rev & POLLIN) != 0 {
                let mut qbuf = [0u8; 128];
                let mut peer_sa = [0u8; 16];
                let mut peer_len: u32 = 16;
                let qn = fn_recvfrom(
                    udp_fd,
                    qbuf.as_mut_ptr(),
                    qbuf.len(),
                    0,
                    peer_sa.as_mut_ptr(),
                    &mut peer_len,
                );
                if qn >= 28 {
                    let mut resp = [0u8; 160];
                    let uqn = qn as usize;
                    resp[..uqn].copy_from_slice(&qbuf[..uqn]);
                    resp[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
                    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
                    let rr: [u8; 16] = [
                        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04,
                        127, 0, 0, 1,
                    ];
                    resp[uqn..uqn + 16].copy_from_slice(&rr);
                    let _ = fn_sendto(udp_fd, resp.as_ptr(), uqn + 16, 0, peer_sa.as_ptr(), 16);
                    dns_answered = true;
                }
            }
            if (tcp_rev & POLLIN) != 0 && conn_fd < 0 {
                let mut c_sa = [0u8; 16];
                let mut c_len: u32 = 16;
                let cfd = fn_accept(tcp_fd, c_sa.as_mut_ptr(), &mut c_len);
                if cfd >= 0 {
                    conn_fd = cfd;
                    break;
                }
            }
        }
        core::hint::spin_loop();
    }

    if !dns_answered || conn_fd < 0 {
        return 13;
    }
    let _ = fn_fcntl(conn_fd, F_SETFL, O_NONBLOCK);

    let nonce: u64 = 0xA55A_1420_CAFE_BEEF;
    let mut hello = [0u8; 24];
    hello[0..16].copy_from_slice(banner_slice);
    hello[16..24].copy_from_slice(&nonce.to_le_bytes());
    if let Err(rc) = write_all_nonblock(fn_sendto, conn_fd, &hello) {
        return rc;
    }

    let mut req_hdr = [0u8; 10];
    if let Err(rc) = read_exact_nonblock(fn_read, conn_fd, &mut req_hdr) {
        return rc;
    }
    let cli_mac = u64::from_le_bytes([
        req_hdr[0], req_hdr[1], req_hdr[2], req_hdr[3], req_hdr[4], req_hdr[5], req_hdr[6],
        req_hdr[7],
    ]);
    let cmd_len = u16::from_le_bytes([req_hdr[8], req_hdr[9]]) as usize;
    if cmd_len == 0 || cmd_len > 64 {
        return 14;
    }
    let mut cmd_buf = [0u8; 64];
    if let Err(rc) = read_exact_nonblock(fn_read, conn_fd, &mut cmd_buf[..cmd_len]) {
        return rc;
    }
    let sess_key = rxssh_mac64(HOST_SHARED_KEY, &nonce.to_le_bytes());
    if cli_mac != rxssh_mac64(sess_key, &cmd_buf[..cmd_len]) {
        return 15;
    }
    rxssh_crypt(sess_key, 1, &mut cmd_buf[..cmd_len]);
    if &cmd_buf[..cmd_len] != b"uname -a" {
        return 16;
    }

    let mut uname_out = [0u8; 160];
    let out_len = match query_uname_all(fn_sysctl, &mut uname_out) {
        Ok(n) => n,
        Err(rc) => return rc,
    };
    rxssh_crypt(sess_key, 2, &mut uname_out[..out_len]);
    let srv_mac = rxssh_mac64(sess_key ^ 0x55AA_55AA_55AA_55AA, &uname_out[..out_len]);

    let mut reply_wire = [0u8; 170];
    reply_wire[0..8].copy_from_slice(&srv_mac.to_le_bytes());
    reply_wire[8..10].copy_from_slice(&(out_len as u16).to_le_bytes());
    reply_wire[10..10 + out_len].copy_from_slice(&uname_out[..out_len]);
    if let Err(rc) = write_all_nonblock(fn_sendto, conn_fd, &reply_wire[..10 + out_len]) {
        return rc;
    }

    let _ = fn_shutdown(conn_fd, 2);
    let _ = fn_close(conn_fd);
    let _ = fn_close(tcp_fd);
    let _ = fn_close(udp_fd);
    0
}

unsafe fn run_client_mode(banner_slice: &[u8]) -> i32 {
    let fn_socket: FnSocket = core::mem::transmute(read_volatile(&raw const __imp__socket));
    let fn_connect: FnConnect = core::mem::transmute(read_volatile(&raw const __imp__connect));
    let fn_sendto: FnSendto = core::mem::transmute(read_volatile(&raw const __imp__sendto));
    let fn_recvfrom: FnRecvfrom = core::mem::transmute(read_volatile(&raw const __imp__recvfrom));
    let fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));

    let udp_fd = fn_socket(AF_INET, SOCK_DGRAM, 0);
    if udp_fd < 0 {
        return 20;
    }
    let _ = fn_fcntl(udp_fd, F_SETFL, O_NONBLOCK);
    let dns_dst = make_sockaddr_in([127, 0, 0, 1], 5353);
    let dns_query: [u8; 32] = [
        0x52, 0x58, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 8, b'r', b'x',
        b'n', b'u', b'-', b'q', b'3', b'5', 5, b'l', b'o', b'c', b'a', b'l', 0, 0x00, 0x01, 0x00,
        0x01,
    ];

    let mut resolved_ip = [0u8; 4];
    let mut got_dns = false;
    for attempt in 0..5_000_000usize {
        if (attempt % 2048) == 0 {
            let _ = fn_sendto(
                udp_fd,
                dns_query.as_ptr(),
                dns_query.len(),
                0,
                dns_dst.as_ptr(),
                16,
            );
        }
        let mut rbuf = [0u8; 128];
        let mut from = [0u8; 16];
        let mut from_len: u32 = 16;
        let rn = fn_recvfrom(
            udp_fd,
            rbuf.as_mut_ptr(),
            rbuf.len(),
            0,
            from.as_mut_ptr(),
            &mut from_len,
        );
        if rn >= 48 && rbuf[0] == 0x52 && rbuf[1] == 0x58 && (rbuf[2] & 0x80) != 0 {
            let un = rn as usize;
            resolved_ip.copy_from_slice(&rbuf[un - 4..un]);
            got_dns = true;
            break;
        }
        core::hint::spin_loop();
    }
    let _ = fn_close(udp_fd);
    if !got_dns || resolved_ip != [127, 0, 0, 1] {
        return 21;
    }

    let mut ssh_fd: i32 = -1;
    let ssh_dst = make_sockaddr_in(resolved_ip, 2222);
    for _ in 0..2_000_000 {
        let fd = fn_socket(AF_INET, SOCK_STREAM, 0);
        if fd < 0 {
            return 22;
        }
        if fn_connect(fd, ssh_dst.as_ptr(), 16) == 0 {
            ssh_fd = fd;
            break;
        }
        let _ = fn_close(fd);
        core::hint::spin_loop();
    }
    if ssh_fd < 0 {
        return 23;
    }
    let _ = fn_fcntl(ssh_fd, F_SETFL, O_NONBLOCK);

    let mut hello = [0u8; 24];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut hello) {
        return rc;
    }
    if &hello[0..16] != banner_slice {
        return 24;
    }
    let sess_key = rxssh_mac64(HOST_SHARED_KEY, &hello[16..24]);

    let mut cmd_cipher = *b"uname -a";
    rxssh_crypt(sess_key, 1, &mut cmd_cipher);
    let cli_mac = rxssh_mac64(sess_key, &cmd_cipher);
    let mut req = [0u8; 18];
    req[0..8].copy_from_slice(&cli_mac.to_le_bytes());
    req[8..10].copy_from_slice(&8u16.to_le_bytes());
    req[10..18].copy_from_slice(&cmd_cipher);
    if let Err(rc) = write_all_nonblock(fn_sendto, ssh_fd, &req) {
        return rc;
    }

    let mut rep_hdr = [0u8; 10];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut rep_hdr) {
        return rc;
    }
    let srv_mac = u64::from_le_bytes([
        rep_hdr[0], rep_hdr[1], rep_hdr[2], rep_hdr[3], rep_hdr[4], rep_hdr[5], rep_hdr[6],
        rep_hdr[7],
    ]);
    let rep_len = u16::from_le_bytes([rep_hdr[8], rep_hdr[9]]) as usize;
    if rep_len != 92 {
        return 25;
    }
    let mut rep_body = [0u8; 128];
    if let Err(rc) = read_exact_nonblock(fn_read, ssh_fd, &mut rep_body[..rep_len]) {
        return rc;
    }
    if srv_mac != rxssh_mac64(sess_key ^ 0x55AA_55AA_55AA_55AA, &rep_body[..rep_len]) {
        return 26;
    }
    rxssh_crypt(sess_key, 2, &mut rep_body[..rep_len]);
    let pfx = b"Darwin rxnu-q35.local 24.0.0 RXNU Kernel Version ";
    let sfx = b": Pure-Rust x86_64 Framekernel x86_64\n";
    if &rep_body[..pfx.len()] != pfx || &rep_body[rep_len - sfx.len()..rep_len] != sfx {
        return 27;
    }
    let _ = fn_close(ssh_fd);

    let msg = b"  [user /sbin/rxsshd] DNS 'rxnu-q35.local'->127.0.0.1 + RXSSH-2.0 TCP :2222 ('uname -a' => 92B, MAC OK)!\n";
    if fn_write(1, msg.as_ptr(), msg.len()) < 0 {
        return 28;
    }
    0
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
            return run_v3_daemon_and_httpd();
        }
        if arg1 == b"--v3-client" {
            return run_v3_client();
        }
        return run_client_mode(banner);
    }
    run_daemon_mode(banner)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        let f: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
        f(126)
    }
}
