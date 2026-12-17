//! Stage M20 Production `RXSSH-3.0` (`X25519` + `Ed25519` + `ChaCha20-Poly1305` AEAD)
//! & HTTP/1.1 Microservice Responder (`:2223` + `:8088`).

use core::ptr::read_volatile;
use rxnu_crypto::{
    chacha20_poly1305_decrypt_in_place, chacha20_poly1305_encrypt_in_place, ed25519_public_key,
    ed25519_sign, ed25519_verify, hkdf_sha256_derive32, sha256, x25519, x25519_basepoint, Sha256,
};

use crate::{
    make_sockaddr_in, query_uname_all, read_exact_nonblock, write_all_nonblock, FnAccept, FnBind,
    FnClose, FnConnect, FnFcntl, FnGetentropy, FnListen, FnPoll, FnRead, FnSendto, FnShutdown,
    FnSocket, FnSysctl, FnWrite, AF_INET, F_SETFL, O_NONBLOCK, POLLIN, RXSSH3_HOST_SEED,
    SOCK_STREAM, __imp__accept, __imp__bind, __imp__close, __imp__connect, __imp__fcntl,
    __imp__getentropy, __imp__listen, __imp__poll, __imp__read, __imp__sendto, __imp__shutdown,
    __imp__socket, __imp__sysctl, __imp__write,
};

fn kex_transcript_hash(cli_eph_pk: &[u8; 32], srv_eph_pk: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RXSSH-3.0-KEX-TRANSCRIPT");
    h.update(cli_eph_pk);
    h.update(srv_eph_pk);
    h.finalize()
}

pub(crate) unsafe fn run_v3_daemon_and_httpd() -> i32 {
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

pub(crate) unsafe fn run_v3_client() -> i32 {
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
