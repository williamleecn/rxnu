//! Stage M14 Legacy `RXSSH-2.0` (`:2222` + RFC 1035 UDP DNS `:5353`) Regression Paths.

use core::ptr::read_volatile;

use crate::{
    make_sockaddr_in, query_uname_all, read_exact_nonblock, rxssh_crypt, rxssh_mac64,
    write_all_nonblock, FnAccept, FnBind, FnClose, FnConnect, FnFcntl, FnListen, FnPoll, FnRead,
    FnRecvfrom, FnSendto, FnShutdown, FnSocket, FnSysctl, FnWrite, AF_INET, F_SETFL,
    HOST_SHARED_KEY, O_NONBLOCK, POLLIN, SOCK_DGRAM, SOCK_STREAM, __imp__accept, __imp__bind,
    __imp__close, __imp__connect, __imp__fcntl, __imp__listen, __imp__poll, __imp__read,
    __imp__recvfrom, __imp__sendto, __imp__shutdown, __imp__socket, __imp__sysctl, __imp__write,
};

pub(crate) unsafe fn run_daemon_mode(banner_slice: &[u8]) -> i32 {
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

pub(crate) unsafe fn run_client_mode(banner_slice: &[u8]) -> i32 {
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
