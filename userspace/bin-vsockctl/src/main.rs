#![no_std]
#![no_main]

//! `/usr/bin/vsockctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M74 (`v13.4.0`) VirtIO 1.0 `AF_VSOCK` (`domain = 40`) & `/dev/vsock`:
//! 1. Opens `/dev/vsock` (`#5 open`) and runs `#54 ioctl(fd, 0x7B9, &mut local_cid)` verifying `local_cid == 3`.
//! 2. Binds & listens an `AF_VSOCK` (`SOCK_STREAM = 1`) server on `(cid = 3, port = 9040)`, connects a
//!    client socket, accepts the peer connection, exchanges `"RXNU_M74_VSOCK_PING"` -> `"RXNU_M74_VSOCK_PONG"`
//!    across 44-byte `VirtioVsockHdr` `REQUEST`/`RESPONSE`/`RW`/`CREDIT_UPDATE`/`SHUTDOWN` packets,
//!    closes all descriptors, reads `sysctl [1, 155]` (`kern.virtio_vsock_summary`), and prints:
//!    `vsockctl: local_cid=3 stream_echo=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_ACCEPT: u32 = 30;
const SYS_GETPEERNAME: u32 = 31;
const SYS_GETSOCKNAME: u32 = 32;
const SYS_IOCTL: u32 = 54;
const SYS_SOCKET: u32 = 97;
const SYS_CONNECT: u32 = 98;
const SYS_BIND: u32 = 104;
const SYS_LISTEN: u32 = 106;
const SYS_SHUTDOWN: u32 = 134;
const SYS_SYSCTL: u32 = 202;

const O_RDONLY: u64 = 0;
const AF_VSOCK: u64 = 40;
const SOCK_STREAM: u64 = 1;
const SHUT_WR: u64 = 1;
const IOCTL_VM_SOCKETS_GET_LOCAL_CID: u64 = 0x07B9;
const VSOCK_ECHO_PORT: u32 = 9040;

const PING_MSG: &[u8] = b"RXNU_M74_VSOCK_PING";
const PONG_MSG: &[u8] = b"RXNU_M74_VSOCK_PONG";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vsockctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok((rax, rdx))
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn encode_sockaddr_vm(cid: u32, port: u32) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_VSOCK as u8;
    sa[4..8].copy_from_slice(&port.to_le_bytes());
    sa[8..12].copy_from_slice(&cid.to_le_bytes());
    sa
}

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn parse_key_u64(hay: &[u8], key: &[u8]) -> Option<u64> {
    if hay.len() < key.len() {
        return None;
    }
    let mut i = 0;
    while i + key.len() <= hay.len() {
        if &hay[i..i + key.len()] == key {
            let mut p = i + key.len();
            let mut v = 0u64;
            let mut any = false;
            while p < hay.len() && hay[p].is_ascii_digit() {
                v = v * 10 + (hay[p] - b'0') as u64;
                any = true;
                p += 1;
            }
            return if any { Some(v) } else { None };
        }
        i += 1;
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn vsockctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vsock` and query `IOCTL_VM_SOCKETS_GET_LOCAL_CID` (`0x7B9` -> `3`).
    let dev_fd = match bsd_syscall6(SYS_OPEN, b"/dev/vsock\0".as_ptr() as u64, O_RDONLY, 0, 0, 0, 0)
    {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vsockctl: open /dev/vsock failed\n");
            return 1;
        }
    };

    let mut local_cid: u32 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        dev_fd,
        IOCTL_VM_SOCKETS_GET_LOCAL_CID,
        (&mut local_cid as *mut u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, dev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: IOCTL_VM_SOCKETS_GET_LOCAL_CID failed\n");
        return 2;
    }
    let _ = bsd_syscall6(SYS_CLOSE, dev_fd, 0, 0, 0, 0, 0);

    if local_cid != 3 {
        write_all(2, b"vsockctl: unexpected local_cid (expected 3)\n");
        return 3;
    }

    // 2. Create server & client `AF_VSOCK` (`domain = 40`, `SOCK_STREAM = 1`) sockets.
    let srv_fd = match bsd_syscall6(SYS_SOCKET, AF_VSOCK, SOCK_STREAM, 0, 0, 0, 0) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vsockctl: socket(AF_VSOCK) server failed\n");
            return 4;
        }
    };
    let srv_addr = encode_sockaddr_vm(local_cid, VSOCK_ECHO_PORT);
    if bsd_syscall6(SYS_BIND, srv_fd, srv_addr.as_ptr() as u64, 16, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: bind(cid=3, port=9040) failed\n");
        return 5;
    }
    if bsd_syscall6(SYS_LISTEN, srv_fd, 8, 0, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: listen failed\n");
        return 6;
    }

    let cli_fd = match bsd_syscall6(SYS_SOCKET, AF_VSOCK, SOCK_STREAM, 0, 0, 0, 0) {
        Ok((fd, _)) => fd,
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: socket(AF_VSOCK) client failed\n");
            return 7;
        }
    };
    if bsd_syscall6(SYS_CONNECT, cli_fd, srv_addr.as_ptr() as u64, 16, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: connect(cid=3, port=9040) failed\n");
        return 8;
    }

    let mut peer_sa = [0u8; 16];
    let mut peer_len: u32 = 16;
    let acc_fd = match bsd_syscall6(
        SYS_ACCEPT,
        srv_fd,
        peer_sa.as_mut_ptr() as u64,
        (&mut peer_len as *mut u32) as u64,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: accept failed\n");
            return 9;
        }
    };

    if peer_sa[1] != (AF_VSOCK as u8) {
        let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: invalid accepted peer family\n");
        return 10;
    }

    let mut check_sa = [0u8; 16];
    let mut check_len: u32 = 16;
    let _ = bsd_syscall6(
        SYS_GETSOCKNAME,
        acc_fd,
        check_sa.as_mut_ptr() as u64,
        (&mut check_len as *mut u32) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(
        SYS_GETPEERNAME,
        cli_fd,
        check_sa.as_mut_ptr() as u64,
        (&mut check_len as *mut u32) as u64,
        0,
        0,
        0,
    );

    // 3. Full-duplex stream request/response (`PING` -> `PONG`) + `CREDIT_UPDATE` + `SHUTDOWN`.
    match bsd_syscall6(
        SYS_WRITE,
        cli_fd,
        PING_MSG.as_ptr() as u64,
        PING_MSG.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _)) if n as usize == PING_MSG.len() => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: write PING failed\n");
            return 11;
        }
    }

    let mut rx_buf = [0u8; 64];
    match bsd_syscall6(
        SYS_READ,
        acc_fd,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _)) if (n as usize) == PING_MSG.len() && &rx_buf[..PING_MSG.len()] == PING_MSG => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: read PING mismatch\n");
            return 12;
        }
    }

    match bsd_syscall6(
        SYS_WRITE,
        acc_fd,
        PONG_MSG.as_ptr() as u64,
        PONG_MSG.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _)) if n as usize == PONG_MSG.len() => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: write PONG failed\n");
            return 13;
        }
    }

    let mut pong_buf = [0u8; 64];
    match bsd_syscall6(
        SYS_READ,
        cli_fd,
        pong_buf.as_mut_ptr() as u64,
        pong_buf.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _))
            if (n as usize) == PONG_MSG.len() && &pong_buf[..PONG_MSG.len()] == PONG_MSG => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
            let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
            write_all(2, b"vsockctl: read PONG mismatch\n");
            return 14;
        }
    }

    if bsd_syscall6(SYS_SHUTDOWN, cli_fd, SHUT_WR, 0, 0, 0, 0).is_err() {
        let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: shutdown(SHUT_WR) failed\n");
        return 15;
    }

    let mut eof_buf = [0u8; 8];
    if !matches!(
        bsd_syscall6(
            SYS_READ,
            acc_fd,
            eof_buf.as_mut_ptr() as u64,
            eof_buf.len() as u64,
            0,
            0,
            0
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        write_all(2, b"vsockctl: expected EOF after SHUT_WR\n");
        return 16;
    }

    let _ = bsd_syscall6(SYS_CLOSE, acc_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);

    // 4. Query `sysctl [1, 155]` (`kern.virtio_vsock_summary`) and validate telemetry counters.
    let mib: [i32; 2] = [1, 155];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"vsockctl: sysctl kern.virtio_vsock_summary failed\n");
        return 17;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && sum_buf[valid_len - 1] == 0 {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let total_accepts = parse_key_u64(summary, b"total_accepts=").unwrap_or(0);
    let tx_pkts = parse_key_u64(summary, b"hdr44_packets_tx=").unwrap_or(0);
    let rx_pkts = parse_key_u64(summary, b"hdr44_packets_rx=").unwrap_or(0);
    let tx_bytes = parse_key_u64(summary, b"payload_bytes_tx=").unwrap_or(0);
    let rx_bytes = parse_key_u64(summary, b"payload_bytes_rx=").unwrap_or(0);
    let credit_updates = parse_key_u64(summary, b"credit_updates=").unwrap_or(0);
    let seqlock_seq = parse_key_u64(summary, b"seqlock_seq=").unwrap_or(0);

    if !contains_subslice(summary, b"guest_cid=3")
        || total_accepts < 1
        || tx_pkts < 6
        || rx_pkts < 6
        || tx_bytes < 38
        || rx_bytes < 38
        || credit_updates < 2
        || seqlock_seq < 2
    {
        write_all(2, b"vsockctl: telemetry check failed: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 18;
    }

    write_all(1, b"vsockctl: local_cid=3 stream_echo=OK ");
    write_all(1, summary);
    write_all(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
