#![no_std]
#![no_main]

//! `/usr/bin/connectxctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M78 (`v14.3.0`) Darwin `#447 connectx` / `#448 disconnectx` / `#449 peeloff`
//! (`sa_endpoints_t` Multi-Endpoint & Zero-RTT TCP Fast Open First-Flight Payload Engine):
//! 1. Binds & listens an `AF_INET` (`SOCK_STREAM = 1`) TCP server on `127.0.0.1:41780`.
//! 2. Builds a 40-byte `sa_endpoints_t` (`sae_srcif = 3` (`en1`), `sae_dstaddr = &srv_addr`, `sae_dstaddrlen = 16`).
//! 3. Invokes 8-argument `#447 connectx` via Darwin `x86_64` stack-argument `syscall` ABI
//!    (`[rsp + 8] = &mut sent_len`, `[rsp + 16] = &mut conn_id`) with `CONNECT_DATA_IDEMPOTENT (0x2)`
//!    and 2 `iovec`s (`"RXNU-"`, `"TFO78"` = `10` bytes), verifying `sent_len == 10` and `conn_id >= 1`.
//! 4. Accepts the connection on the server and reads the Zero-RTT first-flight `"RXNU-TFO78"` payload.
//! 5. Exercises `#449 peeloff` (`SAE_ASSOCID_ANY -> EINVAL` and active `assoc_id -> new_fd`).
//! 6. Exercises `#448 disconnectx(cli_fd, 0, conn_id) -> 0` and second `disconnectx -> ENOTCONN (57)`.
//! 7. Queries `sysctl [1, 159]` (`kern.connectx_summary`) and prints:
//!    `connectxctl: zero_rtt_len=10 tfo_echo=OK conn_id=1 disconnectx=OK <summary> status=OK`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

mod p65_ext;
use p65_ext::*;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_ACCEPT: u32 = 30;
const SYS_SOCKET: u32 = 97;
const SYS_BIND: u32 = 104;
const SYS_LISTEN: u32 = 106;
const SYS_SYSCTL: u32 = 202;
const SYS_CONNECTX: u32 = 447;
const SYS_DISCONNECTX: u32 = 448;
const SYS_PEELOFF: u32 = 449;

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const TFO_TEST_PORT: u16 = 41780;
const IFINDEX_EN1: u32 = 3;

const SAE_ASSOCID_ANY: u64 = 0;
const TEST_ASSOC_ID: u64 = 1;
const CONNECT_DATA_IDEMPOTENT: u64 = 0x2;

const EINVAL: u64 = 22;
const ENOTCONN: u64 = 57;

#[repr(C)]
struct IoVec64 {
    iov_base: u64,
    iov_len: u64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call connectxctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn connectxctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create TCP `AF_INET` server socket bound to `127.0.0.1:41780` + `listen`
    let Ok((srv_fd, _)) = bsd_syscall6(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0) else {
        write_all(2, b"connectxctl: server socket() failed\n");
        return 1;
    };
    let srv_addr = encode_sockaddr_in([127, 0, 0, 1], TFO_TEST_PORT);
    if bsd_syscall6(
        SYS_BIND,
        srv_fd,
        srv_addr.as_ptr() as u64,
        srv_addr.len() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"connectxctl: server bind() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 2;
    }
    if bsd_syscall6(SYS_LISTEN, srv_fd, 8, 0, 0, 0, 0).is_err() {
        write_all(2, b"connectxctl: server listen() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 2. Create client TCP socket and 40-byte `sa_endpoints_t` (`sae_srcif = 3` (`en1`))
    let Ok((cli_fd, _)) = bsd_syscall6(SYS_SOCKET, AF_INET, SOCK_STREAM, 0, 0, 0, 0) else {
        write_all(2, b"connectxctl: client socket() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 4;
    };
    let endpoints = encode_sa_endpoints(
        IFINDEX_EN1,
        0,
        0,
        srv_addr.as_ptr() as u64,
        srv_addr.len() as u32,
    );

    let seg0 = b"RXNU-";
    let seg1 = b"TFO78";
    let iovs = [
        IoVec64 {
            iov_base: seg0.as_ptr() as u64,
            iov_len: seg0.len() as u64,
        },
        IoVec64 {
            iov_base: seg1.as_ptr() as u64,
            iov_len: seg1.len() as u64,
        },
    ];
    let mut sent_len: usize = 0;
    let mut conn_id: u32 = 0;

    // 3. Call `#447 connectx` with `CONNECT_DATA_IDEMPOTENT` (`0x2`) and 2 `iovec`s (`10` bytes)
    if bsd_connectx8(
        cli_fd,
        endpoints.as_ptr() as u64,
        TEST_ASSOC_ID,
        CONNECT_DATA_IDEMPOTENT,
        iovs.as_ptr() as u64,
        iovs.len() as u64,
        (&mut sent_len as *mut usize) as u64,
        (&mut conn_id as *mut u32) as u64,
    )
    .is_err()
    {
        write_all(2, b"connectxctl: connectx() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 5;
    }
    if sent_len != 10 || conn_id < 1 {
        write_all(2, b"connectxctl: unexpected sent_len or conn_id\n");
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 4. Accept on server and verify Zero-RTT first-flight `"RXNU-TFO78"` payload
    let Ok((peer_fd, _)) = bsd_syscall6(SYS_ACCEPT, srv_fd, 0, 0, 0, 0, 0) else {
        write_all(2, b"connectxctl: accept() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 7;
    };
    let mut rx_buf = [0u8; 16];
    let Ok((nrd, _)) = bsd_syscall6(
        SYS_READ,
        peer_fd,
        rx_buf.as_mut_ptr() as u64,
        rx_buf.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"connectxctl: server read() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 8;
    };
    if nrd != 10 || &rx_buf[..10] != b"RXNU-TFO78" {
        write_all(2, b"connectxctl: TFO payload mismatch\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 9;
    }

    // 5. Test `#449 peeloff`: `SAE_ASSOCID_ANY -> EINVAL`, then `TEST_ASSOC_ID -> peeled_fd`
    if bsd_syscall6(SYS_PEELOFF, cli_fd, SAE_ASSOCID_ANY, 0, 0, 0, 0) != Err(EINVAL) {
        write_all(2, b"connectxctl: peeloff(SAE_ASSOCID_ANY) did not return EINVAL\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 10;
    }
    let Ok((peeled_fd, _)) = bsd_syscall6(SYS_PEELOFF, cli_fd, TEST_ASSOC_ID, 0, 0, 0, 0) else {
        write_all(2, b"connectxctl: peeloff(TEST_ASSOC_ID) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 11;
    };
    let _ = bsd_syscall6(SYS_CLOSE, peeled_fd, 0, 0, 0, 0, 0);

    // 6. Test `#448 disconnectx(cli_fd, 0, conn_id) -> 0` and second `disconnectx -> ENOTCONN`
    if bsd_syscall6(
        SYS_DISCONNECTX,
        cli_fd,
        SAE_ASSOCID_ANY,
        conn_id as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"connectxctl: disconnectx() failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 12;
    }
    if bsd_syscall6(
        SYS_DISCONNECTX,
        cli_fd,
        SAE_ASSOCID_ANY,
        conn_id as u64,
        0,
        0,
        0,
    ) != Err(ENOTCONN)
    {
        write_all(2, b"connectxctl: second disconnectx() did not return ENOTCONN\n");
        let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);
        return 13;
    }

    let _ = bsd_syscall6(SYS_CLOSE, peer_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, cli_fd, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, srv_fd, 0, 0, 0, 0, 0);

    // 7. Query `sysctl [1, 159]` (`kern.connectx_summary`)
    let mib: [i32; 2] = [1, 159];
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
        write_all(2, b"connectxctl: sysctl [1, 159] failed\n");
        return 14;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"connectx_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tfo_conns=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tfo_bytes=").unwrap_or(0) < 10
        || parse_kv_u64(summary, b"disconnectx_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"peeloff_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"scoped_if_conns=").unwrap_or(0) < 1
    {
        write_all(2, b"connectxctl: unexpected connectx_summary telemetry\n");
        return 15;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"connectxctl: zero_rtt_len=");
    append_u64(&mut out, &mut pos, sent_len as u64);
    append_bytes(&mut out, &mut pos, b" tfo_echo=OK conn_id=");
    append_u64(&mut out, &mut pos, conn_id as u64);
    append_bytes(&mut out, &mut pos, b" disconnectx=OK ");
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
