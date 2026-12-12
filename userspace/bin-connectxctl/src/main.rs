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

/// 8-argument Darwin `x86_64` BSD `syscall` stub for `#447 connectx`:
/// Places `[rsp + 0] = 0` (dummy return-address slot), `[rsp + 8] = len_ptr`, and
/// `[rsp + 16] = connid_ptr` at the `syscall` instruction (`options(nostack)` intentionally omitted!).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
unsafe fn bsd_connectx8(
    fd: u64,
    endpoints_ptr: u64,
    associd: u64,
    flags: u64,
    iov_ptr: u64,
    iovcnt: u64,
    len_ptr: u64,
    connid_ptr: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_CONNECTX as u64);
    let mut rdx: u64 = associd;
    let cf: u8;
    asm!(
        "sub rsp, 24",
        "mov qword ptr [rsp + 0], 0",
        "mov [rsp + 8], {len_ptr}",
        "mov [rsp + 16], {connid_ptr}",
        "syscall",
        "setc {cf}",
        "add rsp, 24",
        len_ptr = in(reg) len_ptr,
        connid_ptr = in(reg) connid_ptr,
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") fd,
        in("rsi") endpoints_ptr,
        inout("rdx") rdx,
        in("r10") flags,
        in("r8") iov_ptr,
        in("r9") iovcnt,
        out("rcx") _,
        out("r11") _,
    );
    if cf != 0 {
        Err(rax)
    } else {
        Ok(rax)
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET as u8;
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

fn encode_sa_endpoints(
    src_if: u32,
    src_addr_ptr: u64,
    src_addr_len: u32,
    dst_addr_ptr: u64,
    dst_addr_len: u32,
) -> [u8; 40] {
    let mut ep = [0u8; 40];
    ep[0..4].copy_from_slice(&src_if.to_le_bytes());
    ep[8..16].copy_from_slice(&src_addr_ptr.to_le_bytes());
    ep[16..20].copy_from_slice(&src_addr_len.to_le_bytes());
    ep[24..32].copy_from_slice(&dst_addr_ptr.to_le_bytes());
    ep[32..36].copy_from_slice(&dst_addr_len.to_le_bytes());
    ep
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
}

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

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
