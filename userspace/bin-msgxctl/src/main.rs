#![no_std]
#![no_main]

//! `/usr/bin/msgxctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M87 (`v16.2.0`) Darwin `#480 recvmsg_x` / `#481 sendmsg_x` (`56`-byte LP64
//! `user64_msghdr_x` Batched Vectorized Socket/Pipe I/O) & `#490 netagent_trigger`:
//! 1. Creates an anonymous pipe pair (`#42 pipe`).
//! 2. Sends a batch of `3` messages (`"alpha"` across 2 `iovec`s, `"bravo-batch"`, `"charlie-overflow-tail"`)
//!    in a single `#481 sendmsg_x` call, verifying return value == `3`.
//! 3. Receives `3` messages in a single `#480 recvmsg_x` call where message 3's `iov_len` is `7` (`< 21`),
//!    verifying return value == `3`, msg 1 == `"alpha"` (`msg_datalen == 5`), msg 2 == `"bravo-batch"`
//!    (`msg_datalen == 11`), and msg 3 sets `msg_flags == MSG_TRUNC_DARWIN (0x10)` with `msg_datalen == 7`
//!    (`"charlie"`).
//! 4. Triggers a 16-byte NECP Network Agent UUID via `#490 netagent_trigger` (`0`) and verifies an
//!    all-zero UUID returns `EINVAL (22)`.
//! 5. Closes pipe descriptors, queries `sysctl [1, 168]` (`kern.sock_batch_summary`), and prints:
//!    `msgxctl: batch_tx=3 batch_rx=3 msg_trunc=OK netagent=OK <summary> status=OK`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_PIPE: u32 = 42;
const SYS_SYSCTL: u32 = 202;
const SYS_RECVMSG_X: u32 = 480;
const SYS_SENDMSG_X: u32 = 481;
const SYS_NETAGENT_TRIGGER: u32 = 490;

const CTL_KERN: i32 = 1;
const KERN_SOCK_BATCH_SUMMARY_OID: i32 = 168;

const MSG_DONTWAIT_DARWIN: u64 = 0x80;
const MSG_TRUNC_DARWIN: i32 = 0x10;
const EINVAL: u64 = 22;

#[repr(C)]
#[derive(Clone, Copy)]
struct IoVec64 {
    iov_base: u64,
    iov_len: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct User64MsghdrX {
    msg_name: u64,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: u64,
    msg_iovlen: i32,
    _pad1: u32,
    msg_control: u64,
    msg_controllen: u32,
    msg_flags: i32,
    msg_datalen: u64,
}

const _: [(); 16] = [(); core::mem::size_of::<IoVec64>()];
const _: [(); 56] = [(); core::mem::size_of::<User64MsghdrX>()];

impl User64MsghdrX {
    const fn from_iov(iov_ptr: u64, iov_len: i32) -> Self {
        Self {
            msg_name: 0,
            msg_namelen: 0,
            _pad0: 0,
            msg_iov: iov_ptr,
            msg_iovlen: iov_len,
            _pad1: 0,
            msg_control: 0,
            msg_controllen: 0,
            msg_flags: 0,
            msg_datalen: 0,
        }
    }
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call msgxctl_entry",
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

fn close_pair(rfd: u64, wfd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, rfd, 0, 0, 0, 0, 0) };
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, wfd, 0, 0, 0, 0, 0) };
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
pub unsafe extern "C" fn msgxctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create anonymous pipe pair (`#42 pipe` returns `rax = rfd`, `rdx = wfd`)
    let Ok((pipe_rfd, pipe_wfd)) = bsd_syscall6(SYS_PIPE, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"msgxctl: pipe() failed\n");
        return 1;
    };

    // 2. Send a batch of 3 messages via `#481 sendmsg_x` (2 iovecs on msg 1 for scatter-gather)
    let m0_seg0 = b"al";
    let m0_seg1 = b"pha";
    let m1_seg0 = b"bravo-batch";
    let m2_seg0 = b"charlie-overflow-tail";

    let tx_iov0 = [
        IoVec64 {
            iov_base: m0_seg0.as_ptr() as u64,
            iov_len: m0_seg0.len() as u64,
        },
        IoVec64 {
            iov_base: m0_seg1.as_ptr() as u64,
            iov_len: m0_seg1.len() as u64,
        },
    ];
    let tx_iov1 = [IoVec64 {
        iov_base: m1_seg0.as_ptr() as u64,
        iov_len: m1_seg0.len() as u64,
    }];
    let tx_iov2 = [IoVec64 {
        iov_base: m2_seg0.as_ptr() as u64,
        iov_len: m2_seg0.len() as u64,
    }];

    let tx_hdrs = [
        User64MsghdrX::from_iov(tx_iov0.as_ptr() as u64, tx_iov0.len() as i32),
        User64MsghdrX::from_iov(tx_iov1.as_ptr() as u64, tx_iov1.len() as i32),
        User64MsghdrX::from_iov(tx_iov2.as_ptr() as u64, tx_iov2.len() as i32),
    ];

    let Ok((tx_cnt, _)) = bsd_syscall6(
        SYS_SENDMSG_X,
        pipe_wfd,
        tx_hdrs.as_ptr() as u64,
        tx_hdrs.len() as u64,
        MSG_DONTWAIT_DARWIN,
        0,
        0,
    ) else {
        write_all(2, b"msgxctl: sendmsg_x() failed\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 2;
    };
    if tx_cnt != 3 {
        write_all(2, b"msgxctl: unexpected sendmsg_x() count\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 3;
    }

    // 3. Receive batch of 3 messages via `#480 recvmsg_x` (`iov_len = 7 < 21` on msg 3 -> `MSG_TRUNC`)
    let mut rx_buf0 = [0u8; 16];
    let mut rx_buf1 = [0u8; 16];
    let mut rx_buf2 = [0u8; 7];

    let rx_iov0 = [IoVec64 {
        iov_base: rx_buf0.as_mut_ptr() as u64,
        iov_len: rx_buf0.len() as u64,
    }];
    let rx_iov1 = [IoVec64 {
        iov_base: rx_buf1.as_mut_ptr() as u64,
        iov_len: rx_buf1.len() as u64,
    }];
    let rx_iov2 = [IoVec64 {
        iov_base: rx_buf2.as_mut_ptr() as u64,
        iov_len: rx_buf2.len() as u64,
    }];

    let mut rx_hdrs = [
        User64MsghdrX::from_iov(rx_iov0.as_ptr() as u64, rx_iov0.len() as i32),
        User64MsghdrX::from_iov(rx_iov1.as_ptr() as u64, rx_iov1.len() as i32),
        User64MsghdrX::from_iov(rx_iov2.as_ptr() as u64, rx_iov2.len() as i32),
    ];

    let Ok((rx_cnt, _)) = bsd_syscall6(
        SYS_RECVMSG_X,
        pipe_rfd,
        rx_hdrs.as_mut_ptr() as u64,
        rx_hdrs.len() as u64,
        MSG_DONTWAIT_DARWIN,
        0,
        0,
    ) else {
        write_all(2, b"msgxctl: recvmsg_x() failed\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 4;
    };
    if rx_cnt != 3 {
        write_all(2, b"msgxctl: unexpected recvmsg_x() count\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 5;
    }

    if rx_hdrs[0].msg_datalen != 5
        || rx_hdrs[0].msg_flags != 0
        || &rx_buf0[..5] != b"alpha"
        || rx_hdrs[1].msg_datalen != 11
        || rx_hdrs[1].msg_flags != 0
        || &rx_buf1[..11] != b"bravo-batch"
        || rx_hdrs[2].msg_flags != MSG_TRUNC_DARWIN
        || rx_hdrs[2].msg_datalen != 7
        || &rx_buf2[..7] != b"charlie"
    {
        write_all(2, b"msgxctl: recvmsg_x() payload or MSG_TRUNC mismatch\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 6;
    }

    // 4. Trigger NECP Network Agent UUID via `#490 netagent_trigger` & verify zero-UUID -> `EINVAL`
    let agent_uuid: [u8; 16] = [
        0x4E, 0x45, 0x43, 0x50, 0x00, 0x87, 0x4A, 0x11, 0x9B, 0x22, 0x52, 0x58, 0x4E, 0x55, 0x16,
        0x20,
    ];
    let Ok((trig_rc, _)) = bsd_syscall6(
        SYS_NETAGENT_TRIGGER,
        agent_uuid.as_ptr() as u64,
        agent_uuid.len() as u64,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"msgxctl: netagent_trigger() failed\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 7;
    };
    if trig_rc != 0 {
        write_all(2, b"msgxctl: netagent_trigger() non-zero return\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 8;
    }

    let zero_uuid = [0u8; 16];
    if bsd_syscall6(
        SYS_NETAGENT_TRIGGER,
        zero_uuid.as_ptr() as u64,
        zero_uuid.len() as u64,
        0,
        0,
        0,
        0,
    ) != Err(EINVAL)
    {
        write_all(2, b"msgxctl: zero UUID did not return EINVAL\n");
        close_pair(pipe_rfd, pipe_wfd);
        return 9;
    }

    // 5. Close pipe FDs and query `sysctl [1, 168]` (`kern.sock_batch_summary`)
    close_pair(pipe_rfd, pipe_wfd);

    let mib: [i32; 2] = [CTL_KERN, KERN_SOCK_BATCH_SUMMARY_OID];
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
        write_all(2, b"msgxctl: sysctl [1, 168] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"send_x_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"recv_x_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tx_msgs=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"rx_msgs=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"tx_bytes=").unwrap_or(0) < 37
        || parse_kv_u64(summary, b"rx_bytes=").unwrap_or(0) < 23
        || parse_kv_u64(summary, b"trunc_msgs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"netagent_triggers=").unwrap_or(0) < 1
    {
        write_all(2, b"msgxctl: unexpected sock_batch_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"msgxctl: batch_tx=");
    append_u64(&mut out, &mut pos, tx_cnt);
    append_bytes(&mut out, &mut pos, b" batch_rx=");
    append_u64(&mut out, &mut pos, rx_cnt);
    append_bytes(&mut out, &mut pos, b" msg_trunc=OK netagent=OK ");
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
