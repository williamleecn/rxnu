#![no_std]
#![no_main]

//! `/usr/bin/machsyncctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach Synchronous IPC Turnstile Link, Transitive QoS Override Cycle-Detection Guard,
//! Direct Thread Quantum Handoff & Single-Use `send_once` Reply Capability (`/dev/machsynclink`)
//! Verification Utility (Stage M186, `v36.1.0`):
//! 1. Opens `/dev/machsynclink` (`O_RDWR = 2`).
//! 2. Calls `MSYNC_IOC_CHAIN_CONTROL` (`0xC030_5301`, `48` bytes):
//!    - Binds edge `client_tid = 101 -> server_tid = 202` (`op = 1`, `client_qos = 37`,
//!      `server_base_qos = 21`), verifying `out_effective_server_qos == 37` and saving
//!      `[24..32] send_once_token`.
//!    - Attempts cycle `202 -> 101` (`op = 1`, `client_tid = 202`, `server_tid = 101`,
//!      `client_qos = 37`, `server_base_qos = 37`), verifying `ioctl < 0` (`EDEADLK` cycle guard).
//! 3. Calls `MSYNC_IOC_DIRECT_HANDOFF` (`0xC028_5302`, `40` bytes) with `client_tid = 101`,
//!    `server_tid = 202`, `donated_quantum_us = 4_000`, `server_waiting = 1`, and
//!    `send_once_token = token`, verifying `out_direct_handoff_ok == 1` and
//!    `out_granted_quantum_us == 4_000`.
//! 4. Redeems `COMPLETE_REPLY_ONCE` (`MSYNC_IOC_CHAIN_CONTROL`, `op = 2`, `send_once_token = token`),
//!    verifying `ioctl == 0`, then replays the same `token` a second time (`op = 2`), verifying
//!    `ioctl < 0` (`EPERM` anti-replay).
//! 5. Queries `sysctlbyname("kern.mach_sync_ipc_link_summary")` (`[1, 267]` fallback), closes `fd`,
//!    prints:
//!    `machsyncctl: direct_handoff=OK cycle_guard=EDEADLK <sysctl_summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID: i32 = 267;
const SYSCTL_MACH_SYNC_IPC_LINK_SUMMARY: &[u8] = b"kern.mach_sync_ipc_link_summary";

const DEV_MACHSYNCLINK_CSTR: &[u8] = b"/dev/machsynclink\0";

const MSYNC_IOC_CHAIN_CONTROL: u64 = 0xC030_5301;
const MSYNC_IOC_DIRECT_HANDOFF: u64 = 0xC028_5302;

const MSYNC_CHAIN_CONTROL_WIRE_LEN: usize = 48;
const MSYNC_DIRECT_HANDOFF_WIRE_LEN: usize = 40;

const MSYNC_OP_BIND_EDGE: u32 = 1;
const MSYNC_OP_COMPLETE_REPLY_ONCE: u32 = 2;

const TEST_CLIENT_TID: u32 = 101;
const TEST_SERVER_TID: u32 = 202;
const TEST_CLIENT_QOS: u32 = 37;
const TEST_SERVER_BASE_QOS: u32 = 21;
const TEST_DONATED_QUANTUM_US: u32 = 4_000;
const TEST_SERVER_WAITING: u32 = 1;

fn encode_chain_control_wire(
    op: u32,
    client_tid: u32,
    server_tid: u32,
    client_qos: u32,
    server_base_qos: u32,
    flags: u32,
    send_once_token: u64,
) -> [u8; MSYNC_CHAIN_CONTROL_WIRE_LEN] {
    let mut out = [0u8; MSYNC_CHAIN_CONTROL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&client_tid.to_le_bytes());
    out[8..12].copy_from_slice(&server_tid.to_le_bytes());
    out[12..16].copy_from_slice(&client_qos.to_le_bytes());
    out[16..20].copy_from_slice(&server_base_qos.to_le_bytes());
    out[20..24].copy_from_slice(&flags.to_le_bytes());
    out[24..32].copy_from_slice(&send_once_token.to_le_bytes());
    out
}

fn decode_chain_send_once_token(raw: &[u8; MSYNC_CHAIN_CONTROL_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_chain_out_effective_server_qos(raw: &[u8; MSYNC_CHAIN_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn encode_direct_handoff_wire(
    client_tid: u32,
    server_tid: u32,
    donated_quantum_us: u32,
    server_waiting: u32,
    send_once_token: u64,
) -> [u8; MSYNC_DIRECT_HANDOFF_WIRE_LEN] {
    let mut out = [0u8; MSYNC_DIRECT_HANDOFF_WIRE_LEN];
    out[0..4].copy_from_slice(&client_tid.to_le_bytes());
    out[4..8].copy_from_slice(&server_tid.to_le_bytes());
    out[8..12].copy_from_slice(&donated_quantum_us.to_le_bytes());
    out[12..16].copy_from_slice(&server_waiting.to_le_bytes());
    out[16..24].copy_from_slice(&send_once_token.to_le_bytes());
    out
}

fn decode_handoff_out_direct_handoff_ok(raw: &[u8; MSYNC_DIRECT_HANDOFF_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_handoff_out_granted_quantum_us(raw: &[u8; MSYNC_DIRECT_HANDOFF_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machsyncctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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
        Ok(rax)
    }
}

fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

#[no_mangle]
pub unsafe extern "C" fn machsyncctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machsynclink (O_RDWR = 2).
    let fd = match open_dev(DEV_MACHSYNCLINK_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"machsyncctl: open /dev/machsynclink failed\n");
            return 1;
        }
    };

    // 2.1 Bind edge client_tid = 101 -> server_tid = 202 (op = 1, client_qos = 37, server_base_qos = 21).
    let mut bind_edge = encode_chain_control_wire(
        MSYNC_OP_BIND_EDGE,
        TEST_CLIENT_TID,
        TEST_SERVER_TID,
        TEST_CLIENT_QOS,
        TEST_SERVER_BASE_QOS,
        0,
        0,
    );
    if ioctl_rc(fd, MSYNC_IOC_CHAIN_CONTROL, &mut bind_edge) != 0
        || decode_chain_out_effective_server_qos(&bind_edge) != TEST_CLIENT_QOS
    {
        let _ = close_fd(fd);
        write_str(2, b"machsyncctl: bind edge 101 -> 202 QoS propagation failed\n");
        return 2;
    }
    let token = decode_chain_send_once_token(&bind_edge);

    // 2.2 Attempt cycle 202 -> 101 (op = 1, client_tid = 202, server_tid = 101, client_qos = 37, server_base_qos = 37).
    let mut cycle_edge = encode_chain_control_wire(
        MSYNC_OP_BIND_EDGE,
        TEST_SERVER_TID,
        TEST_CLIENT_TID,
        TEST_CLIENT_QOS,
        TEST_CLIENT_QOS,
        0,
        0,
    );
    if ioctl_rc(fd, MSYNC_IOC_CHAIN_CONTROL, &mut cycle_edge) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"machsyncctl: cycle 202 -> 101 was not rejected with EDEADLK\n");
        return 3;
    }

    // 3. Direct handoff (client_tid = 101, server_tid = 202, donated_quantum_us = 4_000, server_waiting = 1, send_once_token = token).
    let mut handoff = encode_direct_handoff_wire(
        TEST_CLIENT_TID,
        TEST_SERVER_TID,
        TEST_DONATED_QUANTUM_US,
        TEST_SERVER_WAITING,
        token,
    );
    if ioctl_rc(fd, MSYNC_IOC_DIRECT_HANDOFF, &mut handoff) != 0
        || decode_handoff_out_direct_handoff_ok(&handoff) != 1
        || decode_handoff_out_granted_quantum_us(&handoff) != TEST_DONATED_QUANTUM_US
    {
        let _ = close_fd(fd);
        write_str(2, b"machsyncctl: MSYNC_IOC_DIRECT_HANDOFF check failed\n");
        return 4;
    }

    // 4. Redeem COMPLETE_REPLY_ONCE (MSYNC_IOC_CHAIN_CONTROL op = 2, send_once_token = token): verify ioctl == 0.
    let mut redeem_once = encode_chain_control_wire(
        MSYNC_OP_COMPLETE_REPLY_ONCE,
        TEST_CLIENT_TID,
        TEST_SERVER_TID,
        TEST_CLIENT_QOS,
        TEST_SERVER_BASE_QOS,
        0,
        token,
    );
    if ioctl_rc(fd, MSYNC_IOC_CHAIN_CONTROL, &mut redeem_once) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machsyncctl: COMPLETE_REPLY_ONCE redemption failed\n");
        return 5;
    }

    // 5. Replay the same token a second time (op = 2): verify ioctl < 0 (EPERM anti-replay).
    let mut replay_once = encode_chain_control_wire(
        MSYNC_OP_COMPLETE_REPLY_ONCE,
        TEST_CLIENT_TID,
        TEST_SERVER_TID,
        TEST_CLIENT_QOS,
        TEST_SERVER_BASE_QOS,
        0,
        token,
    );
    if ioctl_rc(fd, MSYNC_IOC_CHAIN_CONTROL, &mut replay_once) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"machsyncctl: replayed send_once_token was not rejected\n");
        return 6;
    }

    // 6. Read sysctlbyname("kern.mach_sync_ipc_link_summary") ([1, 267] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_MACH_SYNC_IPC_LINK_SUMMARY,
        KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"machsyncctl: sysctlbyname kern.mach_sync_ipc_link_summary failed\n",
            );
            return 7;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"machsyncctl: close /dev/machsynclink failed\n");
        return 8;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"machsyncctl: empty mach_sync_ipc_link_summary telemetry\n",
        );
        return 9;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machsyncctl: direct_handoff=OK cycle_guard=EDEADLK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
