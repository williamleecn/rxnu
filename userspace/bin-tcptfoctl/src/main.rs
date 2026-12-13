#![no_std]
#![no_main]

//! `/usr/bin/tcptfoctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin BSD TCP Fast Open (`RFC 7413`) Dual-Epoch SipHash Cookie Rotation & `0-RTT` SYN Replay
//! Guard (`/dev/tcptfo`) Verification Utility (Stage M202, `v39.2.0`):
//! 1. Opens `/dev/tcptfo` (`O_RDWR = 2`).
//! 2. `ISSUE_COOKIE` (`TCPTFO_IOC_ISSUE_ROTATE = 0xC030_5401`, `op = 1`, `listener_id = 202`,
//!    `server_port = 443`, `client_net_hash = 0x0A00_0901_0000_00C9`,
//!    `key_material_xor = 0x5446_4F31_2026_0202`) -> saves `cookie_e1` (`!= 0`).
//! 3. `ROTATE_EPOCH_KEY` (`op = 2`, `listener_id = 202`, `server_port = 443`,
//!    `client_net_hash = 0x0A00_0901_0000_00C9`, `key_material_xor = 0x5446_4F32_9988_7766`) ->
//!    saves `cookie_e2` (`!= 0`, `out_key_rotations >= 1`).
//! 4. Verifies grace-epoch `cookie_e1` (`TCPTFO_IOC_VERIFY_0RTT = 0xC028_5402`,
//!    `syn_isn = 10000`, `ts_val = 7000`, `server_port = 443`, `payload_len = 512`) ->
//!    `ioctl == 0`, `out_verdict == 2`.
//! 5. Verifies current-epoch `cookie_e2` (`syn_isn = 20000`, `ts_val = 7001`,
//!    `server_port = 443`, `payload_len = 512`) -> `ioctl == 0`, `out_verdict == 1`.
//! 6. Replays identical `0-RTT` packet (`syn_isn = 20000`, `ts_val = 7001`, `cookie64 = cookie_e2`)
//!    -> `ioctl < 0` (`EPERM` replay drop).
//! 7. Sends forged cookie (`cookie64 = cookie_e2 ^ 0xFF`, `syn_isn = 30000`, `ts_val = 7002`) ->
//!    `ioctl < 0` (`EPERM` fallback).
//! 8. Queries `sysctlbyname("kern.net_tcp_tfo_cookie_summary")` (`[1, 283]` fallback), closes `fd`,
//!    prints:
//!    `tcptfoctl: dual_epoch_cookie=OK zero_rtt_replay_guard=EPERM <summary> status=OK\n`
//!    and exits `0`.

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
const KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID: i32 = 283;
const SYSCTL_NET_TCP_TFO_COOKIE_SUMMARY: &[u8] = b"kern.net_tcp_tfo_cookie_summary";

const DEV_TCPTFO_CSTR: &[u8] = b"/dev/tcptfo\0";

const TCPTFO_IOC_ISSUE_ROTATE: u64 = 0xC030_5401;
const TCPTFO_IOC_VERIFY_0RTT: u64 = 0xC028_5402;

const TCPTFO_ISSUE_WIRE_LEN: usize = 48;
const TCPTFO_VERIFY_WIRE_LEN: usize = 40;

const TCPTFO_OP_ISSUE_COOKIE: u32 = 1;
const TCPTFO_OP_ROTATE_EPOCH_KEY: u32 = 2;

const TEST_LISTENER_ID: u32 = 202;
const TEST_SERVER_PORT: u16 = 443;
const TEST_PAYLOAD_LEN: u16 = 512;
const TEST_CLIENT_NET_HASH: u64 = 0x0A00_0901_0000_00C9;

const KEY_MATERIAL_E1: u64 = 0x5446_4F31_2026_0202;
const KEY_MATERIAL_E2: u64 = 0x5446_4F32_9988_7766;

const SYN_ISN_GRACE: u32 = 10_000;
const TS_VAL_GRACE: u32 = 7_000;

const SYN_ISN_CURRENT: u32 = 20_000;
const TS_VAL_CURRENT: u32 = 7_001;

const SYN_ISN_FORGED: u32 = 30_000;
const TS_VAL_FORGED: u32 = 7_002;

const VERDICT_CURRENT_EPOCH: u32 = 1;
const VERDICT_GRACE_EPOCH: u32 = 2;

fn encode_issue_rotate_wire(
    op: u32,
    listener_id: u32,
    server_port: u16,
    flags: u16,
    client_net_hash: u64,
    key_material_xor: u64,
) -> [u8; TCPTFO_ISSUE_WIRE_LEN] {
    let mut out = [0u8; TCPTFO_ISSUE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&listener_id.to_le_bytes());
    out[8..10].copy_from_slice(&server_port.to_le_bytes());
    out[10..12].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&client_net_hash.to_le_bytes());
    out[24..32].copy_from_slice(&key_material_xor.to_le_bytes());
    out
}

fn decode_issue_out_cookie64(raw: &[u8; TCPTFO_ISSUE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn decode_issue_out_key_rotations(raw: &[u8; TCPTFO_ISSUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

fn encode_verify_0rtt_wire(
    listener_id: u32,
    syn_isn: u32,
    ts_val: u32,
    server_port: u16,
    payload_len: u16,
    client_net_hash: u64,
    cookie64: u64,
) -> [u8; TCPTFO_VERIFY_WIRE_LEN] {
    let mut out = [0u8; TCPTFO_VERIFY_WIRE_LEN];
    out[0..4].copy_from_slice(&listener_id.to_le_bytes());
    out[4..8].copy_from_slice(&syn_isn.to_le_bytes());
    out[8..12].copy_from_slice(&ts_val.to_le_bytes());
    out[12..14].copy_from_slice(&server_port.to_le_bytes());
    out[14..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..24].copy_from_slice(&client_net_hash.to_le_bytes());
    out[24..32].copy_from_slice(&cookie64.to_le_bytes());
    out
}

fn decode_verify_out_verdict(raw: &[u8; TCPTFO_VERIFY_WIRE_LEN]) -> u32 {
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
    "call tcptfoctl_entry",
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
pub unsafe extern "C" fn tcptfoctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/tcptfo (O_RDWR = 2).
    let fd = match open_dev(DEV_TCPTFO_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"tcptfoctl: open /dev/tcptfo failed\n");
            return 1;
        }
    };

    // 2. ISSUE_COOKIE (op = 1, listener_id = 202, server_port = 443).
    let mut issue_req = encode_issue_rotate_wire(
        TCPTFO_OP_ISSUE_COOKIE,
        TEST_LISTENER_ID,
        TEST_SERVER_PORT,
        0,
        TEST_CLIENT_NET_HASH,
        KEY_MATERIAL_E1,
    );
    if ioctl_rc(fd, TCPTFO_IOC_ISSUE_ROTATE, &mut issue_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: ISSUE_COOKIE failed\n");
        return 2;
    }
    let cookie_e1 = decode_issue_out_cookie64(&issue_req);
    if cookie_e1 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: invalid zero cookie_e1\n");
        return 3;
    }

    // 3. ROTATE_EPOCH_KEY (op = 2, listener_id = 202, server_port = 443) -> out_key_rotations >= 1.
    let mut rotate_req = encode_issue_rotate_wire(
        TCPTFO_OP_ROTATE_EPOCH_KEY,
        TEST_LISTENER_ID,
        TEST_SERVER_PORT,
        0,
        TEST_CLIENT_NET_HASH,
        KEY_MATERIAL_E2,
    );
    if ioctl_rc(fd, TCPTFO_IOC_ISSUE_ROTATE, &mut rotate_req) != 0
        || decode_issue_out_key_rotations(&rotate_req) < 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: ROTATE_EPOCH_KEY failed\n");
        return 4;
    }
    let cookie_e2 = decode_issue_out_cookie64(&rotate_req);
    if cookie_e2 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: invalid zero cookie_e2\n");
        return 5;
    }

    // 4. Verify grace-epoch cookie_e1 -> ioctl == 0, out_verdict == 2.
    let mut verify_grace = encode_verify_0rtt_wire(
        TEST_LISTENER_ID,
        SYN_ISN_GRACE,
        TS_VAL_GRACE,
        TEST_SERVER_PORT,
        TEST_PAYLOAD_LEN,
        TEST_CLIENT_NET_HASH,
        cookie_e1,
    );
    if ioctl_rc(fd, TCPTFO_IOC_VERIFY_0RTT, &mut verify_grace) != 0
        || decode_verify_out_verdict(&verify_grace) != VERDICT_GRACE_EPOCH
    {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: grace-epoch cookie_e1 verification failed\n");
        return 6;
    }

    // 5. Verify current-epoch cookie_e2 -> ioctl == 0, out_verdict == 1.
    let mut verify_curr = encode_verify_0rtt_wire(
        TEST_LISTENER_ID,
        SYN_ISN_CURRENT,
        TS_VAL_CURRENT,
        TEST_SERVER_PORT,
        TEST_PAYLOAD_LEN,
        TEST_CLIENT_NET_HASH,
        cookie_e2,
    );
    if ioctl_rc(fd, TCPTFO_IOC_VERIFY_0RTT, &mut verify_curr) != 0
        || decode_verify_out_verdict(&verify_curr) != VERDICT_CURRENT_EPOCH
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"tcptfoctl: current-epoch cookie_e2 verification failed\n",
        );
        return 7;
    }

    // 6. Replay identical 0-RTT packet (syn_isn = 20000, ts_val = 7001, cookie64 = cookie_e2) -> ioctl < 0 (EPERM).
    let mut replay_req = encode_verify_0rtt_wire(
        TEST_LISTENER_ID,
        SYN_ISN_CURRENT,
        TS_VAL_CURRENT,
        TEST_SERVER_PORT,
        TEST_PAYLOAD_LEN,
        TEST_CLIENT_NET_HASH,
        cookie_e2,
    );
    if ioctl_rc(fd, TCPTFO_IOC_VERIFY_0RTT, &mut replay_req) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: replayed 0-RTT packet was not rejected\n");
        return 8;
    }

    // 7. Send forged cookie (cookie64 = cookie_e2 ^ 0xFF, syn_isn = 30000, ts_val = 7002) -> ioctl < 0 (EPERM).
    let mut forged_req = encode_verify_0rtt_wire(
        TEST_LISTENER_ID,
        SYN_ISN_FORGED,
        TS_VAL_FORGED,
        TEST_SERVER_PORT,
        TEST_PAYLOAD_LEN,
        TEST_CLIENT_NET_HASH,
        cookie_e2 ^ 0xFF,
    );
    if ioctl_rc(fd, TCPTFO_IOC_VERIFY_0RTT, &mut forged_req) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcptfoctl: forged TFO cookie was not rejected\n");
        return 9;
    }

    // 8. Read sysctlbyname("kern.net_tcp_tfo_cookie_summary") ([1, 283] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_NET_TCP_TFO_COOKIE_SUMMARY,
        KERN_NET_TCP_TFO_COOKIE_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"tcptfoctl: sysctlbyname kern.net_tcp_tfo_cookie_summary failed\n",
            );
            return 10;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"tcptfoctl: close /dev/tcptfo failed\n");
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(2, b"tcptfoctl: empty net_tcp_tfo_cookie_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"tcptfoctl: dual_epoch_cookie=OK zero_rtt_replay_guard=EPERM ",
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
