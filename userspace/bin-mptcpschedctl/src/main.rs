#![no_std]
#![no_main]

//! `/usr/bin/mptcpschedctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin `AF_MULTIPATH` `MPTCP` RFC 8684 `BLEST` HoL-Blocking-Aware Subflow Scheduler, L4S
//! `ECT(1)` Preservation & `ADD_ADDR` / `MP_PRIO` Keyed `HMAC` Anti-Hijack Failover
//! (`/dev/mptcpsched`) Verification Utility (Stage M182, `v35.2.0`):
//! 1. Opens `/dev/mptcpsched` (`O_RDWR = 2`).
//! 2. Exercises `MPSCHED_IOC_SELECT_SEND` (`0xC030_4D01`, `48` bytes):
//!    - Fast subflow open (`policy = 2` `BLEST`, `fast_rtt_us = 10_000`, `slow_rtt_us = 120_000`,
//!      `fast_cwnd = 16384`, `slow_cwnd = 16384`, `send_win = 32768`, `payload = 4096`,
//!      `flags = 0x7`), verifying `out_chosen_subflow == 1` (`FAST`) and `out_ect1_preserved == 1`.
//!    - Fast cwnd full + HoL-blocking slow link (`fast_cwnd = 0`, `slow_cwnd = 16384`,
//!      `send_win = 16384`, `payload = 4096`, `4096 * 12 = 49152 > 16384`), verifying
//!      `out_chosen_subflow == 3` (`WAIT_FAST_BLEST`) and `out_hol_avoided == 1`.
//! 3. Exercises `MPSCHED_IOC_ADDR_PRIO` (`0xC028_4D02`, `40` bytes):
//!    - Issues `ADD_ADDR` `HMAC` (`op = 1`, `session_id = 7`, `addr_id = 2`,
//!      `addr_v6_hash = 0x2001_0DB8_0182_0002`), capturing `[24..32] hmac_tag`.
//!    - Verifies & applies `MP_PRIO` (`op = 2`, valid `hmac_tag`, `backup_prio = 1`), verifying
//!      `out_failovers == 1`.
//!    - Rejects corrupted `hmac_tag ^ 0xDEAD` (`op = 2`), verifying `Err(ERRNO_EPERM)` (`1`).
//! 4. Queries `sysctlbyname("kern.net_mptcp_blest_summary")`, closes `fd`, prints:
//!    `mptcpschedctl: blest_hol=OK add_addr_hmac=OK <sysctl_summary> status=OK\n` and exits `0`.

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
const ERRNO_EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const KERN_NET_MPTCP_BLEST_SUMMARY_OID: i32 = 263;
const SYSCTL_NET_MPTCP_BLEST_SUMMARY: &[u8] = b"kern.net_mptcp_blest_summary";

const DEV_MPTCPSCHED_CSTR: &[u8] = b"/dev/mptcpsched\0";

const MPSCHED_IOC_SELECT_SEND: u64 = 0xC030_4D01;
const MPSCHED_IOC_ADDR_PRIO: u64 = 0xC028_4D02;

const MPSCHED_SELECT_SEND_WIRE_LEN: usize = 48;
const MPSCHED_ADDR_PRIO_WIRE_LEN: usize = 40;

const MPTCP_SCHED_BLEST: u32 = 2;
const SUBFLOW_FLAGS_FAST_SLOW_ECT1: u32 = 0x7;

const CHOSEN_SUBFLOW_FAST: u32 = 1;
const CHOSEN_SUBFLOW_WAIT_FAST_BLEST: u32 = 3;

const TEST_FAST_RTT_US: u32 = 10_000;
const TEST_SLOW_RTT_US: u32 = 120_000;
const TEST_CWND_OPEN_BYTES: u32 = 16_384;
const TEST_SEND_WIN_OPEN_BYTES: u32 = 32_768;
const TEST_SEND_WIN_TIGHT_BYTES: u32 = 16_384;
const TEST_PAYLOAD_BYTES: u32 = 4_096;

const MPSCHED_OP_ISSUE_ADD_ADDR_HMAC: u32 = 1;
const MPSCHED_OP_VERIFY_AND_PRIO: u32 = 2;

const TEST_SESSION_ID: u32 = 7;
const TEST_ADDR_ID: u32 = 2;
const TEST_BACKUP_PRIO_DEMOTED: u32 = 1;
const TEST_ADDR_V6_HASH: u64 = 0x2001_0DB8_0182_0002;
const CORRUPT_HMAC_XOR_MASK: u64 = 0xDEAD;

#[allow(clippy::too_many_arguments)]
fn encode_select_send_wire(
    policy: u32,
    fast_rtt_us: u32,
    slow_rtt_us: u32,
    fast_cwnd_free_bytes: u32,
    slow_cwnd_free_bytes: u32,
    send_window_free_bytes: u32,
    payload_bytes: u32,
    subflow_flags: u32,
) -> [u8; MPSCHED_SELECT_SEND_WIRE_LEN] {
    let mut out = [0u8; MPSCHED_SELECT_SEND_WIRE_LEN];
    out[0..4].copy_from_slice(&policy.to_le_bytes());
    out[4..8].copy_from_slice(&fast_rtt_us.to_le_bytes());
    out[8..12].copy_from_slice(&slow_rtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&fast_cwnd_free_bytes.to_le_bytes());
    out[16..20].copy_from_slice(&slow_cwnd_free_bytes.to_le_bytes());
    out[20..24].copy_from_slice(&send_window_free_bytes.to_le_bytes());
    out[24..28].copy_from_slice(&payload_bytes.to_le_bytes());
    out[28..32].copy_from_slice(&subflow_flags.to_le_bytes());
    out
}

fn decode_select_out_chosen_subflow(raw: &[u8; MPSCHED_SELECT_SEND_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_select_out_hol_avoided(raw: &[u8; MPSCHED_SELECT_SEND_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn decode_select_out_ect1_preserved(raw: &[u8; MPSCHED_SELECT_SEND_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

fn encode_addr_prio_wire(
    op: u32,
    session_id: u32,
    addr_id: u32,
    backup_prio: u32,
    addr_v6_hash: u64,
    hmac_tag: u64,
) -> [u8; MPSCHED_ADDR_PRIO_WIRE_LEN] {
    let mut out = [0u8; MPSCHED_ADDR_PRIO_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&session_id.to_le_bytes());
    out[8..12].copy_from_slice(&addr_id.to_le_bytes());
    out[12..16].copy_from_slice(&backup_prio.to_le_bytes());
    out[16..24].copy_from_slice(&addr_v6_hash.to_le_bytes());
    out[24..32].copy_from_slice(&hmac_tag.to_le_bytes());
    out
}

fn decode_addr_hmac_tag(raw: &[u8; MPSCHED_ADDR_PRIO_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_addr_out_failovers(raw: &[u8; MPSCHED_ADDR_PRIO_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call mptcpschedctl_entry",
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

fn ioctl_buf(fd: u64, req: u64, buf: &mut [u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) }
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
pub unsafe extern "C" fn mptcpschedctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/mptcpsched (O_RDWR = 2).
    let fd = match open_dev(DEV_MPTCPSCHED_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"mptcpschedctl: open /dev/mptcpsched failed\n");
            return 1;
        }
    };

    // 2.1 Fast subflow open -> out_chosen_subflow == 1 (FAST), out_ect1_preserved == 1.
    let mut fast_open = encode_select_send_wire(
        MPTCP_SCHED_BLEST,
        TEST_FAST_RTT_US,
        TEST_SLOW_RTT_US,
        TEST_CWND_OPEN_BYTES,
        TEST_CWND_OPEN_BYTES,
        TEST_SEND_WIN_OPEN_BYTES,
        TEST_PAYLOAD_BYTES,
        SUBFLOW_FLAGS_FAST_SLOW_ECT1,
    );
    if ioctl_buf(fd, MPSCHED_IOC_SELECT_SEND, &mut fast_open).is_err()
        || decode_select_out_chosen_subflow(&fast_open) != CHOSEN_SUBFLOW_FAST
        || decode_select_out_ect1_preserved(&fast_open) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"mptcpschedctl: fast subflow open BLEST check failed\n");
        return 2;
    }

    // 2.2 Fast cwnd full + HoL-blocking slow link -> out_chosen_subflow == 3 (WAIT_FAST_BLEST), out_hol_avoided == 1.
    let mut hol_wait = encode_select_send_wire(
        MPTCP_SCHED_BLEST,
        TEST_FAST_RTT_US,
        TEST_SLOW_RTT_US,
        0,
        TEST_CWND_OPEN_BYTES,
        TEST_SEND_WIN_TIGHT_BYTES,
        TEST_PAYLOAD_BYTES,
        SUBFLOW_FLAGS_FAST_SLOW_ECT1,
    );
    if ioctl_buf(fd, MPSCHED_IOC_SELECT_SEND, &mut hol_wait).is_err()
        || decode_select_out_chosen_subflow(&hol_wait) != CHOSEN_SUBFLOW_WAIT_FAST_BLEST
        || decode_select_out_hol_avoided(&hol_wait) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"mptcpschedctl: BLEST HoL-avoidance check failed\n");
        return 3;
    }

    // 3.1 Issue ADD_ADDR HMAC (op = 1, session_id = 7, addr_id = 2, addr_v6_hash = 0x2001_0DB8_0182_0002).
    let mut issue_hmac = encode_addr_prio_wire(
        MPSCHED_OP_ISSUE_ADD_ADDR_HMAC,
        TEST_SESSION_ID,
        TEST_ADDR_ID,
        0,
        TEST_ADDR_V6_HASH,
        0,
    );
    if ioctl_buf(fd, MPSCHED_IOC_ADDR_PRIO, &mut issue_hmac).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"mptcpschedctl: ISSUE_ADD_ADDR_HMAC failed\n");
        return 4;
    }
    let hmac_tag = decode_addr_hmac_tag(&issue_hmac);
    if hmac_tag == 0 {
        let _ = close_fd(fd);
        write_str(2, b"mptcpschedctl: issued zero ADD_ADDR hmac_tag\n");
        return 5;
    }

    // 3.2 Verify valid hmac_tag + MP_PRIO backup_prio = 1 -> out_failovers == 1.
    let mut verify_ok = encode_addr_prio_wire(
        MPSCHED_OP_VERIFY_AND_PRIO,
        TEST_SESSION_ID,
        TEST_ADDR_ID,
        TEST_BACKUP_PRIO_DEMOTED,
        TEST_ADDR_V6_HASH,
        hmac_tag,
    );
    if ioctl_buf(fd, MPSCHED_IOC_ADDR_PRIO, &mut verify_ok).is_err()
        || decode_addr_out_failovers(&verify_ok) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"mptcpschedctl: VERIFY_AND_PRIO failover check failed\n");
        return 6;
    }

    // 3.3 Corrupted hmac_tag ^ 0xDEAD -> Err(ERRNO_EPERM) anti-hijack rejection.
    let mut verify_bad = encode_addr_prio_wire(
        MPSCHED_OP_VERIFY_AND_PRIO,
        TEST_SESSION_ID,
        TEST_ADDR_ID,
        TEST_BACKUP_PRIO_DEMOTED,
        TEST_ADDR_V6_HASH,
        hmac_tag ^ CORRUPT_HMAC_XOR_MASK,
    );
    if ioctl_buf(fd, MPSCHED_IOC_ADDR_PRIO, &mut verify_bad) != Err(ERRNO_EPERM) {
        let _ = close_fd(fd);
        write_str(
            2,
            b"mptcpschedctl: corrupted ADD_ADDR HMAC did not fail with EPERM\n",
        );
        return 7;
    }

    // 4. Read sysctlbyname("kern.net_mptcp_blest_summary"), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_NET_MPTCP_BLEST_SUMMARY,
        KERN_NET_MPTCP_BLEST_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"mptcpschedctl: sysctlbyname kern.net_mptcp_blest_summary failed\n",
            );
            return 8;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"mptcpschedctl: close /dev/mptcpsched failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"mptcpschedctl: empty net_mptcp_blest_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"mptcpschedctl: blest_hol=OK add_addr_hmac=OK ",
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
