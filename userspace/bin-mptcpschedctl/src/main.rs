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

mod p65_ext;
use p65_ext::*;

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
