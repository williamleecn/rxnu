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

mod p65_ext;

use core::panic::PanicInfo;
use p65_ext::*;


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
