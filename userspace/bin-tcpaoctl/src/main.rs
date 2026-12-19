#![no_std]
#![no_main]

//! `/usr/bin/tcpaoctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin 24.2 / IETF RFC 5925 `TCP-AO` (`Kind = 29`, `HMAC-SHA256-96` Zero-Downtime `MKT`
//! Rotation & `SNE`) + RFC 7323 `PAWS-TSopt` & RFC 5961 Blind `RST` Spoof Guard (`/dev/tcpao`)
//! Verification Utility (Stage M197, `v38.2.0`):
//! 1. Opens `/dev/tcpao` (`O_RDWR = 2`).
//! 2. Exercises `TCPAO_IOC_MKT_CONTROL` (`0xC030_4101`, `48` bytes):
//!    - Installs primary MKT (`op = 1`, `conn_id = 197`, `send_key_id = 1`, `rnext_key_id = 2`,
//!      `sample_seg_flags = 0`, `sne_epoch = 1`, `mkt_secret_lo = 0x1122_3344_5566_7788`,
//!      `mkt_secret_hi = 0x99AA_BBCC_DDEE_FF01`), saving `mac_k1 = out_sample_mac64`.
//!    - Rotates MKT (`op = 2`, `conn_id = 197`, `send_key_id = 2`, `rnext_key_id = 1`,
//!      `sample_seg_flags = 0`, `sne_epoch = 1`, `mkt_secret_lo = 0xA1B2_C3D4_E5F6_0718`,
//!      `mkt_secret_hi = 0x192A_3B4C_5D6E_7F80`), saving `mac_k2 = out_sample_mac64` and verifying
//!      `out_mkt_rotations == 1`.
//! 3. Exercises `TCPAO_IOC_VERIFY_SEGMENT` (`0xC028_4102`, `40` bytes):
//!    - Verifies zero-downtime overlap accepts in-flight segment signed with rotated backup
//!      `key_id = 1` (`tcp_seq = 1000`, `ts_val = 5000`, `seg_flags = 0`, `mac64 = mac_k1`,
//!      `rcv_nxt = 1000`), verifying `ioctl == 0` and `out_accepted == 1`.
//!    - Verifies active `key_id = 2` (`tcp_seq = 1000`, `ts_val = 5000`, `seg_flags = 0`,
//!      `mac64 = mac_k2`, `rcv_nxt = 1000`), verifying `ioctl == 0`.
//!    - Verifies forged MAC (`mac64 = mac_k2 ^ 0xFF`) is rejected (`ioctl < 0`, `EPERM`) and
//!      stale `PAWS` timestamp (`ts_val = 4999`) is rejected (`ioctl < 0`).
//! 4. Queries `sysctlbyname("kern.net_tcp_ao_paws_summary")` (`[1, 278]` fallback), closes `fd`,
//!    prints:
//!    `tcpaoctl: mkt_rotation=OK mac96_guard=EPERM <sysctl_summary> status=OK\n` and exits `0`.

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call tcpaoctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn tcpaoctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/tcpao (O_RDWR = 2).
    let fd = match open_dev(DEV_TCPAO_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"tcpaoctl: open /dev/tcpao failed\n");
            return 1;
        }
    };

    // 2.1 Install primary MKT (op = 1, conn_id = 197, send_key_id = 1, rnext_key_id = 2).
    let mut install_req = encode_mkt_control_wire(
        TCPAO_OP_INSTALL_MKT,
        TEST_CONN_ID,
        KEY_ID_1,
        KEY_ID_2,
        0,
        TEST_SNE_EPOCH,
        MKT1_SECRET_LO,
        MKT1_SECRET_HI,
    );
    if ioctl_rc(fd, TCPAO_IOC_MKT_CONTROL, &mut install_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: install primary MKT failed\n");
        return 2;
    }
    let mac_k1 = decode_mkt_out_sample_mac64(&install_req);
    if mac_k1 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: invalid zero mac_k1\n");
        return 3;
    }

    // 2.2 Rotate MKT (op = 2, conn_id = 197, send_key_id = 2, rnext_key_id = 1), verify out_mkt_rotations == 1.
    let mut rotate_req = encode_mkt_control_wire(
        TCPAO_OP_ROTATE_RNEXT,
        TEST_CONN_ID,
        KEY_ID_2,
        KEY_ID_1,
        0,
        TEST_SNE_EPOCH,
        MKT2_SECRET_LO,
        MKT2_SECRET_HI,
    );
    if ioctl_rc(fd, TCPAO_IOC_MKT_CONTROL, &mut rotate_req) != 0
        || decode_mkt_out_mkt_rotations(&rotate_req) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: zero-downtime MKT rotation check failed\n");
        return 4;
    }
    let mac_k2 = decode_mkt_out_sample_mac64(&rotate_req);
    if mac_k2 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: invalid zero mac_k2\n");
        return 5;
    }

    // 3.1 Verify zero-downtime overlap accepts in-flight segment signed with rotated backup key_id = 1.
    let mut seg_k1 = encode_verify_segment_wire(
        TEST_CONN_ID,
        TEST_TCP_SEQ,
        TEST_TS_VAL,
        KEY_ID_1,
        0,
        mac_k1,
        TEST_RCV_NXT,
    );
    if ioctl_rc(fd, TCPAO_IOC_VERIFY_SEGMENT, &mut seg_k1) != 0
        || decode_verify_out_accepted(&seg_k1) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: backup key_id=1 overlap segment rejected\n");
        return 6;
    }

    // 3.2 Verify active key_id = 2 segment is accepted.
    let mut seg_k2 = encode_verify_segment_wire(
        TEST_CONN_ID,
        TEST_TCP_SEQ,
        TEST_TS_VAL,
        KEY_ID_2,
        0,
        mac_k2,
        TEST_RCV_NXT,
    );
    if ioctl_rc(fd, TCPAO_IOC_VERIFY_SEGMENT, &mut seg_k2) != 0
        || decode_verify_out_accepted(&seg_k2) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: active key_id=2 segment rejected\n");
        return 7;
    }

    // 3.3 Verify forged MAC (mac64 = mac_k2 ^ 0xFF) is rejected (ioctl < 0, EPERM).
    let mut forged_seg = encode_verify_segment_wire(
        TEST_CONN_ID,
        TEST_TCP_SEQ,
        TEST_TS_VAL,
        KEY_ID_2,
        0,
        mac_k2 ^ 0xFF,
        TEST_RCV_NXT,
    );
    if ioctl_rc(fd, TCPAO_IOC_VERIFY_SEGMENT, &mut forged_seg) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: forged TCP-AO MAC was not rejected\n");
        return 8;
    }

    // 3.4 Verify stale PAWS timestamp (ts_val = 4999 < ts_recent = 5000) is rejected (ioctl < 0).
    let stale_paws_mac = compute_tcpao_mac64(
        MKT2_SECRET_LO,
        MKT2_SECRET_HI,
        TEST_CONN_ID,
        TEST_SNE_EPOCH,
        KEY_ID_2,
        TEST_TCP_SEQ,
        STALE_PAWS_TS_VAL,
        0,
    );
    let mut stale_paws_seg = encode_verify_segment_wire(
        TEST_CONN_ID,
        TEST_TCP_SEQ,
        STALE_PAWS_TS_VAL,
        KEY_ID_2,
        0,
        stale_paws_mac,
        TEST_RCV_NXT,
    );
    if ioctl_rc(fd, TCPAO_IOC_VERIFY_SEGMENT, &mut stale_paws_seg) >= 0 {
        let _ = close_fd(fd);
        write_str(2, b"tcpaoctl: stale PAWS timestamp was not rejected\n");
        return 9;
    }

    // 4. Read sysctlbyname("kern.net_tcp_ao_paws_summary") ([1, 278] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_NET_TCP_AO_PAWS_SUMMARY,
        KERN_NET_TCP_AO_PAWS_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"tcpaoctl: sysctlbyname kern.net_tcp_ao_paws_summary failed\n",
            );
            return 10;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"tcpaoctl: close /dev/tcpao failed\n");
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(2, b"tcpaoctl: empty net_tcp_ao_paws_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"tcpaoctl: mkt_rotation=OK mac96_guard=EPERM ",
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
