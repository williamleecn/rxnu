#![no_std]
#![no_main]

//! `/usr/bin/tcprackctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin BSD TCP RFC 8985 RACK-TLP Time-Based Loss Detection, DSACK Reordering Window Adaptation
//! & Tail Loss Probe PTO Evaluator (`/dev/tcprack`) Verification Utility (Stage M187, `v36.2.0`):
//! 1. Opens `/dev/tcprack` (`O_RDWR = 2`).
//! 2. Exercises `TRACK_IOC_RECORD_ACK` (`0xC030_5201`, `48` bytes):
//!    - Records transmissions `seq_idx = 0` at `100_000 us` and `seq_idx = 1` at `102_000 us`
//!      (`op = 1`, `flow_id = 9`, `min_rtt_us = 20_000`).
//!    - Processes SACK on `seq_idx = 1` at `now = 140_000 us` (`op = 2`, `flow_id = 9`,
//!      `seq_idx = 1`, `flags = 0`, `min_rtt_us = 20_000`, `rack_rtt_us = 20_000`), verifying
//!      `out_newly_lost_segs == 1` and `out_loss_recoveries == 1`.
//!    - Processes DSACK (`op = 2`, `flow_id = 9`, `seq_idx = 1`, `flags = 1` `IS_DSACK`,
//!      `xmit_or_now_us = 145_000`, `min_rtt_us = 20_000`, `rack_rtt_us = 20_000`), verifying
//!      `out_reo_wnd_us == 20_000` and `out_dsack_adaptations == 1`.
//! 3. Exercises `TRACK_IOC_EVAL_TLP` (`0xC028_5202`, `40` bytes) for single-segment tail idle
//!    (`flow_id = 9`, `flight_segs = 1`, `srtt_us = 15_000`, `wc_delack_us = 5_000`,
//!    `elapsed_idle_us = 40_000`), verifying `out_pto_us == 35_000` and `out_tlp_fired == 1`.
//! 4. Queries `sysctlbyname("kern.net_tcp_rack_tlp_summary")` (`[1, 268]` fallback), closes `fd`,
//!    prints:
//!    `tcprackctl: rack_loss=OK tlp_pto=OK <sysctl_summary> status=OK\n` and exits `0`.

mod p65_ext;

use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn tcprackctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/tcprack (O_RDWR = 2).
    let fd = match open_dev(DEV_TCPRACK_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"tcprackctl: open /dev/tcprack failed\n");
            return 1;
        }
    };

    // 2.1 Send seq_idx = 0 at 100_000 us and seq_idx = 1 at 102_000 us (op = 1, flow_id = 9, min_rtt_us = 20_000).
    let mut send0 = encode_record_ack_wire(
        TRACK_OP_SEND_SEG,
        TEST_FLOW_ID,
        0,
        TRACK_FLAG_NONE,
        XMIT_SEQ0_US,
        TEST_MIN_RTT_US,
        TEST_RACK_RTT_US,
    );
    if ioctl_buf(fd, TRACK_IOC_RECORD_ACK, &mut send0).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"tcprackctl: record send seq_idx=0 failed\n");
        return 2;
    }

    let mut send1 = encode_record_ack_wire(
        TRACK_OP_SEND_SEG,
        TEST_FLOW_ID,
        1,
        TRACK_FLAG_NONE,
        XMIT_SEQ1_US,
        TEST_MIN_RTT_US,
        TEST_RACK_RTT_US,
    );
    if ioctl_buf(fd, TRACK_IOC_RECORD_ACK, &mut send1).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"tcprackctl: record send seq_idx=1 failed\n");
        return 3;
    }

    // 2.2 Process SACK on seq_idx = 1 at now = 140_000 us -> out_newly_lost_segs == 1, out_loss_recoveries == 1.
    let mut sack1 = encode_record_ack_wire(
        TRACK_OP_PROCESS_ACK,
        TEST_FLOW_ID,
        1,
        TRACK_FLAG_NONE,
        SACK_NOW_US,
        TEST_MIN_RTT_US,
        TEST_RACK_RTT_US,
    );
    if ioctl_buf(fd, TRACK_IOC_RECORD_ACK, &mut sack1).is_err()
        || decode_record_out_newly_lost_segs(&sack1) != 1
        || decode_record_out_loss_recoveries(&sack1) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcprackctl: RACK SACK loss detection check failed\n");
        return 4;
    }

    // 2.3 Process DSACK (op = 2, seq_idx = 1, flags = 1 IS_DSACK, now = 145_000) -> out_reo_wnd_us == 20_000, out_dsack_adaptations == 1.
    let mut dsack1 = encode_record_ack_wire(
        TRACK_OP_PROCESS_ACK,
        TEST_FLOW_ID,
        1,
        TRACK_FLAG_IS_DSACK,
        DSACK_NOW_US,
        TEST_MIN_RTT_US,
        TEST_RACK_RTT_US,
    );
    if ioctl_buf(fd, TRACK_IOC_RECORD_ACK, &mut dsack1).is_err()
        || decode_record_out_reo_wnd_us(&dsack1) != EXPECTED_DSACK_REO_WND_US
        || decode_record_out_dsack_adaptations(&dsack1) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcprackctl: DSACK reordering window adaptation check failed\n");
        return 5;
    }

    // 3. Evaluate single-segment tail idle TLP PTO (flow_id = 9, flight_segs = 1, srtt = 15_000, wc_delack = 5_000, idle = 40_000).
    let mut eval_tlp = encode_eval_tlp_wire(
        TEST_FLOW_ID,
        TLP_FLIGHT_SEGS_SINGLE,
        TLP_SRTT_US,
        TLP_WC_DELACK_US,
        TLP_ELAPSED_IDLE_US,
    );
    if ioctl_buf(fd, TRACK_IOC_EVAL_TLP, &mut eval_tlp).is_err()
        || decode_tlp_out_pto_us(&eval_tlp) != EXPECTED_TLP_PTO_US
        || decode_tlp_out_tlp_fired(&eval_tlp) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"tcprackctl: TRACK_IOC_EVAL_TLP PTO probe check failed\n");
        return 6;
    }

    // 4. Read sysctlbyname("kern.net_tcp_rack_tlp_summary") ([1, 268] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_NET_TCP_RACK_TLP_SUMMARY,
        KERN_NET_TCP_RACK_TLP_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"tcprackctl: sysctlbyname kern.net_tcp_rack_tlp_summary failed\n",
            );
            return 7;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"tcprackctl: close /dev/tcprack failed\n");
        return 8;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"tcprackctl: empty net_tcp_rack_tlp_summary telemetry\n",
        );
        return 9;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"tcprackctl: rack_loss=OK tlp_pto=OK ",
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
