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
const KERN_NET_TCP_RACK_TLP_SUMMARY_OID: i32 = 268;
const SYSCTL_NET_TCP_RACK_TLP_SUMMARY: &[u8] = b"kern.net_tcp_rack_tlp_summary";

const DEV_TCPRACK_CSTR: &[u8] = b"/dev/tcprack\0";

const TRACK_IOC_RECORD_ACK: u64 = 0xC030_5201;
const TRACK_IOC_EVAL_TLP: u64 = 0xC028_5202;

const TRACK_RECORD_ACK_WIRE_LEN: usize = 48;
const TRACK_EVAL_TLP_WIRE_LEN: usize = 40;

const TRACK_OP_SEND_SEG: u32 = 1;
const TRACK_OP_PROCESS_ACK: u32 = 2;

const TRACK_FLAG_NONE: u32 = 0;
const TRACK_FLAG_IS_DSACK: u32 = 1;

const TEST_FLOW_ID: u32 = 9;
const TEST_MIN_RTT_US: u32 = 20_000;
const TEST_RACK_RTT_US: u32 = 20_000;

const XMIT_SEQ0_US: u64 = 100_000;
const XMIT_SEQ1_US: u64 = 102_000;
const SACK_NOW_US: u64 = 140_000;
const DSACK_NOW_US: u64 = 145_000;
const EXPECTED_DSACK_REO_WND_US: u32 = 20_000;

const TLP_FLIGHT_SEGS_SINGLE: u32 = 1;
const TLP_SRTT_US: u32 = 15_000;
const TLP_WC_DELACK_US: u32 = 5_000;
const TLP_ELAPSED_IDLE_US: u64 = 40_000;
const EXPECTED_TLP_PTO_US: u64 = 35_000;

fn encode_record_ack_wire(
    op: u32,
    flow_id: u32,
    seq_idx: u32,
    flags: u32,
    xmit_or_now_us: u64,
    min_rtt_us: u32,
    rack_rtt_us: u32,
) -> [u8; TRACK_RECORD_ACK_WIRE_LEN] {
    let mut out = [0u8; TRACK_RECORD_ACK_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&flow_id.to_le_bytes());
    out[8..12].copy_from_slice(&seq_idx.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&xmit_or_now_us.to_le_bytes());
    out[24..28].copy_from_slice(&min_rtt_us.to_le_bytes());
    out[28..32].copy_from_slice(&rack_rtt_us.to_le_bytes());
    out
}

fn decode_record_out_reo_wnd_us(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_record_out_newly_lost_segs(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn decode_record_out_loss_recoveries(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn decode_record_out_dsack_adaptations(raw: &[u8; TRACK_RECORD_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

fn encode_eval_tlp_wire(
    flow_id: u32,
    flight_segs: u32,
    srtt_us: u32,
    wc_delack_us: u32,
    elapsed_idle_us: u64,
) -> [u8; TRACK_EVAL_TLP_WIRE_LEN] {
    let mut out = [0u8; TRACK_EVAL_TLP_WIRE_LEN];
    out[0..4].copy_from_slice(&flow_id.to_le_bytes());
    out[4..8].copy_from_slice(&flight_segs.to_le_bytes());
    out[8..12].copy_from_slice(&srtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&wc_delack_us.to_le_bytes());
    out[16..24].copy_from_slice(&elapsed_idle_us.to_le_bytes());
    out
}

fn decode_tlp_out_pto_us(raw: &[u8; TRACK_EVAL_TLP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_tlp_out_tlp_fired(raw: &[u8; TRACK_EVAL_TLP_WIRE_LEN]) -> u32 {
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
    "call tcprackctl_entry",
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
