#![no_std]
#![no_main]

//! `/usr/bin/bbrctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin BSD TCP BBRv3 Congestion Control State Machine, App-Limited `BtlBw` Retention & L4S ECN
//! `0.85x` Inflight Headroom Pacing (`/dev/bbrpace`) Verification Utility (Stage M192, `v37.2.0`):
//! 1. Opens `/dev/bbrpace` (`O_RDWR = 2`).
//! 2. Exercises `BBR_IOC_INGEST_SAMPLE` (`0xC030_4201`, `48` bytes):
//!    - Startup plateau sample (`op = 1`, `flow_id = 11`, `rtt_us = 20_000`, `loss_pct_bp = 0`,
//!      `ecn_ce_pct_bp = 0`, `sample_flags = 2 (PIPE_FULL_PLATEAU)`,
//!      `delivered_bps = 100_000_000`), verifying `out_phase == 2 (DRAIN)` and
//!      `out_btl_bw_bps == 100_000_000`.
//!    - Drain -> ProbeBW + ECN headroom sample (`op = 1`, `flow_id = 11`, `rtt_us = 18_000`,
//!      `loss_pct_bp = 250`, `ecn_ce_pct_bp = 2_500`, `sample_flags = 1 (APP_LIMITED)`,
//!      `delivered_bps = 40_000_000`), verifying `out_phase == 3 (PROBE_BW)`,
//!      `out_btl_bw_bps == 100_000_000`, and `out_headroom_cuts == 1`.
//! 3. Exercises `BBR_IOC_QUERY_PACING` (`0x4028_4202`, `40` bytes) on `flow_id = 11`, verifying
//!    `out_pacing_rate_bps == 85_000_000` (`0.85x` headroom) and `out_min_rtt_us == 18_000`.
//! 4. Queries `sysctlbyname("kern.net_tcp_bbr_v3_summary")` (`[1, 273]` fallback), closes `fd`,
//!    prints:
//!    `bbrctl: bbrv3_fsm=OK l4s_headroom=OK <sysctl_summary> status=OK\n` and exits `0`.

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
const KERN_NET_TCP_BBR_V3_SUMMARY_OID: i32 = 273;
const SYSCTL_NET_TCP_BBR_V3_SUMMARY: &[u8] = b"kern.net_tcp_bbr_v3_summary";

const DEV_BBRPACE_CSTR: &[u8] = b"/dev/bbrpace\0";

const BBR_IOC_INGEST_SAMPLE: u64 = 0xC030_4201;
const BBR_IOC_QUERY_PACING: u64 = 0x4028_4202;

const BBR_INGEST_SAMPLE_WIRE_LEN: usize = 48;
const BBR_QUERY_PACING_WIRE_LEN: usize = 40;

const BBR_OP_INGEST: u32 = 1;

const BBR_SAMPLE_FLAG_APP_LIMITED: u32 = 1;
const BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU: u32 = 2;

const BBR_PHASE_DRAIN: u32 = 2;
const BBR_PHASE_PROBE_BW: u32 = 3;

const TEST_FLOW_ID: u32 = 11;
const STARTUP_RTT_US: u32 = 20_000;
const STARTUP_DELIVERED_BPS: u64 = 100_000_000;

const DRAIN_RTT_US: u32 = 18_000;
const DRAIN_LOSS_PCT_BP: u32 = 250;
const DRAIN_ECN_CE_PCT_BP: u32 = 2_500;
const DRAIN_APP_LIM_DELIVERED_BPS: u64 = 40_000_000;

const EXPECTED_HEADROOM_PACING_BPS: u64 = 85_000_000;

fn encode_ingest_sample_wire(
    op: u32,
    flow_id: u32,
    rtt_us: u32,
    loss_pct_bp: u32,
    ecn_ce_pct_bp: u32,
    sample_flags: u32,
    delivered_bps: u64,
) -> [u8; BBR_INGEST_SAMPLE_WIRE_LEN] {
    let mut out = [0u8; BBR_INGEST_SAMPLE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&flow_id.to_le_bytes());
    out[8..12].copy_from_slice(&rtt_us.to_le_bytes());
    out[12..16].copy_from_slice(&loss_pct_bp.to_le_bytes());
    out[16..20].copy_from_slice(&ecn_ce_pct_bp.to_le_bytes());
    out[20..24].copy_from_slice(&sample_flags.to_le_bytes());
    out[24..32].copy_from_slice(&delivered_bps.to_le_bytes());
    out
}

fn decode_ingest_out_phase(raw: &[u8; BBR_INGEST_SAMPLE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_ingest_out_headroom_cuts(raw: &[u8; BBR_INGEST_SAMPLE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn decode_ingest_out_btl_bw_bps(raw: &[u8; BBR_INGEST_SAMPLE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ])
}

fn encode_query_pacing_wire(flow_id: u32) -> [u8; BBR_QUERY_PACING_WIRE_LEN] {
    let mut out = [0u8; BBR_QUERY_PACING_WIRE_LEN];
    out[0..4].copy_from_slice(&flow_id.to_le_bytes());
    out
}

fn decode_query_out_pacing_rate_bps(raw: &[u8; BBR_QUERY_PACING_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

fn decode_query_out_min_rtt_us(raw: &[u8; BBR_QUERY_PACING_WIRE_LEN]) -> u32 {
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
    "call bbrctl_entry",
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
pub unsafe extern "C" fn bbrctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/bbrpace (O_RDWR = 2).
    let fd = match open_dev(DEV_BBRPACE_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"bbrctl: open /dev/bbrpace failed\n");
            return 1;
        }
    };

    // 2.1 Startup plateau sample (op = 1, flow_id = 11, rtt_us = 20_000, loss = 0, ecn = 0, flags = 2, delivered = 100_000_000).
    let mut s1 = encode_ingest_sample_wire(
        BBR_OP_INGEST,
        TEST_FLOW_ID,
        STARTUP_RTT_US,
        0,
        0,
        BBR_SAMPLE_FLAG_PIPE_FULL_PLATEAU,
        STARTUP_DELIVERED_BPS,
    );
    if ioctl_rc(fd, BBR_IOC_INGEST_SAMPLE, &mut s1) != 0
        || decode_ingest_out_phase(&s1) != BBR_PHASE_DRAIN
        || decode_ingest_out_btl_bw_bps(&s1) != STARTUP_DELIVERED_BPS
    {
        let _ = close_fd(fd);
        write_str(2, b"bbrctl: BBRv3 Startup -> Drain transition check failed\n");
        return 2;
    }

    // 2.2 Drain -> ProbeBW + ECN headroom sample (op = 1, flow_id = 11, rtt_us = 18_000, loss = 250, ecn = 2_500, flags = 1, delivered = 40_000_000).
    let mut s2 = encode_ingest_sample_wire(
        BBR_OP_INGEST,
        TEST_FLOW_ID,
        DRAIN_RTT_US,
        DRAIN_LOSS_PCT_BP,
        DRAIN_ECN_CE_PCT_BP,
        BBR_SAMPLE_FLAG_APP_LIMITED,
        DRAIN_APP_LIM_DELIVERED_BPS,
    );
    if ioctl_rc(fd, BBR_IOC_INGEST_SAMPLE, &mut s2) != 0
        || decode_ingest_out_phase(&s2) != BBR_PHASE_PROBE_BW
        || decode_ingest_out_btl_bw_bps(&s2) != STARTUP_DELIVERED_BPS
        || decode_ingest_out_headroom_cuts(&s2) != 1
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"bbrctl: BBRv3 Drain -> ProbeBW + ECN headroom check failed\n",
        );
        return 3;
    }

    // 3. Query flow_id = 11 pacing (out_pacing_rate_bps == 85_000_000, out_min_rtt_us == 18_000).
    let mut q = encode_query_pacing_wire(TEST_FLOW_ID);
    if ioctl_rc(fd, BBR_IOC_QUERY_PACING, &mut q) != 0
        || decode_query_out_pacing_rate_bps(&q) != EXPECTED_HEADROOM_PACING_BPS
        || decode_query_out_min_rtt_us(&q) != DRAIN_RTT_US
    {
        let _ = close_fd(fd);
        write_str(2, b"bbrctl: BBR_IOC_QUERY_PACING 0.85x headroom check failed\n");
        return 4;
    }

    // 4. Read sysctlbyname("kern.net_tcp_bbr_v3_summary") ([1, 273] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_NET_TCP_BBR_V3_SUMMARY,
        KERN_NET_TCP_BBR_V3_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"bbrctl: sysctlbyname kern.net_tcp_bbr_v3_summary failed\n",
            );
            return 5;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"bbrctl: close /dev/bbrpace failed\n");
        return 6;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(2, b"bbrctl: empty net_tcp_bbr_v3_summary telemetry\n");
        return 7;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"bbrctl: bbrv3_fsm=OK l4s_headroom=OK ",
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
