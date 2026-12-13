#![no_std]
#![no_main]

//! `/usr/bin/clpcctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `AppleCLPC` Closed-Loop Performance Controller Heterogeneous `E-Cluster` /
//! `P-Cluster` DVFS Vote Aggregator & Thermal / TDP Envelope Clamp (`/dev/clpc0`) Verification
//! Utility (Stage M183, `v35.3.0`):
//! 1. Opens `/dev/clpc0` (`O_RDWR = 2`).
//! 2. Exercises `CLPC_IOC_PERF_CONTROL` (`0xC030_4301`, `48` bytes):
//!    - Votes `REALTIME_MEDIA` (`op = 1`, `workload_class = 3`, `requested_pstate = 6` `3800 MHz`),
//!      verifying `out_recommended_cluster == 2` (`P_CLUSTER`) and
//!      `out_effective_freq_mhz == 3800`, saving `vid1`.
//!    - Votes `BACKGROUND_SPILL` (`op = 1`, `workload_class = 1`, `requested_pstate = 2`
//!      `1200 MHz`), verifying `out_recommended_cluster == 1` (`E_CLUSTER`) and
//!      `out_ecluster_spills >= 1`, saving `vid2`.
//!    - Applies serious thermal / TDP clamp (`op = 2`, `thermal_level = 2` `SERIOUS`,
//!      `tdp_budget_mw = 15_000`), verifying `out_thermal_clamps >= 1` (P-Cluster clamped to
//!      `<= PState 3 = 1800 MHz`).
//!    - Releases both votes (`op = 3` for `vid1`, `vid2`) and restores nominal TDP envelope
//!      (`op = 2`, `thermal_level = 0`, `tdp_budget_mw = 28_000`).
//! 3. Queries `CLPC_IOC_READ_CLUSTER` (`0x4028_4302`, `40` bytes), reads
//!    `sysctlbyname("kern.iokit_clpc_perf_summary")`, closes `fd`, prints:
//!    `clpcctl: dvfs_clusters=OK thermal_clamp=OK <sysctl_summary> status=OK\n` and exits `0`.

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
const KERN_IOKIT_CLPC_PERF_SUMMARY_OID: i32 = 264;
const SYSCTL_IOKIT_CLPC_PERF_SUMMARY: &[u8] = b"kern.iokit_clpc_perf_summary";

const DEV_CLPC0_CSTR: &[u8] = b"/dev/clpc0\0";

const CLPC_IOC_PERF_CONTROL: u64 = 0xC030_4301;
const CLPC_IOC_READ_CLUSTER: u64 = 0x4028_4302;

const CLPC_PERF_CONTROL_WIRE_LEN: usize = 48;
const CLPC_READ_CLUSTER_WIRE_LEN: usize = 40;

const CLPC_OP_VOTE_WORKLOAD: u32 = 1;
const CLPC_OP_SET_TDP_ENVELOPE: u32 = 2;
const CLPC_OP_RELEASE_VOTE: u32 = 3;

const WORKLOAD_BACKGROUND_SPILL: u32 = 1;
const WORKLOAD_REALTIME_MEDIA: u32 = 3;

const CLUSTER_E: u32 = 1;
const CLUSTER_P: u32 = 2;

const PSTATE_E_1200_MHZ: u32 = 2;
const PSTATE_P_CLAMP_MAX: u32 = 3;
const PSTATE_P_3800_MHZ: u32 = 6;

const FREQ_P_CLAMP_MAX_MHZ: u32 = 1_800;
const FREQ_P_3800_MHZ: u32 = 3_800;

const THERMAL_NOMINAL: u32 = 0;
const THERMAL_SERIOUS: u32 = 2;

const TDP_SERIOUS_MW: u32 = 15_000;
const TDP_NOMINAL_MW: u32 = 28_000;

fn encode_perf_control_wire(
    op: u32,
    workload_class: u32,
    requested_pstate: u32,
    thermal_level: u32,
    tdp_budget_mw: u32,
    vote_id_in: u32,
) -> [u8; CLPC_PERF_CONTROL_WIRE_LEN] {
    let mut out = [0u8; CLPC_PERF_CONTROL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&workload_class.to_le_bytes());
    out[8..12].copy_from_slice(&requested_pstate.to_le_bytes());
    out[12..16].copy_from_slice(&thermal_level.to_le_bytes());
    out[16..20].copy_from_slice(&tdp_budget_mw.to_le_bytes());
    out[20..24].copy_from_slice(&vote_id_in.to_le_bytes());
    out
}

fn decode_perf_out_vote_id(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_perf_out_recommended_cluster(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn decode_perf_out_effective_pstate(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_perf_out_effective_freq_mhz(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

fn decode_perf_out_thermal_clamps(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn decode_perf_out_ecluster_spills(raw: &[u8; CLPC_PERF_CONTROL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call clpcctl_entry",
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
pub unsafe extern "C" fn clpcctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/clpc0 (O_RDWR = 2).
    let fd = match open_dev(DEV_CLPC0_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"clpcctl: open /dev/clpc0 failed\n");
            return 1;
        }
    };

    // 2.1 Vote REALTIME_MEDIA (workload_class = 3, requested_pstate = 6 -> P_CLUSTER = 2, 3800 MHz).
    let mut vote_rt = encode_perf_control_wire(
        CLPC_OP_VOTE_WORKLOAD,
        WORKLOAD_REALTIME_MEDIA,
        PSTATE_P_3800_MHZ,
        0,
        0,
        0,
    );
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut vote_rt).is_err()
        || decode_perf_out_recommended_cluster(&vote_rt) != CLUSTER_P
        || decode_perf_out_effective_freq_mhz(&vote_rt) != FREQ_P_3800_MHZ
    {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: REALTIME_MEDIA P-Cluster vote check failed\n");
        return 2;
    }
    let vid1 = decode_perf_out_vote_id(&vote_rt);
    if vid1 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: invalid vid1 == 0\n");
        return 3;
    }

    // 2.2 Vote BACKGROUND_SPILL (workload_class = 1, requested_pstate = 2 -> E_CLUSTER = 1, spills >= 1).
    let mut vote_bg = encode_perf_control_wire(
        CLPC_OP_VOTE_WORKLOAD,
        WORKLOAD_BACKGROUND_SPILL,
        PSTATE_E_1200_MHZ,
        0,
        0,
        0,
    );
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut vote_bg).is_err()
        || decode_perf_out_recommended_cluster(&vote_bg) != CLUSTER_E
        || decode_perf_out_ecluster_spills(&vote_bg) < 1
    {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: BACKGROUND_SPILL E-Cluster vote check failed\n");
        return 4;
    }
    let vid2 = decode_perf_out_vote_id(&vote_bg);
    if vid2 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: invalid vid2 == 0\n");
        return 5;
    }

    // 2.3 SET_TDP_ENVELOPE (thermal_level = 2 SERIOUS, tdp_budget_mw = 15_000 -> clamps >= 1, <= PState 3 / 1800 MHz).
    let mut clamp_env = encode_perf_control_wire(
        CLPC_OP_SET_TDP_ENVELOPE,
        0,
        0,
        THERMAL_SERIOUS,
        TDP_SERIOUS_MW,
        0,
    );
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut clamp_env).is_err()
        || decode_perf_out_thermal_clamps(&clamp_env) < 1
        || decode_perf_out_effective_pstate(&clamp_env) > PSTATE_P_CLAMP_MAX
        || decode_perf_out_effective_freq_mhz(&clamp_env) > FREQ_P_CLAMP_MAX_MHZ
    {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: SERIOUS thermal TDP clamp check failed\n");
        return 6;
    }

    // 2.4 Release both votes (op = 3, vid1 & vid2) and restore nominal envelope (op = 2, thermal = 0, tdp = 28_000).
    let mut rel1 = encode_perf_control_wire(CLPC_OP_RELEASE_VOTE, 0, 0, 0, 0, vid1);
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut rel1).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: release vid1 failed\n");
        return 7;
    }
    let mut rel2 = encode_perf_control_wire(CLPC_OP_RELEASE_VOTE, 0, 0, 0, 0, vid2);
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut rel2).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: release vid2 failed\n");
        return 8;
    }
    let mut nominal_env = encode_perf_control_wire(
        CLPC_OP_SET_TDP_ENVELOPE,
        0,
        0,
        THERMAL_NOMINAL,
        TDP_NOMINAL_MW,
        0,
    );
    if ioctl_buf(fd, CLPC_IOC_PERF_CONTROL, &mut nominal_env).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: restore nominal TDP envelope failed\n");
        return 9;
    }

    // 3. Call CLPC_IOC_READ_CLUSTER (0x4028_4302, 40B).
    let mut cluster_snap = [0u8; CLPC_READ_CLUSTER_WIRE_LEN];
    if ioctl_buf(fd, CLPC_IOC_READ_CLUSTER, &mut cluster_snap).is_err() {
        let _ = close_fd(fd);
        write_str(2, b"clpcctl: CLPC_IOC_READ_CLUSTER failed\n");
        return 10;
    }

    // 4. Read sysctlbyname("kern.iokit_clpc_perf_summary"), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_IOKIT_CLPC_PERF_SUMMARY,
        KERN_IOKIT_CLPC_PERF_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"clpcctl: sysctlbyname kern.iokit_clpc_perf_summary failed\n",
            );
            return 11;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"clpcctl: close /dev/clpc0 failed\n");
        return 12;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(2, b"clpcctl: empty iokit_clpc_perf_summary telemetry\n");
        return 13;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"clpcctl: dvfs_clusters=OK thermal_clamp=OK ",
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
