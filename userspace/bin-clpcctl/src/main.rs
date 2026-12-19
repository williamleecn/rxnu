#![no_std]
#![no_main]

//! `/usr/bin/clpcctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `AppleCLPC` Closed-Loop Performance Controller Heterogeneous `E-Cluster` /
//! `P-Cluster` DVFS Vote Aggregator & Thermal / TDP Envelope Clamp (`/dev/clpc0`) Verification
//! Utility (Stage M183, `v35.3.0`).

mod p69_ext;

use core::arch::global_asm;
use core::panic::PanicInfo;

use p69_ext::{
    append_bytes, close_fd, decode_perf_out_ecluster_spills, decode_perf_out_effective_freq_mhz,
    decode_perf_out_effective_pstate, decode_perf_out_recommended_cluster,
    decode_perf_out_thermal_clamps, decode_perf_out_vote_id, encode_perf_control_wire, exit_now,
    ioctl_buf, open_dev, sysctlbyname_summary, trim_cstr_summary, write_str,
    CLPC_IOC_PERF_CONTROL, CLPC_IOC_READ_CLUSTER, CLPC_OP_RELEASE_VOTE, CLPC_OP_SET_TDP_ENVELOPE,
    CLPC_OP_VOTE_WORKLOAD, CLPC_READ_CLUSTER_WIRE_LEN, CLUSTER_E, CLUSTER_P, DEV_CLPC0_CSTR,
    FREQ_P_3800_MHZ, FREQ_P_CLAMP_MAX_MHZ, KERN_IOKIT_CLPC_PERF_SUMMARY_OID, PSTATE_E_1200_MHZ,
    PSTATE_P_3800_MHZ, PSTATE_P_CLAMP_MAX, SYSCTL_IOKIT_CLPC_PERF_SUMMARY, TDP_NOMINAL_MW,
    TDP_SERIOUS_MW, THERMAL_NOMINAL, THERMAL_SERIOUS, WORKLOAD_BACKGROUND_SPILL,
    WORKLOAD_REALTIME_MEDIA,
};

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
