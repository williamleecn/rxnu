#![no_std]
#![no_main]

//! `/usr/bin/schedqosctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M64 (`v11.4.0`) Darwin Clutch / QoS 6-Band Multi-Core Preemptive CPU Scheduler:
//! 1. Mach `MIG 3617` (`thread_policy_set`) & `MIG 3618` (`thread_policy_get`) round-trip for
//!    `THREAD_QOS_POLICY` (`flavor = 9`, `tier = 6`, `importance = -2`) and `THREAD_AFFINITY_POLICY`
//!    (`flavor = 4`, `affinity_tag = 7`).
//! 2. Multi-process 4-core SMP Clutch QoS workload across `USER_INTERACTIVE`, `USER_INITIATED`,
//!    `UTILITY`, `BACKGROUND`, and `MAINTENANCE` bands with interactive `select` wakeup boosts,
//!    L2 cache affinity, quantum continuations, and `sysctl kern.sched_qos_summary` (`[1, 145]`).

mod p65_ext;

use core::arch::global_asm;
use core::panic::PanicInfo;
use p65_ext::*;


global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call schedqosctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn schedqosctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let thr_self = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let reply_p = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
    if thr_self == 0 || reply_p == 0 {
        return 1;
    }

    // 1. `MIG 3617` & `MIG 3618`: `THREAD_QOS_POLICY` (`tier = 6`, `importance = -2`)
    if mig_thread_policy_set(thr_self, reply_p, THREAD_QOS_POLICY, &[6, -2]).is_err() {
        write_all(2, b"schedqosctl: MIG 3617 THREAD_QOS_POLICY failed\n");
        return 2;
    }
    let mut qos_out = [0i32; 2];
    if mig_thread_policy_get(thr_self, reply_p, THREAD_QOS_POLICY, &mut qos_out).is_err()
        || qos_out != [6, -2]
    {
        write_all(2, b"schedqosctl: MIG 3618 THREAD_QOS_POLICY mismatch\n");
        return 3;
    }

    // 2. `MIG 3617` & `MIG 3618`: `THREAD_AFFINITY_POLICY` (`affinity_tag = 7`)
    if mig_thread_policy_set(thr_self, reply_p, THREAD_AFFINITY_POLICY, &[7]).is_err() {
        write_all(2, b"schedqosctl: MIG 3617 THREAD_AFFINITY_POLICY failed\n");
        return 4;
    }
    let mut aff_out = [0i32; 1];
    if mig_thread_policy_get(thr_self, reply_p, THREAD_AFFINITY_POLICY, &mut aff_out).is_err()
        || aff_out[0] != 7
    {
        write_all(2, b"schedqosctl: MIG 3618 THREAD_AFFINITY_POLICY mismatch\n");
        return 5;
    }

    // 3. Spawn 4 concurrent QoS workers across bands (`MAINTENANCE=1`, `BACKGROUND=2`, `USER_INITIATED=5`, `USER_INTERACTIVE=6`)!
    let tiers: [u64; 4] = [1, 2, 5, 6];
    let mut pids = [0u64; 4];
    for (idx, &tier) in tiers.iter().enumerate() {
        let (pid, is_child) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(v) => v,
            Err(_) => return 6,
        };
        if is_child != 0 || pid == 0 {
            let _ = bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_SET_QOS, 0, tier, 0, 0, 0);
            let c_thr = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
            let c_rep = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
            let _ = mig_thread_policy_set(c_thr, c_rep, THREAD_AFFINITY_POLICY, &[(idx + 1) as i32]);

            let tv_1ms: [i64; 2] = [0, 1_000];
            let mut acc = 0u64;
            for step in 0..8 {
                for k in 0..25_000u64 {
                    acc = acc.wrapping_add(k ^ tier);
                }
                if (step & 1) == 0 {
                    let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv_1ms.as_ptr() as u64, 0);
                }
            }
            core::hint::black_box(acc);
            let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
            return 0;
        }
        pids[idx] = pid;
    }

    for &cpid in &pids {
        let mut wstatus: i32 = -1;
        if bsd_syscall6(SYS_WAIT4, cpid, (&mut wstatus as *mut i32) as u64, 0, 0, 0, 0).is_err()
            || ((wstatus >> 8) & 0xFF) != 0
        {
            return 7;
        }
    }

    // 4. Read `sysctl kern.sched_qos_summary` (`[1, 145]`)
    let mib: [i32; 2] = [1, 145];
    let mut sbuf = [0u8; 512];
    let mut slen: usize = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 8;
    }
    let valid = &sbuf[..slen.min(sbuf.len())];
    let dispatches = parse_kv_u64(valid, b"dispatches=").unwrap_or(0);
    let ui_disp = parse_kv_u64(valid, b"ui_disp=").unwrap_or(0);
    let bg_disp = parse_kv_u64(valid, b"bg_disp=").unwrap_or(0);
    let aff_hits = parse_kv_u64(valid, b"affinity_hits=").unwrap_or(0);
    let wake_boosts = parse_kv_u64(valid, b"wakeup_boosts=").unwrap_or(0);
    let mig_ops = parse_kv_u64(valid, b"mig_policy_ops=").unwrap_or(0);

    if dispatches == 0 || ui_disp == 0 || bg_disp == 0 || aff_hits == 0 || wake_boosts == 0 || mig_ops < 4 {
        write_all(2, b"schedqosctl: summary counters missing expected activity\n");
        write_all(2, valid);
        write_all(2, b"\n");
        return 9;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"schedqosctl: mig_qos=");
    write_i64_dec(&mut line, &mut p, qos_out[0] as i64);
    append_bytes(&mut line, &mut p, b"/");
    write_i64_dec(&mut line, &mut p, qos_out[1] as i64);
    append_bytes(&mut line, &mut p, b" affinity_tag=");
    write_i64_dec(&mut line, &mut p, aff_out[0] as i64);
    append_bytes(&mut line, &mut p, b" bands_active=OK affinity_hits=");
    write_i64_dec(&mut line, &mut p, aff_hits as i64);
    append_bytes(&mut line, &mut p, b" wakeup_boosts=");
    write_i64_dec(&mut line, &mut p, wake_boosts as i64);
    append_bytes(&mut line, &mut p, b" mig_ops=");
    write_i64_dec(&mut line, &mut p, mig_ops as i64);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
