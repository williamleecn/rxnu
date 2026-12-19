#![no_std]
#![no_main]

//! `/usr/bin/rxnu32ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v32.0.0` Major Architecture GA (`165` Milestones & `33` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M165):
//! 1. Opens `/dev/runningboard` (`O_RDWR = 2`), acquires a `RBS_ROLE_USER_INTERACTIVE_FOCAL` (`4`)
//!    assertion (`RBS_IOC_ASSERTION = 0xC018_5201`), verifies `assertion_id >= 1` and
//!    `out_effective_role == 4`, then invalidates it and verifies fallback to
//!    `RBS_ROLE_BACKGROUND` (`1`).
//! 2. Dynamically grants an entitlement (`ENT_OP_GRANT_DYNAMIC = 1`), seals the entitlement
//!    domain irreversibly (`ENT_OP_SEAL_IRREVERSIBLE = 2`), verifies a subsequent post-seal
//!    `ENT_OP_GRANT_DYNAMIC` is rejected with `EPERM` (`1`), and closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 246]` (`kern.runningboard_v32_summary`), prints:
//!    `rxnu32ctl: release=v32.0.0 milestones=165 rbs_assertion=OK post_seal_deny=EPERM smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

mod helpers;

use core::arch::{asm, global_asm};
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
    "call rxnu32ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu32ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let self_pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(pid) if pid > 0 => pid as u32,
        _ => FALLBACK_TARGET_PID,
    };

    // 1. Open /dev/runningboard (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_RUNNINGBOARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu32ctl: open /dev/runningboard failed\n");
            return 1;
        }
    };

    // 2. Acquire RBS_ROLE_USER_INTERACTIVE_FOCAL (4) assertion on self_pid.
    let grants =
        RBS_GRANT_CPU_UNTHROTTLED | RBS_GRANT_GPU_ACCESS | RBS_GRANT_JETSAM_FOREGROUND;
    let mut acq_wire = encode_rbs_assertion_wire(
        RBS_OP_ACQUIRE,
        self_pid,
        RBS_ROLE_USER_INTERACTIVE_FOCAL,
        grants,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ASSERTION,
        acq_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: RBS_IOC_ASSERTION acquire failed\n");
        return 2;
    }
    let assertion_id = decode_assertion_id(&acq_wire);
    let acq_role = decode_effective_role(&acq_wire);
    if assertion_id == 0 || acq_role != (RBS_ROLE_USER_INTERACTIVE_FOCAL as u32) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: unexpected RBS assertion_id or focal role\n");
        return 3;
    }

    // 3. Invalidate the assertion and verify fallback to RBS_ROLE_BACKGROUND (1).
    let mut inv_wire = encode_rbs_assertion_wire(
        RBS_OP_INVALIDATE,
        self_pid,
        0,
        0,
        assertion_id,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ASSERTION,
        inv_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_effective_role(&inv_wire) != (RBS_ROLE_BACKGROUND as u32)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: RBS_IOC_ASSERTION invalidate failed\n");
        return 4;
    }

    // 4. Grant a dynamic entitlement prior to sealing.
    let mut grant_wire = encode_entitlement_seal_wire(
        ENT_OP_GRANT_DYNAMIC,
        self_pid,
        ENT_DYNAMIC_INITIAL_MASK,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        grant_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_entitlement_sealed(&grant_wire) != ENT_SEAL_UNSEALED
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: pre-seal ENT_OP_GRANT_DYNAMIC failed\n");
        return 5;
    }

    // 5. Seal the entitlement domain irreversibly (ENT_OP_SEAL_IRREVERSIBLE).
    let mut seal_wire = encode_entitlement_seal_wire(ENT_OP_SEAL_IRREVERSIBLE, self_pid, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_entitlement_sealed(&seal_wire) != ENT_SEAL_IRREVERSIBLE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: ENT_OP_SEAL_IRREVERSIBLE failed\n");
        return 6;
    }

    // 6. Verify post-seal ENT_OP_GRANT_DYNAMIC is rejected with EPERM (1), then close fd.
    let mut post_seal_wire = encode_entitlement_seal_wire(
        ENT_OP_GRANT_DYNAMIC,
        self_pid,
        ENT_DYNAMIC_POST_SEAL_MASK,
    );
    let post_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        post_seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if post_res != Err(ERRNO_EPERM) || close_res.is_err() {
        write_all(
            2,
            b"rxnu32ctl: post-seal ENT_OP_GRANT_DYNAMIC did not fail with EPERM\n",
        );
        return 7;
    }

    // 7. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        write_all(2, b"rxnu32ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 8;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu32ctl: Commpage v14 version/active_cpus mismatch\n");
        return 9;
    }

    // 8. Query sysctl [1, 246] (kern.runningboard_v32_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_RUNNINGBOARD_V32_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(
            2,
            b"rxnu32ctl: sysctl kern.runningboard_v32_summary [1, 246] failed\n",
        );
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"active_asserts=").is_none()
        || parse_kv_u64(summary, b"acquired=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sealed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"seal_violations=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"rxnu32ctl: unexpected runningboard_v32_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu32ctl: release=v32.0.0 milestones=165 rbs_assertion=OK post_seal_deny=EPERM smp_cpus=4 ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
