#![no_std]
#![no_main]

//! `/usr/bin/rxnu31ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v31.0.0` Major Architecture GA (`160` Milestones & `32` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M160):
//! 1. Opens `/dev/launchcons` (`O_RDWR = 2`), verifies `LC_IOC_EVAL_LINEAGE` (`0xC018_4701`)
//!    allows `parent_pid = 1` + matching lineage (`out_verdict == 1`) AND denies mismatched
//!    lineage with `EPERM` (`1`).
//! 2. Installs a `GUARD_TYPE_VIRT_MEMORY` (`5`) VMA guard at `0x1000_0000` (`4096B`), verifies an
//!    unguarded `VMA_GUARD_OP_MUNMAP_ATTEMPT` (`guard_token = 0`) is rejected with `EPERM` (`1`),
//!    uninstalls the VMA guard with the real token, and closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 241]` (`kern.launch_constraints_v31_summary`), prints:
//!    `rxnu31ctl: release=v31.0.0 milestones=160 launch_constraints=OK vma_guard=EPERM smp_cpus=4 <summary> status=OK\n`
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
    "call rxnu31ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu31ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/launchcons (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_LAUNCHCONS_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu31ctl: open /dev/launchcons failed\n");
            return 1;
        }
    };

    // 2. Verify LC_IOC_EVAL_LINEAGE allows parent_pid = 1 + matching lineage (out_verdict == 1).
    let req_all = LC_REQ_SELF_PLATFORM | LC_REQ_PARENT_LAUNCHD | LC_REQ_RESP_SIGNED;
    let mut eval_allow = encode_eval_lineage_wire(
        TEST_SELF_PID,
        LAUNCHD_PID,
        TEST_RESPONSIBLE_PID,
        req_all,
        LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_EVAL_LINEAGE,
        eval_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_eval_verdict(&eval_allow) != LC_VERDICT_ALLOW
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu31ctl: LC_IOC_EVAL_LINEAGE ALLOW failed\n");
        return 2;
    }

    // 3. Verify LC_IOC_EVAL_LINEAGE denies mismatched lineage with EPERM (1).
    let mut eval_deny = encode_eval_lineage_wire(
        TEST_SELF_PID,
        TEST_NON_LAUNCHD_PPID,
        TEST_RESPONSIBLE_PID,
        req_all,
        LC_REQ_SELF_PLATFORM,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_EVAL_LINEAGE,
        eval_deny.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu31ctl: LC_IOC_EVAL_LINEAGE mismatch did not fail with EPERM\n",
        );
        return 3;
    }

    // 4. Install GUARD_TYPE_VIRT_MEMORY VMA guard at 0x1000_0000 (4096B).
    let mut vma_install = encode_vma_guard_wire(
        VMA_GUARD_OP_INSTALL,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        TEST_VMA_GUARD_TOKEN,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_install.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu31ctl: LC_IOC_VMA_GUARD install failed\n");
        return 4;
    }

    // 5. Verify unguarded VMA_GUARD_OP_MUNMAP_ATTEMPT (guard_token = 0) is rejected with EPERM (1).
    let mut vma_munmap = encode_vma_guard_wire(
        VMA_GUARD_OP_MUNMAP_ATTEMPT,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_munmap.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let mut cleanup = encode_vma_guard_wire(
            VMA_GUARD_OP_UNINSTALL,
            TEST_VMA_BASE_VA,
            TEST_VMA_LENGTH,
            TEST_VMA_GUARD_TOKEN,
        );
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            LC_IOC_VMA_GUARD,
            cleanup.as_mut_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu31ctl: unguarded VMA_GUARD_OP_MUNMAP_ATTEMPT did not fail with EPERM\n",
        );
        return 5;
    }

    // 6. Uninstall VMA guard with the real token and close /dev/launchcons fd.
    let mut vma_uninstall = encode_vma_guard_wire(
        VMA_GUARD_OP_UNINSTALL,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        TEST_VMA_GUARD_TOKEN,
    );
    let uninst_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_uninstall.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if uninst_res.is_err() || close_res.is_err() {
        write_all(2, b"rxnu31ctl: VMA guard uninstall or close failed\n");
        return 6;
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
        write_all(2, b"rxnu31ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu31ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 8. Query sysctl [1, 241] (kern.launch_constraints_v31_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID];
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
            b"rxnu31ctl: sysctl kern.launch_constraints_v31_summary [1, 241] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"vma_guards=").is_none()
        || parse_kv_u64(summary, b"lc_allows=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"lc_denials=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vma_violations=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"rxnu31ctl: unexpected launch_constraints_v31_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu31ctl: release=v31.0.0 milestones=160 launch_constraints=OK vma_guard=EPERM smp_cpus=4 ",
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
