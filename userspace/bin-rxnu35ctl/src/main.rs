#![no_std]
#![no_main]

//! `/usr/bin/rxnu35ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v35.0.0` Major Architecture GA (`180` Milestones & `36` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M180):
//! 1. Opens `/dev/credguard` (`O_RDWR = 2`), resolves `pid = getpid()` (fallback `200`),
//!    and selects sandbox test target `target_pid = pid + 77`.
//! 2. Exercises `CGUARD_IOC_SEAL_ANCHOR` (`0xC028_4B01`, `40` bytes) and
//!    `CGUARD_IOC_VERIFY_MUTATION` (`0xC020_4B02`, `32` bytes):
//!    - Anchors unprivileged process `target_pid` at `(euid = 501, ruid = 501, svuid = 501,
//!      mac_label_slot = 7)` (`op = 1`), verifying `pac_tag != 0` and `out_generation == 1`.
//!    - Audits intact `(501, 501, 501, pac_tag)`, verifying `out_integrity_ok == 1`.
//!    - Simulates unauthorized `uid = 0` memory corruption (`observed_euid = 0`,
//!      `observed_ruid = 501`, `observed_svuid = 501`, `observed_pac_tag = pac_tag`),
//!      verifying `Err(ERRNO_EPERM)` (`1`).
//!    - Unanchors `target_pid` (`CGUARD_IOC_SEAL_ANCHOR` `op = 3`).
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 261]` (`kern.kauth_cred_pac_v35_summary`), verifies `milestones=180`,
//!    `vtd_domains=36`, `xnu_bsd_syscalls=455/455`, closes `fd`, prints:
//!    `rxnu35ctl: release=v35.0.0 milestones=180 cred_pac_seal=OK uid0_trap=EPERM smp_cpus=4 <summary> status=OK\n`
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
    "call rxnu35ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu35ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/credguard` (`O_RDWR = 2`), resolve `pid = getpid()` (fallback `200`),
    //    and compute sandbox test target `target_pid = pid + 77`.
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_CREDGUARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu35ctl: open /dev/credguard failed\n");
            return 1;
        }
    };

    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(p) if p > 0 && p <= (u32::MAX as u64 - SANDBOX_TARGET_PID_OFFSET as u64) => p as u32,
        _ => FALLBACK_PID,
    };
    let target_pid = pid.wrapping_add(SANDBOX_TARGET_PID_OFFSET);

    // 2.1 Anchor unprivileged process `target_pid` at `(501, 501, 501, mac_label_slot = 7)` (`op = 1`),
    //     verifying `pac_tag != 0` and `out_generation == 1`.
    let mut anchor_wire = encode_cguard_seal_anchor_wire(
        CGUARD_OP_ANCHOR,
        target_pid,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        TEST_MAC_LABEL_SLOT,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CGUARD_IOC_SEAL_ANCHOR,
        anchor_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu35ctl: CGUARD_IOC_SEAL_ANCHOR anchor failed\n");
        return 2;
    }
    let pac_tag = decode_seal_cred_pac_tag(&anchor_wire);
    let generation = decode_seal_generation(&anchor_wire);
    if pac_tag == 0 || generation != 1 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu35ctl: invalid CGUARD_IOC_SEAL_ANCHOR pac_tag or generation\n",
        );
        return 3;
    }

    // 2.2 Audit intact `(501, 501, 501, pac_tag)`, verifying `out_integrity_ok == 1`.
    let mut intact_wire = encode_cguard_verify_mutation_wire(
        target_pid,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        pac_tag,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CGUARD_IOC_VERIFY_MUTATION,
        intact_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_verify_integrity_ok(&intact_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu35ctl: CGUARD_IOC_VERIFY_MUTATION intact audit failed\n",
        );
        return 4;
    }

    // 2.3 Simulate unauthorized `uid = 0` memory corruption (`observed_euid = 0`,
    //     `observed_ruid = 501`, `observed_svuid = 501`, `observed_pac_tag = pac_tag`),
    //     verifying `Err(ERRNO_EPERM)` (`1`).
    let mut corrupt_wire = encode_cguard_verify_mutation_wire(
        target_pid,
        TEST_CORRUPTED_ROOT_UID,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        pac_tag,
    );
    let corrupt_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        CGUARD_IOC_VERIFY_MUTATION,
        corrupt_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if corrupt_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu35ctl: simulated uid=0 corruption did not fail with EPERM\n",
        );
        return 5;
    }

    // 2.4 Unanchor `target_pid` (`CGUARD_IOC_SEAL_ANCHOR` `op = 3`).
    let mut unanchor_wire = encode_cguard_seal_anchor_wire(
        CGUARD_OP_UNANCHOR,
        target_pid,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        TEST_UNPRIV_UID,
        TEST_MAC_LABEL_SLOT,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CGUARD_IOC_SEAL_ANCHOR,
        unanchor_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu35ctl: CGUARD_IOC_SEAL_ANCHOR unanchor failed\n");
        return 6;
    }

    // 3. Verify `hw.activecpu` (`[6, 25] == 4`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`).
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
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu35ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu35ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 4. Query `sysctl [1, 261]` (`kern.kauth_cred_pac_v35_summary`), verify metrics, and close `fd`.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_KAUTH_CRED_PAC_V35_SUMMARY_OID];
    let mut sum_buf = [0u8; 512];
    let mut sum_len: usize = sum_buf.len();
    let sysctl_res = bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if sysctl_res.is_err() || close_res.is_err() {
        write_all(
            2,
            b"rxnu35ctl: sysctl kern.kauth_cred_pac_v35_summary [1, 261] or close failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    let syscalls_ok = contains_subslice(summary, b"xnu_bsd_syscalls=455/455")
        || (parse_kv_u64(summary, b"xnu_bsd_syscalls=") == Some(EXPECTED_XNU_BSD_SYSCALLS)
            && !contains_subslice(summary, b"xnu_bsd_syscalls=455/"));
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || !syscalls_ok
    {
        write_all(
            2,
            b"rxnu35ctl: unexpected kauth_cred_pac_v35_summary telemetry: ",
        );
        write_all(2, summary);
        write_all(2, b"\n");
        return 10;
    }

    let mut out_line = [0u8; 640];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu35ctl: release=v35.0.0 milestones=180 cred_pac_seal=OK uid0_trap=EPERM smp_cpus=4 ",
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
