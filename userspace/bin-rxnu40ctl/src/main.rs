#![no_std]
#![no_main]

//! `/usr/bin/rxnu40ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Quadragesimal `v40.0.0` `205`-Milestone & `41` Intel VT-d IOMMU Domains Major Architecture GA
//! Verification Utility (Stage M205).

mod p69_ext;
mod sys;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

use p69_ext::{run_txmguard_probes, EXPECTED_MILESTONES, EXPECTED_VTD_DOMAINS};
use sys::{
    append_bytes, append_u64_dec, bsd_syscall6, contains_subslice, parse_kv_u64,
    sysctlbyname_or_mib_bytes, sysctlbyname_or_mib_i32, trim_cstr_summary, write_all, CTL_HW,
    CTL_KERN, HW_ACTIVECPU_OID, KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID, KERN_VERSION_OID, O_RDWR,
    SYS_CLOSE, SYS_EXIT, SYS_OPEN,
};

const DEV_TXMGUARD_CSTR: &[u8] = b"/dev/txmguard\0";

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu40ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu40ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Verify `sysctl [6, 25]` `hw.activecpu >= 1`.
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu40ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Verify `sysctl [1, 4]` `kern.version` contains `b"RXNU v40.0.0"`.
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu40ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v40.0.0") {
        write_all(2, b"rxnu40ctl: kern.version missing RXNU v40.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 2. Open `/dev/txmguard` (`O_RDWR = 2`) and run steps 3..=7.
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_TXMGUARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu40ctl: open /dev/txmguard failed\n");
            return 4;
        }
    };

    let probe_rc = run_txmguard_probes(fd);
    if probe_rc != 0 {
        return probe_rc;
    }

    // 8. Read `sysctlbyname("kern.txm_domain_guard_v40_summary")` (`[1, 286]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.txm_domain_guard_v40_summary\0",
        CTL_KERN,
        KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu40ctl: sysctlbyname kern.txm_domain_guard_v40_summary or close failed\n",
            );
            return 11;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu40ctl: empty txm_domain_guard_v40_summary telemetry\n",
        );
        return 12;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != (EXPECTED_MILESTONES as u64) {
            write_all(2, b"rxnu40ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 13;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != (EXPECTED_VTD_DOMAINS as u64) {
            write_all(2, b"rxnu40ctl: unexpected vtd_domains in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 14;
        }
    }

    let mut out_line = [0u8; 1536];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu40ctl: release=v40.0.0 milestones=205 txm_sptm_guard=OK dma_retype_guard=EPERM smp_cpus=",
    );
    append_u64_dec(&mut out_line, &mut pos, smp_cpus);
    append_bytes(&mut out_line, &mut pos, b" ");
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
