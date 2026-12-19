#![no_std]
#![no_main]

//! `/usr/bin/rxnu29ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v29.0.0` Sesquicentennial Major Architecture GA (`150` Milestones & `30` Intel VT-d IOMMU
//! Domains) Verification Utility (Stage M150):
//! 1. Opens `/dev/trustcache` (`O_RDWR = 2`) and loads `20B` truncated SHA-256 `CDHash` module
//!    entries (`TC_IOC_LOAD_MODULE`).
//! 2. Verifies `O(log N)` binary-search launch constraint `ALLOW` (`CS_VALID_DARWIN`) AND verifies
//!    an unknown `20B` `CDHash` is strictly rejected with `EPERM` (`1`), then closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 231]` (`kern.trustcache_v29_summary`), prints:
//!    `rxnu29ctl: release=v29.0.0 milestones=150 trustcache_bsearch=OK untrusted_deny=EPERM smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn rxnu29ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/trustcache (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_TRUSTCACHE_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu29ctl: open /dev/trustcache failed\n");
            return 1;
        }
    };

    // 2. Load static base & loadable 20B SHA-256 CDHashes in reverse lexicographical order to
    //    exercise sorted insertion (0xB4.. then 0x3A..). Tolerates EEXIST on repeated runs.
    let mut load_static = encode_load_wire(
        TC_CATEGORY_STATIC_BASE,
        TC_FLAG_AMFID_BYPASS,
        TC_TEST_STATIC_MODULE_ID,
        &TRUSTED_STATIC_CDHASH,
    );
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_LOAD_MODULE,
        load_static.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Ok(_) => {
            if decode_load_total_entries(&load_static) == 0 {
                let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
                write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE returned 0 entries\n");
                return 2;
            }
        }
        Err(ERRNO_EEXIST) => {}
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE static failed\n");
            return 2;
        }
    }

    let mut load_eng = encode_load_wire(
        TC_CATEGORY_ENGINEERING_LOADABLE,
        0,
        TC_TEST_ENG_MODULE_ID,
        &TRUSTED_LOADABLE_CDHASH,
    );
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_LOAD_MODULE,
        load_eng.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Ok(_) => {
            if decode_load_total_entries(&load_eng) < 2 {
                let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
                write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE loadable count < 2\n");
                return 3;
            }
        }
        Err(ERRNO_EEXIST) => {}
        Err(_) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"rxnu29ctl: TC_IOC_LOAD_MODULE loadable failed\n");
            return 3;
        }
    }

    // 3. Verify O(log N) binary-search launch constraint ALLOW with CS_VALID_DARWIN.
    let mut eval_allow = encode_eval_wire(
        &TRUSTED_STATIC_CDHASH,
        CS_VALID_DARWIN | CS_PLATFORM_BINARY_DARWIN,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_EVAL_EXEC,
        eval_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_eval_verdict(&eval_allow) != TC_VERDICT_ALLOW
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu29ctl: TC_IOC_EVAL_EXEC trusted ALLOW failed\n");
        return 4;
    }

    // 4. Verify an unknown 20B CDHash is strictly rejected with EPERM (1).
    let mut eval_deny = encode_eval_wire(&UNTRUSTED_ROGUE_CDHASH, CS_VALID_DARWIN);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TC_IOC_EVAL_EXEC,
        eval_deny.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu29ctl: TC_IOC_EVAL_EXEC untrusted CDHash did not fail with EPERM\n",
        );
        return 5;
    }

    // 5. Close /dev/trustcache fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"rxnu29ctl: close /dev/trustcache failed\n");
        return 6;
    }

    // 6. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu29ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu29ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 7. Query sysctl [1, 231] (kern.trustcache_v29_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_TRUSTCACHE_V29_SUMMARY_OID];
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
            b"rxnu29ctl: sysctl kern.trustcache_v29_summary [1, 231] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"cached_cdhashes=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"loaded=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"lookups=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"allows=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"denials=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu29ctl: unexpected trustcache_v29_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu29ctl: release=v29.0.0 milestones=150 trustcache_bsearch=OK untrusted_deny=EPERM smp_cpus=4 ",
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
