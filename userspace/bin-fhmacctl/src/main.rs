#![no_std]
#![no_main]

//! `/usr/bin/fhmacctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v21.0.0` Major Milestone GA Verification Utility (Stage M110):
//! 1. Creates `/tmp/m110_fh.txt` (`"FH_OK_V21"`), calls `#161 getfh("/tmp/m110_fh.txt", &mut fh)`,
//!    opens via `#248 fhopen(&fh, O_RDONLY = 0)`, reads 9 bytes verifying `"FH_OK_V21"`, and closes.
//! 2. Corrupts `fh.fh_data[28] ^= 0xFF` and calls `#248 fhopen(&fh, 0)` verifying `ESTALE (70)`.
//! 3. Calls `#424 __mac_mount(b"apfs\0", b"/tmp\0", 0, 0, &mac_in)` with `"seatbelt/mount.tmp.m110"`,
//!    reads it back via `#425 __mac_get_mount(b"/tmp\0", &mut mac_out)` verifying `"seatbelt/mount.tmp.m110"`,
//!    and calls `#426 __mac_getfsstat(0, 0, 0, 0, 0)` verifying mount count `>= 1`.
//! 4. Spawns a `#66 vfork()` child that immediately calls `#1 _exit(0)` and reaps it with `#7 wait4`.
//! 5. Unlinks `/tmp/m110_fh.txt`, verifies `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 191]`, prints:
//!    `fhmacctl: release=v21.0.0 fhopen=OK estale_chk=OK mac_mount=OK vfork=OK smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call fhmacctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn fhmacctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Create `/tmp/m110_fh.txt` ("FH_OK_V21"), mint handle via `#161 getfh`, open via `#248 fhopen`, read & verify.
    let Ok((wfd, _)) = bsd_syscall6(
        SYS_OPEN,
        TEST_FH_PATH.as_ptr() as u64,
        O_WRONLY_CREAT_TRUNC,
        DEFAULT_FILE_MODE,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fhmacctl: failed to create /tmp/m110_fh.txt\n");
        return 1;
    };

    if !matches!(
        bsd_syscall6(
            SYS_WRITE,
            wfd,
            TEST_FH_PAYLOAD.as_ptr() as u64,
            TEST_FH_PAYLOAD.len() as u64,
            0,
            0,
            0,
        ),
        Ok((9, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, wfd, 0, 0, 0, 0, 0);
        write_all(2, b"fhmacctl: failed to write FH_OK_V21 payload\n");
        return 2;
    }
    let _ = bsd_syscall6(SYS_CLOSE, wfd, 0, 0, 0, 0, 0);

    let mut fh = FhandleUser {
        fh_len: 0,
        fh_data: [0u8; NFSV4_MAX_FH_SIZE],
    };
    if !matches!(
        bsd_syscall6(
            SYS_GETFH,
            TEST_FH_PATH.as_ptr() as u64,
            (&mut fh as *mut FhandleUser) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) || fh.fh_len != RXNU_CANONICAL_FH_LEN
    {
        write_all(2, b"fhmacctl: #161 getfh failed\n");
        return 3;
    }

    let Ok((rfd, _)) = bsd_syscall6(
        SYS_FHOPEN,
        (&fh as *const FhandleUser) as u64,
        O_RDONLY,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"fhmacctl: #248 fhopen(O_RDONLY) failed\n");
        return 4;
    };

    let mut rbuf = [0u8; 16];
    let read_ok = matches!(
        bsd_syscall6(SYS_READ, rfd, rbuf.as_mut_ptr() as u64, 9, 0, 0, 0),
        Ok((9, _))
    ) && &rbuf[..9] == TEST_FH_PAYLOAD;
    let _ = bsd_syscall6(SYS_CLOSE, rfd, 0, 0, 0, 0, 0);
    if !read_ok {
        write_all(2, b"fhmacctl: #248 fhopen read payload mismatch\n");
        return 5;
    }

    // 2. Corrupt `fh.fh_data[28] ^= 0xFF` and verify `#248 fhopen` rejects with `ESTALE (70)`.
    fh.fh_data[28] ^= 0xFF;
    if !matches!(
        bsd_syscall6(
            SYS_FHOPEN,
            (&fh as *const FhandleUser) as u64,
            O_RDONLY,
            0,
            0,
            0,
            0,
        ),
        Err(ESTALE)
    ) {
        write_all(2, b"fhmacctl: corrupted fhandle_t did not return ESTALE (70)\n");
        return 6;
    }

    // 3. Exercise `#424 __mac_mount`, `#425 __mac_get_mount`, and `#426 __mac_getfsstat`.
    let mac_in = User64Mac {
        m_buflen: MOUNT_MAC_LABEL_CSTR.len() as u64,
        m_string: MOUNT_MAC_LABEL_CSTR.as_ptr() as u64,
    };
    if !matches!(
        bsd_syscall6(
            SYS_MAC_MOUNT,
            MOUNT_FSTYPE_APFS.as_ptr() as u64,
            MOUNT_DIR_TMP.as_ptr() as u64,
            0,
            0,
            (&mac_in as *const User64Mac) as u64,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"fhmacctl: #424 __mac_mount(/tmp) failed\n");
        return 7;
    }

    let mut label_out = [0u8; 64];
    let mut mac_out = User64Mac {
        m_buflen: label_out.len() as u64,
        m_string: label_out.as_mut_ptr() as u64,
    };
    if !matches!(
        bsd_syscall6(
            SYS_MAC_GET_MOUNT,
            MOUNT_DIR_TMP.as_ptr() as u64,
            (&mut mac_out as *mut User64Mac) as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) || trim_cstr_summary(&label_out, label_out.len()) != MOUNT_MAC_LABEL_EXPECTED
    {
        write_all(2, b"fhmacctl: #425 __mac_get_mount(/tmp) label mismatch\n");
        return 8;
    }

    let Ok((mnt_count, _)) = bsd_syscall6(SYS_MAC_GETFSSTAT, 0, 0, 0, 0, 0, 0) else {
        write_all(2, b"fhmacctl: #426 __mac_getfsstat count query failed\n");
        return 9;
    };
    if mnt_count < 1 {
        write_all(2, b"fhmacctl: #426 __mac_getfsstat returned 0 mounts\n");
        return 10;
    }

    // 4. Spawn a `#66 vfork()` child that immediately calls `#1 _exit(0)` and reap with `#7 wait4`.
    let Ok(child_pid) = vfork_and_child_exit0() else {
        write_all(2, b"fhmacctl: #66 vfork failed\n");
        return 11;
    };
    let mut wstatus: i32 = -1;
    match bsd_syscall6(
        SYS_WAIT4,
        child_pid,
        (&mut wstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    ) {
        Ok((reaped_pid, _)) if reaped_pid == child_pid && wstatus == 0 => {}
        _ => {
            write_all(2, b"fhmacctl: #7 wait4 reap of vfork child failed\n");
            return 12;
        }
    }

    // 5. Unlink `/tmp/m110_fh.txt`, check `hw.activecpu` (`[6, 25] == 4`) and `sysctl [1, 191]`.
    if !matches!(
        bsd_syscall6(SYS_UNLINK, TEST_FH_PATH.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"fhmacctl: #10 unlink(/tmp/m110_fh.txt) failed\n");
        return 13;
    }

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
        write_all(2, b"fhmacctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 14;
    }

    let sum_mib: [i32; 2] = [CTL_KERN, KERN_FH_MAC_MOUNT_SUMMARY_OID];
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
        write_all(2, b"fhmacctl: sysctl kern.fh_mac_mount_summary [1, 191] failed\n");
        return 15;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"getfh_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fhopen_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"stale_rejects=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mac_mounts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mac_mount_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vfork_calls=").unwrap_or(0) < 1
    {
        write_all(2, b"fhmacctl: unexpected fh_mac_mount_summary telemetry\n");
        return 16;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"fhmacctl: release=v21.0.0 fhopen=OK estale_chk=OK mac_mount=OK vfork=OK smp_cpus=4 ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
