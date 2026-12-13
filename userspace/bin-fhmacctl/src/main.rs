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

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_UNLINK: u32 = 10;
const SYS_VFORK: u32 = 66;
const SYS_GETFH: u32 = 161;
const SYS_SYSCTL: u32 = 202;
const SYS_FHOPEN: u32 = 248;
const SYS_MAC_MOUNT: u32 = 424;
const SYS_MAC_GET_MOUNT: u32 = 425;
const SYS_MAC_GETFSSTAT: u32 = 426;

const O_RDONLY: u64 = 0x0000;
const O_WRONLY_CREAT_TRUNC: u64 = 0x0001 | 0x0200 | 0x0400;
const DEFAULT_FILE_MODE: u64 = 0o644;

const ESTALE: u64 = 70;
const NFSV4_MAX_FH_SIZE: usize = 128;
const RXNU_CANONICAL_FH_LEN: i32 = 32;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_FH_MAC_MOUNT_SUMMARY_OID: i32 = 191;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 110;
const EXPECTED_VTD_DOMAINS: u64 = 22;

const TEST_FH_PATH: &[u8] = b"/tmp/m110_fh.txt\0";
const TEST_FH_PAYLOAD: &[u8] = b"FH_OK_V21";
const MOUNT_FSTYPE_APFS: &[u8] = b"apfs\0";
const MOUNT_DIR_TMP: &[u8] = b"/tmp\0";
const MOUNT_MAC_LABEL_CSTR: &[u8] = b"seatbelt/mount.tmp.m110\0";
const MOUNT_MAC_LABEL_EXPECTED: &[u8] = b"seatbelt/mount.tmp.m110";

#[repr(C)]
struct FhandleUser {
    fh_len: i32,
    fh_data: [u8; NFSV4_MAX_FH_SIZE],
}

const _: () = assert!(core::mem::size_of::<FhandleUser>() == 132);

#[repr(C)]
struct User64Mac {
    m_buflen: u64,
    m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64Mac>() == 16);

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

#[inline(always)]
unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
    }
}

/// Executes `#66 vfork()` in stackless inline assembly so the child immediately invokes `#1 _exit(0)`
/// without mutating stack memory, returning `Ok(child_pid)` to the parent.
#[inline(never)]
unsafe fn vfork_and_child_exit0() -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_VFORK as u64);
    let cf: u8;
    asm!(
        "syscall",
        "jc 2f",
        "test rdx, rdx",
        "jnz 3f",
        "test rax, rax",
        "jz 3f",
        "xor {cf}, {cf}",
        "jmp 4f",
        "3:",
        "xor edi, edi",
        "mov eax, 0x02000001",
        "syscall",
        "ud2",
        "2:",
        "mov {cf}, 1",
        "4:",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        inout("rdx") 0u64 => _,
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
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

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + key.len()] == key {
            let mut j = i + key.len();
            let mut acc = 0u64;
            let mut any = false;
            while j < haystack.len() && haystack[j].is_ascii_digit() {
                acc = acc
                    .saturating_mul(10)
                    .saturating_add((haystack[j] - b'0') as u64);
                any = true;
                j += 1;
            }
            return if any { Some(acc) } else { None };
        }
        i += 1;
    }
    None
}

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
