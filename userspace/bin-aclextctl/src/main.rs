#![no_std]
#![no_main]

//! `/usr/bin/aclextctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M102 (`v19.2.0`) Darwin Extended ACL / `xsecurity` File Security Operations:
//! 1. Builds a canonical 68-byte `kauth_filesec` (`magic = 0x012cc16d`, 1 `KAUTH_ACE_PERMIT` entry
//!    granting `KAUTH_VNODE_READ_DATA | KAUTH_VNODE_EXECUTE` to Darwin UID `501` GUID).
//! 2. Calls `#292 mkdir_extended("/tmp/m102_acldir", 0, 0, 0o750, filesec_ptr)`.
//! 3. Calls `#279 stat_extended("/tmp/m102_acldir", stat_ptr, out_fsec_ptr, &mut fsec_sz)` and
//!    verifies `fsec_sz == 68` and `magic == 0x012cc16d`.
//! 4. Calls `#284 access_extended` batch descriptor check (`AD_R_OK | AD_X_OK` for UID `501`) and
//!    verifies per-entry result `0`.
//! 5. Queries `sysctl [1, 183]` (`kern.kauth_acl_ext_summary`) and prints:
//!    `aclextctl: filesec_magic=0x12cc16d stat_ext=OK access_ext=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_RMDIR: u32 = 137;
const SYS_SYSCTL: u32 = 202;
const SYS_STAT_EXTENDED: u32 = 279;
const SYS_ACCESS_EXTENDED: u32 = 284;
const SYS_MKDIR_EXTENDED: u32 = 292;

const KERN_KAUTH_ACL_EXT_SUMMARY_OID: i32 = 183;

const KAUTH_FILESEC_MAGIC: u32 = 0x012c_c16d;
const KAUTH_FILESEC_WIRE_68: usize = 68;
const KAUTH_ACE_PERMIT: u32 = 1;
const KAUTH_VNODE_READ_DATA: u32 = 1 << 1;
const KAUTH_VNODE_EXECUTE: u32 = 1 << 3;

const ACCESSX_DESCRIPTOR_SIZE: usize = 16;
const AD_X_OK: i32 = 1;
const AD_R_OK: i32 = 4;

const TEST_DIR_MODE: u64 = 0o750;
const TEST_ACL_GRANTEE_UID: u32 = 501;
const TEST_DIR_CSTR: &[u8; 17] = b"/tmp/m102_acldir\0";

const DARWIN_GUID_PREFIX: [u8; 12] = [
    0xFF, 0xFF, 0xEE, 0xEE, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB, 0xAA, 0xAA,
];

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call aclextctl_entry",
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

const fn uid_to_darwin_guid(uid: u32) -> [u8; 16] {
    let be = uid.to_be_bytes();
    [
        DARWIN_GUID_PREFIX[0],
        DARWIN_GUID_PREFIX[1],
        DARWIN_GUID_PREFIX[2],
        DARWIN_GUID_PREFIX[3],
        DARWIN_GUID_PREFIX[4],
        DARWIN_GUID_PREFIX[5],
        DARWIN_GUID_PREFIX[6],
        DARWIN_GUID_PREFIX[7],
        DARWIN_GUID_PREFIX[8],
        DARWIN_GUID_PREFIX[9],
        DARWIN_GUID_PREFIX[10],
        DARWIN_GUID_PREFIX[11],
        be[0],
        be[1],
        be[2],
        be[3],
    ]
}

fn build_test_filesec_68() -> [u8; KAUTH_FILESEC_WIRE_68] {
    let mut buf = [0u8; KAUTH_FILESEC_WIRE_68];
    let owner_guid = uid_to_darwin_guid(0);
    let group_guid = uid_to_darwin_guid(0);
    let grantee_guid = uid_to_darwin_guid(TEST_ACL_GRANTEE_UID);
    let rights = KAUTH_VNODE_READ_DATA | KAUTH_VNODE_EXECUTE;

    buf[0..4].copy_from_slice(&KAUTH_FILESEC_MAGIC.to_le_bytes());
    buf[4..20].copy_from_slice(&owner_guid);
    buf[20..36].copy_from_slice(&group_guid);
    buf[36..40].copy_from_slice(&1u32.to_le_bytes());
    buf[40..44].copy_from_slice(&0u32.to_le_bytes());
    buf[44..60].copy_from_slice(&grantee_guid);
    buf[60..64].copy_from_slice(&KAUTH_ACE_PERMIT.to_le_bytes());
    buf[64..68].copy_from_slice(&rights.to_le_bytes());
    buf
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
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
pub unsafe extern "C" fn aclextctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // Remove any stale directory from an earlier invocation before creating fresh.
    let _ = bsd_syscall6(SYS_RMDIR, TEST_DIR_CSTR.as_ptr() as u64, 0, 0, 0, 0, 0);

    // 1. Build valid 68-byte `kauth_filesec` and call `#292 mkdir_extended`.
    let filesec_in = build_test_filesec_68();
    if bsd_syscall6(
        SYS_MKDIR_EXTENDED,
        TEST_DIR_CSTR.as_ptr() as u64,
        0,
        0,
        TEST_DIR_MODE,
        filesec_in.as_ptr() as u64,
        0,
    )
    .is_err()
    {
        write_all(2, b"aclextctl: mkdir_extended /tmp/m102_acldir failed\n");
        return 1;
    }

    // 2. Call `#279 stat_extended` and verify `fsec_sz == 68` and `magic == 0x012cc16d`.
    let mut stat_buf = [0u8; 144];
    let mut out_fsec = [0u8; 128];
    let mut fsec_sz: u64 = out_fsec.len() as u64;
    if bsd_syscall6(
        SYS_STAT_EXTENDED,
        TEST_DIR_CSTR.as_ptr() as u64,
        stat_buf.as_mut_ptr() as u64,
        out_fsec.as_mut_ptr() as u64,
        (&mut fsec_sz as *mut u64) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"aclextctl: stat_extended /tmp/m102_acldir failed\n");
        return 2;
    }

    let read_magic = u32::from_le_bytes([out_fsec[0], out_fsec[1], out_fsec[2], out_fsec[3]]);
    let read_count = u32::from_le_bytes([out_fsec[36], out_fsec[37], out_fsec[38], out_fsec[39]]);
    if fsec_sz != (KAUTH_FILESEC_WIRE_68 as u64)
        || read_magic != KAUTH_FILESEC_MAGIC
        || read_count != 1
    {
        write_all(2, b"aclextctl: stat_extended magic or size mismatch\n");
        return 3;
    }

    // 3. Call `#284 access_extended` batch descriptor check and verify per-entry result `0`.
    let mut accessx_table = [0u8; ACCESSX_DESCRIPTOR_SIZE + TEST_DIR_CSTR.len()];
    accessx_table[0..4].copy_from_slice(&(ACCESSX_DESCRIPTOR_SIZE as u32).to_le_bytes());
    accessx_table[4..8].copy_from_slice(&(AD_R_OK | AD_X_OK).to_le_bytes());
    accessx_table[ACCESSX_DESCRIPTOR_SIZE..].copy_from_slice(TEST_DIR_CSTR);

    let mut results: [i32; 1] = [-1];
    if bsd_syscall6(
        SYS_ACCESS_EXTENDED,
        accessx_table.as_ptr() as u64,
        accessx_table.len() as u64,
        results.as_mut_ptr() as u64,
        TEST_ACL_GRANTEE_UID as u64,
        0,
        0,
    )
    .is_err()
        || results[0] != 0
    {
        write_all(2, b"aclextctl: access_extended check failed\n");
        return 4;
    }

    // 4. Query `sysctl [1, 183]` (`kern.kauth_acl_ext_summary`).
    let mib: [i32; 2] = [1, KERN_KAUTH_ACL_EXT_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"aclextctl: sysctl [1, 183] failed\n");
        return 5;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"acl_nodes=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"filesec_sets=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"filesec_gets=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"accessx_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ace_permits=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ace_denies=").is_none()
    {
        write_all(2, b"aclextctl: unexpected kauth_acl_ext_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"aclextctl: filesec_magic=0x12cc16d stat_ext=OK access_ext=OK ",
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
