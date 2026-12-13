#![no_std]
#![no_main]

//! `/usr/bin/clonectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M98 (`v18.3.0`) VFS Copy-on-Write File Cloning (`#462 clonefileat`,
//! `#517 fclonefileat`), File-ID Direct Open (`#479 openbyid_np`), `#293 identitysvc`,
//! `#445 usrctl`, & `sysctl kern.vfs_clone_usrctl_summary` (`[1, 179]`):
//! 1. Stages `"/tmp/m98_src.txt"` (`"CLONE-COW-M98"`, 13 bytes) and clones to `"/tmp/m98_dst1.txt"`
//!    via `#462 clonefileat(-2, ..., -2, ..., 0)`, verifying `0` and duplicate `EEXIST (17)`.
//! 2. Clones open `src_fd` to `"/tmp/m98_dst2.txt"` via `#517 fclonefileat(src_fd, -2, ..., 0)`
//!    and verifies identical 13-byte payload.
//! 3. Queries `#338 stat64("/tmp/m98_dst1.txt", &mut st)` for 64-bit `st_ino` (`[8..16]`), opens
//!    directly by ID via `#479 openbyid_np(&fsid, &st_ino, 0)`, and verifies `"CLONE-COW-M98"`.
//! 4. Exercises `#293 identitysvc` (`UID 501 <-> UUID`) and `#445 usrctl(0x5)`.
//! 5. Unlinks temporary files, queries `sysctl [1, 179]`, prints verification line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_SYSCTL: u32 = 202;
const SYS_IDENTITYSVC: u32 = 293;
const SYS_STAT64: u32 = 338;
const SYS_USRCTL: u32 = 445;
const SYS_CLONEFILEAT: u32 = 462;
const SYS_OPENBYID_NP: u32 = 479;
const SYS_FCLONEFILEAT: u32 = 517;

const O_RDONLY: u64 = 0x0000;
const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const O_TRUNC: u64 = 0x0400;
const EEXIST: u64 = 17;

const AT_FDCWD_DARWIN_ARG: u64 = (-2i64) as u64;
const DARWIN_STAT64_LEN: usize = 144;
const IDENTITYSVC_OP_MAP_UID_TO_UUID: u64 = 1;
const IDENTITYSVC_OP_MAP_UUID_TO_UID: u64 = 2;
const IDENTITYSVC_MSG_LEN: usize = 24;
const TEST_IDENTITY_UID: u32 = 501;
const TEST_USRCTL_FLAGS: u64 = 0x5;
const KERN_VFS_CLONE_USRCTL_SUMMARY_OID: i32 = 179;

const DARWIN_UID_UUID_PREFIX_10: [u8; 10] = [
    0xFF, 0xEE, 0xEE, 0xBB, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB,
];

const CLONE_PAYLOAD: &[u8] = b"CLONE-COW-M98";
const SRC_PATH_CS: &[u8] = b"/tmp/m98_src.txt\0";
const DST1_PATH_CS: &[u8] = b"/tmp/m98_dst1.txt\0";
const DST2_PATH_CS: &[u8] = b"/tmp/m98_dst2.txt\0";

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call clonectl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn cleanup_temp_files() {
    unsafe {
        let _ = bsd_syscall6(SYS_UNLINK, SRC_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_UNLINK, DST1_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_UNLINK, DST2_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
    }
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
pub unsafe extern "C" fn clonectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    cleanup_temp_files();

    // 1. Stage `/tmp/m98_src.txt` ("CLONE-COW-M98", 13 bytes) & `#462 clonefileat`
    let Ok((src_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        SRC_PATH_CS.as_ptr() as u64,
        O_CREAT | O_TRUNC | O_RDWR,
        0o644,
        0,
        0,
        0,
    ) else {
        write_all(2, b"clonectl: open /tmp/m98_src.txt failed\n");
        return 1;
    };

    if !matches!(
        bsd_syscall6(
            SYS_WRITE,
            src_fd,
            CLONE_PAYLOAD.as_ptr() as u64,
            CLONE_PAYLOAD.len() as u64,
            0,
            0,
            0,
        ),
        Ok((n, _)) if n == CLONE_PAYLOAD.len() as u64
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, src_fd, 0, 0, 0, 0, 0);
        cleanup_temp_files();
        write_all(2, b"clonectl: write /tmp/m98_src.txt failed\n");
        return 2;
    }

    if !matches!(
        bsd_syscall6(
            SYS_CLONEFILEAT,
            AT_FDCWD_DARWIN_ARG,
            SRC_PATH_CS.as_ptr() as u64,
            AT_FDCWD_DARWIN_ARG,
            DST1_PATH_CS.as_ptr() as u64,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, src_fd, 0, 0, 0, 0, 0);
        cleanup_temp_files();
        write_all(2, b"clonectl: #462 clonefileat failed\n");
        return 3;
    }

    if !matches!(
        bsd_syscall6(
            SYS_CLONEFILEAT,
            AT_FDCWD_DARWIN_ARG,
            SRC_PATH_CS.as_ptr() as u64,
            AT_FDCWD_DARWIN_ARG,
            DST1_PATH_CS.as_ptr() as u64,
            0,
            0,
        ),
        Err(EEXIST)
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, src_fd, 0, 0, 0, 0, 0);
        cleanup_temp_files();
        write_all(2, b"clonectl: duplicate clonefileat did not return EEXIST\n");
        return 4;
    }

    // 2. `#517 fclonefileat(src_fd, -2, "/tmp/m98_dst2.txt", 0)` & verify 13-byte payload
    if !matches!(
        bsd_syscall6(
            SYS_FCLONEFILEAT,
            src_fd,
            AT_FDCWD_DARWIN_ARG,
            DST2_PATH_CS.as_ptr() as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_CLOSE, src_fd, 0, 0, 0, 0, 0);
        cleanup_temp_files();
        write_all(2, b"clonectl: #517 fclonefileat failed\n");
        return 5;
    }
    let _ = bsd_syscall6(SYS_CLOSE, src_fd, 0, 0, 0, 0, 0);

    let Ok((dst2_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        DST2_PATH_CS.as_ptr() as u64,
        O_RDONLY,
        0,
        0,
        0,
        0,
    ) else {
        cleanup_temp_files();
        write_all(2, b"clonectl: open /tmp/m98_dst2.txt failed\n");
        return 6;
    };
    let mut dst2_buf = [0u8; 32];
    let dst2_rd = bsd_syscall6(
        SYS_READ,
        dst2_fd,
        dst2_buf.as_mut_ptr() as u64,
        dst2_buf.len() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, dst2_fd, 0, 0, 0, 0, 0);
    let Ok((dst2_n, _)) = dst2_rd else {
        cleanup_temp_files();
        write_all(2, b"clonectl: read /tmp/m98_dst2.txt failed\n");
        return 7;
    };
    if dst2_n != CLONE_PAYLOAD.len() as u64 || &dst2_buf[..CLONE_PAYLOAD.len()] != CLONE_PAYLOAD {
        cleanup_temp_files();
        write_all(2, b"clonectl: fclonefileat payload mismatch\n");
        return 8;
    }

    // 3. `#338 stat64("/tmp/m98_dst1.txt", &mut st)` -> `#479 openbyid_np(&fsid, &st_ino, 0)`
    let mut st = [0u8; DARWIN_STAT64_LEN];
    if !matches!(
        bsd_syscall6(
            SYS_STAT64,
            DST1_PATH_CS.as_ptr() as u64,
            st.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        cleanup_temp_files();
        write_all(2, b"clonectl: #338 stat64 failed\n");
        return 9;
    }
    let st_dev = i32::from_le_bytes([st[0], st[1], st[2], st[3]]);
    let st_ino = u64::from_le_bytes([st[8], st[9], st[10], st[11], st[12], st[13], st[14], st[15]]);
    if st_ino == 0 {
        cleanup_temp_files();
        write_all(2, b"clonectl: stat64 returned zero st_ino\n");
        return 10;
    }

    let mut fsid_wire = [0u8; 8];
    fsid_wire[0..4].copy_from_slice(&st_dev.to_le_bytes());
    fsid_wire[4..8].copy_from_slice(&0x1Ai32.to_le_bytes());
    let objid_wire = st_ino.to_le_bytes();

    let Ok((byid_fd, _)) = bsd_syscall6(
        SYS_OPENBYID_NP,
        fsid_wire.as_ptr() as u64,
        objid_wire.as_ptr() as u64,
        O_RDONLY,
        0,
        0,
        0,
    ) else {
        cleanup_temp_files();
        write_all(2, b"clonectl: #479 openbyid_np failed\n");
        return 11;
    };

    let mut byid_buf = [0u8; 32];
    let byid_rd = bsd_syscall6(
        SYS_READ,
        byid_fd,
        byid_buf.as_mut_ptr() as u64,
        byid_buf.len() as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, byid_fd, 0, 0, 0, 0, 0);
    let Ok((byid_n, _)) = byid_rd else {
        cleanup_temp_files();
        write_all(2, b"clonectl: read openbyid_np fd failed\n");
        return 12;
    };
    if byid_n != CLONE_PAYLOAD.len() as u64 || &byid_buf[..CLONE_PAYLOAD.len()] != CLONE_PAYLOAD {
        cleanup_temp_files();
        write_all(2, b"clonectl: openbyid_np content mismatch\n");
        return 13;
    }

    // 4. `#293 identitysvc` (UID 501 <-> UUID) and `#445 usrctl(0x5)`
    let mut id_msg = [0u8; IDENTITYSVC_MSG_LEN];
    id_msg[0..4].copy_from_slice(&TEST_IDENTITY_UID.to_le_bytes());
    if !matches!(
        bsd_syscall6(
            SYS_IDENTITYSVC,
            IDENTITYSVC_OP_MAP_UID_TO_UUID,
            id_msg.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        cleanup_temp_files();
        write_all(2, b"clonectl: #293 identitysvc UID->UUID failed\n");
        return 14;
    }
    if id_msg[8..18] != DARWIN_UID_UUID_PREFIX_10
        || id_msg[20..24] != TEST_IDENTITY_UID.to_be_bytes()
    {
        cleanup_temp_files();
        write_all(2, b"clonectl: identitysvc UUID prefix/tail mismatch\n");
        return 15;
    }

    id_msg[0..4].copy_from_slice(&0u32.to_le_bytes());
    if !matches!(
        bsd_syscall6(
            SYS_IDENTITYSVC,
            IDENTITYSVC_OP_MAP_UUID_TO_UID,
            id_msg.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        cleanup_temp_files();
        write_all(2, b"clonectl: #293 identitysvc UUID->UID failed\n");
        return 16;
    }
    let roundtrip_uid = u32::from_le_bytes([id_msg[0], id_msg[1], id_msg[2], id_msg[3]]);
    if roundtrip_uid != TEST_IDENTITY_UID {
        cleanup_temp_files();
        write_all(2, b"clonectl: identitysvc roundtrip UID mismatch\n");
        return 17;
    }

    if !matches!(
        bsd_syscall6(SYS_USRCTL, TEST_USRCTL_FLAGS, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        cleanup_temp_files();
        write_all(2, b"clonectl: #445 usrctl(0x5) failed\n");
        return 18;
    }

    // 5. Unlink temporary files & query `sysctl [1, 179]` (`kern.vfs_clone_usrctl_summary`)
    cleanup_temp_files();

    let mib: [i32; 2] = [1, KERN_VFS_CLONE_USRCTL_SUMMARY_OID];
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
        write_all(2, b"clonectl: sysctl [1, 179] failed\n");
        return 19;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"clone_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fclone_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"cloned_bytes=").unwrap_or(0) < (CLONE_PAYLOAD.len() as u64 * 2)
        || parse_kv_u64(summary, b"openbyid_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"identity_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"usrctl_ops=").unwrap_or(0) < 1
    {
        write_all(2, b"clonectl: unexpected vfs_clone_usrctl_summary telemetry\n");
        return 20;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"clonectl: cow_clone=OK eexist_chk=OK openbyid=OK identity_uid=501 ",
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
