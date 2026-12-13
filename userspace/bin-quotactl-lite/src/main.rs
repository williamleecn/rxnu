#![no_std]
#![no_main]

//! `/usr/bin/quotactl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility for Stage M112 (`v21.2.0`):
//! 1. Enables user quota via `#165 quotactl("/", QCMD(Q_QUOTAON, USRQUOTA), 0, 0)`, configures a
//!    64-byte `DqBlk64Wire` for UID `501` (`bhardlimit = 1_048_576`) via `Q_SETQUOTA`, reads it back
//!    via `Q_GETQUOTA` verifying `bhardlimit == 1_048_576`, and disables via `Q_QUOTAOFF`.
//! 2. Creates `/tmp/m112_whiteout.txt` (`"WHITEOUT_RECOVER_OK"`), calls `#226 delete`, verifies
//!    `open` fails with `ENOENT`, calls `#205 undelete`, and verifies `"WHITEOUT_RECOVER_OK"`.
//! 3. Opens `"/tmp"` and calls `#196 getdirentries(dirfd, &mut buf, 512, &mut base)` verifying `> 0`,
//!    then unlinks `/tmp/m112_whiteout.txt`.
//! 4. Queries `sysctl [1, 193]` (`kern.vfs_quota_summary`) and prints:
//!    `quotactl_lite: dqblk_rw=OK undelete=OK direntries=OK <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_QUOTACTL: u32 = 165;
const SYS_GETDIRENTRIES: u32 = 196;
const SYS_SYSCTL: u32 = 202;
const SYS_UNDELETE: u32 = 205;
const SYS_DELETE: u32 = 226;

const O_RDONLY: u64 = 0x0000;
const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const O_TRUNC: u64 = 0x0400;
const O_DIRECTORY: u64 = 0x0010_0000;

const ENOENT_CODE: u64 = 2;

const USRQUOTA: i32 = 0;
const Q_QUOTAON: i32 = 0x0100;
const Q_QUOTAOFF: i32 = 0x0200;
const Q_GETQUOTA: i32 = 0x0300;
const Q_SETQUOTA: i32 = 0x0400;

const DQBLK64_WIRE_LEN: usize = 64;
const TARGET_QUOTA_UID: u64 = 501;
const TARGET_BHARDLIMIT: u64 = 1_048_576;
const KERN_VFS_QUOTA_SUMMARY_OID: i32 = 193;

const ROOT_PATH_CS: &[u8] = b"/\0";
const TMP_DIR_CS: &[u8] = b"/tmp\0";
const WHITEOUT_PATH_CS: &[u8] = b"/tmp/m112_whiteout.txt\0";
const WHITEOUT_PAYLOAD: &[u8] = b"WHITEOUT_RECOVER_OK";

#[inline(always)]
const fn qcmd(cmd: i32, qtype: i32) -> u64 {
    (((cmd & !0xFF) | (qtype & 0xFF)) as u32) as u64
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call quotactl_lite_entry",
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

unsafe fn write_file_trunc(path_cs: &[u8], payload: &[u8]) -> bool {
    let Ok((fd, _)) = bsd_syscall6(
        SYS_OPEN,
        path_cs.as_ptr() as u64,
        O_CREAT | O_TRUNC | O_RDWR,
        0o644,
        0,
        0,
        0,
    ) else {
        return false;
    };
    let ok = matches!(
        bsd_syscall6(
            SYS_WRITE,
            fd,
            payload.as_ptr() as u64,
            payload.len() as u64,
            0,
            0,
            0,
        ),
        Ok((n, _)) if n == payload.len() as u64
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    ok
}

unsafe fn verify_file_exact(path_cs: &[u8], expected: &[u8]) -> bool {
    let Ok((fd, _)) = bsd_syscall6(SYS_OPEN, path_cs.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let rd = bsd_syscall6(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    matches!(rd, Ok((n, _)) if (n as usize) == expected.len() && &buf[..expected.len()] == expected)
}

fn cleanup_whiteout_file() {
    unsafe {
        let _ = bsd_syscall6(SYS_UNLINK, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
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
pub unsafe extern "C" fn quotactl_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    cleanup_whiteout_file();

    // 1. Exercise `#165 quotactl` (`Q_QUOTAON` -> `Q_SETQUOTA` -> `Q_GETQUOTA` -> `Q_QUOTAOFF`)
    if !matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAON, USRQUOTA),
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"quotactl_lite: #165 quotactl Q_QUOTAON failed\n");
        return 1;
    }

    let mut dq_in = [0u8; DQBLK64_WIRE_LEN];
    dq_in[0..8].copy_from_slice(&TARGET_BHARDLIMIT.to_le_bytes());
    dq_in[8..16].copy_from_slice(&(TARGET_BHARDLIMIT / 2).to_le_bytes());
    dq_in[24..28].copy_from_slice(&1024u32.to_le_bytes());
    dq_in[28..32].copy_from_slice(&512u32.to_le_bytes());
    dq_in[44..48].copy_from_slice(&(TARGET_QUOTA_UID as u32).to_le_bytes());

    if !matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_SETQUOTA, USRQUOTA),
            TARGET_QUOTA_UID,
            dq_in.as_ptr() as u64,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAOFF, USRQUOTA),
            0,
            0,
            0,
            0,
        );
        write_all(2, b"quotactl_lite: #165 quotactl Q_SETQUOTA failed\n");
        return 2;
    }

    let mut dq_out = [0u8; DQBLK64_WIRE_LEN];
    let get_ok = matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_GETQUOTA, USRQUOTA),
            TARGET_QUOTA_UID,
            dq_out.as_mut_ptr() as u64,
            0,
            0,
        ),
        Ok((0, _))
    );
    let readback_bhard = u64::from_le_bytes([
        dq_out[0], dq_out[1], dq_out[2], dq_out[3], dq_out[4], dq_out[5], dq_out[6], dq_out[7],
    ]);

    let off_ok = matches!(
        bsd_syscall6(
            SYS_QUOTACTL,
            ROOT_PATH_CS.as_ptr() as u64,
            qcmd(Q_QUOTAOFF, USRQUOTA),
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    );

    if !get_ok || readback_bhard != TARGET_BHARDLIMIT || !off_ok {
        write_all(2, b"quotactl_lite: #165 quotactl dqblk verification failed\n");
        return 3;
    }

    // 2. Create `/tmp/m112_whiteout.txt`, `#226 delete`, verify `ENOENT`, `#205 undelete`, verify payload
    if !write_file_trunc(WHITEOUT_PATH_CS, WHITEOUT_PAYLOAD) {
        write_all(2, b"quotactl_lite: stage /tmp/m112_whiteout.txt failed\n");
        return 4;
    }

    if !matches!(
        bsd_syscall6(SYS_DELETE, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: #226 delete failed\n");
        return 5;
    }

    match bsd_syscall6(SYS_OPEN, WHITEOUT_PATH_CS.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
        Err(ENOENT_CODE) => {}
        Ok((fd, _)) => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            cleanup_whiteout_file();
            write_all(2, b"quotactl_lite: deleted file unexpectedly still visible\n");
            return 6;
        }
        Err(_) => {
            cleanup_whiteout_file();
            write_all(2, b"quotactl_lite: open after delete did not return ENOENT\n");
            return 7;
        }
    }

    if !matches!(
        bsd_syscall6(SYS_UNDELETE, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0),
        Ok((0, _))
    ) || !verify_file_exact(WHITEOUT_PATH_CS, WHITEOUT_PAYLOAD)
    {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: #205 undelete recovery verification failed\n");
        return 8;
    }

    // 3. Open `"/tmp"` while recovered file is present & verify `#196 getdirentries` returns `> 0`, then unlink
    let Ok((dirfd, _)) = bsd_syscall6(
        SYS_OPEN,
        TMP_DIR_CS.as_ptr() as u64,
        O_RDONLY | O_DIRECTORY,
        0,
        0,
        0,
        0,
    ) else {
        cleanup_whiteout_file();
        write_all(2, b"quotactl_lite: open /tmp dirfd failed\n");
        return 9;
    };

    let mut dir_buf = [0u8; 512];
    let mut base: u64 = 0;
    let dirent_res = bsd_syscall6(
        SYS_GETDIRENTRIES,
        dirfd,
        dir_buf.as_mut_ptr() as u64,
        dir_buf.len() as u64,
        (&mut base as *mut u64) as u64,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, dirfd, 0, 0, 0, 0, 0);
    cleanup_whiteout_file();

    if !matches!(dirent_res, Ok((n, _)) if (n as i64) > 0) {
        write_all(2, b"quotactl_lite: #196 getdirentries returned <= 0\n");
        return 10;
    }

    // 4. Query `sysctl [1, 193]` (`kern.vfs_quota_summary`)
    let mib: [i32; 2] = [1, KERN_VFS_QUOTA_SUMMARY_OID];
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
        write_all(2, b"quotactl_lite: sysctl [1, 193] failed\n");
        return 11;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"quotactl_calls=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"direntries_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"whiteouts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"undeletes=").unwrap_or(0) < 1
    {
        write_all(2, b"quotactl_lite: unexpected vfs_quota_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"quotactl_lite: dqblk_rw=OK undelete=OK direntries=OK ",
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
