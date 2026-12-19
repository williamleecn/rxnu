//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_READ: u32 = 3;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_UNLINK: u32 = 10;
pub(super) const SYS_QUOTACTL: u32 = 165;
pub(super) const SYS_GETDIRENTRIES: u32 = 196;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_UNDELETE: u32 = 205;
pub(super) const SYS_DELETE: u32 = 226;

pub(super) const O_RDONLY: u64 = 0x0000;
pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const O_CREAT: u64 = 0x0200;
pub(super) const O_TRUNC: u64 = 0x0400;
pub(super) const O_DIRECTORY: u64 = 0x0010_0000;

pub(super) const ENOENT_CODE: u64 = 2;

pub(super) const USRQUOTA: i32 = 0;
pub(super) const Q_QUOTAON: i32 = 0x0100;
pub(super) const Q_QUOTAOFF: i32 = 0x0200;
pub(super) const Q_GETQUOTA: i32 = 0x0300;
pub(super) const Q_SETQUOTA: i32 = 0x0400;

pub(super) const DQBLK64_WIRE_LEN: usize = 64;
pub(super) const TARGET_QUOTA_UID: u64 = 501;
pub(super) const TARGET_BHARDLIMIT: u64 = 1_048_576;
pub(super) const KERN_VFS_QUOTA_SUMMARY_OID: i32 = 193;

pub(super) const ROOT_PATH_CS: &[u8] = b"/\0";
pub(super) const TMP_DIR_CS: &[u8] = b"/tmp\0";
pub(super) const WHITEOUT_PATH_CS: &[u8] = b"/tmp/m112_whiteout.txt\0";
pub(super) const WHITEOUT_PAYLOAD: &[u8] = b"WHITEOUT_RECOVER_OK";

#[inline(always)]
pub(super) const fn qcmd(cmd: i32, qtype: i32) -> u64 {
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
pub(super) unsafe fn bsd_syscall6(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) unsafe fn write_file_trunc(path_cs: &[u8], payload: &[u8]) -> bool {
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

pub(super) unsafe fn verify_file_exact(path_cs: &[u8], expected: &[u8]) -> bool {
    let Ok((fd, _)) = bsd_syscall6(SYS_OPEN, path_cs.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let rd = bsd_syscall6(SYS_READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    matches!(rd, Ok((n, _)) if (n as usize) == expected.len() && &buf[..expected.len()] == expected)
}

pub(super) fn cleanup_whiteout_file() {
    unsafe {
        let _ = bsd_syscall6(SYS_UNLINK, WHITEOUT_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
    }
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

