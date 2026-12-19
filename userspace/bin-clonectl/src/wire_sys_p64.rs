//! Darwin VFS `clonefileat` / `openbyid_np` / `identitysvc` constants, `SYSCALL` helpers, and panic handler.

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
pub(super) const SYS_READ: u32 = 3;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_UNLINK: u32 = 10;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_IDENTITYSVC: u32 = 293;
pub(super) const SYS_STAT64: u32 = 338;
pub(super) const SYS_USRCTL: u32 = 445;
pub(super) const SYS_CLONEFILEAT: u32 = 462;
pub(super) const SYS_OPENBYID_NP: u32 = 479;
pub(super) const SYS_FCLONEFILEAT: u32 = 517;

pub(super) const O_RDONLY: u64 = 0x0000;
pub(super) const O_RDWR: u64 = 0x0002;
pub(super) const O_CREAT: u64 = 0x0200;
pub(super) const O_TRUNC: u64 = 0x0400;
pub(super) const EEXIST: u64 = 17;

pub(super) const AT_FDCWD_DARWIN_ARG: u64 = (-2i64) as u64;
pub(super) const DARWIN_STAT64_LEN: usize = 144;
pub(super) const IDENTITYSVC_OP_MAP_UID_TO_UUID: u64 = 1;
pub(super) const IDENTITYSVC_OP_MAP_UUID_TO_UID: u64 = 2;
pub(super) const IDENTITYSVC_MSG_LEN: usize = 24;
pub(super) const TEST_IDENTITY_UID: u32 = 501;
pub(super) const TEST_USRCTL_FLAGS: u64 = 0x5;
pub(super) const KERN_VFS_CLONE_USRCTL_SUMMARY_OID: i32 = 179;

pub(super) const DARWIN_UID_UUID_PREFIX_10: [u8; 10] = [
    0xFF, 0xEE, 0xEE, 0xBB, 0xDD, 0xDD, 0xCC, 0xCC, 0xBB, 0xBB,
];

pub(super) const CLONE_PAYLOAD: &[u8] = b"CLONE-COW-M98";
pub(super) const SRC_PATH_CS: &[u8] = b"/tmp/m98_src.txt\0";
pub(super) const DST1_PATH_CS: &[u8] = b"/tmp/m98_dst1.txt\0";
pub(super) const DST2_PATH_CS: &[u8] = b"/tmp/m98_dst2.txt\0";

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

pub(super) fn cleanup_temp_files() {
    unsafe {
        let _ = bsd_syscall6(SYS_UNLINK, SRC_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_UNLINK, DST1_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_UNLINK, DST2_PATH_CS.as_ptr() as u64, 0, 0, 0, 0, 0);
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

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
