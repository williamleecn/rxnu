//! Syscall wrappers, wire constants, and formatting helpers for `bin-fhmacctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_READ: u32 = 3;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_UNLINK: u32 = 10;
pub(crate) const SYS_VFORK: u32 = 66;
pub(crate) const SYS_GETFH: u32 = 161;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_FHOPEN: u32 = 248;
pub(crate) const SYS_MAC_MOUNT: u32 = 424;
pub(crate) const SYS_MAC_GET_MOUNT: u32 = 425;
pub(crate) const SYS_MAC_GETFSSTAT: u32 = 426;

pub(crate) const O_RDONLY: u64 = 0x0000;
pub(crate) const O_WRONLY_CREAT_TRUNC: u64 = 0x0001 | 0x0200 | 0x0400;
pub(crate) const DEFAULT_FILE_MODE: u64 = 0o644;

pub(crate) const ESTALE: u64 = 70;
pub(crate) const NFSV4_MAX_FH_SIZE: usize = 128;
pub(crate) const RXNU_CANONICAL_FH_LEN: i32 = 32;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;
pub(crate) const KERN_FH_MAC_MOUNT_SUMMARY_OID: i32 = 191;

pub(crate) const EXPECTED_SMP_CPUS: i32 = 4;
pub(crate) const EXPECTED_MILESTONES: u64 = 110;
pub(crate) const EXPECTED_VTD_DOMAINS: u64 = 22;

pub(crate) const TEST_FH_PATH: &[u8] = b"/tmp/m110_fh.txt\0";
pub(crate) const TEST_FH_PAYLOAD: &[u8] = b"FH_OK_V21";
pub(crate) const MOUNT_FSTYPE_APFS: &[u8] = b"apfs\0";
pub(crate) const MOUNT_DIR_TMP: &[u8] = b"/tmp\0";
pub(crate) const MOUNT_MAC_LABEL_CSTR: &[u8] = b"seatbelt/mount.tmp.m110\0";
pub(crate) const MOUNT_MAC_LABEL_EXPECTED: &[u8] = b"seatbelt/mount.tmp.m110";

#[repr(C)]
pub(crate) struct FhandleUser {
    pub(crate) fh_len: i32,
    pub(crate) fh_data: [u8; NFSV4_MAX_FH_SIZE],
}

const _: () = assert!(core::mem::size_of::<FhandleUser>() == 132);

#[repr(C)]
pub(crate) struct User64Mac {
    pub(crate) m_buflen: u64,
    pub(crate) m_string: u64,
}

const _: () = assert!(core::mem::size_of::<User64Mac>() == 16);

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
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
pub(crate) unsafe fn vfork_and_child_exit0() -> Result<u64, u64> {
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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
