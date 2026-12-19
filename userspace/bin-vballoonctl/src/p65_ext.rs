//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u32 = 534;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const VBALLOON_IOC_GET_INFO: u64 = 0x4018_4201;
pub(super) const VBALLOON_IOC_INFLATE_PAGES: u64 = 0x8004_4202;
pub(super) const VBALLOON_IOC_DEFLATE_PAGES: u64 = 0x8004_4203;
pub(super) const VBALLOON_IOC_JETSAM_RELIEF: u64 = 0xC004_4204;

pub(super) const KERN_VIRTIO_BALLOON_SUMMARY_OID: i32 = 165;
pub(super) const EXPECTED_VTD_DOMAIN: u32 = 17;
pub(super) const INFLATE_TARGET_PAGES: u32 = 16;
pub(super) const INFLATE_TARGET_BYTES: u64 = 65_536;
pub(super) const DEFLATE_STEP_PAGES: u32 = 6;
pub(super) const REMAINING_AFTER_DEFLATE: u32 = 10;

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct VballoonInfoWire {
    pub(super) hw_online: u32,
    pub(super) vtd_domain: u32,
    pub(super) current_pages: u32,
    pub(super) peak_pages: u32,
    pub(super) reclaimed_bytes: u64,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vballoonctl_entry",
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

pub(super) unsafe fn query_info(fd: u64) -> Option<VballoonInfoWire> {
    let mut info = VballoonInfoWire {
        hw_online: 0,
        vtd_domain: 0,
        current_pages: 0,
        peak_pages: 0,
        reclaimed_bytes: 0,
    };
    bsd_syscall6(
        SYS_IOCTL,
        fd,
        VBALLOON_IOC_GET_INFO,
        (&mut info as *mut VballoonInfoWire) as u64,
        0,
        0,
        0,
    )
    .ok()?;
    Some(info)
}

