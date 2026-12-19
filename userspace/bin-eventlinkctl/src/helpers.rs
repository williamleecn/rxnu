//! Syscall wrappers, wire constants, and formatting helpers for `bin-eventlinkctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;
pub(crate) const SYS_MACH_EVENTLINK_SIGNAL: u32 = 496;
pub(crate) const SYS_MACH_EVENTLINK_WAIT_UNTIL: u32 = 497;
pub(crate) const SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL: u32 = 498;

pub(crate) const O_RDWR: u64 = 0x0002;

pub(crate) const KERN_CLOCK_MACH_ABSOLUTE_TIME: u64 = 1;
pub(crate) const MELC_OPTION_NO_COPYIN: u32 = 0x1;
pub(crate) const MELSW_OPTION_NONE: u64 = 0;
pub(crate) const MELSW_OPTION_NO_WAIT: u64 = 0x1;

pub(crate) const EVENTLINK_SIGNAL_COUNT_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
pub(crate) const EVENTLINK_SIGNAL_ERROR_MASK: u64 = 0xFF;
pub(crate) const EVENTLINK_SIGNAL_ERROR_SHIFT: u32 = 56;

pub(crate) const EVENTLINK_ERR_NONE: u8 = 0;
pub(crate) const EVENTLINK_ERR_TIMED_OUT: u8 = 49;

pub(crate) const EVENTLINK_IOC_CREATE_PAIR: u64 = 0xC00C_4511;
pub(crate) const EVENTLINK_IOC_DESTROY: u64 = 0x8004_4512;

pub(crate) const KERN_MACH_EVENTLINK_SUMMARY_OID: i32 = 167;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventlinkCreateWire {
    pub option: u32,
    pub out_port_a: u32,
    pub out_port_b: u32,
}

const _: () = assert!(core::mem::size_of::<EventlinkCreateWire>() == 12);

#[inline(always)]
pub(crate) const fn decode_eventlink_retval(retval: u64) -> (u64, u8) {
    (
        retval & EVENTLINK_SIGNAL_COUNT_MASK,
        ((retval >> EVENTLINK_SIGNAL_ERROR_SHIFT) & EVENTLINK_SIGNAL_ERROR_MASK) as u8,
    )
}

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

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0;
    while i <= end {
        if (i == 0 || haystack[i - 1] == b' ') && &haystack[i..i + key.len()] == key {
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
