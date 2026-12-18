//! Low-level Darwin `x86_64` BSD syscall wrappers, `sysctl` helpers, `/dev/ktrrseal` wire ABI
//! structures, and `#![no_std]` byte formatting utilities for `/usr/bin/rxnu39ctl`.

use core::arch::asm;
use core::mem::{offset_of, size_of};

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

pub(crate) const O_RDWR: u64 = 0x0002;
pub(crate) const ERRNO_EPERM: u64 = 1;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const CTL_HW: i32 = 6;
pub(crate) const KERN_VERSION_OID: i32 = 4;
pub(crate) const HW_ACTIVECPU_OID: i32 = 25;

pub(crate) const KTRR_IOC_REGISTER_ANCHOR: u64 = 0xC030_4B01;
pub(crate) const KTRR_IOC_ATTEST_INVARIANT: u64 = 0xC028_4B02;

const KTRR_REGISTER_ANCHOR_WIRE_LEN: usize = 48;
const KTRR_ATTEST_INVARIANT_WIRE_LEN: usize = 40;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct KtrrRegisterAnchorWire {
    pub(crate) op: u32,
    pub(crate) anchor_class: u32,
    pub(crate) anchor_base: u64,
    pub(crate) anchor_len: u64,
    pub(crate) anchor_digest: u64,
    pub(crate) out_anchor_handle: u64,
    pub(crate) out_ktrr_seal_mac: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct KtrrAttestInvariantWire {
    pub(crate) audit_op: u32,
    pub(crate) reserved: u32,
    pub(crate) anchor_handle: u64,
    pub(crate) seal_mac: u64,
    pub(crate) observed_digest: u64,
    pub(crate) out_intact: u32,
    pub(crate) out_violation_traps: u32,
}

const _: () = {
    assert!(size_of::<KtrrRegisterAnchorWire>() == KTRR_REGISTER_ANCHOR_WIRE_LEN);
    assert!(offset_of!(KtrrRegisterAnchorWire, op) == 0);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_class) == 4);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_base) == 8);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_len) == 16);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_digest) == 24);
    assert!(offset_of!(KtrrRegisterAnchorWire, out_anchor_handle) == 32);
    assert!(offset_of!(KtrrRegisterAnchorWire, out_ktrr_seal_mac) == 40);

    assert!(size_of::<KtrrAttestInvariantWire>() == KTRR_ATTEST_INVARIANT_WIRE_LEN);
    assert!(offset_of!(KtrrAttestInvariantWire, audit_op) == 0);
    assert!(offset_of!(KtrrAttestInvariantWire, reserved) == 4);
    assert!(offset_of!(KtrrAttestInvariantWire, anchor_handle) == 8);
    assert!(offset_of!(KtrrAttestInvariantWire, seal_mac) == 16);
    assert!(offset_of!(KtrrAttestInvariantWire, observed_digest) == 24);
    assert!(offset_of!(KtrrAttestInvariantWire, out_intact) == 32);
    assert!(offset_of!(KtrrAttestInvariantWire, out_violation_traps) == 36);
};

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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

pub(crate) fn append_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        append_bytes(buf, pos, &tmp[n..n + 1]);
    }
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

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let end = haystack.len() - needle.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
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

pub(crate) unsafe fn sysctlbyname_or_mib_bytes(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
    out: &mut [u8],
) -> Result<usize, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut out_len: usize = out.len();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    out_len = out.len();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(out_len)
}

pub(crate) unsafe fn sysctlbyname_or_mib_i32(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
) -> Result<i32, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut val: i32 = 0;
    let mut val_len: usize = size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(val);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    val_len = size_of::<i32>();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(val)
}

pub(crate) unsafe fn verify_nonempty_kern_oid(name_cstr: &[u8], fallback_oid: i32) -> Result<(), i32> {
    let mut buf = [0u8; 768];
    let len = match sysctlbyname_or_mib_bytes(name_cstr, CTL_KERN, fallback_oid, &mut buf) {
        Ok(len) => len,
        Err(_) => {
            write_all(2, b"rxnu39ctl: Phase XL sysctlbyname failed: ");
            write_all(2, &name_cstr[..name_cstr.len() - 1]);
            write_all(2, b"\n");
            return Err(4);
        }
    };
    if trim_cstr_summary(&buf, len).is_empty() {
        write_all(2, b"rxnu39ctl: empty Phase XL sysctl summary: ");
        write_all(2, &name_cstr[..name_cstr.len() - 1]);
        write_all(2, b"\n");
        return Err(5);
    }
    Ok(())
}
