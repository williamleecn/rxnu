//! Low-level Darwin `x86_64` BSD syscall wrappers, `sysctl` helpers, `/dev/txmguard` wire ABI
//! structures, and `#![no_std]` byte formatting utilities for `/usr/bin/rxnu40ctl`.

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
pub(crate) const KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID: i32 = 286;

pub(crate) const TXM_IOC_BIND_RETYPE: u64 = 0xC030_5801;
pub(crate) const TXM_IOC_AUDIT_INVARIANT: u64 = 0xC028_5802;

const TXM_FRAME_TYPE_BIND_WIRE_LEN: usize = 48;
const TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN: usize = 40;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TxmFrameTypeBindWire {
    pub(crate) op: u32,
    pub(crate) frame_id: u32,
    pub(crate) target_type: u8,
    pub(crate) pin_count: u8,
    pub(crate) vtd_domain: u16,
    pub(crate) flags: u32,
    pub(crate) phys_addr: u64,
    pub(crate) in_ownership_token64: u64,
    pub(crate) out_ownership_token64: u64,
    pub(crate) out_active_frames: u32,
    pub(crate) out_retype_traps: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TxmCrossDomainAuditWire {
    pub(crate) expected_milestones: u32,
    pub(crate) expected_vtd_domains: u32,
    pub(crate) expected_bsd_syscalls: u32,
    pub(crate) probe_frame_id: u32,
    pub(crate) audit_nonce: u64,
    pub(crate) out_attest_digest64: u64,
    pub(crate) out_verified_invariants: u32,
    pub(crate) out_retype_traps: u32,
}

const _: () = {
    assert!(size_of::<TxmFrameTypeBindWire>() == TXM_FRAME_TYPE_BIND_WIRE_LEN);
    assert!(offset_of!(TxmFrameTypeBindWire, op) == 0);
    assert!(offset_of!(TxmFrameTypeBindWire, frame_id) == 4);
    assert!(offset_of!(TxmFrameTypeBindWire, target_type) == 8);
    assert!(offset_of!(TxmFrameTypeBindWire, pin_count) == 9);
    assert!(offset_of!(TxmFrameTypeBindWire, vtd_domain) == 10);
    assert!(offset_of!(TxmFrameTypeBindWire, flags) == 12);
    assert!(offset_of!(TxmFrameTypeBindWire, phys_addr) == 16);
    assert!(offset_of!(TxmFrameTypeBindWire, in_ownership_token64) == 24);
    assert!(offset_of!(TxmFrameTypeBindWire, out_ownership_token64) == 32);
    assert!(offset_of!(TxmFrameTypeBindWire, out_active_frames) == 40);
    assert!(offset_of!(TxmFrameTypeBindWire, out_retype_traps) == 44);

    assert!(size_of::<TxmCrossDomainAuditWire>() == TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_milestones) == 0);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_vtd_domains) == 4);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_bsd_syscalls) == 8);
    assert!(offset_of!(TxmCrossDomainAuditWire, probe_frame_id) == 12);
    assert!(offset_of!(TxmCrossDomainAuditWire, audit_nonce) == 16);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_attest_digest64) == 24);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_verified_invariants) == 32);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_retype_traps) == 36);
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
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        if let Some(&b) = tmp.get(n) {
            append_bytes(buf, pos, &[b]);
        }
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
