//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_SYSCTLBYNAME: u32 = 274;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_PCI_VIRTIO_9P_SUMMARY_OID: i32 = 285;

pub(super) const V9P_IOC_GET_INFO: u64 = 0x4030_3901;
pub(super) const V9P_IOC_RPC_PROBE: u64 = 0xC020_3902;

pub(super) const V9P_INFO_WIRE_LEN: usize = 48;
pub(super) const V9P_RPC_PROBE_WIRE_LEN: usize = 32;

pub(super) const EXPECTED_V9P_VENDOR_ID: u16 = 0x1af4;
pub(super) const EXPECTED_V9P_DEVICE_ID: u16 = 0x1049;
pub(super) const EXPECTED_VTD_DOMAIN: u16 = 41;
pub(super) const EXPECTED_PCI_BUS: u8 = 8;
pub(super) const EXPECTED_MOUNT_TAG_PREFIX: &[u8; 14] = b"rxnu_ipc_tag00";
pub(super) const EXPECTED_DMA_IOVA_BASE: u64 = 0x5200_0000;

pub(super) const V9P_OP_TVERSION_PROBE: u32 = 1;
pub(super) const V9P_OP_TATTACH_CLUNK_PROBE: u32 = 2;
pub(super) const V9P_REQUESTED_MSIZE: u32 = 8192;
pub(super) const MIN_NEGOTIATED_MSIZE: u32 = 4096;
pub(super) const V9P_COOKIE_TVERSION: u64 = 0x5258_4E55_3950_0001;
pub(super) const V9P_COOKIE_TATTACH_CLUNK: u64 = 0x5258_4E55_3950_0002;

pub(super) const DEV_V9P0_CSTR: &[u8] = b"/dev/v9p0\0";
pub(super) const SYSCTL_V9P_SUMMARY_CSTR: &[u8] = b"kern.pci_virtio_9p_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Virtio9pInfoWire {
    pub(super) vendor_id: u16,
    pub(super) device_id: u16,
    pub(super) vtd_domain: u16,
    pub(super) pci_bus: u8,
    pub(super) hw_present: u8,
    pub(super) negotiated_msize: u32,
    pub(super) tag_len: u32,
    pub(super) mount_tag: [u8; 16],
    pub(super) bar4_len_bytes: u64,
    pub(super) dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct Virtio9pRpcProbeWire {
    pub(super) op: u32,
    pub(super) requested_msize: u32,
    pub(super) probe_cookie: u64,
    pub(super) out_negotiated_msize: u32,
    pub(super) out_completed_rpcs: u32,
    pub(super) out_reply_digest64: u64,
}

const _: () = {
    assert!(size_of::<Virtio9pInfoWire>() == V9P_INFO_WIRE_LEN);
    assert!(offset_of!(Virtio9pInfoWire, vendor_id) == 0);
    assert!(offset_of!(Virtio9pInfoWire, device_id) == 2);
    assert!(offset_of!(Virtio9pInfoWire, vtd_domain) == 4);
    assert!(offset_of!(Virtio9pInfoWire, pci_bus) == 6);
    assert!(offset_of!(Virtio9pInfoWire, hw_present) == 7);
    assert!(offset_of!(Virtio9pInfoWire, negotiated_msize) == 8);
    assert!(offset_of!(Virtio9pInfoWire, tag_len) == 12);
    assert!(offset_of!(Virtio9pInfoWire, mount_tag) == 16);
    assert!(offset_of!(Virtio9pInfoWire, bar4_len_bytes) == 32);
    assert!(offset_of!(Virtio9pInfoWire, dma_iova_base) == 40);

    assert!(size_of::<Virtio9pRpcProbeWire>() == V9P_RPC_PROBE_WIRE_LEN);
    assert!(offset_of!(Virtio9pRpcProbeWire, op) == 0);
    assert!(offset_of!(Virtio9pRpcProbeWire, requested_msize) == 4);
    assert!(offset_of!(Virtio9pRpcProbeWire, probe_cookie) == 8);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_negotiated_msize) == 16);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_completed_rpcs) == 20);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_reply_digest64) == 24);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call v9pctl_entry",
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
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

pub(super) unsafe fn sysctlbyname_or_mib_bytes(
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

