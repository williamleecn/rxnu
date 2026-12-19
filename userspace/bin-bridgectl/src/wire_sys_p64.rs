//! DLIL `if_bridge` / `if_vlan` wire structs, `SYSCALL` helpers, and panic handler for `bridgectl`.

use core::arch::asm;
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_OPEN: u32 = 5;
pub(super) const SYS_CLOSE: u32 = 6;
pub(super) const SYS_IOCTL: u32 = 54;
pub(super) const SYS_SYSCTL: u32 = 202;

pub(super) const O_RDWR: u64 = 0x0002;

pub(super) const DLIL_IOC_BRIDGE_CFG: u64 = 0xC010_4401;
pub(super) const DLIL_IOC_VLAN_CFG: u64 = 0xC010_4402;
pub(super) const DLIL_IOC_BRIDGE_FWD_TEST: u64 = 0xC018_4403;

pub(super) const DLIL_BRIDGE_OP_CREATE: u32 = 1;
pub(super) const DLIL_BRIDGE_OP_ADD_MEMBER_PORT: u32 = 2;
pub(super) const DLIL_BRIDGE_OP_DESTROY: u32 = 3;

pub(super) const DLIL_VLAN_OP_ATTACH: u32 = 1;
pub(super) const DLIL_VLAN_OP_DETACH: u32 = 2;

pub(super) const VLAN0_TAG_100: u16 = 100;
pub(super) const EXPECTED_FLOOD_PORT2_MASK: u32 = 0x4;
pub(super) const EXPECTED_UNICAST_PORT1_MASK: u32 = 0x2;

pub(super) const CTL_KERN: i32 = 1;
pub(super) const KERN_DLIL_BRIDGE_VLAN_SUMMARY_OID: i32 = 213;

pub(super) const DEV_DLIL_CSTR: &[u8] = b"/dev/dlil\0";

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DlilBridgeCfgWire {
    pub(super) bridge_unit: u32,
    pub(super) op: u32,
    pub(super) port_id: u32,
    pub(super) out_members: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DlilVlanCfgWire {
    pub(super) vlan_unit: u32,
    pub(super) op: u32,
    pub(super) vlan_tag: u16,
    pub(super) pcp: u8,
    pub(super) pad: u8,
    pub(super) parent_port_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(super) struct DlilBridgeFwdWire {
    pub(super) bridge_unit: u32,
    pub(super) ingress_port: u32,
    pub(super) dst_mac: [u8; 6],
    pub(super) src_mac: [u8; 6],
    pub(super) out_egress_mask: u32,
}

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

pub(super) fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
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
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
}

pub(super) fn append_hex_u32(buf: &mut [u8], pos: &mut usize, mut val: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut tmp = [0u8; 8];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = HEX[(val & 0xF) as usize];
            val >>= 4;
            n += 1;
        }
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
}

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    let end = haystack.len() - key.len();
    let mut i = 0usize;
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
