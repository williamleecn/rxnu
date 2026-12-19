//! Syscall wrappers, wire constants, and formatting helpers for `bin-pfroutectl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_OPEN: u32 = 5;
pub(crate) const SYS_CLOSE: u32 = 6;
pub(crate) const SYS_IOCTL: u32 = 54;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const O_RDWR: u64 = 0x0002;

pub(crate) const RTM_ADD: u8 = 0x1;
pub(crate) const RTM_DELETE: u8 = 0x2;
pub(crate) const RTM_GET: u8 = 0x4;

pub(crate) const RTF_UP: u32 = 0x1;
pub(crate) const RTF_GATEWAY: u32 = 0x2;
pub(crate) const RTF_IFSCOPE: u32 = 0x0100_0000;

pub(crate) const NDP_NUD_REACHABLE: u8 = 2;
pub(crate) const NDP_WIRE_OP_UPSERT_NA: u8 = 1;
pub(crate) const NDP_WIRE_OP_DAD_CHECK: u8 = 2;
pub(crate) const NDP_WIRE_OP_DELETE: u8 = 3;

pub(crate) const PFROUTE_IOC_RTM_CMD: u64 = 0xC018_5201;
pub(crate) const PFROUTE_IOC_NDP_NEIGHBOR: u64 = 0xC020_5202;

pub(crate) const CTL_KERN: i32 = 1;
pub(crate) const KERN_PF_ROUTE_NDP_SUMMARY_OID: i32 = 228;

pub(crate) const DEV_PFROUTE_CSTR: &[u8] = b"/dev/pfroute\0";
pub(crate) const FE80_1_IPV6: [u8; 16] = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_rtm_cmd(
    rtm_type: u8,
    prefix_len: u8,
    pad: u16,
    rtf_flags: u32,
    dst_ipv4: [u8; 4],
    gw_ipv4: [u8; 4],
    ifscope_idx: u32,
    out_matched_if: u32,
) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0] = rtm_type;
    out[1] = prefix_len;
    out[2..4].copy_from_slice(&pad.to_le_bytes());
    out[4..8].copy_from_slice(&rtf_flags.to_le_bytes());
    out[8..12].copy_from_slice(&dst_ipv4);
    out[12..16].copy_from_slice(&gw_ipv4);
    out[16..20].copy_from_slice(&ifscope_idx.to_le_bytes());
    out[20..24].copy_from_slice(&out_matched_if.to_le_bytes());
    out
}

pub(crate) fn decode_out_matched_if(raw: &[u8; 24]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

pub(crate) fn encode_ndp_wire(
    op: u8,
    nud_state: u8,
    mac: [u8; 6],
    ipv6_addr: [u8; 16],
    if_index: u32,
    out_dad_conflict: u32,
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = op;
    out[1] = nud_state;
    out[2..8].copy_from_slice(&mac);
    out[8..24].copy_from_slice(&ipv6_addr);
    out[24..28].copy_from_slice(&if_index.to_le_bytes());
    out[28..32].copy_from_slice(&out_dad_conflict.to_le_bytes());
    out
}

pub(crate) fn decode_out_dad_conflict(raw: &[u8; 32]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

#[inline(always)]
pub(crate) unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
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

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
