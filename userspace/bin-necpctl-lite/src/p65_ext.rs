//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-necpctl-lite`.

use super::*;

pub(super) const NECP_CLIENT_ACTION_ADD: u64 = 1;
pub(super) const NECP_CLIENT_ACTION_REMOVE: u64 = 2;
pub(super) const NECP_CLIENT_ACTION_COPY_RESULT: u64 = 4;
pub(super) const NECP_CLIENT_ACTION_ADD_FLOW: u64 = 17;

pub(super) const NECP_SESSION_ACTION_POLICY_ADD: u64 = 1;
pub(super) const NECP_SESSION_ACTION_POLICY_APPLY_ALL: u64 = 4;

pub(super) const NECP_TLV_POLICY_ORDER: u8 = 2;
pub(super) const NECP_TLV_POLICY_CONDITION: u8 = 3;
pub(super) const NECP_TLV_POLICY_RESULT: u8 = 4;

pub(super) const NECP_POLICY_CONDITION_DOMAIN: u8 = 3;
pub(super) const NECP_POLICY_CONDITION_UID: u8 = 7;
pub(super) const NECP_POLICY_CONDITION_IP_PROTOCOL: u8 = 11;
pub(super) const NECP_POLICY_CONDITION_REMOTE_ADDR: u8 = 13;

pub(super) const NECP_KERNEL_POLICY_RESULT_DROP: u32 = 2;
pub(super) const NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED: u32 = 6;
pub(super) const NECP_IFINDEX_EN1: u32 = 3;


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

pub(super) fn push_tlv(buf: &mut [u8], pos: &mut usize, tlv_type: u8, val: &[u8]) {
    if *pos + 5 + val.len() > buf.len() {
        return;
    }
    buf[*pos] = tlv_type;
    let len_bytes = (val.len() as u32).to_le_bytes();
    buf[*pos + 1..*pos + 5].copy_from_slice(&len_bytes);
    buf[*pos + 5..*pos + 5 + val.len()].copy_from_slice(val);
    *pos += 5 + val.len();
}

pub(super) fn write_u32_dec(buf: &mut [u8], pos: &mut usize, mut u: u32) {
    if u == 0 {
        if *pos < buf.len() {
            buf[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        if *pos < buf.len() {
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    }
}
