//! Phase LXV (`M325`, `v64.0.0` GA) modular helper split for `bin-connectxctl`.

use super::*;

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

/// 8-argument Darwin `x86_64` BSD `syscall` stub for `#447 connectx`:
/// Places `[rsp + 0] = 0` (dummy return-address slot), `[rsp + 8] = len_ptr`, and
/// `[rsp + 16] = connid_ptr` at the `syscall` instruction (`options(nostack)` intentionally omitted!).
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(super) unsafe fn bsd_connectx8(
    fd: u64,
    endpoints_ptr: u64,
    associd: u64,
    flags: u64,
    iov_ptr: u64,
    iovcnt: u64,
    len_ptr: u64,
    connid_ptr: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (SYS_CONNECTX as u64);
    let cf: u8;
    asm!(
        "sub rsp, 24",
        "mov qword ptr [rsp + 0], 0",
        "mov [rsp + 8], {len_ptr}",
        "mov [rsp + 16], {connid_ptr}",
        "syscall",
        "setc {cf}",
        "add rsp, 24",
        len_ptr = in(reg) len_ptr,
        connid_ptr = in(reg) connid_ptr,
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") fd,
        in("rsi") endpoints_ptr,
        inout("rdx") associd => _,
        in("r10") flags,
        in("r8") iov_ptr,
        in("r9") iovcnt,
        out("rcx") _,
        out("r11") _,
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

pub(super) fn encode_sockaddr_in(ip: [u8; 4], port: u16) -> [u8; 16] {
    let mut sa = [0u8; 16];
    sa[0] = 16;
    sa[1] = AF_INET as u8;
    sa[2..4].copy_from_slice(&port.to_be_bytes());
    sa[4..8].copy_from_slice(&ip);
    sa
}

pub(super) fn encode_sa_endpoints(
    src_if: u32,
    src_addr_ptr: u64,
    src_addr_len: u32,
    dst_addr_ptr: u64,
    dst_addr_len: u32,
) -> [u8; 40] {
    let mut ep = [0u8; 40];
    ep[0..4].copy_from_slice(&src_if.to_le_bytes());
    ep[8..16].copy_from_slice(&src_addr_ptr.to_le_bytes());
    ep[16..20].copy_from_slice(&src_addr_len.to_le_bytes());
    ep[24..32].copy_from_slice(&dst_addr_ptr.to_le_bytes());
    ep[32..36].copy_from_slice(&dst_addr_len.to_le_bytes());
    ep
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
