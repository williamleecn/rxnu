//! BSD syscall, Mach trap, formatting, and IOKit MIG wire helpers for `/usr/bin/nvramctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
pub(crate) const SYS_FORK: u32 = 2;
pub(crate) const SYS_WRITE: u32 = 4;
pub(crate) const SYS_WAIT4: u32 = 7;
pub(crate) const SYS_SETUID: u32 = 23;

pub(crate) const MACH_TRAP_REPLY_PORT: u32 = 26;
pub(crate) const MACH_TRAP_HOST_SELF: u32 = 29;
pub(crate) const MACH_TRAP_MACH_MSG: u32 = 31;

pub(crate) const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub(crate) const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
pub(crate) const MACH_SEND_MSG: u64 = 0x0000_0001;
pub(crate) const MACH_RCV_MSG: u64 = 0x0000_0002;
pub(crate) const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

pub(crate) const K_IO_RETURN_NOT_PRIVILEGED: i32 = -536_870_207; // 0xe00002c1
pub(crate) const K_IO_RETURN_NOT_FOUND: i32 = -536_870_160; // 0xe00002f0

pub(crate) const NDR_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

#[inline(always)]
pub(crate) unsafe fn bsd_syscall4(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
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

#[inline(always)]
pub(crate) unsafe fn mach_trap7(
    trap_no: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
) -> u64 {
    let mut rax: u64 = 0x0100_0000u64 | (trap_no as u64);
    asm!(
        "sub rsp, 16",
        "mov [rsp + 8], {arg6}",
        "syscall",
        "add rsp, 16",
        arg6 = in(reg) a6,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
    );
    rax
}

pub(crate) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall4(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0) };
}

pub(crate) fn write_hex32(buf: &mut [u8], pos: &mut usize, val: u32) {
    let hex = b"0123456789abcdef";
    buf[*pos] = b'0';
    buf[*pos + 1] = b'x';
    *pos += 2;
    for shift in (0..8).rev() {
        let nib = ((val >> (shift * 4)) & 0xF) as usize;
        buf[*pos] = hex[nib];
        *pos += 1;
    }
}

pub(crate) fn write_dec(buf: &mut [u8], pos: &mut usize, mut val: usize) {
    if val == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 20];
    let mut n = 0;
    while val > 0 {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        buf[*pos] = tmp[n];
        *pos += 1;
    }
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

#[inline(always)]
pub(crate) const fn msgh_bits(remote: u8, local: u8) -> u32 {
    (remote as u32) | ((local as u32) << 8)
}

pub(crate) fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

pub(crate) fn get_u64(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

pub(crate) fn encode_hdr(buf: &mut [u8], bits: u32, size: u32, remote: u32, local: u32, id: i32) {
    put_u32(buf, 0, bits);
    put_u32(buf, 4, size);
    put_u32(buf, 8, remote);
    put_u32(buf, 12, local);
    put_u32(buf, 16, 0);
    put_u32(buf, 20, id as u32);
}

pub(crate) fn encode_mig_cstr(buf: &mut [u8], cur: &mut usize, s: &[u8]) {
    let cnt = (s.len() + 1) as u32;
    put_u32(buf, *cur, 0);
    put_u32(buf, *cur + 4, cnt);
    *cur += 8;
    buf[*cur..*cur + s.len()].copy_from_slice(s);
    buf[*cur + s.len()] = 0;
    *cur += s.len() + 1;
    while (*cur & 3) != 0 {
        buf[*cur] = 0;
        *cur += 1;
    }
}

pub(crate) unsafe fn mig_rpc(
    buf: &mut [u8; 2048],
    send_len: usize,
    reply_port: u32,
) -> Result<usize, i32> {
    put_u32(buf, 4, send_len as u32);
    let rc = mach_trap7(
        MACH_TRAP_MACH_MSG,
        buf.as_mut_ptr() as u64,
        MACH_SEND_MSG | MACH_RCV_MSG | MACH_RCV_TIMEOUT,
        send_len as u64,
        buf.len() as u64,
        reply_port as u64,
        2_000,
        0,
    ) as i32;
    if rc != 0 {
        return Err(rc);
    }
    Ok(get_u32(buf, 4) as usize)
}

pub(crate) unsafe fn mig_2828_set_xml(
    buf: &mut [u8; 2048],
    options_port: u32,
    reply_port: u32,
    xml: &[u8],
) -> Result<i32, i32> {
    buf.fill(0);
    let mut cur = 24usize;
    buf[cur..cur + 8].copy_from_slice(&NDR_X86_64);
    cur += 8;
    let blen = (xml.len() + 1) as u32;
    put_u32(buf, cur, blen);
    cur += 4;
    buf[cur..cur + xml.len()].copy_from_slice(xml);
    buf[cur + xml.len()] = 0;
    cur += xml.len() + 1;
    while (cur & 3) != 0 {
        cur += 1;
    }
    encode_hdr(
        buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        cur as u32,
        options_port,
        reply_port,
        2828,
    );
    let rep_len = mig_rpc(buf, cur, reply_port)?;
    if rep_len < 36 {
        return Err(-1);
    }
    let ret_code = get_i32(buf, 32);
    if ret_code != 0 {
        return Ok(ret_code);
    }
    if rep_len >= 40 {
        Ok(get_i32(buf, 36))
    } else {
        Ok(0)
    }
}

pub(crate) unsafe fn mig_2812_get_bytes<'a>(
    buf: &'a mut [u8; 2048],
    options_port: u32,
    reply_port: u32,
    key: &[u8],
) -> Result<&'a [u8], i32> {
    buf.fill(0);
    let mut cur = 24usize;
    buf[cur..cur + 8].copy_from_slice(&NDR_X86_64);
    cur += 8;
    encode_mig_cstr(buf, &mut cur, key);
    put_u32(buf, cur, 1024);
    cur += 4;
    encode_hdr(
        buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        cur as u32,
        options_port,
        reply_port,
        2812,
    );
    let rep_len = mig_rpc(buf, cur, reply_port)?;
    if rep_len < 36 {
        return Err(-1);
    }
    let ret_code = get_i32(buf, 32);
    if ret_code != 0 {
        return Err(ret_code);
    }
    if rep_len < 40 {
        return Err(-2);
    }
    let cnt = get_u32(buf, 36) as usize;
    if 40 + cnt > rep_len {
        return Err(-3);
    }
    Ok(&buf[40..40 + cnt])
}

pub(crate) fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}
