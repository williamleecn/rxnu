//! Extracted helpers, constants, and wire codecs for Phase LXV (<400L modularity).

use core::arch::asm;

pub(super) const SYS_EXIT: u32 = 1;
pub(super) const SYS_FORK: u32 = 2;
pub(super) const SYS_WRITE: u32 = 4;
pub(super) const SYS_WAIT4: u32 = 7;
pub(super) const SYS_SELECT: u32 = 93;
pub(super) const SYS_SYSCTL: u32 = 202;
pub(super) const SYS_BSDTHREAD_CTL: u32 = 478;

pub(super) const MACH_TRAP_REPLY_PORT: u32 = 26;
pub(super) const MACH_TRAP_THREAD_SELF: u32 = 27;
pub(super) const MACH_TRAP_MACH_MSG: u32 = 31;

pub(super) const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
pub(super) const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
pub(super) const MACH_SEND_MSG: u64 = 0x0000_0001;
pub(super) const MACH_RCV_MSG: u64 = 0x0000_0002;
pub(super) const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

pub(super) const THREAD_AFFINITY_POLICY: u32 = 4;
pub(super) const THREAD_QOS_POLICY: u32 = 9;

pub(super) const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
pub(super) const NDR_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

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

#[inline(always)]
pub(super) unsafe fn mach_trap7(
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

pub(super) fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(super) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

pub(super) fn write_i64_dec(buf: &mut [u8], pos: &mut usize, val: i64) {
    let mut u = if val < 0 {
        buf[*pos] = b'-';
        *pos += 1;
        (-val) as u64
    } else {
        val as u64
    };
    if u == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut n = 0;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        buf[*pos] = tmp[n];
        *pos += 1;
    }
}

pub(super) fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(super) fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline(always)]
pub(super) const fn msgh_bits(remote: u8, local: u8) -> u32 {
    (remote as u32) | ((local as u32) << 8)
}

pub(super) unsafe fn mig_thread_policy_set(
    thr_port: u32,
    reply_port: u32,
    flavor: u32,
    words: &[i32],
) -> Result<(), i32> {
    let mut buf = [0u8; 256];
    let send_len = 24 + 8 + 8 + words.len() * 4;
    put_u32(
        &mut buf,
        0,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, thr_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, 3617);
    buf[24..32].copy_from_slice(&NDR_X86_64);
    put_u32(&mut buf, 32, flavor);
    put_u32(&mut buf, 36, words.len() as u32);
    for (i, &w) in words.iter().enumerate() {
        put_u32(&mut buf, 40 + i * 4, w as u32);
    }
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
    let kr = get_i32(&buf, 32);
    if kr != 0 {
        Err(kr)
    } else {
        Ok(())
    }
}

pub(super) unsafe fn mig_thread_policy_get(
    thr_port: u32,
    reply_port: u32,
    flavor: u32,
    out_words: &mut [i32],
) -> Result<(), i32> {
    let mut buf = [0u8; 256];
    let send_len = 24 + 8 + 12;
    put_u32(
        &mut buf,
        0,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, thr_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, 3618);
    buf[24..32].copy_from_slice(&NDR_X86_64);
    put_u32(&mut buf, 32, flavor);
    put_u32(&mut buf, 36, out_words.len() as u32);
    put_u32(&mut buf, 40, 0);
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
    let kr = get_i32(&buf, 32);
    if kr != 0 {
        return Err(kr);
    }
    let got_cnt = (get_i32(&buf, 36) as usize).min(out_words.len());
    for i in 0..got_cnt {
        out_words[i] = get_i32(&buf, 40 + i * 4);
    }
    Ok(())
}

pub(super) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
    if haystack.len() < key.len() {
        return None;
    }
    for i in 0..=(haystack.len() - key.len()) {
        if &haystack[i..i + key.len()] == key {
            let mut p = i + key.len();
            let mut v = 0u64;
            let mut digits = 0usize;
            while p < haystack.len() && haystack[p].is_ascii_digit() {
                v = v.saturating_mul(10).saturating_add((haystack[p] - b'0') as u64);
                p += 1;
                digits += 1;
            }
            if digits > 0 {
                return Some(v);
            }
        }
    }
    None
}

