//! Low-level Darwin `x86_64` BSD syscall & Mach trap wrappers, packed voucher recipe
//! encoders, and `MIG 3625..3627` / `MIG 5400` / `MIG 5403` wire RPCs for `bin-voucherctl`.

use core::arch::asm;

pub(crate) const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
pub(crate) const SYS_GETPID: u32 = 20;
pub(crate) const SYS_SYSCTL: u32 = 202;

pub(crate) const MACH_TRAP_REPLY_PORT: u32 = 26;
pub(crate) const MACH_TRAP_THREAD_SELF: u32 = 27;
pub(crate) const MACH_TRAP_HOST_SELF: u32 = 29;
const MACH_TRAP_MACH_MSG: u32 = 31;
pub(crate) const MACH_TRAP_HOST_CREATE_MACH_VOUCHER: u32 = 70;
pub(crate) const MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 72;

const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;

const MACH_SEND_MSG: u64 = 0x0000_0001;
const MACH_RCV_MSG: u64 = 0x0000_0002;
const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

pub(crate) const MACH_VOUCHER_ATTR_KEY_ALL: u32 = 0xFFFF_FFFF;
pub(crate) const MACH_VOUCHER_ATTR_KEY_IMPORTANCE: u32 = 2;
pub(crate) const MACH_VOUCHER_ATTR_KEY_BANK: u32 = 3;
pub(crate) const MACH_VOUCHER_ATTR_KEY_PTHPRIORITY: u32 = 4;
pub(crate) const MACH_VOUCHER_ATTR_KEY_USER_DATA: u32 = 7;

pub(crate) const MACH_VOUCHER_ATTR_COPY: u32 = 1;
pub(crate) const MACH_VOUCHER_ATTR_SET_VALUE_HANDLE: u32 = 3;
pub(crate) const MACH_VOUCHER_ATTR_IMPORTANCE_SELF: u32 = 200;
const MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL: u32 = 201;
pub(crate) const MACH_VOUCHER_ATTR_USER_DATA_STORE: u32 = 211;

const MIG_THREAD_GET_MACH_VOUCHER: u32 = 3625;
const MIG_THREAD_SET_MACH_VOUCHER: u32 = 3626;
const MIG_THREAD_SWAP_MACH_VOUCHER: u32 = 3627;
const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT: u32 = 5400;
const MIG_MACH_VOUCHER_ATTR_COMMAND: u32 = 5403;

pub(crate) const USER_DATA_CANARY: u64 = 0x0000_CAFE_BABE_1330;
pub(crate) const PTHPRIORITY_TARGET: u32 = 55;
const NDR_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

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
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

pub(crate) fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

pub(crate) fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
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

#[inline(always)]
const fn msgh_bits(remote: u8, local: u8) -> u32 {
    (remote as u32) | ((local as u32) << 8)
}

pub(crate) fn push_packed_recipe(
    buf: &mut [u8],
    pos: &mut usize,
    key: u32,
    command: u32,
    prev_voucher: u32,
    content: &[u8],
) {
    put_u32(buf, *pos, key);
    put_u32(buf, *pos + 4, command);
    put_u32(buf, *pos + 8, prev_voucher);
    put_u32(buf, *pos + 12, content.len() as u32);
    *pos += 16;
    append_bytes(buf, pos, content);
}

unsafe fn mig_rpc(buf: &mut [u8; 256], send_len: usize, reply_port: u32) -> Result<(), i32> {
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
        Err(rc)
    } else {
        Ok(())
    }
}

pub(crate) unsafe fn mig_5400_extract_content(
    voucher_port: u32,
    reply_port: u32,
    key: u32,
    out: &mut [u8],
) -> Result<usize, i32> {
    let mut buf = [0u8; 256];
    let send_len = 40;
    put_u32(
        &mut buf,
        0,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, voucher_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT);
    buf[24..32].copy_from_slice(&NDR_X86_64);
    put_u32(&mut buf, 32, key);
    put_u32(&mut buf, 36, out.len() as u32);
    mig_rpc(&mut buf, send_len, reply_port)?;
    if get_u32(&buf, 20) != MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT + 100 {
        return Err(-301);
    }
    let kr = get_i32(&buf, 32);
    if kr != 0 {
        return Err(kr);
    }
    let cnt = (get_u32(&buf, 36) as usize).min(out.len());
    out[..cnt].copy_from_slice(&buf[40..40 + cnt]);
    Ok(cnt)
}

pub(crate) unsafe fn mig_5403_importance_boost(
    voucher_port: u32,
    reply_port: u32,
    delta: u32,
) -> Result<u32, i32> {
    let mut buf = [0u8; 256];
    let send_len = 52;
    put_u32(
        &mut buf,
        0,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, voucher_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, MIG_MACH_VOUCHER_ATTR_COMMAND);
    buf[24..32].copy_from_slice(&NDR_X86_64);
    put_u32(&mut buf, 32, MACH_VOUCHER_ATTR_KEY_IMPORTANCE);
    put_u32(&mut buf, 36, MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL);
    put_u32(&mut buf, 40, 4);
    put_u32(&mut buf, 44, delta);
    put_u32(&mut buf, 48, 16);
    mig_rpc(&mut buf, send_len, reply_port)?;
    if get_u32(&buf, 20) != MIG_MACH_VOUCHER_ATTR_COMMAND + 100 {
        return Err(-301);
    }
    let kr = get_i32(&buf, 32);
    if kr != 0 {
        return Err(kr);
    }
    let out_cnt = get_u32(&buf, 36) as usize;
    if out_cnt < 4 {
        return Err(-300);
    }
    Ok(get_u32(&buf, 40))
}

pub(crate) unsafe fn mig_3626_thread_set_voucher(
    thr_port: u32,
    reply_port: u32,
    voucher_port: u32,
) -> Result<(), i32> {
    let mut buf = [0u8; 256];
    let send_len = 40;
    put_u32(
        &mut buf,
        0,
        MACH_MSGH_BITS_COMPLEX | msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, thr_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, MIG_THREAD_SET_MACH_VOUCHER);
    put_u32(&mut buf, 24, 1);
    put_u32(&mut buf, 28, voucher_port);
    buf[38] = MACH_MSG_TYPE_COPY_SEND;
    buf[39] = MACH_MSG_PORT_DESCRIPTOR;
    mig_rpc(&mut buf, send_len, reply_port)?;
    let kr = get_i32(&buf, 32);
    if kr != 0 {
        Err(kr)
    } else {
        Ok(())
    }
}

pub(crate) unsafe fn mig_3625_thread_get_voucher(thr_port: u32, reply_port: u32) -> Result<u32, i32> {
    let mut buf = [0u8; 256];
    let send_len = 36;
    put_u32(
        &mut buf,
        0,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, thr_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, MIG_THREAD_GET_MACH_VOUCHER);
    buf[24..32].copy_from_slice(&NDR_X86_64);
    put_u32(&mut buf, 32, 0);
    mig_rpc(&mut buf, send_len, reply_port)?;
    if (get_u32(&buf, 0) & MACH_MSGH_BITS_COMPLEX) == 0 {
        return Err(get_i32(&buf, 32));
    }
    if get_u32(&buf, 24) != 1 {
        return Err(-300);
    }
    Ok(get_u32(&buf, 28))
}

pub(crate) unsafe fn mig_3627_thread_swap_voucher(
    thr_port: u32,
    reply_port: u32,
    new_voucher: u32,
) -> Result<u32, i32> {
    let mut buf = [0u8; 256];
    let send_len = 52;
    put_u32(
        &mut buf,
        0,
        MACH_MSGH_BITS_COMPLEX | msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
    );
    put_u32(&mut buf, 4, send_len as u32);
    put_u32(&mut buf, 8, thr_port);
    put_u32(&mut buf, 12, reply_port);
    put_u32(&mut buf, 20, MIG_THREAD_SWAP_MACH_VOUCHER);
    put_u32(&mut buf, 24, 2);
    put_u32(&mut buf, 28, new_voucher);
    buf[38] = MACH_MSG_TYPE_COPY_SEND;
    buf[39] = MACH_MSG_PORT_DESCRIPTOR;
    put_u32(&mut buf, 40, 0);
    buf[50] = MACH_MSG_TYPE_COPY_SEND;
    buf[51] = MACH_MSG_PORT_DESCRIPTOR;
    mig_rpc(&mut buf, send_len, reply_port)?;
    if (get_u32(&buf, 0) & MACH_MSGH_BITS_COMPLEX) == 0 {
        return Err(get_i32(&buf, 32));
    }
    if get_u32(&buf, 24) != 1 {
        return Err(-300);
    }
    Ok(get_u32(&buf, 28))
}

pub(crate) fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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
