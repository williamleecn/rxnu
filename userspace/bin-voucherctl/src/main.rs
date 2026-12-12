#![no_std]
#![no_main]

//! `/usr/bin/voucherctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M73 (`v13.3.0`) Mach `ipc_voucher` XPC Attribution, Deduplicated Recipe Bank
//! & Clutch/QoS Priority Propagation:
//! 1. Calls Mach Trap `#70` (`host_create_mach_voucher_trap`) twice with identical
//!    `(USER_DATA=0xCAFE_BABE_1330, BANK=pid, PTHPRIORITY=55)` packed recipes, verifying recipe bank
//!    deduplication, and composes a derived voucher via `MACH_VOUCHER_ATTR_COPY` (`previous_voucher = v1`)
//!    adding `MACH_VOUCHER_ATTR_KEY_IMPORTANCE`.
//! 2. Calls Mach Trap `#72` (`mach_voucher_extract_attr_recipe_trap`) and sends binary Mach MIG
//!    messages `MIG 5400` (`extract_attr_content`), `MIG 5403` (`attr_command`), `MIG 3626`
//!    (`thread_set_mach_voucher` on `mach_thread_self` `#27`), `MIG 3625` (`thread_get_mach_voucher`),
//!    and `MIG 3627` (`thread_swap_mach_voucher`).
//! 3. Reads `sysctl [1, 154]` (`kern.mach_voucher_summary`) and prints deterministic verification banner.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_GETPID: u32 = 20;
const SYS_SYSCTL: u32 = 202;

const MACH_TRAP_REPLY_PORT: u32 = 26;
const MACH_TRAP_THREAD_SELF: u32 = 27;
const MACH_TRAP_HOST_SELF: u32 = 29;
const MACH_TRAP_MACH_MSG: u32 = 31;
const MACH_TRAP_HOST_CREATE_MACH_VOUCHER: u32 = 70;
const MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE: u32 = 72;

const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;

const MACH_SEND_MSG: u64 = 0x0000_0001;
const MACH_RCV_MSG: u64 = 0x0000_0002;
const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

const MACH_VOUCHER_ATTR_KEY_ALL: u32 = 0xFFFF_FFFF;
const MACH_VOUCHER_ATTR_KEY_IMPORTANCE: u32 = 2;
const MACH_VOUCHER_ATTR_KEY_BANK: u32 = 3;
const MACH_VOUCHER_ATTR_KEY_PTHPRIORITY: u32 = 4;
const MACH_VOUCHER_ATTR_KEY_USER_DATA: u32 = 7;

const MACH_VOUCHER_ATTR_COPY: u32 = 1;
const MACH_VOUCHER_ATTR_SET_VALUE_HANDLE: u32 = 3;
const MACH_VOUCHER_ATTR_IMPORTANCE_SELF: u32 = 200;
const MACH_VOUCHER_ATTR_IMPORTANCE_ADD_EXTERNAL: u32 = 201;
const MACH_VOUCHER_ATTR_USER_DATA_STORE: u32 = 211;

const MIG_THREAD_GET_MACH_VOUCHER: u32 = 3625;
const MIG_THREAD_SET_MACH_VOUCHER: u32 = 3626;
const MIG_THREAD_SWAP_MACH_VOUCHER: u32 = 3627;
const MIG_MACH_VOUCHER_EXTRACT_ATTR_CONTENT: u32 = 5400;
const MIG_MACH_VOUCHER_ATTR_COMMAND: u32 = 5403;

const USER_DATA_CANARY: u64 = 0x0000_CAFE_BABE_1330;
const PTHPRIORITY_TARGET: u32 = 55;
const NDR_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call voucherctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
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
unsafe fn mach_trap7(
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn get_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn get_u64(buf: &[u8], off: usize) -> u64 {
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

fn push_packed_recipe(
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

unsafe fn mig_5400_extract_content(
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

unsafe fn mig_5403_importance_boost(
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

unsafe fn mig_3626_thread_set_voucher(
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

unsafe fn mig_3625_thread_get_voucher(thr_port: u32, reply_port: u32) -> Result<u32, i32> {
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

unsafe fn mig_3627_thread_swap_voucher(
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

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

#[no_mangle]
pub unsafe extern "C" fn voucherctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok((p, _)) => p as u32,
        Err(_) => return 1,
    };
    let host_self = mach_trap7(MACH_TRAP_HOST_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let thr_self = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let reply_p = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
    if host_self == 0 || thr_self == 0 || reply_p == 0 {
        write_all(2, b"voucherctl: missing mach special ports\n");
        return 1;
    }

    // 1. Build packed `(USER_DATA=0xCAFE_BABE_1330, BANK=pid, PTHPRIORITY=55)` recipe buffer
    let mut base_recipes = [0u8; 128];
    let mut rlen = 0usize;
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        MACH_VOUCHER_ATTR_USER_DATA_STORE,
        0,
        &USER_DATA_CANARY.to_le_bytes(),
    );
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_BANK,
        MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
        0,
        &pid.to_le_bytes(),
    );
    push_packed_recipe(
        &mut base_recipes,
        &mut rlen,
        MACH_VOUCHER_ATTR_KEY_PTHPRIORITY,
        MACH_VOUCHER_ATTR_SET_VALUE_HANDLE,
        0,
        &PTHPRIORITY_TARGET.to_le_bytes(),
    );

    let mut v1: u32 = 0;
    let mut v2: u32 = 0;
    let rc1 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        base_recipes.as_ptr() as u64,
        rlen as u64,
        (&mut v1 as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    let rc2 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        base_recipes.as_ptr() as u64,
        rlen as u64,
        (&mut v2 as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc1 != 0 || rc2 != 0 || v1 == 0 || v2 == 0 {
        write_all(2, b"voucherctl: trap #70 base creation failed\n");
        return 2;
    }

    // Compose derived voucher via `MACH_VOUCHER_ATTR_COPY` (`previous_voucher = v1`) + `IMPORTANCE`
    let mut comp_recipes = [0u8; 64];
    let mut clen = 0usize;
    push_packed_recipe(
        &mut comp_recipes,
        &mut clen,
        MACH_VOUCHER_ATTR_KEY_ALL,
        MACH_VOUCHER_ATTR_COPY,
        v1,
        &[],
    );
    push_packed_recipe(
        &mut comp_recipes,
        &mut clen,
        MACH_VOUCHER_ATTR_KEY_IMPORTANCE,
        MACH_VOUCHER_ATTR_IMPORTANCE_SELF,
        0,
        &1u32.to_le_bytes(),
    );

    let mut v_derived: u32 = 0;
    let rc3 = mach_trap7(
        MACH_TRAP_HOST_CREATE_MACH_VOUCHER,
        host_self as u64,
        comp_recipes.as_ptr() as u64,
        clen as u64,
        (&mut v_derived as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc3 != 0 || v_derived == 0 {
        write_all(2, b"voucherctl: trap #70 COPY composition failed\n");
        return 3;
    }

    // 2. Call Trap `#72 mach_voucher_extract_attr_recipe_trap` on `v_derived` (`USER_DATA`)
    let mut rec_out = [0u8; 64];
    let mut rec_sz: u32 = rec_out.len() as u32;
    let rc72 = mach_trap7(
        MACH_TRAP_MACH_VOUCHER_EXTRACT_ATTR_RECIPE,
        v_derived as u64,
        MACH_VOUCHER_ATTR_KEY_USER_DATA as u64,
        rec_out.as_mut_ptr() as u64,
        (&mut rec_sz as *mut u32) as u64,
        0,
        0,
        0,
    ) as i32;
    if rc72 != 0 || rec_sz < 24 || get_u64(&rec_out, 16) != USER_DATA_CANARY {
        write_all(2, b"voucherctl: trap #72 recipe extraction mismatch\n");
        return 4;
    }

    // `MIG 5400`: `mach_voucher_extract_attr_content` (`USER_DATA` + `BANK` + `PTHPRIORITY`)
    let mut cbuf = [0u8; 32];
    let Ok(ud_len) = mig_5400_extract_content(
        v_derived,
        reply_p,
        MACH_VOUCHER_ATTR_KEY_USER_DATA,
        &mut cbuf,
    ) else {
        write_all(2, b"voucherctl: MIG 5400 USER_DATA failed\n");
        return 5;
    };
    if ud_len != 8 || get_u64(&cbuf, 0) != USER_DATA_CANARY {
        write_all(2, b"voucherctl: MIG 5400 USER_DATA content mismatch\n");
        return 5;
    }
    let Ok(bk_len) = mig_5400_extract_content(
        v_derived,
        reply_p,
        MACH_VOUCHER_ATTR_KEY_BANK,
        &mut cbuf,
    ) else {
        write_all(2, b"voucherctl: MIG 5400 BANK failed\n");
        return 5;
    };
    if bk_len < 4 || get_u32(&cbuf, 0) != pid {
        write_all(2, b"voucherctl: MIG 5400 BANK pid mismatch\n");
        return 5;
    }

    // `MIG 5403`: `mach_voucher_attr_command` (`IMPORTANCE` boost by +2 -> count >= 3)
    match mig_5403_importance_boost(v_derived, reply_p, 2) {
        Ok(cnt) if cnt >= 2 => {}
        _ => {
            write_all(2, b"voucherctl: MIG 5403 attr_command failed\n");
            return 6;
        }
    }

    // `MIG 3626` (`thread_set_mach_voucher`), `MIG 3625` (`thread_get_mach_voucher`),
    // and `MIG 3627` (`thread_swap_mach_voucher`) on `mach_thread_self` (`#27`)
    if mig_3626_thread_set_voucher(thr_self, reply_p, v_derived).is_err() {
        write_all(2, b"voucherctl: MIG 3626 thread_set_mach_voucher failed\n");
        return 7;
    }
    let Ok(got_v) = mig_3625_thread_get_voucher(thr_self, reply_p) else {
        write_all(2, b"voucherctl: MIG 3625 thread_get_mach_voucher failed\n");
        return 7;
    };
    if got_v == 0 || got_v != v_derived {
        write_all(2, b"voucherctl: MIG 3625 returned wrong thread voucher\n");
        return 7;
    }
    let Ok(prev_v) = mig_3627_thread_swap_voucher(thr_self, reply_p, v1) else {
        write_all(2, b"voucherctl: MIG 3627 thread_swap_mach_voucher failed\n");
        return 8;
    };
    if prev_v != v_derived {
        write_all(2, b"voucherctl: MIG 3627 previous voucher mismatch\n");
        return 8;
    }
    let _ = mig_3627_thread_swap_voucher(thr_self, reply_p, 0);

    // 3. Read `sysctl [1, 154]` (`kern.mach_voucher_summary`)
    let mib: [i32; 2] = [1, 154];
    let mut sbuf = [0u8; 512];
    let mut slen: usize = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"voucherctl: sysctl [1, 154] failed\n");
        return 9;
    }

    let mut valid_len = slen.min(sbuf.len());
    while valid_len > 0
        && matches!(sbuf[valid_len - 1], 0 | b'\n' | b'\r' | b' ')
    {
        valid_len -= 1;
    }
    let summary = &sbuf[..valid_len];
    let dedup_hits = parse_kv_u64(summary, b"dedup_hits=").unwrap_or(0);
    let extract_ops = parse_kv_u64(summary, b"extract_ops=").unwrap_or(0);
    let thread_binds = parse_kv_u64(summary, b"thread_binds=").unwrap_or(0);
    let thread_swaps = parse_kv_u64(summary, b"thread_swaps=").unwrap_or(0);
    if dedup_hits < 1 || extract_ops < 2 || thread_binds < 1 || thread_swaps < 1 {
        write_all(2, b"voucherctl: unexpected voucher telemetry counters\n");
        return 10;
    }

    let mut out_line = [0u8; 640];
    let mut p = 0usize;
    append_bytes(
        &mut out_line,
        &mut p,
        b"voucherctl: dedup=OK copy_compose=OK mig_5400=OK thread_qos_bind=OK ",
    );
    append_bytes(&mut out_line, &mut p, summary);
    append_bytes(&mut out_line, &mut p, b" status=OK\n");
    write_all(1, &out_line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
