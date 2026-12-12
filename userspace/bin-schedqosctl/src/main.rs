#![no_std]
#![no_main]

//! `/usr/bin/schedqosctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M64 (`v11.4.0`) Darwin Clutch / QoS 6-Band Multi-Core Preemptive CPU Scheduler:
//! 1. Mach `MIG 3617` (`thread_policy_set`) & `MIG 3618` (`thread_policy_get`) round-trip for
//!    `THREAD_QOS_POLICY` (`flavor = 9`, `tier = 6`, `importance = -2`) and `THREAD_AFFINITY_POLICY`
//!    (`flavor = 4`, `affinity_tag = 7`).
//! 2. Multi-process 4-core SMP Clutch QoS workload across `USER_INTERACTIVE`, `USER_INITIATED`,
//!    `UTILITY`, `BACKGROUND`, and `MAINTENANCE` bands with interactive `select` wakeup boosts,
//!    L2 cache affinity, quantum continuations, and `sysctl kern.sched_qos_summary` (`[1, 145]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_WAIT4: u32 = 7;
const SYS_SELECT: u32 = 93;
const SYS_SYSCTL: u32 = 202;
const SYS_BSDTHREAD_CTL: u32 = 478;

const MACH_TRAP_REPLY_PORT: u32 = 26;
const MACH_TRAP_THREAD_SELF: u32 = 27;
const MACH_TRAP_MACH_MSG: u32 = 31;

const MACH_MSG_TYPE_COPY_SEND: u8 = 19;
const MACH_MSG_TYPE_MAKE_SEND_ONCE: u8 = 21;
const MACH_SEND_MSG: u64 = 0x0000_0001;
const MACH_RCV_MSG: u64 = 0x0000_0002;
const MACH_RCV_TIMEOUT: u64 = 0x0000_0100;

const THREAD_AFFINITY_POLICY: u32 = 4;
const THREAD_QOS_POLICY: u32 = 9;

const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
const NDR_X86_64: [u8; 8] = [0, 0, 0, 0, 1, 0, 0, 0];

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call schedqosctl_entry",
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

fn write_i64_dec(buf: &mut [u8], pos: &mut usize, val: i64) {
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

fn put_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline(always)]
const fn msgh_bits(remote: u8, local: u8) -> u32 {
    (remote as u32) | ((local as u32) << 8)
}

unsafe fn mig_thread_policy_set(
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

unsafe fn mig_thread_policy_get(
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
pub unsafe extern "C" fn schedqosctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let thr_self = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let reply_p = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
    if thr_self == 0 || reply_p == 0 {
        return 1;
    }

    // 1. `MIG 3617` & `MIG 3618`: `THREAD_QOS_POLICY` (`tier = 6`, `importance = -2`)
    if mig_thread_policy_set(thr_self, reply_p, THREAD_QOS_POLICY, &[6, -2]).is_err() {
        write_all(2, b"schedqosctl: MIG 3617 THREAD_QOS_POLICY failed\n");
        return 2;
    }
    let mut qos_out = [0i32; 2];
    if mig_thread_policy_get(thr_self, reply_p, THREAD_QOS_POLICY, &mut qos_out).is_err()
        || qos_out != [6, -2]
    {
        write_all(2, b"schedqosctl: MIG 3618 THREAD_QOS_POLICY mismatch\n");
        return 3;
    }

    // 2. `MIG 3617` & `MIG 3618`: `THREAD_AFFINITY_POLICY` (`affinity_tag = 7`)
    if mig_thread_policy_set(thr_self, reply_p, THREAD_AFFINITY_POLICY, &[7]).is_err() {
        write_all(2, b"schedqosctl: MIG 3617 THREAD_AFFINITY_POLICY failed\n");
        return 4;
    }
    let mut aff_out = [0i32; 1];
    if mig_thread_policy_get(thr_self, reply_p, THREAD_AFFINITY_POLICY, &mut aff_out).is_err()
        || aff_out[0] != 7
    {
        write_all(2, b"schedqosctl: MIG 3618 THREAD_AFFINITY_POLICY mismatch\n");
        return 5;
    }

    // 3. Spawn 4 concurrent QoS workers across bands (`MAINTENANCE=1`, `BACKGROUND=2`, `USER_INITIATED=5`, `USER_INTERACTIVE=6`)!
    let tiers: [u64; 4] = [1, 2, 5, 6];
    let mut pids = [0u64; 4];
    for (idx, &tier) in tiers.iter().enumerate() {
        let (pid, is_child) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(v) => v,
            Err(_) => return 6,
        };
        if is_child != 0 || pid == 0 {
            let _ = bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_SET_QOS, 0, tier, 0, 0, 0);
            let c_thr = mach_trap7(MACH_TRAP_THREAD_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
            let c_rep = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
            let _ = mig_thread_policy_set(c_thr, c_rep, THREAD_AFFINITY_POLICY, &[(idx + 1) as i32]);

            let tv_1ms: [i64; 2] = [0, 1_000];
            let mut acc = 0u64;
            for step in 0..8 {
                for k in 0..25_000u64 {
                    acc = acc.wrapping_add(k ^ tier);
                }
                if (step & 1) == 0 {
                    let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv_1ms.as_ptr() as u64, 0);
                }
            }
            core::hint::black_box(acc);
            let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
            return 0;
        }
        pids[idx] = pid;
    }

    for &cpid in &pids {
        let mut wstatus: i32 = -1;
        if bsd_syscall6(SYS_WAIT4, cpid, (&mut wstatus as *mut i32) as u64, 0, 0, 0, 0).is_err()
            || ((wstatus >> 8) & 0xFF) != 0
        {
            return 7;
        }
    }

    // 4. Read `sysctl kern.sched_qos_summary` (`[1, 145]`)
    let mib: [i32; 2] = [1, 145];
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
        return 8;
    }
    let valid = &sbuf[..slen.min(sbuf.len())];
    let dispatches = parse_kv_u64(valid, b"dispatches=").unwrap_or(0);
    let ui_disp = parse_kv_u64(valid, b"ui_disp=").unwrap_or(0);
    let bg_disp = parse_kv_u64(valid, b"bg_disp=").unwrap_or(0);
    let aff_hits = parse_kv_u64(valid, b"affinity_hits=").unwrap_or(0);
    let wake_boosts = parse_kv_u64(valid, b"wakeup_boosts=").unwrap_or(0);
    let mig_ops = parse_kv_u64(valid, b"mig_policy_ops=").unwrap_or(0);

    if dispatches == 0 || ui_disp == 0 || bg_disp == 0 || aff_hits == 0 || wake_boosts == 0 || mig_ops < 4 {
        write_all(2, b"schedqosctl: summary counters missing expected activity\n");
        write_all(2, valid);
        write_all(2, b"\n");
        return 9;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"schedqosctl: mig_qos=");
    write_i64_dec(&mut line, &mut p, qos_out[0] as i64);
    append_bytes(&mut line, &mut p, b"/");
    write_i64_dec(&mut line, &mut p, qos_out[1] as i64);
    append_bytes(&mut line, &mut p, b" affinity_tag=");
    write_i64_dec(&mut line, &mut p, aff_out[0] as i64);
    append_bytes(&mut line, &mut p, b" bands_active=OK affinity_hits=");
    write_i64_dec(&mut line, &mut p, aff_hits as i64);
    append_bytes(&mut line, &mut p, b" wakeup_boosts=");
    write_i64_dec(&mut line, &mut p, wake_boosts as i64);
    append_bytes(&mut line, &mut p, b" mig_ops=");
    write_i64_dec(&mut line, &mut p, mig_ops as i64);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
