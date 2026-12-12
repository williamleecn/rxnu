#![no_std]
#![no_main]

//! `/usr/bin/workintctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M67 (`v12.2.0`) Darwin `work_interval_ctl` (`#499`) & `kqueue_workloop_ctl` (`#530`):
//! 1. `WORK_INTERVAL_OPERATION_CREATE2` (`COREAUDIO` joinable interval -> `wi_id` + Mach `wi_port`),
//!    `GET_FLAGS`, `SET_NAME`, `JOIN` (verifying `COREAUDIO` realtime priority promotion to `63` via
//!    `#478 BSDTHREAD_CTL_GET_QOS`), `NOTIFY` (2 on-time frames + 1 missed-deadline frame), and `LEAVE`.
//! 2. `#530 kqueue_workloop_ctl` (`KQ_WORKLOOP_CREATE` 36-byte packed `kqueue_workloop_params` with
//!    `KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD | KQ_WORKLOOP_CREATE_SCHED_PRI`, `KQ_WORKLOOP_DESTROY`),
//!    `WORK_INTERVAL_OPERATION_DESTROY`, and `sysctl kern.work_interval_summary` (`[1, 148]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_BSDTHREAD_CTL: u32 = 478;
const SYS_WORK_INTERVAL_CTL: u32 = 499;
const SYS_KQUEUE_WORKLOOP_CTL: u32 = 530;

const WORK_INTERVAL_OPERATION_DESTROY: u64 = 2;
const WORK_INTERVAL_OPERATION_NOTIFY: u64 = 3;
const WORK_INTERVAL_OPERATION_CREATE2: u64 = 4;
const WORK_INTERVAL_OPERATION_JOIN: u64 = 5;
const WORK_INTERVAL_OPERATION_GET_FLAGS: u64 = 9;
const WORK_INTERVAL_OPERATION_SET_NAME: u64 = 10;

const WORK_INTERVAL_FLAG_JOINABLE: u32 = 0x1;
const WORK_INTERVAL_FLAG_GROUP: u32 = 0x2;
const WORK_INTERVAL_FLAG_UNRESTRICTED: u32 = 0x4;
const WORK_INTERVAL_TYPE_COREAUDIO: u32 = 0x1 << 28;

const KQ_WORKLOOP_CREATE: u64 = 0x01;
const KQ_WORKLOOP_DESTROY: u64 = 0x02;
const KQ_WORKLOOP_CREATE_SCHED_PRI: i32 = 0x01;
const KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD: i32 = 0x10;

const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call workintctl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn get_eff_prio() -> u32 {
    unsafe {
        bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0)
            .map(|(v, _)| ((v >> 24) & 0xFF) as u32)
            .unwrap_or(0)
    }
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut u: u64) {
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

fn parse_kv_u64(haystack: &[u8], key: &[u8]) -> Option<u64> {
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

#[no_mangle]
pub unsafe extern "C" fn workintctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let cflags = WORK_INTERVAL_FLAG_JOINABLE
        | WORK_INTERVAL_FLAG_GROUP
        | WORK_INTERVAL_FLAG_UNRESTRICTED
        | WORK_INTERVAL_TYPE_COREAUDIO;
    let mut cp = [0u8; 16];
    cp[12..16].copy_from_slice(&cflags.to_le_bytes());
    if bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_CREATE2,
        0,
        cp.as_mut_ptr() as u64,
        16,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"workintctl: CREATE2 failed\n");
        return 1;
    }
    let wi_id = u64::from_le_bytes([cp[0], cp[1], cp[2], cp[3], cp[4], cp[5], cp[6], cp[7]]);
    let wi_port = u32::from_le_bytes([cp[8], cp[9], cp[10], cp[11]]);
    if wi_id == 0 || wi_port == 0 {
        return 1;
    }

    let mut got_flags: u32 = 0;
    if bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_GET_FLAGS,
        wi_port as u64,
        (&mut got_flags as *mut u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
        || got_flags != cflags
    {
        return 2;
    }

    let name = b"com.apple.audio.HALB_IOThread\0";
    let _ = bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_SET_NAME,
        wi_id,
        name.as_ptr() as u64,
        name.len() as u64,
        0,
        0,
    );

    if bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_JOIN,
        0,
        (&wi_port as *const u32) as u64,
        4,
        0,
        0,
    )
    .is_err()
    {
        return 3;
    }
    let audio_prio = get_eff_prio();
    if audio_prio != 63 {
        write_all(2, b"workintctl: COREAUDIO join did not boost prio to 63\n");
        return 3;
    }

    // Notify 2 on-time audio frames + 1 missed-deadline audio frame
    for &(st, fin, dl) in &[
        (1_000_000u64, 2_200_000u64, 2_900_000u64),
        (2_900_000u64, 4_100_000u64, 5_800_000u64),
        (5_800_000u64, 9_100_000u64, 8_700_000u64),
    ] {
        let mut notif = [0u8; 40];
        notif[0..8].copy_from_slice(&st.to_le_bytes());
        notif[8..16].copy_from_slice(&fin.to_le_bytes());
        notif[16..24].copy_from_slice(&dl.to_le_bytes());
        notif[24..32].copy_from_slice(&dl.to_le_bytes());
        if bsd_syscall6(
            SYS_WORK_INTERVAL_CTL,
            WORK_INTERVAL_OPERATION_NOTIFY,
            wi_id,
            notif.as_ptr() as u64,
            40,
            0,
            0,
        )
        .is_err()
        {
            return 4;
        }
    }

    let zero_port: u32 = 0;
    let _ = bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_JOIN,
        0,
        (&zero_port as *const u32) as u64,
        4,
        0,
        0,
    );

    // `#530 kqueue_workloop_ctl`: create bound QoS workloop (`prio = 55`), verify boost, then destroy!
    let mut wlp = [0u8; 36];
    wlp[0..4].copy_from_slice(&36i32.to_le_bytes());
    wlp[4..8].copy_from_slice(
        &(KQ_WORKLOOP_CREATE_SCHED_PRI | KQ_WORKLOOP_CREATE_WITH_BOUND_THREAD).to_le_bytes(),
    );
    wlp[8..16].copy_from_slice(&0x574C_6700u64.to_le_bytes());
    wlp[16..20].copy_from_slice(&55i32.to_le_bytes());
    if bsd_syscall6(
        SYS_KQUEUE_WORKLOOP_CTL,
        KQ_WORKLOOP_CREATE,
        0,
        wlp.as_ptr() as u64,
        36,
        0,
        0,
    )
    .is_err()
    {
        return 5;
    }
    let wl_prio = get_eff_prio();
    if wl_prio != 55 {
        return 5;
    }
    let _ = bsd_syscall6(SYS_KQUEUE_WORKLOOP_CTL, KQ_WORKLOOP_DESTROY, 0x574C_6700, 0, 0, 0, 0);
    let _ = bsd_syscall6(
        SYS_WORK_INTERVAL_CTL,
        WORK_INTERVAL_OPERATION_DESTROY,
        wi_id,
        0,
        0,
        0,
        0,
    );

    let mib: [i32; 2] = [1, 148];
    let mut sbuf = [0u8; 320];
    let mut slen = sbuf.len();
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
        return 6;
    }
    let summary = &sbuf[..slen.min(sbuf.len())];
    let on_time = parse_kv_u64(summary, b"on_time=").unwrap_or(0);
    let misses = parse_kv_u64(summary, b"deadline_misses=").unwrap_or(0);
    if on_time < 2 || misses < 1 {
        return 7;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"workintctl: audio_rt_prio=");
    write_u64_dec(&mut line, &mut p, audio_prio as u64);
    append_bytes(&mut line, &mut p, b" wl_bound_prio=");
    write_u64_dec(&mut line, &mut p, wl_prio as u64);
    append_bytes(&mut line, &mut p, b" on_time=");
    write_u64_dec(&mut line, &mut p, on_time);
    append_bytes(&mut line, &mut p, b" misses=");
    write_u64_dec(&mut line, &mut p, misses);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
