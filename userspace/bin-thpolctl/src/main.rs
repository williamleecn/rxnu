#![no_std]
#![no_main]

//! `/usr/bin/thpolctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M128 (`v24.3.0`, Phase XXVI) Mach Realtime Deadline
//! (`THREAD_TIME_CONSTRAINT_POLICY` Band `97` EDF), 4-Core L2/L3 Cache Affinity
//! (`THREAD_AFFINITY_POLICY`), `os_workgroup` Join/Leave Lifecycle, and
//! `sysctl kern.thread_rt_workgroup_summary` (`[1, 209]`):
//! 1. Submits a 24-byte `ThreadRtCtlWire` (`THPOL_OP_SET_RT_CONSTRAINT = 1`) via `#202 sysctl`
//!    (`[1, 209]`) configuring a CoreAudio-style `5ms` period (`5_000_000`), `1ms` computation
//!    (`1_000_000`), `2ms` constraint (`2_000_000`), preemptible (`1`) Band `97` EDF deadline.
//! 2. Submits `THPOL_OP_SET_AFFINITY` (`2`) binding `affinity_tag = 3` (SMP core `3`).
//! 3. Submits `THPOL_OP_WORKGROUP_JOIN` (`3`) on `wg_id = 77` followed by
//!    `THPOL_OP_WORKGROUP_LEAVE` (`4`) on `wg_id = 77` with monotonic `join_token` (`1`).
//! 4. Queries `sysctl [1, 209]`, verifies `rt_threads >= 1 && affinity_binds >= 1 &&
//!    wg_joins >= 1 && wg_leaves >= 1`, prints
//!    `thpolctl: rt_band97=OK affinity_tag=3 workgroup=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_THREAD_RT_WORKGROUP_SUMMARY_OID: i32 = 209;

const THREAD_RT_CTL_WIRE_LEN: usize = 24;
const THPOL_OP_SET_RT_CONSTRAINT: u32 = 1;
const THPOL_OP_SET_AFFINITY: u32 = 2;
const THPOL_OP_WORKGROUP_JOIN: u32 = 3;
const THPOL_OP_WORKGROUP_LEAVE: u32 = 4;

const TARGET_TID: u32 = 1;
const COREAUDIO_PERIOD_TICKS: u32 = 5_000_000;
const COREAUDIO_COMPUTATION_TICKS: u32 = 1_000_000;
const COREAUDIO_CONSTRAINT_TICKS: u32 = 2_000_000;
const COREAUDIO_PREEMPTIBLE: u32 = 1;
const TARGET_AFFINITY_TAG: u32 = 3;
const TARGET_WORKGROUP_ID: u32 = 77;

#[repr(C)]
#[derive(Copy, Clone)]
struct ThreadRtCtlWireUser {
    op: u32,
    tid: u32,
    arg0: u32,
    arg1: u32,
    arg2: u32,
    arg3: u32,
}

impl ThreadRtCtlWireUser {
    const fn new(op: u32, tid: u32, arg0: u32, arg1: u32, arg2: u32, arg3: u32) -> Self {
        Self {
            op,
            tid,
            arg0,
            arg1,
            arg2,
            arg3,
        }
    }

    fn encode(&self) -> [u8; THREAD_RT_CTL_WIRE_LEN] {
        let mut out = [0u8; THREAD_RT_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.tid.to_le_bytes());
        out[8..12].copy_from_slice(&self.arg0.to_le_bytes());
        out[12..16].copy_from_slice(&self.arg1.to_le_bytes());
        out[16..20].copy_from_slice(&self.arg2.to_le_bytes());
        out[20..24].copy_from_slice(&self.arg3.to_le_bytes());
        out
    }
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call thpolctl_entry",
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

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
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

unsafe fn submit_thread_rt_ctl(wire: &ThreadRtCtlWireUser) -> Result<(), u64> {
    let mib: [i32; 2] = [CTL_KERN, KERN_THREAD_RT_WORKGROUP_SUMMARY_OID];
    let raw = wire.encode();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        0,
        0,
        raw.as_ptr() as u64,
        THREAD_RT_CTL_WIRE_LEN as u64,
    )
    .map(|_| ())
}

unsafe fn query_thread_rt_workgroup_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_THREAD_RT_WORKGROUP_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn thpolctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mut pre_buf = [0u8; 384];
    let next_token = query_thread_rt_workgroup_summary(&mut pre_buf)
        .and_then(|s| parse_kv_u64(s, b"wg_joins="))
        .unwrap_or(0)
        .saturating_add(1);

    // 1. Configure CoreAudio-style 5ms period, 1ms computation, 2ms constraint Band 97 EDF policy
    let rt_wire = ThreadRtCtlWireUser::new(
        THPOL_OP_SET_RT_CONSTRAINT,
        TARGET_TID,
        COREAUDIO_PERIOD_TICKS,
        COREAUDIO_COMPUTATION_TICKS,
        COREAUDIO_CONSTRAINT_TICKS,
        COREAUDIO_PREEMPTIBLE,
    );
    if submit_thread_rt_ctl(&rt_wire).is_err() {
        write_all(2, b"thpolctl: THPOL_OP_SET_RT_CONSTRAINT failed\n");
        return 1;
    }

    // 2. Bind L2/L3 cache affinity_tag = 3
    let aff_wire =
        ThreadRtCtlWireUser::new(THPOL_OP_SET_AFFINITY, TARGET_TID, TARGET_AFFINITY_TAG, 0, 0, 0);
    if submit_thread_rt_ctl(&aff_wire).is_err() {
        write_all(2, b"thpolctl: THPOL_OP_SET_AFFINITY failed\n");
        return 2;
    }

    // 3. Join & leave os_workgroup wg_id = 77 (join_token = 1 on fresh boot)
    let join_wire = ThreadRtCtlWireUser::new(
        THPOL_OP_WORKGROUP_JOIN,
        TARGET_TID,
        TARGET_WORKGROUP_ID,
        0,
        0,
        0,
    );
    if submit_thread_rt_ctl(&join_wire).is_err() {
        write_all(2, b"thpolctl: THPOL_OP_WORKGROUP_JOIN failed\n");
        return 3;
    }

    let leave_wire = ThreadRtCtlWireUser::new(
        THPOL_OP_WORKGROUP_LEAVE,
        TARGET_TID,
        TARGET_WORKGROUP_ID,
        next_token as u32,
        (next_token >> 32) as u32,
        0,
    );
    if submit_thread_rt_ctl(&leave_wire).is_err() {
        write_all(2, b"thpolctl: THPOL_OP_WORKGROUP_LEAVE failed\n");
        return 4;
    }

    // 4. Query sysctl [1, 209] & verify telemetry counters
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_thread_rt_workgroup_summary(&mut sum_buf) else {
        write_all(2, b"thpolctl: sysctl [1, 209] query failed\n");
        return 5;
    };

    if parse_kv_u64(summary, b"rt_threads=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"affinity_binds=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wg_joins=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wg_leaves=").unwrap_or(0) < 1
    {
        write_all(2, b"thpolctl: unexpected thread_rt_workgroup_summary telemetry\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"thpolctl: rt_band97=OK affinity_tag=3 workgroup=OK ",
    );
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
