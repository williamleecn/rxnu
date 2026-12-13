#![no_std]
#![no_main]

//! `/usr/bin/machclockctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M141 (`v27.1.0`, Phase XXIX) Darwin Mach `clock` Service
//! (`MIG 203` `host_get_clock_service`, `MIG 1000..1003` `clock_get_time` /
//! `clock_get_attributes` / `clock_alarm`, `MIG 1200` `clock_set_time`, `MIG 3125107`
//! `clock_alarm_reply`) and `sysctl kern.mach_clock_rpc_summary` (`[1, 222]`):
//! 1. Submits a 24-byte `MachClockCtlWire` (`MCLK_OP_GET_CLOCK_SERVICE = 1`) via `#202 sysctl`
//!    (`[1, 222]`) resolving the `SYSTEM_CLOCK` (`0xC100`) kobject service port.
//! 2. Submits `MCLK_OP_SAMPLE_TIME_AND_ATTR` (`2`) sampling `SYSTEM_CLOCK` time and resolution.
//! 3. Submits `MCLK_OP_SCHEDULE_ALARM` (`3`) arming an asynchronous `TIME_RELATIVE` `clock_alarm`
//!    targeting reply port `0x301`.
//! 4. Submits `MCLK_OP_FIRE_DUE_ALARMS` (`4`) polling past the deadline to deliver
//!    `MIG_CLOCK_ALARM_REPLY` (`3125107`).
//! 5. Queries `sysctl [1, 222]`, verifies `service_lookups >= 1 && time_queries >= 1 &&
//!    alarms_scheduled >= 1 && alarms_fired >= 1`, prints
//!    `machclockctl: sys_clock=OK alarm_mig3125107=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

const CTL_KERN: i32 = 1;
const KERN_MACH_CLOCK_RPC_SUMMARY_OID: i32 = 222;

const MACH_CLOCK_CTL_WIRE_LEN: usize = 24;
const MCLK_OP_GET_CLOCK_SERVICE: u32 = 1;
const MCLK_OP_SAMPLE_TIME_AND_ATTR: u32 = 2;
const MCLK_OP_SCHEDULE_ALARM: u32 = 3;
const MCLK_OP_FIRE_DUE_ALARMS: u32 = 4;

const SYSTEM_CLOCK_USER: i32 = 0;
const TIME_RELATIVE_USER: i32 = 1;
const DEFAULT_ALARM_REPLY_PORT: u32 = 0x301;
const SAMPLE_NOW_NS: u64 = 1_000_000;
const ALARM_DEADLINE_NS: u64 = 2_500_000;
const FIRE_NOW_NS: u64 = 5_000_000;

#[repr(C)]
#[derive(Copy, Clone)]
struct MachClockCtlWireUser {
    op: u32,
    clock_id: i32,
    alarm_type: i32,
    reply_port: u32,
    time_ns: u64,
}

impl MachClockCtlWireUser {
    const fn new(
        op: u32,
        clock_id: i32,
        alarm_type: i32,
        reply_port: u32,
        time_ns: u64,
    ) -> Self {
        Self {
            op,
            clock_id,
            alarm_type,
            reply_port,
            time_ns,
        }
    }

    fn encode(&self) -> [u8; MACH_CLOCK_CTL_WIRE_LEN] {
        let mut out = [0u8; MACH_CLOCK_CTL_WIRE_LEN];
        out[0..4].copy_from_slice(&self.op.to_le_bytes());
        out[4..8].copy_from_slice(&self.clock_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.alarm_type.to_le_bytes());
        out[12..16].copy_from_slice(&self.reply_port.to_le_bytes());
        out[16..24].copy_from_slice(&self.time_ns.to_le_bytes());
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
    "call machclockctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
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

unsafe fn submit_mach_clock_ctl(wire: &MachClockCtlWireUser) -> Result<(), u64> {
    let mib: [i32; 2] = [CTL_KERN, KERN_MACH_CLOCK_RPC_SUMMARY_OID];
    let raw = wire.encode();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        0,
        0,
        raw.as_ptr() as u64,
        MACH_CLOCK_CTL_WIRE_LEN as u64,
    )
    .map(|_| ())
}

unsafe fn query_mach_clock_summary(buf: &mut [u8; 384]) -> Option<&[u8]> {
    let mib: [i32; 2] = [CTL_KERN, KERN_MACH_CLOCK_RPC_SUMMARY_OID];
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
pub unsafe extern "C" fn machclockctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Resolve SYSTEM_CLOCK kobject port via MIG 203 host_get_clock_service
    let get_service_wire =
        MachClockCtlWireUser::new(MCLK_OP_GET_CLOCK_SERVICE, SYSTEM_CLOCK_USER, 0, 0, 0);
    if submit_mach_clock_ctl(&get_service_wire).is_err() {
        write_all(2, b"machclockctl: MCLK_OP_GET_CLOCK_SERVICE failed\n");
        return 1;
    }

    // 2. Sample SYSTEM_CLOCK time and attributes via MIG 1000 / MIG 1001
    let sample_wire = MachClockCtlWireUser::new(
        MCLK_OP_SAMPLE_TIME_AND_ATTR,
        SYSTEM_CLOCK_USER,
        0,
        0,
        SAMPLE_NOW_NS,
    );
    if submit_mach_clock_ctl(&sample_wire).is_err() {
        write_all(2, b"machclockctl: MCLK_OP_SAMPLE_TIME_AND_ATTR failed\n");
        return 2;
    }

    // 3. Schedule asynchronous TIME_RELATIVE clock_alarm (MIG 1002)
    let schedule_wire = MachClockCtlWireUser::new(
        MCLK_OP_SCHEDULE_ALARM,
        SYSTEM_CLOCK_USER,
        TIME_RELATIVE_USER,
        DEFAULT_ALARM_REPLY_PORT,
        ALARM_DEADLINE_NS,
    );
    if submit_mach_clock_ctl(&schedule_wire).is_err() {
        write_all(2, b"machclockctl: MCLK_OP_SCHEDULE_ALARM failed\n");
        return 3;
    }

    // 4. Poll and fire due alarms delivering MIG 3125107 clock_alarm_reply
    let fire_wire =
        MachClockCtlWireUser::new(MCLK_OP_FIRE_DUE_ALARMS, SYSTEM_CLOCK_USER, 0, 0, FIRE_NOW_NS);
    if submit_mach_clock_ctl(&fire_wire).is_err() {
        write_all(2, b"machclockctl: MCLK_OP_FIRE_DUE_ALARMS failed\n");
        return 4;
    }

    // 5. Query sysctl [1, 222] & verify telemetry counters
    let mut sum_buf = [0u8; 384];
    let Some(summary) = query_mach_clock_summary(&mut sum_buf) else {
        write_all(2, b"machclockctl: sysctl [1, 222] query failed\n");
        return 5;
    };

    if parse_kv_u64(summary, b"service_lookups=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"time_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"alarms_scheduled=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"alarms_fired=").unwrap_or(0) < 1
    {
        write_all(2, b"machclockctl: unexpected mach_clock_rpc_summary telemetry\n");
        return 6;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"machclockctl: sys_clock=OK alarm_mig3125107=OK ",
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
