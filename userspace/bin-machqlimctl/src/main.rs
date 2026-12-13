#![no_std]
#![no_main]

//! `/usr/bin/machqlimctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach Port Receive Queue Backpressure, Per-Sender Throttle (`EAGAIN`) & Turnstile QoS
//! Waiter Promotion (`/dev/machqlim`) Verification Utility (Stage M201, `v39.1.0`):
//! 1. Opens `/dev/machqlim` (`O_RDWR = 2`).
//! 2. `CREATE_PORT` (`MQLIM_IOC_CONFIG_PORT = 0xC030_5101`, `op = 1`, `port_id = 201`,
//!    `qlimit = 2`, `per_sender_cap = 1`).
//! 3. Sender `tid = 101` sends 1st message (`send_flags = 1`, `qos_tier = 3`, `msg_bytes = 64`,
//!    `msg_tag = 0x20101`) -> `ioctl == 0`, `out_verdict == 1`.
//! 4. Same sender `tid = 101` attempts 2nd burst message -> `ioctl < 0` (`EAGAIN` throttle).
//! 5. Second sender `tid = 102` sends message (`send_flags = 1`, `qos_tier = 4`,
//!    `msg_bytes = 64`, `msg_tag = 0x20102`) -> `ioctl == 0` (fills `qlimit = 2`).
//! 6. High-QoS third sender `tid = 103` parks on full queue (`send_flags = 2`, `qos_tier = 6`,
//!    `rel_prio = 10`, `msg_bytes = 64`, `msg_tag = 0x20103`) -> `ioctl == 0`,
//!    `out_verdict == 2`, `out_inherited_qos == 6`.
//! 7. `DEQUEUE_WAKE` (`op = 2`, `port_id = 201`) -> `ioctl == 0`, `out_woken_sender_tid == 103`.
//! 8. `DESTROY_PORT` (`op = 3`, `port_id = 201`), queries
//!    `sysctlbyname("kern.mach_port_backpressure_summary")` (`[1, 282]` fallback), closes `fd`,
//!    prints:
//!    `machqlimctl: sender_throttle=EAGAIN turnstile_wake=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID: i32 = 282;
const SYSCTL_MACH_PORT_BACKPRESSURE_SUMMARY: &[u8] = b"kern.mach_port_backpressure_summary";

const DEV_MACHQLIM_CSTR: &[u8] = b"/dev/machqlim\0";

const MQLIM_IOC_CONFIG_PORT: u64 = 0xC030_5101;
const MQLIM_IOC_ENQUEUE_ARBITRATE: u64 = 0xC028_5102;

const MQLIM_CONFIG_WIRE_LEN: usize = 48;
const MQLIM_ENQUEUE_WIRE_LEN: usize = 40;

const MQLIM_OP_CREATE_PORT: u32 = 1;
const MQLIM_OP_DEQUEUE_WAKE: u32 = 2;
const MQLIM_OP_DESTROY_PORT: u32 = 3;

const MQLIM_FLAG_NONBLOCK: u32 = 1;
const MQLIM_FLAG_WAIT_TURNSTILE: u32 = 2;

const TEST_PORT_ID: u32 = 201;
const TEST_QLIMIT: u16 = 2;
const TEST_PER_SENDER_CAP: u16 = 1;
const TEST_CONTEXT_COOKIE: u64 = 0xCAFE_0201;

const SENDER1_TID: u32 = 101;
const SENDER2_TID: u32 = 102;
const SENDER3_TID: u32 = 103;

const QOS_TIER_3: u8 = 3;
const QOS_TIER_4: u8 = 4;
const QOS_TIER_6: u8 = 6;
const REL_PRIO_HIGH: u8 = 10;
const TEST_MSG_BYTES: u16 = 64;

const MSG_TAG_101: u64 = 0x20101;
const MSG_TAG_102: u64 = 0x20102;
const MSG_TAG_103: u64 = 0x20103;

const VERDICT_ENQUEUED: u32 = 1;
const VERDICT_PARKED_TURNSTILE: u32 = 2;

fn encode_config_port_wire(
    op: u32,
    port_id: u32,
    qlimit: u16,
    per_sender_cap: u16,
    context_cookie: u64,
) -> [u8; MQLIM_CONFIG_WIRE_LEN] {
    let mut out = [0u8; MQLIM_CONFIG_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&port_id.to_le_bytes());
    out[8..10].copy_from_slice(&qlimit.to_le_bytes());
    out[10..12].copy_from_slice(&per_sender_cap.to_le_bytes());
    out[16..24].copy_from_slice(&context_cookie.to_le_bytes());
    out
}

fn decode_config_out_woken_sender_tid(raw: &[u8; MQLIM_CONFIG_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn encode_enqueue_arbitrate_wire(
    port_id: u32,
    sender_tid: u32,
    send_flags: u32,
    qos_tier: u8,
    rel_prio: u8,
    msg_bytes: u16,
    msg_tag: u64,
) -> [u8; MQLIM_ENQUEUE_WIRE_LEN] {
    let mut out = [0u8; MQLIM_ENQUEUE_WIRE_LEN];
    out[0..4].copy_from_slice(&port_id.to_le_bytes());
    out[4..8].copy_from_slice(&sender_tid.to_le_bytes());
    out[8..12].copy_from_slice(&send_flags.to_le_bytes());
    out[12] = qos_tier;
    out[13] = rel_prio;
    out[14..16].copy_from_slice(&msg_bytes.to_le_bytes());
    out[16..24].copy_from_slice(&msg_tag.to_le_bytes());
    out
}

fn decode_enqueue_out_verdict(raw: &[u8; MQLIM_ENQUEUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_enqueue_out_inherited_qos(raw: &[u8; MQLIM_ENQUEUE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machqlimctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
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

fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn trim_cstr_summary(buf: &[u8], reported_len: usize) -> &[u8] {
    let mut valid_len = reported_len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let mut nul_pos = 0usize;
    while nul_pos < valid_len {
        if buf[nul_pos] == 0 {
            return &buf[..nul_pos];
        }
        nul_pos += 1;
    }
    &buf[..valid_len]
}

#[no_mangle]
pub unsafe extern "C" fn machqlimctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machqlim (O_RDWR = 2).
    let fd = match open_dev(DEV_MACHQLIM_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"machqlimctl: open /dev/machqlim failed\n");
            return 1;
        }
    };

    // 2. CREATE_PORT (op = 1, port_id = 201, qlimit = 2, per_sender_cap = 1).
    let mut create_req = encode_config_port_wire(
        MQLIM_OP_CREATE_PORT,
        TEST_PORT_ID,
        TEST_QLIMIT,
        TEST_PER_SENDER_CAP,
        TEST_CONTEXT_COOKIE,
    );
    if ioctl_rc(fd, MQLIM_IOC_CONFIG_PORT, &mut create_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machqlimctl: CREATE_PORT failed\n");
        return 2;
    }

    // 3. Sender tid = 101 sends 1st message -> ioctl == 0, out_verdict == 1.
    let mut msg1 = encode_enqueue_arbitrate_wire(
        TEST_PORT_ID,
        SENDER1_TID,
        MQLIM_FLAG_NONBLOCK,
        QOS_TIER_3,
        0,
        TEST_MSG_BYTES,
        MSG_TAG_101,
    );
    if ioctl_rc(fd, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut msg1) != 0
        || decode_enqueue_out_verdict(&msg1) != VERDICT_ENQUEUED
    {
        let _ = close_fd(fd);
        write_str(2, b"machqlimctl: sender tid=101 1st message failed\n");
        return 3;
    }

    // 4. Same sender tid = 101 attempts 2nd burst message -> ioctl < 0 (EAGAIN per-sender throttle).
    let mut burst_msg = encode_enqueue_arbitrate_wire(
        TEST_PORT_ID,
        SENDER1_TID,
        MQLIM_FLAG_NONBLOCK,
        QOS_TIER_3,
        0,
        TEST_MSG_BYTES,
        MSG_TAG_101,
    );
    if ioctl_rc(fd, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut burst_msg) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"machqlimctl: per-sender burst did not throttle with EAGAIN\n",
        );
        return 4;
    }

    // 5. Second sender tid = 102 sends message -> ioctl == 0 (fills qlimit = 2).
    let mut msg2 = encode_enqueue_arbitrate_wire(
        TEST_PORT_ID,
        SENDER2_TID,
        MQLIM_FLAG_NONBLOCK,
        QOS_TIER_4,
        0,
        TEST_MSG_BYTES,
        MSG_TAG_102,
    );
    if ioctl_rc(fd, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut msg2) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machqlimctl: sender tid=102 enqueue failed\n");
        return 5;
    }

    // 6. High-QoS third sender tid = 103 parks on full queue -> ioctl == 0, out_verdict == 2, out_inherited_qos == 6.
    let mut park_msg = encode_enqueue_arbitrate_wire(
        TEST_PORT_ID,
        SENDER3_TID,
        MQLIM_FLAG_WAIT_TURNSTILE,
        QOS_TIER_6,
        REL_PRIO_HIGH,
        TEST_MSG_BYTES,
        MSG_TAG_103,
    );
    if ioctl_rc(fd, MQLIM_IOC_ENQUEUE_ARBITRATE, &mut park_msg) != 0
        || decode_enqueue_out_verdict(&park_msg) != VERDICT_PARKED_TURNSTILE
        || decode_enqueue_out_inherited_qos(&park_msg) != (QOS_TIER_6 as u32)
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"machqlimctl: high-QoS turnstile waiter park check failed\n",
        );
        return 6;
    }

    // 7. DEQUEUE_WAKE (op = 2, port_id = 201) -> ioctl == 0, out_woken_sender_tid == 103.
    let mut deq_req = encode_config_port_wire(MQLIM_OP_DEQUEUE_WAKE, TEST_PORT_ID, 0, 0, 0);
    if ioctl_rc(fd, MQLIM_IOC_CONFIG_PORT, &mut deq_req) != 0
        || decode_config_out_woken_sender_tid(&deq_req) != SENDER3_TID
    {
        let _ = close_fd(fd);
        write_str(2, b"machqlimctl: DEQUEUE_WAKE promotion check failed\n");
        return 7;
    }

    // 8. DESTROY_PORT (op = 3, port_id = 201), read sysctl summary, close fd, print status.
    let mut destroy_req = encode_config_port_wire(MQLIM_OP_DESTROY_PORT, TEST_PORT_ID, 0, 0, 0);
    if ioctl_rc(fd, MQLIM_IOC_CONFIG_PORT, &mut destroy_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machqlimctl: DESTROY_PORT failed\n");
        return 8;
    }

    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_MACH_PORT_BACKPRESSURE_SUMMARY,
        KERN_MACH_PORT_BACKPRESSURE_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"machqlimctl: sysctlbyname kern.mach_port_backpressure_summary failed\n",
            );
            return 9;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"machqlimctl: close /dev/machqlim failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"machqlimctl: empty mach_port_backpressure_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machqlimctl: sender_throttle=EAGAIN turnstile_wake=OK ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
