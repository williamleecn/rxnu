#![no_std]
#![no_main]

//! `/usr/bin/iocmdgatectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `IOWorkLoop` & `IOCommandGate` Single-Owner Serialization, Recursive Reentrancy
//! Deadlock Guard (`EDEADLK`) & Filter Interrupt Coalescing (`/dev/iocommandgate`) Verification
//! Utility (Stage M193, `v37.3.0`):
//! 1. Opens `/dev/iocommandgate` (`O_RDWR = 2`).
//! 2. Exercises `IOCGATE_IOC_CONFIG_GATE` (`0xC030_4701`, `48` bytes):
//!    - Creates non-recursive gate (`op = 1`, `flags = 0`), saving `gid`.
//!    - Posts `4` coalesced filter IRQs (`op = 3`, `gate_id_in = gid`, `irq_burst_count = 4`),
//!      verifying `out_pending_irqs == 4`.
//! 3. Exercises `IOCGATE_IOC_RUN_ACTION` (`0xC028_4702`, `40` bytes):
//!    - Attempts illegal recursive reentrancy (`gate_id = gid`, `caller_tid = 77`,
//!      `simulated_held_tid = 77`, `drain_irqs = 0`), verifying `ioctl < 0` (`EDEADLK`).
//!    - Executes valid serialized action draining coalesced IRQs (`gate_id = gid`,
//!      `caller_tid = 77`, `simulated_held_tid = 0`, `drain_irqs = 1`), verifying
//!      `out_drained_irqs == 4`.
//! 4. Destroys gate (`IOCGATE_IOC_CONFIG_GATE`, `op = 4`, `gate_id_in = gid`).
//! 5. Queries `sysctlbyname("kern.iokit_workloop_gate_summary")` (`[1, 274]` fallback), closes
//!    `fd`, prints:
//!    `iocmdgatectl: workloop_serial=OK reentrancy_guard=EDEADLK <sysctl_summary> status=OK\n`
//!    and exits `0`.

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
const KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID: i32 = 274;
const SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY: &[u8] = b"kern.iokit_workloop_gate_summary";

const DEV_IOCOMMANDGATE_CSTR: &[u8] = b"/dev/iocommandgate\0";

const IOCGATE_IOC_CONFIG_GATE: u64 = 0xC030_4701;
const IOCGATE_IOC_RUN_ACTION: u64 = 0xC028_4702;

const IOCGATE_CONFIG_GATE_WIRE_LEN: usize = 48;
const IOCGATE_RUN_ACTION_WIRE_LEN: usize = 40;

const IOCGATE_OP_CREATE: u32 = 1;
const IOCGATE_OP_POST_FILTER_IRQS: u32 = 3;
const IOCGATE_OP_DESTROY: u32 = 4;

const TEST_IRQ_BURST_COUNT: u32 = 4;
const TEST_CALLER_TID: u32 = 77;
const TEST_ACTION_TAG: u64 = 0xCAFE_0193;

fn encode_config_gate_wire(
    op: u32,
    gate_id_in: u32,
    flags: u32,
    enable_state: u32,
    irq_burst_count: u32,
) -> [u8; IOCGATE_CONFIG_GATE_WIRE_LEN] {
    let mut out = [0u8; IOCGATE_CONFIG_GATE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&gate_id_in.to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    out[12..16].copy_from_slice(&enable_state.to_le_bytes());
    out[16..20].copy_from_slice(&irq_burst_count.to_le_bytes());
    out
}

fn decode_config_out_gate_id(raw: &[u8; IOCGATE_CONFIG_GATE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_config_out_pending_irqs(raw: &[u8; IOCGATE_CONFIG_GATE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn encode_run_action_wire(
    gate_id: u32,
    caller_tid: u32,
    simulated_held_tid: u32,
    drain_irqs: u32,
    action_tag: u64,
) -> [u8; IOCGATE_RUN_ACTION_WIRE_LEN] {
    let mut out = [0u8; IOCGATE_RUN_ACTION_WIRE_LEN];
    out[0..4].copy_from_slice(&gate_id.to_le_bytes());
    out[4..8].copy_from_slice(&caller_tid.to_le_bytes());
    out[8..12].copy_from_slice(&simulated_held_tid.to_le_bytes());
    out[12..16].copy_from_slice(&drain_irqs.to_le_bytes());
    out[16..24].copy_from_slice(&action_tag.to_le_bytes());
    out
}

fn decode_run_out_drained_irqs(raw: &[u8; IOCGATE_RUN_ACTION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iocmdgatectl_entry",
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
pub unsafe extern "C" fn iocmdgatectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/iocommandgate (O_RDWR = 2).
    let fd = match open_dev(DEV_IOCOMMANDGATE_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"iocmdgatectl: open /dev/iocommandgate failed\n");
            return 1;
        }
    };

    // 2.1 Create non-recursive gate (op = 1, flags = 0): save gid.
    let mut create_req = encode_config_gate_wire(IOCGATE_OP_CREATE, 0, 0, 0, 0);
    if ioctl_rc(fd, IOCGATE_IOC_CONFIG_GATE, &mut create_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iocmdgatectl: create non-recursive command gate failed\n");
        return 2;
    }
    let gid = decode_config_out_gate_id(&create_req);
    if gid == 0 {
        let _ = close_fd(fd);
        write_str(2, b"iocmdgatectl: created invalid gid == 0\n");
        return 3;
    }

    // 2.2 Post 4 coalesced filter IRQs (op = 3, gate_id_in = gid, irq_burst_count = 4) -> out_pending_irqs == 4.
    let mut post_irqs =
        encode_config_gate_wire(IOCGATE_OP_POST_FILTER_IRQS, gid, 0, 0, TEST_IRQ_BURST_COUNT);
    if ioctl_rc(fd, IOCGATE_IOC_CONFIG_GATE, &mut post_irqs) != 0
        || decode_config_out_pending_irqs(&post_irqs) != TEST_IRQ_BURST_COUNT
    {
        let _ = close_fd(fd);
        write_str(2, b"iocmdgatectl: post 4 coalesced filter IRQs failed\n");
        return 4;
    }

    // 3.1 Attempt illegal recursive reentrancy (gate_id = gid, caller_tid = 77, simulated_held_tid = 77, drain_irqs = 0) -> ioctl < 0 (EDEADLK).
    let mut reentrant_req = encode_run_action_wire(
        gid,
        TEST_CALLER_TID,
        TEST_CALLER_TID,
        0,
        TEST_ACTION_TAG,
    );
    if ioctl_rc(fd, IOCGATE_IOC_RUN_ACTION, &mut reentrant_req) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iocmdgatectl: recursive reentrancy was not rejected with EDEADLK\n",
        );
        return 5;
    }

    // 3.2 Execute valid serialized action draining coalesced IRQs (gate_id = gid, caller_tid = 77, simulated_held_tid = 0, drain_irqs = 1) -> out_drained_irqs == 4.
    let mut valid_req = encode_run_action_wire(gid, TEST_CALLER_TID, 0, 1, TEST_ACTION_TAG);
    if ioctl_rc(fd, IOCGATE_IOC_RUN_ACTION, &mut valid_req) != 0
        || decode_run_out_drained_irqs(&valid_req) != TEST_IRQ_BURST_COUNT
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iocmdgatectl: serialized action draining coalesced IRQs failed\n",
        );
        return 6;
    }

    // 4. Destroy gate (IOCGATE_IOC_CONFIG_GATE op = 4, gate_id_in = gid).
    let mut destroy_req = encode_config_gate_wire(IOCGATE_OP_DESTROY, gid, 0, 0, 0);
    if ioctl_rc(fd, IOCGATE_IOC_CONFIG_GATE, &mut destroy_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iocmdgatectl: destroy command gate failed\n");
        return 7;
    }

    // 5. Read sysctlbyname("kern.iokit_workloop_gate_summary") ([1, 274] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_IOKIT_WORKLOOP_GATE_SUMMARY,
        KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"iocmdgatectl: sysctlbyname kern.iokit_workloop_gate_summary failed\n",
            );
            return 8;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"iocmdgatectl: close /dev/iocommandgate failed\n");
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"iocmdgatectl: empty iokit_workloop_gate_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iocmdgatectl: workloop_serial=OK reentrancy_guard=EDEADLK ",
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
