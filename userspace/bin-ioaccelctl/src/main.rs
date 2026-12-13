#![no_std]
#![no_main]

//! `/usr/bin/ioaccelctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Stage M153 (`v29.3.0`) `IOAcceleratorFamily2` / `MTLSharedEvent` / `CVDisplayLink` Verification Utility:
//! 1. Opens `/dev/ioaccel0` (`O_RDWR = 2`) and allocates a 64-bit monotonic `MTLSharedEvent` (`op = 1`).
//! 2. Signals the `MTLSharedEvent` timeline fence to `5` (`op = 2`).
//! 3. Submits a valid `IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER` (`512B`) GPU command buffer via
//!    `IOACCEL_IOC_SUBMIT_CMD`, verifying `CVDisplayLink` VBlank progression and fence advancement (`6`).
//! 4. Verifies writable + shader-executable (`IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER`) command
//!    buffer submission is strictly rejected by the W^X Shader Gate with `EACCES` (`13`).
//! 5. Closes `fd`, queries `sysctl [1, 234]` (`kern.ioaccel_vblank_summary`), prints:
//!    `ioaccelctl: mtl_fence=OK wx_shader=EACCES <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EACCES: u64 = 13;

const MTL_SHARED_EVENT_OP_CREATE: u32 = 1;
const MTL_SHARED_EVENT_OP_SIGNAL: u32 = 2;
const MTL_SHARED_EVENT_OP_QUERY: u32 = 3;

const IOACCEL_MEM_READ: u32 = 1 << 0;
const IOACCEL_MEM_WRITE: u32 = 1 << 1;
const IOACCEL_MEM_EXEC_SHADER: u32 = 1 << 2;

const IOACCEL_TEST_FENCE_VALUE: u64 = 5;
const IOACCEL_TEST_CMD_BYTES: u64 = 512;

const IOACCEL_IOC_SHARED_EVENT: u64 = 0xC018_4701;
const IOACCEL_IOC_SUBMIT_CMD: u64 = 0xC018_4702;

const MTL_SHARED_EVENT_WIRE_LEN: usize = 24;
const IOACCEL_CMD_SUBMIT_WIRE_LEN: usize = 24;

const CTL_KERN: i32 = 1;
const KERN_IOACCEL_VBLANK_SUMMARY_OID: i32 = 234;

const DEV_IOACCEL0_CSTR: &[u8] = b"/dev/ioaccel0\0";

fn encode_shared_event_wire(
    op: u32,
    event_id: u32,
    signal_value: u64,
) -> [u8; MTL_SHARED_EVENT_WIRE_LEN] {
    let mut out = [0u8; MTL_SHARED_EVENT_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&event_id.to_le_bytes());
    out[8..16].copy_from_slice(&signal_value.to_le_bytes());
    out
}

fn decode_shared_event_reply(raw: &[u8; MTL_SHARED_EVENT_WIRE_LEN]) -> (u32, u64) {
    let event_id = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let current_val = u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ]);
    (event_id, current_val)
}

fn encode_cmd_submit_wire(
    event_id: u32,
    prot_flags: u32,
    cmd_bytes: u64,
) -> [u8; IOACCEL_CMD_SUBMIT_WIRE_LEN] {
    let mut out = [0u8; IOACCEL_CMD_SUBMIT_WIRE_LEN];
    out[0..4].copy_from_slice(&event_id.to_le_bytes());
    out[4..8].copy_from_slice(&prot_flags.to_le_bytes());
    out[8..16].copy_from_slice(&cmd_bytes.to_le_bytes());
    out
}

fn decode_cmd_vblank_seq(raw: &[u8; IOACCEL_CMD_SUBMIT_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ioaccelctl_entry",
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

fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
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
pub unsafe extern "C" fn ioaccelctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/ioaccel0 (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_IOACCEL0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"ioaccelctl: open /dev/ioaccel0 failed\n");
            return 1;
        }
    };

    // 2. Create MTLSharedEvent (op = 1, initial_value = 0).
    let mut create_wire = encode_shared_event_wire(MTL_SHARED_EVENT_OP_CREATE, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOACCEL_IOC_SHARED_EVENT,
        create_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"ioaccelctl: MTLSharedEvent create failed\n");
        return 2;
    }
    let (event_id, init_val) = decode_shared_event_reply(&create_wire);
    if event_id == 0 || init_val != 0 {
        close_fd(fd);
        write_all(2, b"ioaccelctl: invalid created MTLSharedEvent state\n");
        return 3;
    }

    // 3. Signal MTLSharedEvent fence = 5 (op = 2).
    let mut sig_wire =
        encode_shared_event_wire(MTL_SHARED_EVENT_OP_SIGNAL, event_id, IOACCEL_TEST_FENCE_VALUE);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOACCEL_IOC_SHARED_EVENT,
        sig_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_shared_event_reply(&sig_wire).1 != IOACCEL_TEST_FENCE_VALUE
    {
        close_fd(fd);
        write_all(2, b"ioaccelctl: MTLSharedEvent signal=5 failed\n");
        return 4;
    }

    // 4. Submit valid IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER (512B) command buffer.
    let mut ok_cmd_wire = encode_cmd_submit_wire(
        event_id,
        IOACCEL_MEM_READ | IOACCEL_MEM_EXEC_SHADER,
        IOACCEL_TEST_CMD_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOACCEL_IOC_SUBMIT_CMD,
        ok_cmd_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_cmd_vblank_seq(&ok_cmd_wire) < 1
    {
        close_fd(fd);
        write_all(2, b"ioaccelctl: RX shader command buffer submit failed\n");
        return 5;
    }

    // Verify queried MTLSharedEvent timeline advanced to 6 (5 + 1).
    let mut query_wire = encode_shared_event_wire(MTL_SHARED_EVENT_OP_QUERY, event_id, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOACCEL_IOC_SHARED_EVENT,
        query_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_shared_event_reply(&query_wire).1 != IOACCEL_TEST_FENCE_VALUE + 1
    {
        close_fd(fd);
        write_all(2, b"ioaccelctl: MTLSharedEvent post-submit query failed\n");
        return 6;
    }

    // 5. Verify W^X violation (IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER) returns EACCES (13).
    let mut wx_cmd_wire = encode_cmd_submit_wire(
        event_id,
        IOACCEL_MEM_WRITE | IOACCEL_MEM_EXEC_SHADER,
        IOACCEL_TEST_CMD_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        IOACCEL_IOC_SUBMIT_CMD,
        wx_cmd_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EACCES)
    {
        close_fd(fd);
        write_all(2, b"ioaccelctl: W^X shader buffer was not rejected with EACCES\n");
        return 7;
    }

    // 6. Close /dev/ioaccel0 fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"ioaccelctl: close /dev/ioaccel0 failed\n");
        return 8;
    }

    // 7. Query sysctl [1, 234] (kern.ioaccel_vblank_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_IOACCEL_VBLANK_SUMMARY_OID];
    let mut sum_buf = [0u8; 256];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(
            2,
            b"ioaccelctl: sysctl kern.ioaccel_vblank_summary [1, 234] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"vblank_seq=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"events_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fence_signals=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"cmd_submits=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wx_rejects=").unwrap_or(0) < 1
    {
        write_all(2, b"ioaccelctl: unexpected ioaccel_vblank_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 384];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"ioaccelctl: mtl_fence=OK wx_shader=EACCES ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
