#![no_std]
#![no_main]

//! `/usr/bin/machknotectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach `EVFILT_MACHPORT` Direct Receive Knote Filter, Inline Message Copy & Single-Consumer
//! QoS Propagation (`/dev/machknote`) Verification Utility (Stage M191, `v37.1.0`):
//! 1. Opens `/dev/machknote` (`O_RDWR = 2`).
//! 2. Exercises `MKNOTE_IOC_ATTACH_DETACH` (`0xC030_4B01`, `48` bytes):
//!    - Attaches `kn1` on `port_name = 0x5101` (`op = 1`, `kq_id = 1`,
//!      `fflags = 0x03 (INLINE | SINGLE_CONSUMER)`, `waiter_qos = 21`, `rcv_buf_size = 4096`).
//!    - Attaches `kn2` on `port_name = 0x5101` (`op = 1`, `kq_id = 2`, `fflags = 0x03`,
//!      `waiter_qos = 33`, `rcv_buf_size = 4096`), verifying `out_propagated_qos == 33`.
//! 3. Exercises `MKNOTE_IOC_POST_WAKE` (`0xC028_4B02`, `40` bytes) on `port_name = 0x5101`
//!    (`sender_qos = 47`, `msg_bytes = 256`, `flags = 0`, `msg_tag = 0xCAFE_0191`), verifying
//!    `out_woken_knotes == 1`, `out_inline_copied == 1`, and `out_effective_wake_qos == 47`.
//! 4. Detaches `kn1` and `kn2` (`MKNOTE_IOC_ATTACH_DETACH`, `op = 2`).
//! 5. Queries `sysctlbyname("kern.mach_kqueue_port_filt_summary")` (`[1, 272]` fallback), closes
//!    `fd`, prints:
//!    `machknotectl: inline_knote=OK single_consumer=OK <sysctl_summary> status=OK\n` and exits `0`.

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
const KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID: i32 = 272;
const SYSCTL_MACH_KQUEUE_PORT_FILT_SUMMARY: &[u8] = b"kern.mach_kqueue_port_filt_summary";

const DEV_MACHKNOTE_CSTR: &[u8] = b"/dev/machknote\0";

const MKNOTE_IOC_ATTACH_DETACH: u64 = 0xC030_4B01;
const MKNOTE_IOC_POST_WAKE: u64 = 0xC028_4B02;

const MKNOTE_ATTACH_DETACH_WIRE_LEN: usize = 48;
const MKNOTE_POST_WAKE_WIRE_LEN: usize = 40;

const MKNOTE_OP_ATTACH: u32 = 1;
const MKNOTE_OP_DETACH: u32 = 2;

const MKNOTE_FFLAGS_INLINE_SINGLE_CONSUMER: u32 = 0x03;

const TEST_PORT_NAME: u32 = 0x5101;
const TEST_KQ1_ID: u32 = 1;
const TEST_KQ2_ID: u32 = 2;
const TEST_WAITER1_QOS: u32 = 21;
const TEST_WAITER2_QOS: u32 = 33;
const TEST_RCV_BUF_SIZE: u64 = 4_096;

const TEST_SENDER_QOS: u32 = 47;
const TEST_MSG_BYTES: u32 = 256;
const TEST_MSG_TAG: u64 = 0xCAFE_0191;

fn encode_attach_detach_wire(
    op: u32,
    kq_id: u32,
    port_name: u32,
    fflags: u32,
    waiter_qos: u32,
    knote_id_in: u32,
    rcv_buf_size: u64,
) -> [u8; MKNOTE_ATTACH_DETACH_WIRE_LEN] {
    let mut out = [0u8; MKNOTE_ATTACH_DETACH_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&kq_id.to_le_bytes());
    out[8..12].copy_from_slice(&port_name.to_le_bytes());
    out[12..16].copy_from_slice(&fflags.to_le_bytes());
    out[16..20].copy_from_slice(&waiter_qos.to_le_bytes());
    out[20..24].copy_from_slice(&knote_id_in.to_le_bytes());
    out[24..32].copy_from_slice(&rcv_buf_size.to_le_bytes());
    out
}

fn decode_attach_out_knote_id(raw: &[u8; MKNOTE_ATTACH_DETACH_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_attach_out_propagated_qos(raw: &[u8; MKNOTE_ATTACH_DETACH_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn encode_post_wake_wire(
    port_name: u32,
    sender_qos: u32,
    msg_bytes: u32,
    flags: u32,
    msg_tag: u64,
) -> [u8; MKNOTE_POST_WAKE_WIRE_LEN] {
    let mut out = [0u8; MKNOTE_POST_WAKE_WIRE_LEN];
    out[0..4].copy_from_slice(&port_name.to_le_bytes());
    out[4..8].copy_from_slice(&sender_qos.to_le_bytes());
    out[8..12].copy_from_slice(&msg_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out[16..24].copy_from_slice(&msg_tag.to_le_bytes());
    out
}

fn decode_post_out_woken_knotes(raw: &[u8; MKNOTE_POST_WAKE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_post_out_inline_copied(raw: &[u8; MKNOTE_POST_WAKE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn decode_post_out_effective_wake_qos(raw: &[u8; MKNOTE_POST_WAKE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machknotectl_entry",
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
pub unsafe extern "C" fn machknotectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machknote (O_RDWR = 2).
    let fd = match open_dev(DEV_MACHKNOTE_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"machknotectl: open /dev/machknote failed\n");
            return 1;
        }
    };

    // 2.1 Attach knote 1 on port_name = 0x5101 (op = 1, kq_id = 1, fflags = 0x03, waiter_qos = 21, rcv_buf_size = 4096).
    let mut attach1 = encode_attach_detach_wire(
        MKNOTE_OP_ATTACH,
        TEST_KQ1_ID,
        TEST_PORT_NAME,
        MKNOTE_FFLAGS_INLINE_SINGLE_CONSUMER,
        TEST_WAITER1_QOS,
        0,
        TEST_RCV_BUF_SIZE,
    );
    if ioctl_rc(fd, MKNOTE_IOC_ATTACH_DETACH, &mut attach1) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: attach knote 1 on port 0x5101 failed\n");
        return 2;
    }
    let kn1 = decode_attach_out_knote_id(&attach1);
    if kn1 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: attached invalid kn1 == 0\n");
        return 3;
    }

    // 2.2 Attach knote 2 on port_name = 0x5101 (op = 1, kq_id = 2, fflags = 0x03, waiter_qos = 33, rcv_buf_size = 4096).
    let mut attach2 = encode_attach_detach_wire(
        MKNOTE_OP_ATTACH,
        TEST_KQ2_ID,
        TEST_PORT_NAME,
        MKNOTE_FFLAGS_INLINE_SINGLE_CONSUMER,
        TEST_WAITER2_QOS,
        0,
        TEST_RCV_BUF_SIZE,
    );
    if ioctl_rc(fd, MKNOTE_IOC_ATTACH_DETACH, &mut attach2) != 0
        || decode_attach_out_propagated_qos(&attach2) != TEST_WAITER2_QOS
    {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: attach knote 2 QoS propagation failed\n");
        return 4;
    }
    let kn2 = decode_attach_out_knote_id(&attach2);
    if kn2 == 0 {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: attached invalid kn2 == 0\n");
        return 5;
    }

    // 3. Post message (port_name = 0x5101, sender_qos = 47, msg_bytes = 256, flags = 0, msg_tag = 0xCAFE_0191).
    let mut post_msg = encode_post_wake_wire(
        TEST_PORT_NAME,
        TEST_SENDER_QOS,
        TEST_MSG_BYTES,
        0,
        TEST_MSG_TAG,
    );
    if ioctl_rc(fd, MKNOTE_IOC_POST_WAKE, &mut post_msg) != 0
        || decode_post_out_woken_knotes(&post_msg) != 1
        || decode_post_out_inline_copied(&post_msg) != 1
        || decode_post_out_effective_wake_qos(&post_msg) != TEST_SENDER_QOS
    {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: MKNOTE_IOC_POST_WAKE single-consumer check failed\n");
        return 6;
    }

    // 4. Detach kn1 and kn2 (op = 2).
    let mut detach1 = encode_attach_detach_wire(
        MKNOTE_OP_DETACH,
        TEST_KQ1_ID,
        TEST_PORT_NAME,
        0,
        0,
        kn1,
        0,
    );
    if ioctl_rc(fd, MKNOTE_IOC_ATTACH_DETACH, &mut detach1) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: detach kn1 failed\n");
        return 7;
    }

    let mut detach2 = encode_attach_detach_wire(
        MKNOTE_OP_DETACH,
        TEST_KQ2_ID,
        TEST_PORT_NAME,
        0,
        0,
        kn2,
        0,
    );
    if ioctl_rc(fd, MKNOTE_IOC_ATTACH_DETACH, &mut detach2) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machknotectl: detach kn2 failed\n");
        return 8;
    }

    // 5. Read sysctlbyname("kern.mach_kqueue_port_filt_summary") ([1, 272] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_MACH_KQUEUE_PORT_FILT_SUMMARY,
        KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"machknotectl: sysctlbyname kern.mach_kqueue_port_filt_summary failed\n",
            );
            return 9;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"machknotectl: close /dev/machknote failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"machknotectl: empty mach_kqueue_port_filt_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machknotectl: inline_knote=OK single_consumer=OK ",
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
