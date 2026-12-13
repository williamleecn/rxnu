#![no_std]
#![no_main]

//! `/usr/bin/machkmsgctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin 24.2 Mach `ipc_kmsg_ikm_signature` `SipHash-2-4` In-Queue Header/Port/OOL Descriptor
//! Tamper Guard & `MACH_MSG_PRIORITY_RELPRI` Deadline QoS Arbiter (`/dev/machkmsgsig`)
//! Verification Utility (Stage M196, `v38.1.0`):
//! 1. Opens `/dev/machkmsgsig` (`O_RDWR = 2`).
//! 2. Exercises `MKMSG_IOC_ENQUEUE_SIGN` (`0xC030_4D01`, `48` bytes) with `port_name = 0x6101`,
//!    `msg_id = 4800`, `body_bytes = 512`, `ool_desc_count = 2`, `sender_base_qos = 33`,
//!    `relpri_delta = 4`, and `body_digest = 0xCAFE_BABE_0196_0001`, verifying `ioctl == 0`,
//!    `out_kmsg_handle != 0`, and `out_ikm_signature != 0`.
//! 3. Exercises `MKMSG_IOC_VERIFY_DEQUEUE` (`0xC028_4D02`, `40` bytes):
//!    - Attempts forged body digest (`verify_body_digest ^ 1`, `consume_flag = 0`), verifying
//!      `ioctl < 0` (`EPERM`).
//!    - Executes valid verify + consume (`verify_body_digest = 0xCAFE_BABE_0196_0001`,
//!      `expected_msg_id = 4800`, `consume_flag = 1`), verifying `ioctl == 0` and
//!      `out_effective_qos == 37`.
//! 4. Queries `sysctlbyname("kern.mach_kmsg_sig_guard_summary")` (`[1, 277]` fallback), closes
//!    `fd`, prints:
//!    `machkmsgctl: ikm_sig=OK tamper_guard=EPERM <sysctl_summary> status=OK\n` and exits `0`.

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
const KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID: i32 = 277;
const SYSCTL_MACH_KMSG_SIG_GUARD_SUMMARY: &[u8] = b"kern.mach_kmsg_sig_guard_summary";

const DEV_MACHKMSGSIG_CSTR: &[u8] = b"/dev/machkmsgsig\0";

const MKMSG_IOC_ENQUEUE_SIGN: u64 = 0xC030_4D01;
const MKMSG_IOC_VERIFY_DEQUEUE: u64 = 0xC028_4D02;

const MKMSG_SIGN_WIRE_LEN: usize = 48;
const MKMSG_VERIFY_WIRE_LEN: usize = 40;

const MKMSG_CONSUME_PEEK: u32 = 0;
const MKMSG_CONSUME_DEQUEUE: u32 = 1;

const TEST_PORT_NAME: u32 = 0x6101;
const TEST_MSG_ID: u32 = 4_800;
const TEST_BODY_BYTES: u32 = 512;
const TEST_OOL_DESC_COUNT: u32 = 2;
const TEST_SENDER_BASE_QOS: u32 = 33;
const TEST_RELPRI_DELTA: i32 = 4;
const TEST_BODY_DIGEST: u64 = 0xCAFE_BABE_0196_0001;
const EXPECTED_EFFECTIVE_QOS: u32 = 37;

fn encode_enqueue_sign_wire(
    port_name: u32,
    msg_id: u32,
    body_bytes: u32,
    ool_desc_count: u32,
    sender_base_qos: u32,
    relpri_delta: i32,
    body_digest: u64,
) -> [u8; MKMSG_SIGN_WIRE_LEN] {
    let mut out = [0u8; MKMSG_SIGN_WIRE_LEN];
    out[0..4].copy_from_slice(&port_name.to_le_bytes());
    out[4..8].copy_from_slice(&msg_id.to_le_bytes());
    out[8..12].copy_from_slice(&body_bytes.to_le_bytes());
    out[12..16].copy_from_slice(&ool_desc_count.to_le_bytes());
    out[16..20].copy_from_slice(&sender_base_qos.to_le_bytes());
    out[20..24].copy_from_slice(&relpri_delta.to_le_bytes());
    out[24..32].copy_from_slice(&body_digest.to_le_bytes());
    out
}

fn decode_enqueue_out_kmsg_handle(raw: &[u8; MKMSG_SIGN_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn decode_enqueue_out_ikm_signature(raw: &[u8; MKMSG_SIGN_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ])
}

fn encode_verify_dequeue_wire(
    kmsg_handle: u64,
    expected_sig: u64,
    verify_body_digest: u64,
    expected_msg_id: u32,
    consume_flag: u32,
) -> [u8; MKMSG_VERIFY_WIRE_LEN] {
    let mut out = [0u8; MKMSG_VERIFY_WIRE_LEN];
    out[0..8].copy_from_slice(&kmsg_handle.to_le_bytes());
    out[8..16].copy_from_slice(&expected_sig.to_le_bytes());
    out[16..24].copy_from_slice(&verify_body_digest.to_le_bytes());
    out[24..28].copy_from_slice(&expected_msg_id.to_le_bytes());
    out[28..32].copy_from_slice(&consume_flag.to_le_bytes());
    out
}

fn decode_verify_out_effective_qos(raw: &[u8; MKMSG_VERIFY_WIRE_LEN]) -> u32 {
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
    "call machkmsgctl_entry",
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
pub unsafe extern "C" fn machkmsgctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machkmsgsig (O_RDWR = 2).
    let fd = match open_dev(DEV_MACHKMSGSIG_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"machkmsgctl: open /dev/machkmsgsig failed\n");
            return 1;
        }
    };

    // 2. Enqueue & sign ipc_kmsg (port_name = 0x6101, msg_id = 4800, body_bytes = 512,
    //    ool_desc_count = 2, sender_base_qos = 33, relpri_delta = 4,
    //    body_digest = 0xCAFE_BABE_0196_0001).
    let mut enq = encode_enqueue_sign_wire(
        TEST_PORT_NAME,
        TEST_MSG_ID,
        TEST_BODY_BYTES,
        TEST_OOL_DESC_COUNT,
        TEST_SENDER_BASE_QOS,
        TEST_RELPRI_DELTA,
        TEST_BODY_DIGEST,
    );
    if ioctl_rc(fd, MKMSG_IOC_ENQUEUE_SIGN, &mut enq) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"machkmsgctl: MKMSG_IOC_ENQUEUE_SIGN failed\n");
        return 2;
    }
    let kmsg_handle = decode_enqueue_out_kmsg_handle(&enq);
    let ikm_sig = decode_enqueue_out_ikm_signature(&enq);
    if kmsg_handle == 0 || ikm_sig == 0 {
        let _ = close_fd(fd);
        write_str(2, b"machkmsgctl: zero kmsg_handle or ikm_signature\n");
        return 3;
    }

    // 3.1 Attempt forged body digest (verify_body_digest ^ 1, consume_flag = 0) -> ioctl < 0 (EPERM).
    let mut forged = encode_verify_dequeue_wire(
        kmsg_handle,
        ikm_sig,
        TEST_BODY_DIGEST ^ 1,
        TEST_MSG_ID,
        MKMSG_CONSUME_PEEK,
    );
    if ioctl_rc(fd, MKMSG_IOC_VERIFY_DEQUEUE, &mut forged) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"machkmsgctl: forged body_digest was not rejected with EPERM\n",
        );
        return 4;
    }

    // 3.2 Valid verify + consume (verify_body_digest = 0xCAFE_BABE_0196_0001,
    //     expected_msg_id = 4800, consume_flag = 1) -> ioctl == 0, out_effective_qos == 37.
    let mut valid = encode_verify_dequeue_wire(
        kmsg_handle,
        ikm_sig,
        TEST_BODY_DIGEST,
        TEST_MSG_ID,
        MKMSG_CONSUME_DEQUEUE,
    );
    if ioctl_rc(fd, MKMSG_IOC_VERIFY_DEQUEUE, &mut valid) != 0
        || decode_verify_out_effective_qos(&valid) != EXPECTED_EFFECTIVE_QOS
    {
        let _ = close_fd(fd);
        write_str(
            2,
            b"machkmsgctl: MKMSG_IOC_VERIFY_DEQUEUE valid dequeue check failed\n",
        );
        return 5;
    }

    // 4. Read sysctlbyname("kern.mach_kmsg_sig_guard_summary") ([1, 277] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_MACH_KMSG_SIG_GUARD_SUMMARY,
        KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"machkmsgctl: sysctlbyname kern.mach_kmsg_sig_guard_summary failed\n",
            );
            return 6;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"machkmsgctl: close /dev/machkmsgsig failed\n");
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"machkmsgctl: empty mach_kmsg_sig_guard_summary telemetry\n",
        );
        return 8;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machkmsgctl: ikm_sig=OK tamper_guard=EPERM ",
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
