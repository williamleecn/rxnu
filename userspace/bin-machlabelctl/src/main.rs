#![no_std]
#![no_main]

//! `/usr/bin/machlabelctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Service Port Anti-Spoofing Sandbox Label (`IKOT_LABELH = 22`, `ipc_service_port_label`) &
//! `MIG 3237` `mach_port_is_connection_for_service` XPC Peer Connection Authorization
//! (`/dev/machlabel`) Verification Utility (Stage M161, `v31.1.0`):
//! 1. Opens `/dev/machlabel` (`O_RDWR = 2`).
//! 2. Creates a labeled service port `"com.apple.rxnu.xpc32"` via `MLABEL_IOC_ATTACH_SERVICE`
//!    (`op = 1`, `0xC028_4A01`), verifying `service_port >= 0x8101`.
//! 3. Derives a bound peer connection port via `MLABEL_IOC_ATTACH_SERVICE` (`op = 2`),
//!    verifying `conn_port >= 0x9101`.
//! 4. Verifies `MLABEL_IOC_VERIFY_CONN` (`0xC010_4A02`) succeeds (`out_verified == 1`).
//! 5. Verifies a forged/unrelated `connection_port = 0xDEAD` is rejected with `EPERM` (`1`).
//! 6. Closes `fd`, queries `sysctl [1, 242]` (`kern.mach_service_label_summary`), prints:
//!    `machlabelctl: ikot_labelh=OK mig3237_verify=OK spoof_deny=EPERM <summary> status=OK\n`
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
const EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const KERN_MACH_SERVICE_LABEL_SUMMARY_OID: i32 = 242;

const DEV_MACHLABEL_CSTR: &[u8] = b"/dev/machlabel\0";
const XPC_SERVICE_NAME: &[u8] = b"com.apple.rxnu.xpc32";

const SPL_FLAG_XPC_STRICT_CONN: u32 = 1 << 1;
const SERVICE_LABEL_PORT_BASE: u32 = 0x8101;
const SERVICE_CONN_PORT_BASE: u32 = 0x9101;

const MLABEL_OP_CREATE_SERVICE: u32 = 1;
const MLABEL_OP_SPAWN_CONNECTION: u32 = 2;

const MLABEL_IOC_ATTACH_SERVICE: u64 = 0xC028_4A01;
const MLABEL_IOC_VERIFY_CONN: u64 = 0xC010_4A02;

const MACH_SERVICE_LABEL_WIRE_LEN: usize = 40;
const MACH_CONN_VERIFY_WIRE_LEN: usize = 16;

const XPC_DOMAIN_SYSTEM: u32 = 1;
const XPC_FILTER_POLICY_ID: u32 = 0x3237;
const FORGED_CONN_PORT: u32 = 0xDEAD;

fn encode_create_service_wire(
    domain: u32,
    flags: u32,
    name_bytes: &[u8],
) -> [u8; MACH_SERVICE_LABEL_WIRE_LEN] {
    let mut out = [0u8; MACH_SERVICE_LABEL_WIRE_LEN];
    out[0..4].copy_from_slice(&MLABEL_OP_CREATE_SERVICE.to_le_bytes());
    out[4..8].copy_from_slice(&domain.to_le_bytes());
    out[8..12].copy_from_slice(&flags.to_le_bytes());
    let take = name_bytes.len().min(24);
    out[16..16 + take].copy_from_slice(&name_bytes[..take]);
    out
}

fn decode_service_port(raw: &[u8; MACH_SERVICE_LABEL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
}

fn encode_spawn_conn_wire(
    service_port: u32,
    filter_policy_id: u32,
) -> [u8; MACH_SERVICE_LABEL_WIRE_LEN] {
    let mut out = [0u8; MACH_SERVICE_LABEL_WIRE_LEN];
    out[0..4].copy_from_slice(&MLABEL_OP_SPAWN_CONNECTION.to_le_bytes());
    out[8..12].copy_from_slice(&filter_policy_id.to_le_bytes());
    out[12..16].copy_from_slice(&service_port.to_le_bytes());
    out
}

fn decode_spawned_conn_port(raw: &[u8; MACH_SERVICE_LABEL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

fn encode_verify_conn_wire(
    service_port: u32,
    connection_port: u32,
) -> [u8; MACH_CONN_VERIFY_WIRE_LEN] {
    let mut out = [0u8; MACH_CONN_VERIFY_WIRE_LEN];
    out[0..4].copy_from_slice(&service_port.to_le_bytes());
    out[4..8].copy_from_slice(&connection_port.to_le_bytes());
    out
}

fn decode_verify_outputs(raw: &[u8; MACH_CONN_VERIFY_WIRE_LEN]) -> (u32, u32) {
    let policy_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let verified = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (policy_id, verified)
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machlabelctl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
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
pub unsafe extern "C" fn machlabelctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/machlabel (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_MACHLABEL_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"machlabelctl: open /dev/machlabel failed\n");
            return 1;
        }
    };

    // 2. Create labeled service port "com.apple.rxnu.xpc32" (op = 1).
    let mut create_req = encode_create_service_wire(
        XPC_DOMAIN_SYSTEM,
        SPL_FLAG_XPC_STRICT_CONN,
        XPC_SERVICE_NAME,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MLABEL_IOC_ATTACH_SERVICE,
        create_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: MLABEL_IOC_ATTACH_SERVICE create failed\n");
        return 2;
    }
    let service_port = decode_service_port(&create_req);
    if service_port < SERVICE_LABEL_PORT_BASE {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: invalid service_port allocated\n");
        return 3;
    }

    // 3. Derive legitimate peer connection port bound to service_port (op = 2).
    let mut spawn_req = encode_spawn_conn_wire(service_port, XPC_FILTER_POLICY_ID);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MLABEL_IOC_ATTACH_SERVICE,
        spawn_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: MLABEL_IOC_ATTACH_SERVICE spawn failed\n");
        return 4;
    }
    let conn_port = decode_spawned_conn_port(&spawn_req);
    if conn_port < SERVICE_CONN_PORT_BASE {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: invalid conn_port derived\n");
        return 5;
    }

    // 4. Verify MIG 3237 MLABEL_IOC_VERIFY_CONN succeeds on legitimate peer connection port.
    let mut verify_ok = encode_verify_conn_wire(service_port, conn_port);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        MLABEL_IOC_VERIFY_CONN,
        verify_ok.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: MLABEL_IOC_VERIFY_CONN valid conn failed\n");
        return 6;
    }
    let (verified_policy, out_verified) = decode_verify_outputs(&verify_ok);
    if out_verified != 1 || verified_policy != XPC_FILTER_POLICY_ID {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"machlabelctl: unexpected MLABEL_IOC_VERIFY_CONN output\n");
        return 7;
    }

    // 5. Verify forged/unrelated connection_port = 0xDEAD is rejected with EPERM (1).
    let mut verify_spoof = encode_verify_conn_wire(service_port, FORGED_CONN_PORT);
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        MLABEL_IOC_VERIFY_CONN,
        verify_spoof.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == EPERM => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"machlabelctl: spoofed conn did not return EPERM\n");
            return 8;
        }
    }

    // 6. Close /dev/machlabel fd (7-arg bsd_syscall6).
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"machlabelctl: close /dev/machlabel failed\n");
        return 9;
    }

    // 7. Query sysctl [1, 242] (kern.mach_service_label_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_MACH_SERVICE_LABEL_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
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
            b"machlabelctl: sysctl kern.mach_service_label_summary [1, 242] failed\n",
        );
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"service_labels=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"derived=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"verified=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"spoof_rejects=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"machlabelctl: unexpected mach_service_label_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"machlabelctl: ikot_labelh=OK mig3237_verify=OK spoof_deny=EPERM ",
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
