#![no_std]
#![no_main]

//! `/usr/bin/pktapctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M157 (`v30.2.0`, Phase XXXII) Darwin `pktap` (`DLT_PKTAP = 258`
//! Process / Effective-PID / UUID / Traffic-Class BPF Packet Attribution Tap), Dual-Stack
//! `IGMPv3` / `MLDv2` (RFC 3376 / RFC 3810 `MCAST_INCLUDE` / `MCAST_EXCLUDE` Source-Specific
//! Multicast `SSM` Filter Engine `/dev/pktap`), and `sysctl [1, 238]` (`kern.pktap_mcast_summary`):
//! 1. Opens `/dev/pktap` (`O_RDWR = 2`).
//! 2. Taps an outbound `DLT_PKTAP (258)` packet (`payload_len = 256`) and verifies `out_hdr_len == 108`
//!    and `out_dlt == 258`.
//! 3. Joins an `MCAST_INCLUDE` `MLDv2` (`AF_INET6_DARWIN = 30`) `SSM` group.
//! 4. Verifies matching subscribed source returns `out_allowed == 1` and unsubscribed source
//!    returns `out_allowed == 0`.
//! 5. Leaves the `SSM` group, closes `fd`, queries `sysctl [1, 238]`, prints
//!    `pktapctl: dlt_pktap258=OK ssm_igmpv3_mldv2=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const DLT_PKTAP: u32 = 258;
const PKTAP_HDR_LEN_V2: u32 = 108;
const PKTAP_DIR_OUT: u8 = 2;

const MCAST_INCLUDE: u8 = 1;
const AF_INET6_DARWIN: u16 = 30;

const SSM_OP_SET_SOURCE: u8 = 1;
const SSM_OP_CHECK_DELIVER: u8 = 2;
const SSM_OP_LEAVE_GROUP: u8 = 3;

const PKTAP_IOC_TAP_PACKET: u64 = 0xC020_5001;
const PKTAP_IOC_SSM_GROUP: u64 = 0xC020_5002;

const CTL_KERN: i32 = 1;
const KERN_PKTAP_MCAST_SUMMARY_OID: i32 = 238;

const DEV_PKTAP_CSTR: &[u8] = b"/dev/pktap\0";

fn encode_pktap_capture_wire(
    if_index: u16,
    protocol_family: u8,
    direction: u8,
    effective_pid: u32,
    svc_class: u32,
    payload_len: u32,
    proc_uuid_prefix: [u8; 8],
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0..2].copy_from_slice(&if_index.to_le_bytes());
    out[2] = protocol_family;
    out[3] = direction;
    out[4..8].copy_from_slice(&effective_pid.to_le_bytes());
    out[8..12].copy_from_slice(&svc_class.to_le_bytes());
    out[12..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..24].copy_from_slice(&proc_uuid_prefix);
    out
}

fn decode_pktap_out_hdr_len(raw: &[u8; 32]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_pktap_out_dlt(raw: &[u8; 32]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

fn encode_ssm_filter_wire(
    op: u8,
    filter_mode: u8,
    addr_family: u16,
    if_index: u32,
    group_key: [u8; 8],
    source_key: [u8; 8],
) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = op;
    out[1] = filter_mode;
    out[2..4].copy_from_slice(&addr_family.to_le_bytes());
    out[4..8].copy_from_slice(&if_index.to_le_bytes());
    out[8..16].copy_from_slice(&group_key);
    out[16..24].copy_from_slice(&source_key);
    out
}

fn decode_ssm_out_allowed(raw: &[u8; 32]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn decode_ssm_out_active_groups(raw: &[u8; 32]) -> u32 {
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
    "call pktapctl_entry",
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
    let mut i = 0usize;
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
pub unsafe extern "C" fn pktapctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/pktap` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(
        SYS_OPEN,
        DEV_PKTAP_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"pktapctl: open(/dev/pktap, O_RDWR) failed\n");
        return 1;
    };

    // 2. Tap an outbound `DLT_PKTAP (258)` packet (`payload_len = 256`)
    let mut tap_req = encode_pktap_capture_wire(
        1,
        AF_INET6_DARWIN as u8,
        PKTAP_DIR_OUT,
        0,
        2,
        256,
        *b"RXNUPKTP",
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PKTAP_IOC_TAP_PACKET,
        tap_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_pktap_out_hdr_len(&tap_req) != PKTAP_HDR_LEN_V2
        || decode_pktap_out_dlt(&tap_req) != DLT_PKTAP
    {
        write_all(2, b"pktapctl: ioctl(PKTAP_IOC_TAP_PACKET) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Join an `MCAST_INCLUDE` `MLDv2` (`AF_INET6_DARWIN = 30`) `SSM` group
    let group_key: [u8; 8] = [0xff, 0x3e, 0x00, 0x00, 0x00, 0x00, 0x01, 0x57];
    let subscribed_src: [u8; 8] = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x01];
    let unsubscribed_src: [u8; 8] = [0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x02];

    let mut join_req = encode_ssm_filter_wire(
        SSM_OP_SET_SOURCE,
        MCAST_INCLUDE,
        AF_INET6_DARWIN,
        1,
        group_key,
        subscribed_src,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PKTAP_IOC_SSM_GROUP,
        join_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_ssm_out_active_groups(&join_req) < 1
    {
        write_all(2, b"pktapctl: ioctl(SSM_OP_SET_SOURCE) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 4. Verify matching subscribed source returns `out_allowed == 1`
    let mut chk_allow = encode_ssm_filter_wire(
        SSM_OP_CHECK_DELIVER,
        MCAST_INCLUDE,
        AF_INET6_DARWIN,
        1,
        group_key,
        subscribed_src,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PKTAP_IOC_SSM_GROUP,
        chk_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_ssm_out_allowed(&chk_allow) != 1
    {
        write_all(2, b"pktapctl: subscribed SSM source was not allowed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 5. Verify unsubscribed source returns `out_allowed == 0`
    let mut chk_drop = encode_ssm_filter_wire(
        SSM_OP_CHECK_DELIVER,
        MCAST_INCLUDE,
        AF_INET6_DARWIN,
        1,
        group_key,
        unsubscribed_src,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PKTAP_IOC_SSM_GROUP,
        chk_drop.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_ssm_out_allowed(&chk_drop) != 0
    {
        write_all(2, b"pktapctl: unsubscribed SSM source was not filtered\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 6. Leave the `SSM` group and close `fd`
    let mut leave_req = encode_ssm_filter_wire(
        SSM_OP_LEAVE_GROUP,
        MCAST_INCLUDE,
        AF_INET6_DARWIN,
        1,
        group_key,
        [0u8; 8],
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PKTAP_IOC_SSM_GROUP,
        leave_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"pktapctl: ioctl(SSM_OP_LEAVE_GROUP) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"pktapctl: close(fd) failed\n");
        return 7;
    }

    // 7. Query `sysctl [1, 238]` (`kern.pktap_mcast_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_PKTAP_MCAST_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"pktapctl: sysctl [1, 238] failed\n");
        return 8;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"ssm_groups=").is_none()
        || parse_kv_u64(summary, b"pktap_frames=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pktap_bytes=").unwrap_or(0) < 256
        || parse_kv_u64(summary, b"mcast_reports=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"ssm_allowed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ssm_drops=").unwrap_or(0) < 1
    {
        write_all(2, b"pktapctl: unexpected pktap_mcast_summary telemetry\n");
        return 9;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"pktapctl: dlt_pktap258=OK ssm_igmpv3_mldv2=OK ",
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
