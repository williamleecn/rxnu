#![no_std]
#![no_main]

//! `/usr/bin/utunctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M123 (`v23.3.0`) Darwin `PF_SYSTEM` (`AF_SYSTEM = 32`, `SYSPROTO_CONTROL = 2`)
//! Stateful `kern_control` Registry (`CTLIOCGINFO = 0xC064_4E03`), `com.apple.net.utun_control`
//! (`utun0` Dual-Stack L3 Virtual Tunnel Engine), and `sysctl [1, 204]` (`kern.kctl_utun_summary`):
//! 1. Opens `PF_SYSTEM` control socket `#97 socket(32, 2, 2)` (`AF_SYSTEM=32, SOCK_DGRAM=2, SYSPROTO_CONTROL=2`).
//! 2. Calls `#54 ioctl(fd, CTLIOCGINFO = 0xC064_4E03, &mut ctl_info_100b)` with
//!    `"com.apple.net.utun_control\0"` verifying `ctl_id == 3`.
//! 3. Connects to `utun0` (`sc_id = 3, sc_unit = 1`) via `#98 connect(fd, &saddr_ctl_32b, 32)`.
//! 4. Queries `#118 getsockopt(fd, 2, UTUN_OPT_IFNAME = 2, ifname_buf, &mut len)` verifying `"utun0\0"`.
//! 5. Writes a 24-byte `AF_INET` (`[0, 0, 0, 2]` BE header + 20B IPv4 header) L3 tunnel frame via
//!    `#4 write(fd, ...)` and reads it back via `#3 read(fd, ...)`.
//! 6. Closes `fd`, queries `sysctl [1, 204]`, prints:
//!    `utunctl: ctl_id=3 ifname=utun0 l3_frame=24B <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SOCKET: u32 = 97;
const SYS_CONNECT: u32 = 98;
const SYS_GETSOCKOPT: u32 = 118;
const SYS_SYSCTL: u32 = 202;

const AF_SYSTEM_DARWIN: u64 = 32;
const SOCK_DGRAM_DARWIN: u64 = 2;
const SYSPROTO_CONTROL_DARWIN: u64 = 2;
const AF_SYS_CONTROL_DARWIN: u16 = 2;

const CTLIOCGINFO_CMD: u64 = 0xC064_4E03;
const CTL_INFO_WIRE_LEN: usize = 100;
const SOCKADDR_CTL_WIRE_LEN: usize = 32;

const EXPECTED_UTUN_CTL_ID: u32 = 3;
const UTUN0_SC_UNIT: u32 = 1;
const UTUN_OPT_IFNAME: u64 = 2;

const CTL_KERN: i32 = 1;
const KERN_KCTL_UTUN_SUMMARY_OID: i32 = 204;

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const EXPECTED_IFNAME_CSTR: &[u8] = b"utun0\0";
const L3_IPV4_TUNNEL_FRAME_LEN: usize = 24;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call utunctl_entry",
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

fn append_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
        tmp[..n].reverse();
    }
    append_bytes(buf, pos, &tmp[..n]);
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

fn encode_sockaddr_ctl(sc_id: u32, sc_unit: u32) -> [u8; SOCKADDR_CTL_WIRE_LEN] {
    let mut out = [0u8; SOCKADDR_CTL_WIRE_LEN];
    out[0] = SOCKADDR_CTL_WIRE_LEN as u8;
    out[1] = AF_SYSTEM_DARWIN as u8;
    out[2..4].copy_from_slice(&AF_SYS_CONTROL_DARWIN.to_le_bytes());
    out[4..8].copy_from_slice(&sc_id.to_le_bytes());
    out[8..12].copy_from_slice(&sc_unit.to_le_bytes());
    out
}

fn build_af_inet_l3_frame() -> [u8; L3_IPV4_TUNNEL_FRAME_LEN] {
    let mut frame = [0u8; L3_IPV4_TUNNEL_FRAME_LEN];
    // 4-byte big-endian `AF_INET` (`2`) utun L3 header
    frame[0..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x02]);
    // 20-byte RFC 791 IPv4 header (`10.23.3.1 -> 10.23.3.2`, `tot_len = 20`, `TTL = 64`, `proto = 1`)
    let mut ipv4 = [
        0x45, 0x00, 0x00, 0x14, 0x12, 0x34, 0x40, 0x00, 0x40, 0x01, 0x00, 0x00, 10, 23, 3, 1, 10,
        23, 3, 2,
    ];
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i < 20 {
        sum += u16::from_be_bytes([ipv4[i], ipv4[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let csum = !(sum as u16);
    ipv4[10..12].copy_from_slice(&csum.to_be_bytes());
    frame[4..24].copy_from_slice(&ipv4);
    frame
}

#[no_mangle]
pub unsafe extern "C" fn utunctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `PF_SYSTEM` control socket: `#97 socket(32, 2, 2)`
    let Ok((fd, _)) = bsd_syscall6(
        SYS_SOCKET,
        AF_SYSTEM_DARWIN,
        SOCK_DGRAM_DARWIN,
        SYSPROTO_CONTROL_DARWIN,
        0,
        0,
        0,
    ) else {
        write_all(2, b"utunctl: socket(AF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL) failed\n");
        return 1;
    };

    // 2. Resolve `"com.apple.net.utun_control"` via `#54 ioctl(fd, CTLIOCGINFO = 0xC064_4E03, &mut ctl_info)`
    let mut ctl_info = [0u8; CTL_INFO_WIRE_LEN];
    ctl_info[4..4 + UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CTLIOCGINFO_CMD,
        ctl_info.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"utunctl: ioctl(CTLIOCGINFO) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }
    let ctl_id = u32::from_le_bytes([ctl_info[0], ctl_info[1], ctl_info[2], ctl_info[3]]);
    if ctl_id != EXPECTED_UTUN_CTL_ID {
        write_all(2, b"utunctl: unexpected ctl_id for com.apple.net.utun_control\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 3. Connect to `utun0` (`sc_id = 3, sc_unit = 1`) via `#98 connect(fd, &saddr_ctl, 32)`
    let saddr_ctl = encode_sockaddr_ctl(ctl_id, UTUN0_SC_UNIT);
    if bsd_syscall6(
        SYS_CONNECT,
        fd,
        saddr_ctl.as_ptr() as u64,
        SOCKADDR_CTL_WIRE_LEN as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"utunctl: connect(utun0) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    // 4. Query `#118 getsockopt(fd, SYSPROTO_CONTROL = 2, UTUN_OPT_IFNAME = 2, ifname_buf, &mut len)`
    let mut ifname_buf = [0u8; 16];
    let mut optlen: u32 = ifname_buf.len() as u32;
    if bsd_syscall6(
        SYS_GETSOCKOPT,
        fd,
        SYSPROTO_CONTROL_DARWIN,
        UTUN_OPT_IFNAME,
        ifname_buf.as_mut_ptr() as u64,
        (&mut optlen as *mut u32) as u64,
        0,
    )
    .is_err()
    {
        write_all(2, b"utunctl: getsockopt(UTUN_OPT_IFNAME) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }
    if (optlen as usize) < EXPECTED_IFNAME_CSTR.len()
        || &ifname_buf[..EXPECTED_IFNAME_CSTR.len()] != EXPECTED_IFNAME_CSTR
    {
        write_all(2, b"utunctl: UTUN_OPT_IFNAME did not return utun0\\0\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    // 5. Write 24-byte `AF_INET` (`[0, 0, 0, 2]` BE + 20B IPv4) L3 tunnel frame & read it back
    let tx_frame = build_af_inet_l3_frame();
    let Ok((nwritten, _)) = bsd_syscall6(
        SYS_WRITE,
        fd,
        tx_frame.as_ptr() as u64,
        L3_IPV4_TUNNEL_FRAME_LEN as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"utunctl: write(24B AF_INET frame) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    };
    if nwritten as usize != L3_IPV4_TUNNEL_FRAME_LEN {
        write_all(2, b"utunctl: short write on utun0\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 8;
    }

    let mut rx_frame = [0u8; 64];
    let Ok((nread, _)) = bsd_syscall6(
        SYS_READ,
        fd,
        rx_frame.as_mut_ptr() as u64,
        rx_frame.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"utunctl: read(24B AF_INET frame) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 9;
    };
    if nread as usize != L3_IPV4_TUNNEL_FRAME_LEN
        || &rx_frame[..L3_IPV4_TUNNEL_FRAME_LEN] != tx_frame.as_slice()
    {
        write_all(2, b"utunctl: L3 loopback frame mismatch\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 10;
    }

    // 6. Close `fd` (detaching `utun0` & emitting `KEV_DL_IF_DETACHED`)
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"utunctl: close(fd) failed\n");
        return 11;
    }

    // 7. Query `sysctl [1, 204]` (`kern.kctl_utun_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_KCTL_UTUN_SUMMARY_OID];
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
        write_all(2, b"utunctl: sysctl [1, 204] failed\n");
        return 12;
    }
    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"controls=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"ctliocginfo_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"utun_connects=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tx_pkts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"rx_pkts=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes=").unwrap_or(0) < (L3_IPV4_TUNNEL_FRAME_LEN as u64)
        || parse_kv_u64(summary, b"kev_events=").unwrap_or(0) < 1
    {
        write_all(2, b"utunctl: unexpected kctl_utun_summary telemetry\n");
        return 13;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"utunctl: ctl_id=");
    append_u64(&mut out, &mut pos, ctl_id as u64);
    append_bytes(&mut out, &mut pos, b" ifname=utun0 l3_frame=");
    append_u64(&mut out, &mut pos, L3_IPV4_TUNNEL_FRAME_LEN as u64);
    append_bytes(&mut out, &mut pos, b"B ");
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
