#![no_std]
#![no_main]

//! `/usr/bin/clat46nat64ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `CLAT46` / `NAT64` Stateless IP/ICMP Translation (`SIIT` RFC 7915 / RFC 6052 `64:ff9b::/96`) &
//! `L4S` `ECT(1)` DSCP/ECN Preservation (`/dev/clat46`) Verification Utility (Stage M167, `v32.2.0`):
//! 1. Opens `/dev/clat46` (`O_RDWR = 2`).
//! 2. Configures `/96` NAT64/CLAT46 prefix (`CLAT46_IOC_CONFIG_PREFIX = 0xC028_4301`, `op = 1`,
//!    `if_index = 1`, `clat_v4 = 192.0.0.4`, `nat64 = 64:ff9b::/96`, `clat_v6 = 2001:db8:46:46::c000:4`).
//! 3. Translates `V4_TO_V6` (`CLAT46_IOC_XLAT_PACKET = 0xC030_4302`, `dir = 1`, ICMPv4 Echo Request
//!    `type = 8` to `8.8.8.8` with L4S `ECT(1)` `0x01`), verifying `64:ff9b::808:808`, ICMPv6
//!    `proto = 58`, `type = 128`, and `out_l4s_preserved == 1`.
//! 4. Translates `V6_TO_V4` (`dir = 2`, ICMPv6 Echo Reply `type = 129` from `64:ff9b::808:808`
//!    with L4S `ECT(1)` `0x01`), verifying `8.8.8.8`, ICMPv4 `proto = 1`, `type = 0`, and
//!    `out_l4s_preserved == 1`.
//! 5. Queries `sysctl [1, 248]` (`kern.net_clat46_nat64_summary`), clears prefix (`op = 3`,
//!    `if_index = 1`), closes `fd`, prints:
//!    `clat46nat64ctl: siit_v4_to_v6=OK siit_v6_to_v4=OK l4s_ect1=OK <summary> status=OK\n`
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

const CTL_KERN: i32 = 1;
const KERN_NET_CLAT46_NAT64_SUMMARY_OID: i32 = 248;

const DEV_CLAT46_CSTR: &[u8] = b"/dev/clat46\0";

const CLAT46_IOC_CONFIG_PREFIX: u64 = 0xC028_4301;
const CLAT46_IOC_XLAT_PACKET: u64 = 0xC030_4302;

const CLAT46_CONFIG_WIRE_LEN: usize = 40;
const CLAT46_XLAT_WIRE_LEN: usize = 48;

const CLAT46_OP_SET_PREFIX: u32 = 1;
const CLAT46_OP_CLEAR_PREFIX: u32 = 3;

const TEST_IF_INDEX: u32 = 1;
const TEST_PREFIX_LEN: u32 = 96;
const TEST_CLAT_V4: u32 = 0xC000_0004;
const TEST_NAT64_HI64: u64 = 0x0064_FF9B_0000_0000;
const TEST_CLAT_V6_HI64: u64 = 0x2001_0DB8_0046_0046;
const TEST_CLAT_V6_LO64: u64 = 0x0000_0000_C000_0004;

const XLAT_DIR_V4_TO_V6: u8 = 1;
const XLAT_DIR_V6_TO_V4: u8 = 2;

const IPPROTO_ICMPV4: u8 = 1;
const IPPROTO_ICMPV6: u8 = 58;

const TOS_TCLASS_L4S_ECT1: u8 = 0x01;

const ICMPV4_ECHO_REQUEST: u8 = 8;
const ICMPV4_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;

const TEST_REMOTE_V4: u32 = 0x0808_0808;
const TEST_REMOTE_V6_LO64: u64 = 0x0000_0000_0808_0808;
const TEST_PAYLOAD_LEN: u32 = 64;

fn encode_config_prefix_wire(
    op: u32,
    if_index: u32,
    prefix_len: u32,
    clat_v4: u32,
    nat64_hi64: u64,
    clat_v6_hi64: u64,
    clat_v6_lo64: u64,
) -> [u8; CLAT46_CONFIG_WIRE_LEN] {
    let mut out = [0u8; CLAT46_CONFIG_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&if_index.to_le_bytes());
    out[8..12].copy_from_slice(&prefix_len.to_le_bytes());
    out[12..16].copy_from_slice(&clat_v4.to_le_bytes());
    out[16..24].copy_from_slice(&nat64_hi64.to_le_bytes());
    out[24..32].copy_from_slice(&clat_v6_hi64.to_le_bytes());
    out[32..40].copy_from_slice(&clat_v6_lo64.to_le_bytes());
    out
}

#[allow(clippy::too_many_arguments)]
fn encode_xlat_packet_wire(
    if_index: u32,
    dir: u8,
    in_proto: u8,
    in_tos_tclass: u8,
    in_icmp_type: u8,
    in_v4: u32,
    payload_len: u32,
    in_v6_hi64: u64,
    in_v6_lo64: u64,
) -> [u8; CLAT46_XLAT_WIRE_LEN] {
    let mut out = [0u8; CLAT46_XLAT_WIRE_LEN];
    out[0..4].copy_from_slice(&if_index.to_le_bytes());
    out[4] = dir;
    out[5] = in_proto;
    out[6] = in_tos_tclass;
    out[7] = in_icmp_type;
    out[8..12].copy_from_slice(&in_v4.to_le_bytes());
    out[12..16].copy_from_slice(&payload_len.to_le_bytes());
    out[16..24].copy_from_slice(&in_v6_hi64.to_le_bytes());
    out[24..32].copy_from_slice(&in_v6_lo64.to_le_bytes());
    out
}

fn decode_out_v6_hi64(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn decode_out_v4_or_lo32(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn decode_out_proto(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[44]
}

fn decode_out_icmp_type(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[46]
}

fn decode_out_l4s_preserved(raw: &[u8; CLAT46_XLAT_WIRE_LEN]) -> u8 {
    raw[47]
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call clat46nat64ctl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn clat46nat64ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/clat46 (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_CLAT46_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"clat46nat64ctl: open /dev/clat46 failed\n");
            return 1;
        }
    };

    // 2. Configure CLAT46/NAT64 /96 prefix on if_index = 1.
    let mut cfg = encode_config_prefix_wire(
        CLAT46_OP_SET_PREFIX,
        TEST_IF_INDEX,
        TEST_PREFIX_LEN,
        TEST_CLAT_V4,
        TEST_NAT64_HI64,
        TEST_CLAT_V6_HI64,
        TEST_CLAT_V6_LO64,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CLAT46_IOC_CONFIG_PREFIX,
        cfg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"clat46nat64ctl: CLAT46_IOC_CONFIG_PREFIX set failed\n");
        return 2;
    }

    // 3. V4_TO_V6 SIIT translation with ICMPv4 Echo Request (8) and L4S ECT(1) (0x01).
    let mut xlat_4to6 = encode_xlat_packet_wire(
        TEST_IF_INDEX,
        XLAT_DIR_V4_TO_V6,
        IPPROTO_ICMPV4,
        TOS_TCLASS_L4S_ECT1,
        ICMPV4_ECHO_REQUEST,
        TEST_REMOTE_V4,
        TEST_PAYLOAD_LEN,
        0,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CLAT46_IOC_XLAT_PACKET,
        xlat_4to6.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_v6_hi64(&xlat_4to6) != TEST_NAT64_HI64
        || decode_out_v4_or_lo32(&xlat_4to6) != TEST_REMOTE_V4
        || decode_out_proto(&xlat_4to6) != IPPROTO_ICMPV6
        || decode_out_icmp_type(&xlat_4to6) != ICMPV6_ECHO_REQUEST
        || decode_out_l4s_preserved(&xlat_4to6) != 1
    {
        close_fd(fd);
        write_all(2, b"clat46nat64ctl: V4_TO_V6 SIIT translation check failed\n");
        return 3;
    }

    // 4. V6_TO_V4 SIIT translation with ICMPv6 Echo Reply (129) and L4S ECT(1) (0x01).
    let mut xlat_6to4 = encode_xlat_packet_wire(
        TEST_IF_INDEX,
        XLAT_DIR_V6_TO_V4,
        IPPROTO_ICMPV6,
        TOS_TCLASS_L4S_ECT1,
        ICMPV6_ECHO_REPLY,
        0,
        TEST_PAYLOAD_LEN,
        TEST_NAT64_HI64,
        TEST_REMOTE_V6_LO64,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CLAT46_IOC_XLAT_PACKET,
        xlat_6to4.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_v4_or_lo32(&xlat_6to4) != TEST_REMOTE_V4
        || decode_out_proto(&xlat_6to4) != IPPROTO_ICMPV4
        || decode_out_icmp_type(&xlat_6to4) != ICMPV4_ECHO_REPLY
        || decode_out_l4s_preserved(&xlat_6to4) != 1
    {
        close_fd(fd);
        write_all(2, b"clat46nat64ctl: V6_TO_V4 SIIT translation check failed\n");
        return 4;
    }

    // 5. Query sysctl [1, 248] (kern.net_clat46_nat64_summary), clear prefix (op = 3, if_index = 1), close fd.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_NET_CLAT46_NAT64_SUMMARY_OID];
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
        close_fd(fd);
        write_all(
            2,
            b"clat46nat64ctl: sysctl kern.net_clat46_nat64_summary [1, 248] failed\n",
        );
        return 5;
    }

    let mut clear_cfg = encode_config_prefix_wire(
        CLAT46_OP_CLEAR_PREFIX,
        TEST_IF_INDEX,
        0,
        0,
        0,
        0,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CLAT46_IOC_CONFIG_PREFIX,
        clear_cfg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"clat46nat64ctl: CLAT46_IOC_CONFIG_PREFIX clear failed\n");
        return 6;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"clat46nat64ctl: close /dev/clat46 failed\n");
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"clat46nat64ctl: empty net_clat46_nat64_summary telemetry\n",
        );
        return 8;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"clat46nat64ctl: siit_v4_to_v6=OK siit_v6_to_v4=OK l4s_ect1=OK ",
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
