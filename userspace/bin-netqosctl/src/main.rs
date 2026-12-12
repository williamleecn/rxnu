#![no_std]
#![no_main]

//! `/usr/bin/netqosctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M83 (`v15.3.0`) Network Privacy Domain Tracker Filter (`#546 tracker_action`),
//! DSCP / Traffic-Class Guideline Engine (`#525 net_qos_guideline`), & `sysctl [1, 164]`:
//! 1. Calls `#546 tracker_action(SO_TRACKER_ACTION_ADD = 1)` with TLV domain `"telemetry.ads.example"`,
//!    IPv4 `[198, 51, 100, 77]`, owner `"ExampleAds"`, flags `KNOWN_TRACKER | BLOCKED (0x3)`.
//! 2. Calls `#546 tracker_action(SO_TRACKER_ACTION_DUMP_ALL = 3)` and verifies returned byte length
//!    `> 0` containing `"telemetry.ads.example"`.
//! 3. Calls `#525 net_qos_guideline` with `SO_TC_VO (800)` (`24` bytes) and verifies
//!    `out_dscp == 46` (`EF`) and `out_monotonic_ts_ns > 0`.
//! 4. Clears tracker table (`CLEAR_ALL = 4`), queries `sysctl [1, 164]`, prints
//!    `netqosctl: tracker_tlv=OK dscp_vo=46 <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_NET_QOS_GUIDELINE: u32 = 525;
const SYS_TRACKER_ACTION: u32 = 546;

const KERN_NET_TRACKER_QOS_SUMMARY_OID: i32 = 164;

const SO_TRACKER_ACTION_ADD: u64 = 1;
const SO_TRACKER_ACTION_DUMP_ALL: u64 = 3;
const SO_TRACKER_ACTION_CLEAR_ALL: u64 = 4;

const SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY: u8 = 1;
const SO_TRACKER_ATTRIBUTE_ADDRESS: u8 = 2;
const SO_TRACKER_ATTRIBUTE_DOMAIN: u8 = 4;
const SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER: u8 = 5;
const SO_TRACKER_ATTRIBUTE_FLAGS: u8 = 6;

const AF_INET: u8 = 2;
const TRACKER_FLAG_KNOWN_TRACKER: u32 = 0x1;
const TRACKER_FLAG_BLOCKED: u32 = 0x2;

const SO_TC_VO: u32 = 800;
const DSCP_EF: u32 = 46;
const NET_QOS_FLAG_LOW_LATENCY: u32 = 0x1;
const NET_QOS_PARAM_WIRE_BYTES: usize = 24;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call netqosctl_entry",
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

fn push_tracker_tlv(buf: &mut [u8], pos: &mut usize, tlv_type: u8, val: &[u8]) {
    if *pos + 3 + val.len() > buf.len() {
        return;
    }
    buf[*pos] = tlv_type;
    let len_bytes = (val.len() as u16).to_le_bytes();
    buf[*pos + 1..*pos + 3].copy_from_slice(&len_bytes);
    buf[*pos + 3..*pos + 3 + val.len()].copy_from_slice(val);
    *pos += 3 + val.len();
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let limit = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= limit {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn write_u32_dec(buf: &mut [u8], pos: &mut usize, mut u: u32) {
    if u == 0 {
        if *pos < buf.len() {
            buf[*pos] = b'0';
            *pos += 1;
        }
        return;
    }
    let mut tmp = [0u8; 12];
    let mut n = 0usize;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        if *pos < buf.len() {
            buf[*pos] = tmp[n];
            *pos += 1;
        }
    }
}

#[no_mangle]
pub unsafe extern "C" fn netqosctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Add tracker record via `#546 tracker_action(SO_TRACKER_ACTION_ADD = 1)`.
    let mut tlv_buf = [0u8; 128];
    let mut tlv_len = 0usize;
    push_tracker_tlv(
        &mut tlv_buf,
        &mut tlv_len,
        SO_TRACKER_ATTRIBUTE_ADDRESS_FAMILY,
        &[AF_INET],
    );
    push_tracker_tlv(
        &mut tlv_buf,
        &mut tlv_len,
        SO_TRACKER_ATTRIBUTE_ADDRESS,
        &[198, 51, 100, 77],
    );
    push_tracker_tlv(
        &mut tlv_buf,
        &mut tlv_len,
        SO_TRACKER_ATTRIBUTE_DOMAIN,
        b"telemetry.ads.example",
    );
    push_tracker_tlv(
        &mut tlv_buf,
        &mut tlv_len,
        SO_TRACKER_ATTRIBUTE_DOMAIN_OWNER,
        b"ExampleAds",
    );
    let flags = TRACKER_FLAG_KNOWN_TRACKER | TRACKER_FLAG_BLOCKED;
    push_tracker_tlv(
        &mut tlv_buf,
        &mut tlv_len,
        SO_TRACKER_ATTRIBUTE_FLAGS,
        &flags.to_le_bytes(),
    );

    if bsd_syscall6(
        SYS_TRACKER_ACTION,
        SO_TRACKER_ACTION_ADD,
        tlv_buf.as_ptr() as u64,
        tlv_len as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"netqosctl: tracker_action(ADD) failed\n");
        return 1;
    }

    // 2. Dump all tracker records via `#546 tracker_action(SO_TRACKER_ACTION_DUMP_ALL = 3)`.
    let mut dump_buf = [0u8; 512];
    let Ok((dumped_len, _)) = bsd_syscall6(
        SYS_TRACKER_ACTION,
        SO_TRACKER_ACTION_DUMP_ALL,
        dump_buf.as_mut_ptr() as u64,
        dump_buf.len() as u64,
        0,
        0,
        0,
    ) else {
        write_all(2, b"netqosctl: tracker_action(DUMP_ALL) failed\n");
        return 2;
    };
    let n = (dumped_len as usize).min(dump_buf.len());
    if n == 0 || !contains_subslice(&dump_buf[..n], b"telemetry.ads.example") {
        write_all(2, b"netqosctl: dump missing telemetry.ads.example\n");
        return 3;
    }

    // 3. Query `#525 net_qos_guideline` with `SO_TC_VO (800)` (24-byte `NetQosParamWire`).
    let mut qos_wire = [0u8; NET_QOS_PARAM_WIRE_BYTES];
    qos_wire[0..4].copy_from_slice(&SO_TC_VO.to_le_bytes());
    qos_wire[4..8].copy_from_slice(&NET_QOS_FLAG_LOW_LATENCY.to_le_bytes());

    if bsd_syscall6(
        SYS_NET_QOS_GUIDELINE,
        qos_wire.as_mut_ptr() as u64,
        NET_QOS_PARAM_WIRE_BYTES as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"netqosctl: net_qos_guideline(SO_TC_VO) failed\n");
        return 4;
    }

    let out_dscp = u32::from_le_bytes([qos_wire[8], qos_wire[9], qos_wire[10], qos_wire[11]]);
    let out_pacing = u32::from_le_bytes([qos_wire[12], qos_wire[13], qos_wire[14], qos_wire[15]]);
    let out_ts_ns = u64::from_le_bytes([
        qos_wire[16],
        qos_wire[17],
        qos_wire[18],
        qos_wire[19],
        qos_wire[20],
        qos_wire[21],
        qos_wire[22],
        qos_wire[23],
    ]);
    if out_dscp != DSCP_EF || out_pacing == 0 || out_ts_ns == 0 {
        write_all(2, b"netqosctl: unexpected net_qos_guideline output\n");
        return 5;
    }

    // 4. Clear tracker table (`SO_TRACKER_ACTION_CLEAR_ALL = 4`) and read `sysctl [1, 164]`.
    if bsd_syscall6(
        SYS_TRACKER_ACTION,
        SO_TRACKER_ACTION_CLEAR_ALL,
        0,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"netqosctl: tracker_action(CLEAR_ALL) failed\n");
        return 6;
    }

    let mib: [i32; 2] = [1, KERN_NET_TRACKER_QOS_SUMMARY_OID];
    let mut sbuf = [0u8; 320];
    let mut slen = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"netqosctl: sysctl [1, 164] failed\n");
        return 7;
    }

    let max_s = slen.min(sbuf.len());
    let mut s_end = 0usize;
    while s_end < max_s && sbuf[s_end] != 0 && sbuf[s_end] != b'\n' {
        s_end += 1;
    }

    let mut line = [0u8; 448];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"netqosctl: tracker_tlv=OK dscp_vo=");
    write_u32_dec(&mut line, &mut p, out_dscp);
    append_bytes(&mut line, &mut p, b" ");
    append_bytes(&mut line, &mut p, &sbuf[..s_end]);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
