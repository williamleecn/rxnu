#![no_std]
#![no_main]

//! `/usr/bin/rxnu28ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v28.0.0` Major Architecture GA (`145` Milestones & `29` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M145):
//! 1. Opens `/dev/cfil` (`O_RDWR = 2`) and attaches an Apple `NetworkExtension`
//!    `com.apple.content-filter` unit (`CFIL_IOC_ATTACH_FILTER`).
//! 2. Fast-passes `1024B` via zero-copy `CFIL_VERDICT_PEEK_PASS` (`pass_offset = 4096`) and
//!    verifies malicious flow `CFIL_VERDICT_DROP` (`256B`) is strictly rejected with `EPERM` (`1`).
//! 3. Detaches the filter unit (`CFIL_IOC_DETACH_FILTER`) and closes `fd`.
//! 4. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 226]` (`kern.content_filter_v28_summary`), prints:
//!    `rxnu28ctl: release=v28.0.0 milestones=145 cfil_fastpass=1024B drop_verdict=EPERM smp_cpus=4 <summary> status=OK\n`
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
const ERRNO_EPERM: u64 = 1;

const CFIL_ATTACH_FLAG_SOCKET_FILTER: u32 = 1 << 0;
const CFIL_VERDICT_DROP: u32 = 2;
const CFIL_VERDICT_PEEK_PASS: u32 = 3;

const CFIL_IOC_ATTACH_FILTER: u64 = 0xC010_4601;
const CFIL_IOC_EVAL_FLOW: u64 = 0xC020_4602;
const CFIL_IOC_DETACH_FILTER: u64 = 0x8004_4603;

const CFIL_ATTACH_WIRE_LEN: usize = 16;
const CFIL_FLOW_VERDICT_WIRE_LEN: usize = 32;

const CFIL_TEST_NECP_UNIT: u32 = 0x2800_0145;
const CFIL_TEST_GOOD_SOCK_ID: u64 = 0x2800_0001;
const CFIL_TEST_MALICIOUS_SOCK_ID: u64 = 0x2800_0002;
const CFIL_TEST_PEEK_PASS_OFFSET: u64 = 4096;
const CFIL_TEST_FASTPASS_BYTES: u64 = 1024;
const CFIL_TEST_DROP_BYTES: u64 = 256;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_CONTENT_FILTER_V28_SUMMARY_OID: i32 = 226;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 145;
const EXPECTED_VTD_DOMAINS: u64 = 29;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_CFIL_CSTR: &[u8] = b"/dev/cfil\0";

fn encode_attach_wire(necp_control_unit: u32, flags: u32) -> [u8; CFIL_ATTACH_WIRE_LEN] {
    let mut out = [0u8; CFIL_ATTACH_WIRE_LEN];
    out[0..4].copy_from_slice(&necp_control_unit.to_le_bytes());
    out[4..8].copy_from_slice(&flags.to_le_bytes());
    out
}

fn decode_attach_kcunit(raw: &[u8; CFIL_ATTACH_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]])
}

fn encode_flow_verdict_wire(
    kcunit: u32,
    verdict: u32,
    sock_id: u64,
    pass_offset: u64,
    payload_bytes: u64,
) -> [u8; CFIL_FLOW_VERDICT_WIRE_LEN] {
    let mut out = [0u8; CFIL_FLOW_VERDICT_WIRE_LEN];
    out[0..4].copy_from_slice(&kcunit.to_le_bytes());
    out[4..8].copy_from_slice(&verdict.to_le_bytes());
    out[8..16].copy_from_slice(&sock_id.to_le_bytes());
    out[16..24].copy_from_slice(&pass_offset.to_le_bytes());
    out[24..32].copy_from_slice(&payload_bytes.to_le_bytes());
    out
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu28ctl_entry",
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
pub unsafe extern "C" fn rxnu28ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/cfil (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_CFIL_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu28ctl: open /dev/cfil failed\n");
            return 1;
        }
    };

    // 2. Attach a com.apple.content-filter unit (CFIL_IOC_ATTACH_FILTER).
    let mut attach_wire = encode_attach_wire(CFIL_TEST_NECP_UNIT, CFIL_ATTACH_FLAG_SOCKET_FILTER);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CFIL_IOC_ATTACH_FILTER,
        attach_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu28ctl: CFIL_IOC_ATTACH_FILTER failed\n");
        return 2;
    }
    let kcunit = decode_attach_kcunit(&attach_wire);
    if kcunit == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu28ctl: CFIL_IOC_ATTACH_FILTER returned kcunit == 0\n");
        return 3;
    }

    // 3. Fast-pass 1024B via CFIL_VERDICT_PEEK_PASS (pass_offset = 4096).
    let mut peek_pass_wire = encode_flow_verdict_wire(
        kcunit,
        CFIL_VERDICT_PEEK_PASS,
        CFIL_TEST_GOOD_SOCK_ID,
        CFIL_TEST_PEEK_PASS_OFFSET,
        CFIL_TEST_FASTPASS_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CFIL_IOC_EVAL_FLOW,
        peek_pass_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let detach_bytes = kcunit.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            CFIL_IOC_DETACH_FILTER,
            detach_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu28ctl: CFIL_VERDICT_PEEK_PASS 1024B fast-pass failed\n");
        return 4;
    }

    // 4. Verify malicious flow CFIL_VERDICT_DROP (256B) is strictly rejected with EPERM (1).
    let mut drop_wire = encode_flow_verdict_wire(
        kcunit,
        CFIL_VERDICT_DROP,
        CFIL_TEST_MALICIOUS_SOCK_ID,
        0,
        CFIL_TEST_DROP_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        CFIL_IOC_EVAL_FLOW,
        drop_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let detach_bytes = kcunit.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            CFIL_IOC_DETACH_FILTER,
            detach_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu28ctl: CFIL_VERDICT_DROP did not fail with EPERM\n");
        return 5;
    }

    // 5. Detach filter (CFIL_IOC_DETACH_FILTER) and close fd.
    let detach_bytes = kcunit.to_le_bytes();
    let detach_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        CFIL_IOC_DETACH_FILTER,
        detach_bytes.as_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if detach_res.is_err() || close_res.is_err() {
        write_all(2, b"rxnu28ctl: CFIL_IOC_DETACH_FILTER or close failed\n");
        return 6;
    }

    // 6. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        write_all(2, b"rxnu28ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu28ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 7. Query sysctl [1, 226] (kern.content_filter_v28_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_CONTENT_FILTER_V28_SUMMARY_OID];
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
            b"rxnu28ctl: sysctl kern.content_filter_v28_summary [1, 226] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"filters_attached=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"verdicts=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"drops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fast_pass_bytes=").unwrap_or(0) < CFIL_TEST_FASTPASS_BYTES
        || parse_kv_u64(summary, b"dropped_bytes=").unwrap_or(0) < CFIL_TEST_DROP_BYTES
    {
        write_all(2, b"rxnu28ctl: unexpected content_filter_v28_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu28ctl: release=v28.0.0 milestones=145 cfil_fastpass=1024B drop_verdict=EPERM smp_cpus=4 ",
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
