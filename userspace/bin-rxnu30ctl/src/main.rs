#![no_std]
#![no_main]

//! `/usr/bin/rxnu30ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v30.0.0` Tricennial Major Architecture GA (`155` Milestones & `31` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M155):
//! 1. Opens `/dev/tcc` (`O_RDWR = 2`), installs `TCC_SVC_CAMERA` (`1 << 1`) +
//!    `LWCR_CAT_PLATFORM_BINARY` (`1 << 0`) grant on `responsible_pid = 100`, and binds helper
//!    `child_pid = 200 -> 100` (`TCC_IOC_BIND_GRANT`).
//! 2. Verifies `caller_pid = 200` with `LWCR_CAT_PLATFORM_BINARY` succeeds
//!    (`out_responsible_pid == 100`, `out_verdict == 1`) AND verifies missing `LWCR` (`0`) is
//!    strictly rejected with `EPERM` (`1`), then closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 236]` (`kern.tcc_lwcr_v30_summary`), prints:
//!    `rxnu30ctl: release=v30.0.0 milestones=155 tcc_resp_pid=OK lwcr_deny=EPERM smp_cpus=4 <summary> status=OK\n`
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

const TCC_SVC_CAMERA: u32 = 2;
const LWCR_CAT_PLATFORM_BINARY: u32 = 1 << 0;

const TCC_OP_INSTALL_GRANT: u32 = 1;
const TCC_OP_BIND_RESPONSIBLE: u32 = 2;
const TCC_VERDICT_ALLOW: u64 = 1;

const TCC_IOC_BIND_GRANT: u64 = 0xC018_5411;
const TCC_IOC_EVAL_ACCESS: u64 = 0xC018_5412;

const TCC_GRANT_WIRE_LEN: usize = 24;
const TCC_EVAL_WIRE_LEN: usize = 24;

const TEST_RESPONSIBLE_PID: u32 = 100;
const TEST_CHILD_PID: u32 = 200;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_TCC_LWCR_V30_SUMMARY_OID: i32 = 236;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 155;
const EXPECTED_VTD_DOMAINS: u64 = 31;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_TCC_CSTR: &[u8] = b"/dev/tcc\0";

fn encode_grant_wire(
    op: u32,
    target_pid: u32,
    responsible_pid: u32,
    service_mask: u32,
    required_lwcr_mask: u32,
) -> [u8; TCC_GRANT_WIRE_LEN] {
    let mut out = [0u8; TCC_GRANT_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8..12].copy_from_slice(&responsible_pid.to_le_bytes());
    out[12..16].copy_from_slice(&service_mask.to_le_bytes());
    out[16..20].copy_from_slice(&required_lwcr_mask.to_le_bytes());
    out
}

fn encode_eval_wire(
    caller_pid: u32,
    service_id: u32,
    caller_lwcr_mask: u32,
) -> [u8; TCC_EVAL_WIRE_LEN] {
    let mut out = [0u8; TCC_EVAL_WIRE_LEN];
    out[0..4].copy_from_slice(&caller_pid.to_le_bytes());
    out[4..8].copy_from_slice(&service_id.to_le_bytes());
    out[8..12].copy_from_slice(&caller_lwcr_mask.to_le_bytes());
    out
}

fn decode_eval_responsible_pid(raw: &[u8; TCC_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
}

fn decode_eval_verdict(raw: &[u8; TCC_EVAL_WIRE_LEN]) -> u64 {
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
    "call rxnu30ctl_entry",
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
pub unsafe extern "C" fn rxnu30ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/tcc (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_TCC_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu30ctl: open /dev/tcc failed\n");
            return 1;
        }
    };

    // 2. Install TCC_SVC_CAMERA (1 << 1) + LWCR_CAT_PLATFORM_BINARY grant on responsible_pid = 100.
    let camera_mask: u32 = 1u32 << (TCC_SVC_CAMERA - 1);
    let mut grant_req = encode_grant_wire(
        TCC_OP_INSTALL_GRANT,
        TEST_RESPONSIBLE_PID,
        TEST_RESPONSIBLE_PID,
        camera_mask,
        LWCR_CAT_PLATFORM_BINARY,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TCC_IOC_BIND_GRANT,
        grant_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu30ctl: TCC_IOC_BIND_GRANT install_grant failed\n");
        return 2;
    }

    // 3. Bind helper child_pid = 200 -> responsible_pid = 100.
    let mut bind_req = encode_grant_wire(
        TCC_OP_BIND_RESPONSIBLE,
        TEST_CHILD_PID,
        TEST_RESPONSIBLE_PID,
        0,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TCC_IOC_BIND_GRANT,
        bind_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu30ctl: TCC_IOC_BIND_GRANT bind_responsible failed\n");
        return 3;
    }

    // 4. Verify caller_pid = 200 with LWCR_CAT_PLATFORM_BINARY succeeds (out_responsible_pid == 100).
    let mut eval_allow = encode_eval_wire(
        TEST_CHILD_PID,
        TCC_SVC_CAMERA,
        LWCR_CAT_PLATFORM_BINARY,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TCC_IOC_EVAL_ACCESS,
        eval_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_eval_responsible_pid(&eval_allow) != TEST_RESPONSIBLE_PID
        || decode_eval_verdict(&eval_allow) != TCC_VERDICT_ALLOW
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu30ctl: TCC_IOC_EVAL_ACCESS attributed ALLOW failed\n");
        return 4;
    }

    // 5. Verify missing LWCR (0) is strictly rejected with EPERM (1).
    let mut eval_deny = encode_eval_wire(TEST_CHILD_PID, TCC_SVC_CAMERA, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TCC_IOC_EVAL_ACCESS,
        eval_deny.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu30ctl: TCC_IOC_EVAL_ACCESS missing LWCR did not fail with EPERM\n",
        );
        return 5;
    }

    // 6. Close /dev/tcc fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"rxnu30ctl: close /dev/tcc failed\n");
        return 6;
    }

    // 7. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu30ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu30ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 8. Query sysctl [1, 236] (kern.tcc_lwcr_v30_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_TCC_LWCR_V30_SUMMARY_OID];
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
            b"rxnu30ctl: sysctl kern.tcc_lwcr_v30_summary [1, 236] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"active_grants=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"grants_installed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"allows=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"denials=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu30ctl: unexpected tcc_lwcr_v30_summary telemetry\n");
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu30ctl: release=v30.0.0 milestones=155 tcc_resp_pid=OK lwcr_deny=EPERM smp_cpus=4 ",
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
