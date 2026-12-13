#![no_std]
#![no_main]

//! `/usr/bin/rxnu32ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v32.0.0` Major Architecture GA (`165` Milestones & `33` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M165):
//! 1. Opens `/dev/runningboard` (`O_RDWR = 2`), acquires a `RBS_ROLE_USER_INTERACTIVE_FOCAL` (`4`)
//!    assertion (`RBS_IOC_ASSERTION = 0xC018_5201`), verifies `assertion_id >= 1` and
//!    `out_effective_role == 4`, then invalidates it and verifies fallback to
//!    `RBS_ROLE_BACKGROUND` (`1`).
//! 2. Dynamically grants an entitlement (`ENT_OP_GRANT_DYNAMIC = 1`), seals the entitlement
//!    domain irreversibly (`ENT_OP_SEAL_IRREVERSIBLE = 2`), verifies a subsequent post-seal
//!    `ENT_OP_GRANT_DYNAMIC` is rejected with `EPERM` (`1`), and closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 246]` (`kern.runningboard_v32_summary`), prints:
//!    `rxnu32ctl: release=v32.0.0 milestones=165 rbs_assertion=OK post_seal_deny=EPERM smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_GETPID: u32 = 20;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EPERM: u64 = 1;

const RBS_OP_ACQUIRE: u32 = 1;
const RBS_OP_INVALIDATE: u32 = 2;

const RBS_ROLE_BACKGROUND: u8 = 1;
const RBS_ROLE_USER_INTERACTIVE_FOCAL: u8 = 4;

const RBS_GRANT_CPU_UNTHROTTLED: u32 = 1 << 0;
const RBS_GRANT_GPU_ACCESS: u32 = 1 << 1;
const RBS_GRANT_JETSAM_FOREGROUND: u32 = 1 << 2;

const ENT_OP_GRANT_DYNAMIC: u32 = 1;
const ENT_OP_SEAL_IRREVERSIBLE: u32 = 2;
const ENT_SEAL_UNSEALED: u32 = 0;
const ENT_SEAL_IRREVERSIBLE: u32 = 1;

const ENT_DYNAMIC_INITIAL_MASK: u32 = 1 << 0;
const ENT_DYNAMIC_POST_SEAL_MASK: u32 = 1 << 1;

const RBS_IOC_ASSERTION: u64 = 0xC018_5201;
const RBS_IOC_ENTITLEMENT_SEAL: u64 = 0xC010_5202;

const RBS_ASSERTION_WIRE_LEN: usize = 24;
const ENTITLEMENT_SEAL_WIRE_LEN: usize = 16;

const FALLBACK_TARGET_PID: u32 = 200;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_RUNNINGBOARD_V32_SUMMARY_OID: i32 = 246;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 165;
const EXPECTED_VTD_DOMAINS: u64 = 33;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_RUNNINGBOARD_CSTR: &[u8] = b"/dev/runningboard\0";

fn encode_rbs_assertion_wire(
    op: u32,
    target_pid: u32,
    role: u8,
    grant_mask: u32,
    assertion_id: u32,
) -> [u8; RBS_ASSERTION_WIRE_LEN] {
    let mut out = [0u8; RBS_ASSERTION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8] = role;
    out[12..16].copy_from_slice(&grant_mask.to_le_bytes());
    out[16..20].copy_from_slice(&assertion_id.to_le_bytes());
    out
}

fn decode_assertion_id(raw: &[u8; RBS_ASSERTION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]])
}

fn decode_effective_role(raw: &[u8; RBS_ASSERTION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn encode_entitlement_seal_wire(
    op: u32,
    target_pid: u32,
    entitlement_mask: u32,
) -> [u8; ENTITLEMENT_SEAL_WIRE_LEN] {
    let mut out = [0u8; ENTITLEMENT_SEAL_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_pid.to_le_bytes());
    out[8..12].copy_from_slice(&entitlement_mask.to_le_bytes());
    out
}

fn decode_entitlement_sealed(raw: &[u8; ENTITLEMENT_SEAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu32ctl_entry",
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
pub unsafe extern "C" fn rxnu32ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let self_pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(pid) if pid > 0 => pid as u32,
        _ => FALLBACK_TARGET_PID,
    };

    // 1. Open /dev/runningboard (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_RUNNINGBOARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu32ctl: open /dev/runningboard failed\n");
            return 1;
        }
    };

    // 2. Acquire RBS_ROLE_USER_INTERACTIVE_FOCAL (4) assertion on self_pid.
    let grants =
        RBS_GRANT_CPU_UNTHROTTLED | RBS_GRANT_GPU_ACCESS | RBS_GRANT_JETSAM_FOREGROUND;
    let mut acq_wire = encode_rbs_assertion_wire(
        RBS_OP_ACQUIRE,
        self_pid,
        RBS_ROLE_USER_INTERACTIVE_FOCAL,
        grants,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ASSERTION,
        acq_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: RBS_IOC_ASSERTION acquire failed\n");
        return 2;
    }
    let assertion_id = decode_assertion_id(&acq_wire);
    let acq_role = decode_effective_role(&acq_wire);
    if assertion_id == 0 || acq_role != (RBS_ROLE_USER_INTERACTIVE_FOCAL as u32) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: unexpected RBS assertion_id or focal role\n");
        return 3;
    }

    // 3. Invalidate the assertion and verify fallback to RBS_ROLE_BACKGROUND (1).
    let mut inv_wire = encode_rbs_assertion_wire(
        RBS_OP_INVALIDATE,
        self_pid,
        0,
        0,
        assertion_id,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ASSERTION,
        inv_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_effective_role(&inv_wire) != (RBS_ROLE_BACKGROUND as u32)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: RBS_IOC_ASSERTION invalidate failed\n");
        return 4;
    }

    // 4. Grant a dynamic entitlement prior to sealing.
    let mut grant_wire = encode_entitlement_seal_wire(
        ENT_OP_GRANT_DYNAMIC,
        self_pid,
        ENT_DYNAMIC_INITIAL_MASK,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        grant_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_entitlement_sealed(&grant_wire) != ENT_SEAL_UNSEALED
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: pre-seal ENT_OP_GRANT_DYNAMIC failed\n");
        return 5;
    }

    // 5. Seal the entitlement domain irreversibly (ENT_OP_SEAL_IRREVERSIBLE).
    let mut seal_wire = encode_entitlement_seal_wire(ENT_OP_SEAL_IRREVERSIBLE, self_pid, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_entitlement_sealed(&seal_wire) != ENT_SEAL_IRREVERSIBLE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu32ctl: ENT_OP_SEAL_IRREVERSIBLE failed\n");
        return 6;
    }

    // 6. Verify post-seal ENT_OP_GRANT_DYNAMIC is rejected with EPERM (1), then close fd.
    let mut post_seal_wire = encode_entitlement_seal_wire(
        ENT_OP_GRANT_DYNAMIC,
        self_pid,
        ENT_DYNAMIC_POST_SEAL_MASK,
    );
    let post_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        RBS_IOC_ENTITLEMENT_SEAL,
        post_seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if post_res != Err(ERRNO_EPERM) || close_res.is_err() {
        write_all(
            2,
            b"rxnu32ctl: post-seal ENT_OP_GRANT_DYNAMIC did not fail with EPERM\n",
        );
        return 7;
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
        write_all(2, b"rxnu32ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 8;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu32ctl: Commpage v14 version/active_cpus mismatch\n");
        return 9;
    }

    // 8. Query sysctl [1, 246] (kern.runningboard_v32_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_RUNNINGBOARD_V32_SUMMARY_OID];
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
            b"rxnu32ctl: sysctl kern.runningboard_v32_summary [1, 246] failed\n",
        );
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"active_asserts=").is_none()
        || parse_kv_u64(summary, b"acquired=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"sealed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"seal_violations=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"rxnu32ctl: unexpected runningboard_v32_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu32ctl: release=v32.0.0 milestones=165 rbs_assertion=OK post_seal_deny=EPERM smp_cpus=4 ",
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
