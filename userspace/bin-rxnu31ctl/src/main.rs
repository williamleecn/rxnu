#![no_std]
#![no_main]

//! `/usr/bin/rxnu31ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v31.0.0` Major Architecture GA (`160` Milestones & `32` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M160):
//! 1. Opens `/dev/launchcons` (`O_RDWR = 2`), verifies `LC_IOC_EVAL_LINEAGE` (`0xC018_4701`)
//!    allows `parent_pid = 1` + matching lineage (`out_verdict == 1`) AND denies mismatched
//!    lineage with `EPERM` (`1`).
//! 2. Installs a `GUARD_TYPE_VIRT_MEMORY` (`5`) VMA guard at `0x1000_0000` (`4096B`), verifies an
//!    unguarded `VMA_GUARD_OP_MUNMAP_ATTEMPT` (`guard_token = 0`) is rejected with `EPERM` (`1`),
//!    uninstalls the VMA guard with the real token, and closes `fd`.
//! 3. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 241]` (`kern.launch_constraints_v31_summary`), prints:
//!    `rxnu31ctl: release=v31.0.0 milestones=160 launch_constraints=OK vma_guard=EPERM smp_cpus=4 <summary> status=OK\n`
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

const LC_REQ_SELF_PLATFORM: u32 = 1 << 0;
const LC_REQ_PARENT_LAUNCHD: u32 = 1 << 1;
const LC_REQ_RESP_SIGNED: u32 = 1 << 2;
const LC_VERDICT_ALLOW: u32 = 1;

const GUARD_TYPE_VIRT_MEMORY: u32 = 5;
const VMA_GUARD_OP_INSTALL: u32 = 1;
const VMA_GUARD_OP_MUNMAP_ATTEMPT: u32 = 2;
const VMA_GUARD_OP_UNINSTALL: u32 = 3;

const LC_IOC_EVAL_LINEAGE: u64 = 0xC018_4701;
const LC_IOC_VMA_GUARD: u64 = 0xC020_4702;

const LC_EVAL_WIRE_LEN: usize = 24;
const VMA_GUARD_WIRE_LEN: usize = 32;

const LAUNCHD_PID: u32 = 1;
const TEST_RESPONSIBLE_PID: u32 = 100;
const TEST_SELF_PID: u32 = 200;
const TEST_NON_LAUNCHD_PPID: u32 = 99;

const TEST_VMA_BASE_VA: u64 = 0x1000_0000;
const TEST_VMA_LENGTH: u64 = 4096;
const TEST_VMA_GUARD_TOKEN: u64 = ((GUARD_TYPE_VIRT_MEMORY as u64) << 56) | 0x5258_4E55_0031;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID: i32 = 241;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 160;
const EXPECTED_VTD_DOMAINS: u64 = 32;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_LAUNCHCONS_CSTR: &[u8] = b"/dev/launchcons\0";

fn encode_eval_lineage_wire(
    self_pid: u32,
    parent_pid: u32,
    responsible_pid: u32,
    required_mask: u32,
    actual_lineage_mask: u32,
) -> [u8; LC_EVAL_WIRE_LEN] {
    let mut out = [0u8; LC_EVAL_WIRE_LEN];
    out[0..4].copy_from_slice(&self_pid.to_le_bytes());
    out[4..8].copy_from_slice(&parent_pid.to_le_bytes());
    out[8..12].copy_from_slice(&responsible_pid.to_le_bytes());
    out[12..16].copy_from_slice(&required_mask.to_le_bytes());
    out[16..20].copy_from_slice(&actual_lineage_mask.to_le_bytes());
    out
}

fn decode_eval_verdict(raw: &[u8; LC_EVAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]])
}

fn encode_vma_guard_wire(
    op: u32,
    base_va: u64,
    length: u64,
    guard_token: u64,
) -> [u8; VMA_GUARD_WIRE_LEN] {
    let mut out = [0u8; VMA_GUARD_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[8..16].copy_from_slice(&base_va.to_le_bytes());
    out[16..24].copy_from_slice(&length.to_le_bytes());
    out[24..32].copy_from_slice(&guard_token.to_le_bytes());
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
    "call rxnu31ctl_entry",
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
pub unsafe extern "C" fn rxnu31ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/launchcons (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_LAUNCHCONS_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu31ctl: open /dev/launchcons failed\n");
            return 1;
        }
    };

    // 2. Verify LC_IOC_EVAL_LINEAGE allows parent_pid = 1 + matching lineage (out_verdict == 1).
    let req_all = LC_REQ_SELF_PLATFORM | LC_REQ_PARENT_LAUNCHD | LC_REQ_RESP_SIGNED;
    let mut eval_allow = encode_eval_lineage_wire(
        TEST_SELF_PID,
        LAUNCHD_PID,
        TEST_RESPONSIBLE_PID,
        req_all,
        LC_REQ_SELF_PLATFORM | LC_REQ_RESP_SIGNED,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_EVAL_LINEAGE,
        eval_allow.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_eval_verdict(&eval_allow) != LC_VERDICT_ALLOW
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu31ctl: LC_IOC_EVAL_LINEAGE ALLOW failed\n");
        return 2;
    }

    // 3. Verify LC_IOC_EVAL_LINEAGE denies mismatched lineage with EPERM (1).
    let mut eval_deny = encode_eval_lineage_wire(
        TEST_SELF_PID,
        TEST_NON_LAUNCHD_PPID,
        TEST_RESPONSIBLE_PID,
        req_all,
        LC_REQ_SELF_PLATFORM,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_EVAL_LINEAGE,
        eval_deny.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu31ctl: LC_IOC_EVAL_LINEAGE mismatch did not fail with EPERM\n",
        );
        return 3;
    }

    // 4. Install GUARD_TYPE_VIRT_MEMORY VMA guard at 0x1000_0000 (4096B).
    let mut vma_install = encode_vma_guard_wire(
        VMA_GUARD_OP_INSTALL,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        TEST_VMA_GUARD_TOKEN,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_install.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu31ctl: LC_IOC_VMA_GUARD install failed\n");
        return 4;
    }

    // 5. Verify unguarded VMA_GUARD_OP_MUNMAP_ATTEMPT (guard_token = 0) is rejected with EPERM (1).
    let mut vma_munmap = encode_vma_guard_wire(
        VMA_GUARD_OP_MUNMAP_ATTEMPT,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_munmap.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EPERM)
    {
        let mut cleanup = encode_vma_guard_wire(
            VMA_GUARD_OP_UNINSTALL,
            TEST_VMA_BASE_VA,
            TEST_VMA_LENGTH,
            TEST_VMA_GUARD_TOKEN,
        );
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            LC_IOC_VMA_GUARD,
            cleanup.as_mut_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu31ctl: unguarded VMA_GUARD_OP_MUNMAP_ATTEMPT did not fail with EPERM\n",
        );
        return 5;
    }

    // 6. Uninstall VMA guard with the real token and close /dev/launchcons fd.
    let mut vma_uninstall = encode_vma_guard_wire(
        VMA_GUARD_OP_UNINSTALL,
        TEST_VMA_BASE_VA,
        TEST_VMA_LENGTH,
        TEST_VMA_GUARD_TOKEN,
    );
    let uninst_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        LC_IOC_VMA_GUARD,
        vma_uninstall.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if uninst_res.is_err() || close_res.is_err() {
        write_all(2, b"rxnu31ctl: VMA guard uninstall or close failed\n");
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
        write_all(2, b"rxnu31ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 7;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu31ctl: Commpage v14 version/active_cpus mismatch\n");
        return 8;
    }

    // 8. Query sysctl [1, 241] (kern.launch_constraints_v31_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_LAUNCH_CONSTRAINTS_V31_SUMMARY_OID];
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
            b"rxnu31ctl: sysctl kern.launch_constraints_v31_summary [1, 241] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"vma_guards=").is_none()
        || parse_kv_u64(summary, b"lc_allows=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"lc_denials=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"vma_violations=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"rxnu31ctl: unexpected launch_constraints_v31_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu31ctl: release=v31.0.0 milestones=160 launch_constraints=OK vma_guard=EPERM smp_cpus=4 ",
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
