#![no_std]
#![no_main]

//! `/usr/bin/kperfctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Stage M148 (`v28.3.0`) `kperf` / `kpc` Hardware PMU & `x86_DEBUG_STATE64` Verification Utility:
//! 1. Opens `/dev/kperf` (`O_RDWR = 2`) and enables `KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK`
//!    (`period_ns = 10_000`) via `KPERF_IOC_CONFIG_PMU`, verifying `TASK_POWER_INFO_V2` cycle sampling.
//! 2. Verifies Ring 3 watchpoint `dr0 = 0x0000_0001_0000_1000` (`dr7 = 0x2001`) succeeds via
//!    `KPERF_IOC_SANITIZE_DEBUG64` with `DR7_GD_BIT` (`1 << 13`) stripped (`dr7 == 0x0001`).
//! 3. Verifies higher-half kernel watchpoint `dr0 = 0xFFFF_8000_0010_0000` is strictly rejected
//!    with `EINVAL` (`22`) and increments `kernel_dr_rejects`.
//! 4. Disables `class_mask = 0`, closes `fd`, queries `sysctl [1, 229]`
//!    (`kern.kperf_x86_state_summary`), prints:
//!    `kperfctl: kpc_pmu=OK dr_guard=EINVAL <summary> status=OK\n`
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
const ERRNO_EINVAL: u64 = 22;

const KPC_CLASS_FIXED_MASK: u32 = 1 << 0;
const KPC_CLASS_CONFIGURABLE_MASK: u32 = 1 << 1;
const KPERF_TEST_PERIOD_NS: u32 = 10_000;
const EXPECTED_MIN_FIXED_CYCLES: u64 = 250_000;

const DR7_GD_BIT: u64 = 1 << 13;
const RING3_WATCHPOINT_DR0: u64 = 0x0000_0001_0000_1000;
const RING3_WATCHPOINT_DR7: u64 = 0x2001;
const EXPECTED_SANITIZED_DR7: u64 = 0x0001;
const KERNEL_WATCHPOINT_DR0: u64 = 0xFFFF_8000_0010_0000;

const KPERF_IOC_CONFIG_PMU: u64 = 0xC010_4B01;
const KPERF_IOC_SANITIZE_DEBUG64: u64 = 0xC030_4B02;

const KPERF_PMU_CFG_WIRE_LEN: usize = 16;
const X86_DEBUG_STATE64_WIRE_LEN: usize = 48;

const CTL_KERN: i32 = 1;
const KERN_KPERF_X86_STATE_SUMMARY_OID: i32 = 229;

const DEV_KPERF_CSTR: &[u8] = b"/dev/kperf\0";

fn encode_pmu_cfg_wire(class_mask: u32, period_ns: u32) -> [u8; KPERF_PMU_CFG_WIRE_LEN] {
    let mut out = [0u8; KPERF_PMU_CFG_WIRE_LEN];
    out[0..4].copy_from_slice(&class_mask.to_le_bytes());
    out[4..8].copy_from_slice(&period_ns.to_le_bytes());
    out
}

fn decode_pmu_fixed_cycles(raw: &[u8; KPERF_PMU_CFG_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ])
}

fn encode_debug64_wire(dr0: u64, dr7: u64) -> [u8; X86_DEBUG_STATE64_WIRE_LEN] {
    let mut out = [0u8; X86_DEBUG_STATE64_WIRE_LEN];
    out[0..8].copy_from_slice(&dr0.to_le_bytes());
    out[40..48].copy_from_slice(&dr7.to_le_bytes());
    out
}

fn decode_debug64_dr0_dr7(raw: &[u8; X86_DEBUG_STATE64_WIRE_LEN]) -> (u64, u64) {
    let dr0 = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let dr7 = u64::from_le_bytes([
        raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
    ]);
    (dr0, dr7)
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call kperfctl_entry",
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

fn disable_and_close(fd: u64) {
    let mut off_wire = encode_pmu_cfg_wire(0, 0);
    let _ = unsafe {
        bsd_syscall6(
            SYS_IOCTL,
            fd,
            KPERF_IOC_CONFIG_PMU,
            off_wire.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
    };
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
pub unsafe extern "C" fn kperfctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/kperf (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_KPERF_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"kperfctl: open /dev/kperf failed\n");
            return 1;
        }
    };

    // 2. Enable KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK (period_ns = 10_000).
    let mut pmu_on_wire = encode_pmu_cfg_wire(
        KPC_CLASS_FIXED_MASK | KPC_CLASS_CONFIGURABLE_MASK,
        KPERF_TEST_PERIOD_NS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KPERF_IOC_CONFIG_PMU,
        pmu_on_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_pmu_fixed_cycles(&pmu_on_wire) < EXPECTED_MIN_FIXED_CYCLES
    {
        disable_and_close(fd);
        write_all(2, b"kperfctl: KPERF_IOC_CONFIG_PMU enable failed\n");
        return 2;
    }

    // 3. Verify Ring 3 watchpoint dr0 = 0x0000_0001_0000_1000 (dr7 = 0x2001) strips DR7_GD_BIT.
    let mut ring3_dr_wire = encode_debug64_wire(RING3_WATCHPOINT_DR0, RING3_WATCHPOINT_DR7);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KPERF_IOC_SANITIZE_DEBUG64,
        ring3_dr_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        disable_and_close(fd);
        write_all(2, b"kperfctl: Ring 3 KPERF_IOC_SANITIZE_DEBUG64 failed\n");
        return 3;
    }
    let (san_dr0, san_dr7) = decode_debug64_dr0_dr7(&ring3_dr_wire);
    if san_dr0 != RING3_WATCHPOINT_DR0
        || (san_dr7 & DR7_GD_BIT) != 0
        || san_dr7 != EXPECTED_SANITIZED_DR7
    {
        disable_and_close(fd);
        write_all(2, b"kperfctl: DR7_GD_BIT strip verification failed\n");
        return 4;
    }

    // 4. Verify kernel watchpoint dr0 = 0xFFFF_8000_0010_0000 is rejected with EINVAL (22).
    let mut kern_dr_wire = encode_debug64_wire(KERNEL_WATCHPOINT_DR0, EXPECTED_SANITIZED_DR7);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KPERF_IOC_SANITIZE_DEBUG64,
        kern_dr_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EINVAL)
    {
        disable_and_close(fd);
        write_all(2, b"kperfctl: kernel watchpoint was not rejected with EINVAL\n");
        return 5;
    }

    // 5. Disable class_mask = 0 and close fd.
    let mut pmu_off_wire = encode_pmu_cfg_wire(0, 0);
    let off_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KPERF_IOC_CONFIG_PMU,
        pmu_off_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if off_res.is_err() || close_res.is_err() {
        write_all(2, b"kperfctl: KPERF_IOC_CONFIG_PMU disable or close failed\n");
        return 6;
    }

    // 6. Query sysctl [1, 229] (kern.kperf_x86_state_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_KPERF_X86_STATE_SUMMARY_OID];
    let mut sum_buf = [0u8; 256];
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
            b"kperfctl: sysctl kern.kperf_x86_state_summary [1, 229] failed\n",
        );
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"pmu_samples=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"state_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"kernel_dr_rejects=").unwrap_or(0) < 1
    {
        write_all(2, b"kperfctl: unexpected kperf_x86_state_summary telemetry\n");
        return 8;
    }

    let mut out_line = [0u8; 384];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"kperfctl: kpc_pmu=OK dr_guard=EINVAL ",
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
