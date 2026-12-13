#![no_std]
#![no_main]

//! `/usr/bin/pmsetsmcctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `IOPMrootDomain` Power Assertions, 4-Tier Thermal Pressure Engine & `AppleSMC` (`/dev/smc0`)
//! Verification Utility (Stage M143, `v27.3.0`):
//! 1. Opens `/dev/smc0` (`O_RDWR = 2`) and reads `SMC_KEY_TC0P` (`0x5443_3050`, `sp78` `42.5C`)
//!    and `SMC_KEY_F0AC` (`0x4630_4163`, `fpe2` `2150 RPM`) via `SMC_IOC_READ_KEY`.
//! 2. Creates and releases a `PreventUserIdleSystemSleep` (`IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP`)
//!    power assertion via `SMC_IOC_IOPM_ASSERT`.
//! 3. Transitions system thermal pressure to `THERMAL_LEVEL_FAIR` (`1`) and back to
//!    `THERMAL_LEVEL_NOMINAL` (`0`) via `SMC_IOC_THERMAL_LEVEL`, then closes `fd`.
//! 4. Queries `sysctl [1, 224]` (`kern.iopm_smc_summary`), prints:
//!    `pmsetsmcctl: smc_tc0p=OK iopm_assert=OK thermal=OK <summary> status=OK\n`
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
const KERN_IOPM_SMC_SUMMARY_OID: i32 = 224;

const DEV_SMC0_CSTR: &[u8] = b"/dev/smc0\0";

const IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP: u32 = 1 << 0;
const IOPM_ASSERT_OP_CREATE: u32 = 1;
const IOPM_ASSERT_OP_RELEASE: u32 = 2;

const THERMAL_LEVEL_NOMINAL: u32 = 0;
const THERMAL_LEVEL_FAIR: u32 = 1;
const IOPM_THERMAL_OP_GET: u32 = 0;
const IOPM_THERMAL_OP_SET: u32 = 1;

const SMC_KEY_TC0P: u32 = 0x5443_3050;
const SMC_KEY_F0AC: u32 = 0x4630_4163;
const SMC_TYPE_SP78: u32 = 0x7370_3738;
const SMC_TYPE_FPE2: u32 = 0x6670_6532;
const SMC_TC0P_EXPECTED_SP78: u16 = 0x2A80;
const SMC_FAN_MIN_RPM: u16 = 800;
const SMC_FAN_MAX_RPM: u16 = 6500;

const SMC_IOC_READ_KEY: u64 = 0xC028_4D01;
const SMC_IOC_IOPM_ASSERT: u64 = 0xC010_4D02;
const SMC_IOC_THERMAL_LEVEL: u64 = 0xC008_4D03;

const SMC_KEY_READ_WIRE_LEN: usize = 40;
const IOPM_ASSERTION_WIRE_LEN: usize = 16;
const IOPM_THERMAL_WIRE_LEN: usize = 8;

fn encode_smc_read_wire(key_fourcc: u32) -> [u8; SMC_KEY_READ_WIRE_LEN] {
    let mut out = [0u8; SMC_KEY_READ_WIRE_LEN];
    out[0..4].copy_from_slice(&key_fourcc.to_le_bytes());
    out
}

fn decode_smc_read_meta(raw: &[u8; SMC_KEY_READ_WIRE_LEN]) -> (u32, u32, u32) {
    let dtype = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    let dlen = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let status = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (dtype, dlen, status)
}

fn encode_iopm_assert_wire(op: u32, assertion_mask: u32, assertion_id: u32) -> [u8; IOPM_ASSERTION_WIRE_LEN] {
    let mut out = [0u8; IOPM_ASSERTION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&assertion_mask.to_le_bytes());
    out[8..12].copy_from_slice(&assertion_id.to_le_bytes());
    out
}

fn decode_iopm_assert_out(raw: &[u8; IOPM_ASSERTION_WIRE_LEN]) -> (u32, u32) {
    let assertion_id = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
    let sleep_blocked = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    (assertion_id, sleep_blocked)
}

fn encode_thermal_wire(set_or_get: u32, level: u32) -> [u8; IOPM_THERMAL_WIRE_LEN] {
    let mut out = [0u8; IOPM_THERMAL_WIRE_LEN];
    out[0..4].copy_from_slice(&set_or_get.to_le_bytes());
    out[4..8].copy_from_slice(&level.to_le_bytes());
    out
}

fn decode_thermal_level(raw: &[u8; IOPM_THERMAL_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call pmsetsmcctl_entry",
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
pub unsafe extern "C" fn pmsetsmcctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/smc0 (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_SMC0_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"pmsetsmcctl: open /dev/smc0 failed\n");
            return 1;
        }
    };

    // 2. Read SMC_KEY_TC0P (0x5443_3050) via SMC_IOC_READ_KEY.
    let mut tc0p_wire = encode_smc_read_wire(SMC_KEY_TC0P);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_READ_KEY,
        tc0p_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_READ_KEY TC0P failed\n");
        return 2;
    }
    let (tc0p_type, tc0p_len, tc0p_status) = decode_smc_read_meta(&tc0p_wire);
    let tc0p_sp78 = u16::from_be_bytes([tc0p_wire[16], tc0p_wire[17]]);
    if tc0p_status != 0 || tc0p_type != SMC_TYPE_SP78 || tc0p_len != 2 || tc0p_sp78 != SMC_TC0P_EXPECTED_SP78 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: unexpected TC0P sp78 payload\n");
        return 3;
    }

    // 3. Read SMC_KEY_F0AC (0x4630_4163) via SMC_IOC_READ_KEY.
    let mut f0ac_wire = encode_smc_read_wire(SMC_KEY_F0AC);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_READ_KEY,
        f0ac_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_READ_KEY F0Ac failed\n");
        return 4;
    }
    let (f0ac_type, f0ac_len, f0ac_status) = decode_smc_read_meta(&f0ac_wire);
    let fan_rpm = u16::from_be_bytes([f0ac_wire[16], f0ac_wire[17]]) >> 2;
    if f0ac_status != 0
        || f0ac_type != SMC_TYPE_FPE2
        || f0ac_len != 2
        || !(SMC_FAN_MIN_RPM..=SMC_FAN_MAX_RPM).contains(&fan_rpm)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: unexpected F0Ac fpe2 RPM payload\n");
        return 5;
    }

    // 4. Create & release PreventUserIdleSystemSleep power assertion via SMC_IOC_IOPM_ASSERT.
    let mut create_assert = encode_iopm_assert_wire(
        IOPM_ASSERT_OP_CREATE,
        IOPM_ASSERT_PREVENT_IDLE_SYSTEM_SLEEP,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_IOPM_ASSERT,
        create_assert.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_IOPM_ASSERT create failed\n");
        return 6;
    }
    let (assertion_id, sleep_blocked_on_create) = decode_iopm_assert_out(&create_assert);
    if assertion_id == 0 || sleep_blocked_on_create != 1 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: assertion did not block idle sleep\n");
        return 7;
    }

    let mut release_assert = encode_iopm_assert_wire(IOPM_ASSERT_OP_RELEASE, 0, assertion_id);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_IOPM_ASSERT,
        release_assert.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_IOPM_ASSERT release failed\n");
        return 8;
    }

    // 5. Transition thermal pressure to FAIR (1) and back to NOMINAL (0) via SMC_IOC_THERMAL_LEVEL.
    let mut set_fair = encode_thermal_wire(IOPM_THERMAL_OP_SET, THERMAL_LEVEL_FAIR);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_THERMAL_LEVEL,
        set_fair.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_thermal_level(&set_fair) != THERMAL_LEVEL_FAIR
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_THERMAL_LEVEL set FAIR failed\n");
        return 9;
    }

    let mut set_nominal = encode_thermal_wire(IOPM_THERMAL_OP_SET, THERMAL_LEVEL_NOMINAL);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_THERMAL_LEVEL,
        set_nominal.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_THERMAL_LEVEL set NOMINAL failed\n");
        return 10;
    }

    let mut get_nominal = encode_thermal_wire(IOPM_THERMAL_OP_GET, 99);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        SMC_IOC_THERMAL_LEVEL,
        get_nominal.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_thermal_level(&get_nominal) != THERMAL_LEVEL_NOMINAL
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"pmsetsmcctl: SMC_IOC_THERMAL_LEVEL get NOMINAL failed\n");
        return 11;
    }

    // 6. Close /dev/smc0 fd.
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"pmsetsmcctl: close /dev/smc0 failed\n");
        return 12;
    }

    // 7. Query sysctl [1, 224] (kern.iopm_smc_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_IOPM_SMC_SUMMARY_OID];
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
        write_all(2, b"pmsetsmcctl: sysctl kern.iopm_smc_summary [1, 224] failed\n");
        return 13;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"smc_reads=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"asserts_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"thermal_changes=").unwrap_or(0) < 2
    {
        write_all(2, b"pmsetsmcctl: unexpected iopm_smc_summary telemetry\n");
        return 14;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"pmsetsmcctl: smc_tc0p=OK iopm_assert=OK thermal=OK ",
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
