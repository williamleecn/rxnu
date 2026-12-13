#![no_std]
#![no_main]

//! `/usr/bin/darkwakectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin IOKit `IOPMrootDomain` `DarkWake` / `PowerNap` Thermal-Budgeted Power State Machine,
//! `SleepWakeUUID` Driver Ack Barrier & `WakeReason` Attribution Ledger (`/dev/darkwake`)
//! Verification Utility (Stage M178, `v34.3.0`):
//! 1. Opens `/dev/darkwake` (`O_RDWR = 2`).
//! 2. Registers a sleep-ack barrier driver (`DWAKE_IOC_DRIVER_ACK = 0xC020_4402`, `op = 1`,
//!    `timeout_ms = 2000`), verifying `driver_id >= 1`.
//! 3. Enters `PM_PHASE_SLEEP_PREP` (`2`) via `DWAKE_IOC_TRANSITION` (`0xC030_4401`, `op = 1`),
//!    verifying `out_pending_acks == 1`, verifies premature `PM_PHASE_SYSTEM_SLEEP` (`3`) returns
//!    `Err(ERRNO_EBUSY)` (`16`), acknowledges `SLEEP_PREP` (`DWAKE_IOC_DRIVER_ACK`, `op = 2`,
//!    `out_remaining_acks == 0`), and transitions cleanly to `PM_PHASE_SYSTEM_SLEEP` (`3`).
//! 4. Enters `PM_PHASE_DARK_WAKE` (`4`) at `THERMAL_LEVEL_NOMINAL` (`0`, `wake_reason = 2`),
//!    verifying `out_effective_phase == 4`, then requests `PM_PHASE_DARK_WAKE` (`4`) at
//!    `THERMAL_LEVEL_SERIOUS` (`2`), verifying auto-abort to `PM_PHASE_SYSTEM_SLEEP` (`3`,
//!    `out_effective_phase == 3`, `out_thermal_aborts` incremented), and restores
//!    `PM_PHASE_FULL_WAKE` (`1`).
//! 5. Queries `sysctl [1, 259]` (`kern.iokit_darkwake_summary`), closes `fd`, prints:
//!    `darkwakectl: sleep_ack_barrier=OK thermal_abort=OK <summary> status=OK\n`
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
const ERRNO_EBUSY: u64 = 16;

const CTL_KERN: i32 = 1;
const KERN_IOKIT_DARKWAKE_SUMMARY_OID: i32 = 259;

const DEV_DARKWAKE_CSTR: &[u8] = b"/dev/darkwake\0";

const DWAKE_IOC_TRANSITION: u64 = 0xC030_4401;
const DWAKE_IOC_DRIVER_ACK: u64 = 0xC020_4402;

const DWAKE_TRANSITION_WIRE_LEN: usize = 48;
const DWAKE_DRIVER_ACK_WIRE_LEN: usize = 32;

const DWAKE_OP_TRANSITION: u32 = 1;

const DWAKE_ACK_OP_REGISTER: u32 = 1;
const DWAKE_ACK_OP_ACK_PREP: u32 = 2;

const PM_PHASE_FULL_WAKE: u32 = 1;
const PM_PHASE_SLEEP_PREP: u32 = 2;
const PM_PHASE_SYSTEM_SLEEP: u32 = 3;
const PM_PHASE_DARK_WAKE: u32 = 4;

const WAKE_REASON_NONE: u32 = 0;
const WAKE_REASON_MAGIC_PACKET_WOM: u32 = 2;

const THERMAL_LEVEL_NOMINAL: u32 = 0;
const THERMAL_LEVEL_SERIOUS: u32 = 2;

const TEST_DRIVER_TIMEOUT_MS: u32 = 2_000;

fn encode_driver_ack_wire(
    op: u32,
    driver_id: u32,
    ack_cookie: u64,
    elapsed_ms: u32,
    timeout_ms: u32,
) -> [u8; DWAKE_DRIVER_ACK_WIRE_LEN] {
    let mut out = [0u8; DWAKE_DRIVER_ACK_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&driver_id.to_le_bytes());
    out[8..16].copy_from_slice(&ack_cookie.to_le_bytes());
    out[16..20].copy_from_slice(&elapsed_ms.to_le_bytes());
    out[20..24].copy_from_slice(&timeout_ms.to_le_bytes());
    out
}

fn decode_driver_ack_id(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]])
}

fn decode_driver_ack_cookie(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
    ])
}

fn decode_driver_out_remaining_acks(raw: &[u8; DWAKE_DRIVER_ACK_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn encode_transition_wire(
    op: u32,
    target_phase: u32,
    wake_reason: u32,
    thermal_level: u32,
) -> [u8; DWAKE_TRANSITION_WIRE_LEN] {
    let mut out = [0u8; DWAKE_TRANSITION_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&target_phase.to_le_bytes());
    out[8..12].copy_from_slice(&wake_reason.to_le_bytes());
    out[12..16].copy_from_slice(&thermal_level.to_le_bytes());
    out
}

fn decode_trans_out_effective_phase(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_trans_out_thermal_aborts(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn decode_trans_out_pending_acks(raw: &[u8; DWAKE_TRANSITION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[44], raw[45], raw[46], raw[47]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call darkwakectl_entry",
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
pub unsafe extern "C" fn darkwakectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/darkwake (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_DARKWAKE_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"darkwakectl: open /dev/darkwake failed\n");
            return 1;
        }
    };

    // 2. Register driver (op = 1, timeout_ms = 2000, driver_id >= 1).
    let mut reg_drv = encode_driver_ack_wire(
        DWAKE_ACK_OP_REGISTER,
        0,
        0,
        0,
        TEST_DRIVER_TIMEOUT_MS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_DRIVER_ACK,
        reg_drv.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: DWAKE_IOC_DRIVER_ACK register failed\n");
        return 2;
    }
    let driver_id = decode_driver_ack_id(&reg_drv);
    let ack_cookie = decode_driver_ack_cookie(&reg_drv);
    if driver_id < 1 {
        close_fd(fd);
        write_all(2, b"darkwakectl: invalid registered driver_id\n");
        return 3;
    }

    // 3. Enter PM_PHASE_SLEEP_PREP = 2 (out_pending_acks == 1).
    let mut prep_wire = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_SLEEP_PREP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        prep_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_trans_out_effective_phase(&prep_wire) != PM_PHASE_SLEEP_PREP
        || decode_trans_out_pending_acks(&prep_wire) != 1
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: PM_PHASE_SLEEP_PREP pending_acks check failed\n");
        return 4;
    }

    // Verify premature PM_PHASE_SYSTEM_SLEEP = 3 returns Err(ERRNO_EBUSY) (16).
    let mut premature_sleep = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_SYSTEM_SLEEP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        premature_sleep.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EBUSY)
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: premature SYSTEM_SLEEP did not return EBUSY (16)\n");
        return 5;
    }

    // Send driver ack (DWAKE_IOC_DRIVER_ACK op = 2, out_remaining_acks == 0).
    let mut ack_wire = encode_driver_ack_wire(
        DWAKE_ACK_OP_ACK_PREP,
        driver_id,
        ack_cookie,
        10,
        TEST_DRIVER_TIMEOUT_MS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_DRIVER_ACK,
        ack_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_driver_out_remaining_acks(&ack_wire) != 0
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: driver ack_prep failed\n");
        return 6;
    }

    // Transition to PM_PHASE_SYSTEM_SLEEP = 3 (out_effective_phase == 3).
    let mut sleep_wire = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_SYSTEM_SLEEP,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        sleep_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_trans_out_effective_phase(&sleep_wire) != PM_PHASE_SYSTEM_SLEEP
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: transition to PM_PHASE_SYSTEM_SLEEP failed\n");
        return 7;
    }

    // 4. Enter PM_PHASE_DARK_WAKE = 4 at THERMAL_LEVEL_NOMINAL = 0 (wake_reason = 2 -> phase 4).
    let mut dw_nominal = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_DARK_WAKE,
        WAKE_REASON_MAGIC_PACKET_WOM,
        THERMAL_LEVEL_NOMINAL,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        dw_nominal.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_trans_out_effective_phase(&dw_nominal) != PM_PHASE_DARK_WAKE
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: nominal PM_PHASE_DARK_WAKE entry failed\n");
        return 8;
    }
    let aborts_before = decode_trans_out_thermal_aborts(&dw_nominal);

    // Test PM_PHASE_DARK_WAKE = 4 at THERMAL_LEVEL_SERIOUS = 2 -> auto-abort to SYSTEM_SLEEP = 3.
    let mut dw_serious = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_DARK_WAKE,
        WAKE_REASON_MAGIC_PACKET_WOM,
        THERMAL_LEVEL_SERIOUS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        dw_serious.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_trans_out_effective_phase(&dw_serious) != PM_PHASE_SYSTEM_SLEEP
        || decode_trans_out_thermal_aborts(&dw_serious) != aborts_before.saturating_add(1)
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: THERMAL_LEVEL_SERIOUS auto-abort check failed\n");
        return 9;
    }

    // Restore PM_PHASE_FULL_WAKE = 1.
    let mut full_wake = encode_transition_wire(
        DWAKE_OP_TRANSITION,
        PM_PHASE_FULL_WAKE,
        WAKE_REASON_NONE,
        THERMAL_LEVEL_NOMINAL,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DWAKE_IOC_TRANSITION,
        full_wake.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_trans_out_effective_phase(&full_wake) != PM_PHASE_FULL_WAKE
    {
        close_fd(fd);
        write_all(2, b"darkwakectl: restore PM_PHASE_FULL_WAKE failed\n");
        return 10;
    }

    // 5. Query sysctl [1, 259] (kern.iokit_darkwake_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_IOKIT_DARKWAKE_SUMMARY_OID];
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
            b"darkwakectl: sysctl kern.iokit_darkwake_summary [1, 259] failed\n",
        );
        return 11;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"darkwakectl: close /dev/darkwake failed\n");
        return 12;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(2, b"darkwakectl: empty iokit_darkwake_summary telemetry\n");
        return 13;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"darkwakectl: sleep_ack_barrier=OK thermal_abort=OK ",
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
