#![no_std]
#![no_main]

//! `/usr/bin/vmledgerctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin Mach `TASK_VM_INFO_REV5` `phys_footprint` Physical Memory Ledger & `Jetsam`
//! `kern_memorystatus` Watermark Freeze-to-Compressor Arbiter (`/dev/vmledger`) Verification
//! Utility (Stage M173, `v33.3.0`):
//! 1. Opens `/dev/vmledger` (`O_RDWR = 2`), resolves `pid = getpid()` (fallback `200`).
//! 2. Configures background `target_pid = pid + 50` at `jetsam_band = 4`
//!    (`VMLEDGER_IOC_UPDATE_QUERY = 0xC030_4C01`, `op = 1`), credits `65536` bytes
//!    `INTERNAL_DIRTY` (`op = 2`, `tag = 1`) and `32768` bytes `PURGEABLE_VOLATILE` (`op = 2`,
//!    `tag = 4`), verifying `out_phys_footprint == 65536` and `out_purgeable_volatile == 32768`.
//! 3. Configures foreground `target_pid = pid` with `jetsam_band = 4, rbs_fg = 1` (`op = 1`),
//!    verifies `out_effective_band == 18`, and credits `65536` bytes `INTERNAL_DIRTY` (`op = 2`).
//! 4. Executes `VMLEDGER_IOC_WATERMARK_SWEEP` (`0xC020_4C02`, `target_reclaim = 49152`,
//!    `max_band = 4`, `action_mode = 2` `FREEZE_COMPRESS`), verifying `out_reclaimed == 65536`
//!    (`32768` volatile purged + `32768` frozen-to-compressor) while foreground `pid` (`op = 3`)
//!    retains `out_phys_footprint == 65536` untouched.
//! 5. Queries `sysctl [1, 254]` (`kern.vm_footprint_jetsam_summary`), closes `fd`, prints:
//!    `vmledgerctl: phys_footprint=OK jetsam_freeze=OK <summary> status=OK\n`
//!    and exits `0`.

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmledgerctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn vmledgerctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/vmledger (O_RDWR = 2) and resolve pid = getpid() (fallback 200).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_VMLEDGER_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"vmledgerctl: open /dev/vmledger failed\n");
            return 1;
        }
    };

    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(p) if p > 0 => p as u32,
        _ => FALLBACK_TARGET_PID,
    };
    let bg_pid = pid.saturating_add(BG_PID_OFFSET);

    // 2. Configure background target_pid = pid + 50 at jetsam_band = 4 (op = 1).
    let mut cfg_bg = encode_update_query_wire(
        VMLEDGER_OP_CONFIGURE_PROC,
        bg_pid,
        0,
        0,
        JETSAM_BAND_BACKGROUND,
        0,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        cfg_bg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_effective_band(&cfg_bg) != u32::from(JETSAM_BAND_BACKGROUND)
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: configure background pid+50 failed\n");
        return 2;
    }

    // 3. Credit 65536B INTERNAL_DIRTY (tag = 1) and 32768B PURGEABLE_VOLATILE (tag = 4) on bg_pid.
    let mut cred_bg_dirty = encode_update_query_wire(
        VMLEDGER_OP_ACCOUNT_DELTA,
        bg_pid,
        VMLEDGER_TAG_INTERNAL_DIRTY,
        0,
        0,
        0,
        TEST_DIRTY_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        cred_bg_dirty.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_phys_footprint(&cred_bg_dirty) != TEST_DIRTY_BYTES
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: credit bg INTERNAL_DIRTY failed\n");
        return 3;
    }

    let mut cred_bg_vol = encode_update_query_wire(
        VMLEDGER_OP_ACCOUNT_DELTA,
        bg_pid,
        VMLEDGER_TAG_PURGEABLE_VOLATILE,
        0,
        0,
        0,
        TEST_VOLATILE_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        cred_bg_vol.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_phys_footprint(&cred_bg_vol) != TEST_DIRTY_BYTES
        || decode_out_purgeable_volatile(&cred_bg_vol) != TEST_VOLATILE_BYTES
    {
        close_fd(fd);
        write_all(
            2,
            b"vmledgerctl: PURGEABLE_VOLATILE phys_footprint exclusion check failed\n",
        );
        return 4;
    }

    // 4. Configure foreground target_pid = pid with jetsam_band = 4, rbs_fg = 1 -> band 18, credit 65536B.
    let mut cfg_fg = encode_update_query_wire(
        VMLEDGER_OP_CONFIGURE_PROC,
        pid,
        0,
        0,
        JETSAM_BAND_BACKGROUND,
        1,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        cfg_fg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_effective_band(&cfg_fg) != JETSAM_BAND_FOREGROUND
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: configure foreground pid band=18 failed\n");
        return 5;
    }

    let mut cred_fg_dirty = encode_update_query_wire(
        VMLEDGER_OP_ACCOUNT_DELTA,
        pid,
        VMLEDGER_TAG_INTERNAL_DIRTY,
        0,
        0,
        0,
        TEST_DIRTY_BYTES,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        cred_fg_dirty.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_phys_footprint(&cred_fg_dirty) != TEST_DIRTY_BYTES
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: credit fg INTERNAL_DIRTY failed\n");
        return 6;
    }

    // 5. Watermark sweep (target_reclaim = 49152, max_band = 4, action_mode = 2 FREEZE_COMPRESS).
    let mut sweep = encode_watermark_sweep_wire(
        TEST_TARGET_RECLAIM_BYTES,
        u32::from(JETSAM_BAND_BACKGROUND),
        MEMSTAT_SWEEP_FREEZE_COMPRESS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_WATERMARK_SWEEP,
        sweep.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_sweep_out_reclaimed(&sweep) != EXPECTED_RECLAIMED_BYTES
        || decode_sweep_out_frozen(&sweep) < 1
        || decode_sweep_out_purged(&sweep) < 1
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: VMLEDGER_IOC_WATERMARK_SWEEP check failed\n");
        return 7;
    }

    // 6. Verify foreground pid (band 18) still has out_phys_footprint == 65536 untouched.
    let mut query_fg = encode_update_query_wire(VMLEDGER_OP_QUERY, pid, 0, 0, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMLEDGER_IOC_UPDATE_QUERY,
        query_fg.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_phys_footprint(&query_fg) != TEST_DIRTY_BYTES
        || decode_out_effective_band(&query_fg) != JETSAM_BAND_FOREGROUND
    {
        close_fd(fd);
        write_all(2, b"vmledgerctl: foreground pid footprint altered by sweep\n");
        return 8;
    }

    // 7. Query sysctl [1, 254] (kern.vm_footprint_jetsam_summary), close fd, print status line.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID];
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
            b"vmledgerctl: sysctl kern.vm_footprint_jetsam_summary [1, 254] failed\n",
        );
        return 9;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"vmledgerctl: close /dev/vmledger failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_all(
            2,
            b"vmledgerctl: empty vm_footprint_jetsam_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"vmledgerctl: phys_footprint=OK jetsam_freeze=OK ",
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
