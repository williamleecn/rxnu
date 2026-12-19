#![no_std]
#![no_main]

//! `/usr/bin/rxnu100ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! 100-Milestone Centennial Full-System Verification Utility (`v19.0.0` GA, Stage M100):
//! 1. Spawns a real Ring-3 multi-core hardware thread via `#360 bsdthread_create` executing
//!    `centennial_worker_trampoline` on a 16-byte aligned 16 KiB user stack, verifies lock-free
//!    cross-core `AtomicU64` handshake (`0x42 -> 0x142`), and exits the worker cleanly via
//!    `#361 bsdthread_terminate`.
//! 2. Creates `/tmp/m100_newroot` & `/tmp/m100_oldroot` (`#136 mkdir`), invokes
//!    `#537 pivot_root("/tmp/m100_newroot", "/tmp/m100_oldroot")` verifying `0`, and rolls back
//!    `#537 pivot_root("/", "/tmp/m100_newroot")` verifying `0`.
//! 3. Audits Centennial full-system health via `sysctl` (`#202`):
//!    - `hw.activecpu` (`[6, 25]` == `4`)
//!    - `kern.virtio_crypto_summary` (`[1, 175]`)
//!    - `kern.hw_watchdog_summary` (`[1, 180]`)
//!    - `kern.rxnu_centennial_summary` (`[1, 181]`)
//! 4. Prints `rxnu100ctl: centennial=M100 bsdthread_tid=0x<hex> worker_ack=0x142 pivot_root=OK smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU64, Ordering};
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn rxnu100ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    WORKER_ACK.store(0, Ordering::Release);

    let worker_fn_va: u64;
    let stack_base_va: u64;
    asm!(
        "lea {fn_out}, [rip + centennial_worker_trampoline]",
        "lea {stk_out}, [rip + CENTENNIAL_WORKER_STACK]",
        fn_out = out(reg) worker_fn_va,
        stk_out = out(reg) stack_base_va,
        options(nomem, nostack, preserves_flags),
    );
    let stack_top_va = (stack_base_va + (WORKER_STACK_BYTES as u64)) & !0xFu64;

    // 1. Spawn real Ring-3 hardware thread via `#360 bsdthread_create` -> exits via `#361 bsdthread_terminate`
    let Ok((worker_tid, _)) = bsd_syscall6(
        SYS_BSDTHREAD_CREATE,
        worker_fn_va,
        TEST_THREAD_ARG,
        stack_top_va,
        0,
        0,
        0,
    ) else {
        write_all(2, b"rxnu100ctl: #360 bsdthread_create failed\n");
        return 1;
    };

    if worker_tid == 0 {
        write_all(2, b"rxnu100ctl: invalid zero tid returned by bsdthread_create\n");
        return 2;
    }

    let mut tries = 0usize;
    while WORKER_ACK.load(Ordering::Acquire) != EXPECTED_WORKER_ACK {
        for _ in 0..2000 {
            core::hint::spin_loop();
        }
        if tries >= 200 {
            write_all(2, b"rxnu100ctl: timed out waiting for Ring-3 worker thread ack\n");
            return 3;
        }
        short_yield_5ms();
        tries += 1;
    }

    // 2. Exercise `#136 mkdir` + `#537 pivot_root` forward isolation & `"/"` rollback
    match bsd_syscall6(SYS_MKDIR, NEWROOT_CS.as_ptr() as u64, 0o755, 0, 0, 0, 0) {
        Ok(_) | Err(EEXIST) => {}
        Err(_) => {
            write_all(2, b"rxnu100ctl: mkdir /tmp/m100_newroot failed\n");
            return 5;
        }
    }
    match bsd_syscall6(SYS_MKDIR, OLDROOT_CS.as_ptr() as u64, 0o755, 0, 0, 0, 0) {
        Ok(_) | Err(EEXIST) => {}
        Err(_) => {
            write_all(2, b"rxnu100ctl: mkdir /tmp/m100_oldroot failed\n");
            return 6;
        }
    }

    if !matches!(
        bsd_syscall6(
            SYS_PIVOT_ROOT,
            NEWROOT_CS.as_ptr() as u64,
            OLDROOT_CS.as_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"rxnu100ctl: #537 pivot_root forward failed\n");
        return 7;
    }

    if !matches!(
        bsd_syscall6(
            SYS_PIVOT_ROOT,
            ROOT_CS.as_ptr() as u64,
            NEWROOT_CS.as_ptr() as u64,
            0,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        write_all(2, b"rxnu100ctl: #537 pivot_root rollback failed\n");
        return 8;
    }

    // 3. Audit Centennial system health via `sysctl` (`hw.activecpu`, `[1, 175]`, `[1, 180]`, `[1, 181]`)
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
        write_all(2, b"rxnu100ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let mut vcrypto_buf = [0u8; 320];
    if query_sysctl_summary(KERN_VIRTIO_CRYPTO_SUMMARY_OID, &mut vcrypto_buf).is_none() {
        write_all(2, b"rxnu100ctl: sysctl kern.virtio_crypto_summary [1, 175] failed\n");
        return 10;
    }

    let mut watchdog_buf = [0u8; 320];
    if query_sysctl_summary(KERN_HW_WATCHDOG_SUMMARY_OID, &mut watchdog_buf).is_none() {
        write_all(2, b"rxnu100ctl: sysctl kern.hw_watchdog_summary [1, 180] failed\n");
        return 11;
    }

    // Allow brief window if AP core is executing `#361 bsdthread_terminate` right after `WORKER_ACK` store
    let mut centennial_buf = [0u8; 320];
    let mut term_wait = 0usize;
    loop {
        let Some(s) = query_sysctl_summary(KERN_RXNU_CENTENNIAL_SUMMARY_OID, &mut centennial_buf)
        else {
            write_all(2, b"rxnu100ctl: sysctl kern.rxnu_centennial_summary [1, 181] failed\n");
            return 12;
        };
        if parse_kv_u64(s, b"threads_terminated=").unwrap_or(0) >= 1 || term_wait >= 40 {
            break;
        }
        short_yield_5ms();
        term_wait += 1;
    }

    let Some(summary) = query_sysctl_summary(KERN_RXNU_CENTENNIAL_SUMMARY_OID, &mut centennial_buf)
    else {
        return 12;
    };

    if parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"threads_created=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"threads_terminated=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pivot_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"rollbacks=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu100ctl: unexpected rxnu_centennial_summary telemetry\n");
        return 13;
    }

    // 4. Emit verified Stage M100 Centennial status line and exit 0
    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"rxnu100ctl: centennial=M100 bsdthread_tid=0x");
    append_hex_u64(&mut out, &mut pos, worker_tid);
    append_bytes(&mut out, &mut pos, b" worker_ack=0x142 pivot_root=OK smp_cpus=4 ");
    append_bytes(&mut out, &mut pos, summary);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
