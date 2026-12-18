#![no_std]
#![no_main]

//! `/usr/bin/psynchctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M65 (`v12.0.0` GA) Darwin `psynch` Contended Multi-Core RWLock/Mutex/CV Engine:
//! 1. Cross-process `PTHREAD_PROCESS_SHARED` (`0x10`) `#306 psynch_rw_rdlock` / `#307 psynch_rw_wrlock` /
//!    `#308 psynch_rw_unlock` writer-preference anti-starvation (`rw_writer_pref_blocks >= 1`), atomic
//!    `#299 psynch_rw_downgrade` waking queued shared readers concurrently, and `#300 psynch_rw_upgrade`.
//! 2. Contended `#301 psynch_mutexwait` / `#302 psynch_mutexdrop` Turnstile owner QoS priority inheritance
//!    (`THREAD_QOS_BACKGROUND` `15 -> 63 -> 15`) and descending effective-priority wakeup (`63` overtakes `20`).
//! 3. Priority-ordered `#305 psynch_cvwait` / `#304 psynch_cvsignal` / `#303 psynch_cvbroad` wakeup and
//!    live telemetry verification via `sysctl kern.psynch_summary` (`[1, 146]`).

mod stages;
mod sys;

use core::arch::global_asm;
use core::panic::PanicInfo;
use stages::{
    run_cv_prio_stage, run_mutex_pi_stage, run_rw_contended_stage, run_rw_upgrade_stage,
};
use sys::{
    append_bytes, bsd_syscall6, parse_kv_u64, write_all, write_u64_dec, SharedPsynchArena,
    IPC_CREAT, IPC_RMID, SYS_EXIT, SYS_SHMAT, SYS_SHMCTL, SYS_SHMDT, SYS_SHMGET, SYS_SYSCTL,
};

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call psynchctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn psynchctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let Ok((shmid, _)) = bsd_syscall6(SYS_SHMGET, 0x5053_594E, 4096, IPC_CREAT | 0o666, 0, 0, 0)
    else {
        write_all(2, b"psynchctl: shmget failed\n");
        return 1;
    };
    let Ok((shm_va, _)) = bsd_syscall6(SYS_SHMAT, shmid, 0, 0, 0, 0, 0) else {
        write_all(2, b"psynchctl: shmat failed\n");
        return 1;
    };
    let arena = &*(shm_va as *const SharedPsynchArena);

    if let Err(code) = run_rw_upgrade_stage(arena) {
        return code;
    }
    if let Err(code) = run_rw_contended_stage(arena) {
        return code;
    }
    let (boosted, demoted) = match run_mutex_pi_stage(arena) {
        Ok(pair) => pair,
        Err(code) => return code,
    };
    if let Err(code) = run_cv_prio_stage(arena) {
        return code;
    }

    let _ = bsd_syscall6(SYS_SHMDT, shm_va, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_SHMCTL, shmid, IPC_RMID, 0, 0, 0, 0);

    // ------------------------------------------------------------------------
    // 5. Verify `sysctl kern.psynch_summary` (`[1, 146]`)
    // ------------------------------------------------------------------------
    let mib: [i32; 2] = [1, 146];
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
        write_all(2, b"psynchctl: sysctl kern.psynch_summary failed\n");
        return 9;
    }
    let summary = &sbuf[..slen.min(sbuf.len())];
    let wpref = parse_kv_u64(summary, b"rw_writer_pref_blocks=").unwrap_or(0);
    let pi_cnt = parse_kv_u64(summary, b"mtx_pi_boosts=").unwrap_or(0);
    let pwakes = parse_kv_u64(summary, b"prio_wakes=").unwrap_or(0);
    let pshared = parse_kv_u64(summary, b"pshared_ops=").unwrap_or(0);
    if wpref == 0 || pi_cnt == 0 || pwakes < 3 || pshared < 10 {
        write_all(2, b"psynchctl: telemetry counters missing expected activity\n");
        return 10;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"psynchctl: rw_writer_pref=OK(");
    write_u64_dec(&mut line, &mut p, wpref);
    append_bytes(&mut line, &mut p, b") downgrade_upgrade=OK mtx_pi=15->");
    write_u64_dec(&mut line, &mut p, boosted as u64);
    append_bytes(&mut line, &mut p, b"->");
    write_u64_dec(&mut line, &mut p, demoted as u64);
    append_bytes(&mut line, &mut p, b" prio_wakes=");
    write_u64_dec(&mut line, &mut p, pwakes);
    append_bytes(&mut line, &mut p, b" cv_prio=OK pshared_ops=");
    write_u64_dec(&mut line, &mut p, pshared);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
