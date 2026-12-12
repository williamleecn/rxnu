#![no_std]
#![no_main]

//! `/usr/bin/ulockctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M63 (`v11.3.0`) Darwin Turnstile Transitive Priority-Inheritance & Full `ulock`
//! (`#515 __ulock_wait`, `#544 __ulock_wait2`, `#516 __ulock_wake`):
//! 1. Cross-process 64-bit `UL_COMPARE_AND_WAIT64_SHARED` (`op = 6`) synchronization over SysV SHM.
//! 2. Live cross-core `UL_UNFAIR_LOCK64_SHARED` (`op = 4`) + `ULF_WAIT_ADAPTIVE_SPIN` Turnstile
//!    priority promotion (`THREAD_QOS_BACKGROUND` `15 -> 63` while high-priority waiter blocks) and
//!    automatic priority demotion (`63 -> 15`) upon `__ulock_wake`, verified via `#478 bsdthread_ctl`.
//! 3. `ULF_NO_ERRNO` timed wait (`__ulock_wait2` returning `-ETIMEDOUT = -60` with `CF = 0`) and
//!    invalid opcode `-EINVAL = -22` guard (`sysctl kern.ulock_turnstile_summary` `[1, 144]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_WAIT4: u32 = 7;
const SYS_GETPID: u32 = 20;
const SYS_SELECT: u32 = 93;
const SYS_SHMAT: u32 = 262;
const SYS_SHMCTL: u32 = 263;
const SYS_SHMDT: u32 = 264;
const SYS_SHMGET: u32 = 265;
const SYS_BSDTHREAD_CTL: u32 = 478;
const SYS_ULOCK_WAIT: u32 = 515;
const SYS_ULOCK_WAKE: u32 = 516;
const SYS_ULOCK_WAIT2: u32 = 544;

const MACH_TRAP_THREAD_SELF: u32 = 27;

const IPC_CREAT: u64 = 0o001000;
const IPC_RMID: u64 = 0;

const UL_COMPARE_AND_WAIT: u64 = 1;
const UL_UNFAIR_LOCK64_SHARED: u64 = 4;
const UL_COMPARE_AND_WAIT64_SHARED: u64 = 6;
const ULF_WAIT_ADAPTIVE_SPIN: u64 = 0x0004_0000;
const ULF_NO_ERRNO: u64 = 0x0100_0000;

const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;
const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;
const BSDTHREAD_CTL_QOS_OVERRIDE_RESET: u64 = 0x200;

const THREAD_QOS_BACKGROUND: u64 = 2;

#[repr(C)]
struct SharedUlockArena {
    caw64_word: AtomicU64,
    unfair64_word: AtomicU64,
    owner_port: AtomicU32,
    phase: AtomicU32,
    observed_boosted_eff: AtomicU32,
    observed_demoted_eff: AtomicU32,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ulockctl_entry",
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
) -> Result<(u64, u64), u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let mut rdx: u64 = a2;
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") rdx,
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
        Ok((rax, rdx))
    }
}

#[inline(always)]
unsafe fn mach_thread_self() -> u32 {
    let mut rax: u64 = 0x0100_0000u64 | (MACH_TRAP_THREAD_SELF as u64);
    asm!(
        "syscall",
        inout("rax") rax,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax as u32
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn write_i64_dec(buf: &mut [u8], pos: &mut usize, val: i64) {
    let mut u = if val < 0 {
        buf[*pos] = b'-';
        *pos += 1;
        (-val) as u64
    } else {
        val as u64
    };
    if u == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut n = 0;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        buf[*pos] = tmp[n];
        *pos += 1;
    }
}

#[no_mangle]
pub unsafe extern "C" fn ulockctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Verify invalid opcode + `ULF_NO_ERRNO` returns `-EINVAL` (`-22`) with `CF = 0`!
    let dummy_word: u32 = 0;
    let bad_rc = match bsd_syscall6(
        SYS_ULOCK_WAIT,
        99 | ULF_NO_ERRNO,
        (&dummy_word as *const u32) as u64,
        0,
        0,
        0,
        0,
    ) {
        Ok((v, _)) => v as i64,
        Err(_) => return 1,
    };
    if bad_rc != -22 {
        write_all(2, b"ulockctl: invalid opcode did not return -22\n");
        return 2;
    }

    // 2. Verify `ULF_NO_ERRNO` timed wait (`#544 __ulock_wait2`, 2 ms) returns `-ETIMEDOUT` (`-60`) with `CF = 0`!
    let local_word: u32 = 0x1234_5678;
    let tmo_rc = match bsd_syscall6(
        SYS_ULOCK_WAIT2,
        UL_COMPARE_AND_WAIT | ULF_NO_ERRNO,
        (&local_word as *const u32) as u64,
        0x1234_5678,
        2_000_000,
        0,
        0,
    ) {
        Ok((v, _)) => v as i64,
        Err(_) => return 3,
    };
    if tmo_rc != -60 {
        write_all(2, b"ulockctl: timed __ulock_wait2 did not return -60\n");
        return 4;
    }

    // 3. Allocate 4 KiB shared arena via SysV SHM (`#265 shmget` + `#262 shmat`) for cross-process Turnstile tests!
    let (shmid, _) = match bsd_syscall6(SYS_SHMGET, 0, 4096, IPC_CREAT | 0o600, 0, 0, 0) {
        Ok(v) => v,
        Err(_) => return 5,
    };
    let (shm_va, _) = match bsd_syscall6(SYS_SHMAT, shmid, 0, 0, 0, 0, 0) {
        Ok(v) => v,
        Err(_) => return 6,
    };
    let arena = &*(shm_va as *const SharedUlockArena);
    arena.caw64_word.store(0x5258_4E55_0063_0001, Ordering::SeqCst);
    arena.unfair64_word.store(0, Ordering::SeqCst);
    arena.owner_port.store(0, Ordering::SeqCst);
    arena.phase.store(0, Ordering::SeqCst);
    arena.observed_boosted_eff.store(0, Ordering::SeqCst);
    arena.observed_demoted_eff.store(0, Ordering::SeqCst);

    let (child_pid, is_child) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
        Ok(v) => v,
        Err(_) => return 7,
    };
    if is_child != 0 || child_pid == 0 {
        // Child: drop base priority to `THREAD_QOS_BACKGROUND` (`base_prio = 15`), acquire `unfair64_word`
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_BACKGROUND,
            0,
            0,
            0,
        );
        let my_pid = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0).map(|(p, _)| p).unwrap_or(0);
        let my_port = mach_thread_self();
        let lock_val = (my_pid << 32) | ((my_port & !0x3) as u64);
        arena.owner_port.store(my_port, Ordering::Release);
        arena.unfair64_word.store(lock_val, Ordering::Release);
        arena.phase.store(1, Ordering::Release);

        // Poll up to 400 x 2ms (`select` timeout) until parent blocks on `unfair64_word` and Turnstile boosts us `15 -> 63`!
        let mut boosted_eff = 15u32;
        let tv_2ms: [i64; 2] = [0, 2_000];
        for _ in 0..400 {
            if let Ok((packed, _)) =
                bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0)
            {
                let eff = ((packed >> 24) & 0xFF) as u32;
                if eff >= 60 {
                    boosted_eff = eff;
                    break;
                }
            }
            let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv_2ms.as_ptr() as u64, 0);
        }
        arena.observed_boosted_eff.store(boosted_eff, Ordering::Release);

        // Release `unfair64_word` & wake parent via `#516 __ulock_wake`!
        arena.unfair64_word.store(0, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_ULOCK_WAKE,
            UL_UNFAIR_LOCK64_SHARED | ULF_NO_ERRNO,
            (&arena.unfair64_word as *const AtomicU64) as u64,
            0,
            0,
            0,
            0,
        );

        // Verify Turnstile automatically demoted us back to `15`!
        if let Ok((packed_after, _)) =
            bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0)
        {
            let eff_after = ((packed_after >> 24) & 0xFF) as u32;
            arena.observed_demoted_eff.store(eff_after, Ordering::Release);
        }

        // Now test 64-bit `UL_COMPARE_AND_WAIT64_SHARED` wakeup for phase 2!
        while arena.phase.load(Ordering::Acquire) < 2 {
            let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv_2ms.as_ptr() as u64, 0);
        }
        let _ = bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv_2ms.as_ptr() as u64, 0);
        arena
            .caw64_word
            .store(0x5258_4E55_0063_9999, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_ULOCK_WAKE,
            UL_COMPARE_AND_WAIT64_SHARED | ULF_NO_ERRNO,
            (&arena.caw64_word as *const AtomicU64) as u64,
            0,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
        return 0;
    }

    // Parent: elevate to priority `63` via `BSDTHREAD_CTL_QOS_OVERRIDE_START`, wait for child phase 1, then block on `unfair64_word`!
    let _ = bsd_syscall6(
        SYS_BSDTHREAD_CTL,
        BSDTHREAD_CTL_QOS_OVERRIDE_START,
        0,
        63,
        0,
        0,
        0,
    );
    while arena.phase.load(Ordering::Acquire) < 1 {
        core::hint::spin_loop();
    }
    let expected_unfair = arena.unfair64_word.load(Ordering::Acquire);
    if expected_unfair != 0 {
        let _ = bsd_syscall6(
            SYS_ULOCK_WAIT2,
            UL_UNFAIR_LOCK64_SHARED | ULF_WAIT_ADAPTIVE_SPIN | ULF_NO_ERRNO,
            (&arena.unfair64_word as *const AtomicU64) as u64,
            expected_unfair,
            3_000_000_000,
            0,
            0,
        );
    }
    let _ = bsd_syscall6(
        SYS_BSDTHREAD_CTL,
        BSDTHREAD_CTL_QOS_OVERRIDE_RESET,
        0,
        0,
        0,
        0,
        0,
    );

    // Phase 2: 64-bit `UL_COMPARE_AND_WAIT64_SHARED` block & wake!
    arena.phase.store(2, Ordering::Release);
    while arena.caw64_word.load(Ordering::Acquire) == 0x5258_4E55_0063_0001 {
        let _ = bsd_syscall6(
            SYS_ULOCK_WAIT2,
            UL_COMPARE_AND_WAIT64_SHARED | ULF_NO_ERRNO,
            (&arena.caw64_word as *const AtomicU64) as u64,
            0x5258_4E55_0063_0001,
            2_000_000_000,
            0,
            0,
        );
    }

    let mut wstatus: i32 = -1;
    let _ = bsd_syscall6(
        SYS_WAIT4,
        child_pid,
        (&mut wstatus as *mut i32) as u64,
        0,
        0,
        0,
        0,
    );

    let boosted = arena.observed_boosted_eff.load(Ordering::Acquire);
    let demoted = arena.observed_demoted_eff.load(Ordering::Acquire);
    let caw_ok = arena.caw64_word.load(Ordering::Acquire) == 0x5258_4E55_0063_9999;

    let _ = bsd_syscall6(SYS_SHMDT, shm_va, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_SHMCTL, shmid, IPC_RMID, 0, 0, 0, 0);

    if !caw_ok || boosted < 60 || demoted != 15 {
        write_all(2, b"ulockctl: Turnstile PI or shared64 check failed\n");
        return 8;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"ulockctl: unfair_pi=15->");
    write_i64_dec(&mut line, &mut p, boosted as i64);
    append_bytes(&mut line, &mut p, b"->");
    write_i64_dec(&mut line, &mut p, demoted as i64);
    append_bytes(&mut line, &mut p, b" shared64=OK no_errno_tmo=");
    write_i64_dec(&mut line, &mut p, tmo_rc);
    append_bytes(&mut line, &mut p, b" bad_op=");
    write_i64_dec(&mut line, &mut p, bad_rc);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
