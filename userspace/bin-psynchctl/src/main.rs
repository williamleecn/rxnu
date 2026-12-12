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

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_WAIT4: u32 = 7;
const SYS_SELECT: u32 = 93;
const SYS_SYSCTL: u32 = 202;
const SYS_SHMAT: u32 = 262;
const SYS_SHMCTL: u32 = 263;
const SYS_SHMDT: u32 = 264;
const SYS_SHMGET: u32 = 265;
const SYS_PSYNCH_RW_YIELDWRLOCK: u32 = 298;
const SYS_PSYNCH_RW_DOWNGRADE: u32 = 299;
const SYS_PSYNCH_RW_UPGRADE: u32 = 300;
const SYS_PSYNCH_MUTEXWAIT: u32 = 301;
const SYS_PSYNCH_MUTEXDROP: u32 = 302;
const SYS_PSYNCH_CVBROAD: u32 = 303;
const SYS_PSYNCH_CVSIGNAL: u32 = 304;
const SYS_PSYNCH_CVWAIT: u32 = 305;
const SYS_PSYNCH_RW_RDLOCK: u32 = 306;
const SYS_PSYNCH_RW_WRLOCK: u32 = 307;
const SYS_PSYNCH_RW_UNLOCK: u32 = 308;
const SYS_THREAD_SELFID: u32 = 372;
const SYS_BSDTHREAD_CTL: u32 = 478;

const IPC_CREAT: u64 = 0o001000;
const IPC_RMID: u64 = 0;

const PTH_RWL_KBIT: u64 = 0x01;
const PTH_RWL_EBIT: u64 = 0x02;
const PTHRW_KERN_PROCESS_SHARED: u64 = 0x10;

const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
const BSDTHREAD_CTL_GET_QOS: u64 = 0x20;
const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;

const THREAD_QOS_BACKGROUND: u64 = 2;
const THREAD_QOS_UTILITY: u64 = 3;

#[repr(C)]
struct SharedPsynchArena {
    rw_upgrade_word: AtomicU64,
    rw_word: AtomicU64,
    rw_phase: AtomicU32,
    rw_order_idx: AtomicU32,
    rw_order: [AtomicU32; 4],

    mtx_word: AtomicU64,
    mtx_owner_tid: AtomicU64,
    mtx_phase: AtomicU32,
    mtx_boosted_eff: AtomicU32,
    mtx_demoted_eff: AtomicU32,
    mtx_order_idx: AtomicU32,
    mtx_order: [AtomicU32; 4],

    cv_word: AtomicU64,
    cv_phase: AtomicU32,
    cv_order_idx: AtomicU32,
    cv_order: [AtomicU32; 4],
}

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
unsafe fn bsd_syscall8(
    num: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
    let cf: u8;
    asm!(
        "sub rsp, 32",
        "mov [rsp + 8], {arg6}",
        "mov [rsp + 16], {arg7}",
        "syscall",
        "setc {cf}",
        "add rsp, 32",
        arg6 = in(reg) a6,
        arg7 = in(reg) a7,
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        in("rdx") a2,
        in("r10") a3,
        in("r8") a4,
        in("r9") a5,
        out("rcx") _,
        out("r11") _,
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

fn sleep_us(usec: i64) {
    let tv: [i64; 2] = [0, usec];
    let _ = unsafe { bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv.as_ptr() as u64, 0) };
}

fn get_packed_eff_prio() -> u32 {
    unsafe {
        bsd_syscall6(SYS_BSDTHREAD_CTL, BSDTHREAD_CTL_GET_QOS, 0, 0, 0, 0, 0)
            .map(|(v, _)| ((v >> 24) & 0xFF) as u32)
            .unwrap_or(0)
    }
}

fn wait_child(pid: u64) -> i32 {
    let mut st: i32 = 0;
    let _ = unsafe { bsd_syscall6(SYS_WAIT4, pid, (&mut st as *mut i32) as u64, 0, 0, 0, 0) };
    (st >> 8) & 0xFF
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut u: u64) {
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

    // ------------------------------------------------------------------------
    // 1. Sole-reader `psynch_rw_rdlock` -> `psynch_rw_upgrade` -> `psynch_rw_yieldwrlock` -> `unlock`
    // ------------------------------------------------------------------------
    let upg_addr = &arena.rw_upgrade_word as *const AtomicU64 as u64;
    let Ok((rd0, _)) = bsd_syscall6(
        SYS_PSYNCH_RW_RDLOCK,
        upg_addr,
        0x0100,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    ) else {
        write_all(2, b"psynchctl: initial rw_rdlock failed\n");
        return 2;
    };
    let Ok((upg_bits, _)) = bsd_syscall6(
        SYS_PSYNCH_RW_UPGRADE,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    ) else {
        write_all(2, b"psynchctl: rw_upgrade failed\n");
        return 2;
    };
    let _ = bsd_syscall6(
        SYS_PSYNCH_RW_YIELDWRLOCK,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    );
    let _ = bsd_syscall6(
        SYS_PSYNCH_RW_UNLOCK,
        upg_addr,
        0x0200,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
    );
    if (rd0 & PTH_RWL_KBIT) == 0
        || (upg_bits & (PTH_RWL_KBIT | PTH_RWL_EBIT)) != (PTH_RWL_KBIT | PTH_RWL_EBIT)
    {
        write_all(2, b"psynchctl: rw_upgrade bits mismatch\n");
        return 2;
    }

    // ------------------------------------------------------------------------
    // 2. Contended 4-Core `psynch_rw_*` Writer-Preference Anti-Starvation & Atomic `downgrade`
    // ------------------------------------------------------------------------
    let rw_addr = &arena.rw_word as *const AtomicU64 as u64;

    let Ok((pid_r1, is_child_r1)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 3;
    };
    if is_child_r1 != 0 || pid_r1 == 0 {
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_RDLOCK,
            rw_addr,
            0x0100,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        arena.rw_phase.store(1, Ordering::Release);
        while arena.rw_phase.load(Ordering::Acquire) < 3 {
            sleep_us(2_000);
        }
        sleep_us(15_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0100,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.rw_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }

    let Ok((pid_w1, is_child_w1)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 3;
    };
    if is_child_w1 != 0 || pid_w1 == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.rw_phase.store(2, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_WRLOCK,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.rw_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.rw_order[slot].store(1, Ordering::Release);
        }
        sleep_us(8_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_DOWNGRADE,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        for _ in 0..100 {
            if arena.rw_order_idx.load(Ordering::Acquire) >= 2 {
                break;
            }
            sleep_us(2_000);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0200,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.rw_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_r2, is_child_r2)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 3;
    };
    if is_child_r2 != 0 || pid_r2 == 0 {
        arena.rw_phase.store(3, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_RDLOCK,
            rw_addr,
            0x0300,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.rw_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.rw_order[slot].store(2, Ordering::Release);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_RW_UNLOCK,
            rw_addr,
            0x0300,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    let _ = wait_child(pid_r1);
    let _ = wait_child(pid_w1);
    let _ = wait_child(pid_r2);

    if arena.rw_order[0].load(Ordering::Acquire) != 1
        || arena.rw_order[1].load(Ordering::Acquire) != 2
    {
        write_all(2, b"psynchctl: writer-preference or downgrade wakeup order failed\n");
        return 4;
    }

    // ------------------------------------------------------------------------
    // 3. Contended `psynch_mutexwait` / `psynch_mutexdrop` Turnstile PI (`15 -> 63 -> 15`) & Priority Wake
    // ------------------------------------------------------------------------
    let mtx_addr = &arena.mtx_word as *const AtomicU64 as u64;

    let Ok((pid_mown, is_child_mown)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 5;
    };
    if is_child_mown != 0 || pid_mown == 0 {
        // `BSDTHREAD_CTL_SET_QOS`: arg1=target_port (0=self), arg2=qos_tier, arg3=rel_prio
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_BACKGROUND,
            0,
            0,
            0,
        );
        let my_tid = bsd_syscall6(SYS_THREAD_SELFID, 0, 0, 0, 0, 0, 0)
            .map(|(t, _)| t)
            .unwrap_or(0);
        arena.mtx_owner_tid.store(my_tid, Ordering::Release);
        arena.mtx_phase.store(1, Ordering::Release);

        let mut boosted_eff = get_packed_eff_prio();
        for _ in 0..400 {
            if arena.mtx_phase.load(Ordering::Acquire) >= 3 {
                let eff = get_packed_eff_prio();
                if eff >= 60 {
                    boosted_eff = eff;
                    break;
                }
            }
            sleep_us(2_000);
        }
        arena.mtx_boosted_eff.store(boosted_eff, Ordering::Release);

        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0100,
            my_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        arena
            .mtx_demoted_eff
            .store(get_packed_eff_prio(), Ordering::Release);
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.mtx_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }
    let owner_tid = arena.mtx_owner_tid.load(Ordering::Acquire);

    let Ok((pid_mlow, is_child_mlow)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 5;
    };
    if is_child_mlow != 0 || pid_mlow == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_UTILITY,
            0,
            0,
            0,
        );
        arena.mtx_phase.store(2, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXWAIT,
            mtx_addr,
            0x0200,
            0x0100,
            owner_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.mtx_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.mtx_order[slot].store(10, Ordering::Release);
        }
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0200,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.mtx_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_mhigh, is_child_mhigh)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 5;
    };
    if is_child_mhigh != 0 || pid_mhigh == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.mtx_phase.store(3, Ordering::Release);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXWAIT,
            mtx_addr,
            0x0300,
            0x0100,
            owner_tid,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let slot = arena.mtx_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.mtx_order[slot].store(20, Ordering::Release);
        }
        sleep_us(4_000);
        let _ = bsd_syscall6(
            SYS_PSYNCH_MUTEXDROP,
            mtx_addr,
            0x0300,
            0x0200,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
        );
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    let _ = wait_child(pid_mown);
    let _ = wait_child(pid_mhigh);
    let _ = wait_child(pid_mlow);

    let boosted = arena.mtx_boosted_eff.load(Ordering::Acquire);
    let demoted = arena.mtx_demoted_eff.load(Ordering::Acquire);
    if boosted != 63
        || demoted != 15
        || arena.mtx_order[0].load(Ordering::Acquire) != 20
        || arena.mtx_order[1].load(Ordering::Acquire) != 10
    {
        write_all(2, b"psynchctl: mutex Turnstile PI or priority wake order failed\n");
        return 6;
    }

    // ------------------------------------------------------------------------
    // 4. `psynch_cvwait` / `psynch_cvsignal` Priority-Ordered Wakeup (`[63, 20]`)
    // ------------------------------------------------------------------------
    let cv_addr = &arena.cv_word as *const AtomicU64 as u64;

    let Ok((pid_cvlow, is_child_cvlow)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 7;
    };
    if is_child_cvlow != 0 || pid_cvlow == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_UTILITY,
            0,
            0,
            0,
        );
        arena.cv_phase.store(1, Ordering::Release);
        let _ = bsd_syscall8(
            SYS_PSYNCH_CVWAIT,
            cv_addr,
            0x0100,
            0,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
            0,
        );
        let slot = arena.cv_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.cv_order[slot].store(10, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.cv_phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_cvhigh, is_child_cvhigh)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 7;
    };
    if is_child_cvhigh != 0 || pid_cvhigh == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.cv_phase.store(2, Ordering::Release);
        let _ = bsd_syscall8(
            SYS_PSYNCH_CVWAIT,
            cv_addr,
            0x0200,
            0,
            0,
            0,
            PTHRW_KERN_PROCESS_SHARED,
            0,
            0,
        );
        let slot = arena.cv_order_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if slot < 4 {
            arena.cv_order[slot].store(20, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.cv_phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(15_000);

    let _ = bsd_syscall8(
        SYS_PSYNCH_CVSIGNAL,
        cv_addr,
        0x0200,
        0,
        0,
        0,
        0,
        0,
        PTHRW_KERN_PROCESS_SHARED,
    );
    let _ = wait_child(pid_cvhigh);
    sleep_us(5_000);

    let _ = bsd_syscall6(
        SYS_PSYNCH_CVBROAD,
        cv_addr,
        0x0200,
        0,
        PTHRW_KERN_PROCESS_SHARED,
        0,
        0,
    );
    let _ = wait_child(pid_cvlow);

    if arena.cv_order[0].load(Ordering::Acquire) != 20
        || arena.cv_order[1].load(Ordering::Acquire) != 10
    {
        write_all(2, b"psynchctl: cvsignal priority wakeup order failed\n");
        return 8;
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
