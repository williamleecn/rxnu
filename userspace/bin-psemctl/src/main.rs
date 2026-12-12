#![no_std]
#![no_main]

//! `/usr/bin/psemctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M66 (`v12.1.0`) POSIX Named Semaphores (`#268..#273`, `#420`) & Persistent
//! `shm_open` (`#266/#267` `FD_CLOEXEC` + `MAP_SHARED` `#197`):
//! 1. `shm_open("/rxnu_m66_live", O_CREAT | O_RDWR, 0600)` + `ftruncate` + `mmap(MAP_SHARED)` +
//!    `fcntl(F_GETFD)` verifying `FD_CLOEXEC = 1` by default (`posix_shm.c:483`) and persistence after `close()`.
//! 2. `sem_open` (`O_CREAT | O_EXCL`, `EEXIST = 17`, `ENAMETOOLONG = 63`), `sem_trywait` (`EAGAIN = 35`),
//!    4-core `fork()` multi-process blocking `sem_wait` (`#271`) with priority-ordered `sem_post` (`#273`)
//!    wakeup (`USER_INTERACTIVE` `63` overtakes `UTILITY` `20`), deferred `sem_unlink` (`#270`) reclamation
//!    on final `sem_close` (`#269`), and `sysctl kern.posix_sem_shm_summary` (`[1, 147]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_MUNMAP: u32 = 73;
const SYS_FCNTL: u32 = 92;
const SYS_SELECT: u32 = 93;
const SYS_MMAP: u32 = 197;
const SYS_FTRUNCATE: u32 = 201;
const SYS_SYSCTL: u32 = 202;
const SYS_SHM_OPEN: u32 = 266;
const SYS_SHM_UNLINK: u32 = 267;
const SYS_SEM_OPEN: u32 = 268;
const SYS_SEM_CLOSE: u32 = 269;
const SYS_SEM_UNLINK: u32 = 270;
const SYS_SEM_WAIT: u32 = 271;
const SYS_SEM_TRYWAIT: u32 = 272;
const SYS_SEM_POST: u32 = 273;
const SYS_BSDTHREAD_CTL: u32 = 478;

const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const O_EXCL: u64 = 0x0800;
const F_GETFD: u64 = 1;
const FD_CLOEXEC: u64 = 1;
const PROT_READ_WRITE: u64 = 0x3;
const MAP_SHARED: u64 = 0x0001;

const BSDTHREAD_CTL_SET_QOS: u64 = 0x10;
const BSDTHREAD_CTL_QOS_OVERRIDE_START: u64 = 0x40;
const THREAD_QOS_UTILITY: u64 = 3;

#[repr(C)]
struct SharedSemArena {
    magic: AtomicU32,
    phase: AtomicU32,
    wake_idx: AtomicU32,
    wake_order: [AtomicU32; 4],
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call psemctl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn sleep_us(usec: i64) {
    let tv: [i64; 2] = [0, usec];
    let _ = unsafe { bsd_syscall6(SYS_SELECT, 0, 0, 0, 0, tv.as_ptr() as u64, 0) };
}

fn wait_child(pid: u64) {
    let mut st: i32 = 0;
    let _ = unsafe { bsd_syscall6(SYS_WAIT4, pid, (&mut st as *mut i32) as u64, 0, 0, 0, 0) };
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
pub unsafe extern "C" fn psemctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let shm_name = b"/rxnu_m66_shm\0";
    let _ = bsd_syscall6(SYS_SHM_UNLINK, shm_name.as_ptr() as u64, 0, 0, 0, 0, 0);
    let Ok((shm_fd1, _)) = bsd_syscall6(
        SYS_SHM_OPEN,
        shm_name.as_ptr() as u64,
        O_CREAT | O_EXCL | O_RDWR,
        0o600,
        0,
        0,
        0,
    ) else {
        write_all(2, b"psemctl: shm_open create failed\n");
        return 1;
    };
    let Ok((fd_flags, _)) = bsd_syscall6(SYS_FCNTL, shm_fd1, F_GETFD, 0, 0, 0, 0) else {
        return 1;
    };
    if (fd_flags & FD_CLOEXEC) == 0 {
        write_all(2, b"psemctl: shm_open missing default FD_CLOEXEC\n");
        return 2;
    }
    let _ = bsd_syscall6(SYS_FTRUNCATE, shm_fd1, 4096, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_CLOSE, shm_fd1, 0, 0, 0, 0, 0);

    // Reopen persistent POSIX SHM object after close and map `MAP_SHARED`!
    let Ok((shm_fd2, _)) = bsd_syscall6(SYS_SHM_OPEN, shm_name.as_ptr() as u64, O_RDWR, 0, 0, 0, 0)
    else {
        write_all(2, b"psemctl: persistent shm_open reopen failed\n");
        return 2;
    };
    let Ok((shm_va, _)) = bsd_syscall6(
        SYS_MMAP,
        0,
        4096,
        PROT_READ_WRITE,
        MAP_SHARED,
        shm_fd2,
        0,
    ) else {
        return 2;
    };
    let _ = bsd_syscall6(SYS_CLOSE, shm_fd2, 0, 0, 0, 0, 0);
    let arena = &*(shm_va as *const SharedSemArena);
    arena.magic.store(0x4D36_3600, Ordering::Release);

    // Verify `ENAMETOOLONG` (`63`) on >31-char name!
    let long_name = b"/rxnu_semaphore_name_exceeding_31_chars\0";
    let Err(nametoolong_err) = bsd_syscall6(
        SYS_SEM_OPEN,
        long_name.as_ptr() as u64,
        O_CREAT,
        0o600,
        1,
        0,
        0,
    ) else {
        return 3;
    };
    if nametoolong_err != 63 {
        return 3;
    }

    let sem_name = b"/rxnu_m66_psem\0";
    let _ = bsd_syscall6(SYS_SEM_UNLINK, sem_name.as_ptr() as u64, 0, 0, 0, 0, 0);
    let Ok((sem_h, _)) = bsd_syscall6(
        SYS_SEM_OPEN,
        sem_name.as_ptr() as u64,
        O_CREAT | O_EXCL,
        0o600,
        0,
        0,
        0,
    ) else {
        write_all(2, b"psemctl: sem_open failed\n");
        return 4;
    };
    let Err(eexist_err) = bsd_syscall6(
        SYS_SEM_OPEN,
        sem_name.as_ptr() as u64,
        O_CREAT | O_EXCL,
        0o600,
        0,
        0,
        0,
    ) else {
        return 4;
    };
    let Err(eagain_err) = bsd_syscall6(SYS_SEM_TRYWAIT, sem_h, 0, 0, 0, 0, 0) else {
        return 4;
    };
    if eexist_err != 17 || eagain_err != 35 {
        return 4;
    }

    // Unlink BEFORE forking waiters: verifies both `fork()` handle inheritance AND deferred unlink reclamation!
    let _ = bsd_syscall6(SYS_SEM_UNLINK, sem_name.as_ptr() as u64, 0, 0, 0, 0, 0);

    let Ok((pid_low, is_low)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 5;
    };
    if is_low != 0 || pid_low == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_SET_QOS,
            0,
            THREAD_QOS_UTILITY,
            0,
            0,
            0,
        );
        arena.phase.store(1, Ordering::Release);
        let _ = bsd_syscall6(SYS_SEM_WAIT, sem_h, 0, 0, 0, 0, 0);
        let idx = arena.wake_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if idx < 4 {
            arena.wake_order[idx].store(10, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_SEM_CLOSE, sem_h, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.phase.load(Ordering::Acquire) < 1 {
        sleep_us(1_000);
    }
    sleep_us(12_000);

    let Ok((pid_high, is_high)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 5;
    };
    if is_high != 0 || pid_high == 0 {
        let _ = bsd_syscall6(
            SYS_BSDTHREAD_CTL,
            BSDTHREAD_CTL_QOS_OVERRIDE_START,
            0,
            63,
            0,
            0,
            0,
        );
        arena.phase.store(2, Ordering::Release);
        let _ = bsd_syscall6(SYS_SEM_WAIT, sem_h, 0, 0, 0, 0, 0);
        let idx = arena.wake_idx.fetch_add(1, Ordering::AcqRel) as usize;
        if idx < 4 {
            arena.wake_order[idx].store(20, Ordering::Release);
        }
        let _ = bsd_syscall6(SYS_SEM_CLOSE, sem_h, 0, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }

    while arena.phase.load(Ordering::Acquire) < 2 {
        sleep_us(1_000);
    }
    sleep_us(15_000);

    // First `sem_post` MUST wake `pid_high` (`20`) ahead of `pid_low` (`10`)!
    let _ = bsd_syscall6(SYS_SEM_POST, sem_h, 0, 0, 0, 0, 0);
    wait_child(pid_high);
    sleep_us(4_000);
    let _ = bsd_syscall6(SYS_SEM_POST, sem_h, 0, 0, 0, 0, 0);
    wait_child(pid_low);

    if arena.wake_order[0].load(Ordering::Acquire) != 20
        || arena.wake_order[1].load(Ordering::Acquire) != 10
    {
        write_all(2, b"psemctl: priority wakeup order mismatch\n");
        return 6;
    }

    // Closing final parent handle triggers deferred reclamation (`sem_reclaimed >= 1`)!
    let _ = bsd_syscall6(SYS_SEM_CLOSE, sem_h, 0, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_MUNMAP, shm_va, 4096, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_SHM_UNLINK, shm_name.as_ptr() as u64, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, 147];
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
        return 7;
    }
    let summary = &sbuf[..slen.min(sbuf.len())];
    let reclaimed = parse_kv_u64(summary, b"sem_reclaimed=").unwrap_or(0);
    let pwakes = parse_kv_u64(summary, b"sem_prio_wakes=").unwrap_or(0);
    if reclaimed == 0 || pwakes < 2 {
        return 8;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(
        &mut line,
        &mut p,
        b"psemctl: shm_cloexec=1 eexist=17 eagain=35 nametoolong=63 prio_wake=OK(",
    );
    write_u64_dec(&mut line, &mut p, pwakes);
    append_bytes(&mut line, &mut p, b") reclaimed=");
    write_u64_dec(&mut line, &mut p, reclaimed);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
