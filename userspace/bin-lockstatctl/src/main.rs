#![no_std]
#![no_main]

//! `/usr/bin/lockstatctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising the Stage M62 (`v11.2.0`) TCB Fair FIFO Ticket `IrqSpinLock`, Writer-Preferring
//! `IrqRwLock` (`dylib_cache` & `nvram`), Lock-Free `SeqLock` (`wall_clock_unix_us` / `gettimeofday`),
//! in-kernel `run_kernel_lock_selftest` (`sysctl [1, 143]` write-trigger), and a 4-process concurrent
//! SMP lock-contention workload across hardware CPU cores (`sysctl kern.lock_stat_summary`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_WAIT4: u32 = 7;
const SYS_GETPID: u32 = 20;
const SYS_GETTIMEOFDAY: u32 = 116;
const SYS_SYSCTL: u32 = 202;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call lockstatctl_entry",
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

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    if val == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut n = 0;
    while val > 0 {
        tmp[n] = b'0' + (val % 10) as u8;
        val /= 10;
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
    for i in 0..=(haystack.len() - key.len()) {
        if &haystack[i..i + key.len()] == key {
            let mut p = i + key.len();
            let mut v = 0u64;
            let mut digits = 0usize;
            while p < haystack.len() && haystack[p].is_ascii_digit() {
                v = v.saturating_mul(10).saturating_add((haystack[p] - b'0') as u64);
                p += 1;
                digits += 1;
            }
            if digits > 0 {
                return Some(v);
            }
        }
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn lockstatctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Trigger in-kernel Ticket/RWLock/SeqLock selftest via `sysctl([1, 143], newp=&1i32)`
    let mib: [i32; 2] = [1, 143];
    let trigger: i32 = 1;
    let mut out_buf = [0u8; 512];
    let mut out_len: usize = out_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out_buf.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        (&trigger as *const i32) as u64,
        4,
    )
    .is_err()
    {
        write_all(2, b"lockstatctl: sysctl [1, 143] trigger failed\n");
        return 1;
    }

    // 2. Spawn 4 concurrent child workers across the 4 hardware SMP CPU cores hammering:
    //    - `SeqLock` (`SYS_GETTIMEOFDAY`)
    //    - `IrqRwLock` (`GLOBAL_HFS_SOURCE_CACHE` & `GLOBAL_DYLIB_PREAD_CACHE` via `/usr/lib/dyld` read)
    //    - `IrqSpinLock` (process/fd table via `SYS_GETPID` + `open`/`read`/`close`)
    let mut pids = [0u64; 4];
    for slot in 0..4 {
        let (pid, is_child) = match bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) {
            Ok(v) => v,
            Err(_) => return 2,
        };
        if is_child != 0 || pid == 0 {
            let mut tv = [0u64; 2];
            let mut hdr = [0u8; 64];
            for iter in 0..160u32 {
                let _ = bsd_syscall6(SYS_GETTIMEOFDAY, tv.as_mut_ptr() as u64, 0, 0, 0, 0, 0);
                let _ = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0);
                if (iter & 7) == 0 {
                    if let Ok((fd, _)) = bsd_syscall6(
                        SYS_OPEN,
                        b"/usr/lib/dyld\0".as_ptr() as u64,
                        0,
                        0,
                        0,
                        0,
                        0,
                    ) {
                        let _ = bsd_syscall6(
                            SYS_READ,
                            fd,
                            hdr.as_mut_ptr() as u64,
                            hdr.len() as u64,
                            0,
                            0,
                            0,
                        );
                        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
                    }
                }
            }
            let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
            return 0;
        }
        pids[slot] = pid;
    }

    for &cpid in &pids {
        let mut wstatus: i32 = -1;
        if bsd_syscall6(SYS_WAIT4, cpid, (&mut wstatus as *mut i32) as u64, 0, 0, 0, 0).is_err()
            || ((wstatus >> 8) & 0xFF) != 0
        {
            write_all(2, b"lockstatctl: worker exited abnormally\n");
            return 3;
        }
    }

    // 3. Query `sysctl kern.lock_stat_summary` (`[1, 143]`) and verify live telemetry invariants!
    out_buf.fill(0);
    out_len = out_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out_buf.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"lockstatctl: sysctl [1, 143] read failed\n");
        return 4;
    }

    let valid = &out_buf[..out_len.min(out_buf.len())];
    let spin_fast = parse_kv_u64(valid, b"spin_fast=").unwrap_or(0);
    let spin_cont = parse_kv_u64(valid, b"spin_contended=").unwrap_or(0);
    let rw_rfast = parse_kv_u64(valid, b"rw_rfast=").unwrap_or(0);
    let rw_wfast = parse_kv_u64(valid, b"rw_wfast=").unwrap_or(0);
    let seq_reads = parse_kv_u64(valid, b"seq_reads=").unwrap_or(0);
    let seq_writes = parse_kv_u64(valid, b"seq_writes=").unwrap_or(0);
    let lock_cpus = parse_kv_u64(valid, b"active_lock_cpus=").unwrap_or(0);
    let selftest_ok = parse_kv_u64(valid, b"selftest_ok=").unwrap_or(0);

    if selftest_ok != 1 || spin_fast == 0 || rw_rfast == 0 || rw_wfast == 0 || seq_reads == 0 || seq_writes == 0 || lock_cpus == 0 {
        write_all(2, b"lockstatctl: telemetry invariant failed\n");
        write_all(2, valid);
        write_all(2, b"\n");
        return 5;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(
        &mut line,
        &mut p,
        b"lockstatctl: ticket_fifo_wrap=OK rw_writer_pref=OK seqlock_snap=OK workers=4 spin_fast=",
    );
    write_u64_dec(&mut line, &mut p, spin_fast);
    append_bytes(&mut line, &mut p, b" spin_cont=");
    write_u64_dec(&mut line, &mut p, spin_cont);
    append_bytes(&mut line, &mut p, b" rw_reads=");
    write_u64_dec(&mut line, &mut p, rw_rfast);
    append_bytes(&mut line, &mut p, b" seq_reads=");
    write_u64_dec(&mut line, &mut p, seq_reads);
    append_bytes(&mut line, &mut p, b" lock_cpus=");
    write_u64_dec(&mut line, &mut p, lock_cpus);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
