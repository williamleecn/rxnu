#![no_std]
#![no_main]

//! `/usr/bin/sysvsemctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility for Stage M101 (`v19.1.0`) System V Semaphore Sets (`#254 semctl`,
//! `#255 semget`, `#256 semop`, `#251 semsys`) & `SEM_UNDO` Rollback Engine:
//! 1. Allocates a private 2-semaphore set via `#255 semget(IPC_PRIVATE, 2, 0o1600)`.
//! 2. Initializes semaphore `0` to `3` via `#254 semctl(semid, 0, SETVAL, 3)`.
//! 3. Executes `#256 semop` with `SEM_UNDO` (`sem_num = 0, sem_op = -2, sem_flg = SEM_UNDO`).
//! 4. Queries `#254 semctl(semid, 0, GETVAL, 0)` verifying resulting value `1`.
//! 5. Removes the set via `#254 semctl(semid, 0, IPC_RMID, 0)`.
//! 6. Queries `sysctl [1, 182]` (`kern.sysv_sem_summary`) and prints:
//!    `sysvsemctl: semid=<id> semop_undo=OK getval=1 <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_SEMCTL: u32 = 254;
const SYS_SEMGET: u32 = 255;
const SYS_SEMOP: u32 = 256;

const CTL_KERN: i32 = 1;
const KERN_SYSV_SEM_SUMMARY_OID: i32 = 182;

const IPC_PRIVATE: u64 = 0;
const SEMGET_MODE_CREAT_600: u64 = 0o1600;
const IPC_RMID: u64 = 0;
const GETVAL: u64 = 5;
const SETVAL: u64 = 8;
const SEM_UNDO: i16 = 0x1000;

#[repr(C)]
#[derive(Clone, Copy)]
struct SemBufWire {
    sem_num: u16,
    sem_op: i16,
    sem_flg: i16,
}

const _: [(); 6] = [(); core::mem::size_of::<SemBufWire>()];

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call sysvsemctl_entry",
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

fn append_dec_u64(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    if val == 0 {
        append_bytes(buf, pos, b"0");
        return;
    }
    let mut tmp = [0u8; 20];
    let mut idx = tmp.len();
    while val > 0 {
        idx -= 1;
        tmp[idx] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    append_bytes(buf, pos, &tmp[idx..]);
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
pub unsafe extern "C" fn sysvsemctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Allocate 2-semaphore private set via `#255 semget(IPC_PRIVATE, 2, 0o1600)`
    let Ok((semid, _)) = bsd_syscall6(SYS_SEMGET, IPC_PRIVATE, 2, SEMGET_MODE_CREAT_600, 0, 0, 0)
    else {
        write_all(2, b"sysvsemctl: #255 semget(IPC_PRIVATE, 2, 0o1600) failed\n");
        return 1;
    };

    // 2. Initialize semaphore `0` to `3` via `#254 semctl(semid, 0, SETVAL, 3)`
    if bsd_syscall6(SYS_SEMCTL, semid, 0, SETVAL, 3, 0, 0).is_err() {
        write_all(2, b"sysvsemctl: #254 semctl(SETVAL, 3) failed\n");
        let _ = bsd_syscall6(SYS_SEMCTL, semid, 0, IPC_RMID, 0, 0, 0);
        return 2;
    }

    // 3. Decrement semaphore `0` by `-2` with `SEM_UNDO` via `#256 semop`
    let op = SemBufWire {
        sem_num: 0,
        sem_op: -2,
        sem_flg: SEM_UNDO,
    };
    if bsd_syscall6(SYS_SEMOP, semid, (&op as *const SemBufWire) as u64, 1, 0, 0, 0).is_err() {
        write_all(2, b"sysvsemctl: #256 semop(SEM_UNDO, -2) failed\n");
        let _ = bsd_syscall6(SYS_SEMCTL, semid, 0, IPC_RMID, 0, 0, 0);
        return 3;
    }

    // 4. Read back `#254 semctl(semid, 0, GETVAL, 0)` and verify `1`
    let Ok((cur_val, _)) = bsd_syscall6(SYS_SEMCTL, semid, 0, GETVAL, 0, 0, 0) else {
        write_all(2, b"sysvsemctl: #254 semctl(GETVAL) failed\n");
        let _ = bsd_syscall6(SYS_SEMCTL, semid, 0, IPC_RMID, 0, 0, 0);
        return 4;
    };
    if cur_val != 1 {
        write_all(2, b"sysvsemctl: expected GETVAL == 1 after semop(-2)\n");
        let _ = bsd_syscall6(SYS_SEMCTL, semid, 0, IPC_RMID, 0, 0, 0);
        return 5;
    }

    // 5. Remove semaphore set via `#254 semctl(semid, 0, IPC_RMID, 0)`
    if bsd_syscall6(SYS_SEMCTL, semid, 0, IPC_RMID, 0, 0, 0).is_err() {
        write_all(2, b"sysvsemctl: #254 semctl(IPC_RMID) failed\n");
        return 6;
    }

    // 6. Query `sysctl [1, 182]` (`kern.sysv_sem_summary`) & print verification banner
    let mib: [i32; 2] = [CTL_KERN, KERN_SYSV_SEM_SUMMARY_OID];
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"sysvsemctl: sysctl [1, 182] failed\n");
        return 7;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"semget_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"semop_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"semctl_calls=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"undo_ops=").unwrap_or(0) < 1
    {
        write_all(2, b"sysvsemctl: unexpected sysctl [1, 182] telemetry\n");
        return 8;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(&mut out, &mut pos, b"sysvsemctl: semid=");
    append_dec_u64(&mut out, &mut pos, semid);
    append_bytes(&mut out, &mut pos, b" semop_undo=OK getval=1 ");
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
