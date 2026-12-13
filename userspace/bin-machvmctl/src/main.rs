#![no_std]
#![no_main]

//! `/usr/bin/machvmctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M121 (`v23.1.0`) Mach VM `4800` Extended Subsystem &
//! Stateful 4-State `Trap #11` (`_kernelrpc_mach_vm_purgable_control_trap` / `MIG 4818`)
//! Purgeable Memory Engine + `sysctl kern.mach_vm_mig_summary` (`[1, 202]`):
//! 1. Maps a 16 KiB (`4` pages) anonymous region via BSD `#197 mmap` (`MAP_PRIVATE | MAP_ANON`)
//!    and acquires `task_port` via Mach `Trap -28` (`0x0100_001C` `task_self_trap`).
//! 2. Transitions `[va, va + 16384)` to `VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2` via Mach
//!    `Trap -11` (`0x0100_000B`) with `VM_PURGABLE_SET_STATE (0)` and verifies `GET_STATE (1)`
//!    reads back `VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2`.
//! 3. Triggers privileged `VM_PURGABLE_PURGE_ALL (2)` and verifies `SET_STATE(NONVOLATILE)`
//!    returns previous state `(old & 3) == VM_PURGABLE_EMPTY (2)`.
//! 4. Unmaps `va` via `#73 munmap`, reads `sysctl [1, 202]`, prints
//!    `machvmctl: purgable_cycle=NONVOL->VOL->EMPTY <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_MUNMAP: u32 = 73;
const SYS_MMAP: u32 = 197;
const SYS_SYSCTL: u32 = 202;

const PROT_READ_WRITE: u64 = 0x03;
const MAP_PRIVATE_ANON: u64 = 0x1002;
const MMAP_ANON_FD: u64 = (-1i64) as u64;

const MACH_VM_PAGE_SIZE: u64 = 4096;
const TEST_REGION_PAGES: u64 = 4;
const TEST_REGION_LEN: u64 = MACH_VM_PAGE_SIZE * TEST_REGION_PAGES;

const MACH_TRAP_VM_PURGABLE_CONTROL_RAW: u64 = 0x0100_000B;
const MACH_TRAP_TASK_SELF_RAW: u64 = 0x0100_001C;

const VM_PURGABLE_SET_STATE: i32 = 0;
const VM_PURGABLE_GET_STATE: i32 = 1;
const VM_PURGABLE_PURGE_ALL: i32 = 2;

const VM_PURGABLE_NONVOLATILE: i32 = 0;
const VM_PURGABLE_VOLATILE: i32 = 1;
const VM_PURGABLE_EMPTY: i32 = 2;
const VM_PURGABLE_STATE_MASK: i32 = 0x3;
const VM_VOLATILE_GROUP_2: i32 = 2 << 8;

const KERN_SUCCESS: i64 = 0;
const KERN_MACH_VM_MIG_SUMMARY_OID: i32 = 202;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call machvmctl_entry",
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
unsafe fn mach_trap4(raw_trap: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let mut rax: u64 = raw_trap;
    asm!(
        "syscall",
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
        in("r10") a3,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax as i64
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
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

unsafe fn query_mach_vm_mig_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_MACH_VM_MIG_SUMMARY_OID];
    let mut len: usize = buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        buf.as_mut_ptr() as u64,
        (&mut len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return None;
    }
    let mut valid_len = len.min(buf.len());
    while valid_len > 0 && (buf[valid_len - 1] == 0 || buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    Some(&buf[..valid_len])
}

#[no_mangle]
pub unsafe extern "C" fn machvmctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Map 16 KiB (`4` pages) anonymous region via `#197 mmap(MAP_PRIVATE | MAP_ANON)`.
    let Ok((va, _)) = bsd_syscall6(
        SYS_MMAP,
        0,
        TEST_REGION_LEN,
        PROT_READ_WRITE,
        MAP_PRIVATE_ANON,
        MMAP_ANON_FD,
        0,
    ) else {
        write_all(2, b"machvmctl: #197 mmap(16384) failed\n");
        return 1;
    };
    if va == 0 || (va & (MACH_VM_PAGE_SIZE - 1)) != 0 {
        write_all(2, b"machvmctl: #197 mmap returned unaligned base address\n");
        return 2;
    }

    let mut p = 0u64;
    while p < TEST_REGION_PAGES {
        write_volatile((va + p * MACH_VM_PAGE_SIZE) as *mut u8, 0x5A);
        p += 1;
    }

    // 2. Obtain `task_self` send right via Mach `Trap -28` (`0x0100_001C`).
    let task_port = mach_trap4(MACH_TRAP_TASK_SELF_RAW, 0, 0, 0, 0) as u32;
    if task_port == 0 {
        let _ = bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"machvmctl: task_self_trap (-28) returned MACH_PORT_NULL\n");
        return 3;
    }

    // 3. `SET_STATE` -> `VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2` via Mach `Trap -11`.
    let target_vol_state: i32 = VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2;
    let mut state: i32 = 0;
    write_volatile(addr_of_mut!(state), target_vol_state);
    let kr_set_vol = mach_trap4(
        MACH_TRAP_VM_PURGABLE_CONTROL_RAW,
        task_port as u64,
        va,
        VM_PURGABLE_SET_STATE as u64,
        addr_of_mut!(state) as u64,
    );
    let prev_nonvol = read_volatile(addr_of_mut!(state));
    if kr_set_vol != KERN_SUCCESS || (prev_nonvol & VM_PURGABLE_STATE_MASK) != VM_PURGABLE_NONVOLATILE
    {
        let _ = bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"machvmctl: Trap -11 SET_STATE(VOLATILE|GROUP_2) failed\n");
        return 4;
    }

    // 4. `GET_STATE` -> verify stored state equals `VM_PURGABLE_VOLATILE | VM_VOLATILE_GROUP_2`.
    write_volatile(addr_of_mut!(state), 0);
    let kr_get = mach_trap4(
        MACH_TRAP_VM_PURGABLE_CONTROL_RAW,
        task_port as u64,
        va,
        VM_PURGABLE_GET_STATE as u64,
        addr_of_mut!(state) as u64,
    );
    let queried_vol = read_volatile(addr_of_mut!(state));
    if kr_get != KERN_SUCCESS || queried_vol != target_vol_state {
        let _ = bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"machvmctl: Trap -11 GET_STATE did not match VOLATILE|GROUP_2\n");
        return 5;
    }

    // 5. `VM_PURGABLE_PURGE_ALL (2)` as root -> purges volatile region to `VM_PURGABLE_EMPTY`.
    write_volatile(addr_of_mut!(state), 0);
    let kr_purge = mach_trap4(
        MACH_TRAP_VM_PURGABLE_CONTROL_RAW,
        task_port as u64,
        va,
        VM_PURGABLE_PURGE_ALL as u64,
        addr_of_mut!(state) as u64,
    );
    if kr_purge != KERN_SUCCESS {
        let _ = bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"machvmctl: Trap -11 VM_PURGABLE_PURGE_ALL failed\n");
        return 6;
    }

    // 6. `SET_STATE(VM_PURGABLE_NONVOLATILE)` -> verify returned old state has `(old & 3) == EMPTY`.
    write_volatile(addr_of_mut!(state), VM_PURGABLE_NONVOLATILE);
    let kr_reclaim = mach_trap4(
        MACH_TRAP_VM_PURGABLE_CONTROL_RAW,
        task_port as u64,
        va,
        VM_PURGABLE_SET_STATE as u64,
        addr_of_mut!(state) as u64,
    );
    let old_after_purge = read_volatile(addr_of_mut!(state));
    if kr_reclaim != KERN_SUCCESS || (old_after_purge & VM_PURGABLE_STATE_MASK) != VM_PURGABLE_EMPTY {
        let _ = bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"machvmctl: Trap -11 SET_STATE(NONVOLATILE) did not report EMPTY\n");
        return 7;
    }

    // 7. Unmap `[va, va + 16384)` via BSD `#73 munmap`.
    if !matches!(
        bsd_syscall6(SYS_MUNMAP, va, TEST_REGION_LEN, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"machvmctl: #73 munmap(16384) failed\n");
        return 8;
    }

    // 8. Query `sysctl [1, 202]` (`kern.mach_vm_mig_summary`) and emit verification status line.
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_mach_vm_mig_summary(&mut sum_buf) else {
        write_all(2, b"machvmctl: sysctl [1, 202] query failed\n");
        return 9;
    };

    if parse_kv_u64(summary, b"tracked_regions=").is_none()
        || parse_kv_u64(summary, b"volatile_pages=").is_none()
        || parse_kv_u64(summary, b"empty_regions=").is_none()
        || parse_kv_u64(summary, b"purgable_calls=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"purge_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"purged_pages=").unwrap_or(0) < TEST_REGION_PAGES
        || parse_kv_u64(summary, b"vm_mig_ops=").is_none()
    {
        write_all(2, b"machvmctl: unexpected mach_vm_mig_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"machvmctl: purgable_cycle=NONVOL->VOL->EMPTY ",
    );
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
