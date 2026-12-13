#![no_std]
#![no_main]

//! `/usr/bin/vmadvctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! verification utility exercising Stage M108 (`v20.3.0`) Fine-Grained VMA Page Residency Engine
//! (`#75 madvise`, `#78 mincore`, `#203 mlock`, `#204 munlock`, & `sysctl [1, 189]`):
//! 1. Maps 2 anonymous 4 KiB pages (`8192` bytes) via `#197 mmap(0, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANON, -1, 0)`
//!    and touches both pages (`0xAA`, `0xBB`).
//! 2. Wires page 0 via `#203 mlock(base, 4096)` and advises page 1 with
//!    `#75 madvise(base + 4096, 4096, MADV_PAGEOUT)` + `#75 madvise(base + 4096, 4096, MADV_FREE_REUSABLE)`.
//! 3. Queries `#78 mincore(base, 8192, &mut vec2)` verifying `(vec2[0] & MINCORE_INCORE) != 0`
//!    and `(vec2[1] & MINCORE_PAGED_OUT) != 0`.
//! 4. Reclaims page 1 via `#75 madvise(base + 4096, 4096, MADV_FREE_REUSE)`, unwires page 0 via
//!    `#204 munlock(base, 4096)`, unmaps `[base, base + 8192)` via `#73 munmap`, reads `sysctl [1, 189]`,
//!    prints `vmadvctl: mlock_page0=INCORE page1_pageout=OK madv_reuse=OK <summary> status=OK\n`, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::ptr::write_volatile;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_MUNMAP: u32 = 73;
const SYS_MADVISE: u32 = 75;
const SYS_MINCORE: u32 = 78;
const SYS_MMAP: u32 = 197;
const SYS_SYSCTL: u32 = 202;
const SYS_MLOCK: u32 = 203;
const SYS_MUNLOCK: u32 = 204;

const PROT_READ_WRITE: u64 = 0x03;
const MAP_PRIVATE_ANON: u64 = 0x1002;
const MMAP_ANON_FD: u64 = (-1i64) as u64;

const VM_ADV_PAGE_SIZE: u64 = 4096;
const TEST_REGION_LEN: u64 = VM_ADV_PAGE_SIZE * 2;

const MADV_FREE_REUSABLE: u64 = 7;
const MADV_FREE_REUSE: u64 = 8;
const MADV_PAGEOUT: u64 = 10;

const MINCORE_INCORE: u8 = 0x01;
const MINCORE_PAGED_OUT: u8 = 0x20;

const KERN_VM_MADVISE_MINCORE_SUMMARY_OID: i32 = 189;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmadvctl_entry",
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

unsafe fn query_vm_madvise_summary(buf: &mut [u8; 320]) -> Option<&[u8]> {
    let mib: [i32; 2] = [1, KERN_VM_MADVISE_MINCORE_SUMMARY_OID];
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
pub unsafe extern "C" fn vmadvctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Map 2 anonymous 4 KiB pages (`8192` bytes) and touch both pages (`0xAA`, `0xBB`).
    let Ok((base, _)) = bsd_syscall6(
        SYS_MMAP,
        0,
        TEST_REGION_LEN,
        PROT_READ_WRITE,
        MAP_PRIVATE_ANON,
        MMAP_ANON_FD,
        0,
    ) else {
        write_all(2, b"vmadvctl: #197 mmap(8192) failed\n");
        return 1;
    };
    if base == 0 || (base & (VM_ADV_PAGE_SIZE - 1)) != 0 {
        write_all(2, b"vmadvctl: #197 mmap returned invalid base address\n");
        return 2;
    }

    let page0 = base;
    let page1 = base + VM_ADV_PAGE_SIZE;
    write_volatile(page0 as *mut u8, 0xAA);
    write_volatile(page1 as *mut u8, 0xBB);

    // 2. Wire page 0 via `#203 mlock` and advise page 1 with `MADV_PAGEOUT` + `MADV_FREE_REUSABLE`.
    if !matches!(
        bsd_syscall6(SYS_MLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #203 mlock(page0) failed\n");
        return 3;
    }

    if !matches!(
        bsd_syscall6(SYS_MADVISE, page1, VM_ADV_PAGE_SIZE, MADV_PAGEOUT, 0, 0, 0),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #75 madvise(MADV_PAGEOUT) failed\n");
        return 4;
    }

    if !matches!(
        bsd_syscall6(
            SYS_MADVISE,
            page1,
            VM_ADV_PAGE_SIZE,
            MADV_FREE_REUSABLE,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #75 madvise(MADV_FREE_REUSABLE) failed\n");
        return 5;
    }

    // 3. Query `#78 mincore(base, 8192, &mut vec2)` verifying INCORE on page 0 and PAGED_OUT on page 1.
    let mut vec2 = [0u8; 2];
    if !matches!(
        bsd_syscall6(
            SYS_MINCORE,
            base,
            TEST_REGION_LEN,
            vec2.as_mut_ptr() as u64,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #78 mincore(8192) failed\n");
        return 6;
    }

    if (vec2[0] & MINCORE_INCORE) == 0 || (vec2[1] & MINCORE_PAGED_OUT) == 0 {
        let _ = bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: unexpected mincore byte vector flags\n");
        return 7;
    }

    // 4. Reclaim page 1 (`MADV_FREE_REUSE`), unwire page 0 (`#204 munlock`), and `#73 munmap`.
    if !matches!(
        bsd_syscall6(
            SYS_MADVISE,
            page1,
            VM_ADV_PAGE_SIZE,
            MADV_FREE_REUSE,
            0,
            0,
            0,
        ),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0);
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #75 madvise(MADV_FREE_REUSE) failed\n");
        return 8;
    }

    if !matches!(
        bsd_syscall6(SYS_MUNLOCK, page0, VM_ADV_PAGE_SIZE, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        let _ = bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0);
        write_all(2, b"vmadvctl: #204 munlock(page0) failed\n");
        return 9;
    }

    if !matches!(
        bsd_syscall6(SYS_MUNMAP, base, TEST_REGION_LEN, 0, 0, 0, 0),
        Ok((0, _))
    ) {
        write_all(2, b"vmadvctl: #73 munmap(8192) failed\n");
        return 10;
    }

    // 5. Read `sysctl [1, 189]` (`kern.vm_madvise_mincore_summary`) & print status line.
    let mut sum_buf = [0u8; 320];
    let Some(summary) = query_vm_madvise_summary(&mut sum_buf) else {
        write_all(2, b"vmadvctl: sysctl [1, 189] query failed\n");
        return 11;
    };

    if parse_kv_u64(summary, b"madvise_calls=").unwrap_or(0) < 3
        || parse_kv_u64(summary, b"reusable_pages=").is_none()
        || parse_kv_u64(summary, b"mincore_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"mlock_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"munlock_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"range_locked_pages=").is_none()
    {
        write_all(2, b"vmadvctl: unexpected vm_madvise_mincore_summary telemetry\n");
        return 12;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vmadvctl: mlock_page0=INCORE page1_pageout=OK madv_reuse=OK ",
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
