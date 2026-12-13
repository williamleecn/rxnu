#![no_std]
#![no_main]

//! `/usr/bin/vmreclaimctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Stage M163 (`v31.3.0`) Mach `#551 mach_vm_deferred_reclamation` Shared Ring Batch Virtual
//! Memory Reclamation Utility:
//! 1. Opens `/dev/vmreclaim` (`O_RDWR = 2`).
//! 2. Initializes a `64`-entry deferred reclaim ring at `0x2000_0000` (`VMRECLAIM_IOC_INIT_RING`).
//! 3. Stages `16` pages (`65536B`) at `0x2001_0000` (`VMRECLAIM_IOC_ENQUEUE_FLUSH`, `op = 1`).
//! 4. Verifies staging high-half kernel VA `0xFFFF_8000_0000_0000` fails with `EINVAL` (`22`).
//! 5. Flushes the ring (`op = 2`), verifying `out_reclaimed_pages == 16`.
//! 6. Closes `fd`, queries `sysctl [1, 244]` (`kern.vm_deferred_reclaim_summary`), prints:
//!    `vmreclaimctl: deferred_ring=OK kernel_va_guard=EINVAL <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const EINVAL: u64 = 22;

const VMRECLAIM_IOC_INIT_RING: u64 = 0xC018_5601;
const VMRECLAIM_IOC_ENQUEUE_FLUSH: u64 = 0xC020_5602;

const VM_RECLAIM_RING_INIT_WIRE_LEN: usize = 24;
const VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN: usize = 32;

const VM_RECLAIM_OP_ENQUEUE_ENTRY: u32 = 1;
const VM_RECLAIM_OP_FLUSH_DRAIN: u32 = 2;
const VM_RECLAIM_BEHAVIOR_DEALLOCATE: u32 = 0;

const TEST_RING_VA: u64 = 0x2000_0000;
const TEST_RING_CAPACITY: u32 = 64;
const TEST_RING_MAX_CAPACITY: u32 = 512;

const TEST_STAGE_VA: u64 = 0x2001_0000;
const TEST_STAGE_BYTES: u64 = 65_536;
const TEST_EXPECTED_PAGES: u32 = 16;

const TEST_KERNEL_HIGH_VA: u64 = 0xFFFF_8000_0000_0000;
const TEST_PAGE_BYTES: u64 = 4096;

const CTL_KERN: i32 = 1;
const KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID: i32 = 244;

const DEV_VMRECLAIM_CSTR: &[u8] = b"/dev/vmreclaim\0";

fn encode_init_ring_wire(
    ring_va: u64,
    capacity: u32,
    max_capacity: u32,
) -> [u8; VM_RECLAIM_RING_INIT_WIRE_LEN] {
    let mut out = [0u8; VM_RECLAIM_RING_INIT_WIRE_LEN];
    out[0..8].copy_from_slice(&ring_va.to_le_bytes());
    out[8..12].copy_from_slice(&capacity.to_le_bytes());
    out[12..16].copy_from_slice(&max_capacity.to_le_bytes());
    out
}

fn decode_init_ring_reply(raw: &[u8; VM_RECLAIM_RING_INIT_WIRE_LEN]) -> (u32, u32) {
    let ring_id = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let head_idx = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]);
    (ring_id, head_idx)
}

fn encode_entry_flush_wire(
    op: u32,
    ring_id: u32,
    region_va: u64,
    region_bytes: u64,
    behavior: u32,
) -> [u8; VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN] {
    let mut out = [0u8; VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&ring_id.to_le_bytes());
    out[8..16].copy_from_slice(&region_va.to_le_bytes());
    out[16..24].copy_from_slice(&region_bytes.to_le_bytes());
    out[24..28].copy_from_slice(&behavior.to_le_bytes());
    out
}

fn decode_reclaimed_pages(raw: &[u8; VM_RECLAIM_ENTRY_FLUSH_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmreclaimctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
unsafe fn bsd_syscall6(
    nr: u32,
    a0: u64,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (nr as u64);
    let cf: u8;
    asm!(
        "syscall",
        "setc {cf}",
        cf = out(reg_byte) cf,
        inout("rax") rax,
        in("rdi") a0,
        in("rsi") a1,
        inout("rdx") a2 => _,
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
        Ok(rax)
    }
}

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn close_fd(fd: u64) {
    let _ = unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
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
pub unsafe extern "C" fn vmreclaimctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/vmreclaim (O_RDWR = 2).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_VMRECLAIM_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"vmreclaimctl: open /dev/vmreclaim failed\n");
            return 1;
        }
    };

    // 2. Initialize a 64-entry deferred reclaim ring at 0x2000_0000.
    let mut init_wire =
        encode_init_ring_wire(TEST_RING_VA, TEST_RING_CAPACITY, TEST_RING_MAX_CAPACITY);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMRECLAIM_IOC_INIT_RING,
        init_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmreclaimctl: VMRECLAIM_IOC_INIT_RING failed\n");
        return 2;
    }
    let (ring_id, head_idx) = decode_init_ring_reply(&init_wire);
    if ring_id == 0 || head_idx != 0 {
        close_fd(fd);
        write_all(2, b"vmreclaimctl: unexpected ring init reply\n");
        return 3;
    }

    // 3. Stage 16 pages (65536B) at 0x2001_0000.
    let mut stage_wire = encode_entry_flush_wire(
        VM_RECLAIM_OP_ENQUEUE_ENTRY,
        ring_id,
        TEST_STAGE_VA,
        TEST_STAGE_BYTES,
        VM_RECLAIM_BEHAVIOR_DEALLOCATE,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMRECLAIM_IOC_ENQUEUE_FLUSH,
        stage_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmreclaimctl: stage 16 pages failed\n");
        return 4;
    }

    // 4. Verify staging high-half kernel VA 0xFFFF_8000_0000_0000 fails with EINVAL (22).
    let mut kernel_va_wire = encode_entry_flush_wire(
        VM_RECLAIM_OP_ENQUEUE_ENTRY,
        ring_id,
        TEST_KERNEL_HIGH_VA,
        TEST_PAGE_BYTES,
        VM_RECLAIM_BEHAVIOR_DEALLOCATE,
    );
    match bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMRECLAIM_IOC_ENQUEUE_FLUSH,
        kernel_va_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) {
        Err(errno) if errno == EINVAL => {}
        _ => {
            close_fd(fd);
            write_all(2, b"vmreclaimctl: expected EINVAL on high-half kernel VA\n");
            return 5;
        }
    }

    // 5. Flush the ring and verify out_reclaimed_pages == 16.
    let mut flush_wire =
        encode_entry_flush_wire(VM_RECLAIM_OP_FLUSH_DRAIN, ring_id, 0, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMRECLAIM_IOC_ENQUEUE_FLUSH,
        flush_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        close_fd(fd);
        write_all(2, b"vmreclaimctl: flush ring ioctl failed\n");
        return 6;
    }
    if decode_reclaimed_pages(&flush_wire) != TEST_EXPECTED_PAGES {
        close_fd(fd);
        write_all(2, b"vmreclaimctl: unexpected out_reclaimed_pages\n");
        return 7;
    }

    // 6. Close /dev/vmreclaim fd (7-arg bsd_syscall6).
    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"vmreclaimctl: close /dev/vmreclaim failed\n");
        return 8;
    }

    // 7. Query sysctl [1, 244] (kern.vm_deferred_reclaim_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_VM_DEFERRED_RECLAIM_SUMMARY_OID];
    let mut sum_buf = [0u8; 256];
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
        write_all(
            2,
            b"vmreclaimctl: sysctl kern.vm_deferred_reclaim_summary [1, 244] failed\n",
        );
        return 9;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"rings_init=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"staged=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"pages_reclaimed=").unwrap_or(0) < 16
        || parse_kv_u64(summary, b"va_rejects=").unwrap_or(0) < 1
    {
        write_all(
            2,
            b"vmreclaimctl: unexpected vm_deferred_reclaim_summary telemetry\n",
        );
        return 10;
    }

    let mut out_line = [0u8; 384];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"vmreclaimctl: deferred_ring=OK kernel_va_guard=EINVAL ",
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
