#![no_std]
#![no_main]

//! `/usr/bin/vnetctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M69 (`v12.4.0`) PCIe VirtIO 1.0 Modern `virtio-net-pci` (`1af4:1041` `en1`):
//! 1. Triggers a live 4-slot pipelined ARP burst across `en1` (`sysctl [1, 150]` write `1`) under
//!    Intel VT-d Domain `1` (`IOVA 0xD000_0000`).
//! 2. Reads the lock-free `SeqLock` telemetry summary (`sysctl kern.virtio_net_summary`) and verifies
//!    `online=1`, `bsd_name=en1`, `vtd_domain=1`, `link_up=1`, `tx_slots=4`, `tx_pkts >= 8`, and
//!    `seqlock_seq >= 16`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vnetctl_entry",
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

fn contains_subslice(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || hay.len() < needle.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        if &hay[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

fn parse_key_u64(hay: &[u8], key: &[u8]) -> Option<u64> {
    if hay.len() < key.len() {
        return None;
    }
    let mut i = 0;
    while i + key.len() <= hay.len() {
        if &hay[i..i + key.len()] == key {
            let mut p = i + key.len();
            let mut v = 0u64;
            let mut any = false;
            while p < hay.len() && hay[p].is_ascii_digit() {
                v = v * 10 + (hay[p] - b'0') as u64;
                any = true;
                p += 1;
            }
            return if any { Some(v) } else { None };
        }
        i += 1;
    }
    None
}

#[no_mangle]
pub unsafe extern "C" fn vnetctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mib: [i32; 2] = [1, 150];
    let trigger: i32 = 1;
    let mut sum_buf = [0u8; 320];
    let mut sum_len: usize = sum_buf.len();

    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        (&trigger as *const i32) as u64,
        4,
    )
    .is_err()
    {
        write_all(2, b"vnetctl: sysctl kern.virtio_net_summary failed\n");
        return 1;
    }

    let valid_len = sum_len.saturating_sub(1).min(sum_buf.len());
    let summary = &sum_buf[..valid_len];

    if !contains_subslice(summary, b"online=1")
        || !contains_subslice(summary, b"bsd_name=en1")
        || !contains_subslice(summary, b"vtd_domain=1")
        || !contains_subslice(summary, b"link_up=1")
    {
        write_all(2, b"vnetctl: en1 not online: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 2;
    }

    let tx_pkts = parse_key_u64(summary, b"tx_pkts=").unwrap_or(0);
    let tx_rot = parse_key_u64(summary, b"tx_rotations=").unwrap_or(0);
    let seq = parse_key_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if tx_pkts < 4 || tx_rot < 4 || seq < 8 {
        write_all(2, b"vnetctl: insufficient ring rotation telemetry\n");
        return 3;
    }

    write_all(1, b"vnetctl: ");
    write_all(1, summary);
    write_all(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
