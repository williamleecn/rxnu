#![no_std]
#![no_main]

//! `/usr/bin/rockerctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M164 (`v31.4.0`, Phase XXXIII) QEMU `Rocker` Hardware OF-DPA
//! Multi-Port 10GbE OpenFlow Switch (`1b36:0006`, Intel VT-d Domain `33`, `IOVA = 0x4A00_0000`),
//! BSD `/dev/rocker0`, and `sysctl [1, 245]` (`kern.pci_rocker_summary`):
//! 1. Opens `/dev/rocker0` (`O_RDWR = 2`) and queries `ROCKER_IOC_GET_INFO` (`0x4018_5201`),
//!    verifying `vendor_id == 0x1b36`, `device_id == 0x0006`, `vtd_domain == 33`.
//! 2. Submits `ROCKER_CMD_OF_DPA_FLOW_ADD` (`7`) via `ROCKER_IOC_OFDPA_PROBE` (`0xC008_5202`),
//!    verifying `out_bogus_magic != 0`.
//! 3. Closes `fd`, queries `sysctl [1, 245]`, prints:
//!    `rockerctl: dev=/dev/rocker0 id=1b36:0006 ofdpa_tlv=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const ROCKER_IOC_GET_INFO: u64 = 0x4018_5201;
const ROCKER_IOC_OFDPA_PROBE: u64 = 0xC008_5202;

const KERN_PCI_ROCKER_SUMMARY_OID: i32 = 245;
const EXPECTED_ROCKER_VENDOR_ID: u16 = 0x1b36;
const EXPECTED_ROCKER_DEVICE_ID: u16 = 0x0006;
const EXPECTED_VTD_DOMAIN: u16 = 33;
const ROCKER_CMD_OF_DPA_FLOW_ADD: u16 = 7;

#[repr(C)]
#[derive(Clone, Copy)]
struct RockerInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    phys_ports: u8,
    hw_online: u8,
    bogus_magic: u32,
    cmd_probes: u32,
    switch_id: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RockerOfdpaProbeWire {
    cmd_type: u16,
    table_id: u16,
    out_bogus_magic: u32,
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rockerctl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn rockerctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/rocker0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/rocker0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rockerctl: open /dev/rocker0 failed\n");
            return 1;
        }
    };

    // 2. Query `ROCKER_IOC_GET_INFO` (`0x4018_5201`), verifying `1b36:0006` and `vtd_domain == 33`.
    let mut info = RockerInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        phys_ports: 0,
        hw_online: 0,
        bogus_magic: 0,
        cmd_probes: 0,
        switch_id: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        ROCKER_IOC_GET_INFO,
        (&mut info as *mut RockerInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_ROCKER_VENDOR_ID
        || info.device_id != EXPECTED_ROCKER_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.phys_ports < 1
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rockerctl: ROCKER_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.bogus_magic, info.cmd_probes, info.switch_id);

    // 3. Submit `ROCKER_CMD_OF_DPA_FLOW_ADD` (`7`) via `ROCKER_IOC_OFDPA_PROBE` (`0xC008_5202`).
    let mut probe_req = RockerOfdpaProbeWire {
        cmd_type: ROCKER_CMD_OF_DPA_FLOW_ADD,
        table_id: 0,
        out_bogus_magic: 0,
    };
    let probe_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        ROCKER_IOC_OFDPA_PROBE,
        (&mut probe_req as *mut RockerOfdpaProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let _ = probe_req.table_id;
    if probe_res.is_err()
        || probe_req.cmd_type != ROCKER_CMD_OF_DPA_FLOW_ADD
        || probe_req.out_bogus_magic == 0
    {
        write_all(2, b"rockerctl: ROCKER_IOC_OFDPA_PROBE verification failed\n");
        return 3;
    }

    // 4. Query `sysctl [1, 245]` (`kern.pci_rocker_summary`).
    let mib: [i32; 2] = [1, KERN_PCI_ROCKER_SUMMARY_OID];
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
        write_all(2, b"rockerctl: sysctl [1, 245] failed\n");
        return 4;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    let seq = parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0);
    if parse_kv_u64(summary, b"vtd_domain=") != Some(EXPECTED_VTD_DOMAIN as u64)
        || parse_kv_u64(summary, b"ports=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"info_queries=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ofdpa_probes=").unwrap_or(0) < 1
        || seq < 2
        || (seq & 1) != 0
    {
        write_all(2, b"rockerctl: unexpected pci_rocker_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 5;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"rockerctl: dev=/dev/rocker0 id=1b36:0006 ofdpa_tlv=OK ",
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
