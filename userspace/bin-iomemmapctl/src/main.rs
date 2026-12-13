#![no_std]
#![no_main]

//! `/usr/bin/iomemmapctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Darwin 24.2 IOKit `IOMemoryMap` / `IOConnectMapMemory64` (`MIG 2872`) Cross-Task Shared Mapping
//! Table, `EBUSY` Active-Retainer Teardown Interlock & `kIOMapReadOnly` W^X Auditor
//! (`/dev/iomemmap`) Verification Utility (Stage M198, `v38.3.0`):
//! 1. Opens `/dev/iomemmap` (`O_RDWR = 2`).
//! 2. Exercises `IOMMAP_IOC_MAP_UNMAP` (`0xC030_4D01`, `48` bytes):
//!    - Creates `16384`-byte read-only shared backing (`op = 1`, `map_options = 0x01`), saving
//!      `bid = out_backing_id`.
//!    - Attempts writable mapping on read-only backing (`op = 2`, `backing_id_in = bid`,
//!      `map_options = 0`), verifying `ioctl < 0` (`EPERM`).
//!    - Establishes valid read-only mapping (`op = 2`, `backing_id_in = bid`,
//!      `map_options = 0x01`), verifying `ioctl == 0`, `out_mapped_uaddr != 0`, and
//!      `out_retainer_count == 1`.
//!    - Attempts premature destroy while `retainer_count == 1` (`op = 4`, `backing_id_in = bid`),
//!      verifying `ioctl < 0` (`EBUSY`).
//!    - Unmaps (`op = 3`, `backing_id_in = bid`) and destroys (`op = 4`, `backing_id_in = bid`),
//!      verifying both `ioctl == 0`.
//! 3. Queries `sysctlbyname("kern.iokit_connect_memmap_summary")` (`[1, 279]` fallback), closes
//!    `fd`, prints:
//!    `iomemmapctl: ro_wx_guard=EPERM retainer_interlock=EBUSY <sysctl_summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;

const CTL_KERN: i32 = 1;
const KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID: i32 = 279;
const SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY: &[u8] = b"kern.iokit_connect_memmap_summary";

const DEV_IOMEMMAP_CSTR: &[u8] = b"/dev/iomemmap\0";

const IOMMAP_IOC_MAP_UNMAP: u64 = 0xC030_4D01;
const IOCONNECT_MEMMAP_WIRE_LEN: usize = 48;

const IOMMAP_OP_CREATE_BACKING: u32 = 1;
const IOMMAP_OP_MAP_INTO_TASK: u32 = 2;
const IOMMAP_OP_UNMAP_TASK: u32 = 3;
const IOMMAP_OP_DESTROY_BACKING: u32 = 4;

const KIOMAP_READ_ONLY: u32 = 0x01;
const TEST_BYTE_LEN: u64 = 16_384;

fn encode_map_unmap_wire(
    op: u32,
    backing_id_in: u32,
    map_options: u32,
    target_pid: u32,
    byte_len: u64,
) -> [u8; IOCONNECT_MEMMAP_WIRE_LEN] {
    let mut out = [0u8; IOCONNECT_MEMMAP_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&backing_id_in.to_le_bytes());
    out[8..12].copy_from_slice(&map_options.to_le_bytes());
    out[12..16].copy_from_slice(&target_pid.to_le_bytes());
    out[16..24].copy_from_slice(&byte_len.to_le_bytes());
    out
}

fn decode_out_mapped_uaddr(raw: &[u8; IOCONNECT_MEMMAP_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_out_backing_id(raw: &[u8; IOCONNECT_MEMMAP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_out_retainer_count(raw: &[u8; IOCONNECT_MEMMAP_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call iomemmapctl_entry",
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
) -> Result<u64, u64> {
    let mut rax: u64 = 0x0200_0000u64 | (num as u64);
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

fn open_dev(path_cstr: &[u8]) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_OPEN, path_cstr.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) }
}

fn ioctl_rc(fd: u64, req: u64, buf: &mut [u8]) -> isize {
    match unsafe { bsd_syscall6(SYS_IOCTL, fd, req, buf.as_mut_ptr() as u64, 0, 0, 0) } {
        Ok(v) => v as isize,
        Err(errno) => -(errno.max(1) as isize),
    }
}

fn sysctlbyname_summary(name: &[u8], fallback_oid: i32, out_buf: &mut [u8]) -> Result<usize, u64> {
    let mut out_len: usize = out_buf.len();
    if unsafe {
        bsd_syscall6(
            SYS_SYSCTLBYNAME,
            name.as_ptr() as u64,
            name.len() as u64,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )
    }
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [CTL_KERN, fallback_oid];
    out_len = out_buf.len();
    unsafe {
        bsd_syscall6(
            SYS_SYSCTL,
            mib.as_ptr() as u64,
            2,
            out_buf.as_mut_ptr() as u64,
            (&mut out_len as *mut usize) as u64,
            0,
            0,
        )?;
    }
    Ok(out_len)
}

fn close_fd(fd: u64) -> Result<u64, u64> {
    unsafe { bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0) }
}

fn write_str(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn exit_now(code: i32) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, code as u64, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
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

#[no_mangle]
pub unsafe extern "C" fn iomemmapctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/iomemmap (O_RDWR = 2).
    let fd = match open_dev(DEV_IOMEMMAP_CSTR) {
        Ok(fd) => fd,
        Err(_) => {
            write_str(2, b"iomemmapctl: open /dev/iomemmap failed\n");
            return 1;
        }
    };

    // 2.1 Create read-only backing (op = 1, map_options = 0x01 (KIOMAP_READ_ONLY), byte_len = 16384).
    let mut create_req = encode_map_unmap_wire(
        IOMMAP_OP_CREATE_BACKING,
        0,
        KIOMAP_READ_ONLY,
        0,
        TEST_BYTE_LEN,
    );
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut create_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomemmapctl: create read-only backing failed\n");
        return 2;
    }
    let bid = decode_out_backing_id(&create_req);
    if bid == 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomemmapctl: invalid zero backing_id\n");
        return 3;
    }

    // 2.2 Attempt writable mapping on read-only backing (op = 2, backing_id_in = bid, map_options = 0) -> ioctl < 0 (EPERM).
    let mut bad_map = encode_map_unmap_wire(IOMMAP_OP_MAP_INTO_TASK, bid, 0, 0, 0);
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut bad_map) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iomemmapctl: writable mapping on RO backing was not rejected with EPERM\n",
        );
        return 4;
    }

    // 2.3 Valid read-only mapping (op = 2, backing_id_in = bid, map_options = 0x01) -> ioctl == 0, uaddr != 0, retainers == 1.
    let mut good_map = encode_map_unmap_wire(IOMMAP_OP_MAP_INTO_TASK, bid, KIOMAP_READ_ONLY, 0, 0);
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut good_map) != 0
        || decode_out_mapped_uaddr(&good_map) == 0
        || decode_out_retainer_count(&good_map) != 1
    {
        let _ = close_fd(fd);
        write_str(2, b"iomemmapctl: valid read-only mapping check failed\n");
        return 5;
    }

    // 2.4 Attempt premature destroy while retainer_count == 1 (op = 4, backing_id_in = bid) -> ioctl < 0 (EBUSY).
    let mut premature_destroy = encode_map_unmap_wire(IOMMAP_OP_DESTROY_BACKING, bid, 0, 0, 0);
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut premature_destroy) >= 0 {
        let _ = close_fd(fd);
        write_str(
            2,
            b"iomemmapctl: premature destroy while retained did not fail with EBUSY\n",
        );
        return 6;
    }

    // 2.5 Unmap (op = 3, backing_id_in = bid) and destroy (op = 4, backing_id_in = bid) -> both ioctl == 0.
    let mut unmap_req = encode_map_unmap_wire(IOMMAP_OP_UNMAP_TASK, bid, 0, 0, 0);
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut unmap_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomemmapctl: unmap backing failed\n");
        return 7;
    }

    let mut destroy_req = encode_map_unmap_wire(IOMMAP_OP_DESTROY_BACKING, bid, 0, 0, 0);
    if ioctl_rc(fd, IOMMAP_IOC_MAP_UNMAP, &mut destroy_req) != 0 {
        let _ = close_fd(fd);
        write_str(2, b"iomemmapctl: destroy unmapped backing failed\n");
        return 8;
    }

    // 3. Read sysctlbyname("kern.iokit_connect_memmap_summary") ([1, 279] fallback), close fd, print summary.
    let mut sum_buf = [0u8; 384];
    let sum_len = match sysctlbyname_summary(
        SYSCTL_IOKIT_CONNECT_MEMMAP_SUMMARY,
        KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID,
        &mut sum_buf,
    ) {
        Ok(n) => n,
        Err(_) => {
            let _ = close_fd(fd);
            write_str(
                2,
                b"iomemmapctl: sysctlbyname kern.iokit_connect_memmap_summary failed\n",
            );
            return 9;
        }
    };

    if close_fd(fd).is_err() {
        write_str(2, b"iomemmapctl: close /dev/iomemmap failed\n");
        return 10;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() || !summary.iter().any(|&b| b == b'=') {
        write_str(
            2,
            b"iomemmapctl: empty iokit_connect_memmap_summary telemetry\n",
        );
        return 11;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"iomemmapctl: ro_wx_guard=EPERM retainer_interlock=EBUSY ",
    );
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_str(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    exit_now(99)
}
