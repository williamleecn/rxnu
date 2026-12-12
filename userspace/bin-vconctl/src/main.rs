#![no_std]
#![no_main]

//! `/usr/bin/vconctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M79 (`v14.4.0`) PCIe VirtIO 1.0 Modern Multi-Port Console (`1af4:1043` / `1af4:1003`,
//! VT-d Domain `16`, `IOVA 0x3900_0000`) and BSD `/dev/hvc0` Character/TTY Console Subsystem:
//! 1. Opens `/dev/hvc0` (`O_RDWR | O_NONBLOCK`) and queries `VCON_IOC_GET_INFO` (`0x4010_5601`, 16 bytes)
//!    verifying `vtd_domain == 16`.
//! 2. Sets `TIOCSWINSZ` (`0x8008_7467`) to `40x132` (`rows = 40, cols = 132`) and reads back
//!    `TIOCGWINSZ` (`0x4008_7468`) verifying `rows == 40 && cols == 132`.
//! 3. Enables `VCON_IOC_SET_LOOPBACK` (`0x8004_5602`, `1`), writes `"RXNU_M79_HVC0_CONSOLE_OK"`
//!    (`24` bytes), reads back `24` matching bytes, restores `25x80`, closes `/dev/hvc0`, queries
//!    `sysctl [1, 160]`, and prints:
//!    `vconctl: dev=/dev/hvc0 winsize=132x40 echo_bytes=24 <summary> status=OK\n`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const O_NONBLOCK: u64 = 0x0004;

const VCON_IOC_GET_INFO: u64 = 0x4010_5601;
const VCON_IOC_SET_LOOPBACK: u64 = 0x8004_5602;
const TIOCSWINSZ: u64 = 0x8008_7467;
const TIOCGWINSZ: u64 = 0x4008_7468;

const KERN_VIRTIO_CONSOLE_SUMMARY_OID: i32 = 160;
const EXPECTED_VTD_DOMAIN: u32 = 16;
const PROBE_MSG: &[u8] = b"RXNU_M79_HVC0_CONSOLE_OK";

#[repr(C)]
#[derive(Clone, Copy)]
struct VconInfoWire {
    cols: u16,
    rows: u16,
    max_ports: u32,
    hw_online: u32,
    vtd_domain: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DarwinWinsize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vconctl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn vconctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/hvc0` (`O_RDWR | O_NONBLOCK`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/hvc0\0".as_ptr() as u64,
        O_RDWR | O_NONBLOCK,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vconctl: open /dev/hvc0 failed\n");
            return 1;
        }
    };

    // 2. Query `VCON_IOC_GET_INFO` (16 bytes) and verify `vtd_domain == 16`.
    let mut info = VconInfoWire {
        cols: 0,
        rows: 0,
        max_ports: 0,
        hw_online: 0,
        vtd_domain: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCON_IOC_GET_INFO,
        (&mut info as *mut VconInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: VCON_IOC_GET_INFO failed\n");
        return 2;
    }
    if info.vtd_domain != EXPECTED_VTD_DOMAIN || info.cols == 0 || info.rows == 0 || info.max_ports == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: VCON_IOC_GET_INFO invalid payload (expected vtd_domain=16)\n");
        return 3;
    }

    // 3. Set `TIOCSWINSZ` (`0x8008_7467`) to `40x132` (`rows = 40, cols = 132`) and read back `TIOCGWINSZ`.
    let ws_set = DarwinWinsize {
        ws_row: 40,
        ws_col: 132,
        ws_xpixel: 1056,
        ws_ypixel: 640,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TIOCSWINSZ,
        (&ws_set as *const DarwinWinsize) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: TIOCSWINSZ(40x132) failed\n");
        return 4;
    }

    let mut ws_got = DarwinWinsize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TIOCGWINSZ,
        (&mut ws_got as *mut DarwinWinsize) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || ws_got.ws_row != 40
        || ws_got.ws_col != 132
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: TIOCGWINSZ(40x132) mismatch\n");
        return 5;
    }

    // 4. Enable `VCON_IOC_SET_LOOPBACK (1)`.
    let loopback_on: u32 = 1;
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VCON_IOC_SET_LOOPBACK,
        (&loopback_on as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: VCON_IOC_SET_LOOPBACK(1) failed\n");
        return 6;
    }

    // 5. Write `"RXNU_M79_HVC0_CONSOLE_OK"` (24 bytes) and read back 24 matching bytes.
    match bsd_syscall6(
        SYS_WRITE,
        fd,
        PROBE_MSG.as_ptr() as u64,
        PROBE_MSG.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _)) if (n as usize) == PROBE_MSG.len() => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"vconctl: write /dev/hvc0 failed\n");
            return 7;
        }
    }

    let mut rx_buf = [0u8; 64];
    match bsd_syscall6(
        SYS_READ,
        fd,
        rx_buf.as_mut_ptr() as u64,
        PROBE_MSG.len() as u64,
        0,
        0,
        0,
    ) {
        Ok((n, _)) if (n as usize) == PROBE_MSG.len() && &rx_buf[..PROBE_MSG.len()] == PROBE_MSG => {}
        _ => {
            let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
            write_all(2, b"vconctl: read /dev/hvc0 echo mismatch\n");
            return 8;
        }
    }

    // 6. Restore default `25x80` (`rows = 25, cols = 80`) and close `/dev/hvc0`.
    let ws_restore = DarwinWinsize {
        ws_row: 25,
        ws_col: 80,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TIOCSWINSZ,
        (&ws_restore as *const DarwinWinsize) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vconctl: TIOCSWINSZ(25x80) restore failed\n");
        return 9;
    }

    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    // 7. Query `sysctl [1, 160]` (`kern.virtio_console_summary`) and validate telemetry.
    let mib: [i32; 2] = [1, KERN_VIRTIO_CONSOLE_SUMMARY_OID];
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
        write_all(2, b"vconctl: sysctl [1, 160] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"vtd_domain=") != Some(16)
        || parse_kv_u64(summary, b"cols=") != Some(80)
        || parse_kv_u64(summary, b"rows=") != Some(25)
        || parse_kv_u64(summary, b"tx_frames=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"rx_frames=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"tx_bytes=").unwrap_or(0) < 24
        || parse_kv_u64(summary, b"rx_bytes=").unwrap_or(0) < 24
        || parse_kv_u64(summary, b"winsize_ops=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0) < 2
    {
        write_all(2, b"vconctl: unexpected virtio_console_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vconctl: dev=/dev/hvc0 winsize=132x40 echo_bytes=24 ",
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
