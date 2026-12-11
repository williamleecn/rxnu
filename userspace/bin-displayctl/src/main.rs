#![no_std]
#![no_main]

//! `/usr/bin/displayctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! reading live VESA EDID 1.4 (`00 ff ff ff ff ff ff 00`, 128-byte checksum, EISA manufacturer ID,
//! `0xFC` monitor name, preferred DTD) from `/dev/display0` and exercising dynamic multi-resolution
//! VirtIO-GPU 2D double-buffered scanout switching (`1280x800 -> 1024x768 -> 1440x900 -> 1280x800`) (`Stage M54` — `v9.4.0`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_READ: u32 = 3;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;

const O_RDWR: u64 = 0x0002;

const DISPLAY_IOC_GET_INFO: u64 = 0x4020_4401;
const DISPLAY_IOC_SET_MODE: u64 = 0xC010_4403;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call displayctl_entry",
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
        in("rdx") a2,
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

#[inline(always)]
unsafe fn bsd_write(fd: i32, bytes: &[u8]) {
    let _ = bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    );
}

fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

unsafe fn switch_to(fd: i32, w: u32, h: u32) -> Result<(u32, u32, u32, u32), i32> {
    let mut wire = [0u8; 16];
    wire[0..4].copy_from_slice(&w.to_le_bytes());
    wire[4..8].copy_from_slice(&h.to_le_bytes());
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        DISPLAY_IOC_SET_MODE,
        wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        return Err(5);
    }
    let aw = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
    let ah = u32::from_le_bytes([wire[4], wire[5], wire[6], wire[7]]);
    let sw = u32::from_le_bytes([wire[8], wire[9], wire[10], wire[11]]);
    let fl = u32::from_le_bytes([wire[12], wire[13], wire[14], wire[15]]);
    if aw != w || ah != h {
        return Err(6);
    }
    Ok((aw, ah, sw, fl))
}

#[no_mangle]
pub unsafe extern "C" fn displayctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let dev_path = b"/dev/display0\0";
    let fd = match bsd_syscall6(SYS_OPEN, dev_path.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => {
            bsd_write(2, b"displayctl: failed to open /dev/display0\n");
            return 1;
        }
    };

    let mut edid = [0u8; 256];
    let n = match bsd_syscall6(
        SYS_READ,
        fd as u64,
        edid.as_mut_ptr() as u64,
        edid.len() as u64,
        0,
        0,
        0,
    ) {
        Ok(v) => v as usize,
        Err(_) => 0,
    };
    if n < 128 || edid[0..8] != [0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00] {
        bsd_write(2, b"displayctl: invalid VESA EDID 1.4 magic header\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 2;
    }
    let mut sum: u8 = 0;
    for &b in &edid[0..128] {
        sum = sum.wrapping_add(b);
    }
    if sum != 0 {
        bsd_write(2, b"displayctl: VESA EDID base block checksum mismatch\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 3;
    }

    let mfg_be = u16::from_be_bytes([edid[8], edid[9]]);
    let mfg = [
        (((mfg_be >> 10) & 0x1F) as u8).saturating_add(b'@'),
        (((mfg_be >> 5) & 0x1F) as u8).saturating_add(b'@'),
        ((mfg_be & 0x1F) as u8).saturating_add(b'@'),
    ];
    let ver = edid[18];
    let rev = edid[19];

    let mut mon_buf = [0u8; 16];
    let mut mon_len = 0usize;
    for idx in 0..4usize {
        let off = 54 + idx * 18;
        if edid[off] == 0 && edid[off + 1] == 0 && edid[off + 2] == 0 && edid[off + 3] == 0xFC {
            for &ch in &edid[off + 5..off + 18] {
                if ch == 0x0A || ch == 0x00 {
                    break;
                }
                if (0x20..=0x7E).contains(&ch) && mon_len < mon_buf.len() {
                    mon_buf[mon_len] = if ch == b' ' { b'_' } else { ch };
                    mon_len += 1;
                }
            }
            while mon_len > 0 && mon_buf[mon_len - 1] == b'_' {
                mon_len -= 1;
            }
        }
    }

    let mut info = [0u8; 32];
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        DISPLAY_IOC_GET_INFO,
        info.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        bsd_write(2, b"displayctl: DISPLAY_IOC_GET_INFO failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 4;
    }
    let mode_count = u32::from_le_bytes([info[20], info[21], info[22], info[23]]);

    // Exercise live multi-resolution switching: 1280x800 -> 1024x768 -> 1440x900 -> 1280x800
    let Ok((_, _, _, _)) = switch_to(fd, 1024, 768) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 5;
    };
    let Ok((_, _, _, _)) = switch_to(fd, 1440, 900) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 6;
    };
    let Ok((final_w, final_h, switches, flips)) = switch_to(fd, 1280, 800) else {
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 7;
    };
    let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);

    bsd_write(1, b"displayctl: edid=");
    write_u64_dec(1, ver as u64);
    bsd_write(1, b".");
    write_u64_dec(1, rev as u64);
    bsd_write(1, b" mfg=");
    bsd_write(1, &mfg);
    bsd_write(1, b" monitor=");
    if mon_len > 0 {
        bsd_write(1, &mon_buf[..mon_len]);
    } else {
        bsd_write(1, b"VirtIO_Display");
    }
    bsd_write(1, b" bytes=");
    write_u64_dec(1, n as u64);
    bsd_write(1, b" checksum=OK modes=");
    write_u64_dec(1, mode_count as u64);
    bsd_write(1, b" switched=1024x768->1440x900->");
    write_u64_dec(1, final_w as u64);
    bsd_write(1, b"x");
    write_u64_dec(1, final_h as u64);
    bsd_write(1, b" switches=");
    write_u64_dec(1, switches as u64);
    bsd_write(1, b" flips=");
    write_u64_dec(1, flips as u64);
    bsd_write(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
