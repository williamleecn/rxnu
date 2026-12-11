#![no_std]
#![no_main]

//! `/usr/bin/audioctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising `/dev/dsp` (`SNDCTL_DSP_GETFMTS`, `SNDCTL_DSP_SETFMT`, `SNDCTL_DSP_CHANNELS`,
//! `SNDCTL_DSP_SPEED`, `SNDCTL_DSP_GETOSPACE`, 8 KiB 48 kHz 16-bit Stereo PCM DMA playback,
//! `SNDCTL_DSP_SYNC`, and `SNDCTL_DSP_GETOPTR` hardware `LPIB` telemetry) (`Stage M53` — `v9.3.0`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;

const O_RDWR: u64 = 0x0002;

const AFMT_S16_LE: i32 = 0x0010;
const SNDCTL_DSP_SYNC: u64 = 0x2000_5001;
const SNDCTL_DSP_SPEED: u64 = 0xC004_5002;
const SNDCTL_DSP_SETFMT: u64 = 0xC004_5005;
const SNDCTL_DSP_CHANNELS: u64 = 0xC004_5006;
const SNDCTL_DSP_GETFMTS: u64 = 0x4004_500B;
const SNDCTL_DSP_GETOSPACE: u64 = 0x4010_500C;
const SNDCTL_DSP_GETOPTR: u64 = 0x400C_5011;

#[repr(C)]
struct AudioBufInfo {
    fragments: i32,
    fragstotal: i32,
    fragsize: i32,
    bytes: i32,
}

#[repr(C)]
struct CountInfo {
    bytes: i32,
    blocks: i32,
    ptr: i32,
}

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call audioctl_entry",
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
unsafe fn bsd_write(fd: i32, bytes: &[u8]) -> Result<usize, u64> {
    bsd_syscall6(
        SYS_WRITE,
        fd as u64,
        bytes.as_ptr() as u64,
        bytes.len() as u64,
        0,
        0,
        0,
    )
    .map(|n| n as usize)
}

fn write_u64_dec(fd: i32, mut val: u64) {
    let mut buf = [0u8; 20];
    if val == 0 {
        let _ = unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut i = 20usize;
    while val > 0 {
        i -= 1;
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
    }
    let _ = unsafe { bsd_write(fd, &buf[i..20]) };
}

fn write_u32_hex(fd: i32, mut val: u32) {
    let hex = b"0123456789abcdef";
    let _ = unsafe { bsd_write(fd, b"0x") };
    if val == 0 {
        let _ = unsafe { bsd_write(fd, b"0") };
        return;
    }
    let mut buf = [0u8; 8];
    let mut i = 8usize;
    while val > 0 {
        i -= 1;
        buf[i] = hex[(val & 0xF) as usize];
        val >>= 4;
    }
    let _ = unsafe { bsd_write(fd, &buf[i..8]) };
}

#[no_mangle]
pub unsafe extern "C" fn audioctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let dev_path = b"/dev/dsp\0";
    let fd = match bsd_syscall6(SYS_OPEN, dev_path.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(v) => v as i32,
        Err(_) => {
            let _ = bsd_write(2, b"audioctl: failed to open /dev/dsp\n");
            return 1;
        }
    };

    let mut fmts: i32 = 0;
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        SNDCTL_DSP_GETFMTS,
        (&mut fmts as *mut i32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || (fmts & AFMT_S16_LE) == 0
    {
        let _ = bsd_write(2, b"audioctl: SNDCTL_DSP_GETFMTS failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 2;
    }

    let mut fmt: i32 = AFMT_S16_LE;
    let mut ch: i32 = 2;
    let mut rate: i32 = 48_000;
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        SNDCTL_DSP_SETFMT,
        (&mut fmt as *mut i32) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_IOCTL,
            fd as u64,
            SNDCTL_DSP_CHANNELS,
            (&mut ch as *mut i32) as u64,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_IOCTL,
            fd as u64,
            SNDCTL_DSP_SPEED,
            (&mut rate as *mut i32) as u64,
            0,
            0,
            0,
        )
        .is_err()
    {
        let _ = bsd_write(2, b"audioctl: format/channel/speed negotiation failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 3;
    }

    let mut ospace = AudioBufInfo {
        fragments: 0,
        fragstotal: 0,
        fragsize: 0,
        bytes: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        SNDCTL_DSP_GETOSPACE,
        (&mut ospace as *mut AudioBufInfo) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_write(2, b"audioctl: SNDCTL_DSP_GETOSPACE failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 4;
    }

    // Synthesize 8,192 bytes (2 x 4,096 B chunks = 2,048 stereo 16-bit frames) 440 Hz triangle tone
    let mut chunk = [0u8; 4096];
    let period = 108usize;
    let half = period / 2;
    let amp: i32 = 14_000;
    for idx in 0..(chunk.len() / 4) {
        let phase = idx % period;
        let sample = if phase < half {
            -amp + ((2 * amp * (phase as i32)) / (half as i32))
        } else {
            amp - ((2 * amp * ((phase - half) as i32)) / (half as i32))
        };
        let l = (sample as i16).to_le_bytes();
        let r = ((-sample) as i16).to_le_bytes();
        let b = idx * 4;
        chunk[b] = l[0];
        chunk[b + 1] = l[1];
        chunk[b + 2] = r[0];
        chunk[b + 3] = r[1];
    }

    let mut written_total = 0usize;
    for _ in 0..2 {
        match bsd_write(fd, &chunk) {
            Ok(n) => written_total += n,
            Err(_) => {
                let _ = bsd_write(2, b"audioctl: /dev/dsp PCM write failed\n");
                let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
                return 5;
            }
        }
    }

    let _ = bsd_syscall6(SYS_IOCTL, fd as u64, SNDCTL_DSP_SYNC, 0, 0, 0, 0);
    let mut optr = CountInfo {
        bytes: 0,
        blocks: 0,
        ptr: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd as u64,
        SNDCTL_DSP_GETOPTR,
        (&mut optr as *mut CountInfo) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_write(2, b"audioctl: SNDCTL_DSP_GETOPTR failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        return 6;
    }
    let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);

    let _ = bsd_write(1, b"audioctl: rate=");
    write_u64_dec(1, rate as u64);
    let _ = bsd_write(1, b" ch=");
    write_u64_dec(1, ch as u64);
    let _ = bsd_write(1, b" fmt=");
    write_u32_hex(1, fmt as u32);
    let _ = bsd_write(1, b" frag=");
    write_u64_dec(1, ospace.fragstotal as u64);
    let _ = bsd_write(1, b"x");
    write_u64_dec(1, ospace.fragsize as u64);
    let _ = bsd_write(1, b" written=");
    write_u64_dec(1, written_total as u64);
    let _ = bsd_write(1, b" total_dma=");
    write_u64_dec(1, optr.bytes.max(0) as u64);
    let _ = bsd_write(1, b" hw_lpib=");
    write_u64_dec(1, optr.ptr.max(0) as u64);
    let _ = bsd_write(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
