#![no_std]
#![no_main]

//! `/usr/bin/eventlinkctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M86 (`v16.1.0`) Darwin Paired Mach Eventlink Real-Time Thread Handoff IPC
//! (`#496 mach_eventlink_signal`, `#497 mach_eventlink_wait_until`, `#498 mach_eventlink_signal_wait_until`),
//! `/dev/eventlink` (`EVENTLINK_IOC_CREATE_PAIR` / `EVENTLINK_IOC_DESTROY`), & `sysctl [1, 167]`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_MACH_EVENTLINK_SIGNAL: u32 = 496;
const SYS_MACH_EVENTLINK_WAIT_UNTIL: u32 = 497;
const SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL: u32 = 498;

const O_RDWR: u64 = 0x0002;

const KERN_CLOCK_MACH_ABSOLUTE_TIME: u64 = 1;
const MELC_OPTION_NO_COPYIN: u32 = 0x1;
const MELSW_OPTION_NONE: u64 = 0;
const MELSW_OPTION_NO_WAIT: u64 = 0x1;

const EVENTLINK_SIGNAL_COUNT_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
const EVENTLINK_SIGNAL_ERROR_MASK: u64 = 0xFF;
const EVENTLINK_SIGNAL_ERROR_SHIFT: u32 = 56;

const EVENTLINK_ERR_NONE: u8 = 0;
const EVENTLINK_ERR_TIMED_OUT: u8 = 49;

const EVENTLINK_IOC_CREATE_PAIR: u64 = 0xC00C_4511;
const EVENTLINK_IOC_DESTROY: u64 = 0x8004_4512;

const KERN_MACH_EVENTLINK_SUMMARY_OID: i32 = 167;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct EventlinkCreateWire {
    pub option: u32,
    pub out_port_a: u32,
    pub out_port_b: u32,
}

const _: () = assert!(core::mem::size_of::<EventlinkCreateWire>() == 12);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call eventlinkctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[inline(always)]
const fn decode_eventlink_retval(retval: u64) -> (u64, u8) {
    (
        retval & EVENTLINK_SIGNAL_COUNT_MASK,
        ((retval >> EVENTLINK_SIGNAL_ERROR_SHIFT) & EVENTLINK_SIGNAL_ERROR_MASK) as u8,
    )
}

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
        if (i == 0 || haystack[i - 1] == b' ') && &haystack[i..i + key.len()] == key {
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
pub unsafe extern "C" fn eventlinkctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/eventlink` (`O_RDWR`) and allocate a paired Mach Eventlink (`MELC_OPTION_NO_COPYIN`).
    let Ok((ev_fd, _)) = bsd_syscall6(
        SYS_OPEN,
        b"/dev/eventlink\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"eventlinkctl: open(/dev/eventlink) failed\n");
        return 1;
    };

    let mut create_req = EventlinkCreateWire {
        option: MELC_OPTION_NO_COPYIN,
        out_port_a: 0,
        out_port_b: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        ev_fd,
        EVENTLINK_IOC_CREATE_PAIR,
        (&mut create_req as *mut EventlinkCreateWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: EVENTLINK_IOC_CREATE_PAIR failed\n");
        return 2;
    }

    let port_a = create_req.out_port_a;
    let port_b = create_req.out_port_b;
    if port_a == 0 || port_b == 0 || port_a == port_b {
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: invalid eventlink pair ports\n");
        return 3;
    }

    // 2. Call `#497 mach_eventlink_wait_until(port_b, 0, 0, 1, MELSW_OPTION_NO_WAIT)` -> error 49, count 0.
    let Ok((wait_timeout_rv, _)) = bsd_syscall6(
        SYS_MACH_EVENTLINK_WAIT_UNTIL,
        port_b as u64,
        0,
        0,
        KERN_CLOCK_MACH_ABSOLUTE_TIME,
        MELSW_OPTION_NO_WAIT,
        0,
    ) else {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: initial wait_until syscall failed\n");
        return 4;
    };
    let (to_count, to_err) = decode_eventlink_retval(wait_timeout_rv);
    if to_err != EVENTLINK_ERR_TIMED_OUT || to_count != 0 {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: expected TIMED_OUT(49) and count 0\n");
        return 5;
    }

    // 3. Call `#496 mach_eventlink_signal(port_a, 0)` twice, then `#497` on `port_b` -> error 0, count 2.
    for expected in 1..=2u64 {
        let Ok((sig_rv, _)) = bsd_syscall6(SYS_MACH_EVENTLINK_SIGNAL, port_a as u64, 0, 0, 0, 0, 0)
        else {
            let _ = bsd_syscall6(
                SYS_IOCTL,
                ev_fd,
                EVENTLINK_IOC_DESTROY,
                (&port_a as *const u32) as u64,
                0,
                0,
                0,
            );
            let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
            write_all(2, b"eventlinkctl: mach_eventlink_signal(port_a) failed\n");
            return 6;
        };
        let (sig_cnt, sig_err) = decode_eventlink_retval(sig_rv);
        if sig_err != EVENTLINK_ERR_NONE || sig_cnt != expected {
            let _ = bsd_syscall6(
                SYS_IOCTL,
                ev_fd,
                EVENTLINK_IOC_DESTROY,
                (&port_a as *const u32) as u64,
                0,
                0,
                0,
            );
            let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
            write_all(2, b"eventlinkctl: unexpected signal return count/err\n");
            return 7;
        }
    }

    let Ok((wait2_rv, _)) = bsd_syscall6(
        SYS_MACH_EVENTLINK_WAIT_UNTIL,
        port_b as u64,
        0,
        0,
        KERN_CLOCK_MACH_ABSOLUTE_TIME,
        MELSW_OPTION_NONE,
        0,
    ) else {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: wait_until after signal failed\n");
        return 8;
    };
    let (wait2_cnt, wait2_err) = decode_eventlink_retval(wait2_rv);
    if wait2_err != EVENTLINK_ERR_NONE || wait2_cnt != 2 {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: expected wait_until count=2 err=0\n");
        return 9;
    }

    // 4. Pre-signal `port_b -> port_a` (`a_inbound == 1`), then `#498` on `port_a` -> err 0, count 1,
    //    and verify `port_b` now observes `b_inbound == 3` via `#497`.
    let Ok((pre_rv, _)) = bsd_syscall6(SYS_MACH_EVENTLINK_SIGNAL, port_b as u64, 0, 0, 0, 0, 0)
    else {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: pre-signal port_b failed\n");
        return 10;
    };
    let (pre_cnt, pre_err) = decode_eventlink_retval(pre_rv);
    if pre_err != EVENTLINK_ERR_NONE || pre_cnt != 1 {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: pre-signal port_b bad retval\n");
        return 11;
    }

    let Ok((handoff_rv, _)) = bsd_syscall6(
        SYS_MACH_EVENTLINK_SIGNAL_WAIT_UNTIL,
        port_a as u64,
        0,
        0,
        0,
        KERN_CLOCK_MACH_ABSOLUTE_TIME,
        MELSW_OPTION_NONE,
    ) else {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: signal_wait_until failed\n");
        return 12;
    };
    let (ho_cnt, ho_err) = decode_eventlink_retval(handoff_rv);
    if ho_err != EVENTLINK_ERR_NONE || ho_cnt != 1 {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: signal_wait_until bad retval\n");
        return 13;
    }

    let Ok((wait3_rv, _)) = bsd_syscall6(
        SYS_MACH_EVENTLINK_WAIT_UNTIL,
        port_b as u64,
        2,
        0,
        KERN_CLOCK_MACH_ABSOLUTE_TIME,
        MELSW_OPTION_NONE,
        0,
    ) else {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: post-handoff wait_until failed\n");
        return 14;
    };
    let (wait3_cnt, wait3_err) = decode_eventlink_retval(wait3_rv);
    if wait3_err != EVENTLINK_ERR_NONE || wait3_cnt != 3 {
        let _ = bsd_syscall6(
            SYS_IOCTL,
            ev_fd,
            EVENTLINK_IOC_DESTROY,
            (&port_a as *const u32) as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: expected b_inbound == 3 after handoff\n");
        return 15;
    }

    // 5. Destroy pair via `EVENTLINK_IOC_DESTROY` and close `/dev/eventlink`.
    if bsd_syscall6(
        SYS_IOCTL,
        ev_fd,
        EVENTLINK_IOC_DESTROY,
        (&port_a as *const u32) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);
        write_all(2, b"eventlinkctl: EVENTLINK_IOC_DESTROY failed\n");
        return 16;
    }
    let _ = bsd_syscall6(SYS_CLOSE, ev_fd, 0, 0, 0, 0, 0);

    // 6. Query `sysctl [1, 167]` (`kern.mach_eventlink_summary`) and validate telemetry counters.
    let mib: [i32; 2] = [1, KERN_MACH_EVENTLINK_SUMMARY_OID];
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
        write_all(2, b"eventlinkctl: sysctl [1, 167] failed\n");
        return 17;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"created_pairs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"destroyed=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"signals=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"waits=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"handoffs=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"timeouts=").unwrap_or(0) < 1
    {
        write_all(2, b"eventlinkctl: unexpected mach_eventlink_summary counters\n");
        return 18;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"eventlinkctl: pair=OK signal_wait=2 handoff=OK timeout_code=49 ",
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
