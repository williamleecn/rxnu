#![no_std]
#![no_main]

//! `/usr/bin/ktrace_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Darwin `kdebug` (`#177 kdebug_typefilter`, `#178 kdebug_trace_string`,
//! `#179 kdebug_trace64`, `#180 kdebug_trace`, `CTL_KERN` `KERN_KDEBUG` `[1, 24]` 64-byte LP64 `kd_buf`
//! Ring Buffer, `KERN_KDTHRMAP`, and live BSD/Mach syscall tracepoints) (`Stage M59` — `v10.4.0`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_GETPID: u32 = 20;
const SYS_KDEBUG_TYPEFILTER: u32 = 177;
const SYS_KDEBUG_TRACE_STRING: u32 = 178;
const SYS_KDEBUG_TRACE64: u32 = 179;
const SYS_KDEBUG_TRACE: u32 = 180;
const SYS_SYSCTL: u32 = 202;

const MACH_TRAP_TASK_SELF: u32 = 28;

const CTL_KERN: i32 = 1;
const KERN_KDEBUG: i32 = 24;
const KERN_KDENABLE: i32 = 3;
const KERN_KDSETBUF: i32 = 4;
const KERN_KDGETBUF: i32 = 5;
const KERN_KDSETUP: i32 = 6;
const KERN_KDREMOVE: i32 = 7;
const KERN_KDREADTR: i32 = 10;
const KERN_KDTHRMAP: i32 = 12;

const DBG_MACH: u32 = 1;
const DBG_BSD: u32 = 4;
const DBG_APPS: u32 = 33;
const DBG_EXCP_SC: u32 = 0x0C;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call ktrace_lite_entry",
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

#[inline(always)]
unsafe fn mach_task_self() -> u32 {
    let mut rax: u64 = 0x0100_0000u64 | (MACH_TRAP_TASK_SELF as u64);
    asm!(
        "syscall",
        inout("rax") rax,
        out("rcx") _,
        out("r11") _,
        options(nostack),
    );
    rax as u32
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
        buf[i] = b'0' + ((val % 10) as u8);
        val /= 10;
    }
    unsafe { bsd_write(fd, &buf[i..20]) };
}

#[inline]
const fn kdbg_eventid(class: u32, subclass: u32, code: u32) -> u32 {
    ((class & 0xFF) << 24) | ((subclass & 0xFF) << 16) | ((code & 0x3FFF) << 2)
}

unsafe fn sysctl_kdebug(mib: &[i32], oldp: u64, oldlenp: u64) -> Result<u64, u64> {
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        mib.len() as u64,
        oldp,
        oldlenp,
        0,
        0,
    )
}

static mut TRACE_READ_BUF: [u8; 16384] = [0u8; 16384];
static mut THRMAP_BUF: [u8; 2048] = [0u8; 2048];

#[no_mangle]
pub unsafe extern "C" fn ktrace_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#177 kdebug_typefilter(&tf_va, &tf_sz)`
    let mut tf_va: u64 = 0;
    let mut tf_sz: u64 = 0;
    if bsd_syscall6(
        SYS_KDEBUG_TYPEFILTER,
        (&mut tf_va as *mut u64) as u64,
        (&mut tf_sz as *mut u64) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
        || tf_va == 0
        || tf_sz != 8192
    {
        bsd_write(2, b"ktrace_lite: kdebug_typefilter failed\n");
        return 1;
    }
    let first_byte = *(tf_va as *const u8);
    if first_byte != 0xFF {
        bsd_write(2, b"ktrace_lite: unexpected typefilter byte\n");
        return 2;
    }

    // 2. Setup `KERN_KDEBUG` (`[1, 24, ...]`) ring buffer of 2048 `kd_buf` events
    let _ = sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDREMOVE], 0, 0);
    if sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDSETBUF, 2048], 0, 0).is_err() {
        return 3;
    }
    if sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDSETUP], 0, 0).is_err() {
        return 4;
    }
    let mut kinfo = [0u8; 20];
    let mut kinfo_len: u64 = 20;
    if sysctl_kdebug(
        &[CTL_KERN, KERN_KDEBUG, KERN_KDGETBUF],
        kinfo.as_mut_ptr() as u64,
        (&mut kinfo_len as *mut u64) as u64,
    )
    .is_err()
    {
        return 5;
    }
    let nkdbufs = i32::from_le_bytes([kinfo[0], kinfo[1], kinfo[2], kinfo[3]]);
    if nkdbufs != 2048 {
        return 6;
    }

    // 3. Enable live tracing (`KERN_KDENABLE = 1`)
    if sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDENABLE, 1], 0, 0).is_err() {
        return 7;
    }

    // 4. Emit signpost string (`#178`), 64-bit tracepoint (`#179`), legacy tracepoint (`#180`),
    //    live BSD `getpid` (`#20`), and live Mach `mach_task_self` (`#28`)!
    let str_code = kdbg_eventid(DBG_APPS, 1, 0x42);
    let str_id = match bsd_syscall6(
        SYS_KDEBUG_TRACE_STRING,
        str_code as u64,
        0,
        b"RXNU_M59_SIGNPOST\0".as_ptr() as u64,
        0,
        0,
        0,
    ) {
        Ok(id) => id,
        Err(_) => return 8,
    };
    let sp64_code = kdbg_eventid(DBG_APPS, 1, 0x99);
    let _ = bsd_syscall6(
        SYS_KDEBUG_TRACE64,
        sp64_code as u64,
        0x1111_2222_3333_4444,
        0x5555_6666_7777_8888,
        0x99,
        0xAA,
        0,
    );
    let sp32_code = kdbg_eventid(DBG_APPS, 1, 0x9A) | 1;
    let _ = bsd_syscall6(SYS_KDEBUG_TRACE, sp32_code as u64, 0xCAFE_5900, 0, 0, 0, 0);
    let _ = bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0);
    let _ = mach_task_self();

    // 5. Disable tracing & read back 64-byte `kd_buf` events + thread map
    let _ = sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDENABLE, 0], 0, 0);
    let buf_ptr = core::ptr::addr_of_mut!(TRACE_READ_BUF) as *mut u8;
    let mut read_sz_or_cnt: u64 = 16384;
    if sysctl_kdebug(
        &[CTL_KERN, KERN_KDEBUG, KERN_KDREADTR],
        buf_ptr as u64,
        (&mut read_sz_or_cnt as *mut u64) as u64,
    )
    .is_err()
    {
        return 9;
    }
    let events_cnt = read_sz_or_cnt as usize;

    let thrmap_ptr = core::ptr::addr_of_mut!(THRMAP_BUF) as *mut u8;
    let mut thrmap_bytes: u64 = 2048;
    let _ = sysctl_kdebug(
        &[CTL_KERN, KERN_KDEBUG, KERN_KDTHRMAP],
        thrmap_ptr as u64,
        (&mut thrmap_bytes as *mut u64) as u64,
    );
    let thrmap_entries = (thrmap_bytes as usize) / 32;

    let _ = sysctl_kdebug(&[CTL_KERN, KERN_KDEBUG, KERN_KDREMOVE], 0, 0);

    let mut found_signpost = false;
    let mut found_str = false;
    let mut found_bsd_getpid = false;
    let mut found_mach_self = false;

    let raw_slice = core::slice::from_raw_parts(buf_ptr, events_cnt.min(256) * 64);
    for ev in raw_slice.chunks_exact(64) {
        let arg1 = u64::from_le_bytes([ev[8], ev[9], ev[10], ev[11], ev[12], ev[13], ev[14], ev[15]]);
        let tid = u64::from_le_bytes([ev[40], ev[41], ev[42], ev[43], ev[44], ev[45], ev[46], ev[47]]);
        let debugid = u32::from_le_bytes([ev[48], ev[49], ev[50], ev[51]]);
        let ev_base = debugid & 0xFFFF_FFFC;
        if ev_base == sp64_code && arg1 == 0x1111_2222_3333_4444 && tid != 0 {
            found_signpost = true;
        }
        if ev_base == str_code && arg1 == str_id {
            found_str = true;
        }
        if ev_base == kdbg_eventid(DBG_BSD, DBG_EXCP_SC, SYS_GETPID) {
            found_bsd_getpid = true;
        }
        if ev_base == kdbg_eventid(DBG_MACH, DBG_EXCP_SC, MACH_TRAP_TASK_SELF) {
            found_mach_self = true;
        }
    }

    if str_id == 0
        || events_cnt < 5
        || !found_signpost
        || !found_str
        || !found_bsd_getpid
        || !found_mach_self
        || thrmap_entries == 0
    {
        bsd_write(2, b"ktrace_lite: trace event verification failed\n");
        return 10;
    }

    bsd_write(1, b"ktrace_lite: typefilter_sz=");
    write_u64_dec(1, tf_sz);
    bsd_write(1, b" nkdbufs=");
    write_u64_dec(1, nkdbufs as u64);
    bsd_write(1, b" str_id=");
    write_u64_dec(1, str_id);
    bsd_write(1, b" events=");
    write_u64_dec(1, events_cnt as u64);
    bsd_write(1, b" signpost=OK bsd_sc=OK mach_sc=OK thrmap=");
    write_u64_dec(1, thrmap_entries as u64);
    bsd_write(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe {
        bsd_write(2, b"ktrace_lite: panic\n");
        let _ = bsd_syscall6(1, 99, 0, 0, 0, 0, 0);
    }
    loop {}
}
