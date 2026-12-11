#![no_std]
#![no_main]

//! `/usr/bin/rlimitctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising live kernel `getrlimit`/`setrlimit` enforcement (`RLIMIT_NOFILE -> EMFILE`,
//! `RLIMIT_FSIZE -> EFBIG + SIGXFSZ`, `RLIMIT_AS -> ENOMEM`), `proc_pid_rusage` (`RUSAGE_INFO_V6`),
//! Mach Task `ledger` (`#373` `LEDGER_INFO`/`LEDGER_LIMIT`/`LEDGER_ENTRY_INFO`), and Darwin Jetsam
//! `memorystatus_control` (`#440`/`#453`/`#534`) (`Stage M55` — `v10.0.0` GA).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_UNLINK: u32 = 10;
const SYS_GETPID: u32 = 20;
const SYS_SIGPROCMASK: u32 = 48;
const SYS_SIGPENDING: u32 = 52;
const SYS_GETRLIMIT: u32 = 194;
const SYS_SETRLIMIT: u32 = 195;
const SYS_MMAP: u32 = 197;
const SYS_PROC_INFO: u32 = 336;
const SYS_LEDGER: u32 = 373;
const SYS_MEMORYSTATUS_CONTROL: u32 = 440;
const SYS_MEMORYSTATUS_GET_LEVEL: u32 = 453;
const SYS_MEMORYSTATUS_AVAILABLE_MEMORY: u32 = 534;

const O_RDONLY: u64 = 0x0000;
const O_RDWR: u64 = 0x0002;
const O_CREAT: u64 = 0x0200;
const O_TRUNC: u64 = 0x0400;

const RLIMIT_FSIZE: u64 = 1 | 0x1000;
const RLIMIT_AS: u64 = 5 | 0x1000;
const RLIMIT_NOFILE: u64 = 8 | 0x1000;
const RLIM_INFINITY: u64 = 0x7FFF_FFFF_FFFF_FFFF;

const SIG_BLOCK: u64 = 1;
const SIGXFSZ_BIT: u32 = 1 << (25 - 1);

const ERRNO_ENOMEM: u64 = 12;
const ERRNO_EMFILE: u64 = 24;
const ERRNO_EFBIG: u64 = 27;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rlimitctl_entry",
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

unsafe fn get_rlim(res: u64) -> Result<(u64, u64), i32> {
    let mut rl = [0u8; 16];
    bsd_syscall6(SYS_GETRLIMIT, res, rl.as_mut_ptr() as u64, 0, 0, 0, 0).map_err(|_| 1)?;
    Ok((
        u64::from_le_bytes([rl[0], rl[1], rl[2], rl[3], rl[4], rl[5], rl[6], rl[7]]),
        u64::from_le_bytes([rl[8], rl[9], rl[10], rl[11], rl[12], rl[13], rl[14], rl[15]]),
    ))
}

unsafe fn set_rlim(res: u64, cur: u64, max: u64) -> Result<(), i32> {
    let mut rl = [0u8; 16];
    rl[0..8].copy_from_slice(&cur.to_le_bytes());
    rl[8..16].copy_from_slice(&max.to_le_bytes());
    bsd_syscall6(SYS_SETRLIMIT, res, rl.as_ptr() as u64, 0, 0, 0, 0)
        .map(|_| ())
        .map_err(|_| 2)
}

#[no_mangle]
pub unsafe extern "C" fn rlimitctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let pid = match bsd_syscall6(SYS_GETPID, 0, 0, 0, 0, 0, 0) {
        Ok(p) => p as u32,
        Err(_) => return 1,
    };

    // 1. Live RLIMIT_NOFILE enforcement (cur=5 -> fds 0,1,2,3,4 ok, 6th open -> EMFILE=24)
    let Ok((orig_nf_cur, orig_nf_max)) = get_rlim(RLIMIT_NOFILE) else {
        return 2;
    };
    if set_rlim(RLIMIT_NOFILE, 5, orig_nf_max).is_err() {
        return 3;
    }
    let null_p = b"/dev/null\0";
    let mut opened = [-1i32; 8];
    let mut open_cnt = 0usize;
    let mut emfile_err = 0u64;
    for slot in &mut opened {
        match bsd_syscall6(SYS_OPEN, null_p.as_ptr() as u64, O_RDONLY, 0, 0, 0, 0) {
            Ok(fd) => {
                *slot = fd as i32;
                open_cnt += 1;
            }
            Err(e) => {
                emfile_err = e;
                break;
            }
        }
    }
    for &fd in &opened[..open_cnt] {
        if fd >= 0 {
            let _ = bsd_syscall6(SYS_CLOSE, fd as u64, 0, 0, 0, 0, 0);
        }
    }
    let _ = set_rlim(RLIMIT_NOFILE, orig_nf_cur, orig_nf_max);
    if emfile_err != ERRNO_EMFILE {
        bsd_write(2, b"rlimitctl: RLIMIT_NOFILE did not return EMFILE\n");
        return 4;
    }

    // 2. Live RLIMIT_FSIZE enforcement (cur=16 -> 16B ok, +8B -> EFBIG=27 + pending SIGXFSZ=25)
    let mask_in: u32 = SIGXFSZ_BIT;
    let _ = bsd_syscall6(
        SYS_SIGPROCMASK,
        SIG_BLOCK,
        (&mask_in as *const u32) as u64,
        0,
        0,
        0,
        0,
    );
    if set_rlim(RLIMIT_FSIZE, 16, RLIM_INFINITY).is_err() {
        return 5;
    }
    let tmp_p = b"/tmp/m55_rlimit_fsize.bin\0";
    let ffd = match bsd_syscall6(
        SYS_OPEN,
        tmp_p.as_ptr() as u64,
        O_RDWR | O_CREAT | O_TRUNC,
        0o644,
        0,
        0,
        0,
    ) {
        Ok(v) => v as i32,
        Err(_) => {
            let _ = set_rlim(RLIMIT_FSIZE, RLIM_INFINITY, RLIM_INFINITY);
            return 6;
        }
    };
    let payload16 = [b'R'; 16];
    let ok16 = bsd_syscall6(
        SYS_WRITE,
        ffd as u64,
        payload16.as_ptr() as u64,
        16,
        0,
        0,
        0,
    )
    .is_ok();
    let efbig_err = match bsd_syscall6(
        SYS_WRITE,
        ffd as u64,
        payload16.as_ptr() as u64,
        8,
        0,
        0,
        0,
    ) {
        Ok(_) => 0,
        Err(e) => e,
    };
    let _ = bsd_syscall6(SYS_CLOSE, ffd as u64, 0, 0, 0, 0, 0);
    let _ = set_rlim(RLIMIT_FSIZE, RLIM_INFINITY, RLIM_INFINITY);
    let _ = bsd_syscall6(SYS_UNLINK, tmp_p.as_ptr() as u64, 0, 0, 0, 0, 0);
    let mut pend_mask: u32 = 0;
    let _ = bsd_syscall6(
        SYS_SIGPENDING,
        (&mut pend_mask as *mut u32) as u64,
        0,
        0,
        0,
        0,
        0,
    );
    let sigxfsz_seen = u64::from((pend_mask & SIGXFSZ_BIT) != 0);
    if !ok16 || efbig_err != ERRNO_EFBIG || sigxfsz_seen == 0 {
        bsd_write(2, b"rlimitctl: RLIMIT_FSIZE/SIGXFSZ check failed\n");
        return 7;
    }

    // 3. Live RLIMIT_AS enforcement (cur=65536 -> 1 MiB mmap -> ENOMEM=12)
    if set_rlim(RLIMIT_AS, 65_536, RLIM_INFINITY).is_err() {
        return 8;
    }
    let enomem_err = match bsd_syscall6(
        SYS_MMAP,
        0,
        1_048_576,
        0x3,    // PROT_READ | PROT_WRITE
        0x1002, // MAP_ANON | MAP_PRIVATE
        u64::MAX,
        0,
    ) {
        Ok(_) => 0,
        Err(e) => e,
    };
    let _ = set_rlim(RLIMIT_AS, RLIM_INFINITY, RLIM_INFINITY);
    if enomem_err != ERRNO_ENOMEM {
        bsd_write(2, b"rlimitctl: RLIMIT_AS did not return ENOMEM\n");
        return 9;
    }

    // 4. `proc_pid_rusage` (`#336`, `callnum = 9`, `RUSAGE_INFO_V6 = 6`, 464 bytes)
    let mut rusage_v6 = [0u8; 464];
    if bsd_syscall6(
        SYS_PROC_INFO,
        9,
        pid as u64,
        6,
        0,
        rusage_v6.as_mut_ptr() as u64,
        0,
    )
    .is_err()
    {
        bsd_write(2, b"rlimitctl: proc_pid_rusage RUSAGE_INFO_V6 failed\n");
        return 10;
    }
    let resident_b = u64::from_le_bytes([
        rusage_v6[64],
        rusage_v6[65],
        rusage_v6[66],
        rusage_v6[67],
        rusage_v6[68],
        rusage_v6[69],
        rusage_v6[70],
        rusage_v6[71],
    ]);
    let footprint_b = u64::from_le_bytes([
        rusage_v6[72],
        rusage_v6[73],
        rusage_v6[74],
        rusage_v6[75],
        rusage_v6[76],
        rusage_v6[77],
        rusage_v6[78],
        rusage_v6[79],
    ]);
    let logical_wr = u64::from_le_bytes([
        rusage_v6[272],
        rusage_v6[273],
        rusage_v6[274],
        rusage_v6[275],
        rusage_v6[276],
        rusage_v6[277],
        rusage_v6[278],
        rusage_v6[279],
    ]);
    if resident_b == 0 || footprint_b == 0 || logical_wr < 16 {
        bsd_write(2, b"rlimitctl: unexpected zero rusage_info_v6 telemetry\n");
        return 11;
    }

    // 5. Mach Task `ledger` (`#373`: LEDGER_INFO=0, LEDGER_LIMIT=3, LEDGER_ENTRY_INFO=1)
    let mut linfo = [0u8; 48];
    if bsd_syscall6(SYS_LEDGER, 0, pid as u64, linfo.as_mut_ptr() as u64, 0, 0, 0).is_err() {
        return 12;
    }
    let ledger_entries = i64::from_le_bytes([
        linfo[40], linfo[41], linfo[42], linfo[43], linfo[44], linfo[45], linfo[46], linfo[47],
    ]);
    let mut llim = [0u8; 48];
    let lname = b"phys_footprint";
    llim[0..lname.len()].copy_from_slice(lname);
    llim[32..40].copy_from_slice(&(134_217_728u64).to_le_bytes()); // 128 MiB
    if bsd_syscall6(SYS_LEDGER, 3, pid as u64, llim.as_ptr() as u64, 0, 0, 0).is_err() {
        return 13;
    }
    let mut lcnt: i32 = 5;
    let mut lents = [0u8; 5 * 48];
    if bsd_syscall6(
        SYS_LEDGER,
        1,
        pid as u64,
        lents.as_mut_ptr() as u64,
        (&mut lcnt as *mut i32) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 14;
    }
    let fp_lim = u64::from_le_bytes([
        lents[2 * 48 + 24],
        lents[2 * 48 + 25],
        lents[2 * 48 + 26],
        lents[2 * 48 + 27],
        lents[2 * 48 + 28],
        lents[2 * 48 + 29],
        lents[2 * 48 + 30],
        lents[2 * 48 + 31],
    ]);
    if ledger_entries != 5 || fp_lim != 134_217_728 {
        return 15;
    }

    // 6. Jetsam `memorystatus_control` (`#440`), `memorystatus_get_level` (`#453`), `memorystatus_available_memory` (`#534`)
    let mut prio_props = [0u8; 16];
    prio_props[0..4].copy_from_slice(&100i32.to_le_bytes()); // JETSAM_PRIORITY_FOREGROUND = 100
    prio_props[8..16].copy_from_slice(&0x1000_55u64.to_le_bytes());
    if bsd_syscall6(
        SYS_MEMORYSTATUS_CONTROL,
        2, // MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES
        pid as u64,
        0,
        prio_props.as_ptr() as u64,
        16,
        0,
    )
    .is_err()
    {
        return 16;
    }
    let mut plist = [0u8; 24];
    if bsd_syscall6(
        SYS_MEMORYSTATUS_CONTROL,
        1, // MEMORYSTATUS_CMD_GET_PRIORITY_LIST
        pid as u64,
        0,
        plist.as_mut_ptr() as u64,
        24,
        0,
    )
    .is_err()
    {
        return 17;
    }
    let got_prio = i32::from_le_bytes([plist[4], plist[5], plist[6], plist[7]]);
    let mut mem_level: u32 = 0;
    if bsd_syscall6(
        SYS_MEMORYSTATUS_GET_LEVEL,
        (&mut mem_level as *mut u32) as u64,
        0,
        0,
        0,
        0,
        0,
    )
    .is_err()
    {
        return 18;
    }
    let avail_bytes = bsd_syscall6(SYS_MEMORYSTATUS_AVAILABLE_MEMORY, 0, 0, 0, 0, 0, 0).unwrap_or(0);
    if got_prio != 100 || mem_level == 0 || avail_bytes < 256 * 1024 * 1024 {
        return 19;
    }

    bsd_write(1, b"rlimitctl: nofile_emfile=");
    write_u64_dec(1, emfile_err);
    bsd_write(1, b" fsize_efbig=");
    write_u64_dec(1, efbig_err);
    bsd_write(1, b" sigxfsz=");
    write_u64_dec(1, sigxfsz_seen);
    bsd_write(1, b" as_enomem=");
    write_u64_dec(1, enomem_err);
    bsd_write(1, b" rusage_v6_res=");
    write_u64_dec(1, resident_b);
    bsd_write(1, b" footprint=");
    write_u64_dec(1, footprint_b);
    bsd_write(1, b" ledger_entries=");
    write_u64_dec(1, ledger_entries as u64);
    bsd_write(1, b" jetsam_prio=");
    write_u64_dec(1, got_prio as u64);
    bsd_write(1, b" avail_mb=");
    write_u64_dec(1, avail_bytes / (1024 * 1024));
    bsd_write(1, b" status=OK\n");
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
