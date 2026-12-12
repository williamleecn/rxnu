#![no_std]
#![no_main]

//! `/usr/bin/coalitionctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M68 (`v12.3.0`) Darwin `coalition` (`#458`/`#459`/`#532`) & `persona` (`#494`):
//! 1. `#458 coalition(CREATE)`, `fork()` + `wait4()` child membership accounting (`tasks_started = 2`,
//!    `tasks_exited = 1`), `#459 coalition_info(RESOURCE_USAGE)` (`368`B `phys_footprint >= 4096`),
//!    `TERMINATE`, and `REAP`.
//! 2. `#494 persona`: `PERSONA_OP_ALLOC` (`348`B `kpersona_info` v2), `PERSONA_OP_INFO`,
//!    `PERSONA_OP_FIND`, `PERSONA_OP_DEALLOC`, and `sysctl kern.coalition_persona_summary` (`[1, 149]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_FORK: u32 = 2;
const SYS_WRITE: u32 = 4;
const SYS_WAIT4: u32 = 7;
const SYS_SYSCTL: u32 = 202;
const SYS_COALITION: u32 = 458;
const SYS_COALITION_INFO: u32 = 459;
const SYS_PERSONA: u32 = 494;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call coalitionctl_entry",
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

fn write_u64_dec(buf: &mut [u8], pos: &mut usize, mut u: u64) {
    if u == 0 {
        buf[*pos] = b'0';
        *pos += 1;
        return;
    }
    let mut tmp = [0u8; 24];
    let mut n = 0;
    while u > 0 {
        tmp[n] = b'0' + (u % 10) as u8;
        u /= 10;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        buf[*pos] = tmp[n];
        *pos += 1;
    }
}

#[no_mangle]
pub unsafe extern "C" fn coalitionctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mut cid: u64 = 0;
    if bsd_syscall6(SYS_COALITION, 1, (&mut cid as *mut u64) as u64, 0x411, 0, 0, 0).is_err()
        || cid < 2
    {
        write_all(2, b"coalitionctl: coalition create failed\n");
        return 1;
    }

    let cname = b"com.rxnu.m68.live\0";
    let _ = bsd_syscall6(
        SYS_COALITION_INFO,
        2,
        (&cid as *const u64) as u64,
        cname.as_ptr() as u64,
        cname.len() as u64,
        0,
        0,
    );

    // Fork a child inside this coalition and reap it so `tasks_started == 2` and `tasks_exited == 1`!
    let Ok((cpid, is_child)) = bsd_syscall6(SYS_FORK, 0, 0, 0, 0, 0, 0) else {
        return 2;
    };
    if is_child != 0 || cpid == 0 {
        let _ = bsd_syscall6(SYS_EXIT, 0, 0, 0, 0, 0, 0);
    }
    let mut st: i32 = 0;
    let _ = bsd_syscall6(SYS_WAIT4, cpid, (&mut st as *mut i32) as u64, 0, 0, 0, 0);

    let mut cru = [0u8; 368];
    let mut cru_sz: usize = 368;
    if bsd_syscall6(
        SYS_COALITION_INFO,
        1,
        (&cid as *const u64) as u64,
        cru.as_mut_ptr() as u64,
        (&mut cru_sz as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 3;
    }
    let started = u64::from_le_bytes([cru[0], cru[1], cru[2], cru[3], cru[4], cru[5], cru[6], cru[7]]);
    let exited = u64::from_le_bytes([cru[8], cru[9], cru[10], cru[11], cru[12], cru[13], cru[14], cru[15]]);
    let footprint = u64::from_le_bytes([
        cru[312], cru[313], cru[314], cru[315], cru[316], cru[317], cru[318], cru[319],
    ]);
    if started != 2 || exited != 1 || footprint < 4096 {
        write_all(2, b"coalitionctl: resource usage mismatch\n");
        return 4;
    }

    if bsd_syscall6(SYS_COALITION, 2, (&cid as *const u64) as u64, 0, 0, 0, 0).is_err()
        || bsd_syscall6(SYS_COALITION, 3, (&cid as *const u64) as u64, 0, 0, 0, 0).is_err()
    {
        return 5;
    }

    // `#494 persona`: allocate 348-byte v2 persona (`uid = 508`), query `INFO`, `DEALLOC`!
    let mut kp_in = [0u8; 348];
    kp_in[0..4].copy_from_slice(&2u32.to_le_bytes());
    kp_in[8..12].copy_from_slice(&8i32.to_le_bytes()); // PERSONA_ENTERPRISE
    kp_in[88..88 + 16].copy_from_slice(b"com.rxnu.persona");
    kp_in[344..348].copy_from_slice(&508u32.to_le_bytes());
    let mut pers_id: u32 = 0;
    if bsd_syscall6(
        SYS_PERSONA,
        1,
        0,
        kp_in.as_ptr() as u64,
        (&mut pers_id as *mut u32) as u64,
        0,
        0,
    )
    .is_err()
        || pers_id < 1001
    {
        return 6;
    }

    let mut kp_out = [0u8; 348];
    kp_out[0..4].copy_from_slice(&2u32.to_le_bytes());
    if bsd_syscall6(
        SYS_PERSONA,
        5,
        0,
        kp_out.as_mut_ptr() as u64,
        (&mut pers_id as *mut u32) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 7;
    }
    let got_uid = u32::from_le_bytes([kp_out[344], kp_out[345], kp_out[346], kp_out[347]]);
    if got_uid != 508 {
        return 7;
    }
    if bsd_syscall6(
        SYS_PERSONA,
        3,
        0,
        0,
        (&pers_id as *const u32) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 8;
    }

    let mib: [i32; 2] = [1, 149];
    let mut sbuf = [0u8; 256];
    let mut slen = sbuf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sbuf.as_mut_ptr() as u64,
        (&mut slen as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        return 9;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"coalitionctl: cid=");
    write_u64_dec(&mut line, &mut p, cid);
    append_bytes(&mut line, &mut p, b" tasks=");
    write_u64_dec(&mut line, &mut p, started);
    append_bytes(&mut line, &mut p, b"/");
    write_u64_dec(&mut line, &mut p, exited);
    append_bytes(&mut line, &mut p, b" footprint_kb=");
    write_u64_dec(&mut line, &mut p, footprint / 1024);
    append_bytes(&mut line, &mut p, b" persona_id=");
    write_u64_dec(&mut line, &mut p, pers_id as u64);
    append_bytes(&mut line, &mut p, b" persona_uid=");
    write_u64_dec(&mut line, &mut p, got_uid as u64);
    append_bytes(&mut line, &mut p, b" status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {}
}
