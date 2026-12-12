#![no_std]
#![no_main]

//! `/usr/bin/auditctl_lite` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M70 (`v13.0.0` GA) Darwin OpenBSM Security Audit & Kauth `IrqRwLock` Credential Cache:
//! 1. `#358 setaudit_addr` (`48`B `auditinfo_addr` with `AU_ASSIGN_ASID = -1`) & `#357 getaudit_addr`.
//! 2. `#359 auditctl("/private/var/audit/current")`, `#351 auditon` (`A_SETPOLICY`, `A_SETQCTRL`, `A_GETSTAT`),
//!    and `#350 audit` live OpenBSM record ingestion.
//! 3. `#432 audit_session_port` + `#429 audit_session_join` Mach session port roundtrip.
//! 4. `#80 setgroups([0, 20, 80, 701])` + `#79 getgroups` Kauth `IrqRwLock` CoW credential cache &
//!    `sysctl kern.bsm_audit_summary` (`[1, 151]`).

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_WRITE: u32 = 4;
const SYS_GETGROUPS: u32 = 79;
const SYS_SETGROUPS: u32 = 80;
const SYS_SYSCTL: u32 = 202;
const SYS_AUDIT: u32 = 350;
const SYS_AUDITON: u32 = 351;
const SYS_GETAUDIT_ADDR: u32 = 357;
const SYS_SETAUDIT_ADDR: u32 = 358;
const SYS_AUDITCTL: u32 = 359;
const SYS_AUDIT_SESSION_JOIN: u32 = 429;
const SYS_AUDIT_SESSION_PORT: u32 = 432;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call auditctl_lite_entry",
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
pub unsafe extern "C" fn auditctl_lite_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#358 setaudit_addr` (`48`B) with `AU_ASSIGN_ASID (-1)`
    let mut aia = [0u8; 48];
    aia[0..4].copy_from_slice(&501u32.to_le_bytes()); // ai_auid = 501
    aia[4..8].copy_from_slice(&0x1003u32.to_le_bytes());
    aia[8..12].copy_from_slice(&0xFFFFu32.to_le_bytes());
    aia[16..20].copy_from_slice(&4u32.to_le_bytes()); // AU_IPv4
    aia[36..40].copy_from_slice(&(-1i32).to_le_bytes()); // AU_ASSIGN_ASID
    aia[40..48].copy_from_slice(&0x2020u64.to_le_bytes());
    if bsd_syscall6(SYS_SETAUDIT_ADDR, aia.as_mut_ptr() as u64, 48, 0, 0, 0, 0).is_err() {
        write_all(2, b"auditctl_lite: setaudit_addr failed\n");
        return 1;
    }

    let mut got_aia = [0u8; 48];
    if bsd_syscall6(SYS_GETAUDIT_ADDR, got_aia.as_mut_ptr() as u64, 48, 0, 0, 0, 0).is_err() {
        return 2;
    }
    let auid = u32::from_le_bytes([got_aia[0], got_aia[1], got_aia[2], got_aia[3]]);
    let asid = i32::from_le_bytes([got_aia[36], got_aia[37], got_aia[38], got_aia[39]]);
    let flags = u64::from_le_bytes([
        got_aia[40], got_aia[41], got_aia[42], got_aia[43],
        got_aia[44], got_aia[45], got_aia[46], got_aia[47],
    ]);
    if auid != 501 || asid <= 100_000 || (flags & 0x4000) == 0 {
        write_all(2, b"auditctl_lite: getaudit_addr mismatch\n");
        return 3;
    }

    // 2. `#359 auditctl`, `#351 auditon` (`A_SETPOLICY=34`, `A_SETQCTRL=36`, `A_GETSTAT=12`), `#350 audit`
    let trail = b"/private/var/audit/current\0";
    if bsd_syscall6(SYS_AUDITCTL, trail.as_ptr() as u64, 0, 0, 0, 0, 0).is_err() {
        return 4;
    }
    let pol: i32 = 0x1D; // AUDIT_CNT | AUDIT_ARGV | AUDIT_ARGE | AUDIT_SEQ
    if bsd_syscall6(SYS_AUDITON, 34, (&pol as *const i32) as u64, 4, 0, 0, 0).is_err() {
        return 5;
    }
    let qctrl: [i32; 5] = [200, 20, 65536, 20, 15];
    if bsd_syscall6(SYS_AUDITON, 36, qctrl.as_ptr() as u64, 20, 0, 0, 0).is_err() {
        return 6;
    }
    let mut rec = [0u8; 40];
    rec[0] = 0x14;
    rec[1..5].copy_from_slice(&40u32.to_be_bytes());
    rec[5] = 11;
    if bsd_syscall6(SYS_AUDIT, rec.as_ptr() as u64, 40, 0, 0, 0, 0).is_err() {
        return 7;
    }
    let mut st = [0u8; 56];
    if bsd_syscall6(SYS_AUDITON, 12, st.as_mut_ptr() as u64, 56, 0, 0, 0).is_err() {
        return 8;
    }
    let as_audit = i32::from_le_bytes([st[20], st[21], st[22], st[23]]);
    if as_audit < 1 {
        return 9;
    }

    // 3. `#432 audit_session_port` + `#429 audit_session_join`
    let mut sport: u32 = 0;
    if bsd_syscall6(
        SYS_AUDIT_SESSION_PORT,
        asid as u64,
        (&mut sport as *mut u32) as u64,
        0,
        0,
        0,
        0,
    )
    .is_err()
        || sport == 0
    {
        return 10;
    }
    let Ok((joined_asid, _)) = bsd_syscall6(SYS_AUDIT_SESSION_JOIN, sport as u64, 0, 0, 0, 0, 0)
    else {
        return 11;
    };
    if (joined_asid as i32) != asid {
        return 12;
    }

    // 4. Kauth `IrqRwLock` CoW supplementary groups (`#80 setgroups` + `#79 getgroups`)
    let grps_in: [u32; 4] = [0, 20, 80, 701];
    if bsd_syscall6(SYS_SETGROUPS, 4, grps_in.as_ptr() as u64, 0, 0, 0, 0).is_err() {
        return 13;
    }
    let mut grps_out: [u32; 8] = [0; 8];
    let Ok((ng, _)) = bsd_syscall6(SYS_GETGROUPS, 8, grps_out.as_mut_ptr() as u64, 0, 0, 0, 0)
    else {
        return 14;
    };
    if ng != 4 || grps_out[3] != 701 {
        return 15;
    }

    // 5. `sysctl kern.bsm_audit_summary` (`[1, 151]`)
    let mib: [i32; 2] = [1, 151];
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
        return 16;
    }
    let valid_len = sum_len.saturating_sub(1).min(sum_buf.len());

    let mut out = [0u8; 512];
    let mut pos = 0;
    append_bytes(&mut out, &mut pos, b"auditctl_lite: auid=");
    write_u64_dec(&mut out, &mut pos, auid as u64);
    append_bytes(&mut out, &mut pos, b" asid=");
    write_u64_dec(&mut out, &mut pos, asid as u64);
    append_bytes(&mut out, &mut pos, b" ngroups=");
    write_u64_dec(&mut out, &mut pos, ng);
    append_bytes(&mut out, &mut pos, b" ");
    append_bytes(&mut out, &mut pos, &sum_buf[..valid_len]);
    append_bytes(&mut out, &mut pos, b" status=OK\n");
    write_all(1, &out[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
