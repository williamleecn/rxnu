#![no_std]
#![no_main]

//! `/usr/bin/csrlinkctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M90 (`v17.0.0` GA) Darwin `#483 csrctl` (`xnu/bsd/sys/csr.h`),
//! `#550 map_with_linking_np` (Zero-Fault Page-In Chained-Fixup Batch Region Mapper),
//! `#556 coalition_policy_set` / `#557 coalition_policy_get`, & `sysctl [1, 171]`:
//! 1. Queries `#483 csrctl(CSR_SYSCALL_GET_ACTIVE_CONFIG = 1)` verifying `0x67f`, checks
//!    `CSR_ALLOW_TASK_FOR_PID (0x4)` (`OK`) and `CSR_ALLOW_RESEARCH_GUESTS (0x1000)` (`EPERM`).
//! 2. Maps a 4 KiB region at `0x0000_0001_3400_0000` with `2` 64-bit pointer fixups
//!    (`0xDEAD_BEEF_CAFE_0001`, `0xDEAD_BEEF_CAFE_0002`) via `#550 map_with_linking_np`, then
//!    directly dereferences `0x1_3400_0000` and `0x1_3400_0008` in Ring 3 verifying both live pointers.
//! 3. Sets coalition policy `#556(1, 2, 4)` (`cid=1, QOS_CLAMP, 4`) and reads back `#557(1, 2) == 4`.
//! 4. Queries `sysctl [1, 171]` (`kern.csr_maplink_summary`), prints status line, and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_SYSCTL: u32 = 202;
const SYS_CSRCTL: u32 = 483;
const SYS_MAP_WITH_LINKING_NP: u32 = 550;
const SYS_COALITION_POLICY_SET: u32 = 556;
const SYS_COALITION_POLICY_GET: u32 = 557;

const CSR_SYSCALL_CHECK: u64 = 0;
const CSR_SYSCALL_GET_ACTIVE_CONFIG: u64 = 1;

const CSR_DEFAULT_BASESYSTEM_CONFIG: u32 = 0x0000_067F;
const CSR_ALLOW_TASK_FOR_PID: u32 = 1 << 2;
const CSR_ALLOW_RESEARCH_GUESTS: u32 = 1 << 12;

const PROT_READ: u32 = 0x01;
const MAPLINK_TEST_VA: u64 = 0x0000_0001_3400_0000;
const MAPLINK_TEST_SIZE: u64 = 0x1000;
const FIXUP_PTR_0: u64 = 0xDEAD_BEEF_CAFE_0001;
const FIXUP_PTR_1: u64 = 0xDEAD_BEEF_CAFE_0002;

const COALITION_ID_DEFAULT: u64 = 1;
const COALITION_POLICY_FLAVOR_QOS_CLAMP: u64 = 2;
const COALITION_QOS_CLAMP_VAL: u64 = 4;

const EPERM: u64 = 1;
const KERN_CSR_MAPLINK_SUMMARY_OID: i32 = 171;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MapLinkRegionWire {
    pub addr: u64,
    pub size: u64,
    pub prot: u32,
    pub flags: u32,
    pub file_offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct MapLinkFixupWire {
    pub target_va: u64,
    pub resolved_value: u64,
}

const _: () = assert!(core::mem::size_of::<MapLinkRegionWire>() == 32);
const _: () = assert!(core::mem::size_of::<MapLinkFixupWire>() == 16);

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call csrlinkctl_entry",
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
pub unsafe extern "C" fn csrlinkctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. `#483 csrctl`: query active SIP config (`0x67f`), verify `TASK_FOR_PID` allowed & `RESEARCH_GUESTS` denied
    let mut active_cfg: u32 = 0;
    if bsd_syscall6(
        SYS_CSRCTL,
        CSR_SYSCALL_GET_ACTIVE_CONFIG,
        (&mut active_cfg as *mut u32) as u64,
        core::mem::size_of::<u32>() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || active_cfg != CSR_DEFAULT_BASESYSTEM_CONFIG
    {
        write_all(2, b"csrlinkctl: GET_ACTIVE_CONFIG did not return 0x67f\n");
        return 1;
    }

    let tfp_mask: u32 = CSR_ALLOW_TASK_FOR_PID;
    if bsd_syscall6(
        SYS_CSRCTL,
        CSR_SYSCALL_CHECK,
        (&tfp_mask as *const u32) as u64,
        core::mem::size_of::<u32>() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"csrlinkctl: CSR_ALLOW_TASK_FOR_PID check failed\n");
        return 2;
    }

    let research_mask: u32 = CSR_ALLOW_RESEARCH_GUESTS;
    if bsd_syscall6(
        SYS_CSRCTL,
        CSR_SYSCALL_CHECK,
        (&research_mask as *const u32) as u64,
        core::mem::size_of::<u32>() as u64,
        0,
        0,
        0,
    ) != Err(EPERM)
    {
        write_all(
            2,
            b"csrlinkctl: CSR_ALLOW_RESEARCH_GUESTS did not return EPERM\n",
        );
        return 3;
    }

    // 2. `#550 map_with_linking_np`: map 4 KiB read-only region at `0x1_3400_0000` with 2 64-bit pointer fixups
    let regions = [MapLinkRegionWire {
        addr: MAPLINK_TEST_VA,
        size: MAPLINK_TEST_SIZE,
        prot: PROT_READ,
        flags: 0,
        file_offset: 0,
    }];
    let fixups = [
        MapLinkFixupWire {
            target_va: MAPLINK_TEST_VA,
            resolved_value: FIXUP_PTR_0,
        },
        MapLinkFixupWire {
            target_va: MAPLINK_TEST_VA + 8,
            resolved_value: FIXUP_PTR_1,
        },
    ];
    if bsd_syscall6(
        SYS_MAP_WITH_LINKING_NP,
        regions.as_ptr() as u64,
        regions.len() as u64,
        fixups.as_ptr() as u64,
        core::mem::size_of_val(&fixups) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"csrlinkctl: map_with_linking_np failed\n");
        return 4;
    }

    let linked_0 = core::ptr::read_volatile(MAPLINK_TEST_VA as *const u64);
    let linked_1 = core::ptr::read_volatile((MAPLINK_TEST_VA + 8) as *const u64);
    if linked_0 != FIXUP_PTR_0 || linked_1 != FIXUP_PTR_1 {
        write_all(2, b"csrlinkctl: Ring 3 linked pointer mismatch\n");
        return 5;
    }

    // 3. `#556 coalition_policy_set(1, 2, 4)` & `#557 coalition_policy_get(1, 2)`
    if bsd_syscall6(
        SYS_COALITION_POLICY_SET,
        COALITION_ID_DEFAULT,
        COALITION_POLICY_FLAVOR_QOS_CLAMP,
        COALITION_QOS_CLAMP_VAL,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"csrlinkctl: coalition_policy_set failed\n");
        return 6;
    }

    let Ok((qos_val, _)) = bsd_syscall6(
        SYS_COALITION_POLICY_GET,
        COALITION_ID_DEFAULT,
        COALITION_POLICY_FLAVOR_QOS_CLAMP,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"csrlinkctl: coalition_policy_get failed\n");
        return 7;
    };
    if qos_val != COALITION_QOS_CLAMP_VAL {
        write_all(2, b"csrlinkctl: coalition_policy_get value mismatch\n");
        return 8;
    }

    // 4. Query `sysctl [1, 171]` (`kern.csr_maplink_summary`) and verify telemetry
    let mib: [i32; 2] = [1, KERN_CSR_MAPLINK_SUMMARY_OID];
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
        write_all(2, b"csrlinkctl: sysctl [1, 171] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"csr_checks=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"csr_denials=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"maplink_calls=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"linked_regions=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"fixups_applied=").unwrap_or(0) < 2
        || parse_kv_u64(summary, b"coal_pol_sets=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"coal_pol_gets=").unwrap_or(0) < 1
    {
        write_all(2, b"csrlinkctl: unexpected csr_maplink_summary telemetry\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"csrlinkctl: csr_cfg=0x67f sip_deny=EPERM maplink_fixups=2 coal_qos=4 ",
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
