#![no_std]
#![no_main]

//! `/usr/bin/rxnu40ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! Quadragesimal `v40.0.0` `205`-Milestone & `41` Intel VT-d IOMMU Domains Major Architecture GA
//! Verification Utility (Stage M205):
//! 1. Verifies `sysctl [1, 4]` `kern.version` contains `b"RXNU v40.0.0"` and `sysctl [6, 25]`
//!    `hw.activecpu >= 1`.
//! 2. Opens `/dev/txmguard` (`O_RDWR = 2`) and exercises `TXM_IOC_BIND_RETYPE` (`0xC030_5801`,
//!    `48` bytes) and `TXM_IOC_AUDIT_INVARIANT` (`0xC028_5802`, `40` bytes):
//!    - `BIND_FRAME` (`op = 1`, `frame_id = 205`, `target_type = 3`, `pin_count = 1`,
//!      `vtd_domain = 41`, `phys_addr = 0x5200_0000`), saving `tok = out_ownership_token64`
//!      (`!= 0`).
//!    - Attempts illegal direct DMA-to-Code cross-domain retype while pinned (`op = 2`,
//!      `frame_id = 205`, `target_type = 1`, `phys_addr = 0x5200_0000`,
//!      `in_ownership_token64 = tok`), verifying `Err(EPERM)`.
//!    - Attempts `UNPIN_DMA` with forged token (`op = 3`, `frame_id = 205`,
//!      `phys_addr = 0x5200_0000`, `in_ownership_token64 = tok ^ 0xFF`), verifying `Err(EPERM)`.
//!    - Executes legitimate `UNPIN_DMA` (`op = 3`, `frame_id = 205`, `phys_addr = 0x5200_0000`,
//!      `in_ownership_token64 = tok`) -> `ioctl == 0`, followed by clean retype to `FREE_UNTYPED`
//!      (`op = 2`, `frame_id = 205`, `target_type = 0`, `phys_addr = 0x5200_0000`,
//!      `in_ownership_token64 = tok`) -> `ioctl == 0`.
//!    - Audits cross-domain invariant via `TXM_IOC_AUDIT_INVARIANT` (`expected_milestones = 205`,
//!      `expected_vtd_domains = 41`, `expected_bsd_syscalls = 455`, `probe_frame_id = 0`,
//!      `audit_nonce = 0x5258_4E55_0040_0205`), verifying `ioctl == 0` and
//!      `out_attest_digest64 != 0`.
//! 3. Queries `sysctlbyname("kern.txm_domain_guard_v40_summary")` (`[1, 286]` fallback), closes
//!    `fd`, prints:
//!    `rxnu40ctl: release=v40.0.0 milestones=205 txm_sptm_guard=OK dma_retype_guard=EPERM smp_cpus=<cpus> <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::mem::{offset_of, size_of};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;
const SYS_SYSCTLBYNAME: u32 = 274;

const O_RDWR: u64 = 0x0002;
const ERRNO_EPERM: u64 = 1;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const KERN_VERSION_OID: i32 = 4;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID: i32 = 286;

const TXM_IOC_BIND_RETYPE: u64 = 0xC030_5801;
const TXM_IOC_AUDIT_INVARIANT: u64 = 0xC028_5802;

const TXM_FRAME_TYPE_BIND_WIRE_LEN: usize = 48;
const TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN: usize = 40;

const TXM_OP_BIND_FRAME: u32 = 1;
const TXM_OP_RETYPE_FRAME: u32 = 2;
const TXM_OP_UNPIN_DMA: u32 = 3;

const TXM_TYPE_FREE_UNTYPED: u8 = 0;
const TXM_TYPE_USER_EXEC_CODE: u8 = 1;
const TXM_TYPE_IOMMU_DMA_PINNED: u8 = 3;

const PROBE_FRAME_ID: u32 = 205;
const PROBE_VTD_DOMAIN: u16 = 41;
const PROBE_PHYS_ADDR: u64 = 0x5200_0000;

const EXPECTED_MILESTONES: u32 = 205;
const EXPECTED_VTD_DOMAINS: u32 = 41;
const EXPECTED_BSD_SYSCALLS: u32 = 455;
const AUDIT_NONCE_V40: u64 = 0x5258_4E55_0040_0205;

const DEV_TXMGUARD_CSTR: &[u8] = b"/dev/txmguard\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct TxmFrameTypeBindWire {
    op: u32,
    frame_id: u32,
    target_type: u8,
    pin_count: u8,
    vtd_domain: u16,
    flags: u32,
    phys_addr: u64,
    in_ownership_token64: u64,
    out_ownership_token64: u64,
    out_active_frames: u32,
    out_retype_traps: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TxmCrossDomainAuditWire {
    expected_milestones: u32,
    expected_vtd_domains: u32,
    expected_bsd_syscalls: u32,
    probe_frame_id: u32,
    audit_nonce: u64,
    out_attest_digest64: u64,
    out_verified_invariants: u32,
    out_retype_traps: u32,
}

const _: () = {
    assert!(size_of::<TxmFrameTypeBindWire>() == TXM_FRAME_TYPE_BIND_WIRE_LEN);
    assert!(offset_of!(TxmFrameTypeBindWire, op) == 0);
    assert!(offset_of!(TxmFrameTypeBindWire, frame_id) == 4);
    assert!(offset_of!(TxmFrameTypeBindWire, target_type) == 8);
    assert!(offset_of!(TxmFrameTypeBindWire, pin_count) == 9);
    assert!(offset_of!(TxmFrameTypeBindWire, vtd_domain) == 10);
    assert!(offset_of!(TxmFrameTypeBindWire, flags) == 12);
    assert!(offset_of!(TxmFrameTypeBindWire, phys_addr) == 16);
    assert!(offset_of!(TxmFrameTypeBindWire, in_ownership_token64) == 24);
    assert!(offset_of!(TxmFrameTypeBindWire, out_ownership_token64) == 32);
    assert!(offset_of!(TxmFrameTypeBindWire, out_active_frames) == 40);
    assert!(offset_of!(TxmFrameTypeBindWire, out_retype_traps) == 44);

    assert!(size_of::<TxmCrossDomainAuditWire>() == TXM_CROSS_DOMAIN_AUDIT_WIRE_LEN);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_milestones) == 0);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_vtd_domains) == 4);
    assert!(offset_of!(TxmCrossDomainAuditWire, expected_bsd_syscalls) == 8);
    assert!(offset_of!(TxmCrossDomainAuditWire, probe_frame_id) == 12);
    assert!(offset_of!(TxmCrossDomainAuditWire, audit_nonce) == 16);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_attest_digest64) == 24);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_verified_invariants) == 32);
    assert!(offset_of!(TxmCrossDomainAuditWire, out_retype_traps) == 36);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu40ctl_entry",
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

fn write_all(fd: u64, s: &[u8]) {
    let _ = unsafe { bsd_syscall6(SYS_WRITE, fd, s.as_ptr() as u64, s.len() as u64, 0, 0, 0) };
}

fn append_bytes(buf: &mut [u8], pos: &mut usize, src: &[u8]) {
    let take = src.len().min(buf.len().saturating_sub(*pos));
    buf[*pos..*pos + take].copy_from_slice(&src[..take]);
    *pos += take;
}

fn append_u64_dec(buf: &mut [u8], pos: &mut usize, mut val: u64) {
    let mut tmp = [0u8; 20];
    let mut n = 0usize;
    if val == 0 {
        tmp[0] = b'0';
        n = 1;
    } else {
        while val > 0 && n < tmp.len() {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        if let Some(&b) = tmp.get(n) {
            append_bytes(buf, pos, &[b]);
        }
    }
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

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if haystack.len() < needle.len() {
        return false;
    }
    let end = haystack.len() - needle.len();
    let mut i = 0;
    while i <= end {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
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

unsafe fn sysctlbyname_or_mib_bytes(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
    out: &mut [u8],
) -> Result<usize, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut out_len: usize = out.len();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(out_len);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    out_len = out.len();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        out.as_mut_ptr() as u64,
        (&mut out_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(out_len)
}

unsafe fn sysctlbyname_or_mib_i32(
    name_cstr: &[u8],
    fallback_ctl: i32,
    fallback_oid: i32,
) -> Result<i32, u64> {
    let namelen = if !name_cstr.is_empty() && name_cstr[name_cstr.len() - 1] == 0 {
        name_cstr.len() - 1
    } else {
        name_cstr.len()
    };
    let mut val: i32 = 0;
    let mut val_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTLBYNAME,
        name_cstr.as_ptr() as u64,
        namelen as u64,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )
    .is_ok()
    {
        return Ok(val);
    }
    let mib: [i32; 2] = [fallback_ctl, fallback_oid];
    val_len = core::mem::size_of::<i32>();
    bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        (&mut val as *mut i32) as u64,
        (&mut val_len as *mut usize) as u64,
        0,
        0,
    )?;
    Ok(val)
}

#[no_mangle]
pub unsafe extern "C" fn rxnu40ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Verify `sysctl [6, 25]` `hw.activecpu >= 1`.
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu40ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Verify `sysctl [1, 4]` `kern.version` contains `b"RXNU v40.0.0"`.
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu40ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v40.0.0") {
        write_all(2, b"rxnu40ctl: kern.version missing RXNU v40.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 2. Open `/dev/txmguard` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_TXMGUARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu40ctl: open /dev/txmguard failed\n");
            return 4;
        }
    };

    // 3. `BIND_FRAME` (`op=1, frame_id=205, target_type=3, pin_count=1, vtd_domain=41,
    //    phys_addr=0x5200_0000`) -> save `tok = out_ownership_token64` (`!= 0`).
    let mut bind_req = TxmFrameTypeBindWire {
        op: TXM_OP_BIND_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_IOMMU_DMA_PINNED,
        pin_count: 1,
        vtd_domain: PROBE_VTD_DOMAIN,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: 0,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let bind_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut bind_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        bind_req.op,
        bind_req.frame_id,
        bind_req.target_type,
        bind_req.pin_count,
        bind_req.vtd_domain,
        bind_req.flags,
        bind_req.phys_addr,
        bind_req.in_ownership_token64,
        bind_req.out_active_frames,
        bind_req.out_retype_traps,
    );
    let tok = bind_req.out_ownership_token64;
    if bind_res != Ok(0) || tok == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: BIND_FRAME TXM_IOC_BIND_RETYPE failed\n");
        return 5;
    }

    // 4. Attempt illegal direct DMA-to-Code cross-domain retype while pinned (`op=2,
    //    frame_id=205, target_type=1, phys_addr=0x5200_0000, in_ownership_token64=tok`)
    //    -> MUST fail (`ioctl < 0`, `EPERM`!).
    let mut illegal_retype_req = TxmFrameTypeBindWire {
        op: TXM_OP_RETYPE_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_USER_EXEC_CODE,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let illegal_retype_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut illegal_retype_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if illegal_retype_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu40ctl: pinned DMA-to-Code retype did not fail with EPERM\n",
        );
        return 6;
    }

    // 5. Attempt `UNPIN_DMA` with forged token (`op=3, frame_id=205, phys_addr=0x5200_0000,
    //    in_ownership_token64=tok ^ 0xFF`) -> MUST fail (`ioctl < 0`, `EPERM`!).
    let mut forged_unpin_req = TxmFrameTypeBindWire {
        op: TXM_OP_UNPIN_DMA,
        frame_id: PROBE_FRAME_ID,
        target_type: 0,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok ^ 0xFF,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let forged_unpin_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut forged_unpin_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if forged_unpin_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu40ctl: forged-token UNPIN_DMA did not fail with EPERM\n",
        );
        return 7;
    }

    // 6.1 Legitimate `UNPIN_DMA` (`op=3, frame_id=205, phys_addr=0x5200_0000,
    //     in_ownership_token64=tok`) -> `ioctl == 0`.
    let mut unpin_req = TxmFrameTypeBindWire {
        op: TXM_OP_UNPIN_DMA,
        frame_id: PROBE_FRAME_ID,
        target_type: 0,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let unpin_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut unpin_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if unpin_res != Ok(0) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: legitimate UNPIN_DMA failed\n");
        return 8;
    }

    // 6.2 Clean retype to `FREE_UNTYPED` (`op=2, frame_id=205, target_type=0,
    //     phys_addr=0x5200_0000, in_ownership_token64=tok`) -> `ioctl == 0`.
    let mut free_retype_req = TxmFrameTypeBindWire {
        op: TXM_OP_RETYPE_FRAME,
        frame_id: PROBE_FRAME_ID,
        target_type: TXM_TYPE_FREE_UNTYPED,
        pin_count: 0,
        vtd_domain: 0,
        flags: 0,
        phys_addr: PROBE_PHYS_ADDR,
        in_ownership_token64: tok,
        out_ownership_token64: 0,
        out_active_frames: 0,
        out_retype_traps: 0,
    };
    let free_retype_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_BIND_RETYPE,
        (&mut free_retype_req as *mut TxmFrameTypeBindWire) as u64,
        0,
        0,
        0,
    );
    if free_retype_res != Ok(0) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: clean retype to FREE_UNTYPED failed\n");
        return 9;
    }

    // 7. Call `TXM_IOC_AUDIT_INVARIANT` (`expected_milestones=205, expected_vtd_domains=41,
    //    expected_bsd_syscalls=455, probe_frame_id=0, audit_nonce=0x5258_4E55_0040_0205`)
    //    -> verify `ioctl == 0`, `out_attest_digest64 != 0`.
    let mut audit_req = TxmCrossDomainAuditWire {
        expected_milestones: EXPECTED_MILESTONES,
        expected_vtd_domains: EXPECTED_VTD_DOMAINS,
        expected_bsd_syscalls: EXPECTED_BSD_SYSCALLS,
        probe_frame_id: 0,
        audit_nonce: AUDIT_NONCE_V40,
        out_attest_digest64: 0,
        out_verified_invariants: 0,
        out_retype_traps: 0,
    };
    let audit_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TXM_IOC_AUDIT_INVARIANT,
        (&mut audit_req as *mut TxmCrossDomainAuditWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        audit_req.expected_milestones,
        audit_req.expected_vtd_domains,
        audit_req.expected_bsd_syscalls,
        audit_req.probe_frame_id,
        audit_req.audit_nonce,
        audit_req.out_verified_invariants,
        audit_req.out_retype_traps,
    );
    if audit_res != Ok(0) || audit_req.out_attest_digest64 == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu40ctl: TXM_IOC_AUDIT_INVARIANT failed\n");
        return 10;
    }

    // 8. Read `sysctlbyname("kern.txm_domain_guard_v40_summary")` (`[1, 286]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.txm_domain_guard_v40_summary\0",
        CTL_KERN,
        KERN_TXM_DOMAIN_GUARD_V40_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu40ctl: sysctlbyname kern.txm_domain_guard_v40_summary or close failed\n",
            );
            return 11;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu40ctl: empty txm_domain_guard_v40_summary telemetry\n",
        );
        return 12;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != (EXPECTED_MILESTONES as u64) {
            write_all(2, b"rxnu40ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 13;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != (EXPECTED_VTD_DOMAINS as u64) {
            write_all(2, b"rxnu40ctl: unexpected vtd_domains in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 14;
        }
    }

    let mut out_line = [0u8; 1536];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu40ctl: release=v40.0.0 milestones=205 txm_sptm_guard=OK dma_retype_guard=EPERM smp_cpus=",
    );
    append_u64_dec(&mut out_line, &mut pos, smp_cpus);
    append_bytes(&mut out_line, &mut pos, b" ");
    append_bytes(&mut out_line, &mut pos, summary);
    append_bytes(&mut out_line, &mut pos, b" status=OK\n");
    write_all(1, &out_line[..pos]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    let _ = unsafe { bsd_syscall6(SYS_EXIT, 99, 0, 0, 0, 0, 0) };
    loop {
        unsafe { asm!("ud2", options(nomem, nostack)) };
    }
}
