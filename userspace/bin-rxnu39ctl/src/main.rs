#![no_std]
#![no_main]

//! `/usr/bin/rxnu39ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v39.0.0` Bicentennial `200`-Milestone & `40` Intel VT-d IOMMU Domains across Full `Bus 0..=7`
//! 8-Bus Major Architecture GA Verification Utility (Stage M200):
//! 1. Queries `hw.activecpu` (`>= 1`, `smp_cpus`), `kern.version` (must contain `"RXNU v39.0.0"`),
//!    and verifies all 4 earlier Phase XL `sysctl` OIDs exist and return non-empty summaries:
//!    `kern.mach_kmsg_sig_guard_summary`, `kern.net_tcp_ao_paws_summary`,
//!    `kern.iokit_connect_memmap_summary`, and `kern.pci_e1000_82545em_summary`.
//! 2. Opens `/dev/ktrrseal` (`O_RDWR = 2`) and exercises `KTRR_IOC_REGISTER_ANCHOR` (`0xC030_4B01`,
//!    `48` bytes) and `KTRR_IOC_ATTEST_INVARIANT` (`0xC028_4B02`, `40` bytes):
//!    - Registers `SYSCALL_TABLE` RoZone anchor (`op = 1`, `anchor_class = 1`,
//!      `anchor_base = 0xFFFF_FF80_0040_0000`, `anchor_len = 0x4000`,
//!      `anchor_digest = 0x2000_0039_4B54_5252`), saving `ah = out_anchor_handle` and
//!      `smac = out_ktrr_seal_mac` (verifying both `!= 0`).
//!    - Freezes KTRR lockdown (`op = 2`, `anchor_class = 1`, `anchor_base = 0`, `anchor_len = 0`,
//!      `anchor_digest = 0`), verifying `ioctl == 0`.
//!    - Attempts post-lockdown anchor registration (`op = 1`, `anchor_class = 2`,
//!      `anchor_base = 0xFFFF_FF80_0041_0000`, `anchor_len = 0x4000`, `anchor_digest = 0x1234`),
//!      verifying `Err(EPERM)`.
//!    - Attests intact RoZone invariant (`audit_op = 1`, `anchor_handle = ah`, `seal_mac = smac`,
//!      `observed_digest = 0x2000_0039_4B54_5252`), verifying `ioctl == 0` and `out_intact == 1`.
//!    - Attempts illegal write mutation (`audit_op = 2`, `anchor_handle = ah`, `seal_mac = smac`,
//!      `observed_digest = 0x2000_0039_4B54_5252`), verifying `Err(EPERM)`.
//! 3. Queries `sysctlbyname("kern.ktrr_lockdown_v39_summary")` (`[1, 281]` fallback), closes `fd`,
//!    prints:
//!    `rxnu39ctl: release=v39.0.0 milestones=200 ktrr_rozone_lock=OK post_freeze_guard=EPERM smp_cpus=<N> <sysctl_summary> status=OK\n`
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
const KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID: i32 = 277;
const KERN_NET_TCP_AO_PAWS_SUMMARY_OID: i32 = 278;
const KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID: i32 = 279;
const KERN_PCI_E1000_82545EM_SUMMARY_OID: i32 = 280;
const KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID: i32 = 281;

const KTRR_IOC_REGISTER_ANCHOR: u64 = 0xC030_4B01;
const KTRR_IOC_ATTEST_INVARIANT: u64 = 0xC028_4B02;

const KTRR_REGISTER_ANCHOR_WIRE_LEN: usize = 48;
const KTRR_ATTEST_INVARIANT_WIRE_LEN: usize = 40;

const KTRR_OP_REGISTER: u32 = 1;
const KTRR_OP_FREEZE_LOCKDOWN: u32 = 2;

const ANCHOR_CLASS_SYSCALL_TABLE: u32 = 1;
const ANCHOR_CLASS_POST_LOCKDOWN_PROBE: u32 = 2;

const SYSCALL_TABLE_ANCHOR_BASE: u64 = 0xFFFF_FF80_0040_0000;
const SYSCALL_TABLE_ANCHOR_LEN: u64 = 0x4000;
const SYSCALL_TABLE_ANCHOR_DIGEST: u64 = 0x2000_0039_4B54_5252;

const POST_LOCKDOWN_PROBE_BASE: u64 = 0xFFFF_FF80_0041_0000;
const POST_LOCKDOWN_PROBE_LEN: u64 = 0x4000;
const POST_LOCKDOWN_PROBE_DIGEST: u64 = 0x1234;

const KTRR_AUDIT_OP_ATTEST_INTACT: u32 = 1;
const KTRR_AUDIT_OP_ILLEGAL_WRITE_MUTATION: u32 = 2;

const EXPECTED_MILESTONES: u64 = 200;
const EXPECTED_VTD_DOMAINS: u64 = 40;

const DEV_KTRRSEAL_CSTR: &[u8] = b"/dev/ktrrseal\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct KtrrRegisterAnchorWire {
    op: u32,
    anchor_class: u32,
    anchor_base: u64,
    anchor_len: u64,
    anchor_digest: u64,
    out_anchor_handle: u64,
    out_ktrr_seal_mac: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KtrrAttestInvariantWire {
    audit_op: u32,
    reserved: u32,
    anchor_handle: u64,
    seal_mac: u64,
    observed_digest: u64,
    out_intact: u32,
    out_violation_traps: u32,
}

const _: () = {
    assert!(size_of::<KtrrRegisterAnchorWire>() == KTRR_REGISTER_ANCHOR_WIRE_LEN);
    assert!(offset_of!(KtrrRegisterAnchorWire, op) == 0);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_class) == 4);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_base) == 8);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_len) == 16);
    assert!(offset_of!(KtrrRegisterAnchorWire, anchor_digest) == 24);
    assert!(offset_of!(KtrrRegisterAnchorWire, out_anchor_handle) == 32);
    assert!(offset_of!(KtrrRegisterAnchorWire, out_ktrr_seal_mac) == 40);

    assert!(size_of::<KtrrAttestInvariantWire>() == KTRR_ATTEST_INVARIANT_WIRE_LEN);
    assert!(offset_of!(KtrrAttestInvariantWire, audit_op) == 0);
    assert!(offset_of!(KtrrAttestInvariantWire, reserved) == 4);
    assert!(offset_of!(KtrrAttestInvariantWire, anchor_handle) == 8);
    assert!(offset_of!(KtrrAttestInvariantWire, seal_mac) == 16);
    assert!(offset_of!(KtrrAttestInvariantWire, observed_digest) == 24);
    assert!(offset_of!(KtrrAttestInvariantWire, out_intact) == 32);
    assert!(offset_of!(KtrrAttestInvariantWire, out_violation_traps) == 36);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu39ctl_entry",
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
        while val > 0 {
            tmp[n] = b'0' + (val % 10) as u8;
            val /= 10;
            n += 1;
        }
    }
    while n > 0 {
        n -= 1;
        append_bytes(buf, pos, &tmp[n..n + 1]);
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

unsafe fn verify_nonempty_kern_oid(name_cstr: &[u8], fallback_oid: i32) -> Result<(), i32> {
    let mut buf = [0u8; 768];
    let len = match sysctlbyname_or_mib_bytes(name_cstr, CTL_KERN, fallback_oid, &mut buf) {
        Ok(len) => len,
        Err(_) => {
            write_all(2, b"rxnu39ctl: Phase XL sysctlbyname failed: ");
            write_all(2, &name_cstr[..name_cstr.len() - 1]);
            write_all(2, b"\n");
            return Err(4);
        }
    };
    if trim_cstr_summary(&buf, len).is_empty() {
        write_all(2, b"rxnu39ctl: empty Phase XL sysctl summary: ");
        write_all(2, &name_cstr[..name_cstr.len() - 1]);
        write_all(2, b"\n");
        return Err(5);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn rxnu39ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Query `hw.activecpu` (`>= 1`, `smp_cpus`).
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu39ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Query `kern.version` (must contain `"RXNU v39.0.0"`).
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu39ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v39.0.0") {
        write_all(2, b"rxnu39ctl: kern.version missing RXNU v39.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 1.3 Verify all 4 earlier Phase XL `sysctl` OIDs exist and return non-empty summaries.
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.mach_kmsg_sig_guard_summary\0",
        KERN_MACH_KMSG_SIG_GUARD_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.net_tcp_ao_paws_summary\0",
        KERN_NET_TCP_AO_PAWS_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.iokit_connect_memmap_summary\0",
        KERN_IOKIT_CONNECT_MEMMAP_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.pci_e1000_82545em_summary\0",
        KERN_PCI_E1000_82545EM_SUMMARY_OID,
    ) {
        return code;
    }

    // 2. Open `/dev/ktrrseal` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_KTRRSEAL_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu39ctl: open /dev/ktrrseal failed\n");
            return 6;
        }
    };

    // 2.1 Register `SYSCALL_TABLE` RoZone anchor (`op = 1`, `anchor_class = 1`,
    //     `anchor_base = 0xFFFF_FF80_0040_0000`, `anchor_len = 0x4000`,
    //     `anchor_digest = 0x2000_0039_4B54_5252`):
    //     save `ah = out_anchor_handle` & `smac = out_ktrr_seal_mac` (both `!= 0`).
    let mut reg_req = KtrrRegisterAnchorWire {
        op: KTRR_OP_REGISTER,
        anchor_class: ANCHOR_CLASS_SYSCALL_TABLE,
        anchor_base: SYSCALL_TABLE_ANCHOR_BASE,
        anchor_len: SYSCALL_TABLE_ANCHOR_LEN,
        anchor_digest: SYSCALL_TABLE_ANCHOR_DIGEST,
        out_anchor_handle: 0,
        out_ktrr_seal_mac: 0,
    };
    let reg_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KTRR_IOC_REGISTER_ANCHOR,
        (&mut reg_req as *mut KtrrRegisterAnchorWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        reg_req.op,
        reg_req.anchor_class,
        reg_req.anchor_base,
        reg_req.anchor_len,
        reg_req.anchor_digest,
    );
    let ah = reg_req.out_anchor_handle;
    let smac = reg_req.out_ktrr_seal_mac;
    if reg_res.is_err() || ah == 0 || smac == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu39ctl: SYSCALL_TABLE KTRR_IOC_REGISTER_ANCHOR failed\n",
        );
        return 7;
    }

    // 2.2 Freeze KTRR lockdown (`op = 2`, `anchor_class = 1`, `anchor_base = 0`,
    //     `anchor_len = 0`, `anchor_digest = 0`): verify `ioctl == 0`.
    let mut freeze_req = KtrrRegisterAnchorWire {
        op: KTRR_OP_FREEZE_LOCKDOWN,
        anchor_class: ANCHOR_CLASS_SYSCALL_TABLE,
        anchor_base: 0,
        anchor_len: 0,
        anchor_digest: 0,
        out_anchor_handle: 0,
        out_ktrr_seal_mac: 0,
    };
    let freeze_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KTRR_IOC_REGISTER_ANCHOR,
        (&mut freeze_req as *mut KtrrRegisterAnchorWire) as u64,
        0,
        0,
        0,
    );
    if freeze_res != Ok(0) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu39ctl: KTRR freeze lockdown ioctl failed\n");
        return 8;
    }

    // 2.3 Attempt post-lockdown anchor registration (`op = 1`, `anchor_class = 2`,
    //     `anchor_base = 0xFFFF_FF80_0041_0000`, `anchor_len = 0x4000`,
    //     `anchor_digest = 0x1234`): verify `ioctl < 0` (`EPERM`).
    let mut post_freeze_req = KtrrRegisterAnchorWire {
        op: KTRR_OP_REGISTER,
        anchor_class: ANCHOR_CLASS_POST_LOCKDOWN_PROBE,
        anchor_base: POST_LOCKDOWN_PROBE_BASE,
        anchor_len: POST_LOCKDOWN_PROBE_LEN,
        anchor_digest: POST_LOCKDOWN_PROBE_DIGEST,
        out_anchor_handle: 0,
        out_ktrr_seal_mac: 0,
    };
    let post_freeze_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KTRR_IOC_REGISTER_ANCHOR,
        (&mut post_freeze_req as *mut KtrrRegisterAnchorWire) as u64,
        0,
        0,
        0,
    );
    if post_freeze_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu39ctl: post-lockdown anchor registration did not fail with EPERM\n",
        );
        return 9;
    }

    // 2.4 Attest intact (`audit_op = 1`, `anchor_handle = ah`, `seal_mac = smac`,
    //     `observed_digest = 0x2000_0039_4B54_5252`):
    //     verify `ioctl == 0` and `out_intact == 1`.
    let mut attest_req = KtrrAttestInvariantWire {
        audit_op: KTRR_AUDIT_OP_ATTEST_INTACT,
        reserved: 0,
        anchor_handle: ah,
        seal_mac: smac,
        observed_digest: SYSCALL_TABLE_ANCHOR_DIGEST,
        out_intact: 0,
        out_violation_traps: 0,
    };
    let attest_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KTRR_IOC_ATTEST_INVARIANT,
        (&mut attest_req as *mut KtrrAttestInvariantWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        attest_req.audit_op,
        attest_req.reserved,
        attest_req.anchor_handle,
        attest_req.seal_mac,
        attest_req.observed_digest,
        attest_req.out_violation_traps,
    );
    if attest_res != Ok(0) || attest_req.out_intact != 1 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu39ctl: intact KTRR_IOC_ATTEST_INVARIANT verification failed\n",
        );
        return 10;
    }

    // 2.5 Attempt illegal write mutation (`audit_op = 2`, `anchor_handle = ah`,
    //     `seal_mac = smac`, `observed_digest = 0x2000_0039_4B54_5252`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut mutate_req = KtrrAttestInvariantWire {
        audit_op: KTRR_AUDIT_OP_ILLEGAL_WRITE_MUTATION,
        reserved: 0,
        anchor_handle: ah,
        seal_mac: smac,
        observed_digest: SYSCALL_TABLE_ANCHOR_DIGEST,
        out_intact: 0,
        out_violation_traps: 0,
    };
    let mutate_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KTRR_IOC_ATTEST_INVARIANT,
        (&mut mutate_req as *mut KtrrAttestInvariantWire) as u64,
        0,
        0,
        0,
    );
    if mutate_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu39ctl: illegal write mutation did not fail with EPERM\n",
        );
        return 11;
    }

    // 3. Read `sysctlbyname("kern.ktrr_lockdown_v39_summary")` (`[1, 281]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.ktrr_lockdown_v39_summary\0",
        CTL_KERN,
        KERN_KTRR_LOCKDOWN_V39_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu39ctl: sysctlbyname kern.ktrr_lockdown_v39_summary or close failed\n",
            );
            return 12;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu39ctl: empty ktrr_lockdown_v39_summary telemetry\n",
        );
        return 13;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != EXPECTED_MILESTONES {
            write_all(2, b"rxnu39ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 14;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != EXPECTED_VTD_DOMAINS {
            write_all(2, b"rxnu39ctl: unexpected vtd_domains in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 15;
        }
    }

    let mut out_line = [0u8; 1536];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu39ctl: release=v39.0.0 milestones=200 ktrr_rozone_lock=OK post_freeze_guard=EPERM smp_cpus=",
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
