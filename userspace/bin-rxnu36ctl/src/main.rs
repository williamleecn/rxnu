#![no_std]
#![no_main]

//! `/usr/bin/rxnu36ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v36.0.0` Major Architecture GA (`185` Milestones & `37` Intel VT-d IOMMU Domains across
//! Full 4-Root-Port 5-Bus Topology) Verification Utility (Stage M185):
//! 1. Queries `hw.activecpu` (`>= 1`, `smp_cpus`), `kern.version` (must contain `"RXNU v36.0.0"`),
//!    and verifies all 4 earlier Phase XXXVII `sysctl` OIDs exist and return non-empty summaries:
//!    `kern.mach_voucher_recipe_summary`, `kern.net_mptcp_blest_summary`,
//!    `kern.iokit_clpc_perf_summary`, and `kern.pci_virtio_pmem_summary`.
//! 2. Opens `/dev/zoneguard` (`O_RDWR = 2`) and exercises `ZGUARD_IOC_ALLOC_FREE` (`0xC028_5A01`,
//!    `40` bytes) and `ZGUARD_IOC_ZONE_REQUIRE` (`0xC020_5A02`, `32` bytes):
//!    - Allocates typed element (`op = 1` `ALLOC_TYPED`) in `zone_id = 1` (`KZONE_IPC_PORT`)
//!      with `type_signature = 0x4950_435F_504F_5254` (`"IPC_PORT"`), verifying
//!      `out_elem_handle != 0` and `out_auth_tag != 0`.
//!    - Runs valid `ZGUARD_IOC_ZONE_REQUIRE` (`expected_zone_id = 1`,
//!      `expected_type_sig = 0x4950_435F_504F_5254`), verifying `ioctl == 0` and
//!      `out_verified_ok == 1`.
//!    - Simulates cross-zone / wrong-type confusion attack (`expected_zone_id = 2`
//!      `KZONE_TASK_CRED`, `expected_type_sig = 0x5441_534B_4352_4544`), verifying `Err(EPERM)`.
//!    - Frees element into quarantine (`ZGUARD_IOC_ALLOC_FREE` `op = 2`, `zone_id = 1`,
//!      `elem_handle_in = elem_handle`), then attempts UAF `ZGUARD_IOC_ZONE_REQUIRE`
//!      (`expected_zone_id = 1`, `expected_type_sig = 0x4950_435F_504F_5254`), verifying
//!      `Err(EPERM)` UAF quarantine trap.
//! 3. Queries `sysctlbyname("kern.zalloc_type_guard_v36_summary")`, closes `fd`, prints:
//!    `rxnu36ctl: release=v36.0.0 milestones=185 kalloc_type_seal=OK zone_confusion_guard=EPERM smp_cpus=<N> <sysctl_summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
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
const KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID: i32 = 262;
const KERN_NET_MPTCP_BLEST_SUMMARY_OID: i32 = 263;
const KERN_IOKIT_CLPC_PERF_SUMMARY_OID: i32 = 264;
const KERN_PCI_VIRTIO_PMEM_SUMMARY_OID: i32 = 265;
const KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID: i32 = 266;

const ZGUARD_IOC_ALLOC_FREE: u64 = 0xC028_5A01;
const ZGUARD_IOC_ZONE_REQUIRE: u64 = 0xC020_5A02;

const ZGUARD_ALLOC_FREE_WIRE_LEN: usize = 40;
const ZGUARD_ZONE_REQUIRE_WIRE_LEN: usize = 32;

const ZGUARD_OP_ALLOC_TYPED: u32 = 1;
const ZGUARD_OP_FREE_QUARANTINE: u32 = 2;

const KZONE_IPC_PORT: u32 = 1;
const KZONE_TASK_CRED: u32 = 2;

const TYPE_SIG_IPC_PORT: u64 = 0x4950_435F_504F_5254;
const TYPE_SIG_TASK_CRED: u64 = 0x5441_534B_4352_4544;

const EXPECTED_MILESTONES: u64 = 185;
const EXPECTED_VTD_DOMAINS: u64 = 37;

const DEV_ZONEGUARD_CSTR: &[u8] = b"/dev/zoneguard\0";

fn encode_zguard_alloc_free_wire(
    op: u32,
    zone_id: u32,
    type_signature: u64,
    elem_handle_in: u64,
) -> [u8; ZGUARD_ALLOC_FREE_WIRE_LEN] {
    let mut out = [0u8; ZGUARD_ALLOC_FREE_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&zone_id.to_le_bytes());
    out[8..16].copy_from_slice(&type_signature.to_le_bytes());
    out[16..24].copy_from_slice(&elem_handle_in.to_le_bytes());
    out
}

fn decode_alloc_out_elem_handle(raw: &[u8; ZGUARD_ALLOC_FREE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_alloc_out_auth_tag(raw: &[u8; ZGUARD_ALLOC_FREE_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn encode_zguard_zone_require_wire(
    expected_zone_id: u32,
    expected_type_sig: u64,
    elem_handle: u64,
) -> [u8; ZGUARD_ZONE_REQUIRE_WIRE_LEN] {
    let mut out = [0u8; ZGUARD_ZONE_REQUIRE_WIRE_LEN];
    out[0..4].copy_from_slice(&expected_zone_id.to_le_bytes());
    out[8..16].copy_from_slice(&expected_type_sig.to_le_bytes());
    out[16..24].copy_from_slice(&elem_handle.to_le_bytes());
    out
}

fn decode_require_out_verified_ok(raw: &[u8; ZGUARD_ZONE_REQUIRE_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu36ctl_entry",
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
            write_all(2, b"rxnu36ctl: Phase XXXVII sysctlbyname failed: ");
            write_all(2, &name_cstr[..name_cstr.len() - 1]);
            write_all(2, b"\n");
            return Err(4);
        }
    };
    if trim_cstr_summary(&buf, len).is_empty() {
        write_all(2, b"rxnu36ctl: empty Phase XXXVII sysctl summary: ");
        write_all(2, &name_cstr[..name_cstr.len() - 1]);
        write_all(2, b"\n");
        return Err(5);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn rxnu36ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Query `hw.activecpu` (`>= 1`, `smp_cpus`).
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu36ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Query `kern.version` (must contain `"RXNU v36.0.0"`).
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu36ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v36.0.0") {
        write_all(2, b"rxnu36ctl: kern.version missing RXNU v36.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 1.3 Verify all 4 earlier Phase XXXVII `sysctl` OIDs exist and return non-empty summaries.
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.mach_voucher_recipe_summary\0",
        KERN_MACH_VOUCHER_RECIPE_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.net_mptcp_blest_summary\0",
        KERN_NET_MPTCP_BLEST_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.iokit_clpc_perf_summary\0",
        KERN_IOKIT_CLPC_PERF_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.pci_virtio_pmem_summary\0",
        KERN_PCI_VIRTIO_PMEM_SUMMARY_OID,
    ) {
        return code;
    }

    // 2. Open `/dev/zoneguard` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_ZONEGUARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu36ctl: open /dev/zoneguard failed\n");
            return 6;
        }
    };

    // 2.1 `ZGUARD_IOC_ALLOC_FREE`: `op = 1 (ALLOC_TYPED)` in `zone_id = 1 (KZONE_IPC_PORT)`,
    //     `type_signature = 0x4950_435F_504F_5254` (`"IPC_PORT"`).
    let mut alloc_wire = encode_zguard_alloc_free_wire(
        ZGUARD_OP_ALLOC_TYPED,
        KZONE_IPC_PORT,
        TYPE_SIG_IPC_PORT,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        ZGUARD_IOC_ALLOC_FREE,
        alloc_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu36ctl: ZGUARD_IOC_ALLOC_FREE alloc failed\n");
        return 7;
    }
    let elem_handle = decode_alloc_out_elem_handle(&alloc_wire);
    let auth_tag = decode_alloc_out_auth_tag(&alloc_wire);
    if elem_handle == 0 || auth_tag == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu36ctl: invalid ZGUARD_IOC_ALLOC_FREE elem_handle or auth_tag\n",
        );
        return 8;
    }

    // 2.2 Valid `ZGUARD_IOC_ZONE_REQUIRE` (`expected_zone_id = 1`, `expected_type_sig = "IPC_PORT"`).
    let mut valid_req = encode_zguard_zone_require_wire(
        KZONE_IPC_PORT,
        TYPE_SIG_IPC_PORT,
        elem_handle,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        ZGUARD_IOC_ZONE_REQUIRE,
        valid_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_require_out_verified_ok(&valid_req) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu36ctl: valid ZGUARD_IOC_ZONE_REQUIRE failed\n");
        return 9;
    }

    // 2.3 Cross-zone / wrong-type confusion attack (`expected_zone_id = 2 (KZONE_TASK_CRED)`,
    //     `expected_type_sig = 0x5441_534B_4352_4544`, `elem_handle`): verify `Err(EPERM)`.
    let mut confuse_req = encode_zguard_zone_require_wire(
        KZONE_TASK_CRED,
        TYPE_SIG_TASK_CRED,
        elem_handle,
    );
    let confuse_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        ZGUARD_IOC_ZONE_REQUIRE,
        confuse_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if confuse_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu36ctl: cross-zone confusion attack did not fail with EPERM\n",
        );
        return 10;
    }

    // 2.4 Free element into quarantine (`ZGUARD_IOC_ALLOC_FREE` `op = 2`, `zone_id = 1`,
    //     `elem_handle_in = elem_handle`), then attempt UAF `ZGUARD_IOC_ZONE_REQUIRE`:
    //     verify `Err(EPERM)` UAF quarantine trap.
    let mut free_wire =
        encode_zguard_alloc_free_wire(ZGUARD_OP_FREE_QUARANTINE, KZONE_IPC_PORT, 0, elem_handle);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        ZGUARD_IOC_ALLOC_FREE,
        free_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu36ctl: ZGUARD_IOC_ALLOC_FREE quarantine free failed\n");
        return 11;
    }

    let mut uaf_req = encode_zguard_zone_require_wire(
        KZONE_IPC_PORT,
        TYPE_SIG_IPC_PORT,
        elem_handle,
    );
    let uaf_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        ZGUARD_IOC_ZONE_REQUIRE,
        uaf_req.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if uaf_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu36ctl: UAF quarantine probe did not fail with EPERM\n",
        );
        return 12;
    }

    // 3. Read `sysctlbyname("kern.zalloc_type_guard_v36_summary")` (`[1, 266]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.zalloc_type_guard_v36_summary\0",
        CTL_KERN,
        KERN_ZALLOC_TYPE_GUARD_V36_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu36ctl: sysctlbyname kern.zalloc_type_guard_v36_summary or close failed\n",
            );
            return 13;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu36ctl: empty zalloc_type_guard_v36_summary telemetry\n",
        );
        return 14;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != EXPECTED_MILESTONES {
            write_all(2, b"rxnu36ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 15;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != EXPECTED_VTD_DOMAINS {
            write_all(2, b"rxnu36ctl: unexpected vtd_domains in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 16;
        }
    }

    let mut out_line = [0u8; 1536];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu36ctl: release=v36.0.0 milestones=185 kalloc_type_seal=OK zone_confusion_guard=EPERM smp_cpus=",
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
