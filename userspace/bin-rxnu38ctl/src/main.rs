#![no_std]
#![no_main]

//! `/usr/bin/rxnu38ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v38.0.0` Major Architecture GA (`195` Milestones & `39` Intel VT-d IOMMU Domains across
//! Full 6-Root-Port 7-Bus Topology) Verification Utility (Stage M195):
//! 1. Queries `hw.activecpu` (`>= 1`, `smp_cpus`), `kern.version` (must contain `"RXNU v38.0.0"`),
//!    and verifies all 4 earlier Phase XXXIX `sysctl` OIDs exist and return non-empty summaries:
//!    `kern.mach_kqueue_port_filt_summary`, `kern.net_tcp_bbr_v3_summary`,
//!    `kern.iokit_workloop_gate_summary`, and `kern.pci_mptsas_summary`.
//! 2. Opens `/dev/vmmapseal` (`O_RDWR = 2`) and exercises `VMSEAL_IOC_SEAL_REGION` (`0xC030_5601`,
//!    `48` bytes) and `VMSEAL_IOC_AUDIT_MUTATION` (`0xC028_5602`, `40` bytes):
//!    - Attempts `W+X` (`init_prot = 0x06`) seal (`seal_flags = 0x0D`,
//!      `vma_base = 0x0000_0001_0800_0000`, `vma_len = 0x4000`), verifying `Err(EPERM)`.
//!    - Seals `RW` (`init_prot = 0x03`) region (`seal_flags = 0x0D`,
//!      `vma_base = 0x0000_0001_0800_0000`, `vma_len = 0x4000`), verifying `seal_handle != 0`
//!      and `seal_tag != 0`.
//!    - Irreversibly narrows `RW (0x03) -> RO (0x01)` (`mutation_op = 1`, `new_prot = 0x01`),
//!      verifying `ioctl == 0` and `out_allowed == 1`.
//!    - Attempts reverse escalation `RO (0x01) -> RW (0x03)` (`mutation_op = 1`,
//!      `new_prot = 0x03`), verifying `Err(EPERM)`.
//!    - Attempts `UNMAP` on `PERMANENT_MAPPING` (`mutation_op = 2`, `new_prot = 0`), verifying
//!      `Err(EPERM)`.
//! 3. Queries `sysctlbyname("kern.vm_map_seal_v38_summary")` (`[1, 276]` fallback), closes `fd`,
//!    prints:
//!    `rxnu38ctl: release=v38.0.0 milestones=195 vm_permanent_seal=OK wx_remap_guard=EPERM smp_cpus=<N> <sysctl_summary> status=OK\n`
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
const KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID: i32 = 272;
const KERN_NET_TCP_BBR_V3_SUMMARY_OID: i32 = 273;
const KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID: i32 = 274;
const KERN_PCI_MPTSAS_SUMMARY_OID: i32 = 275;
const KERN_VM_MAP_SEAL_V38_SUMMARY_OID: i32 = 276;

const VMSEAL_IOC_SEAL_REGION: u64 = 0xC030_5601;
const VMSEAL_IOC_AUDIT_MUTATION: u64 = 0xC028_5602;

const VMSEAL_SEAL_REGION_WIRE_LEN: usize = 48;
const VMSEAL_AUDIT_MUTATION_WIRE_LEN: usize = 40;

const SEAL_FLAGS_PERMANENT_WX_STRICT_NO_OVERWRITE: u32 = 0x0D;
const VM_PROT_RO: u32 = 0x01;
const VM_PROT_RW: u32 = 0x03;
const VM_PROT_WX: u32 = 0x06;

const PROBE_VMA_BASE: u64 = 0x0000_0001_0800_0000;
const PROBE_VMA_LEN: u64 = 0x4000;

const MUTATION_OP_PROTECT_CHANGE: u32 = 1;
const MUTATION_OP_UNMAP: u32 = 2;

const EXPECTED_MILESTONES: u64 = 195;
const EXPECTED_VTD_DOMAINS: u64 = 39;

const DEV_VMMAPSEAL_CSTR: &[u8] = b"/dev/vmmapseal\0";

fn encode_vmseal_seal_region_wire(
    seal_flags: u32,
    init_prot: u32,
    vma_base: u64,
    vma_len: u64,
) -> [u8; VMSEAL_SEAL_REGION_WIRE_LEN] {
    let mut out = [0u8; VMSEAL_SEAL_REGION_WIRE_LEN];
    out[0..4].copy_from_slice(&seal_flags.to_le_bytes());
    out[4..8].copy_from_slice(&init_prot.to_le_bytes());
    out[8..16].copy_from_slice(&vma_base.to_le_bytes());
    out[16..24].copy_from_slice(&vma_len.to_le_bytes());
    out
}

fn decode_seal_out_handle(raw: &[u8; VMSEAL_SEAL_REGION_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_seal_out_tag(raw: &[u8; VMSEAL_SEAL_REGION_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
    ])
}

fn decode_seal_out_sealed_regions(raw: &[u8; VMSEAL_SEAL_REGION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[40], raw[41], raw[42], raw[43]])
}

fn encode_vmseal_audit_mutation_wire(
    mutation_op: u32,
    new_prot: u32,
    seal_handle: u64,
    seal_tag: u64,
    target_addr: u64,
) -> [u8; VMSEAL_AUDIT_MUTATION_WIRE_LEN] {
    let mut out = [0u8; VMSEAL_AUDIT_MUTATION_WIRE_LEN];
    out[0..4].copy_from_slice(&mutation_op.to_le_bytes());
    out[4..8].copy_from_slice(&new_prot.to_le_bytes());
    out[8..16].copy_from_slice(&seal_handle.to_le_bytes());
    out[16..24].copy_from_slice(&seal_tag.to_le_bytes());
    out[24..32].copy_from_slice(&target_addr.to_le_bytes());
    out
}

fn decode_audit_out_allowed(raw: &[u8; VMSEAL_AUDIT_MUTATION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

fn decode_audit_out_seal_traps(raw: &[u8; VMSEAL_AUDIT_MUTATION_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[36], raw[37], raw[38], raw[39]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu38ctl_entry",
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
            write_all(2, b"rxnu38ctl: Phase XXXIX sysctlbyname failed: ");
            write_all(2, &name_cstr[..name_cstr.len() - 1]);
            write_all(2, b"\n");
            return Err(4);
        }
    };
    if trim_cstr_summary(&buf, len).is_empty() {
        write_all(2, b"rxnu38ctl: empty Phase XXXIX sysctl summary: ");
        write_all(2, &name_cstr[..name_cstr.len() - 1]);
        write_all(2, b"\n");
        return Err(5);
    }
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn rxnu38ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Query `hw.activecpu` (`>= 1`, `smp_cpus`).
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu38ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Query `kern.version` (must contain `"RXNU v38.0.0"`).
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu38ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v38.0.0") {
        write_all(2, b"rxnu38ctl: kern.version missing RXNU v38.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 1.3 Verify all 4 earlier Phase XXXIX `sysctl` OIDs exist and return non-empty summaries.
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.mach_kqueue_port_filt_summary\0",
        KERN_MACH_KQUEUE_PORT_FILT_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.net_tcp_bbr_v3_summary\0",
        KERN_NET_TCP_BBR_V3_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.iokit_workloop_gate_summary\0",
        KERN_IOKIT_WORKLOOP_GATE_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.pci_mptsas_summary\0",
        KERN_PCI_MPTSAS_SUMMARY_OID,
    ) {
        return code;
    }

    // 2. Open `/dev/vmmapseal` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_VMMAPSEAL_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu38ctl: open /dev/vmmapseal failed\n");
            return 6;
        }
    };

    // 2.1 Attempt `W+X` (`init_prot = 0x06`) seal (`seal_flags = 0x0D`,
    //     `vma_base = 0x0000_0001_0800_0000`, `vma_len = 0x4000`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut wx_wire = encode_vmseal_seal_region_wire(
        SEAL_FLAGS_PERMANENT_WX_STRICT_NO_OVERWRITE,
        VM_PROT_WX,
        PROBE_VMA_BASE,
        PROBE_VMA_LEN,
    );
    let wx_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMSEAL_IOC_SEAL_REGION,
        wx_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if wx_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu38ctl: W+X seal probe did not fail with EPERM\n",
        );
        return 7;
    }

    // 2.2 Seal `RW` (`init_prot = 0x03`) region (`seal_flags = 0x0D`,
    //     `vma_base = 0x0000_0001_0800_0000`, `vma_len = 0x4000`):
    //     save `seal_handle` & `seal_tag` (verify both `!= 0`).
    let mut rw_seal_wire = encode_vmseal_seal_region_wire(
        SEAL_FLAGS_PERMANENT_WX_STRICT_NO_OVERWRITE,
        VM_PROT_RW,
        PROBE_VMA_BASE,
        PROBE_VMA_LEN,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMSEAL_IOC_SEAL_REGION,
        rw_seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu38ctl: valid RW VMSEAL_IOC_SEAL_REGION failed\n");
        return 8;
    }
    let seal_handle = decode_seal_out_handle(&rw_seal_wire);
    let seal_tag = decode_seal_out_tag(&rw_seal_wire);
    let _ = decode_seal_out_sealed_regions(&rw_seal_wire);
    if seal_handle == 0 || seal_tag == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu38ctl: invalid VMSEAL_IOC_SEAL_REGION seal_handle or seal_tag\n",
        );
        return 9;
    }

    // 2.3 Irreversibly narrow `RW (0x03) -> RO (0x01)` (`mutation_op = 1 (PROTECT_CHANGE)`,
    //     `new_prot = 0x01`, `seal_handle`, `seal_tag`):
    //     verify `ioctl == 0` and `out_allowed == 1`.
    let mut narrow_wire = encode_vmseal_audit_mutation_wire(
        MUTATION_OP_PROTECT_CHANGE,
        VM_PROT_RO,
        seal_handle,
        seal_tag,
        PROBE_VMA_BASE,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMSEAL_IOC_AUDIT_MUTATION,
        narrow_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_audit_out_allowed(&narrow_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu38ctl: RW->RO narrowing VMSEAL_IOC_AUDIT_MUTATION failed\n",
        );
        return 10;
    }
    let _ = decode_audit_out_seal_traps(&narrow_wire);

    // 2.4 Attempt reverse escalation `RO (0x01) -> RW (0x03)` (`mutation_op = 1`,
    //     `new_prot = 0x03`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut escalate_wire = encode_vmseal_audit_mutation_wire(
        MUTATION_OP_PROTECT_CHANGE,
        VM_PROT_RW,
        seal_handle,
        seal_tag,
        PROBE_VMA_BASE,
    );
    let escalate_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMSEAL_IOC_AUDIT_MUTATION,
        escalate_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if escalate_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu38ctl: RO->RW reverse escalation did not fail with EPERM\n",
        );
        return 11;
    }

    // 2.5 Attempt `UNMAP` on `PERMANENT_MAPPING` (`mutation_op = 2`, `new_prot = 0`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut unmap_wire = encode_vmseal_audit_mutation_wire(
        MUTATION_OP_UNMAP,
        0,
        seal_handle,
        seal_tag,
        PROBE_VMA_BASE,
    );
    let unmap_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMSEAL_IOC_AUDIT_MUTATION,
        unmap_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if unmap_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu38ctl: PERMANENT_MAPPING UNMAP probe did not fail with EPERM\n",
        );
        return 12;
    }

    // 3. Read `sysctlbyname("kern.vm_map_seal_v38_summary")` (`[1, 276]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.vm_map_seal_v38_summary\0",
        CTL_KERN,
        KERN_VM_MAP_SEAL_V38_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu38ctl: sysctlbyname kern.vm_map_seal_v38_summary or close failed\n",
            );
            return 13;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu38ctl: empty vm_map_seal_v38_summary telemetry\n",
        );
        return 14;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != EXPECTED_MILESTONES {
            write_all(2, b"rxnu38ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 15;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != EXPECTED_VTD_DOMAINS {
            write_all(2, b"rxnu38ctl: unexpected vtd_domains in summary: ");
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
        b"rxnu38ctl: release=v38.0.0 milestones=195 vm_permanent_seal=OK wx_remap_guard=EPERM smp_cpus=",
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
