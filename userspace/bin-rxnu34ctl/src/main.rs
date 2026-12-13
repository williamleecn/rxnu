#![no_std]
#![no_main]

//! `/usr/bin/rxnu34ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v34.0.0` Major Architecture GA (`175` Milestones & `35` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M175):
//! 1. Opens `/dev/krngguard` (`O_RDWR = 2`).
//! 2. Exercises `KGUARD_IOC_ADDRPERM` (`0xC020_4B01`, `32` bytes):
//!    - Tests `raw_kernel_ptr = 0` (`domain = 1`), verifying `out_obfuscated_id == 0`
//!      and `out_zero_preserved == 1`.
//!    - Tests `raw_kernel_ptr = 0xFFFF_8000_1234_5678` (`domain = 1`), verifying
//!      `out_obfuscated_id != 0 && out_obfuscated_id != 0xFFFF_8000_1234_5678`.
//! 3. Exercises `KGUARD_IOC_CFI_AUTH` (`0xC028_4B02`, `40` bytes):
//!    - Signs frame #1 (`op = 1`, `sp_anchor = 0x0000_7FFF_5FBF_F000`), authenticates (`op = 2`)
//!      with intact `(sp_anchor, return_pc, pac_signature)`, verifying `out_auth_ok == 1`.
//!    - Signs frame #2 (`op = 1`, `sp_anchor = 0x0000_7FFF_5FBF_E000`), attempts `AUTH_FRAME`
//!      (`op = 2`) with tampered `return_pc = 0x0000_0001_0000_DEAD` (ROP hijack attempt),
//!      verifying `Err(ERRNO_EPERM)` (`1`).
//! 4. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 256]` (`kern.addrperm_cfi_v34_summary`), verifies `milestones=175`,
//!    `vtd_domains=35`, `xnu_bsd_syscalls=455/455`, closes `fd`, prints:
//!    `rxnu34ctl: release=v34.0.0 milestones=175 addrperm_siphash=OK cfi_rop_guard=EPERM smp_cpus=4 <summary> status=OK\n`
//!    and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;
const ERRNO_EPERM: u64 = 1;

const KGUARD_IOC_ADDRPERM: u64 = 0xC020_4B01;
const KGUARD_IOC_CFI_AUTH: u64 = 0xC028_4B02;

const KGUARD_ADDRPERM_WIRE_LEN: usize = 32;
const KGUARD_CFI_AUTH_WIRE_LEN: usize = 40;

const ADDRPERM_DOMAIN_DEFAULT: u32 = 1;
const TEST_RAW_KERNEL_PTR: u64 = 0xFFFF_8000_1234_5678;

const CFI_OP_SIGN_FRAME: u32 = 1;
const CFI_OP_AUTH_FRAME: u32 = 2;
const CFI_DEFAULT_TID: u32 = 1;
const CFI_SP_ANCHOR_FRAME1: u64 = 0x0000_7FFF_5FBF_F000;
const CFI_SP_ANCHOR_FRAME2: u64 = 0x0000_7FFF_5FBF_E000;
const CFI_RETURN_PC_VALID: u64 = 0x0000_0001_0000_1000;
const CFI_RETURN_PC_TAMPERED: u64 = 0x0000_0001_0000_DEAD;

const COMM_PAGE64_BASE_ADDR: usize = 0x0000_7FFF_FFE0_0000;
const COMM_PAGE_VERSION_OFFSET: usize = 0x01E;
const COMM_PAGE_ACTIVE_CPUS_OFFSET: usize = 0x034;
const EXPECTED_COMMPAGE_VERSION: u16 = 14;

const CTL_KERN: i32 = 1;
const CTL_HW: i32 = 6;
const HW_ACTIVECPU_OID: i32 = 25;
const KERN_ADDRPERM_CFI_V34_SUMMARY_OID: i32 = 256;

const EXPECTED_SMP_CPUS: i32 = 4;
const EXPECTED_MILESTONES: u64 = 175;
const EXPECTED_VTD_DOMAINS: u64 = 35;
const EXPECTED_XNU_BSD_SYSCALLS: u64 = 455;

const DEV_KRNGGUARD_CSTR: &[u8] = b"/dev/krngguard\0";

fn encode_kguard_addrperm_wire(
    domain: u32,
    flags: u32,
    raw_kernel_ptr: u64,
) -> [u8; KGUARD_ADDRPERM_WIRE_LEN] {
    let mut out = [0u8; KGUARD_ADDRPERM_WIRE_LEN];
    out[0..4].copy_from_slice(&domain.to_le_bytes());
    out[4..8].copy_from_slice(&flags.to_le_bytes());
    out[8..16].copy_from_slice(&raw_kernel_ptr.to_le_bytes());
    out
}

fn decode_addrperm_obfuscated_id(raw: &[u8; KGUARD_ADDRPERM_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
    ])
}

fn decode_addrperm_zero_preserved(raw: &[u8; KGUARD_ADDRPERM_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]])
}

fn encode_kguard_cfi_auth_wire(
    op: u32,
    tid: u32,
    sp_anchor: u64,
    return_pc: u64,
    pac_signature: u64,
) -> [u8; KGUARD_CFI_AUTH_WIRE_LEN] {
    let mut out = [0u8; KGUARD_CFI_AUTH_WIRE_LEN];
    out[0..4].copy_from_slice(&op.to_le_bytes());
    out[4..8].copy_from_slice(&tid.to_le_bytes());
    out[8..16].copy_from_slice(&sp_anchor.to_le_bytes());
    out[16..24].copy_from_slice(&return_pc.to_le_bytes());
    out[24..32].copy_from_slice(&pac_signature.to_le_bytes());
    out
}

fn decode_cfi_pac_signature(raw: &[u8; KGUARD_CFI_AUTH_WIRE_LEN]) -> u64 {
    u64::from_le_bytes([
        raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
    ])
}

fn decode_cfi_auth_ok(raw: &[u8; KGUARD_CFI_AUTH_WIRE_LEN]) -> u32 {
    u32::from_le_bytes([raw[32], raw[33], raw[34], raw[35]])
}

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call rxnu34ctl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn rxnu34ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/krngguard` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_KRNGGUARD_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu34ctl: open /dev/krngguard failed\n");
            return 1;
        }
    };

    // 2.1 Test `KGUARD_IOC_ADDRPERM` with `raw_kernel_ptr = 0` (`domain = 1`).
    let mut addrperm_zero_wire = encode_kguard_addrperm_wire(ADDRPERM_DOMAIN_DEFAULT, 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_ADDRPERM,
        addrperm_zero_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_addrperm_obfuscated_id(&addrperm_zero_wire) != 0
        || decode_addrperm_zero_preserved(&addrperm_zero_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu34ctl: KGUARD_IOC_ADDRPERM null-pointer preservation failed\n",
        );
        return 2;
    }

    // 2.2 Test `KGUARD_IOC_ADDRPERM` with `raw_kernel_ptr = 0xFFFF_8000_1234_5678` (`domain = 1`).
    let mut addrperm_ptr_wire =
        encode_kguard_addrperm_wire(ADDRPERM_DOMAIN_DEFAULT, 0, TEST_RAW_KERNEL_PTR);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_ADDRPERM,
        addrperm_ptr_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu34ctl: KGUARD_IOC_ADDRPERM obfuscation ioctl failed\n");
        return 3;
    }
    let obfuscated_id = decode_addrperm_obfuscated_id(&addrperm_ptr_wire);
    if obfuscated_id == 0 || obfuscated_id == TEST_RAW_KERNEL_PTR {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu34ctl: KGUARD_IOC_ADDRPERM failed to obfuscate kernel pointer\n",
        );
        return 4;
    }

    // 3.3 Sign frame #1 (`op = 1`, `sp_anchor = 0x0000_7FFF_5FBF_F000`) and authenticate (`op = 2`).
    let mut cfi_sign1_wire = encode_kguard_cfi_auth_wire(
        CFI_OP_SIGN_FRAME,
        CFI_DEFAULT_TID,
        CFI_SP_ANCHOR_FRAME1,
        CFI_RETURN_PC_VALID,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_CFI_AUTH,
        cfi_sign1_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu34ctl: KGUARD_IOC_CFI_AUTH sign frame #1 failed\n");
        return 5;
    }
    let pac_sig1 = decode_cfi_pac_signature(&cfi_sign1_wire);

    let mut cfi_auth1_wire = encode_kguard_cfi_auth_wire(
        CFI_OP_AUTH_FRAME,
        CFI_DEFAULT_TID,
        CFI_SP_ANCHOR_FRAME1,
        CFI_RETURN_PC_VALID,
        pac_sig1,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_CFI_AUTH,
        cfi_auth1_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_cfi_auth_ok(&cfi_auth1_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu34ctl: KGUARD_IOC_CFI_AUTH valid frame #1 auth failed\n",
        );
        return 6;
    }

    // 3.4 Sign frame #2 (`op = 1`, `sp_anchor = 0x0000_7FFF_5FBF_E000`) and attempt ROP hijack (`op = 2`).
    let mut cfi_sign2_wire = encode_kguard_cfi_auth_wire(
        CFI_OP_SIGN_FRAME,
        CFI_DEFAULT_TID,
        CFI_SP_ANCHOR_FRAME2,
        CFI_RETURN_PC_VALID,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_CFI_AUTH,
        cfi_sign2_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu34ctl: KGUARD_IOC_CFI_AUTH sign frame #2 failed\n");
        return 7;
    }
    let pac_sig2 = decode_cfi_pac_signature(&cfi_sign2_wire);

    let mut cfi_tampered_wire = encode_kguard_cfi_auth_wire(
        CFI_OP_AUTH_FRAME,
        CFI_DEFAULT_TID,
        CFI_SP_ANCHOR_FRAME2,
        CFI_RETURN_PC_TAMPERED,
        pac_sig2,
    );
    let cfi_tampered_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        KGUARD_IOC_CFI_AUTH,
        cfi_tampered_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if cfi_tampered_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu34ctl: tampered return_pc ROP hijack did not fail with EPERM\n",
        );
        return 8;
    }

    // 4. Verify `hw.activecpu` (`[6, 25] == 4`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`).
    let cpu_mib: [i32; 2] = [CTL_HW, HW_ACTIVECPU_OID];
    let mut active_cpus: i32 = 0;
    let mut cpu_len: usize = core::mem::size_of::<i32>();
    if bsd_syscall6(
        SYS_SYSCTL,
        cpu_mib.as_ptr() as u64,
        2,
        (&mut active_cpus as *mut i32) as u64,
        (&mut cpu_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
        || active_cpus != EXPECTED_SMP_CPUS
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu34ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu34ctl: Commpage v14 version/active_cpus mismatch\n");
        return 10;
    }

    // 5. Query `sysctl [1, 256]` (`kern.addrperm_cfi_v34_summary`), verify metrics, and close `fd`.
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_ADDRPERM_CFI_V34_SUMMARY_OID];
    let mut sum_buf = [0u8; 512];
    let mut sum_len: usize = sum_buf.len();
    let sysctl_res = bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if sysctl_res.is_err() || close_res.is_err() {
        write_all(
            2,
            b"rxnu34ctl: sysctl kern.addrperm_cfi_v34_summary [1, 256] or close failed\n",
        );
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    let syscalls_ok = contains_subslice(summary, b"xnu_bsd_syscalls=455/455")
        || (parse_kv_u64(summary, b"xnu_bsd_syscalls=") == Some(EXPECTED_XNU_BSD_SYSCALLS)
            && !contains_subslice(summary, b"xnu_bsd_syscalls=455/"));
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || !syscalls_ok
    {
        write_all(
            2,
            b"rxnu34ctl: unexpected addrperm_cfi_v34_summary telemetry: ",
        );
        write_all(2, summary);
        write_all(2, b"\n");
        return 12;
    }

    let mut out_line = [0u8; 640];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu34ctl: release=v34.0.0 milestones=175 addrperm_siphash=OK cfi_rop_guard=EPERM smp_cpus=4 ",
    );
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
