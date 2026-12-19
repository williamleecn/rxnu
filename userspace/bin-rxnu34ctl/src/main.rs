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

mod helpers;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use helpers::*;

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
