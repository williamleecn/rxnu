#![no_std]
#![no_main]

//! `/usr/bin/rxnu36ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v36.0.0` Major Architecture GA (`185` Milestones & `37` Intel VT-d IOMMU Domains across
//! Full 4-Root-Port 5-Bus Topology) Verification Utility (Stage M185).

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
    "call rxnu36ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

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
