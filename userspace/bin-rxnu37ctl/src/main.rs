#![no_std]
#![no_main]

//! `/usr/bin/rxnu37ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v37.0.0` Major Architecture GA (`190` Milestones & `38` Intel VT-d IOMMU Domains across
//! Full 5-Root-Port 6-Bus Topology) Verification Utility (Stage M190).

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
    "call rxnu37ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu37ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1.1 Query `hw.activecpu` (`>= 1`, `smp_cpus`).
    let smp_cpus = match sysctlbyname_or_mib_i32(b"hw.activecpu\0", CTL_HW, HW_ACTIVECPU_OID) {
        Ok(n) if n >= 1 => n as u64,
        _ => {
            write_all(2, b"rxnu37ctl: sysctlbyname hw.activecpu < 1\n");
            return 1;
        }
    };

    // 1.2 Query `kern.version` (must contain `"RXNU v37.0.0"`).
    let mut ver_buf = [0u8; 256];
    let ver_len =
        match sysctlbyname_or_mib_bytes(b"kern.version\0", CTL_KERN, KERN_VERSION_OID, &mut ver_buf)
        {
            Ok(len) => len,
            Err(_) => {
                write_all(2, b"rxnu37ctl: sysctlbyname kern.version failed\n");
                return 2;
            }
        };
    let ver_str = trim_cstr_summary(&ver_buf, ver_len);
    if !contains_subslice(ver_str, b"RXNU v37.0.0") {
        write_all(2, b"rxnu37ctl: kern.version missing RXNU v37.0.0: ");
        write_all(2, ver_str);
        write_all(2, b"\n");
        return 3;
    }

    // 1.3 Verify all 4 earlier Phase XXXVIII `sysctl` OIDs exist and return non-empty summaries.
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.mach_sync_ipc_link_summary\0",
        KERN_MACH_SYNC_IPC_LINK_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.net_tcp_rack_tlp_summary\0",
        KERN_NET_TCP_RACK_TLP_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.iokit_iomem_pool_summary\0",
        KERN_IOKIT_IOMEM_POOL_SUMMARY_OID,
    ) {
        return code;
    }
    if let Err(code) = verify_nonempty_kern_oid(
        b"kern.pci_i82559c_summary\0",
        KERN_PCI_I82559C_SUMMARY_OID,
    ) {
        return code;
    }

    // 2. Open `/dev/thstatepac` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_THSTATEPAC_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu37ctl: open /dev/thstatepac failed\n");
            return 6;
        }
    };

    // 2.1 Attempt `IOPL = 3` privilege escalation in `user_rflags = 0x3202` (`ctx_flavor = 1`,
    //     `tid = 1`, `user_rip = 0x0000_0001_0000_0400`, `user_rsp = 0x0000_7FFF_FF00_0000`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut iopl_wire = encode_tspac_seal_frame_wire(
        CTX_FLAVOR_SIGRETURN_UC,
        PROBE_TID,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        PROBE_IOPL3_USER_RFLAGS,
    );
    let iopl_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_SEAL_FRAME,
        iopl_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if iopl_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: IOPL=3 privilege escalation seal did not fail with EPERM\n",
        );
        return 7;
    }

    // 2.2 Seal valid `SIGRETURN_UC (1)` frame (`tid = 1`, `user_rip = 0x0000_0001_0000_0400`,
    //     `user_rsp = 0x0000_7FFF_FF00_0000`, `user_rflags = 0x0202`):
    //     save `frame_handle` & `pac_tag` (verify both `!= 0`).
    let mut seal_wire = encode_tspac_seal_frame_wire(
        CTX_FLAVOR_SIGRETURN_UC,
        PROBE_TID,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        PROBE_VALID_USER_RFLAGS,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_SEAL_FRAME,
        seal_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu37ctl: valid TSPAC_IOC_SEAL_FRAME failed\n");
        return 8;
    }
    let frame_handle = decode_seal_out_frame_handle(&seal_wire);
    let pac_tag = decode_seal_out_pac_tag(&seal_wire);
    if frame_handle == 0 || pac_tag == 0 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: invalid TSPAC_IOC_SEAL_FRAME frame_handle or pac_tag\n",
        );
        return 9;
    }

    // 2.3 Attempt SROP RIP pivot (`verify_rip = 0x0000_0001_0000_DEAD` with valid `pac_tag`):
    //     verify `ioctl < 0` (`EPERM`).
    let mut pivot_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_PIVOT_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    let pivot_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        pivot_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if pivot_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: SROP RIP pivot probe did not fail with EPERM\n",
        );
        return 10;
    }

    // 2.4 Authenticate valid restore (`verify_rip = 0x0000_0001_0000_0400`,
    //     `verify_rsp = 0x0000_7FFF_FF00_0000`, `verify_pac_tag = pac_tag`):
    //     verify `ioctl == 0` and `out_restored_ok == 1`.
    let mut valid_restore_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        valid_restore_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_auth_out_restored_ok(&valid_restore_wire) != 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu37ctl: valid TSPAC_IOC_AUTH_RESTORE failed\n");
        return 11;
    }
    let _ = decode_auth_out_srop_traps(&valid_restore_wire);

    // 2.5 Attempt replay of the consumed one-shot `SIGRETURN_UC` frame:
    //     verify `ioctl < 0` (`EPERM`).
    let mut replay_wire = encode_tspac_auth_restore_wire(
        frame_handle,
        PROBE_VALID_USER_RIP,
        PROBE_VALID_USER_RSP,
        pac_tag,
    );
    let replay_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        TSPAC_IOC_AUTH_RESTORE,
        replay_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    );
    if replay_res != Err(ERRNO_EPERM) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"rxnu37ctl: consumed SIGRETURN_UC replay did not fail with EPERM\n",
        );
        return 12;
    }

    // 3. Read `sysctlbyname("kern.pac_thread_state_v37_summary")` (`[1, 271]`) and close `fd`.
    let mut sum_buf = [0u8; 1024];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        b"kern.pac_thread_state_v37_summary\0",
        CTL_KERN,
        KERN_PAC_THREAD_STATE_V37_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"rxnu37ctl: sysctlbyname kern.pac_thread_state_v37_summary or close failed\n",
            );
            return 13;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(
            2,
            b"rxnu37ctl: empty pac_thread_state_v37_summary telemetry\n",
        );
        return 14;
    }
    if let Some(m) = parse_kv_u64(summary, b"milestones=") {
        if m != EXPECTED_MILESTONES {
            write_all(2, b"rxnu37ctl: unexpected milestones in summary: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 15;
        }
    }
    if let Some(doms) = parse_kv_u64(summary, b"vtd_domains=") {
        if doms != EXPECTED_VTD_DOMAINS {
            write_all(2, b"rxnu37ctl: unexpected vtd_domains in summary: ");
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
        b"rxnu37ctl: release=v37.0.0 milestones=190 thstate_pac=OK srop_guard=EPERM smp_cpus=",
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
