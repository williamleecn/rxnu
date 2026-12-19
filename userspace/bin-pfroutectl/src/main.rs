#![no_std]
#![no_main]

//! `/usr/bin/pfroutectl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M147 (`v28.2.0`, Phase XXX) Darwin `PF_ROUTE` (`AF_ROUTE = 17`),
//! `RTF_IFSCOPE` Interface-Scoped Longest-Prefix-Match (LPM) FIB, IPv6 `NDP` (RFC 4861 `NUD`
//! Reachability & `DAD` Duplicate Address Detection), `/dev/pfroute`, and `sysctl [1, 228]`
//! (`kern.pf_route_ndp_summary`):
//! 1. Opens `/dev/pfroute` (`O_RDWR = 2`).
//! 2. Installs unscoped `10.0.0.0/8` on `if = 1` and `RTF_IFSCOPE` `10.0.7.0/24` on `if = 5`.
//! 3. Verifies `RTM_GET` LPM resolves `10.0.7.42` to `if = 5` under `ifscope_idx = 5` (and `if = 1`
//!    when unscoped).
//! 4. Registers IPv6 NDP neighbor `fe80::1` (`NDP_NUD_REACHABLE = 2`) on `if = 5` and verifies
//!    RFC 4861 `DAD` conflict detection (`out_dad_conflict == 1`).
//! 5. Cleans up both routes and the NDP entry, closes `fd`, queries `sysctl [1, 228]`, prints
//!    `pfroutectl: lpm_ifscope=OK ndp_dad=OK <summary> status=OK\n`, and exits `0`.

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
    "call pfroutectl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn pfroutectl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/pfroute` (`O_RDWR = 2`)
    let Ok(fd) = bsd_syscall6(
        SYS_OPEN,
        DEV_PFROUTE_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) else {
        write_all(2, b"pfroutectl: open(/dev/pfroute, O_RDWR) failed\n");
        return 1;
    };

    // 2. Install `10.0.0.0/8` unscoped on `if = 1`
    let mut rtm_add_v4_8 = encode_rtm_cmd(
        RTM_ADD,
        8,
        0,
        RTF_UP | RTF_GATEWAY,
        [10, 0, 0, 0],
        [10, 0, 0, 1],
        1,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_RTM_CMD,
        rtm_add_v4_8.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"pfroutectl: ioctl(RTM_ADD, 10.0.0.0/8, if=1) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 2;
    }

    // 3. Install `RTF_IFSCOPE` `10.0.7.0/24` scoped on `if = 5`
    let mut rtm_add_v4_24 = encode_rtm_cmd(
        RTM_ADD,
        24,
        0,
        RTF_UP | RTF_GATEWAY | RTF_IFSCOPE,
        [10, 0, 7, 0],
        [10, 0, 7, 1],
        5,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_RTM_CMD,
        rtm_add_v4_24.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(
            2,
            b"pfroutectl: ioctl(RTM_ADD, 10.0.7.0/24, RTF_IFSCOPE, if=5) failed\n",
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 3;
    }

    // 4. Verify `RTM_GET` LPM resolves `10.0.7.42` to `if = 5` under `ifscope = 5` (and `if = 1` unscoped)
    let mut rtm_get_scoped = encode_rtm_cmd(RTM_GET, 32, 0, RTF_IFSCOPE, [10, 0, 7, 42], [0; 4], 5, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_RTM_CMD,
        rtm_get_scoped.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_matched_if(&rtm_get_scoped) != 5
    {
        write_all(
            2,
            b"pfroutectl: RTM_GET scoped LPM for 10.0.7.42 did not match if=5\n",
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 4;
    }

    let mut rtm_get_unscoped = encode_rtm_cmd(RTM_GET, 32, 0, 0, [10, 0, 7, 42], [0; 4], 0, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_RTM_CMD,
        rtm_get_unscoped.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_matched_if(&rtm_get_unscoped) != 1
    {
        write_all(
            2,
            b"pfroutectl: RTM_GET unscoped LPM for 10.0.7.42 did not match if=1\n",
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 5;
    }

    // 5. Register IPv6 NDP `fe80::1` (`NDP_NUD_REACHABLE`) on `if = 5` & verify DAD conflict (`== 1`)
    let peer_mac: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x01];
    let local_tentative_mac: [u8; 6] = [0x02, 0x00, 0x5e, 0x10, 0x00, 0x99];
    let mut ndp_upsert = encode_ndp_wire(
        NDP_WIRE_OP_UPSERT_NA,
        NDP_NUD_REACHABLE,
        peer_mac,
        FE80_1_IPV6,
        5,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_NDP_NEIGHBOR,
        ndp_upsert.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        write_all(2, b"pfroutectl: ioctl(NDP_WIRE_OP_UPSERT_NA) failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 6;
    }

    let mut ndp_dad = encode_ndp_wire(
        NDP_WIRE_OP_DAD_CHECK,
        0,
        local_tentative_mac,
        FE80_1_IPV6,
        5,
        0,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_NDP_NEIGHBOR,
        ndp_dad.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_out_dad_conflict(&ndp_dad) != 1
    {
        write_all(2, b"pfroutectl: NDP DAD conflict check did not return 1\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 7;
    }

    // 6. Clean up routes & NDP entry, then close `fd`
    let mut rtm_del_24 = encode_rtm_cmd(RTM_DELETE, 24, 0, RTF_IFSCOPE, [10, 0, 7, 0], [0; 4], 5, 0);
    let mut rtm_del_8 = encode_rtm_cmd(RTM_DELETE, 8, 0, 0, [10, 0, 0, 0], [0; 4], 1, 0);
    let mut ndp_del = encode_ndp_wire(NDP_WIRE_OP_DELETE, 0, [0; 6], FE80_1_IPV6, 5, 0);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        PFROUTE_IOC_RTM_CMD,
        rtm_del_24.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || bsd_syscall6(
            SYS_IOCTL,
            fd,
            PFROUTE_IOC_RTM_CMD,
            rtm_del_8.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_err()
        || bsd_syscall6(
            SYS_IOCTL,
            fd,
            PFROUTE_IOC_NDP_NEIGHBOR,
            ndp_del.as_mut_ptr() as u64,
            0,
            0,
            0,
        )
        .is_err()
    {
        write_all(2, b"pfroutectl: route/NDP cleanup failed\n");
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        return 8;
    }

    if bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0).is_err() {
        write_all(2, b"pfroutectl: close(fd) failed\n");
        return 9;
    }

    // 7. Query `sysctl [1, 228]` (`kern.pf_route_ndp_summary`)
    let mib: [i32; 2] = [CTL_KERN, KERN_PF_ROUTE_NDP_SUMMARY_OID];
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
        write_all(2, b"pfroutectl: sysctl [1, 228] failed\n");
        return 10;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];
    if parse_kv_u64(summary, b"fib_routes=").is_none()
        || parse_kv_u64(summary, b"ndp_entries=").is_none()
        || parse_kv_u64(summary, b"rtm_msgs=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"lpm_lookups=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dad_conflicts=").unwrap_or(0) < 1
    {
        write_all(2, b"pfroutectl: unexpected pf_route_ndp_summary telemetry\n");
        return 11;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"pfroutectl: lpm_ifscope=OK ndp_dad=OK ",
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
