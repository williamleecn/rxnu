#![no_std]
#![no_main]

//! `/usr/bin/rxnu27ctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! `v27.0.0` Major Architecture GA (`140` Milestones & `28` Intel VT-d IOMMU Domains)
//! Verification Utility (Stage M140):
//! 1. Opens `/dev/dext` (`O_RDWR = 2`) and checks in a `.dext` `IOUserServer`
//!    (`DEXT_IOC_SERVER_CHECKIN`).
//! 2. Pins a 16 KiB (`4` pages) user-space RW VT-d DMA IOVA window (`DEXT_IOC_PIN_DMA_IOVA`)
//!    and verifies `DEXT_DMA_EXEC_FORBIDDEN` is strictly rejected with `EACCES` (`errno == 13`,
//!    `wx_dma_rejects >= 1`).
//! 3. Emits an `IOReporter` counter sample (`DEXT_IOC_EMIT_IOREPORT`), tears down the server
//!    (`DEXT_IOC_SERVER_TEARDOWN`), and closes `fd`.
//! 4. Verifies `hw.activecpu == 4` (`sysctl [6, 25]`) and `Commpage v14` (`0x0000_7FFF_FFE0_0000`),
//!    queries `sysctl [1, 221]` (`kern.driverkit_dext_v27_summary`), prints:
//!    `rxnu27ctl: release=v27.0.0 milestones=140 dext_iova=OK wx_dma=EACCES smp_cpus=4 <summary> status=OK\n`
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
    "call rxnu27ctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn rxnu27ctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open /dev/dext (O_RDWR = 2).
    let fd = match bsd_syscall6(SYS_OPEN, DEV_DEXT_CSTR.as_ptr() as u64, O_RDWR, 0, 0, 0, 0) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"rxnu27ctl: open /dev/dext failed\n");
            return 1;
        }
    };

    // 2. Check in a .dext IOUserServer (DEXT_IOC_SERVER_CHECKIN).
    let mut checkin_wire = encode_checkin_wire(DEXT_TEST_BUNDLE_HASH, DEXT_TEST_VTD_DOMAIN_HINT);
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DEXT_IOC_SERVER_CHECKIN,
        checkin_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: DEXT_IOC_SERVER_CHECKIN failed\n");
        return 2;
    }
    let (server_id, rpc_tag) = decode_checkin_out(&checkin_wire);
    let expected_tag = DEXT_TEST_BUNDLE_HASH ^ (DEXT_RPC_TAG_PREFIX | server_id);
    if server_id == 0 || rpc_tag != expected_tag {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: DEXT_IOC_SERVER_CHECKIN invalid server_id/rpc_tag\n");
        return 3;
    }

    // 3. Pin a 16 KiB (4 pages) user-space RW DMA window (DEXT_IOC_PIN_DMA_IOVA).
    let dma_uva = DEXT_DMA_BACKING.0.as_ptr() as u64;
    let mut rw_pin = encode_dma_pin_wire(
        server_id,
        DEXT_DMA_DIR_READ | DEXT_DMA_DIR_WRITE,
        dma_uva,
        DEXT_DMA_WINDOW_SIZE,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DEXT_IOC_PIN_DMA_IOVA,
        rw_pin.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let teardown_bytes = server_id.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            DEXT_IOC_SERVER_TEARDOWN,
            teardown_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: DEXT_IOC_PIN_DMA_IOVA RW 16KiB failed\n");
        return 4;
    }
    let pinned_iova = decode_dma_pin_iova(&rw_pin);
    if pinned_iova < DEXT_USER_IOVA_BASE || (pinned_iova & 0xFFF) != 0 {
        let teardown_bytes = server_id.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            DEXT_IOC_SERVER_TEARDOWN,
            teardown_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: pinned VT-d IOVA out of range\n");
        return 5;
    }

    // 4. Verify DEXT_DMA_EXEC_FORBIDDEN is strictly rejected with EACCES (13).
    let mut wx_pin = encode_dma_pin_wire(
        server_id,
        DEXT_DMA_DIR_READ | DEXT_DMA_DIR_WRITE | DEXT_DMA_EXEC_FORBIDDEN,
        dma_uva,
        DEXT_WX_TEST_SIZE,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DEXT_IOC_PIN_DMA_IOVA,
        wx_pin.as_mut_ptr() as u64,
        0,
        0,
        0,
    ) != Err(ERRNO_EACCES)
    {
        let teardown_bytes = server_id.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            DEXT_IOC_SERVER_TEARDOWN,
            teardown_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: DEXT_DMA_EXEC_FORBIDDEN did not fail with EACCES\n");
        return 6;
    }

    // 5. Emit an IOReporter counter sample (DEXT_IOC_EMIT_IOREPORT).
    let mut report_wire = encode_ioreport_wire(
        server_id,
        DEXT_TEST_IOREPORT_CHANNEL,
        DEXT_TEST_IOREPORT_DELTA,
    );
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        DEXT_IOC_EMIT_IOREPORT,
        report_wire.as_mut_ptr() as u64,
        0,
        0,
        0,
    )
    .is_err()
        || decode_ioreport_total(&report_wire) < DEXT_TEST_IOREPORT_DELTA
    {
        let teardown_bytes = server_id.to_le_bytes();
        let _ = bsd_syscall6(
            SYS_IOCTL,
            fd,
            DEXT_IOC_SERVER_TEARDOWN,
            teardown_bytes.as_ptr() as u64,
            0,
            0,
            0,
        );
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"rxnu27ctl: DEXT_IOC_EMIT_IOREPORT failed\n");
        return 7;
    }

    // 6. Tear down the IOUserServer (DEXT_IOC_SERVER_TEARDOWN) and close fd.
    let teardown_bytes = server_id.to_le_bytes();
    let teardown_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        DEXT_IOC_SERVER_TEARDOWN,
        teardown_bytes.as_ptr() as u64,
        0,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if teardown_res.is_err() || close_res.is_err() {
        write_all(2, b"rxnu27ctl: DEXT_IOC_SERVER_TEARDOWN or close failed\n");
        return 8;
    }

    // 7. Verify hw.activecpu ([6, 25] == 4) and Commpage v14 (0x0000_7FFF_FFE0_0000).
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
        write_all(2, b"rxnu27ctl: sysctl hw.activecpu [6, 25] != 4\n");
        return 9;
    }

    let cp_ver =
        core::ptr::read_volatile((COMM_PAGE64_BASE_ADDR + COMM_PAGE_VERSION_OFFSET) as *const u16);
    let cp_cpus = core::ptr::read_volatile(
        (COMM_PAGE64_BASE_ADDR + COMM_PAGE_ACTIVE_CPUS_OFFSET) as *const u8,
    );
    if cp_ver != EXPECTED_COMMPAGE_VERSION || (cp_cpus as i32) != EXPECTED_SMP_CPUS {
        write_all(2, b"rxnu27ctl: Commpage v14 version/active_cpus mismatch\n");
        return 10;
    }

    // 8. Query sysctl [1, 221] (kern.driverkit_dext_v27_summary).
    let sum_mib: [i32; 2] = [CTL_KERN, KERN_DRIVERKIT_DEXT_V27_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    if bsd_syscall6(
        SYS_SYSCTL,
        sum_mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    )
    .is_err()
    {
        write_all(
            2,
            b"rxnu27ctl: sysctl kern.driverkit_dext_v27_summary [1, 221] failed\n",
        );
        return 11;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty()
        || parse_kv_u64(summary, b"milestones=") != Some(EXPECTED_MILESTONES)
        || parse_kv_u64(summary, b"vtd_domains=") != Some(EXPECTED_VTD_DOMAINS)
        || parse_kv_u64(summary, b"xnu_bsd_syscalls=") != Some(EXPECTED_XNU_BSD_SYSCALLS)
        || parse_kv_u64(summary, b"servers_checked_in=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"dma_pins=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"wx_dma_rejects=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"iotlb_teardowns=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"ioreport_samples=").unwrap_or(0) < 1
    {
        write_all(2, b"rxnu27ctl: unexpected driverkit_dext_v27_summary telemetry\n");
        return 12;
    }

    let mut out_line = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out_line,
        &mut pos,
        b"rxnu27ctl: release=v27.0.0 milestones=140 dext_iova=OK wx_dma=EACCES smp_cpus=4 ",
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
