#![no_std]
#![no_main]

//! `/usr/bin/v9pctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M204 (`v39.4.0`, Phase XLI) Virtio-9P (`virtio-9p-pci`, `1af4:1049`)
//! Plan 9 `9P2000.L` IPC Transport on Secondary PCIe Bus-8 (`08:00.0`, Intel VT-d Domain `41`,
//! `IOVA = 0x5200_0000`), BSD `/dev/v9p0`, and `sysctlbyname("kern.pci_virtio_9p_summary")`:
//! 1. Opens `/dev/v9p0` (`O_RDWR = 2`).
//! 2. Queries `V9P_IOC_GET_INFO` (`0x4030_3901`, `48` bytes), verifying `vendor_id == 0x1af4`,
//!    `device_id == 0x1049`, `vtd_domain == 41`, `dma_iova_base == 0x5200_0000`,
//!    `&mount_tag[..14] == b"rxnu_ipc_tag00"`, and (when `hw_present == 1`) `pci_bus == 8`.
//! 3. Exercises `V9P_IOC_RPC_PROBE` (`0xC020_3902`, `32` bytes):
//!    - `op = 1` (`TVERSION_PROBE`), `requested_msize = 8192`,
//!      `probe_cookie = 0x5258_4E55_3950_0001`: verifies `ioctl == 0`,
//!      `out_negotiated_msize >= 4096`, and `out_reply_digest64 != 0`.
//!    - `op = 2` (`TATTACH_CLUNK_PROBE`), `requested_msize = 8192`,
//!      `probe_cookie = 0x5258_4E55_3950_0002`: verifies `ioctl == 0` and
//!      `out_completed_rpcs >= 2`.
//! 4. Queries `sysctlbyname("kern.pci_virtio_9p_summary")` (`[1, 285]` fallback), closes `fd`,
//!    prints:
//!    `v9pctl: dev=/dev/v9p0 id=1af4:1049 bus8_9p_rpc_dma=OK <summary> status=OK\n`
//!    and exits `0`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn v9pctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/v9p0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        DEV_V9P0_CSTR.as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"v9pctl: open /dev/v9p0 failed\n");
            return 1;
        }
    };

    // 2. Call `V9P_IOC_GET_INFO` (`0x4030_3901`, 48 bytes).
    let mut info = Virtio9pInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_present: 0,
        negotiated_msize: 0,
        tag_len: 0,
        mount_tag: [0u8; 16],
        bar4_len_bytes: 0,
        dma_iova_base: 0,
    };
    let info_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        V9P_IOC_GET_INFO,
        (&mut info as *mut Virtio9pInfoWire) as u64,
        0,
        0,
        0,
    );
    let _ = (info.negotiated_msize, info.tag_len, info.bar4_len_bytes);
    if info_res != Ok(0)
        || info.vendor_id != EXPECTED_V9P_VENDOR_ID
        || info.device_id != EXPECTED_V9P_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
        || &info.mount_tag[..14] != EXPECTED_MOUNT_TAG_PREFIX
        || (info.hw_present == 1 && info.pci_bus != EXPECTED_PCI_BUS)
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"v9pctl: V9P_IOC_GET_INFO verification failed\n");
        return 2;
    }

    // 3. Call `V9P_IOC_RPC_PROBE` (`0xC020_3902`, 32 bytes):
    //    `op = 1 (TVERSION_PROBE)`, `requested_msize = 8192`,
    //    `probe_cookie = 0x5258_4E55_3950_0001`.
    let mut tver_req = Virtio9pRpcProbeWire {
        op: V9P_OP_TVERSION_PROBE,
        requested_msize: V9P_REQUESTED_MSIZE,
        probe_cookie: V9P_COOKIE_TVERSION,
        out_negotiated_msize: 0,
        out_completed_rpcs: 0,
        out_reply_digest64: 0,
    };
    let tver_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        V9P_IOC_RPC_PROBE,
        (&mut tver_req as *mut Virtio9pRpcProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        tver_req.op,
        tver_req.requested_msize,
        tver_req.probe_cookie,
        tver_req.out_completed_rpcs,
    );
    if tver_res != Ok(0)
        || tver_req.out_negotiated_msize < MIN_NEGOTIATED_MSIZE
        || tver_req.out_reply_digest64 == 0
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"v9pctl: V9P_IOC_RPC_PROBE TVERSION_PROBE failed\n");
        return 3;
    }

    // 4. Call `V9P_IOC_RPC_PROBE` (`0xC020_3902`, 32 bytes):
    //    `op = 2 (TATTACH_CLUNK_PROBE)`, `requested_msize = 8192`,
    //    `probe_cookie = 0x5258_4E55_3950_0002`.
    let mut tatt_req = Virtio9pRpcProbeWire {
        op: V9P_OP_TATTACH_CLUNK_PROBE,
        requested_msize: V9P_REQUESTED_MSIZE,
        probe_cookie: V9P_COOKIE_TATTACH_CLUNK,
        out_negotiated_msize: 0,
        out_completed_rpcs: 0,
        out_reply_digest64: 0,
    };
    let tatt_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        V9P_IOC_RPC_PROBE,
        (&mut tatt_req as *mut Virtio9pRpcProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        tatt_req.op,
        tatt_req.requested_msize,
        tatt_req.probe_cookie,
        tatt_req.out_negotiated_msize,
        tatt_req.out_reply_digest64,
    );
    if tatt_res != Ok(0) || tatt_req.out_completed_rpcs < 2 {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"v9pctl: V9P_IOC_RPC_PROBE TATTACH_CLUNK_PROBE failed\n");
        return 4;
    }

    // 5. Read `sysctlbyname("kern.pci_virtio_9p_summary")` (`[1, 285]`) and close `fd`.
    let mut sum_buf = [0u8; 768];
    let sysctl_res = sysctlbyname_or_mib_bytes(
        SYSCTL_V9P_SUMMARY_CSTR,
        CTL_KERN,
        KERN_PCI_VIRTIO_9P_SUMMARY_OID,
        &mut sum_buf,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    let sum_len = match (sysctl_res, close_res) {
        (Ok(len), Ok(_)) => len,
        _ => {
            write_all(
                2,
                b"v9pctl: sysctlbyname kern.pci_virtio_9p_summary or close failed\n",
            );
            return 5;
        }
    };

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"v9pctl: empty pci_virtio_9p_summary telemetry\n");
        return 6;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(
                2,
                b"v9pctl: unexpected pci_virtio_9p_summary vtd_domain: ",
            );
            write_all(2, summary);
            write_all(2, b"\n");
            return 7;
        }
    }

    let mut out = [0u8; 1024];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"v9pctl: dev=/dev/v9p0 id=1af4:1049 bus8_9p_rpc_dma=OK ",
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
