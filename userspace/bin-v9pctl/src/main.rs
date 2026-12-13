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

const CTL_KERN: i32 = 1;
const KERN_PCI_VIRTIO_9P_SUMMARY_OID: i32 = 285;

const V9P_IOC_GET_INFO: u64 = 0x4030_3901;
const V9P_IOC_RPC_PROBE: u64 = 0xC020_3902;

const V9P_INFO_WIRE_LEN: usize = 48;
const V9P_RPC_PROBE_WIRE_LEN: usize = 32;

const EXPECTED_V9P_VENDOR_ID: u16 = 0x1af4;
const EXPECTED_V9P_DEVICE_ID: u16 = 0x1049;
const EXPECTED_VTD_DOMAIN: u16 = 41;
const EXPECTED_PCI_BUS: u8 = 8;
const EXPECTED_MOUNT_TAG_PREFIX: &[u8; 14] = b"rxnu_ipc_tag00";
const EXPECTED_DMA_IOVA_BASE: u64 = 0x5200_0000;

const V9P_OP_TVERSION_PROBE: u32 = 1;
const V9P_OP_TATTACH_CLUNK_PROBE: u32 = 2;
const V9P_REQUESTED_MSIZE: u32 = 8192;
const MIN_NEGOTIATED_MSIZE: u32 = 4096;
const V9P_COOKIE_TVERSION: u64 = 0x5258_4E55_3950_0001;
const V9P_COOKIE_TATTACH_CLUNK: u64 = 0x5258_4E55_3950_0002;

const DEV_V9P0_CSTR: &[u8] = b"/dev/v9p0\0";
const SYSCTL_V9P_SUMMARY_CSTR: &[u8] = b"kern.pci_virtio_9p_summary\0";

#[repr(C)]
#[derive(Clone, Copy)]
struct Virtio9pInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_present: u8,
    negotiated_msize: u32,
    tag_len: u32,
    mount_tag: [u8; 16],
    bar4_len_bytes: u64,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Virtio9pRpcProbeWire {
    op: u32,
    requested_msize: u32,
    probe_cookie: u64,
    out_negotiated_msize: u32,
    out_completed_rpcs: u32,
    out_reply_digest64: u64,
}

const _: () = {
    assert!(size_of::<Virtio9pInfoWire>() == V9P_INFO_WIRE_LEN);
    assert!(offset_of!(Virtio9pInfoWire, vendor_id) == 0);
    assert!(offset_of!(Virtio9pInfoWire, device_id) == 2);
    assert!(offset_of!(Virtio9pInfoWire, vtd_domain) == 4);
    assert!(offset_of!(Virtio9pInfoWire, pci_bus) == 6);
    assert!(offset_of!(Virtio9pInfoWire, hw_present) == 7);
    assert!(offset_of!(Virtio9pInfoWire, negotiated_msize) == 8);
    assert!(offset_of!(Virtio9pInfoWire, tag_len) == 12);
    assert!(offset_of!(Virtio9pInfoWire, mount_tag) == 16);
    assert!(offset_of!(Virtio9pInfoWire, bar4_len_bytes) == 32);
    assert!(offset_of!(Virtio9pInfoWire, dma_iova_base) == 40);

    assert!(size_of::<Virtio9pRpcProbeWire>() == V9P_RPC_PROBE_WIRE_LEN);
    assert!(offset_of!(Virtio9pRpcProbeWire, op) == 0);
    assert!(offset_of!(Virtio9pRpcProbeWire, requested_msize) == 4);
    assert!(offset_of!(Virtio9pRpcProbeWire, probe_cookie) == 8);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_negotiated_msize) == 16);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_completed_rpcs) == 20);
    assert!(offset_of!(Virtio9pRpcProbeWire, out_reply_digest64) == 24);
};

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call v9pctl_entry",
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
