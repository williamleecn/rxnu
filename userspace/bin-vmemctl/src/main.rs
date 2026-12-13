#![no_std]
#![no_main]

//! `/usr/bin/vmemctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O
//! utility exercising Stage M179 (`v34.4.0`, Phase XXXVI) VirtIO-MEM Dynamic Memory Hotplug
//! PCIe Bus-3 Controller (`1af4:1058`, Intel VT-d Domain `36`, `IOVA = 0x4D00_0000`),
//! BSD `/dev/vmem0`, and `sysctl [1, 260]` (`kern.pci_virtio_mem_summary`):
//! 1. Opens `/dev/vmem0` (`O_RDWR = 2`) and queries `VMEM_IOC_GET_INFO` (`0x4028_4D01`, `40` bytes),
//!    verifying `vendor_id == 0x1AF4`, `device_id == 0x1058`, `vtd_domain == 36`,
//!    `pci_bus == 3`, `region_base_pa == 0x1_0000_0000`, `region_size_bytes == 0x0400_0000`
//!    (`64 MiB`), `block_size_bytes == 0x0020_0000` (`2 MiB`), `dma_iova_base == 0x4D00_0000`.
//! 2. Exercises `VMEM_IOC_PLUG_PROBE` (`0xC020_4D02`, `32` bytes):
//!    - Plugs `2` blocks (`4 MiB`) at `block_offset_idx = 0` (`req_type = 0`
//!      `VIRTIO_MEM_REQ_PLUG`, `nb_blocks = 2`), verifying `out_resp_type == 0`
//!      (`VIRTIO_MEM_RESP_ACK`) and `out_plugged_bytes >= 0x0040_0000` (`4 MiB`).
//!    - Queries `STATE` (`req_type = 3` `VIRTIO_MEM_REQ_STATE`, `nb_blocks = 2`,
//!      `block_offset_idx = 0`), verifying `out_resp_type == 0` and `out_state == 0`
//!      (`VIRTIO_MEM_STATE_PLUGGED`).
//! 3. Queries `sysctl [1, 260]` (`kern.pci_virtio_mem_summary`), closes `fd`, prints:
//!    `vmemctl: dev=/dev/vmem0 id=1af4:1058 bus3_hotplug=OK <summary> status=OK\n` and exits `0`.

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

const SYS_EXIT: u32 = 1;
const SYS_WRITE: u32 = 4;
const SYS_OPEN: u32 = 5;
const SYS_CLOSE: u32 = 6;
const SYS_IOCTL: u32 = 54;
const SYS_SYSCTL: u32 = 202;

const O_RDWR: u64 = 0x0002;

const VMEM_IOC_GET_INFO: u64 = 0x4028_4D01;
const VMEM_IOC_PLUG_PROBE: u64 = 0xC020_4D02;

const VMEM_INFO_WIRE_LEN: usize = 40;
const VMEM_PLUG_PROBE_WIRE_LEN: usize = 32;

const CTL_KERN: i32 = 1;
const KERN_PCI_VIRTIO_MEM_SUMMARY_OID: i32 = 260;

const EXPECTED_VMEM_VENDOR_ID: u16 = 0x1AF4;
const EXPECTED_VMEM_DEVICE_ID: u16 = 0x1058;
const EXPECTED_VTD_DOMAIN: u16 = 36;
const EXPECTED_PCI_BUS: u8 = 3;
const EXPECTED_REGION_BASE_PA: u64 = 0x1_0000_0000;
const EXPECTED_REGION_SIZE_BYTES: u64 = 0x0400_0000;
const EXPECTED_BLOCK_SIZE_BYTES: u32 = 0x0020_0000;
const EXPECTED_DMA_IOVA_BASE: u64 = 0x4D00_0000;

const VIRTIO_MEM_REQ_PLUG: u16 = 0;
const VIRTIO_MEM_REQ_STATE: u16 = 3;
const VIRTIO_MEM_RESP_ACK: u32 = 0;
const VIRTIO_MEM_STATE_PLUGGED: u32 = 0;

const PROBE_NB_BLOCKS: u16 = 2;
const PROBE_BLOCK_OFFSET_IDX: u32 = 0;
const MIN_PLUGGED_BYTES_AFTER_2_BLOCKS: u64 = 0x0040_0000;

#[repr(C)]
#[derive(Clone, Copy)]
struct VmemInfoWire {
    vendor_id: u16,
    device_id: u16,
    vtd_domain: u16,
    pci_bus: u8,
    hw_online: u8,
    region_base_pa: u64,
    region_size_bytes: u64,
    block_size_bytes: u32,
    plugged_mb: u32,
    dma_iova_base: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VmemPlugProbeWire {
    req_type: u16,
    nb_blocks: u16,
    block_offset_idx: u32,
    out_resp_type: u32,
    out_state: u32,
    out_plugged_bytes: u64,
    out_requested_bytes: u64,
}

const _: () = assert!(core::mem::size_of::<VmemInfoWire>() == VMEM_INFO_WIRE_LEN);
const _: () = assert!(core::mem::size_of::<VmemPlugProbeWire>() == VMEM_PLUG_PROBE_WIRE_LEN);

global_asm!(
    ".global _start",
    ".global main",
    "_start:",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call vmemctl_entry",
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

#[no_mangle]
pub unsafe extern "C" fn vmemctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vmem0` (`O_RDWR = 2`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vmem0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok(fd) => fd,
        Err(_) => {
            write_all(2, b"vmemctl: open /dev/vmem0 failed\n");
            return 1;
        }
    };

    // 2. Query `VMEM_IOC_GET_INFO` (`0x4028_4D01`, 40 bytes).
    let mut info = VmemInfoWire {
        vendor_id: 0,
        device_id: 0,
        vtd_domain: 0,
        pci_bus: 0,
        hw_online: 0,
        region_base_pa: 0,
        region_size_bytes: 0,
        block_size_bytes: 0,
        plugged_mb: 0,
        dma_iova_base: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMEM_IOC_GET_INFO,
        (&mut info as *mut VmemInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
        || info.vendor_id != EXPECTED_VMEM_VENDOR_ID
        || info.device_id != EXPECTED_VMEM_DEVICE_ID
        || info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.pci_bus != EXPECTED_PCI_BUS
        || info.region_base_pa != EXPECTED_REGION_BASE_PA
        || info.region_size_bytes != EXPECTED_REGION_SIZE_BYTES
        || info.block_size_bytes != EXPECTED_BLOCK_SIZE_BYTES
        || info.dma_iova_base != EXPECTED_DMA_IOVA_BASE
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vmemctl: VMEM_IOC_GET_INFO verification failed\n");
        return 2;
    }
    let _ = (info.hw_online, info.plugged_mb);

    // 3.1 Plug 2 blocks (4 MiB) at `block_offset_idx = 0` (`VIRTIO_MEM_REQ_PLUG = 0`).
    let mut plug_req = VmemPlugProbeWire {
        req_type: VIRTIO_MEM_REQ_PLUG,
        nb_blocks: PROBE_NB_BLOCKS,
        block_offset_idx: PROBE_BLOCK_OFFSET_IDX,
        out_resp_type: u32::MAX,
        out_state: u32::MAX,
        out_plugged_bytes: 0,
        out_requested_bytes: 0,
    };
    let plug_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMEM_IOC_PLUG_PROBE,
        (&mut plug_req as *mut VmemPlugProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        plug_req.req_type,
        plug_req.nb_blocks,
        plug_req.block_offset_idx,
        plug_req.out_state,
        plug_req.out_requested_bytes,
    );
    if plug_res.is_err()
        || plug_req.out_resp_type != VIRTIO_MEM_RESP_ACK
        || plug_req.out_plugged_bytes < MIN_PLUGGED_BYTES_AFTER_2_BLOCKS
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vmemctl: VMEM_IOC_PLUG_PROBE PLUG verification failed\n");
        return 3;
    }

    // 3.2 Query `STATE` (`VIRTIO_MEM_REQ_STATE = 3`, `nb_blocks = 2`, `block_offset_idx = 0`).
    let mut state_req = VmemPlugProbeWire {
        req_type: VIRTIO_MEM_REQ_STATE,
        nb_blocks: PROBE_NB_BLOCKS,
        block_offset_idx: PROBE_BLOCK_OFFSET_IDX,
        out_resp_type: u32::MAX,
        out_state: u32::MAX,
        out_plugged_bytes: 0,
        out_requested_bytes: 0,
    };
    let state_res = bsd_syscall6(
        SYS_IOCTL,
        fd,
        VMEM_IOC_PLUG_PROBE,
        (&mut state_req as *mut VmemPlugProbeWire) as u64,
        0,
        0,
        0,
    );
    let _ = (
        state_req.req_type,
        state_req.nb_blocks,
        state_req.block_offset_idx,
        state_req.out_plugged_bytes,
        state_req.out_requested_bytes,
    );
    if state_res.is_err()
        || state_req.out_resp_type != VIRTIO_MEM_RESP_ACK
        || state_req.out_state != VIRTIO_MEM_STATE_PLUGGED
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vmemctl: VMEM_IOC_PLUG_PROBE STATE verification failed\n");
        return 4;
    }

    // 4. Query `sysctl [1, 260]` (`kern.pci_virtio_mem_summary`) and close `fd`.
    let mib: [i32; 2] = [CTL_KERN, KERN_PCI_VIRTIO_MEM_SUMMARY_OID];
    let mut sum_buf = [0u8; 384];
    let mut sum_len: usize = sum_buf.len();
    let sysctl_res = bsd_syscall6(
        SYS_SYSCTL,
        mib.as_ptr() as u64,
        2,
        sum_buf.as_mut_ptr() as u64,
        (&mut sum_len as *mut usize) as u64,
        0,
        0,
    );
    let close_res = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
    if sysctl_res.is_err() || close_res.is_err() {
        write_all(2, b"vmemctl: sysctl [1, 260] or close failed\n");
        return 5;
    }

    let summary = trim_cstr_summary(&sum_buf, sum_len);
    if summary.is_empty() {
        write_all(2, b"vmemctl: empty pci_virtio_mem_summary telemetry\n");
        return 6;
    }
    if let Some(dom) = parse_kv_u64(summary, b"vtd_domain=") {
        if dom != (EXPECTED_VTD_DOMAIN as u64) {
            write_all(2, b"vmemctl: unexpected pci_virtio_mem_summary vtd_domain: ");
            write_all(2, summary);
            write_all(2, b"\n");
            return 7;
        }
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vmemctl: dev=/dev/vmem0 id=1af4:1058 bus3_hotplug=OK ",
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
