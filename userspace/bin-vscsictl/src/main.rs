#![no_std]
#![no_main]

//! `/usr/bin/vscsictl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising Stage M89 (`v16.4.0`) PCIe VirtIO 1.0 Modern SCSI HBA (`virtio-scsi-pci` `1af4:1048` /
//! `1af4:1004`, VT-d Domain `18`), BSD `/dev/vscsi0`, and `sysctl [1, 170]` (`kern.virtio_scsi_summary`):
//! 1. Opens `/dev/vscsi0` (`O_RDWR`) and queries `VSCSI_IOC_GET_INFO` (`0x4018_5301`, 24 bytes)
//!    verifying `vtd_domain == 18` and `sector_size == 512`.
//! 2. Executes `INQUIRY (0x12)` via `VSCSI_IOC_EXEC_CDB` (`0xC228_5302`, 552 bytes) verifying
//!    `scsi_status == 0` and non-empty vendor/product string.
//! 3. Executes `READ_CAPACITY_10 (0x25)` verifying `block_len == 512` and `total_blocks >= 2048`.
//! 4. Executes `WRITE_10 (0x2A)` at `LBA 42` with a 512-byte pattern prefixed by
//!    `b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!"`, followed by `READ_10 (0x28)` at `LBA 42`, verifying
//!    all 512 bytes round-trip identically.
//! 5. Closes `/dev/vscsi0`, queries `sysctl [1, 170]`, and prints:
//!    `vscsictl: dev=/dev/vscsi0 inquiry=OK lba42_rw=OK <summary> status=OK\n`.

mod p65_ext;

use core::arch::asm;
use core::panic::PanicInfo;
use p65_ext::*;


#[no_mangle]
pub unsafe extern "C" fn vscsictl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    // 1. Open `/dev/vscsi0` (`O_RDWR`).
    let fd = match bsd_syscall6(
        SYS_OPEN,
        b"/dev/vscsi0\0".as_ptr() as u64,
        O_RDWR,
        0,
        0,
        0,
        0,
    ) {
        Ok((fd, _)) => fd,
        Err(_) => {
            write_all(2, b"vscsictl: open /dev/vscsi0 failed\n");
            return 1;
        }
    };

    // 2. Query `VSCSI_IOC_GET_INFO` (24 bytes) verifying `vtd_domain == 18` and `sector_size == 512`.
    let mut info = VscsiInfoWire {
        hw_online: 0,
        vtd_domain: 0,
        max_target: 0,
        max_lun: 0,
        sector_size: 0,
        total_blocks: 0,
    };
    if bsd_syscall6(
        SYS_IOCTL,
        fd,
        VSCSI_IOC_GET_INFO,
        (&mut info as *mut VscsiInfoWire) as u64,
        0,
        0,
        0,
    )
    .is_err()
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: VSCSI_IOC_GET_INFO failed\n");
        return 2;
    }
    if info.vtd_domain != EXPECTED_VTD_DOMAIN
        || info.sector_size != EXPECTED_SECTOR_BYTES
        || info.total_blocks < MIN_EXPECTED_BLOCKS
        || info.hw_online > 1
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vscsictl: VSCSI_IOC_GET_INFO unexpected vtd_domain/sector_size\n",
        );
        return 3;
    }

    // 3. Execute SPC-4 `INQUIRY (0x12)` (36 bytes) and verify `scsi_status == 0` & vendor/product present.
    let mut inq = VscsiExecCdbWire::zeroed();
    inq.lun = 0;
    inq.cdb_len = 6;
    inq.direction = VSCSI_DIR_IN;
    inq.data_len = 36;
    inq.cdb[0] = SCSI_OP_INQUIRY;
    inq.cdb[4] = 36;
    if !exec_cdb_ioctl(fd, &mut inq)
        || !has_printable_nonspace(&inq.data[8..16])
        || !has_printable_nonspace(&inq.data[16..32])
    {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI INQUIRY (0x12) failed\n");
        return 4;
    }

    // 4. Execute SBC-3 `READ_CAPACITY_10 (0x25)` (8 bytes) verifying `block_len == 512` & `total_blocks >= 2048`.
    let mut cap = VscsiExecCdbWire::zeroed();
    cap.lun = 0;
    cap.cdb_len = 10;
    cap.direction = VSCSI_DIR_IN;
    cap.data_len = 8;
    cap.cdb[0] = SCSI_OP_READ_CAPACITY_10;
    if !exec_cdb_ioctl(fd, &mut cap) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI READ_CAPACITY_10 (0x25) failed\n");
        return 5;
    }
    let last_lba = u32::from_be_bytes([cap.data[0], cap.data[1], cap.data[2], cap.data[3]]);
    let block_len = u32::from_be_bytes([cap.data[4], cap.data[5], cap.data[6], cap.data[7]]);
    let total_blocks = (last_lba as u64).saturating_add(1);
    if block_len != EXPECTED_SECTOR_BYTES || total_blocks < MIN_EXPECTED_BLOCKS {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(
            2,
            b"vscsictl: READ_CAPACITY_10 unexpected block_len or total_blocks\n",
        );
        return 6;
    }

    // 5. Execute `WRITE_10 (0x2A)` at `LBA 42` with 512-byte pattern (`b"RXNU-M89-VIRTIO-SCSI-LBA42-VERIFIED!"`).
    let expected_sector = build_lba42_pattern();
    let lba_be = TEST_LBA.to_be_bytes();
    let xfer_one_be = 1u16.to_be_bytes();

    let mut wr = VscsiExecCdbWire::zeroed();
    wr.lun = 0;
    wr.cdb_len = 10;
    wr.direction = VSCSI_DIR_OUT;
    wr.data_len = 512;
    wr.cdb[0] = SCSI_OP_WRITE_10;
    wr.cdb[2..6].copy_from_slice(&lba_be);
    wr.cdb[7..9].copy_from_slice(&xfer_one_be);
    wr.data = expected_sector;
    if !exec_cdb_ioctl(fd, &mut wr) {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI WRITE_10 (0x2A) LBA 42 failed\n");
        return 7;
    }

    // 6. Execute `READ_10 (0x28)` at `LBA 42` and verify all 512 bytes round-trip identically.
    let mut rd = VscsiExecCdbWire::zeroed();
    rd.lun = 0;
    rd.cdb_len = 10;
    rd.direction = VSCSI_DIR_IN;
    rd.data_len = 512;
    rd.cdb[0] = SCSI_OP_READ_10;
    rd.cdb[2..6].copy_from_slice(&lba_be);
    rd.cdb[7..9].copy_from_slice(&xfer_one_be);
    if !exec_cdb_ioctl(fd, &mut rd) || rd.data != expected_sector {
        let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);
        write_all(2, b"vscsictl: SCSI READ_10 (0x28) LBA 42 verify mismatch\n");
        return 8;
    }

    // 7. Close `/dev/vscsi0` and query `sysctl [1, 170]` (`kern.virtio_scsi_summary`).
    let _ = bsd_syscall6(SYS_CLOSE, fd, 0, 0, 0, 0, 0);

    let mib: [i32; 2] = [1, KERN_VIRTIO_SCSI_SUMMARY_OID];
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
        write_all(2, b"vscsictl: sysctl [1, 170] failed\n");
        return 9;
    }

    let mut valid_len = sum_len.min(sum_buf.len());
    while valid_len > 0 && (sum_buf[valid_len - 1] == 0 || sum_buf[valid_len - 1] == b'\n') {
        valid_len -= 1;
    }
    let summary = &sum_buf[..valid_len];

    if parse_kv_u64(summary, b"vtd_domain=") != Some(18)
        || parse_kv_u64(summary, b"cdb_ops=").unwrap_or(0) < 4
        || parse_kv_u64(summary, b"inquiry_ops=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"read_blocks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"write_blocks=").unwrap_or(0) < 1
        || parse_kv_u64(summary, b"bytes_xfer=").unwrap_or(0) < 1024
        || parse_kv_u64(summary, b"seqlock_seq=").unwrap_or(0) < 2
    {
        write_all(2, b"vscsictl: unexpected virtio_scsi_summary telemetry: ");
        write_all(2, summary);
        write_all(2, b"\n");
        return 10;
    }

    let mut out = [0u8; 512];
    let mut pos = 0usize;
    append_bytes(
        &mut out,
        &mut pos,
        b"vscsictl: dev=/dev/vscsi0 inquiry=OK lba42_rw=OK ",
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
