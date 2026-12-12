//! Stage M89 (`v16.4.0`) — Host Integration Tests for BSD `/dev/vscsi0` VirtIO-SCSI Block Pass-Through
//! (`VSCSI_IOC_GET_INFO`, `VSCSI_IOC_EXEC_CDB` `INQUIRY` / `WRITE_10` / `READ_10` / out-of-range
//! `CHECK_CONDITION`) and `sysctl` `[1, 170]` summary telemetry.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_IOCTL, SYS_OPEN, SYS_SYSCTL,
};
use rxnu_bsd::vfs::{RamFs, O_RDWR};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const DEV_VSCSI0_PATH: &[u8] = b"/dev/vscsi0\0";
const VSCSI_IOC_GET_INFO: u64 = 0x4018_5301;
const VSCSI_IOC_EXEC_CDB: u64 = 0xC228_5302;
const VSCSI_INFO_WIRE_LEN: usize = 24;
const VSCSI_EXEC_CDB_WIRE_LEN: usize = 552;
const VSCSI_VTD_DOMAIN: u32 = 18;
const VSCSI_SECTOR_SIZE: u32 = 512;
const VSCSI_DIR_IN: u8 = 1;
const VSCSI_DIR_OUT: u8 = 2;
const SCSI_OP_INQUIRY: u8 = 0x12;
const SCSI_OP_READ_10: u8 = 0x28;
const SCSI_OP_WRITE_10: u8 = 0x2A;
const SCSI_STATUS_GOOD: u8 = 0x00;
const SCSI_STATUS_CHECK_CONDITION: u8 = 0x02;
const KERN_VIRTIO_SCSI_SUMMARY_OID: i32 = 170;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
        arg5_r9: a5,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn build_exec_cdb_wire(
    lun: u16,
    cdb: &[u8],
    direction: u8,
    data_len: u16,
    payload: Option<&[u8]>,
) -> [u8; VSCSI_EXEC_CDB_WIRE_LEN] {
    let mut buf = [0u8; VSCSI_EXEC_CDB_WIRE_LEN];
    buf[0..2].copy_from_slice(&lun.to_le_bytes());
    buf[2] = cdb.len() as u8;
    buf[3] = direction;
    buf[4..6].copy_from_slice(&data_len.to_le_bytes());
    buf[8..8 + cdb.len()].copy_from_slice(cdb);
    if let Some(data) = payload {
        buf[40..40 + data.len()].copy_from_slice(data);
    }
    buf
}

fn exec_vscsi_cdb(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    fd: u64,
    cdb_va: u64,
    req: &[u8; VSCSI_EXEC_CDB_WIRE_LEN],
    stats: &mut SyscallStats,
) -> [u8; VSCSI_EXEC_CDB_WIRE_LEN] {
    proc.task.vm.lock().write_user_bytes(cdb_va, req).unwrap();
    assert!(matches!(
        router.dispatch(
            proc,
            &bsd_frame(SYS_IOCTL, fd, VSCSI_IOC_EXEC_CDB, cdb_va, 0, 0, 0),
            stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(cdb_va, VSCSI_EXEC_CDB_WIRE_LEN)
        .unwrap();
    raw.try_into().unwrap()
}

#[test]
fn test_m89_dev_vscsi0_info_inquiry_write10_read10_check_condition_and_sysctl() {
    assert_eq!(VSCSI_IOC_GET_INFO, 0x4018_5301);
    assert_eq!(VSCSI_IOC_EXEC_CDB, 0xC228_5302);
    assert_eq!(VSCSI_INFO_WIRE_LEN, 24);
    assert_eq!(VSCSI_EXEC_CDB_WIRE_LEN, 552);

    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(8901, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3F00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let path_va = va;
    let info_va = va + 0x40;
    let cdb_va = va + 0x100;

    proc.task
        .vm
        .lock()
        .write_user_bytes(path_va, DEV_VSCSI0_PATH)
        .unwrap();

    // 1. Open `"/dev/vscsi0"` (`O_RDWR`).
    let vscsi_fd = match router.dispatch(
        &proc,
        &bsd_frame(SYS_OPEN, path_va, O_RDWR as u64, 0, 0, 0, 0),
        &mut stats,
    ) {
        SyscallAction::ReturnToUser(fd) if fd >= 0 => fd as u64,
        other => panic!("open(/dev/vscsi0, O_RDWR) failed: {:?}", other),
    };

    // 2. Query `VSCSI_IOC_GET_INFO` (24 bytes):
    //    `[0..4] hw_online, [4..8] vtd_domain, [8..10] max_target, [10..12] max_lun,
    //     [12..16] sector_size, [16..24] total_blocks`.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_IOCTL, vscsi_fd, VSCSI_IOC_GET_INFO, info_va, 0, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let info_raw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(info_va, VSCSI_INFO_WIRE_LEN)
        .unwrap();
    let _hw_online = u32::from_le_bytes(info_raw[0..4].try_into().unwrap());
    let vtd_domain = u32::from_le_bytes(info_raw[4..8].try_into().unwrap());
    let _max_target = u16::from_le_bytes(info_raw[8..10].try_into().unwrap());
    let _max_lun = u16::from_le_bytes(info_raw[10..12].try_into().unwrap());
    let sector_size = u32::from_le_bytes(info_raw[12..16].try_into().unwrap());
    let total_blocks = u64::from_le_bytes(info_raw[16..24].try_into().unwrap());
    assert_eq!(vtd_domain, VSCSI_VTD_DOMAIN);
    assert_eq!(sector_size, VSCSI_SECTOR_SIZE);
    assert!(total_blocks >= 2048, "total_blocks={}", total_blocks);

    // 3a. `INQUIRY` (`cdb_len=6, dir=1, data_len=36, cdb=[0x12, 0, 0, 0, 36, 0]`) -> `scsi_status == 0`.
    let inq_req = build_exec_cdb_wire(0, &[SCSI_OP_INQUIRY, 0, 0, 0, 36, 0], VSCSI_DIR_IN, 36, None);
    let inq_resp = exec_vscsi_cdb(&router, &proc, vscsi_fd, cdb_va, &inq_req, &mut stats);
    assert_eq!(inq_resp[6], SCSI_STATUS_GOOD);

    // 3b. `WRITE_10` at `LBA 19` (`cdb=[0x2A, 0, 0, 0, 0, 19, 0, 0, 1, 0]`) + `READ_10` (`0x28`)
    //     round-tripping 512-byte payload byte-for-byte.
    let mut tx_sector = [0u8; 512];
    for (idx, slot) in tx_sector.iter_mut().enumerate() {
        *slot = ((idx * 13 + 0x5A) & 0xFF) as u8;
    }
    let write_cdb = [SCSI_OP_WRITE_10, 0, 0, 0, 0, 19, 0, 0, 1, 0];
    let write_req = build_exec_cdb_wire(0, &write_cdb, VSCSI_DIR_OUT, 512, Some(&tx_sector));
    let write_resp = exec_vscsi_cdb(&router, &proc, vscsi_fd, cdb_va, &write_req, &mut stats);
    assert_eq!(write_resp[6], SCSI_STATUS_GOOD);

    let read_cdb = [SCSI_OP_READ_10, 0, 0, 0, 0, 19, 0, 0, 1, 0];
    let read_req = build_exec_cdb_wire(0, &read_cdb, VSCSI_DIR_IN, 512, None);
    let read_resp = exec_vscsi_cdb(&router, &proc, vscsi_fd, cdb_va, &read_req, &mut stats);
    assert_eq!(read_resp[6], SCSI_STATUS_GOOD);
    assert_eq!(&read_resp[40..552], &tx_sector[..]);

    // 3c. Out-of-range `READ_10` at `LBA 99999` sets `scsi_status == 0x02` (`CHECK_CONDITION`).
    let oor_lba = 99_999u32.to_be_bytes();
    let oor_cdb = [
        SCSI_OP_READ_10,
        0,
        oor_lba[0],
        oor_lba[1],
        oor_lba[2],
        oor_lba[3],
        0,
        0,
        1,
        0,
    ];
    let oor_req = build_exec_cdb_wire(0, &oor_cdb, VSCSI_DIR_IN, 512, None);
    let oor_resp = exec_vscsi_cdb(&router, &proc, vscsi_fd, cdb_va, &oor_req, &mut stats);
    assert_eq!(oor_resp[6], SCSI_STATUS_CHECK_CONDITION);

    // 4. Query `sysctl [1, 170]` asserting `vtd_domain=18`, `inquiry_ops=1`,
    //    `write_blocks=1`, `read_blocks=1`.
    let (mib_va, len_va, sum_va) = (va + 0x500, va + 0x510, va + 0x540);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(
            mib_va,
            &[1i32.to_le_bytes(), KERN_VIRTIO_SCSI_SUMMARY_OID.to_le_bytes()].concat(),
        )
        .unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0),
            &mut stats,
        ),
        SyscallAction::ReturnToUser(0)
    ));
    let slen = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(len_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    ) as usize;
    let sraw = proc
        .task
        .vm
        .lock()
        .read_user_bytes(sum_va, slen.saturating_sub(1))
        .unwrap();
    let nul_pos = sraw.iter().position(|&b| b == 0).unwrap_or(sraw.len());
    let summary = core::str::from_utf8(&sraw[..nul_pos]).unwrap();
    for needle in [
        "vtd_domain=18",
        "inquiry_ops=1",
        "write_blocks=1",
        "read_blocks=1",
    ] {
        assert!(
            summary.contains(needle),
            "missing {} in {}",
            needle,
            summary
        );
    }

    assert!(matches!(
        router.dispatch(&proc, &bsd_frame(SYS_CLOSE, vscsi_fd, 0, 0, 0, 0, 0), &mut stats),
        SyscallAction::ReturnToUser(0)
    ));
}
