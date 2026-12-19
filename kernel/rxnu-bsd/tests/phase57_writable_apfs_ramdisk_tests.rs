//! RXNU Phase LVII (`M282a` Part 2, `v56.0.0` GA — macOS 26.7.3 Tahoe) — Externalized Test Suite
//! for `16 MiB` POSIX AIO (`newfs_apfs` / `fsck_apfs` Checkpoint Rings), Dynamic `/dev/[r]diskN`
//! RAMDisk Backing (`hdik`, `O_RDWR | O_SHLOCK` `F_GETFL`, `DKIOCUNMAP`, `DKIOCEJECT`), and
//! `#167 mount("apfs", ...)` / `#159 unmount` Live Read-Write `NativeApfsVolume` CoW Persistence!

#![forbid(unsafe_code)]

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::posix_aio_consts::{
    AIO_MAX_TRANSFER_LEN, Aiocb64Wire, SYS_AIO_READ_NUM, SYS_AIO_RETURN_NUM, SYS_AIO_WRITE_NUM,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    F_GETFL, SYS_CLOSE, SYS_FCNTL, SYS_IOCTL, SYS_OPEN, SyscallStats, XnuSyscallRouter,
};
use rxnu_bsd::vfs::{
    DYNAMIC_RAMDISK_FIRST_UNIT, MAX_DYNAMIC_RAMDISK_SECTORS_512, O_RDONLY, O_RDWR, O_WRONLY,
    RamFs, provision_dynamic_ramdisk_in_vfs, provision_dynamic_ramdisk_with_ioregistry,
};
use rxnu_bsd::vfs::disk_consts::{
    DKIOCGETBLOCKCOUNT, DKIOCGETBLOCKSIZE, DKIOCGETBSDUNIT, DKIOCISSOLIDSTATE, DKIOCISWRITABLE,
    DKIOCUNMAP,
};
use rxnu_hal::arch::{SYSCALL_CLASS_UNIX, SyscallAction, SyscallFrame, encode_xnu_syscall};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use std::sync::Arc;

const O_SHLOCK_DARWIN: i32 = 0x0010;

fn bsd(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> SyscallFrame {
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

fn call_ok(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnToUser(v) => v as i64,
        other => panic!("expected ReturnToUser, got {:?}", other),
    }
}

fn call_err(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    frame: SyscallFrame,
    stats: &mut SyscallStats,
) -> i32 {
    match router.dispatch(proc, &frame, stats) {
        SyscallAction::ReturnBsdError(code) => code as i32,
        other => panic!("expected ReturnBsdError, got {:?}", other),
    }
}

fn vm_write(proc: &Arc<BsdProcess>, va: u64, data: &[u8]) {
    proc.task.vm.lock().write_user_bytes(va, data).expect("vm_write");
}

fn vm_read(proc: &Arc<BsdProcess>, va: u64, len: usize) -> Vec<u8> {
    proc.task.vm.lock().read_user_bytes(va, len).expect("vm_read")
}

fn write_cstr(proc: &Arc<BsdProcess>, va: u64, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    vm_write(proc, va, &bytes);
}

#[test]
fn test_p57_01_aio_16mib_ceiling_ramdisk_provisioning_shlock_fgetfl_and_unmap() {
    assert_eq!(AIO_MAX_TRANSFER_LEN, 16 * 1024 * 1024);
    assert_eq!(DYNAMIC_RAMDISK_FIRST_UNIT, 5);
    assert_eq!(MAX_DYNAMIC_RAMDISK_SECTORS_512, 524_288);

    let vfs = RamFs::new(false);
    vfs.provision_disk_devices_for_root(None, 65_536, None, 65_536, true);
    let registry = IoRegistry::new();

    // Dynamic unit allocation starts at disk5, disk6, and caps > 256 MiB requests to 524_288 sectors.
    let (u5, bsd5, dev5, media5) =
        provision_dynamic_ramdisk_with_ioregistry(&vfs, &registry, 16_384, 512)
            .expect("provision disk5 (8 MiB)");
    assert_eq!((u5, bsd5.as_str(), dev5.dev_path.as_str()), (5, "disk5", "/dev/disk5"));
    assert_eq!(dev5.total_bytes(), 8 * 1024 * 1024);
    assert_eq!(
        media5.lookup_service_property("BSD Name"),
        Some(rxnu_osserialize::OsValue::string("disk5"))
    );

    let (u6, bsd6, dev6) =
        provision_dynamic_ramdisk_in_vfs(&vfs, 999_999, 4096).expect("provision capped disk6");
    assert_eq!((u6, bsd6.as_str(), dev6.block_size), (6, "disk6", 4096));
    assert_eq!(dev6.block_count, (524_288 * 512) / 4096);
    assert_eq!(dev6.total_bytes(), 256 * 1024 * 1024);

    let mig = IokitMigServer::new(registry, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(5701, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();

    let arena = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4800_0000, false, true, 1024 * 1024, 0, VmProt::RW)
        .expect("map 1 MiB scratch");
    let (rdisk5_va, disk0_va, out_va, unmap_hdr_va, unmap_ext_va, cb_va, wbuf_va, rbuf_va) = (
        arena,
        arena + 0x40,
        arena + 0x80,
        arena + 0xA0,
        arena + 0xC0,
        arena + 0x100,
        arena + 0x1000,
        arena + 0x51000,
    );
    write_cstr(&proc, rdisk5_va, "/dev/rdisk5");
    write_cstr(&proc, disk0_va, "/dev/disk0");

    // Read-only `/dev/disk0` rejects O_WRONLY and O_RDWR|O_SHLOCK with EROFS, allows O_RDONLY.
    let erofs = Errno::Erofs.code() as i32;
    assert_eq!(call_err(&router, &proc, bsd(SYS_OPEN, disk0_va, O_WRONLY as u64, 0, 0, 0, 0), &mut st), erofs);
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_OPEN, disk0_va, (O_RDWR | O_SHLOCK_DARWIN) as u64, 0, 0, 0, 0), &mut st),
        erofs
    );
    let ro_fd = call_ok(&router, &proc, bsd(SYS_OPEN, disk0_va, O_RDONLY as u64, 0, 0, 0, 0), &mut st);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, ro_fd as u64, 0, 0, 0, 0, 0), &mut st), 0);

    // Writable `/dev/rdisk5` opened with `O_RDWR | O_SHLOCK` preserves `(flags & 3) == 2` in F_GETFL!
    let fd5 = call_ok(
        &router,
        &proc,
        bsd(SYS_OPEN, rdisk5_va, (O_RDWR | O_SHLOCK_DARWIN) as u64, 0, 0, 0, 0),
        &mut st,
    ) as i32;
    let fl = call_ok(&router, &proc, bsd(SYS_FCNTL, fd5 as u64, F_GETFL as u64, 0, 0, 0, 0), &mut st);
    assert_eq!(fl & 0x3, O_RDWR as i64);

    for (cmd, expected) in [
        (DKIOCGETBLOCKSIZE, 512u32),
        (DKIOCISWRITABLE, 1u32),
        (DKIOCISSOLIDSTATE, 1u32),
        (DKIOCGETBSDUNIT, 5u32),
    ] {
        assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd5 as u64, cmd, out_va, 0, 0, 0), &mut st), 0);
        assert_eq!(u32::from_le_bytes(vm_read(&proc, out_va, 4).try_into().unwrap()), expected);
    }
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd5 as u64, DKIOCGETBLOCKCOUNT, out_va, 0, 0, 0), &mut st), 0);
    assert_eq!(u64::from_le_bytes(vm_read(&proc, out_va, 8).try_into().unwrap()), 16_384);

    // 256 KiB (> old 64 KiB ceiling!) POSIX `_aio_write` + `_aio_read` on `/dev/rdisk5`.
    let xfer_len: usize = 256 * 1024;
    let pattern: Vec<u8> = (0..xfer_len).map(|i| ((i * 7 + 0x5A) & 0xFF) as u8).collect();
    vm_write(&proc, wbuf_va, &pattern);

    vm_write(&proc, cb_va, &Aiocb64Wire::new_rw(fd5, 4096, wbuf_va, xfer_len as u64, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_AIO_WRITE_NUM, cb_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_AIO_RETURN_NUM, cb_va, 0, 0, 0, 0, 0), &mut st), xfer_len as i64);

    vm_write(&proc, cb_va, &Aiocb64Wire::new_rw(fd5, 4096, rbuf_va, xfer_len as u64, 0).encode());
    assert_eq!(call_ok(&router, &proc, bsd(SYS_AIO_READ_NUM, cb_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_AIO_RETURN_NUM, cb_va, 0, 0, 0, 0, 0), &mut st), xfer_len as i64);
    assert_eq!(vm_read(&proc, rbuf_va, xfer_len), pattern);

    // `AIO_MAX_TRANSFER_LEN + 1` (16 MiB + 1) fails cleanly with EINVAL.
    vm_write(
        &proc,
        cb_va,
        &Aiocb64Wire::new_rw(fd5, 0, rbuf_va, (AIO_MAX_TRANSFER_LEN as u64) + 1, 0).encode(),
    );
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_AIO_READ_NUM, cb_va, 0, 0, 0, 0, 0), &mut st),
        Errno::Einval.code() as i32
    );

    // `DKIOCUNMAP` (`0x8010_641F`) zero-fills `[4096..8192]` on `/dev/rdisk5`.
    let mut ext16 = [0u8; 16];
    ext16[0..8].copy_from_slice(&4096u64.to_le_bytes());
    ext16[8..16].copy_from_slice(&4096u64.to_le_bytes());
    let mut unmap16 = [0u8; 16];
    unmap16[0..8].copy_from_slice(&unmap_ext_va.to_le_bytes());
    unmap16[8..12].copy_from_slice(&1u32.to_le_bytes());
    vm_write(&proc, unmap_ext_va, &ext16);
    vm_write(&proc, unmap_hdr_va, &unmap16);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd5 as u64, DKIOCUNMAP, unmap_hdr_va, 0, 0, 0), &mut st), 0);

    let mut check_unmapped = vec![0xFFu8; 4096];
    assert_eq!(dev5.read_bytes_at(4096, &mut check_unmapped).unwrap(), 4096);
    assert!(check_unmapped.iter().all(|&b| b == 0));
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd5 as u64, 0, 0, 0, 0, 0), &mut st), 0);
}
