//! RXNU Phase LVII (`M282a` Part 2, `v56.0.0` GA — macOS 26.7.3 Tahoe) — Externalized Test Suite
//! for `16 MiB` POSIX AIO (`newfs_apfs` / `fsck_apfs` Checkpoint Rings), Dynamic `/dev/[r]diskN`
//! RAMDisk Backing (`hdik`, `O_RDWR | O_SHLOCK` `F_GETFL`, `DKIOCUNMAP`, `DKIOCEJECT`), and
//! `#167 mount("apfs", ...)` / `#159 unmount` Live Read-Write `NativeApfsVolume` CoW Persistence!

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsContainer, NativeApfsVolume, APFS_VOL_ROLE_NONE};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::mount_privexec::{
    ApfsMountArgsWire, APFS_MOUNT_ARGS_WIRE_LEN, APFS_MOUNT_FILESYSTEM, MNT_RDONLY, SYS_MOUNT,
    SYS_UNMOUNT,
};
use rxnu_bsd::posix_aio_consts::{
    Aiocb64Wire, AIO_MAX_TRANSFER_LEN, SYS_AIO_READ_NUM, SYS_AIO_RETURN_NUM, SYS_AIO_WRITE_NUM,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{
    SyscallStats, XnuSyscallRouter, F_GETFL, SYS_CLOSE, SYS_FCNTL, SYS_FTRUNCATE, SYS_GETXATTR,
    SYS_IOCTL, SYS_MKDIR, SYS_OPEN, SYS_PWRITE, SYS_READ, SYS_READLINK, SYS_RENAME, SYS_SETXATTR,
    SYS_STATFS64, SYS_SYMLINK, SYS_UNLINK, SYS_WRITE,
};
use rxnu_bsd::vfs::disk_consts::{
    DKIOCEJECT, DKIOCGETBLOCKCOUNT, DKIOCGETBLOCKSIZE, DKIOCGETBSDUNIT, DKIOCISSOLIDSTATE,
    DKIOCISWRITABLE, DKIOCUNMAP,
};
use rxnu_bsd::vfs::{
    provision_dynamic_ramdisk_in_vfs, provision_dynamic_ramdisk_with_ioregistry, RamFs,
    DYNAMIC_RAMDISK_FIRST_UNIT, MAX_DYNAMIC_RAMDISK_SECTORS_512, O_CREAT, O_RDONLY, O_RDWR,
    O_TRUNC, O_WRONLY,
};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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

fn trim_cstr(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    core::str::from_utf8(&buf[..end]).expect("valid utf8 cstr")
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

#[test]
fn test_p57_02_e2e_32mib_ramdisk_native_apfs_mount_332b_cow_xattr_statfs64_unmount_remount() {
    assert_eq!((APFS_MOUNT_ARGS_WIRE_LEN, APFS_MOUNT_FILESYSTEM), (332, 1));

    let vfs = RamFs::new(false);
    vfs.enable_data_volume_firmlinks();
    let _ = vfs.mkdir("/private/var/tmp");
    let _ = vfs.mkdir("/private/var/tmp/apfs_mnt");
    let _ = vfs.mkdir("/private/var/tmp/apfs_remnt");

    // 1. Provision `/dev/disk5` (`32 MiB` = `65_536` 512-byte sectors) and format `"RxnuRam"` APFS on it.
    let (unit, bsd_name, disk5) =
        provision_dynamic_ramdisk_in_vfs(&vfs, 65_536, 512).expect("provision 32 MiB /dev/disk5");
    assert_eq!((unit, bsd_name.as_str(), disk5.total_bytes()), (5, "disk5", 32 * 1024 * 1024));

    let (ram_blk_dev, start_lba) = disk5.backing_block_device_and_start_lba().expect("backing dev");
    assert_eq!(start_lba, 0);
    {
        let mut formatted = NativeApfsVolume::format_on_device(
            Arc::clone(&ram_blk_dev),
            0,
            8192,
            "RxnuRam",
            APFS_VOL_ROLE_NONE,
            true,
        )
        .expect("format NativeApfsVolume RxnuRam on /dev/disk5");
        formatted.write_file_cow("/seed.txt", b"pre-mounted-apfs-seed\n", 0o644).unwrap();
        formatted.set_xattr_cow("/seed.txt", "org.rxnu.seed", b"from-mkfs").unwrap();
        formatted.flush().unwrap();
    }
    assert!(NativeApfsContainer::probe(&ram_blk_dev, 0));

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(5702, 0, Arc::clone(&vfs), false);
    let mut st = SyscallStats::default();

    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5200_0000, false, true, 65_536, 0, VmProt::RW)
        .expect("map test user VM");
    let (fstype_va, mnt1_va, mnt2_va, fspec_va, args332_va, p_a_va, p_b_va, attr_va, buf_va, statfs_va) = (
        sc,
        sc + 0x40,
        sc + 0xC0,
        sc + 0x140,
        sc + 0x200,
        sc + 0x400,
        sc + 0x500,
        sc + 0x600,
        sc + 0x700,
        sc + 0x1000,
    );

    write_cstr(&proc, fstype_va, "apfs");
    write_cstr(&proc, mnt1_va, "/private/var/tmp/apfs_mnt");
    write_cstr(&proc, mnt2_va, "/private/var/tmp/apfs_remnt");
    write_cstr(&proc, fspec_va, "/dev/rdisk5");
    let mount_args_332b = ApfsMountArgsWire::new_filesystem(fspec_va, 0).encode();
    assert_eq!(mount_args_332b.len(), 332);
    vm_write(&proc, args332_va, &mount_args_332b);

    // 2. Mount via `#167 mount("apfs", "/private/var/tmp/apfs_mnt", 0, &apfs_mount_args_332b)`.
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, mnt1_va, 0, args332_va, 0, 0), &mut st), 0);
    assert_eq!(vfs.read_file_bytes("/private/var/tmp/apfs_mnt/seed.txt").unwrap().as_slice(), b"pre-mounted-apfs-seed\n");
    assert_eq!(vfs.get_xattr("/private/var/tmp/apfs_mnt/seed.txt", "org.rxnu.seed", 0).unwrap(), b"from-mkfs");

    // 3. Verify `#345 statfs64` reports RW `"apfs"` on `"/dev/disk5"` (`MNT_RDONLY` cleared!).
    assert_eq!(call_ok(&router, &proc, bsd(SYS_STATFS64, mnt1_va, statfs_va, 0, 0, 0, 0), &mut st), 0);
    let st_raw = vm_read(&proc, statfs_va, 2168);
    let f_bsize = u32::from_le_bytes(st_raw[0..4].try_into().unwrap());
    let f_blocks = u64::from_le_bytes(st_raw[8..16].try_into().unwrap());
    let f_bfree = u64::from_le_bytes(st_raw[16..24].try_into().unwrap());
    let f_flags = u32::from_le_bytes(st_raw[64..68].try_into().unwrap());
    assert_eq!((f_bsize, f_blocks), (4096, 8192));
    assert!(f_bfree > 0 && f_bfree < f_blocks);
    assert_eq!(f_flags & (MNT_RDONLY as u32), 0);
    assert_eq!(trim_cstr(&st_raw[72..88]), "apfs");
    assert_eq!(trim_cstr(&st_raw[88..1112]), "/private/var/tmp/apfs_mnt");
    assert_eq!(trim_cstr(&st_raw[1112..2136]), "/dev/disk5");

    // 4. Exercise VFS mutations (`mkdir`, `create`, `write`, `pwrite`, `ftruncate`, `symlink`, `rename`, `unlink`, `setxattr`).
    for dir in ["/private/var/tmp/apfs_mnt/docs", "/private/var/tmp/apfs_mnt/docs/tahoe"] {
        write_cstr(&proc, p_a_va, dir);
        assert_eq!(call_ok(&router, &proc, bsd(SYS_MKDIR, p_a_va, 0o755, 0, 0, 0, 0), &mut st), 0);
    }

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_mnt/docs/tahoe/manifest.txt");
    let fd_m = call_ok(
        &router,
        &proc,
        bsd(SYS_OPEN, p_a_va, (O_CREAT | O_RDWR | O_TRUNC) as u64, 0o644, 0, 0, 0),
        &mut st,
    ) as i32;
    let init_text = b"RXNU-PHASE57-placeholder-TAIL-EXTRA";
    vm_write(&proc, buf_va, init_text);
    assert_eq!(
        call_ok(&router, &proc, bsd(SYS_WRITE, fd_m as u64, buf_va, init_text.len() as u64, 0, 0, 0), &mut st),
        init_text.len() as i64
    );
    vm_write(&proc, buf_va, b"MACOS-26.7!");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_PWRITE, fd_m as u64, buf_va, 11, 13, 0, 0), &mut st), 11);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_FTRUNCATE, fd_m as u64, 29, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_CLOSE, fd_m as u64, 0, 0, 0, 0, 0), &mut st), 0);

    let finder_info = *b"TEXTRXNU0123456789ABCDEF01234567";
    write_cstr(&proc, attr_va, "com.apple.FinderInfo");
    vm_write(&proc, buf_va, &finder_info);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SETXATTR, p_a_va, attr_va, buf_va, 32, 0, 0), &mut st), 0);

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_mnt/docs/tahoe");
    write_cstr(&proc, attr_va, "org.rxnu.dir_tag");
    vm_write(&proc, buf_va, b"tahoe-rw-apfs");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SETXATTR, p_a_va, attr_va, buf_va, 13, 0, 0), &mut st), 0);

    write_cstr(&proc, p_a_va, "tahoe/manifest.txt");
    write_cstr(&proc, p_b_va, "/private/var/tmp/apfs_mnt/docs/current_manifest");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SYMLINK, p_a_va, p_b_va, 0, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_mnt/docs/draft.dat");
    let fd_d = call_ok(&router, &proc, bsd(SYS_OPEN, p_a_va, (O_CREAT | O_RDWR) as u64, 0o600, 0, 0, 0), &mut st) as i32;
    vm_write(&proc, buf_va, b"COW-RENAMED-PAYLOAD");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_WRITE, fd_d as u64, buf_va, 19, 0, 0, 0), &mut st), 19);
    let _ = call_ok(&router, &proc, bsd(SYS_CLOSE, fd_d as u64, 0, 0, 0, 0, 0), &mut st);
    write_cstr(&proc, attr_va, "org.rxnu.commit");
    vm_write(&proc, buf_va, b"gen-2");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_SETXATTR, p_a_va, attr_va, buf_va, 5, 0, 0), &mut st), 0);
    write_cstr(&proc, p_b_va, "/private/var/tmp/apfs_mnt/docs/committed.dat");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_RENAME, p_a_va, p_b_va, 0, 0, 0, 0), &mut st), 0);

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_mnt/docs/ephemeral.tmp");
    let fd_tmp = call_ok(&router, &proc, bsd(SYS_OPEN, p_a_va, (O_CREAT | O_RDWR) as u64, 0o644, 0, 0, 0), &mut st) as i32;
    let _ = call_ok(&router, &proc, bsd(SYS_CLOSE, fd_tmp as u64, 0, 0, 0, 0, 0), &mut st);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNLINK, p_a_va, 0, 0, 0, 0, 0), &mut st), 0);

    // 5. `DKIOCEJECT` returns `EBUSY` while `/dev/disk5` is mounted!
    let fd_rdisk = call_ok(&router, &proc, bsd(SYS_OPEN, fspec_va, O_RDONLY as u64, 0, 0, 0, 0), &mut st) as i32;
    assert_eq!(
        call_err(&router, &proc, bsd(SYS_IOCTL, fd_rdisk as u64, DKIOCEJECT, 0, 0, 0, 0), &mut st),
        Errno::Ebusy.code() as i32
    );

    // 6. Unmount `/private/var/tmp/apfs_mnt` and verify hydrated mount subtree is cleanly detached!
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, mnt1_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert!(vfs.stat_path_ex("/private/var/tmp/apfs_mnt", false).is_ok());
    assert_eq!(vfs.stat_path_ex("/private/var/tmp/apfs_mnt/docs/tahoe/manifest.txt", false), Err(Errno::Enoent));
    assert_eq!(vfs.stat_path_ex("/private/var/tmp/apfs_mnt/seed.txt", false), Err(Errno::Enoent));

    // 7. Re-mount `/dev/disk5` at second mountpoint `/private/var/tmp/apfs_remnt` and verify 100% CoW persistence!
    write_cstr(&proc, fspec_va, "/dev/disk5");
    assert_eq!(call_ok(&router, &proc, bsd(SYS_MOUNT, fstype_va, mnt2_va, 0, args332_va, 0, 0), &mut st), 0);

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_remnt/docs/tahoe/manifest.txt");
    let fd_v = call_ok(&router, &proc, bsd(SYS_OPEN, p_a_va, O_RDONLY as u64, 0, 0, 0, 0), &mut st) as i32;
    let n_read = call_ok(&router, &proc, bsd(SYS_READ, fd_v as u64, buf_va, 128, 0, 0, 0), &mut st) as usize;
    let _ = call_ok(&router, &proc, bsd(SYS_CLOSE, fd_v as u64, 0, 0, 0, 0, 0), &mut st);
    assert_eq!(vm_read(&proc, buf_va, n_read), b"RXNU-PHASE57-MACOS-26.7!-TAIL");

    write_cstr(&proc, attr_va, "com.apple.FinderInfo");
    let xlen = call_ok(&router, &proc, bsd(SYS_GETXATTR, p_a_va, attr_va, buf_va, 64, 0, 0), &mut st) as usize;
    assert_eq!((xlen, vm_read(&proc, buf_va, 32).as_slice()), (32, finder_info.as_slice()));

    assert_eq!(vfs.get_xattr("/private/var/tmp/apfs_remnt/docs/tahoe", "org.rxnu.dir_tag", 0).unwrap(), b"tahoe-rw-apfs");
    assert_eq!(vfs.read_file_bytes("/private/var/tmp/apfs_remnt/docs/committed.dat").unwrap().as_slice(), b"COW-RENAMED-PAYLOAD");
    assert_eq!(vfs.get_xattr("/private/var/tmp/apfs_remnt/docs/committed.dat", "org.rxnu.commit", 0).unwrap(), b"gen-2");
    assert_eq!(vfs.stat_path_ex("/private/var/tmp/apfs_remnt/docs/draft.dat", false), Err(Errno::Enoent));
    assert_eq!(vfs.stat_path_ex("/private/var/tmp/apfs_remnt/docs/ephemeral.tmp", false), Err(Errno::Enoent));
    assert_eq!(vfs.read_file_bytes("/private/var/tmp/apfs_remnt/seed.txt").unwrap().as_slice(), b"pre-mounted-apfs-seed\n");

    write_cstr(&proc, p_a_va, "/private/var/tmp/apfs_remnt/docs/current_manifest");
    let rl = call_ok(&router, &proc, bsd(SYS_READLINK, p_a_va, buf_va, 128, 0, 0, 0), &mut st) as usize;
    assert_eq!(vm_read(&proc, buf_va, rl), b"tahoe/manifest.txt");

    // 8. Unmount second mountpoint and eject `/dev/disk5` via `DKIOCEJECT`!
    assert_eq!(call_ok(&router, &proc, bsd(SYS_UNMOUNT, mnt2_va, 0, 0, 0, 0, 0), &mut st), 0);
    assert_eq!(call_ok(&router, &proc, bsd(SYS_IOCTL, fd_rdisk as u64, DKIOCEJECT, 0, 0, 0, 0), &mut st), 0);
    let _ = call_ok(&router, &proc, bsd(SYS_CLOSE, fd_rdisk as u64, 0, 0, 0, 0, 0), &mut st);
    assert_eq!(vfs.lookup_ex("/dev/disk5", false).err(), Some(Errno::Enoent));
    assert_eq!(vfs.lookup_ex("/dev/rdisk5", false).err(), Some(Errno::Enoent));
}
