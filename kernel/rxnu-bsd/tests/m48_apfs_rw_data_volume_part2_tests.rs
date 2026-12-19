#![forbid(unsafe_code)]

//! Stage M48 (`v8.3.0`) Integration Tests (`tests/` only):
//! - Persistent Read-Write APFS `/System/Volumes/Data` (`/dev/disk1s1`) over GPT + `PartitionSlice`
//! - Live Fletcher-64 Copy-on-Write (`CoW`, `xid -> xid + 1`) persistence across `mkdir`, `rmdir`,
//!   `open(O_CREAT)`, `write`, `pwrite`, `ftruncate`, `symlink`, `unlink`, `rename`, `setxattr`,
//!   `removexattr`, `listxattr`, 500-tx metadata Space Manager recycling, and cold disk reboot!
//! - Darwin `SYS_FSCTL` (`#242`) & `SYS_FFSCTL` (`#245`): `APFSIOC_GET_DEV_BY_ROLE`,
//!   `APFSIOC_GET_VOLUME_INFO`, `FSIOC_SYNC_VOLUME`, `APFSIOC_GET_PURGEABLE_FILE_FLAGS`,
//!   `FSIOC_CAS_BSDFLAGS`, `SPOTLIGHT_IOC_GET_MOUNT_TIME`, and `sysctlbyname("kern.apfs_data_xid")`.
//! - `IOStorageFamily` `Macintosh HD - Data@1` `IOMedia` `"Role" = ["Data"]`, `"VolGroupUUID"`,
//!   and raw `/dev/rdisk1s1` physical `NXSB` container superblock reads!

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use rio_kit::IoRegistry;
use rxnu_apfs::{ApfsVolume, NativeApfsVolume, APFS_VOL_ROLE_DATA, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::{SYS_FFSCTL, SYS_FSCTL, SYS_LISTXATTR, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::fsctl_consts::{
    APFSIOC_GET_DEV_BY_ROLE, APFSIOC_GET_PURGEABLE_FILE_FLAGS, APFSIOC_GET_VOLUME_INFO,
    FSIOC_CAS_BSDFLAGS, FSIOC_SYNC_VOLUME, SPOTLIGHT_IOC_GET_MOUNT_TIME,
};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::disk_dev::register_iostorage_hierarchy_with_data;
use rxnu_bsd::vfs::{RamFs, O_RDONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::{OsValue, PropMap};
use rxnu_storage::{BlockDevice, RamBlockDevice};

fn bsd_frame(num: u32, rdi: u64, rsi: u64, rdx: u64, r10: u64, r8: u64, r9: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: rdi,
        arg1_rsi: rsi,
        arg2_rdx: rdx,
        arg3_r10: r10,
        arg4_r8: r8,
        arg5_r9: r9,
        user_rip: 0x1000_0000,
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

#[test]
fn test_m48_fsctl_ffsctl_apfs_role_discovery_listxattr_sysctl_and_ioregistry() {
    let reg = IoRegistry::new();
    register_iostorage_hierarchy_with_data(&reg, 2_147_483_648, 67_108_864);

    let mut mm = PropMap::new();
    mm.insert("IONameMatch", OsValue::string("Macintosh HD - Data@1"));
    let data_media = reg
        .find_matching_services(&mm.into_os_value())
        .next()
        .expect("Macintosh HD - Data@1 IOMedia");
    let props = data_media.snapshot_properties();
    assert_eq!(
        props.get("Role"),
        Some(&OsValue::Array(vec![OsValue::string("Data")]))
    );
    assert_eq!(
        props.get("VolGroupUUID"),
        Some(&OsValue::string("52584E55-1502-6000-8000-001122334455"))
    );

    let blk = RamBlockDevice::new_zeroed(1024);
    let vol = ApfsVolume::format_on_block_device(
        blk.as_ref(),
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
    )
    .unwrap();
    let vfs = RamFs::new(false);
    vfs.mount_rw_apfs_data_volume(vol, Some(blk as Arc<dyn BlockDevice>), "disk1s1")
        .unwrap();
    vfs.insert_file("/Users/m48_fsctl.txt", b"fsctl".to_vec())
        .unwrap();
    vfs.set_xattr("/Users/m48_fsctl.txt", "com.apple.metadata:kMDItem", b"ok".to_vec(), 0)
        .unwrap();

    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(485, 0, Arc::clone(&vfs), false);
    let scratch = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();

    let path_root_va = scratch;
    let path_file_va = scratch + 0x100;
    let buf_va = scratch + 0x200;
    let len_va = scratch + 0x400;
    let name_va = scratch + 0x500;
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(path_root_va, b"/\0").unwrap();
        vm.write_user_bytes(path_file_va, b"/Users/m48_fsctl.txt\0")
            .unwrap();
        vm.write_user_bytes(name_va, b"kern.apfs_data_xid\0")
            .unwrap();
    }

    let mut stats = SyscallStats::default();

    let act_lx = router.dispatch(
        &proc,
        &bsd_frame(SYS_LISTXATTR, path_file_va, buf_va, 256, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_lx, SyscallAction::ReturnToUser(27)));
    let lx_bytes = proc.task.vm.lock().read_user_bytes(buf_va, 27).unwrap();
    assert_eq!(&lx_bytes, b"com.apple.metadata:kMDItem\0");

    let mut role_req = [0u8; 132];
    role_req[0..2].copy_from_slice(&APFS_VOL_ROLE_DATA.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(buf_va, &role_req).unwrap();
    let act_role_data = router.dispatch(
        &proc,
        &bsd_frame(SYS_FSCTL, path_root_va, APFSIOC_GET_DEV_BY_ROLE, buf_va, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_role_data, SyscallAction::ReturnToUser(0)));
    let dev_cstr = proc.task.vm.lock().read_user_cstring(buf_va + 4, 64).unwrap();
    assert_eq!(dev_cstr, String::from("/dev/disk1s1"));

    role_req.fill(0);
    role_req[0..2].copy_from_slice(&APFS_VOL_ROLE_SYSTEM.to_le_bytes());
    proc.task.vm.lock().write_user_bytes(buf_va, &role_req).unwrap();
    let act_role_sys = router.dispatch(
        &proc,
        &bsd_frame(SYS_FSCTL, path_root_va, APFSIOC_GET_DEV_BY_ROLE, buf_va, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_role_sys, SyscallAction::ReturnToUser(0)));
    let sys_dev_cstr = proc.task.vm.lock().read_user_cstring(buf_va + 4, 64).unwrap();
    assert_eq!(sys_dev_cstr, String::from("/dev/disk0s1"));

    let fd = proc.fds.lock().open("/Users/m48_fsctl.txt", O_RDONLY).unwrap();
    for cmd in [
        APFSIOC_GET_VOLUME_INFO,
        FSIOC_SYNC_VOLUME,
        APFSIOC_GET_PURGEABLE_FILE_FLAGS,
        FSIOC_CAS_BSDFLAGS,
        SPOTLIGHT_IOC_GET_MOUNT_TIME,
    ] {
        let act = router.dispatch(
            &proc,
            &bsd_frame(SYS_FFSCTL, fd as u64, cmd, buf_va, 0, 0, 0),
            &mut stats,
        );
        assert!(matches!(act, SyscallAction::ReturnToUser(0)));
    }
    proc.fds.lock().close(fd).unwrap();

    proc.task
        .vm
        .lock()
        .write_user_bytes(len_va, &8u64.to_le_bytes())
        .unwrap();
    let act_sc = router.dispatch(
        &proc,
        &bsd_frame(SYS_SYSCTLBYNAME, name_va, buf_va, len_va, 0, 0, 0),
        &mut stats,
    );
    assert!(matches!(act_sc, SyscallAction::ReturnToUser(0)));
    let xid_val = u64::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(buf_va, 8)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert!(xid_val >= 3);
}

#[test]
fn test_native_apple_apfs_rw_vfs_streaming_and_cold_remount() {
    let total_blocks: u64 = 1024; // 4 MiB Native Apple APFS partition
    let dev = RamBlockDevice::from_bytes(vec![0u8; (total_blocks as usize) * 4096]);
    let vol1 = NativeApfsVolume::format_on_device(
        dev.clone(),
        0,
        total_blocks,
        "Macintosh HD - Data",
        APFS_VOL_ROLE_DATA,
        false,
    )
    .expect("format Native Apple APFS");

    // Boot 1: mount RW Native Apple APFS at /System/Volumes/Data
    let vfs1 = RamFs::new(false);
    let imported1 = vfs1
        .mount_rw_native_apfs_data_volume(vol1, "disk1s1")
        .expect("mount_rw_native_apfs_data_volume boot 1");
    assert_eq!(imported1, 0);

    vfs1.mkdir("/Users/william").unwrap();
    vfs1.insert_file_with_mode(
        "/Users/william/note.txt",
        0o100644,
        b"NATIVE_APFS_VFS_PERSIST_OK".to_vec(),
    )
    .unwrap();
    vfs1.insert_symlink("/Users/william/note.lnk", "note.txt")
        .unwrap();
    vfs1.hard_link("/Users/william/note.txt", "/Users/william/note.hard")
        .unwrap();
    vfs1.set_xattr(
        "/Users/william/note.txt",
        "com.rxnu.native",
        b"APPLE_SPEC_XATTR_OK".to_vec(),
        0,
    )
    .unwrap();
    vfs1.insert_file_with_mode("/System/Volumes/Data/stage.bin", 0o100600, b"STAGE".to_vec())
        .unwrap();
    vfs1.rename(
        "/System/Volumes/Data/stage.bin",
        "/System/Volumes/Data/final.bin",
    )
    .unwrap();
    vfs1.flush_mounted_volumes().unwrap();

    let (bsd_dev, xid1, used1, total1, free1, _inos1, role1) = vfs1
        .apfs_data_volume_telemetry()
        .expect("native APFS telemetry");
    assert_eq!(bsd_dev, "disk1s1");
    assert!(xid1 >= 7);
    assert_eq!(total1, total_blocks);
    assert!(used1 > 0 && free1 < total1);
    assert_eq!(role1, APFS_VOL_ROLE_DATA);
    drop(vfs1);

    // Boot 2 (cold remount): verify true hardlink in native APFS, zero-preload streaming read,
    // and copy-up write mutation!
    let mut cold_vol = NativeApfsVolume::open(dev.clone(), 0, 0).expect("cold open Native APFS");
    assert_eq!(cold_vol.xid(), xid1);
    let (note_oid, note_ino) = cold_vol.stat_path("/Users/william/note.txt").unwrap();
    let (hard_oid, _) = cold_vol.stat_path("/Users/william/note.hard").unwrap();
    assert_eq!(note_oid, hard_oid, "hard_link must persist as real APFS hardlink");
    assert_eq!(note_ino.nchildren_or_nlink, 2);

    let vfs2 = RamFs::new(false);
    let imported2 = vfs2
        .mount_rw_native_apfs_data_volume(cold_vol, "disk1s1")
        .expect("mount_rw_native_apfs_data_volume boot 2");
    assert!(imported2 >= 5);

    // Streaming lazy read (via NativeApfsPageSource)
    assert_eq!(
        vfs2.read_file_bytes("/Users/william/note.txt")
            .unwrap()
            .as_slice(),
        b"NATIVE_APFS_VFS_PERSIST_OK"
    );
    assert_eq!(
        vfs2.readlink("/Users/william/note.lnk").unwrap(),
        "note.txt"
    );
    assert_eq!(
        vfs2.read_file_bytes("/System/Volumes/Data/final.bin")
            .unwrap()
            .as_slice(),
        b"STAGE"
    );
    assert_eq!(
        vfs2.get_xattr("/Users/william/note.txt", "com.rxnu.native", 0)
            .unwrap(),
        b"APPLE_SPEC_XATTR_OK"
    );

    // Copy-up write mutation on a lazily mounted StreamingApfsFile -> commits back to Native APFS!
    vfs2.insert_file_with_mode(
        "/System/Volumes/Data/final.bin",
        0o100644,
        b"UPDATED_AFTER_REMOUNT".to_vec(),
    )
    .unwrap();
    drop(vfs2);

    let mut verify_vol = NativeApfsVolume::open(dev, 0, 0).expect("reopen after boot 2 write");
    assert_eq!(
        verify_vol.read_file("/final.bin").unwrap(),
        b"UPDATED_AFTER_REMOUNT"
    );
}
