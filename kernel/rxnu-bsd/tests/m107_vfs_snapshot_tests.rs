//! Stage M107 (`v20.2.0`) — External Host Integration Tests for Darwin Generic `RamFs` VFS
//! Point-in-Time CoW Directory-Tree Snapshots (`#518 fs_snapshot`: `CREATE`, `REVERT`, `RENAME`,
//! `DELETE`, `LIST`), Atomic Two-File Swap (`#223 exchangedata`), Fast Catalog Subtree Search
//! (`#225 searchfs`, 64B `SearchfsMatchWire`), Metadata-Preserving Copy (`#227 copyfile`), &
//! `sysctl kern.vfs_snapshot_summary` (`[1, 188]`) Telemetry (`0` APFS touches).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::kauth_acl_ext::{
    uid_to_darwin_guid, KauthAce, KauthFileSec, KAUTH_ACE_DENY, KAUTH_ACE_PERMIT,
    KAUTH_VNODE_READ_DATA, KAUTH_VNODE_WRITE_DATA,
};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{OpenFile, RamFs, VfsEntry, O_RDONLY};
use rxnu_bsd::vfs_snapshot::*;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;
const PEER_DENIED_UID: u32 = 502;
const PEER_PERMIT_UID: u32 = 503;
const STAFF_GID: u32 = 20;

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

#[test]
fn test_m107_01_constants_and_searchfs_match_wire_64b_codec() {
    assert_eq!((SYS_EXCHANGEDATA, SYS_SEARCHFS, SYS_COPYFILE, SYS_FS_SNAPSHOT), (223, 225, 227, 518));
    assert_eq!(KERN_VFS_SNAPSHOT_SUMMARY_OID, 188);
    assert_eq!(
        (SNAPSHOT_OP_CREATE, SNAPSHOT_OP_DELETE, SNAPSHOT_OP_RENAME, SNAPSHOT_OP_REVERT, SNAPSHOT_OP_LIST),
        (1, 2, 3, 5, 7)
    );
    assert_eq!((COPYFILE_ALL, COPYFILE_EXCL, SEARCHFS_MATCH_WIRE_LEN), (0x0F, 1 << 17, 64));

    let item = SearchfsMatchWire::from_match(0xABCD_1234, 4096, 0o100755, "/tmp/snap_proj/target.rs");
    let raw = item.encode();
    assert_eq!(raw.len(), 64);
    let decoded = SearchfsMatchWire::decode(&raw).expect("valid 64B SearchfsMatchWire");
    assert_eq!((decoded, decoded.preview_str()), (item, "/tmp/snap_proj/target.rs"));
    assert_eq!(SearchfsMatchWire::decode(&raw[..63]), None);

    let long_path = "/tmp/snap_proj/deeply_nested_directory_tree/target_artifact_long_name.bin";
    let trunc = SearchfsMatchWire::from_match(77, 128, 0o100644, long_path);
    assert_eq!((trunc.path_len as usize, trunc.preview_str().len()), (long_path.len(), SEARCHFS_PREVIEW_CAP));
    assert!(long_path.starts_with(trunc.preview_str()));
}

#[test]
fn test_m107_02_create_snapshot_raw_validation_nested_capture_and_list() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/snap_proj").unwrap();
    vfs.mkdir("/tmp/snap_proj/nested").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/a.txt", 0o100644, b"alpha-v1".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/nested/b.txt", 0o100750, b"bravo-v1".to_vec()).unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(subsys.create_snapshot_raw(&vfs, NON_ROOT_EUID, "/tmp/snap_proj", "s1"), Err(Errno::Eperm));
    for bad_name in ["bad/snap", "", ".", ".."] {
        assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", bad_name), Err(Errno::Einval));
    }
    assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj/a.txt", "s1"), Err(Errno::Enotdir));

    assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1"), Ok(2));
    assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1"), Err(Errno::Eexist));
    assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s0_base"), Ok(2));
    assert_eq!(
        subsys.list_snapshots_raw("/tmp/snap_proj"),
        vec![String::from("s0_base"), String::from("s1")]
    );
}

#[test]
fn test_m107_03_revert_snapshot_raw_restores_bytes_modes_and_prunes_extra_files() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/snap_proj").unwrap();
    vfs.mkdir("/tmp/snap_proj/sub").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/code.rs", 0o100750, b"fn main() {}\n".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/sub/conf.ini", 0o100600, b"mode=prod\n".to_vec()).unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1"), Ok(2));

    // Mutate existing files, alter modes, delete a captured file, and add post-snapshot extra files.
    vfs.insert_file_with_mode("/tmp/snap_proj/code.rs", 0o100644, b"CORRUPTED".to_vec()).unwrap();
    vfs.chmod_path("/tmp/snap_proj/code.rs", 0o100644, false).unwrap();
    vfs.unlink("/tmp/snap_proj/sub/conf.ini").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/extra_root.tmp", 0o100644, b"scratch".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/sub/extra_nested.tmp", 0o100644, b"temp".to_vec()).unwrap();

    assert_eq!(subsys.revert_snapshot_raw(&vfs, NON_ROOT_EUID, "/tmp/snap_proj", "s1"), Err(Errno::Eperm));
    assert_eq!(subsys.revert_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "missing"), Err(Errno::Enoent));
    assert_eq!(subsys.revert_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1"), Ok(2));

    assert_eq!(vfs.read_file_bytes("/tmp/snap_proj/code.rs").unwrap().as_slice(), b"fn main() {}\n");
    assert_eq!(vfs.stat_path_ex("/tmp/snap_proj/code.rs", false).unwrap().mode, 0o100750);
    assert_eq!(vfs.read_file_bytes("/tmp/snap_proj/sub/conf.ini").unwrap().as_slice(), b"mode=prod\n");
    assert_eq!(vfs.stat_path_ex("/tmp/snap_proj/sub/conf.ini", false).unwrap().mode, 0o100600);
    assert_eq!(vfs.stat_path_ex("/tmp/snap_proj/extra_root.tmp", false), Err(Errno::Enoent));
    assert_eq!(vfs.stat_path_ex("/tmp/snap_proj/sub/extra_nested.tmp", false), Err(Errno::Enoent));
}

#[test]
fn test_m107_04_rename_and_delete_snapshot_lifecycle_and_counters() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/snap_proj").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/f.txt", 0o100644, b"v1".to_vec()).unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1").unwrap();
    subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s2").unwrap();
    assert_eq!((subsys.active_snapshots_count(), subsys.create_ops_count()), (2, 2));

    assert_eq!(subsys.rename_snapshot_raw(NON_ROOT_EUID, "/tmp/snap_proj", "s1", "s1_r"), Err(Errno::Eperm));
    assert_eq!(subsys.rename_snapshot_raw(0, "/tmp/snap_proj", "s1", "bad/name"), Err(Errno::Einval));
    assert_eq!(subsys.rename_snapshot_raw(0, "/tmp/snap_proj", "s1", "s2"), Err(Errno::Eexist));
    assert_eq!(subsys.rename_snapshot_raw(0, "/tmp/snap_proj", "unknown", "s3"), Err(Errno::Enoent));

    assert_eq!(subsys.rename_snapshot_raw(0, "/tmp/snap_proj", "s1", "s1_gold"), Ok(()));
    assert_eq!(
        subsys.list_snapshots_raw("/tmp/snap_proj"),
        vec![String::from("s1_gold"), String::from("s2")]
    );

    assert_eq!(subsys.revert_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1_gold"), Ok(1));
    assert_eq!(subsys.revert_ops_count(), 1);

    assert_eq!(subsys.delete_snapshot_raw(NON_ROOT_EUID, "/tmp/snap_proj", "s2"), Err(Errno::Eperm));
    assert_eq!(subsys.delete_snapshot_raw(0, "/tmp/snap_proj", "s2"), Ok(()));
    assert_eq!(subsys.delete_snapshot_raw(0, "/tmp/snap_proj", "s1_gold"), Ok(()));
    assert_eq!(subsys.delete_snapshot_raw(0, "/tmp/snap_proj", "s1_gold"), Err(Errno::Enoent));
    assert_eq!((subsys.active_snapshots_count(), subsys.delete_ops_count()), (0, 2));
}

#[test]
fn test_m107_05_exchangedata_raw_atomic_swap_dir_rejection_and_fsopt_nofollow() {
    let vfs = RamFs::new(false);
    vfs.insert_file_with_mode("/tmp/ex_left.dat", 0o100644, b"LEFT_DATA_123".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/ex_right.dat", 0o100600, b"RIGHT_PAYLOAD_9999".to_vec()).unwrap();
    vfs.insert_symlink("/tmp/ex_symlink.dat", "/tmp/ex_left.dat").unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(subsys.exchangedata_raw(&vfs, "/tmp", "/tmp/ex_left.dat", 0), Err(Errno::Einval));
    assert_eq!(subsys.exchangedata_raw(&vfs, "/tmp/ex_left.dat", "/tmp/ex_right.dat", 0xFF00), Err(Errno::Einval));

    assert_eq!(subsys.exchangedata_raw(&vfs, "/tmp/ex_left.dat", "/tmp/ex_right.dat", 0), Ok(()));
    assert_eq!(vfs.read_file_bytes("/tmp/ex_left.dat").unwrap().as_slice(), b"RIGHT_PAYLOAD_9999");
    assert_eq!(vfs.read_file_bytes("/tmp/ex_right.dat").unwrap().as_slice(), b"LEFT_DATA_123");
    assert_eq!(subsys.exchange_ops_count(), 1);

    assert_eq!(
        subsys.exchangedata_raw(&vfs, "/tmp/ex_symlink.dat", "/tmp/ex_right.dat", FSOPT_NOFOLLOW),
        Err(Errno::Einval)
    );
    assert_eq!(subsys.exchangedata_raw(&vfs, "/tmp/ex_symlink.dat", "/tmp/ex_right.dat", 0), Ok(()));
    assert_eq!(vfs.read_file_bytes("/tmp/ex_left.dat").unwrap().as_slice(), b"LEFT_DATA_123");
    assert_eq!(subsys.exchange_ops_count(), 2);
}

#[test]
fn test_m107_06_copyfile_raw_data_mode_xattrs_kauth_acl_and_copyfile_excl() {
    let vfs = RamFs::new(false);
    let payload = b"RXNU-COPYFILE-ALL-PAYLOAD";
    vfs.insert_file_with_mode("/tmp/cf_src.bin", 0o100750, payload.to_vec()).unwrap();
    vfs.set_xattr("/tmp/cf_src.bin", "user.stage", b"M107".to_vec(), 0).unwrap();
    vfs.set_xattr("/tmp/cf_src.bin", "com.apple.metadata", b"v20.2.0".to_vec(), 0).unwrap();

    let fsec = KauthFileSec::from_uid_gid(
        NON_ROOT_EUID,
        STAFF_GID,
        0,
        vec![
            KauthAce::new(uid_to_darwin_guid(PEER_DENIED_UID), KAUTH_ACE_DENY, KAUTH_VNODE_WRITE_DATA),
            KauthAce::new(uid_to_darwin_guid(PEER_PERMIT_UID), KAUTH_ACE_PERMIT, KAUTH_VNODE_READ_DATA),
        ],
    );
    vfs.phase21.kauth_acl_ext.set_path_security("/tmp/cf_src.bin", NON_ROOT_EUID, STAFF_GID, 0o750, Some(fsec));

    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(subsys.copyfile_raw(&vfs, "/tmp/cf_src.bin", "/tmp/cf_dst.bin", COPYFILE_ALL), Ok(payload.len()));
    assert_eq!(subsys.copyfile_ops_count(), 1);

    assert_eq!(vfs.read_file_bytes("/tmp/cf_dst.bin").unwrap().as_slice(), payload);
    assert_eq!(vfs.stat_path_ex("/tmp/cf_dst.bin", false).unwrap().mode, 0o100750);
    assert_eq!(vfs.get_xattr("/tmp/cf_dst.bin", "user.stage", 0), Ok(b"M107".to_vec()));
    assert_eq!(vfs.get_xattr("/tmp/cf_dst.bin", "com.apple.metadata", 0), Ok(b"v20.2.0".to_vec()));
    assert_eq!(
        vfs.phase21.kauth_acl_ext.evaluate_access("/tmp/cf_dst.bin", PEER_PERMIT_UID, 80, KAUTH_VNODE_READ_DATA, None),
        Ok(())
    );
    assert_eq!(
        vfs.phase21
            .kauth_acl_ext
            .evaluate_access("/tmp/cf_dst.bin", PEER_DENIED_UID, STAFF_GID, KAUTH_VNODE_WRITE_DATA, None),
        Err(Errno::Eacces)
    );
    assert_eq!(
        subsys.copyfile_raw(&vfs, "/tmp/cf_src.bin", "/tmp/cf_dst.bin", COPYFILE_ALL | COPYFILE_EXCL),
        Err(Errno::Eexist)
    );
}

#[test]
fn test_m107_07_searchfs_raw_catalog_subtree_matching_and_bounds() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/snap_proj").unwrap();
    vfs.mkdir("/tmp/snap_proj/pkg").unwrap();
    vfs.mkdir("/tmp/snap_proj/pkg/deep").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/target_one.rs", 0o100644, b"1234".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/readme.md", 0o100644, b"skip".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/pkg/lib_target.a", 0o100755, b"archive8".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/pkg/deep/target_final", 0o100600, b"ok".to_vec()).unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(subsys.searchfs_raw(&vfs, "/tmp/snap_proj", b"", 8), Err(Errno::Einval));
    assert_eq!(subsys.searchfs_raw(&vfs, "/tmp/snap_proj", b"target", 0), Err(Errno::Einval));

    let found = subsys.searchfs_raw(&vfs, "/tmp/snap_proj", b"target", 8).unwrap();
    assert_eq!(found.len(), 3);
    for m in &found {
        assert_eq!(SearchfsMatchWire::decode(&m.encode()).as_ref(), Some(m));
        assert!(m.preview_str().contains("target"));
        assert_ne!(m.ino, 0);
    }

    let capped = subsys.searchfs_raw(&vfs, "/tmp/snap_proj", b"target", 2).unwrap();
    assert_eq!((capped.len(), subsys.searchfs_ops_count()), (2, 2));
}

#[test]
fn test_m107_08_format_summary_exact_telemetry_counters() {
    let subsys = VfsSnapshotSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "active_snapshots=0 create_ops=0 revert_ops=0 delete_ops=0 exchange_ops=0 searchfs_ops=0 copyfile_ops=0"
    );

    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/snap_proj").unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/target_a.txt", 0o100644, b"aaa".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/snap_proj/other_b.txt", 0o100644, b"bbbbb".to_vec()).unwrap();

    subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1").unwrap();
    subsys.create_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s2").unwrap();
    subsys.exchangedata_raw(&vfs, "/tmp/snap_proj/target_a.txt", "/tmp/snap_proj/other_b.txt", 0).unwrap();
    subsys.revert_snapshot_raw(&vfs, 0, "/tmp/snap_proj", "s1").unwrap();
    subsys.delete_snapshot_raw(0, "/tmp/snap_proj", "s2").unwrap();
    subsys.copyfile_raw(&vfs, "/tmp/snap_proj/target_a.txt", "/tmp/snap_proj/copied.txt", COPYFILE_ALL).unwrap();
    assert_eq!(subsys.searchfs_raw(&vfs, "/tmp/snap_proj", b"target", 8).unwrap().len(), 1);

    let expected =
        "active_snapshots=1 create_ops=2 revert_ops=1 delete_ops=1 exchange_ops=1 searchfs_ops=1 copyfile_ops=1";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}

#[test]
fn test_m107_09_user_vm_trapframe_handlers_snapshot_exchange_copy_and_searchfs() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/vm_proj").unwrap();
    vfs.insert_file_with_mode("/tmp/vm_proj/target_seed.txt", 0o100644, b"SEED".to_vec()).unwrap();

    let subsys = VfsSnapshotSubsystem::new();
    let root_proc = BsdProcess::spawn_new(10709, 0, Arc::clone(&vfs), false);
    let dir_open = OpenFile::new(VfsEntry::Directory(String::from("/tmp/vm_proj")), O_RDONLY, 0, &vfs);
    let dirfd = root_proc.fds.lock().install_open_file(dir_open, false).unwrap() as u64;

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4C00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let (n1_va, n2_va, dir_va, src_va, dst_va, needle_va, out_va, cnt_va) =
        (va, va + 0x20, va + 0x40, va + 0x80, va + 0xC0, va + 0x100, va + 0x200, va + 0x400);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(n1_va, b"snap_v1\0").unwrap();
        vm.write_user_bytes(n2_va, b"snap_v2\0").unwrap();
        vm.write_user_bytes(dir_va, b"/tmp/vm_proj\0").unwrap();
        vm.write_user_bytes(src_va, b"/tmp/vm_proj/target_seed.txt\0").unwrap();
        vm.write_user_bytes(dst_va, b"/tmp/vm_proj/target_copy.txt\0").unwrap();
        vm.write_user_bytes(needle_va, b"target").unwrap();
    }

    let create_f = bsd_frame(SYS_FS_SNAPSHOT, SNAPSHOT_OP_CREATE as u64, dirfd, n1_va, 0, 0, 0);
    assert_eq!(subsys.handle_sys_fs_snapshot(&root_proc, &create_f), Ok(0));
    let copy_f = bsd_frame(SYS_COPYFILE, src_va, dst_va, 0, COPYFILE_ALL as u64, 0, 0);
    assert_eq!(subsys.handle_sys_copyfile(&root_proc, &copy_f), Ok(0));
    assert_eq!(subsys.handle_sys_exchangedata(&root_proc, &bsd_frame(SYS_EXCHANGEDATA, src_va, dst_va, 0, 0, 0, 0)), Ok(0));
    assert_eq!(subsys.handle_sys_searchfs(&root_proc, &bsd_frame(SYS_SEARCHFS, dir_va, needle_va, 6, out_va, 4, cnt_va)), Ok(0));

    let count = u32::from_le_bytes(root_proc.task.vm.lock().read_user_bytes(cnt_va, 4).unwrap().try_into().unwrap());
    assert_eq!(count, 2);
    let first_raw = root_proc.task.vm.lock().read_user_bytes(out_va, 64).unwrap();
    assert!(SearchfsMatchWire::decode(&first_raw).unwrap().preview_str().contains("target"));

    for (op, a2, a3, a4, a5, expected) in [
        (SNAPSHOT_OP_RENAME, n1_va, n2_va, 0, 0, 0),
        (SNAPSHOT_OP_LIST, 0, 0, out_va, 64, 1),
        (SNAPSHOT_OP_REVERT, n2_va, 0, 0, 0, 0),
        (SNAPSHOT_OP_DELETE, n2_va, 0, 0, 0, 0),
    ] {
        let f = bsd_frame(SYS_FS_SNAPSHOT, op as u64, dirfd, a2, a3, a4, a5);
        assert_eq!(subsys.handle_sys_fs_snapshot(&root_proc, &f), Ok(expected));
    }
}
