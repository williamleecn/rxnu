//! Stage M112 (`v21.2.0`) — External Host Integration Tests for Darwin Generic `RamFs` VFS
//! UID/GID Quota Governance (`#165 quotactl`: `QCMD`, 64B `DqBlk64Wire`), Directory Iteration
//! (`#196 getdirentries`, `#222 getdirentriesattr`), Bounded Whiteout File Deletion & Recovery
//! (`#226 delete`, `#205 undelete`), and `sysctl kern.vfs_quota_summary` (`[1, 193]`) Telemetry
//! (`0` APFS touches).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::attrlist_consts::{ATTR_BIT_MAP_COUNT, ATTR_CMN_NAME};
use rxnu_bsd::vfs::{OpenFile, RamFs, VfsEntry, O_RDONLY};
use rxnu_bsd::vfs_quota::*;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;
const OTHER_UID: u32 = 502;
const STAFF_GID: u32 = 20;
const OTHER_GID: u32 = 80;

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
fn test_m112_01_constants_qcmd_split_and_dqblk64_dirent32_wire_codecs() {
    assert_eq!(
        (SYS_QUOTACTL, SYS_GETDIRENTRIES, SYS_UNDELETE, SYS_GETDIRENTRIESATTR, SYS_DELETE),
        (165, 196, 205, 222, 226)
    );
    assert_eq!(KERN_VFS_QUOTA_SUMMARY_OID, 193);
    assert_eq!((USRQUOTA, GRPQUOTA, MAXQUOTAS, DQBLK64_WIRE_LEN), (0, 1, 2, 64));
    assert_eq!(
        (Q_QUOTAON, Q_QUOTAOFF, Q_GETQUOTA, Q_SETQUOTA, Q_SETUSE, Q_SYNC, Q_QUOTASTAT),
        (0x0100, 0x0200, 0x0300, 0x0400, 0x0500, 0x0600, 0x0700)
    );

    for cmd in [Q_QUOTAON, Q_QUOTAOFF, Q_GETQUOTA, Q_SETQUOTA, Q_SETUSE, Q_SYNC, Q_QUOTASTAT] {
        for qtype in [USRQUOTA, GRPQUOTA] {
            assert_eq!(split_qcmd(qcmd(cmd, qtype)), (cmd, qtype));
        }
    }

    let dq = DqBlk64Wire {
        dqb_bhardlimit: 1_048_576,
        dqb_bsoftlimit: 524_288,
        dqb_curbytes: 16_384,
        dqb_ihardlimit: 256,
        dqb_isoftlimit: 128,
        dqb_curinodes: 7,
        dqb_btime: 1_797_292_800,
        dqb_itime: 1_797_296_400,
        dqb_id: NON_ROOT_EUID,
        dqb_flags: 0x03,
        reserved: [0u8; 16],
    };
    let wire = dq.encode();
    assert_eq!(wire.len(), DQBLK64_WIRE_LEN);
    assert_eq!(DqBlk64Wire::decode(&wire), Some(dq));
    assert_eq!(DqBlk64Wire::decode(&wire[..63]), None);

    let dent = Dirent32Wire::from_entry(42, 8, "quota.db");
    let mut dbuf = [0u8; 32];
    let written = dent.encode_into(&mut dbuf).unwrap();
    assert_eq!(written % 4, 0);
    assert_eq!(Dirent32Wire::decode(&dbuf[..written]), Some((dent, written)));
}

#[test]
fn test_m112_02_quota_on_off_raw_privilege_and_qtype_validation() {
    let subsys = VfsQuotaSubsystem::new();
    assert!(!subsys.is_quota_enabled(USRQUOTA));
    assert!(!subsys.is_quota_enabled(GRPQUOTA));
    assert!(!subsys.is_quota_enabled(99));

    assert_eq!(subsys.quota_on_raw(NON_ROOT_EUID, USRQUOTA), Err(Errno::Eperm));
    assert_eq!(subsys.quota_off_raw(NON_ROOT_EUID, USRQUOTA), Err(Errno::Eperm));
    for bad_qtype in [-1, 2, 99] {
        assert_eq!(subsys.quota_on_raw(0, bad_qtype), Err(Errno::Einval));
        assert_eq!(subsys.quota_off_raw(0, bad_qtype), Err(Errno::Einval));
    }
    assert_eq!(subsys.quotactl_calls_count(), 0);

    assert_eq!(subsys.quota_on_raw(0, USRQUOTA), Ok(()));
    assert!(subsys.is_quota_enabled(USRQUOTA) && !subsys.is_quota_enabled(GRPQUOTA));
    assert_eq!(subsys.quota_on_raw(0, GRPQUOTA), Ok(()));
    assert!(subsys.is_quota_enabled(GRPQUOTA));

    assert_eq!(subsys.quota_off_raw(0, USRQUOTA), Ok(()));
    assert!(!subsys.is_quota_enabled(USRQUOTA) && subsys.is_quota_enabled(GRPQUOTA));
    assert_eq!(subsys.quota_off_raw(0, GRPQUOTA), Ok(()));
    assert!(!subsys.is_quota_enabled(GRPQUOTA));
    assert_eq!(subsys.quotactl_calls_count(), 4);
}

#[test]
fn test_m112_03_set_quota_get_quota_and_set_use_privilege_isolation_and_esrch() {
    let subsys = VfsQuotaSubsystem::new();
    let user_dq = DqBlk64Wire {
        dqb_bhardlimit: 65_536,
        dqb_bsoftlimit: 32_768,
        dqb_curbytes: 1_024,
        dqb_ihardlimit: 16,
        dqb_isoftlimit: 8,
        dqb_curinodes: 1,
        ..DqBlk64Wire::default()
    };
    let grp_dq = DqBlk64Wire { dqb_bhardlimit: 131_072, dqb_ihardlimit: 64, ..DqBlk64Wire::default() };

    // Unset UID returns `Esrch`; non-root `set_quota_raw` returns `Eperm`.
    assert_eq!(subsys.get_quota_raw(0, 0, USRQUOTA, NON_ROOT_EUID), Err(Errno::Esrch));
    assert_eq!(subsys.get_quota_raw(NON_ROOT_EUID, STAFF_GID, USRQUOTA, NON_ROOT_EUID), Err(Errno::Esrch));
    assert_eq!(subsys.set_quota_raw(NON_ROOT_EUID, USRQUOTA, NON_ROOT_EUID, user_dq), Err(Errno::Eperm));
    assert_eq!(subsys.set_quota_raw(0, 7, NON_ROOT_EUID, user_dq), Err(Errno::Einval));

    assert_eq!(subsys.set_quota_raw(0, USRQUOTA, NON_ROOT_EUID, user_dq), Ok(()));
    assert_eq!(subsys.set_quota_raw(0, GRPQUOTA, STAFF_GID, grp_dq), Ok(()));
    assert_eq!(subsys.active_quotas_count(), 2);

    // Non-root reads own UID/GID quota, but is denied (`Eperm`) on another UID/GID's quota.
    let got_uid = subsys.get_quota_raw(NON_ROOT_EUID, STAFF_GID, USRQUOTA, NON_ROOT_EUID).unwrap();
    assert_eq!((got_uid.dqb_id, got_uid.dqb_bhardlimit), (NON_ROOT_EUID, 65_536));
    let got_gid = subsys.get_quota_raw(NON_ROOT_EUID, STAFF_GID, GRPQUOTA, STAFF_GID).unwrap();
    assert_eq!((got_gid.dqb_id, got_gid.dqb_bhardlimit), (STAFF_GID, 131_072));
    assert_eq!(subsys.get_quota_raw(NON_ROOT_EUID, STAFF_GID, USRQUOTA, OTHER_UID), Err(Errno::Eperm));
    assert_eq!(subsys.get_quota_raw(NON_ROOT_EUID, STAFF_GID, GRPQUOTA, OTHER_GID), Err(Errno::Eperm));

    let upd = DqBlk64Wire { dqb_curbytes: 4_096, dqb_curinodes: 3, ..DqBlk64Wire::default() };
    assert_eq!(subsys.set_use_raw(0, USRQUOTA, NON_ROOT_EUID, upd), Ok(()));
    let after = subsys.get_quota_raw(0, 0, USRQUOTA, NON_ROOT_EUID).unwrap();
    assert_eq!((after.dqb_bhardlimit, after.dqb_curbytes, after.dqb_curinodes), (65_536, 4_096, 3));
}

#[test]
fn test_m112_04_check_and_charge_write_raw_disabled_bypass_and_hard_limit_enospc() {
    let subsys = VfsQuotaSubsystem::new();
    let lim = DqBlk64Wire { dqb_bhardlimit: 4_096, dqb_ihardlimit: 3, ..DqBlk64Wire::default() };
    subsys.set_quota_raw(0, USRQUOTA, NON_ROOT_EUID, lim).unwrap();

    // When quota is disabled, writes exceeding hard limits are permitted without charging usage.
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 1_000_000, 50), Ok(()));
    assert_eq!(subsys.quota_denials_count(), 0);
    assert_eq!(subsys.get_quota_raw(0, 0, USRQUOTA, NON_ROOT_EUID).unwrap().dqb_curbytes, 0);

    // Enable `USRQUOTA`: enforce byte (`4096`) and inode (`3`) hard limits (`Err(Errno::Enospc)`).
    subsys.quota_on_raw(0, USRQUOTA).unwrap();
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 2_048, 1), Ok(()));
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 2_048, 1), Ok(()));
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 1, 0), Err(Errno::Enospc));
    assert_eq!(subsys.quota_denials_count(), 1);

    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 0, 1), Ok(()));
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 0, 1), Err(Errno::Enospc));
    assert_eq!(subsys.quota_denials_count(), 2);

    let snap = subsys.get_quota_raw(0, 0, USRQUOTA, NON_ROOT_EUID).unwrap();
    assert_eq!((snap.dqb_curbytes, snap.dqb_curinodes), (4_096, 3));

    subsys.quota_off_raw(0, USRQUOTA).unwrap();
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 8_192, 10), Ok(()));
}

#[test]
fn test_m112_05_grpquota_enforcement_and_zero_unlimited_hardlimit() {
    let subsys = VfsQuotaSubsystem::new();
    let glim = DqBlk64Wire { dqb_bhardlimit: 0, dqb_ihardlimit: 2, ..DqBlk64Wire::default() };
    subsys.set_quota_raw(0, GRPQUOTA, STAFF_GID, glim).unwrap();
    subsys.quota_on_raw(0, GRPQUOTA).unwrap();

    assert_eq!(subsys.check_and_charge_write_raw(7, STAFF_GID, 64, 1), Err(Errno::Einval));
    assert_eq!(subsys.check_and_charge_write_raw(GRPQUOTA, OTHER_GID, 999_999, 99), Ok(()));
    assert_eq!(subsys.check_and_charge_write_raw(GRPQUOTA, STAFF_GID, 10_000_000, 2), Ok(()));
    assert_eq!(subsys.check_and_charge_write_raw(GRPQUOTA, STAFF_GID, 64, 1), Err(Errno::Enospc));
    assert_eq!(subsys.quota_denials_count(), 1);
}

#[test]
fn test_m112_06_whiteout_delete_and_undelete_raw_ramfs_lifecycle_and_eexist() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/qwhite").unwrap();
    let payload = b"whiteout-recoverable-payload";
    vfs.insert_file_with_mode("/tmp/qwhite/doc.txt", 0o100750, payload.to_vec()).unwrap();

    let subsys = VfsQuotaSubsystem::new();
    assert_eq!(subsys.whiteout_delete_raw(&vfs, "/tmp/qwhite"), Err(Errno::Einval));
    assert_eq!(subsys.whiteout_delete_raw(&vfs, "/tmp/qwhite/missing.txt"), Err(Errno::Enoent));

    assert_eq!(subsys.whiteout_delete_raw(&vfs, "/tmp/qwhite/doc.txt"), Ok(payload.len()));
    assert_eq!(vfs.stat_path_ex("/tmp/qwhite/doc.txt", false), Err(Errno::Enoent));
    assert_eq!(subsys.whiteout_deletes_count(), 1);

    // Reject `undelete_raw` with `Eexist` when a live file already occupies the target path.
    vfs.insert_file_with_mode("/tmp/qwhite/doc.txt", 0o100600, b"collision".to_vec()).unwrap();
    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qwhite/doc.txt"), Err(Errno::Eexist));
    vfs.unlink("/tmp/qwhite/doc.txt").unwrap();

    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qwhite/doc.txt"), Ok(payload.len()));
    assert_eq!(vfs.read_file_bytes("/tmp/qwhite/doc.txt").unwrap().as_slice(), payload);
    assert_eq!(vfs.stat_path_ex("/tmp/qwhite/doc.txt", false).unwrap().mode, 0o100750);
    assert_eq!(subsys.undeletes_count(), 1);

    vfs.unlink("/tmp/qwhite/doc.txt").unwrap();
    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qwhite/doc.txt"), Err(Errno::Enoent));
}

#[test]
fn test_m112_07_whiteout_stash_32_slot_fifo_eviction() {
    assert_eq!(MAX_WHITEOUT_STASH, 32);
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/qstash").unwrap();
    let subsys = VfsQuotaSubsystem::new();

    for idx in 0..34usize {
        let path = format!("/tmp/qstash/item_{:02}.bin", idx);
        vfs.insert_file_with_mode(&path, 0o100640, format!("body-{:02}", idx).into_bytes()).unwrap();
        subsys.whiteout_delete_raw(&vfs, &path).unwrap();
    }

    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qstash/item_00.bin"), Err(Errno::Enoent));
    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qstash/item_01.bin"), Err(Errno::Enoent));
    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qstash/item_02.bin"), Ok(7));
    assert_eq!(subsys.undelete_raw(&vfs, "/tmp/qstash/item_33.bin"), Ok(7));
    assert_eq!(vfs.read_file_bytes("/tmp/qstash/item_33.bin").unwrap().as_slice(), b"body-33");
}

#[test]
fn test_m112_08_user_vm_trapframe_handlers_quotactl_direntries_delete_and_undelete() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/vm_quota").unwrap();
    vfs.insert_file_with_mode("/tmp/vm_quota/alpha.txt", 0o100755, b"ALPHA_77".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/vm_quota/beta.txt", 0o100644, b"BETA_88".to_vec()).unwrap();

    let subsys = VfsQuotaSubsystem::new();
    let root_proc = BsdProcess::spawn_new(11208, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11209, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let dir_open = OpenFile::new(VfsEntry::Directory(String::from("/tmp/vm_quota")), O_RDONLY, 0, &vfs);
    let dirfd = root_proc.fds.lock().install_open_file(dir_open, false).unwrap() as u64;

    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let uva = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    let (dir_va, file_va, dq_in_va, dq_out_va, stat_va, alist_va, cnt_va, base_va, buf_va) =
        (va, va + 0x20, va + 0x60, va + 0xC0, va + 0x110, va + 0x120, va + 0x140, va + 0x150, va + 0x200);
    let seed_dq = DqBlk64Wire {
        dqb_bhardlimit: 32_768,
        dqb_ihardlimit: 12,
        dqb_curbytes: 512,
        dqb_curinodes: 2,
        ..DqBlk64Wire::default()
    };
    let mut alist_bytes = [0u8; 24];
    alist_bytes[0..2].copy_from_slice(&ATTR_BIT_MAP_COUNT.to_le_bytes());
    alist_bytes[4..8].copy_from_slice(&ATTR_CMN_NAME.to_le_bytes());
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(dir_va, b"/tmp/vm_quota\0").unwrap();
        vm.write_user_bytes(file_va, b"/tmp/vm_quota/alpha.txt\0").unwrap();
        vm.write_user_bytes(dq_in_va, &seed_dq.encode()).unwrap();
        vm.write_user_bytes(alist_va, &alist_bytes).unwrap();
        vm.write_user_bytes(cnt_va, &8u32.to_le_bytes()).unwrap();
    }
    user_proc.task.vm.lock().write_user_bytes(uva, b"/tmp/vm_quota\0").unwrap();

    assert_eq!(
        subsys.handle_sys_quotactl(&root_proc, &bsd_frame(SYS_QUOTACTL, dir_va, qcmd(Q_QUOTAON, USRQUOTA) as u64, 0, 0, 0, 0)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_quotactl(&root_proc, &bsd_frame(SYS_QUOTACTL, dir_va, qcmd(Q_SETQUOTA, USRQUOTA) as u64, NON_ROOT_EUID as u64, dq_in_va, 0, 0)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_quotactl(&user_proc, &bsd_frame(SYS_QUOTACTL, uva, qcmd(Q_GETQUOTA, USRQUOTA) as u64, NON_ROOT_EUID as u64, uva + 0x40, 0, 0)),
        Ok(0)
    );
    let user_read = DqBlk64Wire::decode(&user_proc.task.vm.lock().read_user_bytes(uva + 0x40, 64).unwrap()).unwrap();
    assert_eq!((user_read.dqb_bhardlimit, user_read.dqb_id), (32_768, NON_ROOT_EUID));
    assert_eq!(
        subsys.handle_sys_quotactl(&user_proc, &bsd_frame(SYS_QUOTACTL, uva, qcmd(Q_GETQUOTA, USRQUOTA) as u64, 0, uva + 0x40, 0, 0)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        subsys.handle_sys_quotactl(&root_proc, &bsd_frame(SYS_QUOTACTL, dir_va, qcmd(Q_QUOTASTAT, USRQUOTA) as u64, 0, stat_va, 0, 0)),
        Ok(0)
    );
    assert_eq!(i32::from_le_bytes(root_proc.task.vm.lock().read_user_bytes(stat_va, 4).unwrap().try_into().unwrap()), 1);
    assert_eq!(
        subsys.handle_sys_quotactl(&root_proc, &bsd_frame(SYS_QUOTACTL, dir_va, qcmd(Q_SYNC, USRQUOTA) as u64, 0, dq_out_va, 0, 0)),
        Ok(0)
    );
    assert_eq!(
        subsys.handle_sys_quotactl(&root_proc, &bsd_frame(SYS_QUOTACTL, dir_va, qcmd(Q_QUOTAOFF, USRQUOTA) as u64, 0, 0, 0, 0)),
        Ok(0)
    );

    assert_eq!(
        subsys.handle_sys_getdirentriesattr(&root_proc, &bsd_frame(SYS_GETDIRENTRIESATTR, dirfd, alist_va, buf_va, 512, cnt_va, base_va)),
        Ok(0)
    );
    assert_eq!(u32::from_le_bytes(root_proc.task.vm.lock().read_user_bytes(cnt_va, 4).unwrap().try_into().unwrap()), 2);

    let dir_open2 = OpenFile::new(VfsEntry::Directory(String::from("/tmp/vm_quota")), O_RDONLY, 0, &vfs);
    let dirfd2 = root_proc.fds.lock().install_open_file(dir_open2, false).unwrap() as u64;
    let dent_bytes = subsys
        .handle_sys_getdirentries(&root_proc, &bsd_frame(SYS_GETDIRENTRIES, dirfd2, buf_va, 512, base_va, 0, 0))
        .unwrap();
    assert!(dent_bytes > 0);
    assert_eq!(subsys.direntries_calls_count(), 2);

    assert_eq!(subsys.handle_sys_delete(&root_proc, &bsd_frame(SYS_DELETE, file_va, 0, 0, 0, 0, 0)), Ok(0));
    assert_eq!(vfs.stat_path_ex("/tmp/vm_quota/alpha.txt", false), Err(Errno::Enoent));
    assert_eq!(subsys.handle_sys_undelete(&root_proc, &bsd_frame(SYS_UNDELETE, file_va, 0, 0, 0, 0, 0)), Ok(0));
    assert_eq!(vfs.read_file_bytes("/tmp/vm_quota/alpha.txt").unwrap().as_slice(), b"ALPHA_77");
}

#[test]
fn test_m112_09_format_summary_verifies_all_eight_telemetry_counters() {
    let subsys = VfsQuotaSubsystem::new();
    assert_eq!(
        subsys.format_summary(),
        "usr_quota_on=0 grp_quota_on=0 active_quotas=0 quotactl_calls=0 quota_denials=0 direntries_calls=0 whiteouts=0 undeletes=0"
    );

    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/qsum").unwrap();
    vfs.insert_file_with_mode("/tmp/qsum/a.txt", 0o100644, b"aaa".to_vec()).unwrap();
    vfs.insert_file_with_mode("/tmp/qsum/b.txt", 0o100644, b"bbb".to_vec()).unwrap();

    subsys.quota_on_raw(0, USRQUOTA).unwrap();
    subsys.set_quota_raw(0, USRQUOTA, NON_ROOT_EUID, DqBlk64Wire { dqb_bhardlimit: 128, ..DqBlk64Wire::default() }).unwrap();
    subsys.set_quota_raw(0, GRPQUOTA, STAFF_GID, DqBlk64Wire { dqb_ihardlimit: 8, ..DqBlk64Wire::default() }).unwrap();
    assert_eq!(subsys.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 256, 1), Err(Errno::Enospc));

    let root_proc = BsdProcess::spawn_new(11210, 0, Arc::clone(&vfs), false);
    let dir_open = OpenFile::new(VfsEntry::Directory(String::from("/tmp/qsum")), O_RDONLY, 0, &vfs);
    let dirfd = root_proc.fds.lock().install_open_file(dir_open, false).unwrap() as u64;
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    subsys.handle_sys_getdirentries(&root_proc, &bsd_frame(SYS_GETDIRENTRIES, dirfd, va, 512, 0, 0, 0)).unwrap();

    subsys.whiteout_delete_raw(&vfs, "/tmp/qsum/a.txt").unwrap();
    subsys.whiteout_delete_raw(&vfs, "/tmp/qsum/b.txt").unwrap();
    subsys.undelete_raw(&vfs, "/tmp/qsum/a.txt").unwrap();

    let expected = "usr_quota_on=1 grp_quota_on=0 active_quotas=2 quotactl_calls=3 quota_denials=1 direntries_calls=1 whiteouts=2 undeletes=1";
    assert_eq!(subsys.format_summary(), expected);
    assert_eq!(subsys.telemetry_summary(), expected);
}
