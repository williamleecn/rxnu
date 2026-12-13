//! Stage M115 (`v22.0.0` Major Milestone GA) — External Host Integration Tests for Generic VFS
//! Dynamic Mount Lifecycle (`#167 mount`, `#526 fmount`, `#159 unmount`, `#164 funmount`),
//! Darwin `#152 setprivexec`, `#535 objc_bp_assist_cfg_np` (`ObjcBpAssistCfgWire` 24B),
//! `#252 msgsys` / `#253 shmsys` Constants, `sysctl [1, 196]` (`release=v22.0.0 milestones=115
//! vtd_domains=23`), and End-to-End `Phase23Hub` (`M111..M115`) Atomic Process-Exit Integration.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::adjtime_sigsuspend::{
    User64TimevalWire, User64TimezoneWire, UNMASKABLE_SIG_BITS,
};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::iopolicysys::{
    IoPolParamWire, IOPOL_CMD_SET, IOPOL_SCOPE_PROCESS, IOPOL_THROTTLE, IOPOL_TYPE_DISK,
    PROC_POLICY_ACTION_ENABLE, PROC_POLICY_ACTION_GET, PROC_POLICY_BACKGROUND,
    PROC_POLICY_SCOPE_PROCESS, TELEMETRY_CMD_TIMER_EVENT, THSC_CPI,
};
use rxnu_bsd::mount_privexec::{
    DynamicMountRecord, MountPrivexecSubsystem, ObjcBpAssistCfgWire, DYNAMIC_MOUNT_FSID0_BASE,
    KERN_MOUNT_PRIVEXEC_SUMMARY_OID, MAX_DYNAMIC_VFS_MOUNTS, MAX_MOUNT_FSTYPE_LEN,
    MNT_DONTBROWSE, MNT_FORCE, MNT_NODEV, MNT_NOEXEC, MNT_NOSUID, MNT_RDONLY, MNT_UPDATE,
    MOUNT_SUPERUSER_EUID, OBJC_BP_ASSIST_CFG_VERSION_V1, OBJC_BP_ASSIST_CFG_WIRE_LEN,
    OBJC_BP_FLAG_ASSIST_ENABLE, OBJC_BP_USER_CANONICAL_VA_LIMIT, RXNU_V22_MILESTONE_COUNT,
    RXNU_V22_RELEASE_TAG, RXNU_V22_VTD_DOMAINS, SYS_FMOUNT, SYS_FUNMOUNT, SYS_MOUNT, SYS_MSGSYS,
    SYS_OBJC_BP_ASSIST_CFG_NP, SYS_SETPRIVEXEC, SYS_SHMSYS, SYS_UNMOUNT,
};
use rxnu_bsd::phase23_hub::Phase23Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sdhci_mmc::SDHCI_VTD_DOMAIN_ID;
use rxnu_bsd::vfs::{FdTable, RamFs, O_CREAT, O_DIRECTORY, O_RDONLY, O_RDWR};
use rxnu_bsd::vfs_quota::{DqBlk64Wire, USRQUOTA};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: 0,
        arg5_r9: 0,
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
fn test_m115_01_v22_constants_and_syscall_numbers() {
    assert_eq!((SYS_SETPRIVEXEC, SYS_UNMOUNT, SYS_FUNMOUNT, SYS_MOUNT), (152, 159, 164, 167));
    assert_eq!((SYS_MSGSYS, SYS_SHMSYS, SYS_FMOUNT, SYS_OBJC_BP_ASSIST_CFG_NP), (252, 253, 526, 535));
    assert_eq!(KERN_MOUNT_PRIVEXEC_SUMMARY_OID, 196);
    assert_eq!(RXNU_V22_RELEASE_TAG, "v22.0.0");
    assert_eq!((RXNU_V22_MILESTONE_COUNT, RXNU_V22_VTD_DOMAINS), (115, 23));
}

#[test]
fn test_m115_02_mount_and_unmount_root_gate_and_path_fstype_validation() {
    let sub = MountPrivexecSubsystem::new();

    assert_eq!(sub.mount_raw(NON_ROOT_EUID, "tmpfs", "/mnt/data", 0), Err(Errno::Eperm));
    assert_eq!(sub.unmount_raw(NON_ROOT_EUID, "/mnt/data", 0), Err(Errno::Eperm));

    // Root `"/"` is protected against fresh mount replacement and unmount (`Ebusy`).
    assert_eq!(sub.mount_raw(MOUNT_SUPERUSER_EUID, "tmpfs", "/", 0), Err(Errno::Ebusy));
    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "/", 0), Err(Errno::Ebusy));
    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "///", MNT_FORCE), Err(Errno::Ebusy));

    let oversized_fstype = "t".repeat(MAX_MOUNT_FSTYPE_LEN + 1);
    for (bad_fstype, bad_dir) in [
        ("", "/mnt/ok"),
        (oversized_fstype.as_str(), "/mnt/ok"),
        ("tmp\nctl", "/mnt/ok"),
        ("tmpfs", ""),
        ("tmpfs", "relative/mount"),
    ] {
        assert_eq!(sub.mount_raw(MOUNT_SUPERUSER_EUID, bad_fstype, bad_dir, 0), Err(Errno::Einval));
    }
    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "", 0), Err(Errno::Einval));
    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "rel/path", 0), Err(Errno::Einval));
    assert_eq!(sub.active_mounts_count(), 0);
}

#[test]
fn test_m115_03_dynamic_mount_duplicate_ebusy_mnt_update_and_clean_unmount() {
    let sub = MountPrivexecSubsystem::new();

    let fsid0 = sub
        .mount_raw(MOUNT_SUPERUSER_EUID, "tmpfs", "/mnt//v22_scratch/", MNT_NOSUID | MNT_NODEV)
        .unwrap();
    assert_eq!((fsid0, sub.active_mounts_count()), (DYNAMIC_MOUNT_FSID0_BASE, 1));
    assert_eq!(
        sub.lookup_dynamic_mount("/mnt/v22_scratch"),
        Some(DynamicMountRecord {
            fstype: String::from("tmpfs"),
            mount_point: String::from("/mnt/v22_scratch"),
            flags: MNT_NOSUID | MNT_NODEV,
            fsid0,
        })
    );

    assert_eq!(sub.mount_raw(MOUNT_SUPERUSER_EUID, "ramfs", "/mnt/v22_scratch", 0), Err(Errno::Ebusy));

    // `MNT_UPDATE` mutates stored mount flags in-place while stripping transient command modifiers.
    let new_flags = MNT_RDONLY | MNT_NOEXEC | MNT_DONTBROWSE;
    assert_eq!(
        sub.mount_raw(MOUNT_SUPERUSER_EUID, "tmpfs", "/mnt/v22_scratch", MNT_UPDATE | new_flags),
        Ok(fsid0)
    );
    assert_eq!(sub.active_mounts_count(), 1);
    assert_eq!(sub.lookup_dynamic_mount("/mnt/v22_scratch").unwrap().flags, new_flags);
    assert_eq!(
        sub.mount_raw(MOUNT_SUPERUSER_EUID, "tmpfs", "/mnt/missing", MNT_UPDATE | MNT_RDONLY),
        Err(Errno::Enoent)
    );

    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "/mnt/v22_scratch", 0), Ok(()));
    assert_eq!(sub.active_mounts_count(), 0);
    assert_eq!(sub.lookup_dynamic_mount("/mnt/v22_scratch"), None);
    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "/mnt/v22_scratch", 0), Err(Errno::Einval));
}

#[test]
fn test_m115_04_dynamic_mount_table_capacity_limit() {
    let sub = MountPrivexecSubsystem::new();
    for idx in 0..MAX_DYNAMIC_VFS_MOUNTS {
        assert!(sub.mount_raw(MOUNT_SUPERUSER_EUID, "ramfs", &format!("/mnt/slot_{idx}"), 0).is_ok());
    }
    assert_eq!(sub.active_mounts_count(), MAX_DYNAMIC_VFS_MOUNTS);
    assert_eq!(sub.mount_raw(MOUNT_SUPERUSER_EUID, "ramfs", "/mnt/slot_overflow", 0), Err(Errno::Enospc));

    assert_eq!(sub.unmount_raw(MOUNT_SUPERUSER_EUID, "/mnt/slot_0", 0), Ok(()));
    assert!(sub.mount_raw(MOUNT_SUPERUSER_EUID, "ramfs", "/mnt/slot_overflow", 0).is_ok());
    assert_eq!(sub.active_mounts_count(), MAX_DYNAMIC_VFS_MOUNTS);
}

#[test]
fn test_m115_05_setprivexec_raw_and_get_privexec_toggle_lifecycle() {
    let sub = MountPrivexecSubsystem::new();
    let (pid_a, pid_b) = (11520u32, 11521u32);

    assert_eq!(sub.get_privexec(pid_a), 0);
    assert_eq!(sub.setprivexec_raw(pid_a, 1), 0);
    assert_eq!((sub.get_privexec(pid_a), sub.get_privexec(pid_b)), (1, 0));

    assert_eq!(sub.setprivexec_raw(pid_a, 99), 1);
    assert_eq!(sub.get_privexec(pid_a), 1);
    assert_eq!(sub.setprivexec_raw(pid_a, 0), 1);
    assert_eq!(sub.get_privexec(pid_a), 0);
    assert_eq!(sub.setprivexec_raw(pid_a, 0), 0);
    assert_eq!(sub.privexec_ops_count(), 4);
}

#[test]
fn test_m115_06_objc_bp_assist_cfg_wire_24b_codec_and_validation() {
    assert_eq!((ObjcBpAssistCfgWire::SIZE, OBJC_BP_ASSIST_CFG_WIRE_LEN), (24, 24));

    let cfg = ObjcBpAssistCfgWire {
        version: OBJC_BP_ASSIST_CFG_VERSION_V1,
        flags: OBJC_BP_FLAG_ASSIST_ENABLE,
        isa_mask: 0x0000_7FFF_FFFF_FFF8,
        bp_table_va: 0x0000_0001_0400_0000,
    };
    let raw = cfg.encode();
    assert_eq!(raw.len(), 24);
    assert_eq!(ObjcBpAssistCfgWire::decode(&raw), Some(cfg));
    assert_eq!(ObjcBpAssistCfgWire::decode(&raw[..23]), None);
    assert_eq!(ObjcBpAssistCfgWire::decode(&[]), None);

    let sub = MountPrivexecSubsystem::new();
    let pid = 11530u32;
    assert_eq!(sub.get_objc_bp_assist_cfg(pid), None);
    assert_eq!(sub.configure_objc_bp_assist_raw(pid, cfg), Ok(()));
    assert_eq!(sub.get_objc_bp_assist_cfg(pid), Some(cfg));

    for bad_cfg in [
        ObjcBpAssistCfgWire { version: 0, ..cfg },
        ObjcBpAssistCfgWire { version: 2, ..cfg },
        ObjcBpAssistCfgWire { isa_mask: 0, ..cfg },
        ObjcBpAssistCfgWire { bp_table_va: OBJC_BP_USER_CANONICAL_VA_LIMIT, ..cfg },
        ObjcBpAssistCfgWire { bp_table_va: 0xFFFF_8000_0000_1000, ..cfg },
    ] {
        assert_eq!(sub.configure_objc_bp_assist_raw(pid, bad_cfg), Err(Errno::Einval));
    }
    assert_eq!(sub.objc_bp_cfgs_count(), 1);
}

#[test]
fn test_m115_07_trapframe_mount_fmount_unmount_funmount_privexec_and_objc_bp() {
    let sub = MountPrivexecSubsystem::new();
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m115_mnt_a").unwrap();
    vfs.mkdir("/tmp/m115_mnt_b").unwrap();
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let reg_fd = fds.open("/tmp/m115_not_a_dir.txt", O_CREAT | O_RDWR).unwrap();
        fds.close(reg_fd).unwrap();
    }

    let root_proc = BsdProcess::spawn_new(11540, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11541, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = root_proc.task.vm.lock().map_mach_vm_anonymous_lazy(0x4F00_0000, false, true, 4096, 0, VmProt::RW).unwrap();

    let (fstype_va, dir_a_va, file_va, cfg_va) = (va, va + 0x20, va + 0x60, va + 0x100);
    let cfg = ObjcBpAssistCfgWire {
        version: OBJC_BP_ASSIST_CFG_VERSION_V1,
        flags: OBJC_BP_FLAG_ASSIST_ENABLE,
        isa_mask: 0x0000_0007_FFFF_FFF8,
        bp_table_va: 0x0000_0001_0800_0000,
    };
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(fstype_va, b"tmpfs\0").unwrap();
        vm.write_user_bytes(dir_a_va, b"/tmp/m115_mnt_a\0").unwrap();
        vm.write_user_bytes(file_va, b"/tmp/m115_not_a_dir.txt\0").unwrap();
        vm.write_user_bytes(cfg_va, &cfg.encode()).unwrap();
    }

    assert_eq!(sub.handle_sys_mount(&user_proc, &bsd_frame(SYS_MOUNT, fstype_va, dir_a_va, 0, 0)), Err(Errno::Eperm));
    assert_eq!(sub.handle_sys_mount(&root_proc, &bsd_frame(SYS_MOUNT, fstype_va, file_va, 0, 0)), Err(Errno::Enotdir));
    assert_eq!(sub.handle_sys_mount(&root_proc, &bsd_frame(SYS_MOUNT, fstype_va, dir_a_va, MNT_RDONLY as u64, 0)), Ok(0));
    assert_eq!(sub.handle_sys_unmount(&root_proc, &bsd_frame(SYS_UNMOUNT, dir_a_va, 0, 0, 0)), Ok(0));

    let dir_fd = root_proc.fds.lock().open("/tmp/m115_mnt_b", O_RDONLY | O_DIRECTORY).unwrap();
    assert_eq!(sub.handle_sys_fmount(&root_proc, &bsd_frame(SYS_FMOUNT, fstype_va, dir_fd as u64, MNT_NOSUID as u64, 0)), Ok(0));
    assert_eq!(sub.active_mounts_count(), 1);
    assert_eq!(sub.handle_sys_funmount(&root_proc, &bsd_frame(SYS_FUNMOUNT, dir_fd as u64, 0, 0, 0)), Ok(0));
    root_proc.fds.lock().close(dir_fd).unwrap();
    assert_eq!(sub.active_mounts_count(), 0);

    assert_eq!(sub.handle_sys_setprivexec(&root_proc, &bsd_frame(SYS_SETPRIVEXEC, 1, 0, 0, 0)), Ok(0));
    assert_eq!(sub.handle_sys_setprivexec(&root_proc, &bsd_frame(SYS_SETPRIVEXEC, 0, 0, 0, 0)), Ok(1));
    assert_eq!(sub.handle_sys_objc_bp_assist_cfg_np(&root_proc, &bsd_frame(SYS_OBJC_BP_ASSIST_CFG_NP, cfg_va, 0, 0, 0)), Ok(0));
}

#[test]
fn test_m115_08_format_summary_v22_release_telemetry_and_process_exit() {
    let sub = MountPrivexecSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v22.0.0 milestones=115 vtd_domains=23 active_mounts=0 mount_ops=0 unmount_ops=0 privexec_ops=0 objc_bp_cfgs=0 sysv_mux_calls=0"
    );

    let pid = 11580u32;
    sub.mount_raw(0, "tmpfs", "/mnt/v22_a", MNT_NOSUID).unwrap();
    sub.mount_raw(0, "devfs", "/mnt/v22_b", MNT_RDONLY).unwrap();
    sub.mount_raw(0, "tmpfs", "/mnt/v22_a", MNT_UPDATE | MNT_RDONLY).unwrap();
    sub.unmount_raw(0, "/mnt/v22_b", 0).unwrap();
    assert_eq!(sub.setprivexec_raw(pid, 1), 0);
    let cfg = ObjcBpAssistCfgWire {
        version: OBJC_BP_ASSIST_CFG_VERSION_V1,
        flags: OBJC_BP_FLAG_ASSIST_ENABLE,
        isa_mask: 0x7FFF_FFF8,
        bp_table_va: 0x1_0200_0000,
    };
    sub.configure_objc_bp_assist_raw(pid, cfg).unwrap();

    let expected = "release=v22.0.0 milestones=115 vtd_domains=23 active_mounts=1 mount_ops=3 unmount_ops=1 privexec_ops=1 objc_bp_cfgs=1 sysv_mux_calls=0";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);

    sub.on_process_exit(pid);
    assert_eq!((sub.get_privexec(pid), sub.get_objc_bp_assist_cfg(pid)), (0, None));
}

#[test]
fn test_m115_09_phase23_hub_end_to_end_all_five_subsystems_and_atomic_process_exit() {
    let vfs = RamFs::new(false);
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let fd = fds.open("/tmp/m115_quota_file.txt", O_CREAT | O_RDWR).unwrap();
        fds.write(fd, b"PHASE23_V22_GA").unwrap();
        fds.close(fd).unwrap();
    }

    let hub = Phase23Hub::new();
    let pid = 11599u32;

    // 1. Stage M111 `adjtime_sigsuspend`: wall-clock step, 500 ppm slew, & `sigsuspend` mask swap.
    let tv = User64TimevalWire::new(1_797_200_000, 0);
    let tz = User64TimezoneWire::new(-540, 0);
    assert_eq!(hub.adjtime_sigsuspend.settimeofday_raw(0, Some(tv), Some(tz), 1_797_199_990_000_000), Ok(10_000_000));
    assert_eq!(hub.adjtime_sigsuspend.adjtime_raw(0, Some(2_000), 1_000_000), Ok(0));
    assert_eq!(hub.adjtime_sigsuspend.pending_slew_us(3_000_000), 1_000);
    assert_eq!(hub.adjtime_sigsuspend.evaluate_sigsuspend_raw(pid, 0x04, UNMASKABLE_SIG_BITS, 1u32 << 13), (0, Some(14)));
    assert!(hub.adjtime_sigsuspend.last_sigsuspend_record(pid).is_some());

    // 2. Stage M112 `vfs_quota`: UID quota enforcement + whiteout `#226 delete` & `#205 undelete`.
    let dq = DqBlk64Wire { dqb_bhardlimit: 4096, dqb_ihardlimit: 4, ..DqBlk64Wire::default() };
    hub.vfs_quota.set_quota_raw(0, USRQUOTA, NON_ROOT_EUID, dq).unwrap();
    hub.vfs_quota.quota_on_raw(0, USRQUOTA).unwrap();
    assert_eq!(hub.vfs_quota.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 1024, 1), Ok(()));
    assert_eq!(hub.vfs_quota.check_and_charge_write_raw(USRQUOTA, NON_ROOT_EUID, 4096, 1), Err(Errno::Enospc));
    assert_eq!(hub.vfs_quota.whiteout_delete_raw(&vfs, "/tmp/m115_quota_file.txt"), Ok(14));
    assert_eq!(hub.vfs_quota.undelete_raw(&vfs, "/tmp/m115_quota_file.txt"), Ok(14));
    assert_eq!(vfs.read_file_bytes("/tmp/m115_quota_file.txt").unwrap().as_slice(), b"PHASE23_V22_GA");

    // 3. Stage M113 `iopolicysys`: throttled disk tier, background policy, CPI selfcounts, & trace.
    let thr = IoPolParamWire::new(IOPOL_SCOPE_PROCESS, IOPOL_TYPE_DISK, IOPOL_THROTTLE);
    assert_eq!(hub.iopolicysys.iopolicysys_raw(pid, 0, IOPOL_CMD_SET, thr), Ok(IOPOL_THROTTLE));
    assert_eq!(hub.iopolicysys.throttled_scopes_count(), 1);
    assert_eq!(
        hub.iopolicysys.process_policy_raw(0, pid, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_ENABLE, PROC_POLICY_BACKGROUND, 0, pid),
        Ok(1)
    );
    assert_eq!(hub.iopolicysys.sample_thread_selfcounts_raw(THSC_CPI, 250_000, 3).unwrap().len(), 16);
    hub.iopolicysys.record_telemetry_cmd_raw(0, TELEMETRY_CMD_TIMER_EVENT, 500).unwrap();
    hub.iopolicysys.record_proc_trace_log_raw(pid, 0x1_0000_9000).unwrap();

    // 4. Stage M114 `sdhci_mmc`: VT-d Domain `23` attach + cross-sector sub-sector RMW (`500..518`).
    hub.sdhci_mmc.attach_pci_presence(true, 2, 0x0578_34B4, 128, SDHCI_VTD_DOMAIN_ID);
    assert_eq!(hub.sdhci_mmc.write_at(500, b"PHASE23_SDHCI_MMC0"), Ok(18));
    let mut mmc_out = [0u8; 18];
    assert_eq!(hub.sdhci_mmc.read_at(500, &mut mmc_out), Ok(18));
    assert_eq!(&mmc_out, b"PHASE23_SDHCI_MMC0");
    assert_eq!(hub.sdhci_mmc.telemetry_sequence() % 2, 0);

    // 5. Stage M115 `mount_privexec`: dynamic mount, `setprivexec`, & `objc_bp_assist_cfg_np`.
    assert!(hub.mount_privexec.mount_raw(0, "tmpfs", "/mnt/phase23_v22", MNT_NOSUID).is_ok());
    assert_eq!(hub.mount_privexec.setprivexec_raw(pid, 1), 0);
    let bp_cfg = ObjcBpAssistCfgWire {
        version: OBJC_BP_ASSIST_CFG_VERSION_V1,
        flags: OBJC_BP_FLAG_ASSIST_ENABLE,
        isa_mask: 0x0000_7FFF_FFFF_FFF8,
        bp_table_va: 0x0000_0001_0600_0000,
    };
    hub.mount_privexec.configure_objc_bp_assist_raw(pid, bp_cfg).unwrap();
    assert!(hub.mount_privexec.format_summary().starts_with("release=v22.0.0 milestones=115 vtd_domains=23 "));

    // Atomic `Phase23Hub::on_process_exit(pid)` purges per-PID state across M111, M113, and M115!
    hub.on_process_exit(pid);
    assert_eq!(hub.adjtime_sigsuspend.last_sigsuspend_record(pid), None);
    assert_eq!(hub.iopolicysys.throttled_scopes_count(), 0);
    assert_eq!(
        hub.iopolicysys.process_policy_raw(0, pid, PROC_POLICY_SCOPE_PROCESS, PROC_POLICY_ACTION_GET, PROC_POLICY_BACKGROUND, 0, pid),
        Ok(0)
    );
    assert_eq!(hub.mount_privexec.get_privexec(pid), 0);
    assert_eq!(hub.mount_privexec.get_objc_bp_assist_cfg(pid), None);
}
