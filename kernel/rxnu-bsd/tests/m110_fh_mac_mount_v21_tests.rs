//! Stage M110 (`v21.0.0` Major Milestone GA) — External Host Integration Tests for Darwin
//! `#161 getfh` / `#248 fhopen` (`FhandleWire` 132B Cryptographic File Handles), `#424 __mac_mount` /
//! `#425 __mac_get_mount` / `#426 __mac_getfsstat` Mount-Level MAC Labels, `#66 vfork` Telemetry,
//! `sysctl [1, 191]` (`release=v21.0.0 milestones=110 vtd_domains=22`), and End-to-End `Phase22Hub`
//! (`M106..M110`) Atomic Process-Exit Accounting & Locked-Page Teardown Integration.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::acct_coproc::{AcctRecordWire, ACCT_RECORD_WIRE_LEN, ASU, OSLOG_COPROC_OP_WRITE};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::fh_mac_mount::{
    FhMacMountSubsystem, FhandleWire, User64MountMacHdr, DEFAULT_DATA_MOUNT_MAC_LABEL,
    DEFAULT_ROOT_MOUNT_MAC_LABEL, FHANDLE_WIRE_LEN, FHOPEN_FORBIDDEN_O_CREAT,
    KERN_FH_MAC_MOUNT_SUMMARY_OID, MAX_MOUNT_MAC_LABEL_LEN, MIN_FHANDLE_DATA_LEN,
    NFSV4_MAX_FH_SIZE, RXNU_CANONICAL_FH_LEN, RXNU_V21_MILESTONE_COUNT, RXNU_V21_RELEASE_TAG,
    RXNU_V21_VTD_DOMAINS, SUPERUSER_EUID, SYS_FHOPEN, SYS_GETFH, SYS_MAC_GETFSSTAT,
    SYS_MAC_GET_MOUNT, SYS_MAC_MOUNT, SYS_VFORK,
};
use rxnu_bsd::ivshmem::IVSHMEM_VTD_DOMAIN_ID;
use rxnu_bsd::phase22_hub::Phase22Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{FdTable, RamFs, O_CREAT, O_RDONLY, O_RDWR};
use rxnu_bsd::vm_madvise_mincore::{MADV_FREE_REUSABLE, VM_ADV_PAGE_SIZE};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_mach::vm::VmProt;

const NON_ROOT_EUID: u32 = 501;

fn bsd_frame(num: u32, a0: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, num),
        arg0_rdi: a0,
        arg1_rsi: a1,
        arg2_rdx: a2,
        arg3_r10: a3,
        arg4_r8: a4,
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
fn test_m110_01_v21_constants_and_syscall_numbers() {
    assert_eq!(SYS_VFORK, 66);
    assert_eq!(SYS_GETFH, 161);
    assert_eq!(SYS_FHOPEN, 248);
    assert_eq!(SYS_MAC_MOUNT, 424);
    assert_eq!(SYS_MAC_GET_MOUNT, 425);
    assert_eq!(SYS_MAC_GETFSSTAT, 426);
    assert_eq!(KERN_FH_MAC_MOUNT_SUMMARY_OID, 191);
    assert_eq!(RXNU_V21_RELEASE_TAG, "v21.0.0");
    assert_eq!(RXNU_V21_MILESTONE_COUNT, 110);
    assert_eq!(RXNU_V21_VTD_DOMAINS, 22);
    assert_eq!(FHANDLE_WIRE_LEN, 132);
    assert_eq!(NFSV4_MAX_FH_SIZE, 128);
}

#[test]
fn test_m110_02_fhandle_wire_132b_roundtrip_and_invalid_fh_len_rejection() {
    let mut fh_data = [0u8; NFSV4_MAX_FH_SIZE];
    for (idx, b) in fh_data.iter_mut().enumerate() {
        *b = (idx as u8).wrapping_mul(7).wrapping_add(3);
    }

    for valid_len in [MIN_FHANDLE_DATA_LEN, RXNU_CANONICAL_FH_LEN, NFSV4_MAX_FH_SIZE as i32] {
        let fh = FhandleWire { fh_len: valid_len, fh_data };
        let raw = fh.encode();
        assert_eq!(raw.len(), FHANDLE_WIRE_LEN);
        assert_eq!(FhandleWire::decode(&raw), Some(fh));
    }

    assert_eq!(FhandleWire::decode(&[0u8; FHANDLE_WIRE_LEN - 1]), None);
    for bad_len in [0i32, 1, 3, -1, 129, i32::MAX, i32::MIN] {
        let bad = FhandleWire { fh_len: bad_len, fh_data }.encode();
        assert_eq!(FhandleWire::decode(&bad), None, "fh_len={} must fail decode", bad_len);
    }
}

#[test]
fn test_m110_03_issue_and_resolve_fhandle_raw_root_gate_and_path_validation() {
    let sub = FhMacMountSubsystem::new();

    assert_eq!(sub.issue_fhandle_raw(NON_ROOT_EUID, 1, "/tmp/m110_doc.txt"), Err(Errno::Eperm));
    assert_eq!(sub.issue_fhandle_raw(SUPERUSER_EUID, 1, ""), Err(Errno::Einval));
    assert_eq!(sub.issue_fhandle_raw(SUPERUSER_EUID, 1, "relative/file.txt"), Err(Errno::Einval));
    assert_eq!(sub.getfh_calls_count(), 0);

    let fh = sub.issue_fhandle_raw(SUPERUSER_EUID, 9, "/tmp//m110_doc.txt").unwrap();
    assert_eq!(fh.fh_len, RXNU_CANONICAL_FH_LEN);
    assert_eq!(sub.getfh_calls_count(), 1);

    assert_eq!(sub.resolve_fhandle_raw(NON_ROOT_EUID, &fh, |_| true), Err(Errno::Eperm));
    assert_eq!(
        sub.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |p| p == "/tmp/m110_doc.txt"),
        Ok(String::from("/tmp/m110_doc.txt"))
    );
    assert_eq!(sub.fhopen_calls_count(), 1);
}

#[test]
fn test_m110_04_resolve_fhandle_rejects_tampered_fh_data_with_estale() {
    let sub = FhMacMountSubsystem::new();
    let fh = sub.issue_fhandle_raw(SUPERUSER_EUID, 42, "/tmp/m110_secret.key").unwrap();

    // Tamper `fsid`, `obj_id`, `gen`, and `auth_tag` bytes; each must fail with `Estale`.
    for (idx, byte_pos) in [0usize, 8, 16, 24].into_iter().enumerate() {
        let mut forged = fh;
        forged.fh_data[byte_pos] ^= 0x01;
        assert_eq!(
            sub.resolve_fhandle_raw(SUPERUSER_EUID, &forged, |_| true),
            Err(Errno::Estale)
        );
        assert_eq!(sub.stale_rejects_count(), (idx + 1) as u64);
    }

    // Handle from another subsystem instance (distinct boot secret) also fails with `Estale`.
    let other_boot = FhMacMountSubsystem::new();
    assert_eq!(
        other_boot.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |_| true),
        Err(Errno::Estale)
    );
    assert_eq!(other_boot.stale_rejects_count(), 1);

    // Non-canonical `fh_len != 32` is rejected with `Einval`.
    let mut wrong_len = fh;
    wrong_len.fh_len = 16;
    assert_eq!(
        sub.resolve_fhandle_raw(SUPERUSER_EUID, &wrong_len, |_| true),
        Err(Errno::Einval)
    );
}

#[test]
fn test_m110_05_resolve_fhandle_rejects_deleted_file_with_estale() {
    let sub = FhMacMountSubsystem::new();
    let fh = sub.issue_fhandle_raw(SUPERUSER_EUID, 1, "/tmp/m110_ephemeral.dat").unwrap();

    assert_eq!(
        sub.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |_| true),
        Ok(String::from("/tmp/m110_ephemeral.dat"))
    );
    assert_eq!(sub.stale_rejects_count(), 0);

    // Simulated file unlink (`path_exists_fn` returning `false`) yields `Err(Errno::Estale)`.
    assert_eq!(
        sub.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |_| false),
        Err(Errno::Estale)
    );
    assert_eq!(sub.stale_rejects_count(), 1);
}

#[test]
fn test_m110_06_mount_mac_label_root_gate_length_validation_and_defaults() {
    let sub = FhMacMountSubsystem::new();

    assert_eq!(sub.get_mount_mac_label_raw("/"), DEFAULT_ROOT_MOUNT_MAC_LABEL);
    assert_eq!(sub.get_mount_mac_label_raw("/tmp"), DEFAULT_DATA_MOUNT_MAC_LABEL);
    assert_eq!(sub.mac_mount_queries_count(), 2);

    assert_eq!(
        sub.set_mount_mac_label_raw(NON_ROOT_EUID, "/tmp", "seatbelt/mount.custom"),
        Err(Errno::Eperm)
    );
    let oversized = "m".repeat(MAX_MOUNT_MAC_LABEL_LEN + 1);
    for (bad_dir, bad_label) in [
        ("", "seatbelt/ok"),
        ("relative/mnt", "seatbelt/ok"),
        ("/tmp", ""),
        ("/tmp", oversized.as_str()),
        ("/tmp", "seatbelt/bad\0nul"),
    ] {
        assert_eq!(
            sub.set_mount_mac_label_raw(SUPERUSER_EUID, bad_dir, bad_label),
            Err(Errno::Einval)
        );
    }
    assert_eq!(sub.mac_mounts_count(), 0);

    let max_valid = "s".repeat(MAX_MOUNT_MAC_LABEL_LEN);
    assert_eq!(sub.set_mount_mac_label_raw(SUPERUSER_EUID, "/", "seatbelt/root.custom.v21"), Ok(()));
    assert_eq!(sub.set_mount_mac_label_raw(SUPERUSER_EUID, "/tmp/", &max_valid), Ok(()));
    assert_eq!(sub.mac_mounts_count(), 2);
    assert_eq!(sub.get_mount_mac_label_raw("/"), "seatbelt/root.custom.v21");
    assert_eq!(sub.get_mount_mac_label_raw("/tmp"), max_valid);
}

#[test]
fn test_m110_07_trapframe_getfh_fhopen_and_mac_mount_syscalls() {
    let sub = FhMacMountSubsystem::new();
    let vfs = RamFs::new(false);
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let fd = fds.open("/tmp/m110_trap.txt", O_CREAT | O_RDWR).unwrap();
        fds.write(fd, b"V21_FHOPEN_OK").unwrap();
        fds.close(fd).unwrap();
    }

    let root_proc = BsdProcess::spawn_new(11010, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(11011, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4C00_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let (file_cstr_va, dir_cstr_va, fhp_va, mac_hdr_va, label_in_va, label_out_va) =
        (va, va + 0x40, va + 0x80, va + 0x140, va + 0x180, va + 0x200);
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(file_cstr_va, b"/tmp/m110_trap.txt\0").unwrap();
        vm.write_user_bytes(dir_cstr_va, b"/tmp\0").unwrap();
        vm.write_user_bytes(label_in_va, b"seatbelt/mount.tmp.v21\0").unwrap();
        let in_hdr = User64MountMacHdr { m_buflen: 64, m_string_va: label_in_va };
        vm.write_user_bytes(mac_hdr_va, &in_hdr.encode()).unwrap();
    }

    assert_eq!(
        sub.handle_sys_getfh(&user_proc, &bsd_frame(SYS_GETFH, file_cstr_va, fhp_va, 0, 0, 0)),
        Err(Errno::Eperm)
    );
    assert_eq!(
        sub.handle_sys_getfh(&root_proc, &bsd_frame(SYS_GETFH, file_cstr_va, fhp_va, 0, 0, 0)),
        Ok(0)
    );
    assert_eq!(
        sub.handle_sys_fhopen(
            &root_proc,
            &bsd_frame(SYS_FHOPEN, fhp_va, FHOPEN_FORBIDDEN_O_CREAT as u64, 0, 0, 0),
        ),
        Err(Errno::Einval)
    );
    let opened_fd = sub
        .handle_sys_fhopen(&root_proc, &bsd_frame(SYS_FHOPEN, fhp_va, O_RDONLY as u64, 0, 0, 0))
        .unwrap() as i32;
    let mut read_back = [0u8; 13];
    assert_eq!(root_proc.fds.lock().read(opened_fd, &mut read_back), Ok(13));
    assert_eq!(&read_back, b"V21_FHOPEN_OK");
    root_proc.fds.lock().close(opened_fd).unwrap();

    assert_eq!(
        sub.handle_sys_mac_mount(&root_proc, &bsd_frame(SYS_MAC_MOUNT, 0, dir_cstr_va, 0, 0, mac_hdr_va)),
        Ok(0)
    );
    let out_hdr = User64MountMacHdr { m_buflen: 64, m_string_va: label_out_va };
    root_proc.task.vm.lock().write_user_bytes(mac_hdr_va, &out_hdr.encode()).unwrap();
    assert_eq!(
        sub.handle_sys_mac_get_mount(
            &root_proc,
            &bsd_frame(SYS_MAC_GET_MOUNT, dir_cstr_va, mac_hdr_va, 0, 0, 0),
        ),
        Ok(0)
    );
    let got_label = root_proc.task.vm.lock().read_user_cstring(label_out_va, 64).unwrap();
    assert_eq!(got_label, "seatbelt/mount.tmp.v21");

    let fs_count = sub
        .handle_sys_mac_getfsstat(&root_proc, &bsd_frame(SYS_MAC_GETFSSTAT, 0, 0, 0, 0, 0))
        .unwrap();
    assert!(fs_count >= 1);
}

#[test]
fn test_m110_08_record_vfork_event_and_format_summary_v21_telemetry() {
    let sub = FhMacMountSubsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v21.0.0 milestones=110 vtd_domains=22 getfh_calls=0 fhopen_calls=0 stale_rejects=0 mac_mounts=0 mac_mount_queries=0 vfork_calls=0"
    );

    let fh = sub.issue_fhandle_raw(SUPERUSER_EUID, 1, "/tmp/v21_ga").unwrap();
    assert!(sub.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |_| true).is_ok());
    assert_eq!(sub.resolve_fhandle_raw(SUPERUSER_EUID, &fh, |_| false), Err(Errno::Estale));
    sub.set_mount_mac_label_raw(SUPERUSER_EUID, "/tmp", "seatbelt/v21").unwrap();
    assert_eq!(sub.get_mount_mac_label_raw("/tmp"), "seatbelt/v21");
    sub.record_vfork_event(1, 11020);
    sub.record_vfork_event(11020, 11021);
    assert_eq!(sub.vfork_calls_count(), 2);

    let expected = "release=v21.0.0 milestones=110 vtd_domains=22 getfh_calls=1 fhopen_calls=1 stale_rejects=1 mac_mounts=1 mac_mount_queries=1 vfork_calls=2";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
}

#[test]
fn test_m110_09_phase22_hub_end_to_end_all_five_subsystems_and_atomic_process_exit() {
    let vfs = RamFs::new(false);
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let acct_fd = fds.open("/tmp/m110_pacct.bin", O_CREAT | O_RDWR).unwrap();
        fds.close(acct_fd).unwrap();
        let doc_fd = fds.open("/tmp/m110_snap_target.txt", O_CREAT | O_RDWR).unwrap();
        fds.write(doc_fd, b"PHASE22_SNAP_V1").unwrap();
        fds.close(doc_fd).unwrap();
    }

    let hub = Phase22Hub::new();
    let pid = 11099u32;

    // 1. Stage M106 `acct_coproc`: enable `#51 acct` and emit co-processor firehose log.
    assert_eq!(hub.acct_coproc.enable_acct_raw(0, Some("/tmp/m110_pacct.bin")), Ok(true));
    let cp_handle = hub.acct_coproc.register_coproc_raw(0, [0x22; 16]).unwrap();
    assert_eq!(
        hub.acct_coproc.emit_coproc_log_raw(cp_handle, OSLOG_COPROC_OP_WRITE, 1, b"v21-ga-firehose"),
        Ok(15)
    );
    assert_eq!(hub.acct_coproc.coproc_logs_count(), 1);

    // 2. Stage M107 `vfs_snapshot`: create `/tmp` CoW snapshot, mutate file, and revert cleanly.
    assert_eq!(hub.vfs_snapshot.create_snapshot_raw(&vfs, 0, "/tmp", "v21_snap0"), Ok(2));
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let doc_fd = fds.open("/tmp/m110_snap_target.txt", O_RDWR).unwrap();
        fds.write(doc_fd, b"CORRUPTED_STATE").unwrap();
        fds.close(doc_fd).unwrap();
    }
    assert!(hub.vfs_snapshot.revert_snapshot_raw(&vfs, 0, "/tmp", "v21_snap0").is_ok());
    assert_eq!(vfs.read_file_bytes("/tmp/m110_snap_target.txt").unwrap().as_slice(), b"PHASE22_SNAP_V1");

    // 3. Stage M108 `vm_madvise_mincore`: lock 3 pages and mark 2 pages `MADV_FREE_REUSABLE`.
    assert_eq!(hub.vm_madvise_mincore.mlock_raw(pid, 0x1_0000_0000, 3 * VM_ADV_PAGE_SIZE, 32), Ok(3));
    assert_eq!(
        hub.vm_madvise_mincore.madvise_raw(pid, 0x1_0001_0000, 2 * VM_ADV_PAGE_SIZE, MADV_FREE_REUSABLE),
        Ok(2)
    );
    assert_eq!(hub.vm_madvise_mincore.range_locked_pages_count(), 3);
    assert_eq!(hub.vm_madvise_mincore.reusable_pages_count(), 2);

    // 4. Stage M109 `ivshmem`: attach VT-d Domain `22`, write/read shared slot, & ring doorbell.
    hub.ivshmem.attach_pci_presence(true, 0, 1_048_576, IVSHMEM_VTD_DOMAIN_ID);
    assert_eq!(hub.ivshmem.write_at(0, b"PHASE22_SHM"), Ok(11));
    let mut shm_out = [0u8; 11];
    assert_eq!(hub.ivshmem.read_at(0, &mut shm_out), Ok(11));
    assert_eq!(&shm_out, b"PHASE22_SHM");
    assert_eq!(hub.ivshmem.ring_doorbell_raw(0, 1), Ok(1));

    // 5. Stage M110 `fh_mac_mount`: mint/resolve file handle, bind mount MAC label, & record `vfork`.
    let fh = hub.fh_mac_mount.issue_fhandle_raw(0, 1, "/tmp/m110_snap_target.txt").unwrap();
    assert_eq!(
        hub.fh_mac_mount.resolve_fhandle_raw(0, &fh, |p| vfs.stat_path_ex(p, false).is_ok()),
        Ok(String::from("/tmp/m110_snap_target.txt"))
    );
    assert_eq!(hub.fh_mac_mount.set_mount_mac_label_raw(0, "/tmp", "seatbelt/phase22.v21"), Ok(()));
    assert_eq!(hub.fh_mac_mount.get_mount_mac_label_raw("/tmp"), "seatbelt/phase22.v21");
    hub.fh_mac_mount.record_vfork_event(1, pid);

    // Atomic `Phase22Hub::on_process_exit(&vfs, pid, 0, 0)` appends 64B `acct` record & tears down VM locks!
    hub.on_process_exit(&vfs, pid, 0, 0);

    assert_eq!(hub.acct_coproc.acct_records_count(), 1);
    assert_eq!(hub.acct_coproc.acct_bytes_count(), ACCT_RECORD_WIRE_LEN as u64);
    let pacct_raw = vfs.read_file_bytes("/tmp/m110_pacct.bin").unwrap();
    assert_eq!(pacct_raw.len(), ACCT_RECORD_WIRE_LEN);
    let acct_rec = AcctRecordWire::decode(&pacct_raw).expect("valid 64B AcctRecordWire");
    assert_eq!((acct_rec.ac_pid, acct_rec.ac_uid, acct_rec.ac_flag & ASU), (pid, 0, ASU));

    assert_eq!(hub.vm_madvise_mincore.range_locked_pages_count(), 0);
    assert_eq!(hub.vm_madvise_mincore.reusable_pages_count(), 0);
    assert!(!hub.vm_madvise_mincore.is_page_locked(pid, 0x1_0000_0000));
    assert!(!hub.vm_madvise_mincore.is_page_reusable(pid, 0x1_0001_0000));
}
