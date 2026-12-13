//! Stage M120 (`v23.0.0` Major Milestone GA — 100% `455 / 455` Non-`nosys` XNU BSD Syscall
//! Coverage) — External Host Integration Tests for Darwin `#380 __mac_execve` (`User64MacWire`
//! 16B MAC Transition Engine), `#38 crossarch_trap`, `#85 swapon`, `#155 nfssvc`, `sysctl [1, 201]`
//! (`release=v23.0.0 milestones=120 vtd_domains=24 xnu_bsd_syscalls=455/455`), and End-to-End
//! `Phase24Hub` (`M116..M120`) Integration & Atomic `on_process_exit` Teardown.

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::fileport_mknod::S_IFCHR_MODE;
use rxnu_bsd::mac_exec_v23::{
    MacExecV23Subsystem, User64MacWire, CROSSARCH_OP_QUERY_VERSION, CROSSARCH_OP_VALIDATE_ABI,
    CROSSARCH_PROTOCOL_VERSION, KERN_MAC_EXEC_V23_SUMMARY_OID, MAC_EXEC_SUPERUSER_EUID,
    MAX_MAC_EXEC_LABEL_LEN, NFSSVC_ADDSOCK, NFSSVC_EXPORT, NFSSVC_GETSTATS, NFSSVC_NFSD,
    RXNU_V23_MILESTONE_COUNT, RXNU_V23_RELEASE_TAG, RXNU_V23_VTD_DOMAINS,
    RXNU_XNU_NON_NOSYS_BSD_SYSCALLS, SYS_CROSSARCH_TRAP, SYS_MAC_EXECVE, SYS_NFSSVC, SYS_SWAPON,
    USER64_MAC_WIRE_LEN,
};
use rxnu_bsd::pci_edu::{EDU_DEFAULT_HW_IDENT, EDU_VTD_DOMAIN_ID};
use rxnu_bsd::phase24_hub::Phase24Hub;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::pthread_cwd_cancel::PTHREAD_CANCELED_QUERY;
use rxnu_bsd::vfs::{FdTable, RamFs, O_CREAT, O_RDWR};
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
fn test_m120_01_v23_ga_constants_and_syscall_numbers() {
    assert_eq!(SYS_CROSSARCH_TRAP, 38);
    assert_eq!(SYS_SWAPON, 85);
    assert_eq!(SYS_NFSSVC, 155);
    assert_eq!(SYS_MAC_EXECVE, 380);
    assert_eq!(KERN_MAC_EXEC_V23_SUMMARY_OID, 201);
    assert_eq!(RXNU_V23_RELEASE_TAG, "v23.0.0");
    assert_eq!(RXNU_V23_MILESTONE_COUNT, 120);
    assert_eq!(RXNU_V23_VTD_DOMAINS, 24);
    assert_eq!(RXNU_XNU_NON_NOSYS_BSD_SYSCALLS, 455);
    assert_eq!(
        (CROSSARCH_OP_QUERY_VERSION, CROSSARCH_OP_VALIDATE_ABI, CROSSARCH_PROTOCOL_VERSION),
        (0, 1, 1)
    );
    assert_eq!(
        (NFSSVC_NFSD, NFSSVC_ADDSOCK, NFSSVC_EXPORT, NFSSVC_GETSTATS),
        (0x004, 0x008, 0x200, 0x400)
    );
}

#[test]
fn test_m120_02_user64_mac_wire_16b_codec_roundtrip() {
    assert_eq!((User64MacWire::SIZE, USER64_MAC_WIRE_LEN), (16, 16));

    let wire = User64MacWire::new(64, 0x0000_0001_0400_2000);
    let raw = wire.encode();
    assert_eq!(raw.len(), 16);
    assert_eq!(User64MacWire::decode(&raw), Some(wire));
    assert_eq!(User64MacWire::decode(&User64MacWire::default().encode()), Some(User64MacWire::default()));
    assert_eq!(User64MacWire::decode(&raw[..15]), None);
    assert_eq!(User64MacWire::decode(&[]), None);
}

#[test]
fn test_m120_03_stage_mac_exec_label_raw_validation_and_root_escalate_gate() {
    let sub = MacExecV23Subsystem::new();
    let pid = 12003u32;

    assert_eq!(sub.mac_exec_label_for_pid(pid), None);

    let oversized = format!("sandbox:{}", "p".repeat(MAX_MAC_EXEC_LABEL_LEN));
    for (bad_bin, bad_lbl) in [
        ("", "sandbox:restricted"),
        ("relative/bin", "sandbox:restricted"),
        ("/usr/bin/bad\nctl", "sandbox:restricted"),
        ("/usr/bin/app", ""),
        ("/usr/bin/app", "no_policy_separator"),
        ("/usr/bin/app", ":empty_namespace"),
        ("/usr/bin/app", "sandbox:"),
        ("/usr/bin/app", "amfi="),
        ("/usr/bin/app", "sandbox:bad\0nul"),
        ("/usr/bin/app", oversized.as_str()),
    ] {
        assert_eq!(
            sub.stage_mac_exec_label_raw(MAC_EXEC_SUPERUSER_EUID, pid, bad_bin, bad_lbl),
            Err(Errno::Einval)
        );
    }

    // Non-root `"sandbox:root_escalate"` transition is blocked with `Errno::Eperm`.
    assert_eq!(
        sub.stage_mac_exec_label_raw(NON_ROOT_EUID, pid, "/usr/bin/app", "sandbox:root_escalate"),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.mac_exec_ops_count(), 0);

    // Non-root valid transition & root `"sandbox:root_escalate"` succeed.
    assert_eq!(
        sub.stage_mac_exec_label_raw(NON_ROOT_EUID, pid, "/usr/bin/app", "sandbox:com.apple.WebContent"),
        Ok(())
    );
    assert_eq!(
        sub.mac_exec_label_for_pid(pid),
        Some(String::from("sandbox:com.apple.WebContent"))
    );

    assert_eq!(
        sub.stage_mac_exec_label_raw(MAC_EXEC_SUPERUSER_EUID, pid + 1, "/usr/libexec/d", "sandbox:root_escalate"),
        Ok(())
    );
    assert_eq!(sub.staged_labels_count(), 2);
    assert_eq!(sub.mac_exec_ops_count(), 2);
}

#[test]
fn test_m120_04_crossarch_trap_raw_protocol_negotiation() {
    let sub = MacExecV23Subsystem::new();

    assert_eq!(sub.crossarch_trap_raw(0, 0), Ok(1));
    assert_eq!(sub.crossarch_trap_raw(1, 0xCAFE), Err(Errno::Enotsup));
    assert_eq!(sub.crossarch_trap_raw(99, 0), Err(Errno::Einval));
    assert_eq!(sub.crossarch_trap_raw(u32::MAX, 0), Err(Errno::Einval));
    assert_eq!(sub.crossarch_calls_count(), 4);
}

#[test]
fn test_m120_05_swapon_raw_suser_gate_and_dynamic_pager_enotsup() {
    let sub = MacExecV23Subsystem::new();

    assert_eq!(sub.swapon_raw(NON_ROOT_EUID), Err(Errno::Eperm));
    assert_eq!(sub.swapon_calls_count(), 0);

    assert_eq!(sub.swapon_raw(0), Err(Errno::Enotsup));
    assert_eq!(sub.swapon_calls_count(), 1);
}

#[test]
fn test_m120_06_nfssvc_raw_privilege_gate_getstats_and_flag_validation() {
    let sub = MacExecV23Subsystem::new();

    assert_eq!(sub.nfssvc_raw(NON_ROOT_EUID, NFSSVC_GETSTATS), Err(Errno::Eperm));
    assert_eq!(sub.nfssvc_calls_count(), 0);

    assert_eq!(sub.nfssvc_raw(0, NFSSVC_GETSTATS), Ok(0));
    for daemon_flag in [NFSSVC_NFSD, NFSSVC_ADDSOCK, NFSSVC_EXPORT] {
        assert_eq!(sub.nfssvc_raw(0, daemon_flag), Err(Errno::Enotsup));
    }
    for invalid_flag in [0i32, 0x001, -1, NFSSVC_GETSTATS | 0x4000] {
        assert_eq!(sub.nfssvc_raw(0, invalid_flag), Err(Errno::Einval));
    }
    assert_eq!(sub.nfssvc_calls_count(), 8);
}

#[test]
fn test_m120_07_trapframe_handle_sys_mac_execve_and_v23_syscalls() {
    let sub = MacExecV23Subsystem::new();
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/m120_dir").unwrap();
    {
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let fd = fds.open("/tmp/m120_exec_target", O_CREAT | O_RDWR).unwrap();
        fds.write(fd, b"#!/bin/sh\n").unwrap();
        fds.close(fd).unwrap();
    }

    let root_proc = BsdProcess::spawn_new(12070, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(12071, NON_ROOT_EUID, Arc::clone(&vfs), false);
    let r_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let u_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x4F00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    // Populate user-space binary path, `argv`/`envp` NUL-terminated pointer arrays, and `User64MacWire`.
    {
        let mut vm = root_proc.task.vm.lock();
        vm.write_user_bytes(r_va, b"/tmp/m120_exec_target\0").unwrap();
        vm.write_user_bytes(r_va + 0x40, b"/tmp/m120_dir\0").unwrap();
        vm.write_user_bytes(r_va + 0x80, &0u64.to_le_bytes()).unwrap();
        vm.write_user_bytes(r_va + 0xC0, b"seatbelt/daemon=enforced\0").unwrap();
        vm.write_user_bytes(r_va + 0x100, &User64MacWire::new(64, r_va + 0xC0).encode()).unwrap();
    }
    {
        let mut vm = user_proc.task.vm.lock();
        vm.write_user_bytes(u_va, b"/tmp/m120_exec_target\0").unwrap();
        vm.write_user_bytes(u_va + 0x80, b"sandbox:root_escalate\0").unwrap();
        vm.write_user_bytes(u_va + 0xC0, b"sandbox:worker_confined\0").unwrap();
        vm.write_user_bytes(u_va + 0x100, &User64MacWire::new(64, u_va + 0x80).encode()).unwrap();
        vm.write_user_bytes(u_va + 0x140, &User64MacWire::new(64, u_va + 0xC0).encode()).unwrap();
    }

    assert_eq!(sub.handle_sys_mac_execve(&root_proc, &bsd_frame(SYS_MAC_EXECVE, 0, 0, 0, r_va + 0x100)), Err(Errno::Efault));
    assert_eq!(sub.handle_sys_mac_execve(&root_proc, &bsd_frame(SYS_MAC_EXECVE, r_va, 0, 0, 0)), Err(Errno::Efault));
    assert_eq!(sub.handle_sys_mac_execve(&root_proc, &bsd_frame(SYS_MAC_EXECVE, r_va + 0x40, 0, 0, r_va + 0x100)), Err(Errno::Eacces));
    assert_eq!(sub.handle_sys_mac_execve(&user_proc, &bsd_frame(SYS_MAC_EXECVE, u_va, 0, 0, u_va + 0x100)), Err(Errno::Eperm));

    assert_eq!(sub.handle_sys_mac_execve(&user_proc, &bsd_frame(SYS_MAC_EXECVE, u_va, 0, 0, u_va + 0x140)), Ok(0));
    assert_eq!(sub.mac_exec_label_for_pid(user_proc.pid), Some(String::from("sandbox:worker_confined")));

    assert_eq!(
        sub.handle_sys_mac_execve(&root_proc, &bsd_frame(SYS_MAC_EXECVE, r_va, r_va + 0x80, r_va + 0x80, r_va + 0x100)),
        Ok(0)
    );
    assert_eq!(sub.mac_exec_label_for_pid(root_proc.pid), Some(String::from("seatbelt/daemon=enforced")));
    assert_eq!(vfs.mac_label.lookup_proc_label(root_proc.pid), "seatbelt/daemon=enforced");

    assert_eq!(sub.handle_sys_crossarch_trap(&root_proc, &bsd_frame(SYS_CROSSARCH_TRAP, 0, 0, 0, 0)), Ok(1));
    assert_eq!(sub.handle_sys_swapon(&root_proc, &bsd_frame(SYS_SWAPON, 0, 0, 0, 0)), Err(Errno::Enotsup));
    assert_eq!(sub.handle_sys_nfssvc(&root_proc, &bsd_frame(SYS_NFSSVC, NFSSVC_GETSTATS as u64, 0, 0, 0)), Ok(0));
}

#[test]
fn test_m120_08_on_process_exit_and_format_summary_v23_455_of_455_telemetry() {
    let sub = MacExecV23Subsystem::new();
    assert_eq!(
        sub.format_summary(),
        "release=v23.0.0 milestones=120 vtd_domains=24 xnu_bsd_syscalls=455/455 mac_exec_ops=0 crossarch_calls=0 swapon_calls=0 nfssvc_calls=0"
    );

    let pid = 12080u32;
    sub.stage_mac_exec_label_raw(0, pid, "/usr/bin/macexecctl", "sandbox:v23_ga").unwrap();
    assert_eq!(sub.crossarch_trap_raw(0, 0), Ok(1));
    assert_eq!(sub.crossarch_trap_raw(1, 0), Err(Errno::Enotsup));
    assert_eq!(sub.swapon_raw(0), Err(Errno::Enotsup));
    assert_eq!(sub.nfssvc_raw(0, NFSSVC_GETSTATS), Ok(0));

    let expected = "release=v23.0.0 milestones=120 vtd_domains=24 xnu_bsd_syscalls=455/455 mac_exec_ops=1 crossarch_calls=2 swapon_calls=1 nfssvc_calls=1";
    assert_eq!(sub.format_summary(), expected);
    assert_eq!(sub.telemetry_summary(), expected);
    assert!(sub.format_summary().contains("xnu_bsd_syscalls=455/455"));

    sub.on_process_exit(pid);
    assert_eq!(sub.mac_exec_label_for_pid(pid), None);
    assert_eq!(sub.staged_labels_count(), 0);
}

#[test]
fn test_m120_09_phase24_hub_end_to_end_m116_through_m120_integration() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(12090, 0, Arc::clone(&vfs), false);
    let (pid, tid) = (proc.pid, proc.main_tid());
    let hub = Phase24Hub::new();

    // 1. Stage M116 `fileport_mknod`: Mach `fileport` bridge + `RamFs` `mkfifo` & `mknod`.
    assert_eq!(hub.fileport_mknod.mkfifo_raw(&vfs, "/tmp/m120_ipc.fifo", 0o640), Ok(()));
    assert_eq!(hub.fileport_mknod.mknod_raw(&vfs, 0, "/tmp/m120_edu_node", S_IFCHR_MODE | 0o600, 0x1800), Ok(()));
    let src_fd = proc.fds.lock().open("/tmp/m120_fp.txt", O_CREAT | O_RDWR).unwrap();
    proc.fds.lock().write(src_fd, b"PHASE24_FILEPORT").unwrap();
    let fp_port = hub.fileport_mknod.makeport_for_proc(&proc, src_fd).unwrap();
    let dup_fd = hub.fileport_mknod.makefd_for_proc(&proc, fp_port).unwrap();
    proc.fds.lock().close(src_fd).unwrap();
    proc.fds.lock().close(dup_fd).unwrap();
    assert_eq!(vfs.read_file_bytes("/tmp/m120_fp.txt").unwrap().as_slice(), b"PHASE24_FILEPORT");

    // 2. Stage M117 `thread_cred_ugid`: per-thread Kauth override, GUID group, & `issetugid` taint.
    assert_eq!(hub.thread_cred_ugid.settid_raw(0, pid, tid, NON_ROOT_EUID, 20), Ok(()));
    assert_eq!(hub.thread_cred_ugid.gettid_raw(pid, tid), Ok((NON_ROOT_EUID, 20)));
    assert_eq!(hub.thread_cred_ugid.set_guid_groups_raw(0, pid, tid, false, &[0x42; 16]), Ok(()));
    hub.thread_cred_ugid.mark_issetugid_tainted(pid);
    assert_eq!(hub.thread_cred_ugid.issetugid_raw(pid), 1);

    // 3. Stage M118 `pthread_cwd_cancel`: signal disable, pending cancel, thread CWD, & `chroot`.
    hub.pthread_cwd_cancel.disable_threadsignal_raw(pid, tid, true);
    hub.pthread_cwd_cancel.markcancel_raw(pid, tid).unwrap();
    assert_eq!(hub.pthread_cwd_cancel.pthread_canceled_raw(pid, tid, None, PTHREAD_CANCELED_QUERY), Ok(()));
    hub.pthread_cwd_cancel.set_thread_cwd_raw(pid, tid, "/tmp/phase24_worker").unwrap();
    hub.pthread_cwd_cancel.chroot_raw(0, pid, "/var/phase24_jail").unwrap();
    assert_eq!(hub.pthread_cwd_cancel.clamp_to_chroot(pid, "/etc/passwd"), "/var/phase24_jail/etc/passwd");

    // 4. Stage M119 `pci_edu`: VT-d Domain `24` `/dev/edu0` liveness, `10!`, & `4096B` DMA SRAM.
    hub.pci_edu.attach_pci_presence(true, EDU_DEFAULT_HW_IDENT, EDU_VTD_DOMAIN_ID);
    assert_eq!(hub.pci_edu.check_liveness_raw(0x1234_5678), !0x1234_5678);
    assert_eq!(hub.pci_edu.compute_factorial_raw(10), Ok(3_628_800));
    assert_eq!(hub.pci_edu.write_at(0, b"PHASE24_EDU0_DMA"), Ok(16));
    let mut sram_out = [0u8; 16];
    assert_eq!(hub.pci_edu.read_at(0, &mut sram_out), Ok(16));
    assert_eq!(&sram_out, b"PHASE24_EDU0_DMA");
    assert_eq!(hub.pci_edu.telemetry_sequence() % 2, 0);

    // 5. Stage M120 `mac_exec_v23`: MAC transition staging, `crossarch_trap`, `swapon`, & `nfssvc`.
    hub.mac_exec_v23
        .stage_mac_exec_label_raw(0, pid, "/usr/bin/macexecctl", "sandbox:phase24_v23_ga")
        .unwrap();
    assert_eq!(hub.mac_exec_v23.crossarch_trap_raw(0, 0), Ok(1));
    assert_eq!(hub.mac_exec_v23.swapon_raw(0), Err(Errno::Enotsup));
    assert_eq!(hub.mac_exec_v23.nfssvc_raw(0, NFSSVC_GETSTATS), Ok(0));
    assert!(hub.mac_exec_v23.format_summary().contains("xnu_bsd_syscalls=455/455"));
}

#[test]
fn test_m120_10_phase24_hub_atomic_on_process_exit_purges_all_per_pid_state() {
    let vfs = RamFs::new(false);
    let proc_exit = BsdProcess::spawn_new(12095, 0, Arc::clone(&vfs), false);
    let proc_keep = BsdProcess::spawn_new(12096, 0, Arc::clone(&vfs), false);
    let (pid_e, tid_e) = (proc_exit.pid, proc_exit.main_tid());
    let (pid_k, tid_k) = (proc_keep.pid, proc_keep.main_tid());
    let hub = Phase24Hub::new();

    let fd_e = proc_exit.fds.lock().open("/tmp/m120_exit_fp", O_CREAT | O_RDWR).unwrap();
    let fd_k = proc_keep.fds.lock().open("/tmp/m120_keep_fp", O_CREAT | O_RDWR).unwrap();
    hub.fileport_mknod.makeport_for_proc(&proc_exit, fd_e).unwrap();
    hub.fileport_mknod.makeport_for_proc(&proc_keep, fd_k).unwrap();
    proc_exit.fds.lock().close(fd_e).unwrap();
    proc_keep.fds.lock().close(fd_k).unwrap();

    hub.thread_cred_ugid.settid_raw(0, pid_e, tid_e, 501, 20).unwrap();
    hub.thread_cred_ugid.settid_raw(0, pid_k, tid_k, 502, 20).unwrap();
    hub.thread_cred_ugid.mark_issetugid_tainted(pid_e);
    hub.thread_cred_ugid.mark_issetugid_tainted(pid_k);

    hub.pthread_cwd_cancel.disable_threadsignal_raw(pid_e, tid_e, true);
    hub.pthread_cwd_cancel.markcancel_raw(pid_e, tid_e).unwrap();
    hub.pthread_cwd_cancel.set_thread_cwd_raw(pid_e, tid_e, "/tmp/exit_thr").unwrap();
    hub.pthread_cwd_cancel.chroot_raw(0, pid_e, "/var/exit_jail").unwrap();
    hub.pthread_cwd_cancel.chroot_raw(0, pid_k, "/var/keep_jail").unwrap();

    hub.mac_exec_v23.stage_mac_exec_label_raw(0, pid_e, "/bin/sh", "sandbox:exit_lbl").unwrap();
    hub.mac_exec_v23.stage_mac_exec_label_raw(0, pid_k, "/bin/sh", "sandbox:keep_lbl").unwrap();

    hub.on_process_exit(pid_e);

    assert_eq!(hub.fileport_mknod.active_fileports_count(), 1);
    assert_eq!(hub.thread_cred_ugid.get_override(pid_e, tid_e), None);
    assert!(!hub.thread_cred_ugid.is_pid_tainted(pid_e));
    assert!(hub.thread_cred_ugid.get_override(pid_k, tid_k).is_some());
    assert!(hub.thread_cred_ugid.is_pid_tainted(pid_k));

    assert!(!hub.pthread_cwd_cancel.is_threadsignal_disabled(pid_e, tid_e));
    assert_eq!(hub.pthread_cwd_cancel.pthread_canceled_raw(pid_e, tid_e, None, 0), Err(Errno::Einval));
    assert_eq!(hub.pthread_cwd_cancel.thread_cwd_override(pid_e, tid_e), None);
    assert_eq!(hub.pthread_cwd_cancel.chroot_jail_for_pid(pid_e), None);
    assert_eq!(hub.pthread_cwd_cancel.chroot_jail_for_pid(pid_k), Some(String::from("/var/keep_jail")));

    assert_eq!(hub.mac_exec_v23.mac_exec_label_for_pid(pid_e), None);
    assert_eq!(hub.mac_exec_v23.mac_exec_label_for_pid(pid_k), Some(String::from("sandbox:keep_lbl")));
}
