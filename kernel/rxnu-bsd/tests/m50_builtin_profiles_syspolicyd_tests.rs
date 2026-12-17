//! Stage M50 (`v9.0.0` GA) — Darwin Seatbelt Builtin Profiles (`no-network`, `no-internet`, `no-write`,
//! `no-write-except-temporary`, `pure-computation`), `HOST_SYSPOLICYD_PORT`/`HOST_SEATBELT_PORT`,
//! and `AppleSystemPolicy` (`#381 __mac_syscall("ASP", ...)`) Integration Tests.

#![forbid(unsafe_code)]

use rio_kit::{dispatch_sync_checked, IoRegistry, MethodArgs, TaskCredentials, UserClientKObject};
use rxnu_bsd::amfi::build_adhoc_signed_static_exit0_macho;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{check_posix_spawn_allowed, register_syspolicy_service, ASP_SYSCALL_ASSESS_EXEC_PATH, ASP_SYSCALL_GET_STATUS, DARWIN_AF_INET, HOST_SEATBELT_PORT, HOST_SYSPOLICYD_PORT, K_ASP_CHECK_OPERATION, K_ASP_GET_POLICY_STATE, SANDBOX_SYSCALL_APPLY};
use rxnu_bsd::syscall::consts::{SYS_CONNECT, SYS_FORK, SYS_MAC_SYSCALL, SYS_OPEN, SYS_SOCKET, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY};
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire, MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, NDR_RECORD_X86_64};
use rxnu_mach::KernelObject;
use rxnu_mig_iokit::client_wire::parse_single_port_complex_reply;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_osserialize::OsValue;
use std::sync::Arc;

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

fn assert_return_ok(act: SyscallAction, expected: i64) {
    match act {
        SyscallAction::ReturnToUser(v) => assert_eq!(v, expected),
        other => panic!("expected ReturnToUser({}), got {:?}", expected, other),
    }
}

fn assert_return_errno(act: SyscallAction, expected: Errno) {
    match act {
        SyscallAction::ReturnBsdError(code) => assert_eq!(code, expected.code()),
        other => panic!(
            "expected ReturnBsdError({:?} = {}), got {:?}",
            expected,
            expected.code(),
            other
        ),
    }
}

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
}


fn apply_named_profile_via_syscall(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    scratch: u64,
    profile_name: &str,
) -> SyscallAction {
    let pol_va = scratch;
    let name_va = scratch + 0x040;
    let wire_va = scratch + 0x0C0;
    write_cstr(proc, pol_va, "Sandbox");
    write_cstr(proc, name_va, profile_name);
    let mut wire = [0u8; 24];
    wire[0..8].copy_from_slice(&name_va.to_le_bytes());
    proc.task
        .vm
        .lock()
        .write_user_bytes(wire_va, &wire)
        .unwrap();
    let mut stats = SyscallStats::default();
    router.dispatch(
        proc,
        &bsd_frame(
            SYS_MAC_SYSCALL,
            pol_va,
            SANDBOX_SYSCALL_APPLY as u64,
            wire_va,
            0,
            0,
            0,
        ),
        &mut stats,
    )
}


#[test]
fn test_m50_builtin_profiles_network_loopback_vs_internet_and_temp_writes() {
    let vfs = RamFs::new(true);
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/tmp");
    let _ = vfs.mkdir("/Users");
    let _ = vfs.insert_file("/Users/readme.txt", b"hello-m50".to_vec());

    let reg = IoRegistry::new();
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let mut stats = SyscallStats::default();

    // 1. Unknown profile name returns EINVAL
    let p_bad = BsdProcess::spawn_new(5001, 0, Arc::clone(&vfs), false);
    let sc_bad = p_bad
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_errno(
        apply_named_profile_via_syscall(&router, &p_bad, sc_bad, "invalid-nonexistent-profile"),
        Errno::Einval,
    );

    // 2. `no-network` blocks `socket(AF_INET, SOCK_STREAM, 0)` with EPERM
    let p_nonet = BsdProcess::spawn_new(5002, 0, Arc::clone(&vfs), false);
    let sc_nonet = p_nonet
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_nonet, sc_nonet, "no-network"),
        0,
    );
    assert_return_errno(
        router.dispatch(
            &p_nonet,
            &bsd_frame(SYS_SOCKET, DARWIN_AF_INET as u64, 1, 0, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 3. `no-internet` permits socket creation + loopback `127.0.0.1` connect, but denies `10.0.3.2`!
    let p_noinet = BsdProcess::spawn_new(5003, 0, Arc::clone(&vfs), false);
    let sc_noinet = p_noinet
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_noinet, sc_noinet, "no-internet"),
        0,
    );
    let SyscallAction::ReturnToUser(sfd) = router.dispatch(
        &p_noinet,
        &bsd_frame(SYS_SOCKET, DARWIN_AF_INET as u64, 2, 0, 0, 0, 0),
        &mut stats,
    ) else {
        panic!("expected UDP socket allowed under no-internet");
    };
    let sa_lo_va = sc_noinet + 0x500;
    let mut sa_lo = [0u8; 16];
    sa_lo[0] = 16;
    sa_lo[1] = DARWIN_AF_INET as u8;
    sa_lo[2..4].copy_from_slice(&8080u16.to_be_bytes());
    sa_lo[4..8].copy_from_slice(&[127, 0, 0, 1]);
    p_noinet
        .task
        .vm
        .lock()
        .write_user_bytes(sa_lo_va, &sa_lo)
        .unwrap();
    assert_return_ok(
        router.dispatch(
            &p_noinet,
            &bsd_frame(SYS_CONNECT, sfd as u64, sa_lo_va, 16, 0, 0, 0),
            &mut stats,
        ),
        0,
    );

    let sa_ext_va = sc_noinet + 0x540;
    let mut sa_ext = sa_lo;
    sa_ext[4..8].copy_from_slice(&[10, 0, 3, 2]);
    p_noinet
        .task
        .vm
        .lock()
        .write_user_bytes(sa_ext_va, &sa_ext)
        .unwrap();
    assert_return_errno(
        router.dispatch(
            &p_noinet,
            &bsd_frame(SYS_CONNECT, sfd as u64, sa_ext_va, 16, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 4. `no-write-except-temporary` permits `/tmp/ok.txt`, reading `/Users/readme.txt`, and denies `/Users/blocked.txt`!
    let p_tmp = BsdProcess::spawn_new(5004, 0, Arc::clone(&vfs), false);
    let sc_tmp = p_tmp
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_tmp, sc_tmp, "no-write-except-temporary"),
        0,
    );
    let p_ok_va = sc_tmp + 0x600;
    let p_ro_va = sc_tmp + 0x680;
    let p_deny_va = sc_tmp + 0x700;
    write_cstr(&p_tmp, p_ok_va, "/tmp/m50_allowed.txt");
    write_cstr(&p_tmp, p_ro_va, "/Users/readme.txt");
    write_cstr(&p_tmp, p_deny_va, "/Users/m50_blocked.txt");
    let wr_flags = (O_WRONLY | O_CREAT | O_TRUNC) as u64;
    assert!(matches!(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_ok_va, wr_flags, 0o644, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));
    assert!(matches!(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_ro_va, O_RDONLY as u64, 0, 0, 0, 0),
            &mut stats
        ),
        SyscallAction::ReturnToUser(fd) if fd >= 3
    ));
    assert_return_errno(
        router.dispatch(
            &p_tmp,
            &bsd_frame(SYS_OPEN, p_deny_va, wr_flags, 0o644, 0, 0, 0),
            &mut stats,
        ),
        Errno::Eperm,
    );

    // 5. `pure-computation` blocks `fork()` & `posix_spawn()` (`EPERM`)
    let p_pure = BsdProcess::spawn_new(5005, 0, Arc::clone(&vfs), false);
    let sc_pure = p_pure
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    assert_return_ok(
        apply_named_profile_via_syscall(&router, &p_pure, sc_pure, "pure-computation"),
        0,
    );
    assert_return_errno(
        router.dispatch(&p_pure, &bsd_frame(SYS_FORK, 0, 0, 0, 0, 0, 0), &mut stats),
        Errno::Eperm,
    );
    assert_eq!(
        check_posix_spawn_allowed(&p_pure, "/bin/sh"),
        Err(Errno::Eperm)
    );
}


#[test]
fn test_m50_host_syspolicyd_seatbelt_special_ports_asp_service_and_sysctl() {
    let vfs = RamFs::new(true);
    let _ = vfs.mkdir("/usr");
    let _ = vfs.mkdir("/usr/bin");
    let signed_bin = build_adhoc_signed_static_exit0_macho("com.apple.rxnu.m50.test").unwrap();
    vfs.insert_file_with_mode("/usr/bin/m50_signed", 0o100755, signed_bin)
        .unwrap();

    let reg = IoRegistry::new();
    let asp_node = register_syspolicy_service(&reg);
    let props = asp_node.snapshot_properties();
    assert_eq!(
        props.get("HostSpecialPort"),
        Some(&OsValue::u64(HOST_SYSPOLICYD_PORT as u64))
    );
    assert_eq!(
        props.get("SeatbeltSpecialPort"),
        Some(&OsValue::u64(HOST_SEATBELT_PORT as u64))
    );
    assert_eq!(props.get("GatekeeperEnabled"), Some(&OsValue::Bool(true)));

    // Open `AppleSystemPolicyUserClient` and invoke `K_ASP_GET_POLICY_STATE` & `K_ASP_CHECK_OPERATION`
    let uc_port = asp_node
        .open_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .unwrap();
    let KernelObject::IoUserClient(ref k_uc) = *uc_port.kobject() else {
        panic!("expected IoUserClient kobject");
    };
    let uc = Arc::clone(
        k_uc.as_any()
            .downcast_ref::<UserClientKObject>()
            .unwrap()
            .client(),
    );
    let mut sc_out = Vec::new();
    let mut st_out = Vec::new();
    dispatch_sync_checked(
        uc.as_ref(),
        K_ASP_GET_POLICY_STATE,
        &mut MethodArgs {
            scalars_in: &[],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out[0], HOST_SYSPOLICYD_PORT as u64);
    assert_eq!(sc_out[1], HOST_SEATBELT_PORT as u64);

    sc_out.clear();
    dispatch_sync_checked(
        uc.as_ref(),
        K_ASP_CHECK_OPERATION,
        &mut MethodArgs {
            scalars_in: &[1],
            struct_in: &[],
            scalars_out: &mut sc_out,
            struct_out: &mut st_out,
        },
    )
    .unwrap();
    assert_eq!(sc_out, vec![1]);

    // Register & query `HOST_SYSPOLICYD_PORT` (`29`) and `HOST_SEATBELT_PORT` (`14`) via `MIG 413` & `MIG 412`!
    let mig = IokitMigServer::new(reg, Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(Arc::clone(&mig));
    let proc = BsdProcess::spawn_new(5020, 0, Arc::clone(&vfs), false);
    mig.register_task(&proc.task);

    for special_id in [HOST_SEATBELT_PORT, HOST_SYSPOLICYD_PORT] {
        let (daemon_port, reply_port) = {
            let mut ipc = proc.task.ipc.lock();
            let dp = ipc.allocate_receive_port();
            let _ = ipc.make_send_from_receive(dp);
            let rp = ipc.allocate_receive_port();
            (dp, rp)
        };

        // Build `MIG 413` (`host_set_special_port`) complex request
        let mut set_req = Vec::with_capacity(64);
        let hdr = MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE)
                | MACH_MSGH_BITS_COMPLEX,
            msgh_size: 0,
            msgh_remote_port: proc.host_self_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 413,
        };
        hdr.encode(&mut set_req);
        set_req.extend_from_slice(&1u32.to_le_bytes());
        MachPortDescriptorWire {
            name: daemon_port,
            disposition: MACH_MSG_TYPE_COPY_SEND,
        }
        .encode(&mut set_req);
        set_req.extend_from_slice(&NDR_RECORD_X86_64);
        set_req.extend_from_slice(&(special_id as u32).to_le_bytes());
        finalize_mach_msg_size(&mut set_req);
        let set_rep = mig.handle_request_packet(&proc.task, &set_req);
        assert_eq!(
            i32::from_le_bytes(set_rep[32..36].try_into().unwrap()),
            0,
            "MIG 413 host_set_special_port({}) failed",
            special_id
        );

        // Query via `MIG 412` (`host_get_special_port`)
        let mut get_req = Vec::with_capacity(48);
        let ghdr = MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            msgh_size: 0,
            msgh_remote_port: proc.host_self_port,
            msgh_local_port: reply_port,
            msgh_voucher_port: 0,
            msgh_id: 412,
        };
        ghdr.encode(&mut get_req);
        get_req.extend_from_slice(&NDR_RECORD_X86_64);
        get_req.extend_from_slice(&0u32.to_le_bytes());
        get_req.extend_from_slice(&(special_id as u32).to_le_bytes());
        finalize_mach_msg_size(&mut get_req);
        let get_rep = mig.handle_request_packet(&proc.task, &get_req);
        let got_port = parse_single_port_complex_reply(&get_rep, 512).unwrap();
        assert_ne!(got_port.raw(), 0);
    }

    // Exercise `#381 __mac_syscall("ASP", ...)` & `sysctlbyname("kern.sandbox_summary", ...)`
    let sc = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 0x4000, 0xFFF, VmProt::RW)
        .unwrap();
    let mut stats = SyscallStats::default();
    let asp_va = sc;
    let status_va = sc + 0x40;
    let bin_path_va = sc + 0x80;
    write_cstr(&proc, asp_va, "ASP");
    write_cstr(&proc, bin_path_va, "/usr/bin/m50_signed");
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                asp_va,
                ASP_SYSCALL_GET_STATUS as u64,
                status_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let st_val = u32::from_le_bytes(
        proc.task
            .vm
            .lock()
            .read_user_bytes(status_va, 4)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(st_val, 1);
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_MAC_SYSCALL,
                asp_va,
                ASP_SYSCALL_ASSESS_EXEC_PATH as u64,
                bin_path_va,
                0,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );

    let sname_va = sc + 0x200;
    let sbuf_va = sc + 0x300;
    let slen_va = sc + 0x280;
    write_cstr(&proc, sname_va, "kern.sandbox_summary");
    proc.task
        .vm
        .lock()
        .write_user_bytes(slen_va, &256u64.to_le_bytes())
        .unwrap();
    assert_return_ok(
        router.dispatch(
            &proc,
            &bsd_frame(
                SYS_SYSCTLBYNAME,
                sname_va,
                "kern.sandbox_summary".len() as u64,
                sbuf_va,
                slen_va,
                0,
                0,
            ),
            &mut stats,
        ),
        0,
    );
    let summary = proc
        .task
        .vm
        .lock()
        .read_user_cstring(sbuf_va, 256)
        .unwrap();
    assert!(
        summary.contains("syspolicyd_port=29") && summary.contains("profiles="),
        "unexpected kern.sandbox_summary: {}",
        summary
    );
}
