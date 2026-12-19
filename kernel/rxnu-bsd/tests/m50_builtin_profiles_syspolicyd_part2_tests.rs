#![forbid(unsafe_code)]

//! Stage M50 (`v9.0.0` GA) — `HOST_SYSPOLICYD_PORT` / `HOST_SEATBELT_PORT`, `AppleSystemPolicy`
//! UserClient & `#381 __mac_syscall("ASP", ...)`, and `kern.sandbox_summary` Integration Tests (Part 2).

use rio_kit::{
    dispatch_sync_checked, IoRegistry, MethodArgs, TaskCredentials, UserClientKObject,
};
use rxnu_bsd::amfi::build_adhoc_signed_static_exit0_macho;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{
    register_syspolicy_service, ASP_SYSCALL_ASSESS_EXEC_PATH, ASP_SYSCALL_GET_STATUS,
    HOST_SEATBELT_PORT, HOST_SYSPOLICYD_PORT, K_ASP_CHECK_OPERATION, K_ASP_GET_POLICY_STATE,
};
use rxnu_bsd::syscall::consts::{SYS_MAC_SYSCALL, SYS_SYSCTLBYNAME};
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachPortDescriptorWire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE,
    NDR_RECORD_X86_64,
};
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

fn write_cstr(proc: &BsdProcess, va: u64, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    proc.task.vm.lock().write_user_bytes(va, &b).unwrap();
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
