//! Stage M71 (`v13.1.0`) — Host Integration Tests for Darwin `necp` (`#460 necp_match_policy`,
//! `#501 necp_open`, `#502 necp_client_action`, `#522 necp_session_open`, `#523 necp_session_action`)
//! & `sysctl kern.necp_summary` (`[1, 152]`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::errno::Errno;
use rxnu_bsd::necp::NecpAggregateResult;
use rxnu_bsd::necp_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE, SYS_SYSCTL};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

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

fn call_ok(router: &XnuSyscallRouter, proc: &Arc<BsdProcess>, f: SyscallFrame, stats: &mut SyscallStats) -> i64 {
    match router.dispatch(proc, &f, stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected syscall result: {:?}", other),
    }
}

#[test]
fn test_m71_necp_session_policies_client_flows_match_policy_24b_and_sysctl_summary() {
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let proc = BsdProcess::spawn_new(7101, 0, Arc::clone(&vfs), false);
    let mut stats = SyscallStats::default();

    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3500_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    // 1. `#522 necp_session_open(0)` allocates a root policy session descriptor.
    let sess_fd = call_ok(&router, &proc, bsd_frame(SYS_NECP_SESSION_OPEN, 0, 0, 0, 0, 0, 0), &mut stats) as u64;
    assert!(sess_fd >= 3);

    // 2. `#523 necp_session_action`: `POLICY_ADD=1` (`en1` `SOCKET_SCOPED` + `DROP` UDP), `APPLY_ALL=4`, `LIST_ALL=5`.
    let mut cond_en1 = Vec::new();
    append_necp_tlv(&mut cond_en1, NECP_POLICY_CONDITION_DOMAIN, b"en1.rxnu.local");
    append_necp_tlv(&mut cond_en1, NECP_POLICY_CONDITION_IP_PROTOCOL, &NECP_IPPROTO_TCP.to_le_bytes());
    let pol1_spec = encode_necp_policy_spec(10, NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED, Some("en1"), 0, &cond_en1);
    let (pol1_in_va, pol2_in_va, pol_id_va, list_va) = (va + 0x100, va + 0x200, va + 0x2C0, va + 0x300);
    proc.task.vm.lock().write_user_bytes(pol1_in_va, &pol1_spec).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_SESSION_ACTION, sess_fd, NECP_SESSION_ACTION_POLICY_ADD as u64, pol1_in_va, pol1_spec.len() as u64, pol_id_va, 4),
            &mut stats,
        ),
        0
    );
    let pol1_id = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(pol_id_va, 4).unwrap().try_into().unwrap());
    assert!(pol1_id >= 1);

    let cond_udp = encode_necp_tlv(NECP_POLICY_CONDITION_IP_PROTOCOL, &NECP_IPPROTO_UDP.to_le_bytes());
    let pol2_spec = encode_necp_policy_spec(20, NECP_KERNEL_POLICY_RESULT_DROP, None, 0, &cond_udp);
    proc.task.vm.lock().write_user_bytes(pol2_in_va, &pol2_spec).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_SESSION_ACTION, sess_fd, NECP_SESSION_ACTION_POLICY_ADD as u64, pol2_in_va, pol2_spec.len() as u64, pol_id_va, 4),
            &mut stats,
        ),
        0
    );
    let pol2_id = u32::from_le_bytes(proc.task.vm.lock().read_user_bytes(pol_id_va, 4).unwrap().try_into().unwrap());
    assert!(pol2_id > pol1_id);

    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NECP_SESSION_ACTION, sess_fd, NECP_SESSION_ACTION_POLICY_APPLY_ALL as u64, 0, 0, 0, 0), &mut stats),
        0
    );
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NECP_SESSION_ACTION, sess_fd, NECP_SESSION_ACTION_POLICY_LIST_ALL as u64, 0, 0, list_va, 64), &mut stats),
        12
    );
    let list_raw = proc.task.vm.lock().read_user_bytes(list_va, 12).unwrap();
    assert_eq!(u32::from_le_bytes(list_raw[0..4].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(list_raw[4..8].try_into().unwrap()), pol1_id);
    assert_eq!(u32::from_le_bytes(list_raw[8..12].try_into().unwrap()), pol2_id);

    // 3. `#501 necp_open(0)` & `#502 necp_client_action` (`ADD=1`, `COPY_RESULT=4`, `ADD_FLOW=17`, `REMOVE=2`).
    let client_fd = call_ok(&router, &proc, bsd_frame(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0), &mut stats) as u64;
    assert!(client_fd >= 3 && client_fd != sess_fd);

    let mut cparams = Vec::new();
    append_necp_tlv(&mut cparams, NECP_POLICY_CONDITION_DOMAIN, b"api.en1.rxnu.local");
    append_necp_tlv(&mut cparams, NECP_POLICY_CONDITION_IP_PROTOCOL, &NECP_IPPROTO_TCP.to_le_bytes());
    let (cid_va, cparams_va, cres_va, flow_va) = (va + 0x400, va + 0x420, va + 0x500, va + 0x540);
    proc.task.vm.lock().write_user_bytes(cparams_va, &cparams).unwrap();

    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD as u64, cid_va, NECP_UUID_BYTES as u64, cparams_va, cparams.len() as u64),
            &mut stats,
        ),
        0
    );
    let client_uuid = proc.task.vm.lock().read_user_bytes(cid_va, NECP_UUID_BYTES).unwrap();
    assert_ne!(client_uuid, vec![0u8; NECP_UUID_BYTES]);

    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_COPY_RESULT as u64, cid_va, NECP_UUID_BYTES as u64, cres_va, NECP_AGGREGATE_RESULT_BYTES as u64),
            &mut stats,
        ),
        NECP_AGGREGATE_RESULT_BYTES as i64
    );
    let c_agg = NecpAggregateResult::from_bytes(
        &proc.task.vm.lock().read_user_bytes(cres_va, NECP_AGGREGATE_RESULT_BYTES).unwrap(),
    )
    .unwrap();
    assert_eq!(c_agg.policy_result, NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED);
    assert_eq!(c_agg.routed_ifindex, NECP_IFINDEX_EN1);
    assert_eq!(c_agg.matched_policy_id, pol1_id);

    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD_FLOW as u64, cid_va, NECP_UUID_BYTES as u64, flow_va, NECP_UUID_BYTES as u64),
            &mut stats,
        ),
        0
    );
    let flow_uuid = proc.task.vm.lock().read_user_bytes(flow_va, NECP_UUID_BYTES).unwrap();
    assert_ne!(flow_uuid, vec![0u8; NECP_UUID_BYTES]);

    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_REMOVE as u64, cid_va, NECP_UUID_BYTES as u64, 0, 0),
            &mut stats,
        ),
        0
    );
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_COPY_RESULT as u64, cid_va, NECP_UUID_BYTES as u64, cres_va, NECP_AGGREGATE_RESULT_BYTES as u64),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(code) if code == Errno::Enoent.code()
    ));

    // 4. `#460 necp_match_policy`: 24-byte `NecpAggregateResult` with canary boundary verification.
    let (match_out_va, udp_q_va) = (va + 0x600, va + 0x640);
    proc.task.vm.lock().write_user_bytes(match_out_va + 24, &0xCAFE_BABEu32.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NECP_MATCH_POLICY, cparams_va, cparams.len() as u64, match_out_va, 0, 0, 0), &mut stats),
        0
    );
    let m1_raw = proc.task.vm.lock().read_user_bytes(match_out_va, 28).unwrap();
    let m1 = NecpAggregateResult::from_bytes(&m1_raw[..24]).unwrap();
    assert_eq!(m1.policy_result, NECP_KERNEL_POLICY_RESULT_SOCKET_SCOPED);
    assert_eq!(m1.policy_result_parameter, NECP_IFINDEX_EN1);
    assert_eq!(m1.routed_ifindex, NECP_IFINDEX_EN1);
    assert_eq!(m1.matched_policy_id, pol1_id);
    assert_eq!(u32::from_le_bytes(m1_raw[24..28].try_into().unwrap()), 0xCAFE_BABE);

    proc.task.vm.lock().write_user_bytes(udp_q_va, &cond_udp).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_NECP_MATCH_POLICY, udp_q_va, cond_udp.len() as u64, match_out_va, 0, 0, 0), &mut stats),
        0
    );
    let m2 = NecpAggregateResult::from_bytes(&proc.task.vm.lock().read_user_bytes(match_out_va, 24).unwrap()).unwrap();
    assert_eq!(m2.policy_result, NECP_KERNEL_POLICY_RESULT_DROP);
    assert_eq!(m2.routed_ifindex, NECP_IFINDEX_NONE);
    assert_eq!(m2.matched_policy_id, pol2_id);

    // 5. `sysctl kern.necp_summary` (`[1, 152]`) & cleanup.
    let (mib_va, len_va, sum_va) = (va + 0x700, va + 0x720, va + 0x800);
    {
        let mut vm = proc.task.vm.lock();
        vm.write_user_bytes(mib_va, &[1i32.to_le_bytes(), KERN_NECP_SUMMARY_OID.to_le_bytes()].concat()).unwrap();
        vm.write_user_bytes(len_va, &512u64.to_le_bytes()).unwrap();
    }
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_SYSCTL, mib_va, 2, sum_va, len_va, 0, 0), &mut stats), 0);
    let summary = proc.task.vm.lock().read_user_cstring(sum_va, 512).unwrap();
    assert!(
        summary.contains("active_policies=2 applied_policies=2")
            && summary.contains("drop_matches=1 en1_scoped_matches=2"),
        "summary={}",
        summary
    );

    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_CLOSE, client_fd, 0, 0, 0, 0, 0), &mut stats), 0);
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_CLOSE, sess_fd, 0, 0, 0, 0, 0), &mut stats), 0);
}

#[test]
fn test_m71_native_xnu_necp_tlv_copy_result_interface_details_and_local_addr() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(719, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();

    // 1. Open NECP client handle (must work for native macOS 26 processes too!)
    let client_fd = call_ok(&router, &proc, bsd_frame(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0), &mut stats) as u64;

    // 2. ADD with real macOS 26 sockaddr_in remote endpoint (10.0.3.3:53) + extended TLV
    let mut params = Vec::new();
    let mut sin = [0u8; 16];
    sin[0] = 16;
    sin[1] = 2; // AF_INET
    sin[4..8].copy_from_slice(&[10, 0, 3, 3]);
    append_necp_tlv(&mut params, NECP_POLICY_CONDITION_REMOTE_ADDR, &sin);
    append_necp_tlv(&mut params, 101, &[3u8]); // NECP_CLIENT_PARAMETER_PROHIBIT_IF_TYPE (must not fail!)

    let (params_va, cid_va, res_va, ifidx_va, ifdet_va, addr_va) =
        (va, va + 0x100, va + 0x200, va + 0x600, va + 0x640, va + 0x700);
    proc.task.vm.lock().write_user_bytes(params_va, &params).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD as u64, cid_va, NECP_UUID_BYTES as u64, params_va, params.len() as u64),
            &mut stats,
        ),
        0
    );

    // 3. COPY_RESULT with large buffer (>24B) returns real XNU TLV stream with SATISFIED | HAS_IPV4
    let n = call_ok(
        &router,
        &proc,
        bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_COPY_RESULT as u64, cid_va, NECP_UUID_BYTES as u64, res_va, 512),
        &mut stats,
    ) as usize;
    assert!(n > 60 && n <= 512, "expected XNU TLV result stream, got n={}", n);
    let raw = proc.task.vm.lock().read_user_bytes(res_va, n).unwrap();
    let tlvs = parse_necp_tlvs(&raw).expect("valid XNU TLV stream");
    let flags = tlvs
        .iter()
        .find(|(t, _)| *t == NECP_CLIENT_RESULT_FLAGS)
        .map(|(_, v)| u32::from_le_bytes(v[0..4].try_into().unwrap()))
        .expect("NECP_CLIENT_RESULT_FLAGS TLV present");
    assert_ne!(flags & NECP_CLIENT_RESULT_FLAG_SATISFIED, 0);
    assert_ne!(flags & NECP_CLIENT_RESULT_FLAG_HAS_IPV4, 0);
    let ifidx = tlvs
        .iter()
        .find(|(t, _)| *t == NECP_CLIENT_RESULT_INTERFACE_INDEX)
        .map(|(_, v)| u32::from_le_bytes(v[0..4].try_into().unwrap()))
        .expect("NECP_CLIENT_RESULT_INTERFACE_INDEX TLV present");
    assert_eq!(ifidx, NECP_IFINDEX_EN0);

    // 4. COPY_INTERFACE with 4-byte ifindex returns 116-byte struct necp_interface_details
    proc.task.vm.lock().write_user_bytes(ifidx_va, &NECP_IFINDEX_EN0.to_le_bytes()).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_COPY_INTERFACE as u64, ifidx_va, 4, ifdet_va, NECP_INTERFACE_DETAILS_BYTES as u64),
            &mut stats,
        ),
        0
    );
    let det = proc.task.vm.lock().read_user_bytes(ifdet_va, NECP_INTERFACE_DETAILS_BYTES).unwrap();
    assert_eq!(&det[0..4], b"en0\0");
    assert_eq!(u32::from_le_bytes(det[24..28].try_into().unwrap()), NECP_IFINDEX_EN0);
    assert_eq!(u32::from_le_bytes(det[44..48].try_into().unwrap()), NECP_DEFAULT_MTU_ETHER);

    // 5. GET_INTERFACE_ADDRESS returns en0 IPv4 10.0.3.15
    proc.task.vm.lock().write_user_bytes(addr_va, &sin).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_GET_INTERFACE_ADDRESS as u64, ifidx_va, 4, addr_va, 16),
            &mut stats,
        ),
        0
    );
    let local_sin = proc.task.vm.lock().read_user_bytes(addr_va, 16).unwrap();
    assert_eq!(&local_sin[4..8], &[10, 0, 3, 15]);
}

#[test]
fn test_m71_connect_nocancel_409_af_unix_symlink_and_close_purges_knotes() {
    use rxnu_bsd::kqueue::{KeventQosWire, EVFILT_READ, EV_ADD};
    use rxnu_bsd::syscall::{
        SYS_BIND, SYS_CONNECT_NOCANCEL, SYS_KQUEUE, SYS_LISTEN, SYS_SOCKET, SYS_SOCKETPAIR,
    };

    let vfs = RamFs::new(false);
    let _ = vfs.mkdir("/private");
    let _ = vfs.mkdir("/private/var");
    let _ = vfs.mkdir("/private/var/run");
    vfs.insert_symlink("/var", "private/var").unwrap();

    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(720, 0, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();

    // 1. Server binds `/var/run/test_mdns`, client connects via `/private/var/run/test_mdns`
    //    using `#409 SYS_CONNECT_NOCANCEL` (previously shadowed by launchd_bsd stub!).
    let srv_fd = call_ok(&router, &proc, bsd_frame(SYS_SOCKET, 1, 1, 0, 0, 0, 0), &mut stats) as u64;
    let mut sun_var = [0u8; 106];
    let p_var = b"/var/run/test_mdns";
    sun_var[0] = (2 + p_var.len() + 1) as u8;
    sun_var[1] = 1; // AF_UNIX
    sun_var[2..2 + p_var.len()].copy_from_slice(p_var);
    proc.task.vm.lock().write_user_bytes(va, &sun_var).unwrap();
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_BIND, srv_fd, va, sun_var[0] as u64, 0, 0, 0), &mut stats), 0);
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_LISTEN, srv_fd, 4, 0, 0, 0, 0), &mut stats), 0);

    let cli_fd = call_ok(&router, &proc, bsd_frame(SYS_SOCKET, 1, 1, 0, 0, 0, 0), &mut stats) as u64;
    let mut sun_priv = [0u8; 106];
    let p_priv = b"/private/var/run/test_mdns";
    sun_priv[0] = (2 + p_priv.len() + 1) as u8;
    sun_priv[1] = 1;
    sun_priv[2..2 + p_priv.len()].copy_from_slice(p_priv);
    proc.task.vm.lock().write_user_bytes(va + 0x100, &sun_priv).unwrap();
    assert_eq!(
        call_ok(&router, &proc, bsd_frame(SYS_CONNECT_NOCANCEL, cli_fd, va + 0x100, sun_priv[0] as u64, 0, 0, 0), &mut stats),
        0
    );
    // Verify socket actually connected (not silently swallowed by a no-op stub!)
    let cli_sid = proc.fds.lock().get_socket_id(cli_fd as i32).unwrap();
    assert!(proc.vfs.net_stack.sendto(cli_sid, b"hi", None).is_ok());

    // 2. Closing an fd MUST automatically remove its EVFILT_READ knote from the process kqueue!
    let kq_fd = call_ok(&router, &proc, bsd_frame(SYS_KQUEUE, 0, 0, 0, 0, 0, 0), &mut stats) as i32;
    let kq = proc.fds.lock().get_kqueue(kq_fd).unwrap();
    let sp_va = va + 0x200;
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_SOCKETPAIR, 1, 1, 0, sp_va, 0, 0), &mut stats), 0);
    let sp_raw = proc.task.vm.lock().read_user_bytes(sp_va, 8).unwrap();
    let fd_a = i32::from_le_bytes(sp_raw[0..4].try_into().unwrap());
    let fd_b = i32::from_le_bytes(sp_raw[4..8].try_into().unwrap());
    let add_ev = KeventQosWire {
        ident: fd_a as u64,
        filter: EVFILT_READ,
        flags: EV_ADD,
        qos: 0,
        udata: 0xDEAD_BEEF,
        fflags: 0,
        xflags: 0,
        data: 0,
        ext: [0; 4],
    };
    let _ = kq.process_qos_changes_and_poll(&proc.task.ipc.lock(), &[add_ev], 0);
    let before = kq.process_qos_with_fd_poll(
        &proc.task.ipc.lock(),
        Some(&|fd| if fd == fd_a { (4, false) } else { (0, false) }),
        &[],
        8,
    );
    assert_eq!(before.len(), 1);
    assert_eq!(before[0].udata, 0xDEAD_BEEF);
    assert_eq!(call_ok(&router, &proc, bsd_frame(SYS_CLOSE, fd_a as u64, 0, 0, 0, 0, 0), &mut stats), 0);
    let after = kq.process_qos_with_fd_poll(
        &proc.task.ipc.lock(),
        Some(&|fd| if fd == fd_a { (4, false) } else { (0, false) }),
        &[],
        8,
    );
    assert!(after.is_empty(), "close(fd) must purge EVFILT_READ knote from kqueue");
    let _ = call_ok(&router, &proc, bsd_frame(SYS_CLOSE, fd_b as u64, 0, 0, 0, 0, 0), &mut stats);
}

#[test]
fn test_m71_xnu_struct_add_flow_writes_registration_id_at_offset_16_and_removes_with_stats() {
    let vfs = RamFs::new(false);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = XnuSyscallRouter::new(mig);
    let mut stats = SyscallStats::default();
    let proc = BsdProcess::spawn_new(721, 501, Arc::clone(&vfs), false);
    let va = proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0, true, false, 8192, 0xFFF, VmProt::RW)
        .unwrap();

    let client_fd = call_ok(&router, &proc, bsd_frame(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0), &mut stats) as u64;
    let cid_va = va;
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD as u64, cid_va, NECP_UUID_BYTES as u64, 0, 0),
            &mut stats,
        ),
        0
    );

    // Real macOS 26 `struct necp_client_add_flow_default` (`36 + 24 = 60` bytes):
    //   [0..16]  agent_uuid (input, must be preserved untouched)
    //   [16..32] registration_id (output, must be non-zero & unique across flows)
    //   [32..34] flags (preserved)
    //   [34..36] stats_request_count (preserved)
    let agent_uuid: [u8; 16] = [0xAA; 16];
    let mut req1 = [0u8; 60];
    req1[0..16].copy_from_slice(&agent_uuid);
    req1[32..34].copy_from_slice(&0x0002u16.to_le_bytes());
    req1[34..36].copy_from_slice(&1u16.to_le_bytes());

    let (req1_va, req2_va, fid_va, stats_va) = (va + 0x100, va + 0x200, va + 0x300, va + 0x340);
    proc.task.vm.lock().write_user_bytes(req1_va, &req1).unwrap();
    proc.task.vm.lock().write_user_bytes(req2_va, &req1).unwrap();

    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD_FLOW as u64, cid_va, NECP_UUID_BYTES as u64, req1_va, req1.len() as u64),
            &mut stats,
        ),
        0
    );
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_ADD_FLOW as u64, cid_va, NECP_UUID_BYTES as u64, req2_va, req1.len() as u64),
            &mut stats,
        ),
        0
    );

    let out1 = proc.task.vm.lock().read_user_bytes(req1_va, 60).unwrap();
    let out2 = proc.task.vm.lock().read_user_bytes(req2_va, 60).unwrap();
    assert_eq!(&out1[0..16], &agent_uuid, "agent_uuid must be preserved");
    assert_eq!(&out1[32..36], &req1[32..36], "flags/stats_request_count must be preserved");
    let reg1 = &out1[NECP_ADD_FLOW_REG_ID_OFFSET..NECP_ADD_FLOW_REG_ID_OFFSET + NECP_UUID_BYTES];
    let reg2 = &out2[NECP_ADD_FLOW_REG_ID_OFFSET..NECP_ADD_FLOW_REG_ID_OFFSET + NECP_UUID_BYTES];
    assert_ne!(reg1, &[0u8; 16], "registration_id must be non-zero");
    assert_ne!(reg2, &[0u8; 16], "registration_id must be non-zero");
    assert_ne!(reg1, reg2, "each ADD_FLOW must return a unique registration_id");

    // XNU `NECP_CLIENT_ACTION_REMOVE_FLOW` passes `flow_id` in `client_id` and `struct ifnet_stats_per_flow` in `buffer`.
    proc.task.vm.lock().write_user_bytes(fid_va, reg1).unwrap();
    proc.task.vm.lock().write_user_bytes(stats_va, &[0x55u8; 64]).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &proc,
            bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_REMOVE_FLOW as u64, fid_va, NECP_UUID_BYTES as u64, stats_va, 64),
            &mut stats,
        ),
        0
    );
    // Removing the same flow_id a second time must return ENOENT.
    assert!(matches!(
        router.dispatch(
            &proc,
            &bsd_frame(SYS_NECP_CLIENT_ACTION, client_fd, NECP_CLIENT_ACTION_REMOVE_FLOW as u64, fid_va, NECP_UUID_BYTES as u64, stats_va, 64),
            &mut stats,
        ),
        SyscallAction::ReturnBsdError(code) if code == Errno::Enoent.code()
    ));
}
