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
