//! Wave 8 Track 5 — Integration Tests for 16-Shard 64B-Aligned `NecpSubsystem`
//! & Lock-Free/Sharded `SkywalkSubsystem` (Darwin 25 / xnu-12377.121.6).

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::thread;

use rio_kit::IoRegistry;
use rxnu_bsd::necp::{
    necp_client_shard_align, necp_handle_shard_index, necp_pid_fd_shard_align,
    necp_session_shard_align, NecpMatchQuery, NecpSubsystem, NECP_SHARD_COUNT,
};
use rxnu_bsd::necp_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::skywalk::{
    has_skywalk_en1_bridge_hook, register_skywalk_en1_bridge_hook, skywalk_channel_shard_align,
    skywalk_channel_shard_index, SKYWALK_SHARD_COUNT,
};
use rxnu_bsd::skywalk_consts::*;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_CLOSE};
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

fn call_ok(
    router: &XnuSyscallRouter,
    proc: &Arc<BsdProcess>,
    f: SyscallFrame,
    stats: &mut SyscallStats,
) -> i64 {
    match router.dispatch(proc, &f, stats) {
        SyscallAction::ReturnToUser(v) => v,
        other => panic!("unexpected syscall result: {:?}", other),
    }
}

fn make_prov_reg(name: &[u8], nx_type: u32) -> NxprovRegWire {
    let mut fixed = [0u8; NXPROV_NAME_MAX];
    fixed[..name.len()].copy_from_slice(name);
    NxprovRegWire {
        nxpreg_version: NXPROV_REG_VERSION_1,
        nxpreg_name: fixed,
        nxpreg_type: nx_type,
        nxpreg_flags: 0,
        nxpreg_tx_rings: 1,
        nxpreg_rx_rings: 1,
        nxpreg_tx_slots: SKYWALK_RING_SLOTS,
        nxpreg_rx_slots: SKYWALK_RING_SLOTS,
        nxpreg_slot_size: SKYWALK_SLOT_BYTES,
    }
}

fn test_en1_bridge_hook(frame: &[u8]) -> Option<Vec<u8>> {
    let mut reply = frame.to_vec();
    if let Some(first) = reply.first_mut() {
        *first ^= 0x5A;
    }
    Some(reply)
}

#[test]
fn test_wave8_shard_alignment_and_16_shard_distribution() {
    assert_eq!(NECP_SHARD_COUNT, 16);
    assert_eq!(SKYWALK_SHARD_COUNT, 16);

    assert!(necp_client_shard_align() >= 64 && necp_client_shard_align() % 64 == 0);
    assert!(necp_session_shard_align() >= 64 && necp_session_shard_align() % 64 == 0);
    assert!(necp_pid_fd_shard_align() >= 64 && necp_pid_fd_shard_align() % 64 == 0);
    assert!(skywalk_channel_shard_align() >= 64 && skywalk_channel_shard_align() % 64 == 0);

    let mut necp_hits = BTreeSet::new();
    let mut sw_hits = BTreeSet::new();
    for id in 1u64..=256 {
        necp_hits.insert(necp_handle_shard_index(id));
        sw_hits.insert(skywalk_channel_shard_index(id));
    }
    assert_eq!(necp_hits.len(), NECP_SHARD_COUNT);
    assert_eq!(sw_hits.len(), SKYWALK_SHARD_COUNT);
}

#[test]
fn test_wave8_necp_zero_policy_fastpath_and_8thread_concurrent_lifecycle() {
    let necp = NecpSubsystem::new();
    assert!(necp.zero_policy_fast_path_active());
    assert_eq!(necp.active_policy_count(), 0);

    let q = NecpMatchQuery {
        app_uuid: None,
        domain: Some("example.apple.com".into()),
        account: None,
        pid: 100,
        uid: 501,
        bound_interface: None,
        traffic_class: None,
        ip_protocol: Some(NECP_IPPROTO_TCP),
        local_addr: None,
        remote_addr: Some(vec![10, 0, 3, 2]),
    };
    let res = necp.evaluate_query(&q);
    assert_eq!(res.policy_result, NECP_KERNEL_POLICY_RESULT_PASS);
    assert_eq!(res.matched_policy_id, 0);
    assert_eq!(necp.rw_fast_matches(), 1);
    assert_eq!(necp.policy_evals(), 1);

    // 8-thread concurrent necp_open, client registration, policy match, and close via syscalls.
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = Arc::new(XnuSyscallRouter::new(mig));

    let mut handles = Vec::new();
    for tid in 0u32..8 {
        let vfs_c = Arc::clone(&vfs);
        let router_c = Arc::clone(&router);
        handles.push(thread::spawn(move || {
            let pid = 8800 + tid;
            let proc = BsdProcess::spawn_new(pid, 501, vfs_c, false);
            let mut stats = SyscallStats::default();
            let va = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 8192, 0, VmProt::RW)
                .unwrap();

            for iter in 0u32..16 {
                let necp_fd = call_ok(
                    &router_c,
                    &proc,
                    bsd_frame(SYS_NECP_OPEN, 0, 0, 0, 0, 0, 0),
                    &mut stats,
                ) as u64;
                assert!(necp_fd >= 3);

                let cid_va = va + 0x100;
                let params = encode_necp_tlv(NECP_POLICY_CONDITION_IP_PROTOCOL, &NECP_IPPROTO_TCP.to_le_bytes());
                let param_va = va + 0x180;
                proc.task.vm.lock().write_user_bytes(param_va, &params).unwrap();

                assert_eq!(
                    call_ok(
                        &router_c,
                        &proc,
                        bsd_frame(
                            SYS_NECP_CLIENT_ACTION,
                            necp_fd,
                            NECP_CLIENT_ACTION_ADD as u64,
                            cid_va,
                            NECP_UUID_BYTES as u64,
                            param_va,
                            params.len() as u64,
                        ),
                        &mut stats,
                    ),
                    0
                );

                // Match policy directly on zero-policy fast path.
                let out_va = va + 0x200;
                assert_eq!(
                    call_ok(
                        &router_c,
                        &proc,
                        bsd_frame(
                            SYS_NECP_MATCH_POLICY,
                            param_va,
                            params.len() as u64,
                            out_va,
                            0,
                            0,
                            0,
                        ),
                        &mut stats,
                    ),
                    0
                );
                let out_bytes = proc.task.vm.lock().read_user_bytes(out_va, NECP_AGGREGATE_RESULT_BYTES).unwrap();
                let agg = NecpAggregateResult::from_bytes(&out_bytes).unwrap();
                assert_eq!(agg.policy_result, NECP_KERNEL_POLICY_RESULT_PASS);
                assert_eq!(agg.matched_policy_id, 0);

                // Copy client result & remove client & close fd.
                assert_eq!(
                    call_ok(
                        &router_c,
                        &proc,
                        bsd_frame(
                            SYS_NECP_CLIENT_ACTION,
                            necp_fd,
                            NECP_CLIENT_ACTION_COPY_RESULT as u64,
                            cid_va,
                            NECP_UUID_BYTES as u64,
                            out_va,
                            NECP_AGGREGATE_RESULT_BYTES as u64,
                        ),
                        &mut stats,
                    ),
                    NECP_AGGREGATE_RESULT_BYTES as i64
                );
                assert_eq!(
                    call_ok(
                        &router_c,
                        &proc,
                        bsd_frame(
                            SYS_NECP_CLIENT_ACTION,
                            necp_fd,
                            NECP_CLIENT_ACTION_REMOVE as u64,
                            cid_va,
                            NECP_UUID_BYTES as u64,
                            0,
                            0,
                        ),
                        &mut stats,
                    ),
                    0
                );
                assert_eq!(
                    call_ok(&router_c, &proc, bsd_frame(SYS_CLOSE, necp_fd, 0, 0, 0, 0, 0), &mut stats),
                    0
                );
                let _ = iter;
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(vfs.necp.open_client_count(), 0);
    assert_eq!(vfs.necp.open_session_count(), 0);
    assert!(vfs.necp.zero_policy_fast_path_active());
    assert!(vfs.necp.policy_evals() >= 8 * 16 * 2);
}

#[test]
fn test_wave8_skywalk_hook_fastpath_and_8thread_concurrent_channels() {
    // 1. Verify lock-free hook presence flag toggles cleanly.
    register_skywalk_en1_bridge_hook(None);
    assert!(!has_skywalk_en1_bridge_hook());
    register_skywalk_en1_bridge_hook(Some(test_en1_bridge_hook));
    assert!(has_skywalk_en1_bridge_hook());
    register_skywalk_en1_bridge_hook(None);
    assert!(!has_skywalk_en1_bridge_hook());

    // 2. 8-thread concurrent Skywalk nexus create + channel open + TX/RX ring sync + close.
    let vfs = RamFs::new(true);
    let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let router = Arc::new(XnuSyscallRouter::new(mig));

    // Create one shared net_if provider & 8 independent nexus instances (one per thread/channel).
    let setup_proc = BsdProcess::spawn_new(9000, 0, Arc::clone(&vfs), false);
    let mut setup_stats = SyscallStats::default();
    let sva = setup_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x3900_0000, false, true, 8192, 0, VmProt::RW)
        .unwrap();

    let ctl_init = NxctlInitWire {
        ni_version: NXCTL_INIT_VERSION_1,
        ni_flags: 0,
        ni_guard_or_uuid: [0u8; SKYWALK_UUID_BYTES],
    };
    setup_proc.task.vm.lock().write_user_bytes(sva, &ctl_init.encode()).unwrap();
    let ctl_fd = call_ok(
        &router,
        &setup_proc,
        bsd_frame(SYS_NEXUS_OPEN, sva, NXCTL_INIT_BYTES as u64, 0, 0, 0, 0),
        &mut setup_stats,
    ) as u64;

    let reg = make_prov_reg(b"com.apple.skywalk.wave8", NEXUS_TYPE_NET_IF);
    let (reg_va, prov_va) = (sva + 0x40, sva + 0x100);
    setup_proc.task.vm.lock().write_user_bytes(reg_va, &reg.encode()).unwrap();
    assert_eq!(
        call_ok(
            &router,
            &setup_proc,
            bsd_frame(SYS_NEXUS_REGISTER, ctl_fd, reg_va, NXPROV_REG_BYTES as u64, prov_va, SKYWALK_UUID_BYTES as u64, 0),
            &mut setup_stats,
        ),
        0
    );

    let mut nx_uuids = Vec::new();
    for i in 0u64..8 {
        let nx_va = sva + 0x200 + i * 32;
        assert_eq!(
            call_ok(
                &router,
                &setup_proc,
                bsd_frame(SYS_NEXUS_CREATE, ctl_fd, prov_va, SKYWALK_UUID_BYTES as u64, nx_va, SKYWALK_UUID_BYTES as u64, 0),
                &mut setup_stats,
            ),
            0
        );
        let raw = setup_proc.task.vm.lock().read_user_bytes(nx_va, SKYWALK_UUID_BYTES).unwrap();
        let mut uuid = [0u8; SKYWALK_UUID_BYTES];
        uuid.copy_from_slice(&raw);
        nx_uuids.push(uuid);
    }

    let mut handles = Vec::new();
    for (tid, nx_uuid) in nx_uuids.into_iter().enumerate() {
        let vfs_c = Arc::clone(&vfs);
        let router_c = Arc::clone(&router);
        handles.push(thread::spawn(move || {
            let pid = 9100 + tid as u32;
            let proc = BsdProcess::spawn_new(pid, 0, vfs_c, false);
            let mut stats = SyscallStats::default();
            let va = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0x3A00_0000, false, true, 8192, 0, VmProt::RW)
                .unwrap();

            let ch_init = ChInitWire {
                ci_version: CH_INIT_VERSION_1,
                ci_ch_mode: 0,
                ci_nx_uuid: nx_uuid,
                ci_nx_port: 0,
                ci_ring_id: 0,
                ci_key: [0u8; SKYWALK_UUID_BYTES],
                ci_tx_ring_uaddr_out: 0,
                ci_arena_size_out: 0,
            };
            proc.task.vm.lock().write_user_bytes(va, &ch_init.encode()).unwrap();
            let ch_fd = call_ok(
                &router_c,
                &proc,
                bsd_frame(SYS_CHANNEL_OPEN, va, CH_INIT_BYTES as u64, 0, 0, 0, 0),
                &mut stats,
            ) as u64;
            assert!(ch_fd >= 3);

            let out_ch = ChInitWire::decode(
                &proc.task.vm.lock().read_user_bytes(va, CH_INIT_BYTES).unwrap(),
            )
            .unwrap();
            let arena_va = out_ch.ci_tx_ring_uaddr_out;
            assert_ne!(arena_va, 0);

            for iter in 0u32..8 {
                let mut pkt = [0u8; 64];
                pkt[0] = 0xAA;
                pkt[1] = tid as u8;
                pkt[2] = iter as u8;
                let slot_off = SKYWALK_TX_SLOTS_OFF;
                let tx_hdr = TxRingHeaderWire {
                    head: 0,
                    tail: 1,
                    slot_count: SKYWALK_RING_SLOTS,
                    slot_bytes: SKYWALK_SLOT_BYTES,
                    dropped: 0,
                };
                {
                    let mut vm = proc.task.vm.lock();
                    vm.write_user_bytes(arena_va + slot_off as u64, &pkt).unwrap();
                    vm.write_user_bytes(
                        arena_va + SKYWALK_TX_SLOT_META_OFF as u64,
                        &(pkt.len() as u16).to_le_bytes(),
                    )
                    .unwrap();
                    vm.write_user_bytes(arena_va + SKYWALK_TX_RING_HDR_OFF as u64, &tx_hdr.encode())
                        .unwrap();
                }

                assert_eq!(
                    call_ok(
                        &router_c,
                        &proc,
                        bsd_frame(SYS_CHANNEL_SYNC, ch_fd, CHANNEL_SYNC_TX as u64, 0, 0, 0, 0),
                        &mut stats,
                    ),
                    0
                );
                let avail = call_ok(
                    &router_c,
                    &proc,
                    bsd_frame(SYS_CHANNEL_SYNC, ch_fd, CHANNEL_SYNC_RX as u64, 0, 0, 0, 0),
                    &mut stats,
                );
                assert!(avail >= 1);
            }

            assert_eq!(
                call_ok(&router_c, &proc, bsd_frame(SYS_CLOSE, ch_fd, 0, 0, 0, 0, 0), &mut stats),
                0
            );
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(
        call_ok(&router, &setup_proc, bsd_frame(SYS_CLOSE, ctl_fd, 0, 0, 0, 0, 0), &mut setup_stats),
        0
    );

    let (snap, seq) = vfs.skywalk.snapshot_telemetry();
    assert_eq!(snap.active_channels, 0);
    assert_eq!(snap.tx_syncs, 8 * 8);
    assert_eq!(snap.rx_syncs, 8 * 8);
    assert_eq!(snap.ring_tx_pkts, 8 * 8);
    assert_eq!(snap.en1_bridged_pkts, 8 * 8);
    assert!(seq > 0);
}
