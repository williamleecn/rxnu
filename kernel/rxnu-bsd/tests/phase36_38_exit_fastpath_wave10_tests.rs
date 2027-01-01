#![forbid(unsafe_code)]

//! Wave 10 Track 8 (`Phase 36, 37, 38` Hubs — 12 Subsystems Lock-Free Zero-Active
//! `on_process_exit` & `IrqRwLock` Fast-Paths) Host Integration Tests.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::iokit_clpc_perf::*;
use rxnu_bsd::iokit_darkwake::*;
use rxnu_bsd::iokit_iomem_pool::*;
use rxnu_bsd::kauth_cred_pac_v35::*;
use rxnu_bsd::mach_sync_ipc_link::*;
use rxnu_bsd::mach_voucher_recipe::*;
use rxnu_bsd::mach_workgroup_interval::*;
use rxnu_bsd::net_mptcp_blest::*;
use rxnu_bsd::net_quic_gso_pacing::*;
use rxnu_bsd::net_tcp_rack_tlp::*;
use rxnu_bsd::pac_thread_state_v37::*;
use rxnu_bsd::zalloc_type_guard_v36::*;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static STATS_LOCK: Mutex<()> = Mutex::new(());

fn stats_delta(before: LockStatSnapshot, after: LockStatSnapshot) -> (u64, u64, u64, u64) {
    (
        after.rw_read_fast.saturating_sub(before.rw_read_fast),
        after.rw_write_fast.saturating_sub(before.rw_write_fast),
        after.spin_fast.saturating_sub(before.spin_fast),
        after.spin_contended.saturating_sub(before.spin_contended),
    )
}

fn assert_zero_locks<F: FnOnce()>(label: &str, f: F) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    let (rrf, rwf, sf, sc) = stats_delta(before, after);
    assert_eq!(
        (rrf, rwf, sf, sc),
        (0, 0, 0, 0),
        "{label}: expected 0 lock acquisitions, got (rw_read={rrf}, rw_write={rwf}, spin_fast={sf}, spin_cont={sc})"
    );
}

fn assert_read_only_bypass<F: FnOnce()>(label: &str, f: F) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    let (rrf, rwf, sf, sc) = stats_delta(before, after);
    assert_eq!(
        rwf, 0,
        "{label}: unrelated PID must NOT acquire write lock (got rw_write={rwf}, rw_read={rrf})"
    );
    assert_eq!(
        (sf, sc),
        (0, 0),
        "{label}: unexpected spin lock usage (sf={sf}, sc={sc})"
    );
    assert!(
        rrf >= 1,
        "{label}: expected shared read check for unrelated PID, got rw_read={rrf}"
    );
}

#[test]
fn test_wave10_t8_empty_exit_zero_lock_all_12() {
    let _guard = STATS_LOCK.lock().unwrap();

    let wg = MachWorkgroupIntervalSubsystem::new();
    let quic = NetQuicGsoPacingSubsystem::new();
    let dw = IoKitDarkWakeSubsystem::new();
    let kcred = KauthCredPacV35Subsystem::new();
    let vch = MachVoucherRecipeSubsystem::new();
    let mptcp = NetMptcpBlestSubsystem::new();
    let clpc = IoKitClpcPerfSubsystem::new();
    let zguard = ZallocTypeGuardV36Subsystem::new();
    let msync = MachSyncIpcLinkSubsystem::new();
    let rack = NetTcpRackTlpSubsystem::new();
    let iomem = IoKitIoMemPoolSubsystem::new();
    let pac = PacThreadStateV37Subsystem::new();

    for pid in [0u32, 1, 501, 42_000] {
        assert_zero_locks("mach_workgroup_interval", || wg.on_process_exit(pid));
        assert_zero_locks("net_quic_gso_pacing", || quic.on_process_exit(pid));
        assert_zero_locks("iokit_darkwake", || dw.on_process_exit(pid));
        assert_zero_locks("kauth_cred_pac_v35", || kcred.on_process_exit(pid));
        assert_zero_locks("mach_voucher_recipe", || vch.on_process_exit(pid));
        assert_zero_locks("net_mptcp_blest", || mptcp.on_process_exit(pid));
        assert_zero_locks("iokit_clpc_perf", || clpc.on_process_exit(pid));
        assert_zero_locks("zalloc_type_guard_v36", || zguard.on_process_exit(pid));
        assert_zero_locks("mach_sync_ipc_link", || msync.on_process_exit(pid));
        assert_zero_locks("net_tcp_rack_tlp", || rack.on_process_exit(pid));
        assert_zero_locks("iokit_iomem_pool", || iomem.on_process_exit(pid));
        assert_zero_locks("pac_thread_state_v37", || pac.on_process_exit(pid));
    }
}

#[test]
fn test_wave10_t8_populated_read_only_bypass_and_cleanup_all_12() {
    let _guard = STATS_LOCK.lock().unwrap();
    let owner = 4100u32;
    let other = 9999u32;

    // 1. MachWorkgroupIntervalSubsystem
    {
        let sub = MachWorkgroupIntervalSubsystem::new();
        let mut buf = MachWorkgroupMembershipWire::new_create_group(
            MWG_TYPE_COREAUDIO_REALTIME,
            101,
            47,
        )
        .encode();
        sub.ioctl(owner, 0, MWG_IOC_MEMBERSHIP, &mut buf).unwrap();
        assert_read_only_bypass("mach_workgroup_interval", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("mach_workgroup_interval after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 2. NetQuicGsoPacingSubsystem
    {
        let sub = NetQuicGsoPacingSubsystem::new();
        sub.configure_flow(owner, 501, 7, 100_000_000, 1_000, 10_000_000)
            .unwrap();
        assert_read_only_bypass("net_quic_gso_pacing", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("net_quic_gso_pacing after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 3. IoKitDarkWakeSubsystem
    {
        let sub = IoKitDarkWakeSubsystem::new();
        let mut buf = DriverSleepAckBarrierWire::new_register(1_000).encode();
        sub.ioctl(owner, 501, DWAKE_IOC_DRIVER_ACK, &mut buf).unwrap();
        assert_read_only_bypass("iokit_darkwake", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("iokit_darkwake after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 4. KauthCredPacV35Subsystem
    {
        let sub = KauthCredPacV35Subsystem::new();
        sub.anchor_proc_raw(owner, 0, owner, 501, 501, 501, 1)
            .unwrap();
        assert_read_only_bypass("kauth_cred_pac_v35", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("kauth_cred_pac_v35 after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 5. MachVoucherRecipeSubsystem
    {
        let sub = MachVoucherRecipeSubsystem::new();
        let mut buf =
            MachVoucherRecipeCreateWire::new_compose(MVCH_ATTR_USER_DATA, 0, 0, 0, 0, 0, 0xCAFE)
                .encode();
        sub.ioctl(owner, 501, MVCH_IOC_CREATE_RECIPE, &mut buf)
            .unwrap();
        assert_read_only_bypass("mach_voucher_recipe", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("mach_voucher_recipe after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 6. NetMptcpBlestSubsystem
    {
        let sub = NetMptcpBlestSubsystem::new();
        sub.issue_add_addr_hmac(owner, 501, 11, 1, 0x1234).unwrap();
        assert_read_only_bypass("net_mptcp_blest", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("net_mptcp_blest after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 7. IoKitClpcPerfSubsystem
    {
        let sub = IoKitClpcPerfSubsystem::new();
        let mut buf =
            ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 5).encode();
        sub.ioctl(owner, 501, CLPC_IOC_PERF_CONTROL, &mut buf).unwrap();
        assert_read_only_bypass("iokit_clpc_perf", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("iokit_clpc_perf after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 8. ZallocTypeGuardV36Subsystem
    {
        let sub = ZallocTypeGuardV36Subsystem::new();
        sub.alloc_typed_raw(owner, 1, 0xABCD_1234).unwrap();
        assert_read_only_bypass("zalloc_type_guard_v36", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("zalloc_type_guard_v36 after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 9. MachSyncIpcLinkSubsystem
    {
        let sub = MachSyncIpcLinkSubsystem::new();
        let mut buf =
            MachSyncHandoffChainWire::new_bind(10, 20, 4, 2, 0).encode();
        sub.ioctl(owner, 501, MSYNC_IOC_CHAIN_CONTROL, &mut buf)
            .unwrap();
        assert_read_only_bypass("mach_sync_ipc_link", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("mach_sync_ipc_link after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 10. NetTcpRackTlpSubsystem
    {
        let sub = NetTcpRackTlpSubsystem::new();
        sub.send_segment(owner, 5, 1, 10_000, 1_000).unwrap();
        assert_read_only_bypass("net_tcp_rack_tlp", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("net_tcp_rack_tlp after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 11. IoKitIoMemPoolSubsystem
    {
        let sub = IoKitIoMemPoolSubsystem::new();
        let mut buf =
            IoBufferPoolAllocSliceWire::new_alloc_buffer(IOMEM_DIR_INOUT_RW, 4096).encode();
        sub.ioctl(owner, 501, IOMPOOL_IOC_ALLOC_SLICE, &mut buf)
            .unwrap();
        assert_read_only_bypass("iokit_iomem_pool", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("iokit_iomem_pool after cleanup", || {
            sub.on_process_exit(owner)
        });
    }

    // 12. PacThreadStateV37Subsystem
    {
        let sub = PacThreadStateV37Subsystem::new();
        sub.seal_frame_raw(owner, 1, 7, 0x1000_0000, 0x7FFF_0000, 0x202)
            .unwrap();
        assert_read_only_bypass("pac_thread_state_v37", || sub.on_process_exit(other));
        sub.on_process_exit(owner);
        assert_zero_locks("pac_thread_state_v37 after cleanup", || {
            sub.on_process_exit(owner)
        });
    }
}

#[test]
fn test_wave10_t8_8thread_barrier_concurrent_stress() {
    let _guard = STATS_LOCK.lock().unwrap();
    let barrier = Arc::new(Barrier::new(8));

    let zguard = Arc::new(ZallocTypeGuardV36Subsystem::new());
    let pac = Arc::new(PacThreadStateV37Subsystem::new());
    let mptcp = Arc::new(NetMptcpBlestSubsystem::new());
    let rack = Arc::new(NetTcpRackTlpSubsystem::new());
    let clpc = Arc::new(IoKitClpcPerfSubsystem::new());
    let dw = Arc::new(IoKitDarkWakeSubsystem::new());

    let mut handles = Vec::new();
    for tid in 0u32..8 {
        let b = Arc::clone(&barrier);
        let zguard = Arc::clone(&zguard);
        let pac = Arc::clone(&pac);
        let mptcp = Arc::clone(&mptcp);
        let rack = Arc::clone(&rack);
        let clpc = Arc::clone(&clpc);
        let dw = Arc::clone(&dw);

        handles.push(thread::spawn(move || {
            let pid = 5000 + tid;
            b.wait();
            for iter in 0u32..16 {
                let _ = zguard.alloc_typed_raw(pid, 1, 0x100 + iter as u64);
                let _ = pac.seal_frame_raw(pid, 1, iter + 1, 0x1000, 0x2000, 0x202);
                let _ = mptcp.issue_add_addr_hmac(pid, 501, 100 + tid, 1, iter as u64);
                let _ = rack.send_segment(pid, 1 + tid, iter + 1, 1_000 + iter as u64, 500);
                let mut cv =
                    ClpcPerfTargetWire::new_vote_workload(CLPC_WORKLOAD_REALTIME_MEDIA, 4).encode();
                let _ = clpc.ioctl(pid, 501, CLPC_IOC_PERF_CONTROL, &mut cv);
                let mut dv = DriverSleepAckBarrierWire::new_register(1_000).encode();
                let _ = dw.ioctl(pid, 501, DWAKE_IOC_DRIVER_ACK, &mut dv);

                // Unrelated PID exits concurrently
                zguard.on_process_exit(80_000 + tid);
                pac.on_process_exit(80_000 + tid);
                mptcp.on_process_exit(80_000 + tid);
                rack.on_process_exit(80_000 + tid);
                clpc.on_process_exit(80_000 + tid);
                dw.on_process_exit(80_000 + tid);

                // Clean up own PID
                zguard.on_process_exit(pid);
                pac.on_process_exit(pid);
                mptcp.on_process_exit(pid);
                rack.on_process_exit(pid);
                clpc.on_process_exit(pid);
                dw.on_process_exit(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_zero_locks("zguard post-stress", || zguard.on_process_exit(5000));
    assert_zero_locks("pac post-stress", || pac.on_process_exit(5000));
    assert_zero_locks("mptcp post-stress", || mptcp.on_process_exit(5000));
    assert_zero_locks("rack post-stress", || rack.on_process_exit(5000));
    assert_zero_locks("clpc post-stress", || clpc.on_process_exit(5000));
    assert_zero_locks("dw post-stress", || dw.on_process_exit(5000));
}
