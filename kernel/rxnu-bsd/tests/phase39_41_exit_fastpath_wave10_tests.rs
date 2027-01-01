#![forbid(unsafe_code)]

//! Wave 10 Track 9 — Phase 39, 40, 41 Lock-Free Zero-Active `on_process_exit`
//! and `IrqRwLock` Read-Only Non-Matching PID Fast-Path Integration Tests.

use std::sync::{Arc, Barrier};
use std::thread;

use rxnu_bsd::iokit_connect_memmap::*;
use rxnu_bsd::iokit_dma_sg_mapper::*;
use rxnu_bsd::iokit_workloop_gate::*;
use rxnu_bsd::ktrr_lockdown_v39::*;
use rxnu_bsd::mach_kmsg_sig_guard::*;
use rxnu_bsd::mach_kqueue_port_filt::*;
use rxnu_bsd::mach_port_backpressure::*;
use rxnu_bsd::net_tcp_ao_paws::*;
use rxnu_bsd::net_tcp_bbr_v3::*;
use rxnu_bsd::net_tcp_tfo_cookie::*;
use rxnu_bsd::txm_domain_guard_v40::*;
use rxnu_bsd::vm_map_seal_v38::*;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

fn total_locks(s: LockStatSnapshot) -> u64 {
    s.spin_fast
        + s.spin_contended
        + s.rw_read_fast
        + s.rw_read_contended
        + s.rw_write_fast
        + s.rw_write_contended
}

fn total_writes(s: LockStatSnapshot) -> u64 {
    s.rw_write_fast + s.rw_write_contended
}

fn total_reads(s: LockStatSnapshot) -> u64 {
    s.rw_read_fast + s.rw_read_contended
}

fn assert_zero_locks<F: FnOnce()>(label: &str, f: F) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_locks(after) - total_locks(before),
        0,
        "{label}: expected 0 lock acquisitions on empty on_process_exit (before={before:?}, after={after:?})"
    );
}

fn assert_read_only_locks<F: FnOnce()>(label: &str, f: F) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_writes(after) - total_writes(before),
        0,
        "{label}: expected 0 write lock acquisitions for non-matching PID"
    );
    assert!(
        total_reads(after) - total_reads(before) >= 1,
        "{label}: expected >=1 read lock acquisition when active_pid_items > 0"
    );
}

#[test]
fn test_w10_t9_zero_lock_empty_on_process_exit_all_12() {
    let s1 = MachKqueuePortFiltSubsystem::new();
    let s2 = NetTcpBbrV3Subsystem::new();
    let s3 = IoKitWorkLoopGateSubsystem::new();
    let s4 = VmMapSealV38Subsystem::new();
    let s5 = MachKmsgSigGuardSubsystem::new();
    let s6 = NetTcpAoPawsSubsystem::new();
    let s7 = IoKitConnectMemMapSubsystem::new();
    let s8 = KtrrLockdownV39Subsystem::new();
    let s9 = MachPortBackpressureSubsystem::new();
    let s10 = NetTcpTfoCookieSubsystem::new();
    let s11 = IoKitDmaSgMapperSubsystem::new();
    let s12 = TxmDomainGuardV40Subsystem::new();

    for pid in [0u32, 42, 9999] {
        assert_zero_locks("MachKqueuePortFilt", || s1.on_process_exit(pid));
        assert_zero_locks("NetTcpBbrV3", || s2.on_process_exit(pid));
        assert_zero_locks("IoKitWorkLoopGate", || s3.on_process_exit(pid));
        assert_zero_locks("VmMapSealV38", || s4.on_process_exit(pid));
        assert_zero_locks("MachKmsgSigGuard", || s5.on_process_exit(pid));
        assert_zero_locks("NetTcpAoPaws", || s6.on_process_exit(pid));
        assert_zero_locks("IoKitConnectMemMap", || s7.on_process_exit(pid));
        assert_zero_locks("KtrrLockdownV39", || s8.on_process_exit(pid));
        assert_zero_locks("MachPortBackpressure", || s9.on_process_exit(pid));
        assert_zero_locks("NetTcpTfoCookie", || s10.on_process_exit(pid));
        assert_zero_locks("IoKitDmaSgMapper", || s11.on_process_exit(pid));
        assert_zero_locks("TxmDomainGuardV40", || s12.on_process_exit(pid));
    }
}

#[test]
fn test_w10_t9_populate_read_only_bypass_and_return_to_zero_lock() {
    let owner = 41001u32;
    let other = 41999u32;

    // 1. MachKqueuePortFilt
    {
        let sub = MachKqueuePortFiltSubsystem::new();
        let mut buf = MachKnoteAttachWire::new_attach(1, 10, 0, 31, 0).encode();
        sub.ioctl(owner, 501, MKNOTE_IOC_ATTACH_DETACH, &mut buf).unwrap();
        assert_eq!(sub.active_knotes_count(), 1);
        assert_read_only_locks("MachKqueuePortFilt", || sub.on_process_exit(other));
        assert_eq!(sub.active_knotes_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_knotes_count(), 0);
        assert_zero_locks("MachKqueuePortFilt after drain", || sub.on_process_exit(other));
    }

    // 2. NetTcpBbrV3
    {
        let sub = NetTcpBbrV3Subsystem::new();
        sub.ingest_sample(owner, 1, 10_000, 0, 0, 0, 50_000_000).unwrap();
        assert_eq!(sub.active_flows_count(), 1);
        assert_read_only_locks("NetTcpBbrV3", || sub.on_process_exit(other));
        assert_eq!(sub.active_flows_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_flows_count(), 0);
        assert_zero_locks("NetTcpBbrV3 after drain", || sub.on_process_exit(other));
    }

    // 3. IoKitWorkLoopGate
    {
        let sub = IoKitWorkLoopGateSubsystem::new();
        let mut w = IoWorkLoopGateConfigWire::new_create(0).encode();
        sub.ioctl(owner, 501, IOCGATE_IOC_CONFIG_GATE, &mut w).unwrap();
        assert_eq!(sub.active_gates_count(), 1);
        assert_read_only_locks("IoKitWorkLoopGate", || sub.on_process_exit(other));
        assert_eq!(sub.active_gates_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_gates_count(), 0);
        assert_zero_locks("IoKitWorkLoopGate after drain", || sub.on_process_exit(other));
    }

    // 4. VmMapSealV38
    {
        let sub = VmMapSealV38Subsystem::new();
        sub.seal_region_raw(owner, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, 0x0001_0000_0000, 0x2000).unwrap();
        assert_eq!(sub.sealed_regions_count(), 1);
        assert_read_only_locks("VmMapSealV38", || sub.on_process_exit(other));
        assert_eq!(sub.sealed_regions_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.sealed_regions_count(), 0);
        assert_zero_locks("VmMapSealV38 after drain", || sub.on_process_exit(other));
    }

    // 5. MachKmsgSigGuard
    {
        let sub = MachKmsgSigGuardSubsystem::new();
        let mut buf = MachKmsgEnqueueSignWire::new_enqueue(0x5001, 100, 64, 1, 31, 0, 1).encode();
        sub.ioctl(owner, 501, MKMSG_IOC_ENQUEUE_SIGN, &mut buf).unwrap();
        assert_eq!(sub.queued_kmsgs_count(), 1);
        assert_read_only_locks("MachKmsgSigGuard", || sub.on_process_exit(other));
        assert_eq!(sub.queued_kmsgs_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.queued_kmsgs_count(), 0);
        assert_zero_locks("MachKmsgSigGuard after drain", || sub.on_process_exit(other));
    }

    // 6. NetTcpAoPaws
    {
        let sub = NetTcpAoPawsSubsystem::new();
        sub.install_mkt(owner, 501, 1, 1, 1, 0, 0, 0x11, 0x22).unwrap();
        assert_eq!(sub.active_conns_count(), 1);
        assert_read_only_locks("NetTcpAoPaws", || sub.on_process_exit(other));
        assert_eq!(sub.active_conns_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_conns_count(), 0);
        assert_zero_locks("NetTcpAoPaws after drain", || sub.on_process_exit(other));
    }

    // 7. IoKitConnectMemMap
    {
        let sub = IoKitConnectMemMapSubsystem::new();
        let mut w = IoConnectMapMemoryWire::new_create_backing(0, 4096).encode();
        sub.ioctl(owner, 501, IOMMAP_IOC_MAP_UNMAP, &mut w).unwrap();
        assert_eq!(sub.active_backings_count(), 1);
        assert_read_only_locks("IoKitConnectMemMap", || sub.on_process_exit(other));
        assert_eq!(sub.active_backings_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_backings_count(), 0);
        assert_zero_locks("IoKitConnectMemMap after drain", || sub.on_process_exit(other));
    }

    // 8. KtrrLockdownV39 (anchor + freeze path)
    {
        let sub = KtrrLockdownV39Subsystem::new();
        sub.register_anchor_raw(owner, 0, KTRR_CLASS_SYSCALL_TABLE, 0xFFFF_8000_0000_0000, 0x1000, 0xA5A5_1234_5678_9ABC).unwrap();
        sub.freeze_lockdown_raw(owner, 0).unwrap();
        assert_eq!(sub.locked_anchors_count(), 1);
        assert!(sub.is_pid_lockdown_frozen(owner));
        assert_read_only_locks("KtrrLockdownV39", || sub.on_process_exit(other));
        assert_eq!(sub.locked_anchors_count(), 1);
        assert!(sub.is_pid_lockdown_frozen(owner));
        sub.on_process_exit(owner);
        assert_eq!(sub.locked_anchors_count(), 0);
        assert!(!sub.is_pid_lockdown_frozen(owner));
        assert_zero_locks("KtrrLockdownV39 after drain", || sub.on_process_exit(other));
    }

    // 9. MachPortBackpressure
    {
        let sub = MachPortBackpressureSubsystem::new();
        let mut buf = MachPortQlimConfigWire::new_create_port(1, 2, 1, 0).encode();
        sub.ioctl(owner, 501, MQLIM_IOC_CONFIG_PORT, &mut buf).unwrap();
        assert_eq!(sub.active_ports_count(), 1);
        assert_read_only_locks("MachPortBackpressure", || sub.on_process_exit(other));
        assert_eq!(sub.active_ports_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_ports_count(), 0);
        assert_zero_locks("MachPortBackpressure after drain", || sub.on_process_exit(other));
    }

    // 10. NetTcpTfoCookie
    {
        let sub = NetTcpTfoCookieSubsystem::new();
        sub.issue_cookie(owner, 501, 1, 443, 0xABCD, 0x1234).unwrap();
        assert_eq!(sub.active_listeners_count(), 1);
        assert_read_only_locks("NetTcpTfoCookie", || sub.on_process_exit(other));
        assert_eq!(sub.active_listeners_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_listeners_count(), 0);
        assert_zero_locks("NetTcpTfoCookie after drain", || sub.on_process_exit(other));
    }

    // 11. IoKitDmaSgMapper
    {
        let sub = IoKitDmaSgMapperSubsystem::new();
        let mut cw = IoDmaCommandSpecWire::new_create_spec(1, 64, 8, 0, 4096, 4096, 0).encode();
        sub.ioctl(owner, 501, IODMASG_IOC_PREPARE_SPEC, &mut cw).unwrap();
        assert_eq!(sub.active_specs_count(), 1);
        assert_read_only_locks("IoKitDmaSgMapper", || sub.on_process_exit(other));
        assert_eq!(sub.active_specs_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_specs_count(), 0);
        assert_zero_locks("IoKitDmaSgMapper after drain", || sub.on_process_exit(other));
    }

    // 12. TxmDomainGuardV40
    {
        let sub = TxmDomainGuardV40Subsystem::new();
        sub.bind_retype_raw(owner, 501, TXM_OP_BIND_FRAME, 100, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, 0x4000_0000, 0).unwrap();
        assert_eq!(sub.active_frames_count(), 1);
        assert_read_only_locks("TxmDomainGuardV40", || sub.on_process_exit(other));
        assert_eq!(sub.active_frames_count(), 1);
        sub.on_process_exit(owner);
        assert_eq!(sub.active_frames_count(), 0);
        assert_zero_locks("TxmDomainGuardV40 after drain", || sub.on_process_exit(other));
    }
}

#[test]
fn test_w10_t9_8_thread_barrier_concurrent_exit_stress() {
    let bbr = Arc::new(NetTcpBbrV3Subsystem::new());
    let gate = Arc::new(IoKitWorkLoopGateSubsystem::new());
    let seal = Arc::new(VmMapSealV38Subsystem::new());
    let ktrr = Arc::new(KtrrLockdownV39Subsystem::new());
    let txm = Arc::new(TxmDomainGuardV40Subsystem::new());
    let tfo = Arc::new(NetTcpTfoCookieSubsystem::new());

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0..8u32 {
        let pid = 50_000 + tid;
        let b = Arc::clone(&barrier);
        let bbr = Arc::clone(&bbr);
        let gate = Arc::clone(&gate);
        let seal = Arc::clone(&seal);
        let ktrr = Arc::clone(&ktrr);
        let txm = Arc::clone(&txm);
        let tfo = Arc::clone(&tfo);
        handles.push(thread::spawn(move || {
            b.wait();
            for round in 0..3u32 {
                let fid = tid * 10 + round + 1;
                bbr.ingest_sample(pid, fid, 10_000, 0, 0, 0, 50_000_000).unwrap();

                let mut w = IoWorkLoopGateConfigWire::new_create(0).encode();
                gate.ioctl(pid, 501, IOCGATE_IOC_CONFIG_GATE, &mut w).unwrap();

                let base = 0x0002_0000_0000u64 + ((fid as u64) * 0x4000);
                seal.seal_region_raw(pid, VMSEAL_FLAG_PERMANENT_MAPPING, VMSEAL_PROT_READ, base, 0x1000).unwrap();

                let ktrr_base = 0xFFFF_8000_0000_0000u64 + ((fid as u64) * 0x4000);
                ktrr.register_anchor_raw(pid, 0, KTRR_CLASS_SYSCALL_TABLE, ktrr_base, 0x1000, 0xA5A5_1234_5678_9ABC ^ (fid as u64)).unwrap();
                ktrr.freeze_lockdown_raw(pid, 0).unwrap();

                let pa = 0x4000_0000u64 + ((fid as u64) * 0x2000);
                txm.bind_retype_raw(pid, 501, TXM_OP_BIND_FRAME, fid, SPTM_FRAME_USER_EXEC_CODE, 0, 0, 0, pa, 0).unwrap();

                tfo.issue_cookie(pid, 501, fid, 443, fid as u64, round as u64).unwrap();

                bbr.on_process_exit(pid + 1000);
                gate.on_process_exit(pid + 1000);
                seal.on_process_exit(pid + 1000);
                ktrr.on_process_exit(pid + 1000);
                txm.on_process_exit(pid + 1000);
                tfo.on_process_exit(pid + 1000);

                bbr.on_process_exit(pid);
                gate.on_process_exit(pid);
                seal.on_process_exit(pid);
                ktrr.on_process_exit(pid);
                txm.on_process_exit(pid);
                tfo.on_process_exit(pid);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    assert_eq!(bbr.active_flows_count(), 0);
    assert_eq!(gate.active_gates_count(), 0);
    assert_eq!(seal.sealed_regions_count(), 0);
    assert_eq!(ktrr.locked_anchors_count(), 0);
    assert!(!ktrr.is_lockdown_frozen());
    assert_eq!(txm.active_frames_count(), 0);
    assert_eq!(tfo.active_listeners_count(), 0);

    assert_zero_locks("bbr drained", || bbr.on_process_exit(99));
    assert_zero_locks("gate drained", || gate.on_process_exit(99));
    assert_zero_locks("seal drained", || seal.on_process_exit(99));
    assert_zero_locks("ktrr drained", || ktrr.on_process_exit(99));
    assert_zero_locks("txm drained", || txm.on_process_exit(99));
    assert_zero_locks("tfo drained", || tfo.on_process_exit(99));
}
