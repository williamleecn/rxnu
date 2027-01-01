#![forbid(unsafe_code)]

//! Wave 12 Track 3 Integration Tests:
//! `VsockSubsystem`, `PvPanicSubsystem`, `IvshmemSubsystem`, & `SdhciMmcSubsystem`
//! `IrqRwLock` upgrades & zero-active lock-free fast-paths.

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::ivshmem::{has_hw_ivshmem_pci, IvshmemSubsystem};
use rxnu_bsd::pvpanic::{has_hw_pvpanic_pci, PvPanicSubsystem, PVPANIC_EVENT_CRASH_LOADED};
use rxnu_bsd::sdhci_mmc::{has_hw_sdhci_pci, SdhciMmcSubsystem};
use rxnu_bsd::vsock::{
    has_hw_vsock_pci, SockAddrVm, VsockSubsystem, SOCK_STREAM_VSOCK, VMADDR_CID_LOCAL,
};
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static TEST_SERIAL: Mutex<()> = Mutex::new(());

fn total_spin_rw_delta(before: &LockStatSnapshot, after: &LockStatSnapshot) -> (u64, u64, u64) {
    let spin = after.spin_fast.saturating_sub(before.spin_fast)
        + after.spin_contended.saturating_sub(before.spin_contended);
    let rw_read = after.rw_read_fast.saturating_sub(before.rw_read_fast)
        + after.rw_read_contended.saturating_sub(before.rw_read_contended);
    let rw_write = after.rw_write_fast.saturating_sub(before.rw_write_fast)
        + after.rw_write_contended.saturating_sub(before.rw_write_contended);
    (spin, rw_read, rw_write)
}

#[test]
fn vsock_zero_active_and_unhooked_fastpaths_take_zero_locks() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vsock = VsockSubsystem::new();
    assert!(!has_hw_vsock_pci());
    assert_eq!(vsock.active_sockets(), 0);
    assert_eq!(vsock.pending_tx_packets(), 0);

    let before = snapshot_lock_stats();
    assert!(!has_hw_vsock_pci());
    assert_eq!(vsock.guest_cid(), 3);
    assert_eq!(vsock.pump_hw_rx(), 0);
    assert_eq!(vsock.socket_type(1), Err(Errno::Enotsock));
    assert_eq!(vsock.socket_owner_pid(1), None);
    vsock.set_owner_pid(1, 42);
    assert_eq!(vsock.connected_peer_pid(1), Err(Errno::Enotsock));
    assert_eq!(vsock.getsockname(1), Err(Errno::Enotsock));
    assert_eq!(vsock.getpeername(1), Err(Errno::Enotsock));
    assert_eq!(vsock.poll_readiness(1), (0, false));
    assert_eq!(vsock.close_socket(1), Err(Errno::Ebadf));
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "vsock empty/unhooked fast-paths must take 0 spin locks");
    assert_eq!(rw_read, 0, "vsock empty/unhooked fast-paths must take 0 rw read locks");
    assert_eq!(rw_write, 0, "vsock empty/unhooked fast-paths must take 0 rw write locks");
}

#[test]
fn pvpanic_ivshmem_sdhci_zero_active_and_unhooked_fastpaths_take_zero_locks() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let pvpanic = PvPanicSubsystem::new();
    let ivshmem = IvshmemSubsystem::new();
    let sdhci = SdhciMmcSubsystem::new();

    let before = snapshot_lock_stats();
    // PvPanic
    assert!(!has_hw_pvpanic_pci());
    assert_eq!(pvpanic.ring_len(), 0);
    assert_eq!(pvpanic.events_mask(), 0);
    assert!(pvpanic.latest_crumb().is_none());
    assert!(pvpanic.crumbs_snapshot().is_empty());
    let (pv_rd, pv_wr) = pvpanic.poll_readiness();
    assert!(pv_rd > 0 && pv_wr);
    let _ = pvpanic.telemetry_snapshot();
    let _ = pvpanic.format_summary();

    // Ivshmem
    assert!(!has_hw_ivshmem_pci());
    assert!(!ivshmem.hw_attached());
    assert_eq!(ivshmem.doorbell_count(), 0);
    let _ = ivshmem.shm_size_bytes();
    let _ = ivshmem.info_wire();
    let (iv_rd, iv_wr) = ivshmem.poll_readiness();
    assert!(iv_rd > 0 && iv_wr);
    let _ = ivshmem.telemetry_snapshot();
    let _ = ivshmem.format_summary();

    // SdhciMmc
    assert!(!has_hw_sdhci_pci());
    assert!(!sdhci.hw_attached());
    assert!(sdhci.allocated_sectors() > 0);
    let _ = sdhci.total_sectors();
    let _ = sdhci.total_size_bytes();
    let _ = sdhci.card_info_wire();
    let (sd_rd, sd_wr) = sdhci.poll_readiness();
    assert!(sd_rd > 0 && sd_wr);
    let _ = sdhci.telemetry_snapshot();
    let _ = sdhci.format_summary();
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "pvpanic/ivshmem/sdhci fast-paths must take 0 spin locks");
    assert_eq!(rw_read, 0, "pvpanic/ivshmem/sdhci fast-paths must take 0 rw read locks");
    assert_eq!(rw_write, 0, "pvpanic/ivshmem/sdhci fast-paths must take 0 rw write locks");
}

#[test]
fn populated_read_queries_use_shared_rw_read_locks_only() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vsock = VsockSubsystem::new();
    let srv = vsock.alloc_socket(SOCK_STREAM_VSOCK).unwrap();
    let cli = vsock.alloc_socket(SOCK_STREAM_VSOCK).unwrap();
    vsock.set_owner_pid(srv, 100);
    vsock.set_owner_pid(cli, 200);
    let addr = SockAddrVm::new(VMADDR_CID_LOCAL, 5000).encode_darwin();
    vsock.bind(srv, &addr).unwrap();
    vsock.listen(srv, 4).unwrap();
    vsock.connect(cli, &addr).unwrap();
    let (acc, _) = vsock.accept(srv).unwrap();
    assert!(vsock.active_sockets() >= 3);

    let pvpanic = PvPanicSubsystem::new();
    assert_eq!(pvpanic.stage_crumb(200, [0xAB; 16], 1, b"diag-ok"), 1);
    assert_eq!(pvpanic.ring_len(), 1);

    let before = snapshot_lock_stats();
    assert_eq!(vsock.socket_type(cli).unwrap(), SOCK_STREAM_VSOCK);
    assert_eq!(vsock.socket_owner_pid(cli), Some(200));
    assert_eq!(vsock.connected_peer_pid(cli).unwrap(), 0);
    assert!(vsock.getsockname(cli).is_ok());
    assert!(vsock.getpeername(cli).is_ok());
    let (_, can_wr) = vsock.poll_readiness(cli);
    assert!(can_wr);
    let latest = pvpanic.latest_crumb().unwrap();
    assert_eq!(latest.message_lossy(), "diag-ok");
    assert_eq!(pvpanic.crumbs_snapshot().len(), 1);
    let after = snapshot_lock_stats();

    let (spin, rw_read, rw_write) = total_spin_rw_delta(&before, &after);
    assert_eq!(spin, 0, "populated read queries must take 0 spin locks");
    assert_eq!(rw_write, 0, "populated read queries must take 0 rw write locks");
    assert!(rw_read >= 8, "expected shared rw_read locks >= 8, got {rw_read}");

    vsock.close_socket(acc).unwrap();
    vsock.close_socket(cli).unwrap();
    vsock.close_socket(srv).unwrap();
    assert_eq!(vsock.active_sockets(), 0);
}

#[test]
fn concurrent_8_thread_stress_across_all_four_subsystems() {
    let _guard = TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vsock = Arc::new(VsockSubsystem::new());
    let pvpanic = Arc::new(PvPanicSubsystem::new());
    let ivshmem = Arc::new(IvshmemSubsystem::new());
    let sdhci = Arc::new(SdhciMmcSubsystem::new());

    pvpanic.attach_pci_presence(false, PVPANIC_EVENT_CRASH_LOADED, 21);
    ivshmem.attach_pci_presence(false, 7, 0, 22);
    sdhci.attach_pci_presence(false, 0x0302, 0xCAFE, 128, 23);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8usize {
        let v = Arc::clone(&vsock);
        let p = Arc::clone(&pvpanic);
        let i = Arc::clone(&ivshmem);
        let s = Arc::clone(&sdhci);
        let b = Arc::clone(&barrier);

        handles.push(thread::spawn(move || {
            b.wait();
            for iter in 0..64u32 {
                // Vsock lifecycle + read queries
                let sid = v.alloc_socket(SOCK_STREAM_VSOCK).unwrap();
                v.set_owner_pid(sid, (tid as u32) * 100 + iter);
                let _ = v.socket_type(sid);
                let _ = v.socket_owner_pid(sid);
                let _ = v.getsockname(sid);
                let _ = v.poll_readiness(sid);
                v.close_socket(sid).unwrap();

                // PvPanic ring & telemetry
                let _ = p.stage_crumb(tid as u32, [tid as u8; 16], iter, b"stress-crumb");
                let _ = p.latest_crumb();
                let _ = p.ring_len();
                let _ = p.format_summary();

                // Ivshmem doorbell + shm R/W
                let _ = i.ring_doorbell_raw(tid as u16, iter as u16);
                let off = tid * 32;
                let payload = [(tid as u8) ^ (iter as u8); 16];
                let _ = i.write_at(off, &payload).unwrap();
                let mut rx = [0u8; 16];
                let _ = i.read_at(off, &mut rx).unwrap();
                let _ = i.info_wire();

                // Sdhci sector R/W
                let lba = (tid as u32) % 64;
                let mut sec = [0u8; 512];
                sec[0] = tid as u8;
                sec[1] = iter as u8;
                s.write_sector_raw(lba, &sec).unwrap();
                let mut rsec = [0u8; 512];
                s.read_sector_raw(lba, &mut rsec).unwrap();
                let _ = s.card_info_wire();
            }
        }));
    }

    for h in handles {
        h.join().expect("stress thread panicked");
    }

    assert_eq!(vsock.active_sockets(), 0);
    assert_eq!(vsock.pending_tx_packets(), 0);
    assert_eq!(pvpanic.ring_len(), 16);
    assert_eq!(pvpanic.events_mask(), u32::from(PVPANIC_EVENT_CRASH_LOADED));
    assert_eq!(ivshmem.doorbell_count(), 8 * 64);
    assert_eq!(sdhci.allocated_sectors(), 128);
}
