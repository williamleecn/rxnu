//! Wave 13 Track 1 — Host Integration Tests for 16-Shard 64B `AMFI` TrustCache,
//! `Sandbox` PID Table, `UnifiedBufferCache`, `NVRAM` `IrqRwLock`, & `PipeBuffer`/`PtyPair`
//! Zero-Lock Poll Readiness.

#![forbid(unsafe_code)]

use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rio_kit::{IoRegistry, ServiceInstance};
use rxnu_bsd::amfi::{
    amfi_trust_shard_align_bytes, is_cdhash_in_trust_cache, record_trusted_cdhash,
    AMFI_TRUST_SHARDS,
};
use rxnu_bsd::codesign::CS_CDHASH_LEN;
use rxnu_bsd::ipc_tty::{poll_pty_evfilt_read, PipeBuffer, PtyPair};
use rxnu_bsd::nvram::{register_iodtnvram_service, IoDtNvramService};
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::sandbox::{
    apply_sandbox_state_to_process, clear_sandbox_pid_entry, compile_named_seatbelt_profile,
    register_sandbox_pid_signing_id, resolve_container_path_for_pid, sandbox_pid_shard_align_bytes,
    SANDBOX_PID_SHARDS,
};
use rxnu_bsd::ubc::{UnifiedBufferCache, UBC_SHARDS};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static LOCK_STATS_GUARD: Mutex<()> = Mutex::new(());

fn total_rw_reads(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast.saturating_add(s.rw_read_contended)
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

fn total_spin_acqs(s: &LockStatSnapshot) -> u64 {
    s.spin_fast.saturating_add(s.spin_contended)
}

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    total_spin_acqs(s)
        .saturating_add(total_rw_reads(s))
        .saturating_add(total_rw_writes(s))
        .saturating_add(s.seqlock_reads)
}

fn measure_delta<R>(f: impl FnOnce() -> R) -> (R, LockStatSnapshot, LockStatSnapshot) {
    let _g = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let before = snapshot_lock_stats();
    let res = f();
    let after = snapshot_lock_stats();
    (res, before, after)
}

#[test]
fn test_wave13_t1_shard_alignment_64b() {
    assert_eq!(AMFI_TRUST_SHARDS, 16);
    assert_eq!(SANDBOX_PID_SHARDS, 16);
    assert_eq!(UBC_SHARDS, 16);
    assert!(
        amfi_trust_shard_align_bytes() >= 64,
        "AMFI TrustCache shard must be 64B-aligned"
    );
    assert!(
        sandbox_pid_shard_align_bytes() >= 64,
        "Sandbox PID shard must be 64B-aligned"
    );
    assert!(
        UnifiedBufferCache::shard_align_bytes() >= 64,
        "UBC shard must be 64B-aligned"
    );
}

#[test]
fn test_wave13_t1_pipe_and_pty_zero_lock_poll_readiness() {
    let pipe = PipeBuffer::new();
    let (_, b0, a0) = measure_delta(|| {
        assert_eq!(pipe.readable_bytes(), 0);
        assert!(pipe.has_open_writers());
        assert!(pipe.has_open_readers());
    });
    assert_eq!(total_all_acqs(&a0).saturating_sub(total_all_acqs(&b0)), 0);

    assert_eq!(pipe.write(b"hello-wave13").unwrap(), 12);
    let (_, b1, a1) = measure_delta(|| {
        assert_eq!(pipe.readable_bytes(), 12);
        assert!(pipe.has_open_writers());
        assert!(pipe.has_open_readers());
    });
    assert_eq!(total_all_acqs(&a1).saturating_sub(total_all_acqs(&b1)), 0);

    let mut out = [0u8; 5];
    assert_eq!(pipe.read(&mut out).unwrap(), 5);
    assert_eq!(&out, b"hello");
    pipe.remove_writer();
    let (_, b2, a2) = measure_delta(|| {
        assert_eq!(pipe.readable_bytes(), 7);
        assert!(!pipe.has_open_writers());
        assert!(pipe.has_open_readers());
    });
    assert_eq!(total_all_acqs(&a2).saturating_sub(total_all_acqs(&b2)), 0);
    pipe.remove_reader();
    let (_, b3, a3) = measure_delta(|| {
        assert!(!pipe.has_open_readers());
    });
    assert_eq!(total_all_acqs(&a3).saturating_sub(total_all_acqs(&b3)), 0);

    // PtyPair zero-lock poll readiness
    let pty = PtyPair::new_with_index(7);
    let (_, pb0, pa0) = measure_delta(|| {
        assert!(pty.is_unused());
        assert!(!pty.is_slave_closed_eof());
        assert!(!pty.is_master_closed_eof());
        assert_eq!(pty.readable_master_bytes(), 0);
        assert_eq!(pty.readable_slave_bytes(), 0);
        assert_eq!(pty.raw_slave_unread_bytes(), 0);
    });
    assert_eq!(total_all_acqs(&pa0).saturating_sub(total_all_acqs(&pb0)), 0);

    pty.add_master();
    pty.add_slave();
    pty.write_master(b"abc\n").unwrap();
    pty.write_slave(b"xyz").unwrap();

    let m_tag = format!("__pty_m:{}", pty.pty_handle_id());
    let s_tag = format!("__pty_s:{}", pty.pty_handle_id());
    let (_, pb1, pa1) = measure_delta(|| {
        assert!(!pty.is_unused());
        assert_eq!(pty.readable_slave_bytes(), 4);
        assert_eq!(pty.raw_slave_unread_bytes(), 4);
        assert!(pty.readable_master_bytes() >= 3);
        let (mr, meof) = poll_pty_evfilt_read(&m_tag).unwrap();
        assert!(mr >= 3 && !meof);
        let (sr, seof) = poll_pty_evfilt_read(&s_tag).unwrap();
        assert_eq!(sr, 4);
        assert!(!seof);
    });
    // poll_pty_evfilt_read uses only shared registry rw_read_fast (0 spin locks on PtyPair::inner).
    assert_eq!(total_spin_acqs(&pa1).saturating_sub(total_spin_acqs(&pb1)), 0);
    assert_eq!(total_rw_writes(&pa1).saturating_sub(total_rw_writes(&pb1)), 0);

    pty.remove_slave();
    let (_, pb2, pa2) = measure_delta(|| {
        assert!(pty.is_slave_closed_eof());
        assert!(!pty.is_master_closed_eof());
    });
    assert_eq!(total_all_acqs(&pa2).saturating_sub(total_all_acqs(&pb2)), 0);

    pty.remove_master();
    let (_, pb3, pa3) = measure_delta(|| {
        assert!(pty.is_unused());
        assert!(pty.is_master_closed_eof());
    });
    assert_eq!(total_all_acqs(&pa3).saturating_sub(total_all_acqs(&pb3)), 0);
}

#[test]
fn test_wave13_t1_ubc_zero_lock_empty_invalidate_and_read_hit() {
    let ubc = UnifiedBufferCache::new();
    let (_, b0, a0) = measure_delta(|| {
        ubc.invalidate_file("/does/not/exist");
    });
    assert_eq!(total_all_acqs(&a0).saturating_sub(total_all_acqs(&b0)), 0);

    let data = vec![0xA5u8; 8192];
    let mut dst = vec![0u8; 1024];
    assert_eq!(ubc.cached_read("/tmp/w13_test", &data, 0, &mut dst), 1024);
    assert_eq!(ubc.active_pages(), 1);
    assert_eq!(dst[0], 0xA5);

    // Hit path must use shared shard .read() with 0 spin locks and 0 write locks!
    let (got, b1, a1) = measure_delta(|| ubc.cached_read("/tmp/w13_test", &data, 128, &mut dst));
    assert_eq!(got, 1024);
    assert_eq!(total_spin_acqs(&a1).saturating_sub(total_spin_acqs(&b1)), 0);
    assert_eq!(total_rw_writes(&a1).saturating_sub(total_rw_writes(&b1)), 0);
    assert!(total_rw_reads(&a1).saturating_sub(total_rw_reads(&b1)) >= 1);

    ubc.invalidate_file("/tmp/w13_test");
    assert_eq!(ubc.active_pages(), 0);
    let (_, b2, a2) = measure_delta(|| {
        ubc.invalidate_file("/tmp/w13_test");
    });
    assert_eq!(total_all_acqs(&a2).saturating_sub(total_all_acqs(&b2)), 0);
}

#[test]
fn test_wave13_t1_amfi_sandbox_ubc_pipe_pty_concurrent_stress() {
    let vfs = RamFs::new(true);
    let probe_proc = BsdProcess::spawn_new(99001, 0, Arc::clone(&vfs), false);

    // 0-lock empty fast-paths before inserting anything into AMFI / Sandbox globals.
    // Warm the NVRAM boot-args lookup once so lazy init doesn't trigger a write lock.
    let _ = is_cdhash_in_trust_cache(&[0x77u8; CS_CDHASH_LEN]);
    let probe_hash = [0x77u8; CS_CDHASH_LEN];
    let (amfi_hit, ab0, aa0) = measure_delta(|| is_cdhash_in_trust_cache(&probe_hash));
    assert!(!amfi_hit);
    // TrustCache itself does 0 lock acqs when empty, and get_kernel_nvram_string("boot-args")
    // uses shared GLOBAL_NVRAM_STATE.read() (0 spin locks and 0 write locks!).
    assert_eq!(total_spin_acqs(&aa0).saturating_sub(total_spin_acqs(&ab0)), 0);
    assert_eq!(total_rw_writes(&aa0).saturating_sub(total_rw_writes(&ab0)), 0);
    assert_eq!(total_rw_reads(&aa0).saturating_sub(total_rw_reads(&ab0)), 1);

    let (_, sb0, sa0) = measure_delta(|| clear_sandbox_pid_entry(99001));
    assert_eq!(total_all_acqs(&sa0).saturating_sub(total_all_acqs(&sb0)), 0);

    let (cp, rb0, ra0) = measure_delta(|| resolve_container_path_for_pid(&probe_proc, 99002));
    assert!(cp.is_none());
    assert_eq!(total_all_acqs(&ra0).saturating_sub(total_all_acqs(&rb0)), 0);

    // 8-thread Barrier concurrent stress across AMFI, Sandbox, UBC, PipeBuffer, & PtyPair.
    let _stress_guard = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let ubc = Arc::new(UnifiedBufferCache::new());
    let pipe = PipeBuffer::new();
    let pty = PtyPair::new_with_index(12);
    pty.add_master();
    pty.add_slave();
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0u32..8 {
        let vfs_t = Arc::clone(&vfs);
        let ubc_t = Arc::clone(&ubc);
        let pipe_t = Arc::clone(&pipe);
        let pty_t = Arc::clone(&pty);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let backing = vec![(tid as u8).wrapping_add(1); 4096];
            let mut buf = [0u8; 64];
            bar.wait();
            for i in 0u32..40 {
                let mut h = [0u8; CS_CDHASH_LEN];
                h[0] = tid as u8;
                h[1] = i as u8;
                h[2] = 0x5A;
                record_trusted_cdhash(h);
                assert!(is_cdhash_in_trust_cache(&h));

                let pid = 12_000 + tid * 100 + i;
                let p = BsdProcess::spawn_new(pid, 0, Arc::clone(&vfs_t), false);
                if let Some(st) = compile_named_seatbelt_profile("no-network") {
                    apply_sandbox_state_to_process(&p, st);
                }
                register_sandbox_pid_signing_id(pid, "com.rxnu.wave13.stress");
                let _ = resolve_container_path_for_pid(&p, pid);
                clear_sandbox_pid_entry(pid);

                let path = format!("/tmp/w13_t{tid}_p{i}");
                let _ = ubc_t.cached_read(&path, &backing, 0, &mut buf);
                assert_eq!(buf[0], (tid as u8).wrapping_add(1));
                ubc_t.invalidate_file(&path);

                let _ = pipe_t.write(&[tid as u8, i as u8]);
                let _ = pipe_t.readable_bytes();
                let _ = pipe_t.read(&mut buf[..2]);

                let _ = pty_t.write_master(b"ok\n");
                let _ = pty_t.readable_slave_bytes();
                let _ = pty_t.readable_master_bytes();
                let _ = pty_t.read_slave(&mut buf[..3]);
            }
        }));
    }
    for h in handles {
        h.join().expect("stress thread panicked");
    }
    assert_eq!(ubc.active_pages(), 0);
    pty.remove_slave();
    pty.remove_master();
    assert!(pty.is_unused());
}

#[test]
fn test_wave13_t1_nvram_irq_rwlock_concurrent_reads() {
    let _g = LOCK_STATS_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let reg = IoRegistry::new();
    let _node = register_iodtnvram_service(&reg, None);
    let svc = IoDtNvramService::new(None);
    assert_eq!(svc.class_name(), "IODTNVRAM");
    assert!(svc.get_single_property("boot-args").is_some());
    assert!(svc.override_serialized_properties().is_some());

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let svc_t = Arc::clone(&svc);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for _ in 0..50 {
                assert!(svc_t.get_single_property("auto-boot?").is_some());
                assert!(svc_t.override_serialized_properties().is_some());
            }
        }));
    }
    for h in handles {
        h.join().expect("nvram reader thread panicked");
    }
}
