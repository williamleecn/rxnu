//! Wave 9 Track 3 — Integration tests for 16-shard 64B-aligned `IrqRwLock`
//! `RlimitLedgerSubsystem` and zero-lock `RLIMIT_NOFILE`/`RLIMIT_FSIZE` fast-paths.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::rlimit_ledger::RlimitLedgerSubsystem;
use rxnu_bsd::rlimit_ledger_consts::*;
use rxnu_bsd::signal::{sig_bit, SIGXFSZ};
use rxnu_bsd::vfs::RamFs;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn test_w9_t3_rlimit_shard_addrs_64b_aligned_and_distinct() {
    let ledger = RlimitLedgerSubsystem::new();
    let addrs = ledger.rlimit_shard_addrs();
    assert_eq!(addrs.len(), RLIMIT_LEDGER_SHARDS);
    assert_eq!(RLIMIT_LEDGER_SHARDS, 16);

    for (i, &addr) in addrs.iter().enumerate() {
        assert_ne!(addr, 0, "shard {i} address must be non-zero");
        assert_eq!(
            addr % 64,
            0,
            "shard {i} address {addr:#x} must be 64-byte cache-line aligned"
        );
        if i > 0 {
            let prev = addrs[i - 1];
            assert!(
                addr > prev && (addr - prev) >= 64,
                "shard {i} ({addr:#x}) must be at least 64 bytes past shard {} ({prev:#x})",
                i - 1
            );
        }
    }
}

#[test]
fn test_w9_t3_zero_lock_nofile_fast_path_and_fsize_sigxfsz_enforcement() {
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(910, 501, vfs.clone(), false);
    let ledger = &vfs.rlimit_ledger;

    // Default fast-path before any custom NOFILE limit is set.
    assert_eq!(ledger.effective_nofile_limit(0), 1024);
    assert_eq!(ledger.effective_nofile_limit(910), 1024);
    assert_eq!(ledger.effective_nofile_limit(9999), 1024);

    // Raising/keeping NOFILE >= 1024 does not break effective limit of 1024.
    ledger
        .set_rlimit_pair(910, 501, RLIMIT_NOFILE as u32, 1024, 2048)
        .unwrap();
    assert_eq!(ledger.effective_nofile_limit(910), 1024);

    // Lowering NOFILE < 1024 flips custom fast-path off and enforces exact limit.
    ledger
        .set_rlimit_pair(910, 501, RLIMIT_NOFILE as u32, 42, 1024)
        .unwrap();
    assert_eq!(ledger.effective_nofile_limit(910), 42);
    assert_eq!(ledger.effective_nofile_limit(911), 1024);

    // Test RLIMIT_FSIZE fast-path -> write within limit OK, exceeding posts SIGXFSZ + EFBIG.
    ledger.check_fsize_and_record_write(&vfs, 910, 100, 100).unwrap();
    ledger
        .set_rlimit_pair(910, 501, RLIMIT_FSIZE as u32, 128, RLIM_INFINITY)
        .unwrap();
    ledger.check_fsize_and_record_write(&vfs, 910, 128, 28).unwrap();
    assert_eq!(
        ledger.check_fsize_and_record_write(&vfs, 910, 129, 1),
        Err(Errno::Efbig)
    );
    assert_ne!(proc.signals.lock().pending_mask & sig_bit(SIGXFSZ), 0);

    // Verify logical read/write counters encoded into RUSAGE_INFO_V2.
    ledger.record_logical_read(910, 256);
    let (blob, rc) = ledger
        .encode_proc_pid_rusage(&vfs, 910, RUSAGE_INFO_V2, SIZEOF_RUSAGE_INFO_V2)
        .unwrap();
    assert_eq!(rc, 0);
    let reads_b = u64::from_le_bytes(blob[144..152].try_into().unwrap());
    let writes_b = u64::from_le_bytes(blob[152..160].try_into().unwrap());
    assert_eq!(reads_b, 256);
    assert_eq!(writes_b, 128);
}

#[test]
fn test_w9_t3_cross_shard_inherit_on_fork_and_cleanup_on_exit() {
    let ledger = RlimitLedgerSubsystem::new();

    ledger
        .set_rlimit_pair(100, 0, RLIMIT_NOFILE as u32, 64, 512)
        .unwrap();
    ledger
        .set_rlimit_pair(100, 0, RLIMIT_FSIZE as u32, 4096, 8192)
        .unwrap();
    ledger.record_logical_read(100, 512);

    // Inherit across many PIDs (covering both same-shard and cross-shard pairs).
    for child in 101..=164 {
        ledger.inherit_on_fork(100, child);
        assert_eq!(ledger.effective_nofile_limit(child), 64);
        let fsize = ledger.get_rlimit_pair(child, RLIMIT_FSIZE as u32).unwrap();
        assert_eq!((fsize.cur, fsize.max), (4096, 8192));
    }

    // Mutate one child, ensure parent and sibling are unaffected.
    ledger
        .set_rlimit_pair(115, 0, RLIMIT_NOFILE as u32, 16, 512)
        .unwrap();
    assert_eq!(ledger.effective_nofile_limit(100), 64);
    assert_eq!(ledger.effective_nofile_limit(115), 16);
    assert_eq!(ledger.effective_nofile_limit(116), 64);

    // Self-fork (guaranteed same shard) must not deadlock.
    ledger.inherit_on_fork(115, 115);
    assert_eq!(ledger.effective_nofile_limit(115), 16);

    // Cleanup resets to default.
    for child in 101..=164 {
        ledger.cleanup_on_exit(child);
        assert_eq!(ledger.effective_nofile_limit(child), 1024);
    }
    ledger.cleanup_on_exit(100);
    assert_eq!(ledger.effective_nofile_limit(100), 1024);
}

#[test]
fn test_w9_t3_8thread_concurrent_stress() {
    const THREADS: usize = 8;
    const ITERS: usize = 200;

    let vfs = RamFs::new(false);
    let mut procs = Vec::with_capacity(THREADS);
    for t in 0..THREADS {
        let pid = 2000 + t as u32;
        procs.push(BsdProcess::spawn_new(pid, 501, vfs.clone(), false));
    }

    // Configure each thread's primary PID with custom NOFILE and generous FSIZE.
    for t in 0..THREADS {
        let pid = 2000 + t as u32;
        vfs.rlimit_ledger
            .set_rlimit_pair(pid, 501, RLIMIT_NOFILE as u32, 32 + t as u64, 1024)
            .unwrap();
        vfs.rlimit_ledger
            .set_rlimit_pair(pid, 501, RLIMIT_FSIZE as u32, 1_000_000, RLIM_INFINITY)
            .unwrap();
    }

    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for t in 0..THREADS {
        let vfs_c = vfs.clone();
        let barrier_c = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let pid = 2000 + t as u32;
            let child_pid = 3000 + t as u32;
            let expected_nofile = 32 + t;
            barrier_c.wait();

            for i in 0..ITERS {
                assert_eq!(
                    vfs_c.rlimit_ledger.effective_nofile_limit(pid),
                    expected_nofile
                );
                vfs_c.rlimit_ledger.record_logical_read(pid, 64);
                vfs_c
                    .rlimit_ledger
                    .check_fsize_and_record_write(&vfs_c, pid, (i + 1) * 32, 32)
                    .unwrap();
                if i % 20 == 0 {
                    vfs_c.rlimit_ledger.inherit_on_fork(pid, child_pid);
                    assert_eq!(
                        vfs_c.rlimit_ledger.effective_nofile_limit(child_pid),
                        expected_nofile
                    );
                }
                if i % 25 == 0 {
                    let (blob, rc) = vfs_c
                        .rlimit_ledger
                        .encode_proc_pid_rusage(&vfs_c, pid, RUSAGE_INFO_V2, SIZEOF_RUSAGE_INFO_V2)
                        .unwrap();
                    assert_eq!(rc, 0);
                    assert_eq!(blob.len(), SIZEOF_RUSAGE_INFO_V2);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // Verify exact accumulated atomic read/write counts for every PID.
    for (t, _p) in procs.iter().enumerate() {
        let pid = 2000 + t as u32;
        let (blob, rc) = vfs
            .rlimit_ledger
            .encode_proc_pid_rusage(&vfs, pid, RUSAGE_INFO_V2, SIZEOF_RUSAGE_INFO_V2)
            .unwrap();
        assert_eq!(rc, 0);
        let reads_b = u64::from_le_bytes(blob[144..152].try_into().unwrap());
        let writes_b = u64::from_le_bytes(blob[152..160].try_into().unwrap());
        assert_eq!(reads_b, (ITERS as u64) * 64);
        assert_eq!(writes_b, (ITERS as u64) * 32);
    }
}
