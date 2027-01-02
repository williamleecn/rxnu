#![forbid(unsafe_code)]

//! Wave 39 Track 9 (Phase 277): Workspace-wide `drivers/*` (`src/` + `tests/`)
//! 100% zero-`IrqSpinLock` / zero-`IrqSpinGuard` source audit across all 43 driver
//! crates plus 8-thread concurrent shared-read NVMe multi-queue telemetry stress.

use drv_nvme::{acquire_io_queue_slot, AlignedQueueSlot, NvmeDriver};
use rxnu_hal::iommu::IntelVtdEngine;
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

static LOCK_STATS_SERIAL: Mutex<()> = Mutex::new(());

fn stat_delta(before: u64, after: u64) -> u64 {
    after.saturating_sub(before)
}

#[derive(Clone, Copy)]
struct QueueTelemetry {
    qid: u16,
    head: u16,
    tail: u16,
    ops: u64,
}

#[derive(Clone, Copy)]
struct HwStateSnapshot {
    link_up: bool,
    queue_depth: u16,
    temp_c: i32,
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Strips `//` line comments, `/* */` block comments, and `"..."` string literals
/// so the audit inspects executable Rust code tokens only.
fn strip_comments_and_strings(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'"' {
            out.push(' ');
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn scan_drivers_for_spinlock_code(subdir: &str) -> (usize, Vec<String>) {
    let drivers_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("drivers/ directory");
    let mut crates_scanned = 0usize;
    let mut hits = Vec::new();
    let mut dirs: Vec<_> = fs::read_dir(drivers_root)
        .expect("read drivers/")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();

    for krate in dirs {
        let target = krate.join(subdir);
        if !target.is_dir() {
            continue;
        }
        crates_scanned += 1;
        let mut files = Vec::new();
        collect_rs_files(&target, &mut files);
        for file in files {
            let content = fs::read_to_string(&file).expect("read rs file");
            let code = strip_comments_and_strings(&content);
            for (lineno, line) in code.lines().enumerate() {
                if line.contains("IrqSpinLock") || line.contains("IrqSpinGuard") {
                    hits.push(format!("{}:{}: {}", file.display(), lineno + 1, line.trim()));
                }
            }
        }
    }
    (crates_scanned, hits)
}

#[test]
fn w39_t9_audit_all_43_drivers_src_zero_irq_spinlock() {
    let (crates_scanned, hits) = scan_drivers_for_spinlock_code("src");
    assert!(
        crates_scanned >= 43,
        "expected >= 43 driver crates with src/, found {crates_scanned}"
    );
    assert!(
        hits.is_empty(),
        "found IrqSpinLock/IrqSpinGuard code in drivers/*/src/:\n{}",
        hits.join("\n")
    );
}

#[test]
fn w39_t9_audit_all_43_drivers_tests_zero_irq_spinlock() {
    let (test_crates, hits) = scan_drivers_for_spinlock_code("tests");
    assert!(test_crates > 0, "expected driver crates with tests/");
    assert!(
        hits.is_empty(),
        "found IrqSpinLock/IrqSpinGuard code in drivers/*/tests/:\n{}",
        hits.join("\n")
    );
}

#[test]
fn w39_t9_strip_helper_ignores_comments_and_strings_catches_code() {
    let sample = concat!(
        "// IrqSpinLock in line comment\n",
        "/* IrqSpinGuard in block comment */\n",
        "let msg = \"IrqSpinLock inside string\";\n",
        "let real = 42;\n",
    );
    let cleaned = strip_comments_and_strings(sample);
    assert!(!cleaned.contains("IrqSpinLock"));
    assert!(!cleaned.contains("IrqSpinGuard"));
    assert!(cleaned.contains("let real = 42;"));
}

#[test]
fn w39_t9_aligned_queue_slot_cache_line_alignment() {
    assert!(core::mem::align_of::<AlignedQueueSlot<QueueTelemetry>>() >= 64);
    assert_eq!(core::mem::align_of::<AlignedQueueSlot<QueueTelemetry>>() % 64, 0);
    assert!(core::mem::size_of::<AlignedQueueSlot<QueueTelemetry>>() >= 64);
}

#[test]
fn w39_t9_nvme_driver_unbound_fast_path_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(vtd) = IntelVtdEngine::init_passthrough() else {
        return;
    };
    let drv = NvmeDriver::new(Arc::new(vtd));
    let before = snapshot_lock_stats();
    for _ in 0..64 {
        assert!(drv.controller().is_none());
    }
    let after = snapshot_lock_stats();
    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert_eq!(stat_delta(before.rw_write_fast, after.rw_write_fast), 0);
}

#[test]
fn w39_t9_8thread_barrier_nvme_multiqueue_and_hwstate_zero_spinlock() {
    let _g = LOCK_STATS_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let queues: Arc<Vec<AlignedQueueSlot<QueueTelemetry>>> = Arc::new(
        (0..8u16)
            .map(|qid| {
                AlignedQueueSlot::new(QueueTelemetry {
                    qid: qid + 1,
                    head: 0,
                    tail: 0,
                    ops: 0,
                })
            })
            .collect(),
    );
    let hw_state = Arc::new(IrqRwLock::new(HwStateSnapshot {
        link_up: true,
        queue_depth: 64,
        temp_c: 41,
    }));
    let barrier = Arc::new(Barrier::new(8));

    let before = snapshot_lock_stats();
    let mut handles = Vec::new();
    for tid in 0..8usize {
        let q_c = Arc::clone(&queues);
        let hw_c = Arc::clone(&hw_state);
        let bar = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            bar.wait();
            for i in 0..64u64 {
                // Concurrent shared read on queue telemetry
                let snap = q_c[tid].read();
                assert_eq!(snap.qid, (tid + 1) as u16);
                let _ = (snap.head, snap.tail, snap.ops);
                drop(snap);

                // Concurrent shared read on hardware state IrqRwLock
                let hw = hw_c.read();
                assert!(hw.link_up);
                assert_eq!(hw.queue_depth, 64);
                let _ = hw.temp_c;
                drop(hw);

                // Periodic exclusive write on own queue slot via acquire_io_queue_slot
                if (i & 7) == 0 {
                    let (_idx, _spilled, mut wq) = acquire_io_queue_slot(&q_c, tid);
                    wq.tail = (wq.tail + 1) % 64;
                    wq.head = wq.tail;
                    wq.ops += 1;
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
    let after = snapshot_lock_stats();

    assert_eq!(stat_delta(before.spin_fast, after.spin_fast), 0);
    assert_eq!(stat_delta(before.spin_contended, after.spin_contended), 0);
    assert!(
        stat_delta(
            before.rw_read_fast + before.rw_read_contended,
            after.rw_read_fast + after.rw_read_contended
        ) >= 1024
    );
    let total_ops: u64 = queues.iter().map(|q| q.read().ops).sum();
    assert_eq!(total_ops, 64);
}
