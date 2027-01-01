#![forbid(unsafe_code)]

//! Wave 7 Track 1 Integration Tests — Lock-Free + Non-Blocking `pump_hw_network_io()` /
//! `poll_hw_hid_input()` and Read-Mostly `IrqRwLock` Singletons (`fd_hooks_p63`, `AMFI`, `Sandbox`).

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use rxnu_bsd::amfi::{is_cdhash_in_trust_cache, record_trusted_cdhash};
use rxnu_bsd::codesign::CS_CDHASH_LEN;
use rxnu_bsd::sandbox::{
    clear_sandbox_pid_entry, register_sandbox_pid_signing_id, sandbox_telemetry_summary,
};
use rxnu_bsd::vfs::{
    execute_hw_ping, maybe_reseed_from_hw_rng, poll_hw_hid_input, pump_hw_network_io,
    query_hw_gpu_summary, query_hw_hid_summary, query_hw_ifconfig, query_hw_rng_summary,
    query_hw_vblk_summary, query_hw_vnet_summary, register_hw_hid_and_display_hooks,
    register_hw_net_pump_hook, register_hw_network_hooks, register_hw_rng_hooks,
    register_hw_vblk_summary_hook, register_hw_vnet_hooks, trigger_hw_vnet_probe, RamFs,
};

static NET_PUMP_CALLS: AtomicUsize = AtomicUsize::new(0);
static NET_PUMP_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static NET_PUMP_MAX_CONCURRENT: AtomicUsize = AtomicUsize::new(0);
static NET_PUMP_HOLD: AtomicBool = AtomicBool::new(false);

static HID_POLL_CALLS: AtomicUsize = AtomicUsize::new(0);
static HID_POLL_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
static HID_POLL_MAX_CONCURRENT: AtomicUsize = AtomicUsize::new(0);
static HID_POLL_HOLD: AtomicBool = AtomicBool::new(false);

fn record_max(target: &AtomicUsize, value: usize) {
    let mut cur = target.load(Ordering::Relaxed);
    while value > cur {
        match target.compare_exchange_weak(cur, value, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(actual) => cur = actual,
        }
    }
}

fn test_net_pump_cb() {
    let cur = NET_PUMP_IN_FLIGHT.fetch_add(1, Ordering::AcqRel) + 1;
    record_max(&NET_PUMP_MAX_CONCURRENT, cur);
    NET_PUMP_CALLS.fetch_add(1, Ordering::Relaxed);
    while NET_PUMP_HOLD.load(Ordering::Acquire) {
        thread::yield_now();
    }
    NET_PUMP_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
}

fn test_hid_poll_cb() {
    let cur = HID_POLL_IN_FLIGHT.fetch_add(1, Ordering::AcqRel) + 1;
    record_max(&HID_POLL_MAX_CONCURRENT, cur);
    HID_POLL_CALLS.fetch_add(1, Ordering::Relaxed);
    while HID_POLL_HOLD.load(Ordering::Acquire) {
        thread::yield_now();
    }
    HID_POLL_IN_FLIGHT.fetch_sub(1, Ordering::AcqRel);
}

fn test_hid_summary_cb() -> String {
    String::from("devices=1 events=42 pointer=10,20")
}

fn test_gpu_summary_cb() -> String {
    String::from("scanouts=1 double_buffered=1")
}

#[test]
fn test_hw_hooks_unpopulated_fast_path_and_concurrent_coalescing() {
    // Ensure all hooks start unpopulated (lock-free AtomicBool fast-path).
    register_hw_network_hooks(None, None);
    register_hw_net_pump_hook(None);
    register_hw_hid_and_display_hooks(None, None, None);
    register_hw_rng_hooks(None, None);
    register_hw_vblk_summary_hook(None);
    register_hw_vnet_hooks(None, None);

    let vfs = RamFs::new(false);
    for _ in 0..64 {
        pump_hw_network_io();
        poll_hw_hid_input();
        maybe_reseed_from_hw_rng();
    }
    assert!(!trigger_hw_vnet_probe());
    assert!(query_hw_vblk_summary().contains("online=0"));
    assert!(query_hw_vnet_summary().contains("online=0"));
    assert!(query_hw_rng_summary().contains("online=0"));
    assert!(query_hw_gpu_summary().contains("scanouts=0"));
    assert!(query_hw_hid_summary(&vfs).contains("devices=0"));
    assert!(String::from_utf8_lossy(&query_hw_ifconfig()).contains("lo0:"));
    assert_eq!(execute_hw_ping([127, 0, 0, 1], 1), (1, 8));
    assert_eq!(execute_hw_ping([10, 0, 2, 2], 1), (1, 350));

    // Deterministic uncontended HID poll invocation (100% invoked when uncontended).
    HID_POLL_CALLS.store(0, Ordering::SeqCst);
    HID_POLL_IN_FLIGHT.store(0, Ordering::SeqCst);
    HID_POLL_MAX_CONCURRENT.store(0, Ordering::SeqCst);
    HID_POLL_HOLD.store(false, Ordering::SeqCst);
    register_hw_hid_and_display_hooks(
        Some(test_hid_poll_cb),
        Some(test_hid_summary_cb),
        Some(test_gpu_summary_cb),
    );
    for _ in 0..5 {
        poll_hw_hid_input();
    }
    assert_eq!(HID_POLL_CALLS.load(Ordering::SeqCst), 5);
    assert_eq!(query_hw_hid_summary(&vfs), "devices=1 events=42 pointer=10,20");
    assert_eq!(HID_POLL_CALLS.load(Ordering::SeqCst), 6);
    assert_eq!(query_hw_gpu_summary(), "scanouts=1 double_buffered=1");

    // Non-blocking coalescing under 8-thread contention on poll_hw_hid_input().
    HID_POLL_CALLS.store(0, Ordering::SeqCst);
    HID_POLL_IN_FLIGHT.store(0, Ordering::SeqCst);
    HID_POLL_MAX_CONCURRENT.store(0, Ordering::SeqCst);
    HID_POLL_HOLD.store(true, Ordering::SeqCst);

    let holder = thread::spawn(|| {
        poll_hw_hid_input();
    });
    // Wait until the holder enters test_hid_poll_cb.
    while HID_POLL_IN_FLIGHT.load(Ordering::Acquire) == 0 {
        thread::yield_now();
    }

    let barrier = Arc::new(Barrier::new(8));
    let mut workers = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&barrier);
        workers.push(thread::spawn(move || {
            b.wait();
            for _ in 0..200 {
                poll_hw_hid_input();
            }
        }));
    }
    for w in workers {
        w.join().expect("hid poll worker panicked");
    }
    // All 8 contending threads returned immediately without waiting on the holder!
    assert_eq!(HID_POLL_CALLS.load(Ordering::SeqCst), 1);
    assert_eq!(HID_POLL_MAX_CONCURRENT.load(Ordering::SeqCst), 1);
    HID_POLL_HOLD.store(false, Ordering::Release);
    holder.join().expect("hid poll holder panicked");

    // Deterministic net pump + 8-thread concurrent pump_hw_network_io() coalescing.
    NET_PUMP_CALLS.store(0, Ordering::SeqCst);
    NET_PUMP_IN_FLIGHT.store(0, Ordering::SeqCst);
    NET_PUMP_MAX_CONCURRENT.store(0, Ordering::SeqCst);
    NET_PUMP_HOLD.store(false, Ordering::SeqCst);
    register_hw_net_pump_hook(Some(test_net_pump_cb));

    // Sleep slightly past the 100us rate-limiter so the first net pump fires deterministically.
    thread::sleep(Duration::from_millis(2));
    pump_hw_network_io();
    assert!(NET_PUMP_CALLS.load(Ordering::SeqCst) >= 1);

    let net_barrier = Arc::new(Barrier::new(8));
    let mut net_workers = Vec::new();
    for _ in 0..8 {
        let b = Arc::clone(&net_barrier);
        net_workers.push(thread::spawn(move || {
            b.wait();
            for _ in 0..200 {
                pump_hw_network_io();
            }
        }));
    }
    for w in net_workers {
        w.join().expect("net pump worker panicked");
    }
    assert_eq!(NET_PUMP_MAX_CONCURRENT.load(Ordering::SeqCst), 1);
    assert_eq!(NET_PUMP_IN_FLIGHT.load(Ordering::SeqCst), 0);

    // Clean up global hooks.
    register_hw_net_pump_hook(None);
    register_hw_hid_and_display_hooks(None, None, None);
}

#[test]
fn test_amfi_and_sandbox_read_mostly_singletons_8_threads() {
    // Exercise uninitialized clear_sandbox_pid_entry fast-path safely.
    clear_sandbox_pid_entry(99_999);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::new();
    for tid in 0u8..8 {
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let mut hash = [0u8; CS_CDHASH_LEN];
            hash[0] = 0xA0 | tid;
            hash[19] = 0x55;
            for i in 0u8..64 {
                hash[1] = i;
                record_trusted_cdhash(hash);
                assert!(is_cdhash_in_trust_cache(&hash));

                let pid = 50_000 + (tid as u32) * 100 + (i as u32);
                register_sandbox_pid_signing_id(pid, "com.apple.rxnu.wave7.test");
                let summary = sandbox_telemetry_summary();
                assert!(summary.contains("profiles="));
                clear_sandbox_pid_entry(pid);
            }
        }));
    }
    for h in handles {
        h.join().expect("amfi/sandbox singleton worker panicked");
    }
}
