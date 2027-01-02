#![forbid(unsafe_code)]

//! Wave 11 Track 6 — External Integration Tests for `OsLogSubsystem`,
//! `AudioDspSubsystem`, `DisplayControlSubsystem`, `FsctlApfsVolEngine`,
//! and `proc_meta_sig.rs` `IrqRwLock` & Lock-Free Atomic Fast-Paths.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::audio_dsp::{register_hw_audio_hooks, AudioDspSubsystem};
use rxnu_bsd::vfs::display_ctl::{register_hw_display_edid_hooks, DisplayControlSubsystem};
use rxnu_bsd::vfs::fsctl_apfs_vol_p64::DEFAULT_APFS_NEAR_LOW_DISK_BYTES;
use rxnu_bsd::vfs::oslog::OsLogSubsystem;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::sync::{snapshot_lock_stats, LockStatSnapshot};

static LOCK_STAT_SERIAL: Mutex<()> = Mutex::new(());
static AUDIO_WRITE_HITS: AtomicU64 = AtomicU64::new(0);
static AUDIO_CFG_HITS: AtomicU64 = AtomicU64::new(0);
static AUDIO_POS_HITS: AtomicU64 = AtomicU64::new(0);
static AUDIO_SUM_HITS: AtomicU64 = AtomicU64::new(0);
static DISPLAY_EDID_HITS: AtomicU64 = AtomicU64::new(0);
static DISPLAY_MODES_HITS: AtomicU64 = AtomicU64::new(0);
static DISPLAY_SUM_HITS: AtomicU64 = AtomicU64::new(0);

fn total_spin(s: &LockStatSnapshot) -> u64 {
    s.spin_fast.saturating_add(s.spin_contended)
}

fn total_rw_reads(s: &LockStatSnapshot) -> u64 {
    s.rw_read_fast.saturating_add(s.rw_read_contended)
}

fn total_rw_writes(s: &LockStatSnapshot) -> u64 {
    s.rw_write_fast.saturating_add(s.rw_write_contended)
}

fn total_all_acqs(s: &LockStatSnapshot) -> u64 {
    total_spin(s)
        .saturating_add(total_rw_reads(s))
        .saturating_add(total_rw_writes(s))
        .saturating_add(s.seqlock_reads)
}

fn assert_zero_locks(label: &str, f: impl FnOnce()) {
    let before = snapshot_lock_stats();
    f();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_all_acqs(&after).saturating_sub(total_all_acqs(&before)),
        0,
        "{label}: expected 0 lock acquisitions"
    );
}

fn test_audio_write(buf: &[u8]) -> usize {
    AUDIO_WRITE_HITS.fetch_add(1, Ordering::Relaxed);
    buf.len()
}

fn test_audio_cfg(_rate: u32, _bits: u8, _ch: u8) -> bool {
    AUDIO_CFG_HITS.fetch_add(1, Ordering::Relaxed);
    true
}

fn test_audio_pos() -> (u64, u32) {
    AUDIO_POS_HITS.fetch_add(1, Ordering::Relaxed);
    (512, 512)
}

fn test_audio_summary() -> String {
    AUDIO_SUM_HITS.fetch_add(1, Ordering::Relaxed);
    String::from("online=1")
}

fn test_display_edid() -> Vec<u8> {
    DISPLAY_EDID_HITS.fetch_add(1, Ordering::Relaxed);
    vec![0u8; 128]
}

fn test_display_modes() -> Vec<(u32, u32)> {
    DISPLAY_MODES_HITS.fetch_add(1, Ordering::Relaxed);
    vec![(1280, 800), (1920, 1080)]
}

fn test_display_summary() -> String {
    DISPLAY_SUM_HITS.fetch_add(1, Ordering::Relaxed);
    String::from("edid_ok=1")
}

#[test]
fn test_wave11_t6_oslog_zero_lock_empty_and_shared_read() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap();
    let oslog = OsLogSubsystem::new();
    let mut dst = [0u8; 64];

    assert_zero_locks("oslog::is_empty", || assert!(oslog.is_empty()));
    assert_zero_locks("oslog::readable_bytes", || {
        assert_eq!(oslog.readable_bytes(), 0);
    });
    assert_zero_locks("oslog::entry_count", || assert_eq!(oslog.entry_count(), 0));
    assert_zero_locks("oslog::ring_len_bytes", || {
        assert_eq!(oslog.ring_len_bytes(), 0);
    });
    assert_zero_locks("oslog::snapshot_ring_text(empty)", || {
        assert!(oslog.snapshot_ring_text().is_empty());
    });
    assert_zero_locks("oslog::snapshot_msgbuf_bytes(empty)", || {
        assert!(oslog.snapshot_msgbuf_bytes().is_empty());
    });
    assert_zero_locks("oslog::snapshot_records(empty)", || {
        assert!(oslog.snapshot_records().is_empty());
    });
    assert_zero_locks("oslog::msgbuf_limit_i32", || {
        assert!(oslog.msgbuf_limit_i32() > 0);
    });
    assert_zero_locks("oslog::flushed_positions", || {
        assert_eq!(oslog.flushed_positions(), (0, 0));
    });
    assert_zero_locks("oslog::poll_stream_readable", || {
        assert_eq!(oslog.poll_stream_readable(true), 0);
        assert_eq!(oslog.poll_stream_readable(false), 0);
    });
    assert_zero_locks("oslog::read_stream(empty)", || {
        assert_eq!(oslog.read_stream(true, &mut dst), Err(Errno::Eagain));
    });

    oslog
        .append_log_data(42, "logd", 0, 0, b"wave11 test entry")
        .unwrap();
    assert!(!oslog.is_empty());
    assert_eq!(oslog.entry_count(), 1);
    assert!(oslog.ring_len_bytes() > 0);

    let before = snapshot_lock_stats();
    let ring = oslog.snapshot_ring_text();
    let msgbuf = oslog.snapshot_msgbuf_bytes();
    let recs = oslog.snapshot_records();
    let after = snapshot_lock_stats();

    assert!(!ring.is_empty());
    assert_eq!(ring, msgbuf);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].message, "wave11 test entry");
    assert_eq!(total_spin(&after).saturating_sub(total_spin(&before)), 0);
    assert_eq!(
        total_rw_writes(&after).saturating_sub(total_rw_writes(&before)),
        0
    );
    assert!(total_rw_reads(&after).saturating_sub(total_rw_reads(&before)) >= 3);
}

#[test]
fn test_wave11_t6_audio_and_display_zero_lock_and_shared_read() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap();
    register_hw_audio_hooks(None, None, None, None);
    register_hw_display_edid_hooks(None, None, None, None);

    let audio = AudioDspSubsystem::new();
    let display = DisplayControlSubsystem::new();
    let mut silence = [0xAAu8; 32];
    let mut edid_buf = [0u8; 128];

    assert_zero_locks("audio::getters+summary+write_pcm", || {
        assert_eq!(audio.sample_rate_hz(), 48_000);
        assert_eq!(audio.channels(), 2);
        assert_eq!(audio.write_pcm(b"pcmdata").unwrap(), 7);
        assert_eq!(audio.read_duplex_silence(&mut silence).unwrap(), 32);
        assert!(silence.iter().all(|&b| b == 0));
        assert!(audio.format_summary().contains("dsp_writes=1"));
    });

    assert_zero_locks("display::getters+edid+summary", || {
        assert_eq!(display.active_mode(), (1280, 800));
        assert_eq!(display.mode_switches(), 0);
        assert_eq!(display.snapshot_edid_bytes().len(), 128);
        assert_eq!(display.read_edid_at(0, &mut edid_buf).unwrap(), 128);
        assert!(display.format_summary().contains("edid_ok=1"));
    });

    register_hw_audio_hooks(
        Some(test_audio_write),
        Some(test_audio_cfg),
        Some(test_audio_pos),
        Some(test_audio_summary),
    );
    register_hw_display_edid_hooks(
        Some(test_display_edid),
        Some(test_display_modes),
        None,
        Some(test_display_summary),
    );

    let before = snapshot_lock_stats();
    assert_eq!(audio.write_pcm(b"1234").unwrap(), 4);
    assert_eq!(audio.format_summary(), "online=1 dsp_writes=2 dsp_bytes=11 dsp_ioctls=0");
    assert_eq!(display.snapshot_edid_bytes().len(), 128);
    assert_eq!(display.format_summary(), "edid_ok=1");
    let after = snapshot_lock_stats();

    assert_eq!(total_spin(&after).saturating_sub(total_spin(&before)), 0);
    assert_eq!(
        total_rw_writes(&after).saturating_sub(total_rw_writes(&before)),
        0
    );
    assert!(total_rw_reads(&after).saturating_sub(total_rw_reads(&before)) >= 4);

    register_hw_audio_hooks(None, None, None, None);
    register_hw_display_edid_hooks(None, None, None, None);
}

#[test]
fn test_wave11_t6_fsctl_apfs_vol_and_proc_meta_sig_fastpaths() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap();
    let vfs = RamFs::new(false);
    let proc = BsdProcess::spawn_new(5001, 501, Arc::clone(&vfs), false);

    assert_zero_locks("fsctl_apfs_vol::near_low_disk_default", || {
        assert_eq!(
            vfs.near_low_disk_watermark_for_path("/"),
            DEFAULT_APFS_NEAR_LOW_DISK_BYTES
        );
    });

    assert_zero_locks("query_proc_info callnum=4(empty)", || {
        let (buf, ret) = vfs.query_proc_info(4, 5001, 0, 64).unwrap();
        assert!(buf.is_empty());
        assert_eq!(ret, 0);
    });
    assert_zero_locks("query_proc_info callnum=8,11,12,13,14", || {
        assert_eq!(vfs.query_proc_info(8, 5001, 0, 16).unwrap().1, 0);
        assert_eq!(vfs.query_proc_info(11, 5001, 0, 16).unwrap().1, 0);
        assert_eq!(vfs.query_proc_info(12, 5001, 0, 16).unwrap().1, 1);
        assert_eq!(vfs.query_proc_info(13, 5001, 0, 16).unwrap().1, 0);
        assert_eq!(vfs.query_proc_info(14, 5001, 0, 16).unwrap().1, 0);
    });
    assert_zero_locks("query_proc_info callnum=10", || {
        let (buf, ret) = vfs.query_proc_info(10, 5001, 3, 24).unwrap();
        assert_eq!(ret, 24);
        assert_eq!(i32::from_le_bytes(buf[16..20].try_into().unwrap()), 5001);
    });
    let direct_before = snapshot_lock_stats();
    let direct_ret = vfs
        .rlimit_ledger
        .encode_proc_pid_rusage(&vfs, 5001, 0, 256)
        .unwrap()
        .1;
    let direct_after = snapshot_lock_stats();
    let direct_acqs = total_all_acqs(&direct_after).saturating_sub(total_all_acqs(&direct_before));

    let via_before = snapshot_lock_stats();
    let (_buf, via_ret) = vfs.query_proc_info(9, 5001, 0, 256).unwrap();
    let via_after = snapshot_lock_stats();
    let via_acqs = total_all_acqs(&via_after).saturating_sub(total_all_acqs(&via_before));
    assert_eq!(via_ret, direct_ret);
    assert_eq!(
        via_acqs, direct_acqs,
        "query_proc_info callnum=9 should add 0 proc_signals locks over direct rlimit_ledger call"
    );

    // signal_pid without kqueue watchers: proc_signals.read() + meta.comm.read() + mach_exc read (3 rw_reads), 0 proc_kqueues locks.
    let before = snapshot_lock_stats();
    vfs.signal_pid(proc.pid, rxnu_bsd::signal::SIGUSR1).unwrap();
    let after = snapshot_lock_stats();
    assert_eq!(
        total_rw_reads(&after).saturating_sub(total_rw_reads(&before)),
        3,
        "signal_pid without watchers should take only proc_signals.read() + meta.comm.read() + mach_exc read (0 proc_kqueues)"
    );
    assert_eq!(
        total_spin(&after).saturating_sub(total_spin(&before)),
        0,
        "signal_pid must take 0 IrqSpinLocks after SignalTable ProcRwField upgrade"
    );
    assert_eq!(
        total_rw_writes(&after).saturating_sub(total_rw_writes(&before)),
        1,
        "signal_pid mutates SignalTable::post_signal via 1 ProcRwField write lock (0 proc_kqueues locks)"
    );

    // get_registered_task & get_registered_ppid use shared read().
    let before_reg = snapshot_lock_stats();
    assert!(vfs.get_registered_task(proc.pid).is_some());
    assert_eq!(vfs.get_registered_ppid(proc.pid), 1);
    let after_reg = snapshot_lock_stats();
    assert_eq!(
        total_spin(&after_reg).saturating_sub(total_spin(&before_reg)),
        0
    );
    assert!(total_rw_reads(&after_reg).saturating_sub(total_rw_reads(&before_reg)) >= 2);
}

#[test]
fn test_wave11_t6_8_thread_barrier_stress() {
    let _guard = LOCK_STAT_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let vfs = RamFs::new(false);
    let procs: Vec<Arc<BsdProcess>> = (0..8u32)
        .map(|i| BsdProcess::spawn_new(6000 + i, 501, Arc::clone(&vfs), false))
        .collect();
    let barrier = Arc::new(Barrier::new(8));

    let mut handles = Vec::new();
    for (idx, p) in procs.into_iter().enumerate() {
        let vfs = Arc::clone(&vfs);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();
            for iter in 0..50usize {
                if iter % 5 == 0 {
                    let _ = vfs.oslog.append_log_data(
                        p.pid,
                        "worker",
                        0,
                        0,
                        b"stress log line",
                    );
                }
                let _ = vfs.oslog.is_empty();
                let _ = vfs.oslog.poll_stream_readable(true);
                let _ = vfs.oslog.snapshot_ring_text();
                let _ = vfs.audio_dsp.write_pcm(b"ab");
                let _ = vfs.audio_dsp.format_summary();
                let _ = vfs.display_ctl.snapshot_edid_bytes();
                let _ = vfs.display_ctl.format_summary();
                let _ = vfs.near_low_disk_watermark_for_path("/");
                let _ = vfs.get_registered_ppid(p.pid);
                let _ = vfs.query_proc_info(4, p.pid as i32, 0, 64);
                let _ = vfs.query_proc_info(10, p.pid as i32, 3, 24);
                let _ = vfs.query_proc_info(12, p.pid as i32, 0, 16);
                let _ = vfs.signal_pid(p.pid, rxnu_bsd::signal::SIGUSR1);
                let _ = (idx, iter);
            }
        }));
    }

    for h in handles {
        h.join().unwrap();
    }
    assert!(vfs.oslog.entry_count() >= 1);
    assert_eq!(vfs.audio_dsp.write_calls(), 8 * 50);
}
