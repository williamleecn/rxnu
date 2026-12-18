//! Stage M173 (`v33.3.0`, Phase XXXV) — External Host Integration Tests (Part 2: Pass-2 `50%`
//! `WKdm` Freeze-to-Compressor Sweep, Sweep Validation, `VMLEDGER_MAX_PROCS` `64`-Slot Capacity &
//! `on_process_exit`, and `/dev/vmledger` User-VA `ioctl` + `sysctl [1, 254]` Summary).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_footprint_jetsam::*;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m173_07_watermark_sweep_pass2_freeze_to_compressor_50pct_wkdm_and_rbs_shield() {
    let sub = VmFootprintJetsamSubsystem::new();

    // 1. pid 500: IDLE (band 0), volatile 16 KiB, internal_dirty 80 KiB, iokit_wired 8 KiB
    sub.configure_proc_raw(1, 0, 500, JETSAM_BAND_IDLE, false, 0)
        .unwrap();
    sub.account_delta_raw(1, 0, 500, VMLEDGER_TAG_PURGEABLE_VOLATILE, false, 16 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 500, VMLEDGER_TAG_INTERNAL_DIRTY, false, 80 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 500, VMLEDGER_TAG_IOKIT_WIRED, false, 8 * 1024)
        .unwrap();

    // 2. pid 501: BACKGROUND (band 4), NO RunningBoard grant -> effective_band = 4
    //    volatile 8 KiB, internal_dirty 60 KiB, pre-existing compressed 4 KiB
    sub.configure_proc_raw(1, 0, 501, JETSAM_BAND_BACKGROUND, false, 0)
        .unwrap();
    sub.account_delta_raw(1, 0, 501, VMLEDGER_TAG_PURGEABLE_VOLATILE, false, 8 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 501, VMLEDGER_TAG_INTERNAL_DIRTY, false, 60 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 501, VMLEDGER_TAG_COMPRESSED, false, 4 * 1024)
        .unwrap();

    // 3. pid 502: BACKGROUND (band 4) WITH `rbs_foreground_grant = true` -> effective_band = 18!
    //    Must be completely shielded from a `max_band_to_sweep = 4` sweep!
    sub.configure_proc_raw(1, 0, 502, JETSAM_BAND_BACKGROUND, true, 0)
        .unwrap();
    sub.account_delta_raw(1, 0, 502, VMLEDGER_TAG_PURGEABLE_VOLATILE, false, 128 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 502, VMLEDGER_TAG_INTERNAL_DIRTY, false, 128 * 1024)
        .unwrap();

    // 4. pid 503: Native FOREGROUND (band 18) -> effective_band = 18! Must also be untouched!
    sub.configure_proc_raw(1, 0, 503, JETSAM_BAND_FOREGROUND, false, 0)
        .unwrap();
    sub.account_delta_raw(1, 0, 503, VMLEDGER_TAG_PURGEABLE_VOLATILE, false, 64 * 1024)
        .unwrap();
    sub.account_delta_raw(1, 0, 503, VMLEDGER_TAG_INTERNAL_DIRTY, false, 64 * 1024)
        .unwrap();

    // Sweep `max_band_to_sweep = 4` with `MEMSTAT_SWEEP_FREEZE_COMPRESS` for `80 KiB`:
    // - Pass 1 purges pid 500 (16 KiB) + pid 501 (8 KiB) = 24 KiB (`out_purged_procs = 2`).
    // - Pass 2 (`24 KiB < 80 KiB`):
    //   * freezes pid 500 `internal_dirty` (80 KiB -> new_comp 40 KiB, saved 40 KiB) => reclaimed = 64 KiB
    //   * freezes pid 501 `internal_dirty` (60 KiB -> new_comp 30 KiB, saved 30 KiB) => reclaimed = 94 KiB >= 80 KiB
    let mut sweep = JetsamWatermarkSweepWire::new(
        80 * 1024,
        u32::from(JETSAM_BAND_BACKGROUND),
        MEMSTAT_SWEEP_FREEZE_COMPRESS,
    )
    .encode();
    sub.ioctl(1, 0, VMLEDGER_IOC_WATERMARK_SWEEP, &mut sweep)
        .unwrap();
    let out = JetsamWatermarkSweepWire::decode(&sweep).unwrap();
    assert_eq!(out.out_reclaimed_bytes, 94 * 1024);
    assert_eq!(out.out_purged_procs, 2);
    assert_eq!(out.out_frozen_procs, 2);
    assert_eq!(sub.volatile_purged_bytes_count(), 24 * 1024);
    assert_eq!(sub.frozen_to_comp_count(), 2);

    // Verify pid 500 & pid 501 post-freeze TASK_VM_INFO_REV5 phys_footprint values:
    let s500 = sub.proc_snapshot(500).unwrap();
    assert_eq!(s500.internal_dirty, 0);
    assert_eq!(s500.compressed, 40 * 1024);
    assert_eq!(s500.iokit_wired, 8 * 1024);
    assert_eq!(s500.phys_footprint, 48 * 1024);

    let s501 = sub.proc_snapshot(501).unwrap();
    assert_eq!(s501.internal_dirty, 0);
    assert_eq!(s501.compressed, 34 * 1024);
    assert_eq!(s501.phys_footprint, 34 * 1024);

    // Verify RunningBoard-boosted pid 502 and foreground pid 503 were 100% untouched!
    let s502 = sub.proc_snapshot(502).unwrap();
    assert_eq!(s502.effective_band, JETSAM_BAND_FOREGROUND);
    assert_eq!(s502.purgeable_volatile, 128 * 1024);
    assert_eq!(s502.internal_dirty, 128 * 1024);
    assert_eq!(s502.compressed, 0);

    let s503 = sub.proc_snapshot(503).unwrap();
    assert_eq!(s503.purgeable_volatile, 64 * 1024);
    assert_eq!(s503.internal_dirty, 64 * 1024);
}

#[test]
fn test_m173_08_watermark_sweep_validation_and_unprivileged_eperm() {
    let sub = VmFootprintJetsamSubsystem::new();

    // Unprivileged caller -> Eperm + unpriv_denials++.
    let mut valid_sweep =
        JetsamWatermarkSweepWire::new(4096, 4, MEMSTAT_SWEEP_PURGE_VOLATILE).encode();
    assert_eq!(
        sub.ioctl(17380, 501, VMLEDGER_IOC_WATERMARK_SWEEP, &mut valid_sweep),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 1);

    // Root invalid parameters -> Einval.
    for (target, max_band, mode) in [
        (0, 4, MEMSTAT_SWEEP_PURGE_VOLATILE),
        (4096, 21, MEMSTAT_SWEEP_PURGE_VOLATILE),
        (4096, 4, 0),
        (4096, 4, 3),
    ] {
        let mut bad = JetsamWatermarkSweepWire::new(target, max_band, mode).encode();
        assert_eq!(
            sub.ioctl(1, 0, VMLEDGER_IOC_WATERMARK_SWEEP, &mut bad),
            Err(Errno::Einval)
        );
    }

    // Short buffers -> Einval; unknown ioctl cmd -> Enotty; unknown op -> Einval.
    let mut short = [0u8; 16];
    assert_eq!(
        sub.ioctl(1, 0, VMLEDGER_IOC_WATERMARK_SWEEP, &mut short),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1, 0, VMLEDGER_IOC_UPDATE_QUERY, &mut short),
        Err(Errno::Einval)
    );
    let mut bad_op = VmFootprintLedgerWire::zeroed();
    bad_op.op = 99;
    bad_op.target_pid = 1;
    let mut bad_op_raw = bad_op.encode();
    assert_eq!(
        sub.ioctl(1, 0, VMLEDGER_IOC_UPDATE_QUERY, &mut bad_op_raw),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(1, 0, 0xDEAD_BEEF, &mut valid_sweep),
        Err(Errno::Enotty)
    );
}

#[test]
fn test_m173_09_max_procs_64_capacity_bound_and_on_process_exit_reclaim() {
    let sub = VmFootprintJetsamSubsystem::new();

    for i in 0..(VMLEDGER_MAX_PROCS as u32) {
        let pid = 18000 + i;
        sub.configure_proc_raw(1, 0, pid, JETSAM_BAND_BACKGROUND, false, 1024 * 1024)
            .unwrap();
    }
    assert_eq!(sub.tracked_procs_count(), VMLEDGER_MAX_PROCS);
    assert_eq!(sub.snapshot_all_procs().len(), VMLEDGER_MAX_PROCS);

    // 65th distinct process fails with Enomem on both CONFIGURE_PROC and ACCOUNT_DELTA.
    assert_eq!(
        sub.configure_proc_raw(1, 0, 19000, JETSAM_BAND_IDLE, false, 0),
        Err(Errno::Enomem)
    );
    assert_eq!(
        sub.account_delta_raw(1, 0, 19000, VMLEDGER_TAG_INTERNAL_DIRTY, false, 4096),
        Err(Errno::Enomem)
    );

    // Updating an already-tracked process at full capacity succeeds!
    sub.account_delta_raw(1, 0, 18000, VMLEDGER_TAG_INTERNAL_DIRTY, false, 8192)
        .unwrap();
    assert_eq!(sub.proc_snapshot(18000).unwrap().phys_footprint, 8192);

    // on_process_exit(0) is a no-op; on_process_exit(18000) frees a slot so PID 19000 succeeds.
    sub.on_process_exit(0);
    assert_eq!(sub.tracked_procs_count(), VMLEDGER_MAX_PROCS);

    sub.on_process_exit(18000);
    assert_eq!(sub.tracked_procs_count(), VMLEDGER_MAX_PROCS - 1);
    assert!(sub.proc_snapshot(18000).is_none());

    sub.configure_proc_raw(1, 0, 19000, JETSAM_BAND_MAIL, false, 2 * 1024 * 1024)
        .unwrap();
    assert_eq!(sub.tracked_procs_count(), VMLEDGER_MAX_PROCS);
}

#[test]
fn test_m173_10_dev_vmledger_user_va_ioctl_read_at_poll_readiness_and_sysctl_summary() {
    GLOBAL_VM_FOOTPRINT_JETSAM.reset_for_test();
    assert_eq!(
        GLOBAL_VM_FOOTPRINT_JETSAM.format_sysctl_summary(),
        "tracked_procs=0 ledger_updates=0 volatile_purged_bytes=0 frozen_to_comp=0 unpriv_denials=0"
    );

    let sub = VmFootprintJetsamSubsystem::default();
    let vfs = RamFs::new(false);
    let root_proc = BsdProcess::spawn_new(17390, 0, Arc::clone(&vfs), false);
    let user_proc = BsdProcess::spawn_new(17391, 501, Arc::clone(&vfs), false);

    let root_va = root_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();
    let user_va = user_proc
        .task
        .vm
        .lock()
        .map_mach_vm_anonymous_lazy(0x5E00_0000, false, true, 4096, 0, VmProt::RW)
        .unwrap();

    assert_eq!(
        sub.ioctl_dev_vmledger(VMLEDGER_IOC_UPDATE_QUERY, 0, &root_proc),
        Err(Errno::Efault)
    );
    assert_eq!(
        sub.ioctl_dev_vmledger(0xCAFE_BABE, root_va, &root_proc),
        Err(Errno::Enotty)
    );

    // User configures own PID in BACKGROUND band (4) and credits 32 KiB volatile + 65 bytes odd dirty
    // (verifying odd integer rounding: new_comp = 65 / 2 = 32, saved = 65 - 32 = 33).
    let cfg_w = VmFootprintLedgerWire::new_configure_proc(
        user_proc.pid,
        JETSAM_BAND_BACKGROUND,
        0,
        4 * 1024 * 1024,
    );
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va, &cfg_w.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_vmledger(VMLEDGER_IOC_UPDATE_QUERY, user_va, &user_proc),
        Ok(0)
    );

    for (tag, delta) in [
        (VMLEDGER_TAG_PURGEABLE_VOLATILE, 32_768u64),
        (VMLEDGER_TAG_INTERNAL_DIRTY, 65u64),
    ] {
        let dw = VmFootprintLedgerWire::new_account_delta(user_proc.pid, tag, 0, delta);
        user_proc
            .task
            .vm
            .lock()
            .write_user_bytes(user_va, &dw.encode())
            .unwrap();
        assert_eq!(
            sub.ioctl_dev_vmledger(VMLEDGER_IOC_UPDATE_QUERY, user_va, &user_proc),
            Ok(0)
        );
    }

    // Unprivileged user attempting watermark sweep via /dev/vmledger -> Eperm (unpriv_denials = 1).
    let sw = JetsamWatermarkSweepWire::new(40_000, 4, MEMSTAT_SWEEP_FREEZE_COMPRESS);
    user_proc
        .task
        .vm
        .lock()
        .write_user_bytes(user_va + 0x80, &sw.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_vmledger(VMLEDGER_IOC_WATERMARK_SWEEP, user_va + 0x80, &user_proc),
        Err(Errno::Eperm)
    );

    // Root executes watermark sweep via /dev/vmledger -> purges 32_768B + freezes 65B (saves 33B, comp = 32B).
    root_proc
        .task
        .vm
        .lock()
        .write_user_bytes(root_va, &sw.encode())
        .unwrap();
    assert_eq!(
        sub.ioctl_dev_vmledger(VMLEDGER_IOC_WATERMARK_SWEEP, root_va, &root_proc),
        Ok(0)
    );
    let sw_out = JetsamWatermarkSweepWire::decode(
        &root_proc
            .task
            .vm
            .lock()
            .read_user_bytes(root_va, JETSAM_WATERMARK_SWEEP_WIRE_LEN)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sw_out.out_reclaimed_bytes, 32_768 + 33);
    assert_eq!(sw_out.out_purged_procs, 1);
    assert_eq!(sw_out.out_frozen_procs, 1);

    let expected_summary =
        "tracked_procs=1 ledger_updates=2 volatile_purged_bytes=32768 frozen_to_comp=1 unpriv_denials=1";
    assert_eq!(sub.format_sysctl_summary(), expected_summary);
    assert_eq!(sub.format_summary(), expected_summary);
    assert_eq!(sub.telemetry_summary(), expected_summary);
    assert!(sub.format_status().contains(DEV_VMLEDGER_PATH));
    assert!(sub.format_status().contains(expected_summary));

    let mut rbuf = [0u8; 256];
    let n = sub.read_at(0, &mut rbuf).unwrap();
    assert_eq!(&rbuf[..n], sub.format_status().as_bytes());
    let mut tail = [0u8; 16];
    let n_tail = sub.read_at(4, &mut tail).unwrap();
    assert_eq!(&tail[..n_tail], &sub.format_status().as_bytes()[4..4 + n_tail]);
    assert_eq!(sub.read_at(0, &mut []), Ok(0));
    assert_eq!(sub.read_at(n + 10, &mut rbuf), Ok(0));
    assert_eq!(sub.poll_readiness(), (sub.format_status().len(), true));

    sub.reset_for_test();
    assert_eq!(
        sub.format_summary(),
        "tracked_procs=0 ledger_updates=0 volatile_purged_bytes=0 frozen_to_comp=0 unpriv_denials=0"
    );
}
