//! Stage M173 (`v33.3.0`, Phase XXXV) — External Host Integration Tests for Darwin Mach
//! `TASK_VM_INFO_REV5` `phys_footprint` Physical Memory Ledger & `Jetsam` `kern_memorystatus`
//! Watermark Freeze-to-Compressor Arbiter (`/dev/vmledger`, `VmFootprintJetsamSubsystem`,
//! `GLOBAL_VM_FOOTPRINT_JETSAM`, `VmFootprintLedgerWire` `48B` & `JetsamWatermarkSweepWire` `32B`
//! Codecs, `RunningBoard` Band Boost Shielding, Two-Pass Volatile Purge + `50%` `WKdm` In-RAM
//! Freeze-to-Compressor Sweep, `VMLEDGER_MAX_PROCS` Capacity Bounds, `on_process_exit`, and
//! `sysctl [1, 254]` `kern.vm_footprint_jetsam_summary`).

#![forbid(unsafe_code)]

use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::RamFs;
use rxnu_bsd::vm_footprint_jetsam::*;
use rxnu_mach::vm::VmProt;

#[test]
fn test_m173_01_constants_oids_tags_bands_modes_and_ioctl_numbers() {
    assert_eq!(DEV_VMLEDGER_PATH, "/dev/vmledger");
    assert_eq!(KERN_VM_FOOTPRINT_JETSAM_SUMMARY_OID, 254);
    assert_eq!(CTL_KERN_VM_FOOTPRINT_JETSAM_SUMMARY, 254);
    assert_eq!(
        SYSCTL_KERN_VM_FOOTPRINT_JETSAM_SUMMARY_NAME,
        "kern.vm_footprint_jetsam_summary"
    );
    assert_eq!(VMLEDGER_MAX_PROCS, 64);

    assert_eq!(
        (
            VMLEDGER_TAG_INTERNAL_DIRTY,
            VMLEDGER_TAG_COMPRESSED,
            VMLEDGER_TAG_IOKIT_WIRED,
            VMLEDGER_TAG_PURGEABLE_VOLATILE,
        ),
        (1, 2, 3, 4)
    );
    assert!(!is_valid_vmledger_tag(0));
    assert!(is_valid_vmledger_tag(1));
    assert!(is_valid_vmledger_tag(4));
    assert!(!is_valid_vmledger_tag(5));

    assert_eq!(
        (
            JETSAM_BAND_IDLE,
            JETSAM_BAND_BACKGROUND,
            JETSAM_BAND_MAIL,
            JETSAM_BAND_FOREGROUND,
            JETSAM_BAND_IMPORTANT,
            JETSAM_BAND_MAX,
        ),
        (0, 4, 10, 18, 19, 20)
    );
    assert_eq!(
        (MEMSTAT_SWEEP_PURGE_VOLATILE, MEMSTAT_SWEEP_FREEZE_COMPRESS),
        (1, 2)
    );
    assert!(!is_valid_memstat_sweep_mode(0));
    assert!(is_valid_memstat_sweep_mode(1));
    assert!(is_valid_memstat_sweep_mode(2));
    assert!(!is_valid_memstat_sweep_mode(3));

    assert_eq!(
        (
            VMLEDGER_OP_CONFIGURE_PROC,
            VMLEDGER_OP_ACCOUNT_DELTA,
            VMLEDGER_OP_QUERY,
        ),
        (1, 2, 3)
    );
    assert_eq!(
        (VM_FOOTPRINT_LEDGER_WIRE_LEN, JETSAM_WATERMARK_SWEEP_WIRE_LEN),
        (48, 32)
    );
    assert_eq!(
        (VMLEDGER_IOC_UPDATE_QUERY, VMLEDGER_IOC_WATERMARK_SWEEP),
        (0xC030_4C01, 0xC020_4C02)
    );
}

#[test]
fn test_m173_02_wire_codecs_exact_48b_and_32b_little_endian_offsets() {
    assert_eq!(
        (
            VmFootprintLedgerWire::SIZE,
            core::mem::size_of::<VmFootprintLedgerWire>(),
        ),
        (48, 48)
    );
    assert_eq!(
        (
            JetsamWatermarkSweepWire::SIZE,
            core::mem::size_of::<JetsamWatermarkSweepWire>(),
        ),
        (32, 32)
    );

    let lw = VmFootprintLedgerWire {
        op: VMLEDGER_OP_ACCOUNT_DELTA,
        target_pid: 17302,
        tag: VMLEDGER_TAG_COMPRESSED,
        is_debit: 1,
        jetsam_band: JETSAM_BAND_BACKGROUND,
        rbs_foreground_grant: 1,
        reserved0: [0xA1, 0xA2, 0xA3, 0xA4],
        delta_or_limit_bytes: 0x0011_2233_4455_6677,
        out_phys_footprint: 0x0102_0304_0506_0708,
        out_purgeable_volatile: 0x1112_1314_1516_1718,
        out_effective_band: 18,
        reserved1: [0xB1, 0xB2, 0xB3, 0xB4],
    };
    let raw = lw.encode();
    assert_eq!(raw.len(), 48);
    assert_eq!(
        u32::from_le_bytes(raw[0..4].try_into().unwrap()),
        VMLEDGER_OP_ACCOUNT_DELTA
    );
    assert_eq!(u32::from_le_bytes(raw[4..8].try_into().unwrap()), 17302);
    assert_eq!(raw[8], VMLEDGER_TAG_COMPRESSED);
    assert_eq!(raw[9], 1);
    assert_eq!(raw[10], JETSAM_BAND_BACKGROUND);
    assert_eq!(raw[11], 1);
    assert_eq!(&raw[12..16], &[0xA1, 0xA2, 0xA3, 0xA4]);
    assert_eq!(
        u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        0x0011_2233_4455_6677
    );
    assert_eq!(
        u64::from_le_bytes(raw[24..32].try_into().unwrap()),
        0x0102_0304_0506_0708
    );
    assert_eq!(
        u64::from_le_bytes(raw[32..40].try_into().unwrap()),
        0x1112_1314_1516_1718
    );
    assert_eq!(u32::from_le_bytes(raw[40..44].try_into().unwrap()), 18);
    assert_eq!(&raw[44..48], &[0xB1, 0xB2, 0xB3, 0xB4]);
    assert_eq!(VmFootprintLedgerWire::decode(&raw), Some(lw));
    assert_eq!(VmFootprintLedgerWire::decode(&raw[..47]), None);
    assert!(!lw.encode_into(&mut [0u8; 47]));
    assert_eq!(
        VmFootprintLedgerWire::decode(&VmFootprintLedgerWire::zeroed().encode()),
        Some(VmFootprintLedgerWire::default())
    );

    let mut sw = JetsamWatermarkSweepWire::new(
        256 * 1024,
        u32::from(JETSAM_BAND_BACKGROUND),
        MEMSTAT_SWEEP_FREEZE_COMPRESS,
    );
    sw.out_reclaimed_bytes = 192 * 1024;
    sw.out_frozen_procs = 2;
    sw.out_purged_procs = 3;
    let sraw = sw.encode();
    assert_eq!(sraw.len(), 32);
    assert_eq!(u64::from_le_bytes(sraw[0..8].try_into().unwrap()), 256 * 1024);
    assert_eq!(u32::from_le_bytes(sraw[8..12].try_into().unwrap()), 4);
    assert_eq!(
        u32::from_le_bytes(sraw[12..16].try_into().unwrap()),
        MEMSTAT_SWEEP_FREEZE_COMPRESS
    );
    assert_eq!(u64::from_le_bytes(sraw[16..24].try_into().unwrap()), 192 * 1024);
    assert_eq!(u32::from_le_bytes(sraw[24..28].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(sraw[28..32].try_into().unwrap()), 3);
    assert_eq!(JetsamWatermarkSweepWire::decode(&sraw), Some(sw));
    assert_eq!(JetsamWatermarkSweepWire::decode(&sraw[..31]), None);
    assert!(!sw.encode_into(&mut [0u8; 31]));
    assert_eq!(
        JetsamWatermarkSweepWire::decode(&JetsamWatermarkSweepWire::zeroed().encode()),
        Some(JetsamWatermarkSweepWire::default())
    );
}

#[test]
fn test_m173_03_configure_proc_validation_runningboard_boost_and_privilege_checks() {
    let sub = VmFootprintJetsamSubsystem::new();
    let user_pid = 17310u32;
    let other_pid = 17311u32;

    // target_pid == 0 and jetsam_band > 20 -> Einval (without incrementing unpriv_denials).
    let mut bad_pid =
        VmFootprintLedgerWire::new_configure_proc(0, JETSAM_BAND_BACKGROUND, 0, 0).encode();
    assert_eq!(
        sub.ioctl(user_pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut bad_pid),
        Err(Errno::Einval)
    );
    let mut bad_band = VmFootprintLedgerWire::new_configure_proc(user_pid, 21, 0, 0).encode();
    assert_eq!(
        sub.ioctl(user_pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut bad_band),
        Err(Errno::Einval)
    );
    assert_eq!(sub.unpriv_denials_count(), 0);

    // Unprivileged caller configuring a different PID -> Eperm + unpriv_denials++.
    let mut cross_cfg =
        VmFootprintLedgerWire::new_configure_proc(other_pid, JETSAM_BAND_BACKGROUND, 0, 1024 * 1024)
            .encode();
    assert_eq!(
        sub.ioctl(user_pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut cross_cfg),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 1);

    // Unprivileged caller configuring its own PID with RunningBoard foreground grant -> band 4 boosted to 18.
    let mut self_cfg =
        VmFootprintLedgerWire::new_configure_proc(user_pid, JETSAM_BAND_BACKGROUND, 1, 8 * 1024 * 1024)
            .encode();
    assert_eq!(
        sub.ioctl(user_pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut self_cfg),
        Ok(VM_FOOTPRINT_LEDGER_WIRE_LEN)
    );
    let decoded = VmFootprintLedgerWire::decode(&self_cfg).unwrap();
    assert_eq!(decoded.out_effective_band, u32::from(JETSAM_BAND_FOREGROUND));

    // Dropping RunningBoard grant restores effective_band to base_band (4).
    let mut drop_grant =
        VmFootprintLedgerWire::new_configure_proc(user_pid, JETSAM_BAND_BACKGROUND, 0, 8 * 1024 * 1024)
            .encode();
    sub.ioctl(user_pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut drop_grant)
        .unwrap();
    assert_eq!(
        VmFootprintLedgerWire::decode(&drop_grant).unwrap().out_effective_band,
        u32::from(JETSAM_BAND_BACKGROUND)
    );

    // Root configuring JETSAM_BAND_IMPORTANT (19) with rbs_foreground_grant = 1 preserves 19 (max(19, 18) == 19).
    let mut root_imp =
        VmFootprintLedgerWire::new_configure_proc(other_pid, JETSAM_BAND_IMPORTANT, 1, 16 * 1024 * 1024)
            .encode();
    sub.ioctl(1, 0, VMLEDGER_IOC_UPDATE_QUERY, &mut root_imp)
        .unwrap();
    let snap = sub.proc_snapshot(other_pid).unwrap();
    assert_eq!(snap.base_band, JETSAM_BAND_IMPORTANT);
    assert_eq!(snap.effective_band, JETSAM_BAND_IMPORTANT);
    assert_eq!(snap.highwater_limit, 16 * 1024 * 1024);
}

#[test]
fn test_m173_04_task_vm_info_rev5_phys_footprint_formula_excludes_purgeable_volatile() {
    let sub = VmFootprintJetsamSubsystem::new();
    let pid = 17320u32;

    // Untracked PID query -> Enoent.
    let mut q_missing = VmFootprintLedgerWire::new_query(pid).encode();
    assert_eq!(
        sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut q_missing),
        Err(Errno::Enoent)
    );
    assert_eq!(sub.query_proc_raw(0), Err(Errno::Enoent));

    // Credit all 4 buckets on `pid`:
    // internal_dirty = 64 KiB, compressed = 32 KiB, iokit_wired = 16 KiB, purgeable_volatile = 128 KiB.
    for (tag, bytes) in [
        (VMLEDGER_TAG_INTERNAL_DIRTY, 64 * 1024),
        (VMLEDGER_TAG_COMPRESSED, 32 * 1024),
        (VMLEDGER_TAG_IOKIT_WIRED, 16 * 1024),
        (VMLEDGER_TAG_PURGEABLE_VOLATILE, 128 * 1024),
    ] {
        let mut w = VmFootprintLedgerWire::new_account_delta(pid, tag, 0, bytes).encode();
        assert_eq!(
            sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut w),
            Ok(VM_FOOTPRINT_LEDGER_WIRE_LEN)
        );
    }

    assert_eq!(sub.ledger_updates_count(), 4);

    // TASK_VM_INFO_REV5 phys_footprint = 64 KiB + 32 KiB + 16 KiB = 112 KiB (excludes 128 KiB purgeable_volatile!).
    let mut q_buf = VmFootprintLedgerWire::new_query(pid).encode();
    assert_eq!(
        sub.ioctl(99999, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut q_buf),
        Ok(VM_FOOTPRINT_LEDGER_WIRE_LEN)
    );
    let q_out = VmFootprintLedgerWire::decode(&q_buf).unwrap();
    assert_eq!(q_out.out_phys_footprint, 112 * 1024);
    assert_eq!(q_out.out_purgeable_volatile, 128 * 1024);
    assert_eq!(q_out.out_effective_band, u32::from(JETSAM_BAND_IDLE));
}

#[test]
fn test_m173_05_account_delta_debits_saturating_at_zero_validation_and_eperm() {
    let sub = VmFootprintJetsamSubsystem::new();
    let pid = 17330u32;

    for (target_pid, tag, delta) in [
        (0, VMLEDGER_TAG_INTERNAL_DIRTY, 4096),
        (pid, 0, 4096),
        (pid, 5, 4096),
        (pid, VMLEDGER_TAG_INTERNAL_DIRTY, 0),
    ] {
        let mut bad = VmFootprintLedgerWire::new_account_delta(target_pid, tag, 0, delta).encode();
        assert_eq!(
            sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut bad),
            Err(Errno::Einval)
        );
    }

    // Cross-PID delta from unprivileged caller -> Eperm + unpriv_denials++.
    let mut unpriv_cross =
        VmFootprintLedgerWire::new_account_delta(pid + 1, VMLEDGER_TAG_IOKIT_WIRED, 0, 4096).encode();
    assert_eq!(
        sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut unpriv_cross),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 1);
    assert_eq!(sub.ledger_updates_count(), 0);

    // Credit 40 KiB internal_dirty + 20 KiB iokit_wired = 60 KiB phys_footprint.
    sub.account_delta_raw(pid, 501, pid, VMLEDGER_TAG_INTERNAL_DIRTY, false, 40 * 1024)
        .unwrap();
    sub.account_delta_raw(pid, 501, pid, VMLEDGER_TAG_IOKIT_WIRED, false, 20 * 1024)
        .unwrap();

    // Debit 15 KiB from internal_dirty -> 25 KiB remaining (phys_footprint = 45 KiB).
    let mut debit_exact =
        VmFootprintLedgerWire::new_account_delta(pid, VMLEDGER_TAG_INTERNAL_DIRTY, 1, 15 * 1024)
            .encode();
    sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut debit_exact)
        .unwrap();
    assert_eq!(
        VmFootprintLedgerWire::decode(&debit_exact).unwrap().out_phys_footprint,
        45 * 1024
    );

    // Oversized debit (100 KiB > 25 KiB) saturates internal_dirty cleanly at 0 (phys_footprint = 20 KiB wired).
    let mut debit_saturate =
        VmFootprintLedgerWire::new_account_delta(pid, VMLEDGER_TAG_INTERNAL_DIRTY, 255, 100 * 1024)
            .encode();
    sub.ioctl(pid, 501, VMLEDGER_IOC_UPDATE_QUERY, &mut debit_saturate)
        .unwrap();
    let snap = sub.proc_snapshot(pid).unwrap();
    assert_eq!(snap.internal_dirty, 0);
    assert_eq!(snap.iokit_wired, 20 * 1024);
    assert_eq!(snap.phys_footprint, 20 * 1024);
    assert_eq!(sub.ledger_updates_count(), 4);
}

#[test]
fn test_m173_06_watermark_sweep_pass1_purge_volatile_ascending_band_pid_and_target_stop() {
    let sub = VmFootprintJetsamSubsystem::new();

    // Insert out of PID/band order to prove deterministic ascending `(effective_band, pid)` sweep:
    // - pid 300 (band 4): volatile 50 KiB, dirty 40 KiB
    // - pid 200 (band 0): volatile 30 KiB, dirty 40 KiB
    // - pid 100 (band 0): volatile 40 KiB, dirty 40 KiB
    // - pid 400 (band 4): volatile 60 KiB, dirty 40 KiB
    for (pid, band, vol, dirty) in [
        (300u32, JETSAM_BAND_BACKGROUND, 50 * 1024, 40 * 1024),
        (200u32, JETSAM_BAND_IDLE, 30 * 1024, 40 * 1024),
        (100u32, JETSAM_BAND_IDLE, 40 * 1024, 40 * 1024),
        (400u32, JETSAM_BAND_BACKGROUND, 60 * 1024, 40 * 1024),
    ] {
        sub.configure_proc_raw(1, 0, pid, band, false, 0).unwrap();
        sub.account_delta_raw(1, 0, pid, VMLEDGER_TAG_PURGEABLE_VOLATILE, false, vol)
            .unwrap();
        sub.account_delta_raw(1, 0, pid, VMLEDGER_TAG_INTERNAL_DIRTY, false, dirty)
            .unwrap();
    }

    // Target 65 KiB in Pass-1-only mode (`MEMSTAT_SWEEP_PURGE_VOLATILE`):
    // Candidate order must be: pid 100 (band 0, 40 KiB) -> pid 200 (band 0, 30 KiB) => 70 KiB >= 65 KiB!
    // pid 300 and pid 400 must remain unpurged, and NO internal_dirty pages may be frozen!
    let mut sweep = JetsamWatermarkSweepWire::new(
        65 * 1024,
        u32::from(JETSAM_BAND_BACKGROUND),
        MEMSTAT_SWEEP_PURGE_VOLATILE,
    )
    .encode();
    assert_eq!(
        sub.ioctl(1, 0, VMLEDGER_IOC_WATERMARK_SWEEP, &mut sweep),
        Ok(JETSAM_WATERMARK_SWEEP_WIRE_LEN)
    );
    let out = JetsamWatermarkSweepWire::decode(&sweep).unwrap();
    assert_eq!(out.out_reclaimed_bytes, 70 * 1024);
    assert_eq!(out.out_purged_procs, 2);
    assert_eq!(out.out_frozen_procs, 0);
    assert_eq!(sub.volatile_purged_bytes_count(), 70 * 1024);
    assert_eq!(sub.frozen_to_comp_count(), 0);

    assert_eq!(sub.proc_snapshot(100).unwrap().purgeable_volatile, 0);
    assert_eq!(sub.proc_snapshot(200).unwrap().purgeable_volatile, 0);
    assert_eq!(sub.proc_snapshot(300).unwrap().purgeable_volatile, 50 * 1024);
    assert_eq!(sub.proc_snapshot(400).unwrap().purgeable_volatile, 60 * 1024);
    assert_eq!(sub.proc_snapshot(100).unwrap().internal_dirty, 40 * 1024);
}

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
