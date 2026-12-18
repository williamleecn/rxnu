//! Stage M173 (`v33.3.0`, Phase XXXV) — External Host Integration Tests (Part 1: Constants,
//! `48B`/`32B` Wire Codecs, `RunningBoard` Band Boost, `TASK_VM_INFO_REV5` `phys_footprint`,
//! Account Delta Debits, and Pass-1 Volatile Purge Watermark Sweep) for `/dev/vmledger`.

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vm_footprint_jetsam::*;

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
