//! Stage M168 (`v32.3.0`, Phase XXXIV) — External Host Integration Tests for Darwin IOKit
//! `IOReporter` Multi-Channel Structured Hardware Telemetry (`IOSimpleReporter`,
//! `IOStateReporter`, `IOHistogramReporter` 64B Snapshots) & `MIG 2807`
//! `IOServiceAddInterestNotification` Subscription Bus (`/dev/ioreport`,
//! `IoKitReporterSubsystem`, `GLOBAL_IOKIT_REPORTER`, `sysctl [1, 249]`
//! `kern.iokit_reporter_summary`).

#![forbid(unsafe_code)]

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_reporter::*;

#[test]
fn test_m168_01_constants_and_64b_32b_wire_codecs_exact_offsets() {
    assert_eq!(DEV_IOREPORT_PATH, "/dev/ioreport");
    assert_eq!(KERN_IOKIT_REPORTER_SUMMARY_OID, 249);
    assert_eq!(CTL_KERN_IOKIT_REPORTER_SUMMARY, 249);
    assert_eq!(SYSCTL_IOKIT_REPORTER_SUMMARY_NAME, "kern.iokit_reporter_summary");
    assert_eq!(
        (IOREPORT_FMT_SIMPLE, IOREPORT_FMT_STATE, IOREPORT_FMT_HISTOGRAM),
        (1, 2, 3)
    );
    assert_eq!(
        (
            IOREPORT_CAT_POWER,
            IOREPORT_CAT_DMA_IOMMU,
            IOREPORT_CAT_STORAGE_HBA,
            IOREPORT_CAT_NET_SWITCH,
            IOREPORT_CAT_GPU,
        ),
        (1, 2, 3, 4, 5)
    );
    assert_eq!(
        (IOREPORT_MAX_CHANNELS, IOREPORT_MAX_SUBSCRIPTIONS, IOREPORT_SUB_QUEUE_CAP),
        (64, 64, 64)
    );
    assert_eq!(MIG_IOSERVICE_ADD_INTEREST_ID, 2807);
    assert_eq!((IOINT_TYPE_GENERAL, IOINT_TYPE_BUSY), (1, 2));
    assert_eq!(
        (
            IOMSG_DEVICE_HAS_POWERED_ON,
            IOMSG_DEVICE_WILL_POWER_OFF,
            IOMSG_SERVICE_IS_TERMINATED,
        ),
        (0xE000_0230, 0xE000_0250, 0xE000_0010)
    );
    assert_eq!((IOREP_IOC_UPDATE_SAMPLE, IOREPORT_SAMPLE_WIRE_LEN), (0xC040_4901, 64));
    assert_eq!((IOREP_IOC_INTEREST_NOTIFY, IOSERVICE_INTEREST_WIRE_LEN), (0xC020_4902, 32));
    assert_eq!((IOREP_OP_RECORD_SAMPLE, IOREP_OP_READ_SNAPSHOT), (1, 2));
    assert_eq!((IOINT_OP_SUBSCRIBE, IOINT_OP_POST_EVENT, IOINT_OP_DEQUEUE_EVENT), (1, 2, 3));

    assert_eq!(core::mem::size_of::<IoReportChannelSampleWire>(), 64);
    assert_eq!(core::mem::size_of::<IoServiceInterestWire>(), 32);

    let mut sample_w = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_HISTOGRAM,
        2,
        IOREPORT_CAT_STORAGE_HBA,
        0x1122_3344_5566_7788,
        0x0100_0000_0000_0042,
        128,
    );
    sample_w.out_total_count = 9;
    sample_w.out_accum_or_residency = 1024;
    sample_w.out_hist_b0 = 1;
    sample_w.out_hist_b1 = 2;
    sample_w.out_hist_b2 = 3;
    sample_w.out_hist_b3 = 3;

    let raw64 = sample_w.encode();
    assert_eq!(u32::from_le_bytes([raw64[0], raw64[1], raw64[2], raw64[3]]), IOREP_OP_RECORD_SAMPLE);
    assert_eq!(raw64[4], IOREPORT_FMT_HISTOGRAM);
    assert_eq!(raw64[5], 2);
    assert_eq!(u16::from_le_bytes([raw64[6], raw64[7]]), IOREPORT_CAT_STORAGE_HBA);
    assert_eq!(
        u64::from_le_bytes(raw64[8..16].try_into().unwrap()),
        0x1122_3344_5566_7788
    );
    assert_eq!(
        u64::from_le_bytes(raw64[16..24].try_into().unwrap()),
        0x0100_0000_0000_0042
    );
    assert_eq!(u64::from_le_bytes(raw64[24..32].try_into().unwrap()), 128);
    assert_eq!(u64::from_le_bytes(raw64[32..40].try_into().unwrap()), 9);
    assert_eq!(u64::from_le_bytes(raw64[40..48].try_into().unwrap()), 1024);
    assert_eq!(u32::from_le_bytes(raw64[48..52].try_into().unwrap()), 1);
    assert_eq!(u32::from_le_bytes(raw64[52..56].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw64[56..60].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw64[60..64].try_into().unwrap()), 3);
    assert_eq!(IoReportChannelSampleWire::decode(&raw64), Some(sample_w));
    assert_eq!(IoReportChannelSampleWire::decode(&raw64[..63]), None);

    let mut int_w = IoServiceInterestWire::new_post_event(
        0x0100_0000_0000_0099,
        IOINT_TYPE_GENERAL,
        IOMSG_DEVICE_HAS_POWERED_ON,
    );
    int_w.sub_id = 12;
    int_w.out_pending_events = 5;
    int_w.reserved = 0;

    let raw32 = int_w.encode();
    assert_eq!(u32::from_le_bytes(raw32[0..4].try_into().unwrap()), IOINT_OP_POST_EVENT);
    assert_eq!(u32::from_le_bytes(raw32[4..8].try_into().unwrap()), IOINT_TYPE_GENERAL);
    assert_eq!(
        u64::from_le_bytes(raw32[8..16].try_into().unwrap()),
        0x0100_0000_0000_0099
    );
    assert_eq!(u32::from_le_bytes(raw32[16..20].try_into().unwrap()), 12);
    assert_eq!(
        u32::from_le_bytes(raw32[20..24].try_into().unwrap()),
        IOMSG_DEVICE_HAS_POWERED_ON
    );
    assert_eq!(u32::from_le_bytes(raw32[24..28].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(raw32[28..32].try_into().unwrap()), 0);
    assert_eq!(IoServiceInterestWire::decode(&raw32), Some(int_w));
    assert_eq!(IoServiceInterestWire::decode(&raw32[..31]), None);
}

#[test]
fn test_m168_02_iosimple_reporter_accumulation_saturating_and_64b_snapshot() {
    let sub = IoKitReporterSubsystem::new();
    let ch_id = 0x5001_u64;
    let reg_id = 0x1000_0001_u64;

    let mut buf1 = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        ch_id,
        reg_id,
        4096,
    )
    .encode();
    assert_eq!(sub.ioctl(100, 0, IOREP_IOC_UPDATE_SAMPLE, &mut buf1), Ok(64));
    let out1 = IoReportChannelSampleWire::decode(&buf1).unwrap();
    assert_eq!((out1.out_total_count, out1.out_accum_or_residency), (4096, 1));

    let mut buf2 = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        ch_id,
        reg_id,
        8192,
    )
    .encode();
    assert_eq!(sub.ioctl(100, 0, IOREP_IOC_UPDATE_SAMPLE, &mut buf2), Ok(64));
    let out2 = IoReportChannelSampleWire::decode(&buf2).unwrap();
    assert_eq!((out2.out_total_count, out2.out_accum_or_residency), (12288, 2));

    // Saturating add protection on u64::MAX delta.
    let mut buf3 = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_DMA_IOMMU,
        ch_id,
        reg_id,
        u64::MAX,
    )
    .encode();
    assert_eq!(sub.ioctl(100, 0, IOREP_IOC_UPDATE_SAMPLE, &mut buf3), Ok(64));

    // Unprivileged (euid = 501) 64B snapshot readback succeeds and populates metadata + counters.
    let mut snap_buf = IoReportChannelSampleWire::new_read_snapshot(ch_id).encode();
    assert_eq!(
        sub.ioctl(200, 501, IOREP_IOC_UPDATE_SAMPLE, &mut snap_buf),
        Ok(64)
    );
    let snap = IoReportChannelSampleWire::decode(&snap_buf).unwrap();
    assert_eq!(snap.format, IOREPORT_FMT_SIMPLE);
    assert_eq!(snap.category, IOREPORT_CAT_DMA_IOMMU);
    assert_eq!(snap.registry_entry_id, reg_id);
    assert_eq!(snap.out_total_count, u64::MAX);
    assert_eq!(snap.out_accum_or_residency, 3);
    assert_eq!(
        (snap.out_hist_b0, snap.out_hist_b1, snap.out_hist_b2, snap.out_hist_b3),
        (0, 0, 0, 0)
    );
}

#[test]
fn test_m168_03_iostate_reporter_residency_slots_and_state_bounds() {
    let sub = IoKitReporterSubsystem::new();
    let ch_id = 0x6002_u64;
    let reg_id = 0x1000_0002_u64;

    // state_index >= 4 must fail with Einval without creating the channel.
    let mut bad_state = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_STATE,
        4,
        IOREPORT_CAT_POWER,
        ch_id,
        reg_id,
        10_000,
    )
    .encode();
    assert_eq!(
        sub.ioctl(101, 0, IOREP_IOC_UPDATE_SAMPLE, &mut bad_state),
        Err(Errno::Einval)
    );
    assert_eq!(sub.active_channels_count(), 0);

    // Record transitions across states 0, 2, and 2 again.
    for (st_idx, residency_ns, expected_transitions, expected_slot_residency) in [
        (0u8, 25_000u64, 1u64, 25_000u64),
        (2u8, 100_000u64, 2u64, 100_000u64),
        (2u8, 50_000u64, 3u64, 150_000u64),
        (3u8, 75_000u64, 4u64, 75_000u64),
    ] {
        let mut w = IoReportChannelSampleWire::new_record_sample(
            IOREPORT_FMT_STATE,
            st_idx,
            IOREPORT_CAT_POWER,
            ch_id,
            reg_id,
            residency_ns,
        )
        .encode();
        assert_eq!(sub.ioctl(101, 0, IOREP_IOC_UPDATE_SAMPLE, &mut w), Ok(64));
        let dec = IoReportChannelSampleWire::decode(&w).unwrap();
        assert_eq!(dec.out_total_count, expected_transitions);
        assert_eq!(dec.out_accum_or_residency, expected_slot_residency);
    }

    // Snapshot read populates active state_index (3), category, registry_entry_id, and residency.
    let mut snap_buf = IoReportChannelSampleWire::new_read_snapshot(ch_id).encode();
    assert_eq!(
        sub.ioctl(303, 501, IOREP_IOC_UPDATE_SAMPLE, &mut snap_buf),
        Ok(64)
    );
    let snap = IoReportChannelSampleWire::decode(&snap_buf).unwrap();
    assert_eq!(
        (snap.format, snap.state_index, snap.category, snap.registry_entry_id),
        (IOREPORT_FMT_STATE, 3, IOREPORT_CAT_POWER, reg_id)
    );
    assert_eq!((snap.out_total_count, snap.out_accum_or_residency), (4, 75_000));

    let full = sub.channel_snapshot(ch_id).unwrap();
    assert_eq!(full.state_residency, [25_000, 0, 150_000, 75_000]);
}

#[test]
fn test_m168_04_iohistogram_reporter_4_bucket_classification_and_snapshot() {
    let sub = IoKitReporterSubsystem::new();
    let ch_id = 0x7003_u64;
    let reg_id = 0x1000_0003_u64;

    // Test exact bucket boundaries:
    // < 16 -> b0 (0, 15)
    // 16..64 -> b1 (16, 40, 63)
    // 64..256 -> b2 (64, 255)
    // >= 256 -> b3 (256, 512, 1000)
    let samples_us: [u64; 10] = [0, 15, 16, 40, 63, 64, 255, 256, 512, 1000];
    let expected_sum: u64 = samples_us.iter().sum();

    for lat in samples_us {
        let mut buf = IoReportChannelSampleWire::new_record_sample(
            IOREPORT_FMT_HISTOGRAM,
            0,
            IOREPORT_CAT_STORAGE_HBA,
            ch_id,
            reg_id,
            lat,
        )
        .encode();
        assert_eq!(sub.ioctl(1, 0, IOREP_IOC_UPDATE_SAMPLE, &mut buf), Ok(64));
    }

    let mut snap_buf = IoReportChannelSampleWire::new_read_snapshot(ch_id).encode();
    assert_eq!(
        sub.ioctl(777, 501, IOREP_IOC_UPDATE_SAMPLE, &mut snap_buf),
        Ok(64)
    );
    let snap = IoReportChannelSampleWire::decode(&snap_buf).unwrap();
    assert_eq!(snap.format, IOREPORT_FMT_HISTOGRAM);
    assert_eq!(snap.category, IOREPORT_CAT_STORAGE_HBA);
    assert_eq!(snap.registry_entry_id, reg_id);
    assert_eq!(snap.out_total_count, 10);
    assert_eq!(snap.out_accum_or_residency, expected_sum);
    assert_eq!(
        (snap.out_hist_b0, snap.out_hist_b1, snap.out_hist_b2, snap.out_hist_b3),
        (2, 3, 2, 3)
    );
}

#[test]
fn test_m168_05_unprivileged_write_eperm_and_unpriv_denials_counter() {
    let sub = IoKitReporterSubsystem::new();

    // Unprivileged IOREP_OP_RECORD_SAMPLE -> Eperm + increments unpriv_denials.
    let mut rec = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_GPU,
        0x8001,
        0x2001,
        55,
    )
    .encode();
    assert_eq!(
        sub.ioctl(500, 501, IOREP_IOC_UPDATE_SAMPLE, &mut rec),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 1);
    assert_eq!(sub.active_channels_count(), 0);

    // Unprivileged IOINT_OP_POST_EVENT -> Eperm + increments unpriv_denials.
    let mut post = IoServiceInterestWire::new_post_event(
        0x2001,
        IOINT_TYPE_GENERAL,
        IOMSG_DEVICE_HAS_POWERED_ON,
    )
    .encode();
    assert_eq!(
        sub.ioctl(500, 1000, IOREP_IOC_INTEREST_NOTIFY, &mut post),
        Err(Errno::Eperm)
    );
    assert_eq!(sub.unpriv_denials_count(), 2);
    assert_eq!(sub.interest_events_count(), 0);
}
