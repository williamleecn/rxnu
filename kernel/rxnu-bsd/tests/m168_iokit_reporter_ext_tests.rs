//! Stage M168 (`v32.3.0`, Phase XXXIV) — Extended Integration Tests for Darwin IOKit
//! `IOReporter` Channel Validation, `MIG 2807` Subscription Bus, Process-Exit Reaping,
//! and `sysctl [1, 249]` (`kern.iokit_reporter_summary`).

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use rxnu_bsd::errno::Errno;
use rxnu_bsd::iokit_reporter::*;

#[test]
fn test_m168_06_channel_validation_format_mismatch_enoent_and_max_channels_cap() {
    let sub = IoKitReporterSubsystem::new();

    // Missing snapshot read -> Enoent (including channel_id == 0).
    for missing_id in [0u64, 0xDEAD_BEEF] {
        let mut snap = IoReportChannelSampleWire::new_read_snapshot(missing_id).encode();
        assert_eq!(
            sub.ioctl(10, 501, IOREP_IOC_UPDATE_SAMPLE, &mut snap),
            Err(Errno::Enoent)
        );
    }

    // Invalid channel_id (0), invalid format (0, 4), invalid category (0, 6), invalid op (99).
    for (fmt, cat, ch) in [
        (IOREPORT_FMT_SIMPLE, IOREPORT_CAT_POWER, 0u64),
        (0u8, IOREPORT_CAT_POWER, 1u64),
        (4u8, IOREPORT_CAT_POWER, 1u64),
        (IOREPORT_FMT_SIMPLE, 0u16, 1u64),
        (IOREPORT_FMT_SIMPLE, 6u16, 1u64),
    ] {
        let mut bad =
            IoReportChannelSampleWire::new_record_sample(fmt, 0, cat, ch, 0x10, 1).encode();
        assert_eq!(
            sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut bad),
            Err(Errno::Einval)
        );
    }

    let mut bad_op = IoReportChannelSampleWire::zeroed();
    bad_op.op = 99;
    let mut bad_op_buf = bad_op.encode();
    assert_eq!(
        sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut bad_op_buf),
        Err(Errno::Einval)
    );
    assert_eq!(
        sub.ioctl(10, 0, 0xDEAD_0000, &mut bad_op_buf),
        Err(Errno::Enotty)
    );
    let mut short_buf = [0u8; 16];
    assert_eq!(
        sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut short_buf),
        Err(Errno::Einval)
    );

    // Format mismatch on existing channel_id -> Einval.
    let mut create_simple = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_NET_SWITCH,
        1,
        0x100,
        10,
    )
    .encode();
    assert_eq!(
        sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut create_simple),
        Ok(64)
    );
    let mut mismatch_hist = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_HISTOGRAM,
        0,
        IOREPORT_CAT_NET_SWITCH,
        1,
        0x100,
        10,
    )
    .encode();
    assert_eq!(
        sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut mismatch_hist),
        Err(Errno::Einval)
    );

    // Fill up to IOREPORT_MAX_CHANNELS (64), verify 65th distinct channel returns Enospc.
    for id in 2..=(IOREPORT_MAX_CHANNELS as u64) {
        let mut w = IoReportChannelSampleWire::new_record_sample(
            IOREPORT_FMT_SIMPLE,
            0,
            IOREPORT_CAT_GPU,
            id,
            0x200 + id,
            1,
        )
        .encode();
        assert_eq!(sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut w), Ok(64));
    }
    assert_eq!(sub.active_channels_count(), IOREPORT_MAX_CHANNELS);

    let mut overflow_ch = IoReportChannelSampleWire::new_record_sample(
        IOREPORT_FMT_SIMPLE,
        0,
        IOREPORT_CAT_GPU,
        (IOREPORT_MAX_CHANNELS as u64) + 1,
        0x999,
        1,
    )
    .encode();
    assert_eq!(
        sub.ioctl(10, 0, IOREP_IOC_UPDATE_SAMPLE, &mut overflow_ch),
        Err(Errno::Enospc)
    );
}

#[test]
fn test_m168_07_mig_2807_interest_subscription_fanout_and_fifo_dequeue() {
    let sub = IoKitReporterSubsystem::new();
    let entry_gpu = 0x1000_00A0_u64;
    let entry_nvme = 0x1000_00B0_u64;

    // Validation errors on subscribe & post.
    let mut bad_sub = IoServiceInterestWire::new_subscribe(entry_gpu, 3).encode();
    assert_eq!(
        sub.ioctl(1001, 501, IOREP_IOC_INTEREST_NOTIFY, &mut bad_sub),
        Err(Errno::Einval)
    );
    let mut pid0_sub =
        IoServiceInterestWire::new_subscribe(entry_gpu, IOINT_TYPE_GENERAL).encode();
    assert_eq!(
        sub.ioctl(0, 501, IOREP_IOC_INTEREST_NOTIFY, &mut pid0_sub),
        Err(Errno::Einval)
    );

    // Three subscribers:
    // - sub1 (pid 1001): (entry_gpu, IOINT_TYPE_GENERAL)
    // - sub2 (pid 1002): (entry_gpu, IOINT_TYPE_GENERAL)
    // - sub3 (pid 1002): (entry_gpu, IOINT_TYPE_BUSY)
    // - sub4 (pid 1003): (entry_nvme, IOINT_TYPE_GENERAL)
    let mut s1 = IoServiceInterestWire::new_subscribe(entry_gpu, IOINT_TYPE_GENERAL).encode();
    sub.ioctl(1001, 501, IOREP_IOC_INTEREST_NOTIFY, &mut s1)
        .unwrap();
    let sub1 = IoServiceInterestWire::decode(&s1).unwrap().sub_id;

    let mut s2 = IoServiceInterestWire::new_subscribe(entry_gpu, IOINT_TYPE_GENERAL).encode();
    sub.ioctl(1002, 501, IOREP_IOC_INTEREST_NOTIFY, &mut s2)
        .unwrap();
    let sub2 = IoServiceInterestWire::decode(&s2).unwrap().sub_id;

    let mut s3 = IoServiceInterestWire::new_subscribe(entry_gpu, IOINT_TYPE_BUSY).encode();
    sub.ioctl(1002, 501, IOREP_IOC_INTEREST_NOTIFY, &mut s3)
        .unwrap();
    let sub3 = IoServiceInterestWire::decode(&s3).unwrap().sub_id;

    let mut s4 = IoServiceInterestWire::new_subscribe(entry_nvme, IOINT_TYPE_GENERAL).encode();
    sub.ioctl(1003, 501, IOREP_IOC_INTEREST_NOTIFY, &mut s4)
        .unwrap();
    let sub4 = IoServiceInterestWire::decode(&s4).unwrap().sub_id;

    assert_eq!((sub1, sub2, sub3, sub4), (1, 2, 3, 4));

    // Post two GENERAL power notifications to entry_gpu -> fanout must be 2 each (sub1 & sub2).
    for msg in [IOMSG_DEVICE_HAS_POWERED_ON, IOMSG_DEVICE_WILL_POWER_OFF] {
        let mut post =
            IoServiceInterestWire::new_post_event(entry_gpu, IOINT_TYPE_GENERAL, msg).encode();
        assert_eq!(
            sub.ioctl(1, 0, IOREP_IOC_INTEREST_NOTIFY, &mut post),
            Ok(32)
        );
        let post_out = IoServiceInterestWire::decode(&post).unwrap();
        assert_eq!(post_out.msg_type_or_fanout, 2);
    }
    assert_eq!(sub.interest_events_count(), 4);

    // sub3 (BUSY) and sub4 (entry_nvme) received 0 events -> Eagain.
    for (pid, sid) in [(1002u32, sub3), (1003u32, sub4)] {
        let mut deq = IoServiceInterestWire::new_dequeue_event(sid).encode();
        assert_eq!(
            sub.ioctl(pid, 501, IOREP_IOC_INTEREST_NOTIFY, &mut deq),
            Err(Errno::Eagain)
        );
    }

    // FIFO dequeue from sub1 (pid 1001): powered_on (pending=1), then will_power_off (pending=0), then Eagain.
    let mut d1 = IoServiceInterestWire::new_dequeue_event(sub1).encode();
    assert_eq!(
        sub.ioctl(1001, 501, IOREP_IOC_INTEREST_NOTIFY, &mut d1),
        Ok(32)
    );
    let d1_out = IoServiceInterestWire::decode(&d1).unwrap();
    assert_eq!(
        (d1_out.msg_type_or_fanout, d1_out.out_pending_events),
        (IOMSG_DEVICE_HAS_POWERED_ON, 1)
    );

    let mut d2 = IoServiceInterestWire::new_dequeue_event(sub1).encode();
    assert_eq!(
        sub.ioctl(1001, 501, IOREP_IOC_INTEREST_NOTIFY, &mut d2),
        Ok(32)
    );
    let d2_out = IoServiceInterestWire::decode(&d2).unwrap();
    assert_eq!(
        (d2_out.msg_type_or_fanout, d2_out.out_pending_events),
        (IOMSG_DEVICE_WILL_POWER_OFF, 0)
    );

    let mut d3 = IoServiceInterestWire::new_dequeue_event(sub1).encode();
    assert_eq!(
        sub.ioctl(1001, 501, IOREP_IOC_INTEREST_NOTIFY, &mut d3),
        Err(Errno::Eagain)
    );
}
