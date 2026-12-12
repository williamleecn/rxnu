//! Stage M84 (`v15.4.0`) — `drv-virtio-balloon` Constants, 10-Byte Packed `VirtioBalloonStat`
//! Wire Encode/Decode Roundtrip, `BalloonPfnBatch` Little-Endian `u32` 4 KiB PFN Encode/Decode
//! Roundtrip, and Lock-Free `SeqLock<VirtioBalloonTelemetry>` Snapshot Consistency Suite.

#![forbid(unsafe_code)]

use drv_virtio_balloon::{
    BalloonPfnBatch, VirtioBalloonStat, VirtioBalloonTelemetry, BALLOON_PFN_BATCH_MAX,
    BALLOON_PFN_BATCH_WIRE_MAX, BALLOON_QUEUE_SIZE, VIRTIO_BALLOON_F_DEFLATE_ON_OOM,
    VIRTIO_BALLOON_F_FREE_PAGE_HINT, VIRTIO_BALLOON_F_MUST_TELL_HOST, VIRTIO_BALLOON_F_STATS_VQ,
    VIRTIO_BALLOON_IOVA_BASE, VIRTIO_BALLOON_MODERN_DEV_ID, VIRTIO_BALLOON_S_AVAIL,
    VIRTIO_BALLOON_S_CACHES, VIRTIO_BALLOON_S_MAJFLT, VIRTIO_BALLOON_S_MEMFREE,
    VIRTIO_BALLOON_S_MEMTOT, VIRTIO_BALLOON_S_MINFLT, VIRTIO_BALLOON_S_SWAP_IN,
    VIRTIO_BALLOON_S_SWAP_OUT, VIRTIO_BALLOON_TRANSITIONAL_DEV_ID, VIRTIO_BALLOON_VTD_DOMAIN_ID,
    VIRTIO_VENDOR_ID, VQ_DEFLATE, VQ_INFLATE, VQ_STATS,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_balloon_constants_and_10b_stat_wire_roundtrip() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_BALLOON_MODERN_DEV_ID, 0x1045);
    assert_eq!(VIRTIO_BALLOON_TRANSITIONAL_DEV_ID, 0x1002);
    assert_eq!(VIRTIO_BALLOON_VTD_DOMAIN_ID, 17);
    assert_eq!(VIRTIO_BALLOON_IOVA_BASE, 0x3A00_0000);
    assert_eq!(VQ_INFLATE, 0);
    assert_eq!(VQ_DEFLATE, 1);
    assert_eq!(VQ_STATS, 2);
    assert_eq!(VIRTIO_BALLOON_F_MUST_TELL_HOST, 1 << 0);
    assert_eq!(VIRTIO_BALLOON_F_STATS_VQ, 1 << 1);
    assert_eq!(VIRTIO_BALLOON_F_DEFLATE_ON_OOM, 1 << 2);
    assert_eq!(VIRTIO_BALLOON_F_FREE_PAGE_HINT, 1 << 3);
    assert_eq!(BALLOON_QUEUE_SIZE, 8);
    assert_eq!(BALLOON_PFN_BATCH_MAX, 64);
    assert_eq!(BALLOON_PFN_BATCH_WIRE_MAX, 256);
    assert_eq!(VirtioBalloonStat::SIZE, 10);

    let cases = [
        (VIRTIO_BALLOON_S_SWAP_IN, 0u64),
        (VIRTIO_BALLOON_S_SWAP_OUT, 4_096u64),
        (VIRTIO_BALLOON_S_MAJFLT, 19u64),
        (VIRTIO_BALLOON_S_MINFLT, 8_421u64),
        (VIRTIO_BALLOON_S_MEMFREE, 1_536 * 1024 * 1024),
        (VIRTIO_BALLOON_S_MEMTOT, 2_048 * 1024 * 1024),
        (VIRTIO_BALLOON_S_AVAIL, 1_792 * 1024 * 1024),
        (VIRTIO_BALLOON_S_CACHES, 256 * 1024 * 1024),
    ];

    for (tag, val) in cases {
        let stat = VirtioBalloonStat::new(tag, val);
        let wire = stat.encode();
        assert_eq!(wire.len(), 10);
        assert_eq!(u16::from_le_bytes([wire[0], wire[1]]), tag);
        assert_eq!(
            u64::from_le_bytes([
                wire[2], wire[3], wire[4], wire[5], wire[6], wire[7], wire[8], wire[9]
            ]),
            val
        );
        assert_eq!(VirtioBalloonStat::decode(&wire), Some(stat));
        assert_eq!(VirtioBalloonStat::decode(&wire[..9]), None);
    }
    assert_eq!(VirtioBalloonStat::decode(&[]), None);
}

#[test]
fn balloon_pfn_batch_le_u32_roundtrip_and_seqlock_telemetry_consistency() {
    let phys_addrs = [
        0x0000_0000_3A10_0000u64,
        0x0000_0000_3A10_1000u64,
        0x0000_0000_3A10_2000u64,
        0x0000_0000_7FFF_F000u64,
    ];
    let mut batch = BalloonPfnBatch::from_phys_addrs(&phys_addrs).expect("4-entry PFN batch");
    assert_eq!(batch.len(), 4);
    assert!(!batch.is_empty());
    assert!(batch.push_pfn(0x0012_3456));
    assert_eq!(batch.len(), 5);
    assert_eq!(batch.wire_len(), 20);
    assert_eq!(
        BalloonPfnBatch::pfn_to_phys(batch.as_slice()[0]),
        phys_addrs[0]
    );

    let wire = batch.encode();
    assert_eq!(wire.len(), 20);
    for (idx, &pfn) in batch.as_slice().iter().enumerate() {
        let off = idx * 4;
        assert_eq!(
            u32::from_le_bytes([wire[off], wire[off + 1], wire[off + 2], wire[off + 3]]),
            pfn
        );
    }

    let decoded = BalloonPfnBatch::decode(&wire).expect("BalloonPfnBatch decode");
    assert_eq!(decoded, batch);
    assert_eq!(decoded.as_slice(), batch.as_slice());

    let (fixed_buf, fixed_used) = batch.encode_fixed();
    assert_eq!(fixed_used, 20);
    assert_eq!(&fixed_buf[..fixed_used], wire.as_slice());
    assert_eq!(
        BalloonPfnBatch::decode_pfns(&wire),
        Some(batch.as_slice().to_vec())
    );

    // Reject unaligned wire lengths and batches larger than 64 PFNs (`256` bytes).
    assert_eq!(BalloonPfnBatch::decode(&wire[..19]), None);
    assert_eq!(BalloonPfnBatch::decode(&[0u8; 260]), None);
    assert_eq!(BalloonPfnBatch::from_pfns(&[1u32; 65]), None);

    // Verify `SeqLock<VirtioBalloonTelemetry>` lock-free snapshot consistency.
    let sl = SeqLock::new(VirtioBalloonTelemetry::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_BALLOON_VTD_DOMAIN_ID);
    assert_eq!(snap.vtd_domain_id, 17);
    assert!(!snap.deflate_on_oom);
    assert_eq!(snap.actual_pages, 0);

    snap.deflate_on_oom = true;
    snap.target_pages = 12;
    snap.actual_pages = 8;
    snap.inflate_batches = 1;
    snap.deflate_batches = 1;
    snap.inflated_pages_total = 12;
    snap.deflated_pages_total = 4;
    snap.stats_pushes = 2;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);
}
