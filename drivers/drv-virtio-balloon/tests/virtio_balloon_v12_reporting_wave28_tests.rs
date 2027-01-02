#![forbid(unsafe_code)]

use drv_virtio_balloon::*;

#[test]
fn virtio_balloon_v12_features_and_stat_tags() {
    assert_eq!(VIRTIO_ID_BALLOON, 5);
    assert_eq!(VIRTIO_BALLOON_PFN_SHIFT, 12);
    assert_eq!(VIRTIO_BALLOON_F_MUST_TELL_HOST, 1 << 0);
    assert_eq!(VIRTIO_BALLOON_F_STATS_VQ, 1 << 1);
    assert_eq!(VIRTIO_BALLOON_F_DEFLATE_ON_OOM, 1 << 2);
    assert_eq!(VIRTIO_BALLOON_F_FREE_PAGE_HINT, 1 << 3);
    assert_eq!(VIRTIO_BALLOON_F_PAGE_POISON, 1 << 4);
    assert_eq!(VIRTIO_BALLOON_F_REPORTING, 1 << 5);

    assert_eq!(VIRTIO_BALLOON_CMD_ID_STOP, 0);
    assert_eq!(VIRTIO_BALLOON_CMD_ID_DONE, 1);
    assert_eq!(VIRTIO_BALLOON_S_SWAP_IN, 0);
    assert_eq!(VIRTIO_BALLOON_S_SWAP_OUT, 1);
    assert_eq!(VIRTIO_BALLOON_S_MAJFLT, 2);
    assert_eq!(VIRTIO_BALLOON_S_MINFLT, 3);
    assert_eq!(VIRTIO_BALLOON_S_MEMFREE, 4);
    assert_eq!(VIRTIO_BALLOON_S_MEMTOT, 5);
    assert_eq!(VIRTIO_BALLOON_S_AVAIL, 6);
    assert_eq!(VIRTIO_BALLOON_S_CACHES, 7);
    assert_eq!(VIRTIO_BALLOON_S_HTLB_PGALLOC, 8);
    assert_eq!(VIRTIO_BALLOON_S_HTLB_PGFAIL, 9);
    assert_eq!(VIRTIO_BALLOON_S_OOM_KILL, 10);
}

#[test]
fn virtio_balloon_stat_wire_packed_10_bytes() {
    let stat = VirtioBalloonStatWire::new(VIRTIO_BALLOON_S_OOM_KILL, 0x0102_0304_0506_0708);
    let raw = stat.encode();
    assert_eq!(raw.len(), 10);
    assert_eq!(&raw[0..2], &10u16.to_le_bytes());
    assert_eq!(&raw[2..10], &0x0102_0304_0506_0708u64.to_le_bytes());
    assert_eq!(VirtioBalloonStatWire::decode(&raw), Some(stat));
    assert_eq!(VirtioBalloonStatWire::decode(&raw[..9]), None);
    assert_eq!(stat.to_stat().encode(), raw);
}

#[test]
fn virtio_balloon_config_wire_20_bytes_roundtrip() {
    let cfg = VirtioBalloonConfigWire::new(4096, 2048, VIRTIO_BALLOON_CMD_ID_DONE, 0xAA55_AA55)
        .with_report_cmd_id(0x0000_0002);
    let raw = cfg.encode();
    assert_eq!(raw.len(), 20);
    assert_eq!(&raw[0..4], &4096u32.to_le_bytes());
    assert_eq!(&raw[4..8], &2048u32.to_le_bytes());
    assert_eq!(&raw[8..12], &1u32.to_le_bytes());
    assert_eq!(&raw[12..16], &0xAA55_AA55u32.to_le_bytes());
    assert_eq!(&raw[16..20], &2u32.to_le_bytes());
    assert_eq!(VirtioBalloonConfigWire::decode(&raw), Some(cfg));
    assert_eq!(VirtioBalloonConfigWire::decode(&raw[..19]), None);
}
