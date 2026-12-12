//! Stage M69 (`v12.4.0`) — `drv-virtio-net` Host Protocol, Ring Rotation & `SeqLock` Telemetry Suite.

use drv_virtio_net::{
    build_arp_probe_frame, decode_virtio_net_hdr_v1, encode_virtio_net_hdr_v1, format_mac_colon,
    select_tx_slot_index, VirtioNetTelemetrySnapshot, ARP_FRAME_LEN, ETH_TYPE_ARP, RX_RING_SLOTS,
    TX_RING_SLOTS, VIRTIO_NET_HDR_V1_LEN, VIRTIO_NET_MODERN_DEV_ID, VIRTIO_NET_VTD_DOMAIN_ID,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_net_v1_header_and_four_slot_tx_rotation() {
    assert_eq!(VIRTIO_NET_MODERN_DEV_ID, 0x1041);
    assert_eq!(VIRTIO_NET_HDR_V1_LEN, 12);
    assert_eq!(RX_RING_SLOTS, 4);
    assert_eq!(TX_RING_SLOTS, 4);

    let hdr = encode_virtio_net_hdr_v1(0x01, 0x03, 2);
    assert_eq!(decode_virtio_net_hdr_v1(&hdr), (0x01, 0x03, 2));

    for idx in 0u16..16 {
        assert_eq!(select_tx_slot_index(idx), (idx as usize) % 4);
    }
    assert_eq!(select_tx_slot_index(u16::MAX), (u16::MAX as usize) % 4);
}

#[test]
fn arp_probe_frame_and_seqlock_telemetry_snapshot() {
    let mac = [0x52, 0x54, 0x00, 0x1A, 0xF4, 0x01];
    assert_eq!(format_mac_colon(mac), "52:54:00:1a:f4:01");

    let arp = build_arp_probe_frame(mac, [10, 0, 4, 15], [10, 0, 4, 2]);
    assert_eq!(arp.len(), ARP_FRAME_LEN);
    assert_eq!(&arp[0..6], &[0xFF; 6]);
    assert_eq!(&arp[6..12], &mac);
    assert_eq!(u16::from_be_bytes([arp[12], arp[13]]), ETH_TYPE_ARP);
    assert_eq!(&arp[28..32], &[10, 0, 4, 15]);
    assert_eq!(&arp[38..42], &[10, 0, 4, 2]);

    let sl = SeqLock::new(VirtioNetTelemetrySnapshot::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_NET_VTD_DOMAIN_ID);
    snap.vtd_iova_active = true;
    snap.link_up = true;
    snap.mac = mac;
    snap.tx_packets = 4;
    snap.tx_bytes = 168;
    snap.tx_ring_rotations = 4;
    snap.last_tx_slot = 3;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    let snap2 = sl.read();
    assert_eq!(snap2, snap);
}
