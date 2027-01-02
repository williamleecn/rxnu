//! Wave 27 Track 3 (Phase 163): VirtIO 1.2 Network hdr_v1, feature bits & control VQ tests.

use drv_virtio_net::*;

#[test]
fn virtio_net_v12_feature_bits_and_masks() {
    assert_eq!(VIRTIO_NET_F_CSUM, 1 << 0);
    assert_eq!(VIRTIO_NET_F_GUEST_CSUM, 1 << 1);
    assert_eq!(VIRTIO_NET_F_CTRL_GUEST_OFFLOADS, 1 << 2);
    assert_eq!(VIRTIO_NET_F_MTU, 1 << 3);
    assert_eq!(VIRTIO_NET_F_MAC, 1 << 5);
    assert_eq!(VIRTIO_NET_F_GUEST_TSO4, 1 << 7);
    assert_eq!(VIRTIO_NET_F_HOST_UFO, 1 << 14);
    assert_eq!(VIRTIO_NET_F_CTRL_VQ, 1 << 17);
    assert_eq!(VIRTIO_NET_F_MQ, 1 << 22);
    assert_eq!(VIRTIO_NET_F_CTRL_MAC_ADDR, 1 << 23);

    assert_eq!(VIRTIO_NET_F_HASH_REPORT_HI, 1 << 25);
    assert_eq!(VIRTIO_NET_F_GUEST_HDRLEN_HI, 1 << 27);
    assert_eq!(VIRTIO_NET_F_RSS_HI, 1 << 28);
    assert_eq!(VIRTIO_NET_F_RSC_EXT_HI, 1 << 29);
    assert_eq!(VIRTIO_NET_F_STANDBY_HI, 1 << 30);
    assert_eq!(VIRTIO_NET_F_SPEED_DUPLEX_HI, 1 << 31);
}

#[test]
fn virtio_net_v12_hdr_wire_roundtrip_and_flags() {
    let hdr = VirtioNetHdrV1Wire {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM | VIRTIO_NET_HDR_F_DATA_VALID,
        gso_type: VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN,
        hdr_len: 54,
        gso_size: 1460,
        csum_start: 34,
        csum_offset: 16,
        num_buffers: 2,
    };
    let wire = hdr.encode();
    assert_eq!(wire.len(), 12);
    assert_eq!(wire[0], hdr.flags);
    assert_eq!(wire[1], hdr.gso_type);
    assert_eq!(&wire[2..4], &54u16.to_le_bytes());
    assert_eq!(&wire[10..12], &2u16.to_le_bytes());

    let decoded = VirtioNetHdrV1Wire::decode(&wire).expect("decode 12B hdr");
    assert_eq!(decoded, hdr);
    assert!(decoded.needs_csum());
    assert!(decoded.has_ecn());
    assert_eq!(decoded.gso_proto(), VIRTIO_NET_HDR_GSO_TCPV4);
    assert!(VirtioNetHdrV1Wire::decode(&wire[..11]).is_none());
}

#[test]
fn virtio_net_v12_ctrl_vq_and_link_status_constants() {
    assert_eq!(VIRTIO_NET_S_LINK_UP, 1);
    assert_eq!(VIRTIO_NET_S_ANNOUNCE, 2);
    assert_eq!(VIRTIO_NET_CTRL_RX, 0);
    assert_eq!(VIRTIO_NET_CTRL_MAC, 1);
    assert_eq!(VIRTIO_NET_CTRL_VLAN, 2);
    assert_eq!(VIRTIO_NET_CTRL_ANNOUNCE, 3);
    assert_eq!(VIRTIO_NET_CTRL_MQ, 4);
    assert_eq!(VIRTIO_NET_CTRL_GUEST_OFFLOADS, 5);
    assert_eq!(VIRTIO_NET_OK, 0);
    assert_eq!(VIRTIO_NET_ERR, 1);
    assert_eq!(VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN, 1);
    assert_eq!(VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX, 0x8000);
}

#[test]
fn virtio_net_v12_existing_hdr_helper_interoperates() {
    let raw = encode_virtio_net_hdr_v1(
        VIRTIO_NET_HDR_F_RSC_INFO,
        VIRTIO_NET_HDR_GSO_UDP_L4,
        4,
    );
    let wire = VirtioNetHdrV1Wire::decode(&raw).expect("decode legacy helper output");
    assert_eq!(wire.flags, VIRTIO_NET_HDR_F_RSC_INFO);
    assert_eq!(wire.gso_type, VIRTIO_NET_HDR_GSO_UDP_L4);
    assert_eq!(wire.num_buffers, 4);
    assert_eq!(decode_virtio_net_hdr_v1(&raw), (4, 5, 4));
}
