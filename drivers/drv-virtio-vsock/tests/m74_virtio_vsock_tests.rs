//! Stage M74 (`v13.4.0`) — `drv-virtio-vsock` 44-Byte `VirtioVsockHdr` Wire Roundtrip,
//! Wrap-Safe `peer_free_credit` Window (`u32::MAX` Wraparound), 4-Slot TX Ring Rotation,
//! and `SeqLock<VirtioVsockTelemetrySnapshot>` Host Verification Suite.

use drv_virtio_vsock::{
    peer_free_credit, select_tx_slot_index, VirtioVsockHdr, VirtioVsockTelemetrySnapshot,
    AF_VSOCK_DARWIN, EVENT_SLOTS, IOCTL_VM_SOCKETS_GET_LOCAL_CID, QUEUE_SIZE, RX_SLOTS, TX_SLOTS,
    VIRTIO_VENDOR_ID, VIRTIO_VSOCK_DEFAULT_BUF_ALLOC, VIRTIO_VSOCK_DEFAULT_GUEST_CID,
    VIRTIO_VSOCK_HDR_LEN, VIRTIO_VSOCK_IOVA_BASE, VIRTIO_VSOCK_MODERN_DEV_ID,
    VIRTIO_VSOCK_OP_CREDIT_REQUEST, VIRTIO_VSOCK_OP_CREDIT_UPDATE, VIRTIO_VSOCK_OP_REQUEST,
    VIRTIO_VSOCK_OP_RESPONSE, VIRTIO_VSOCK_OP_RST, VIRTIO_VSOCK_OP_RW, VIRTIO_VSOCK_OP_SHUTDOWN,
    VIRTIO_VSOCK_SHUTDOWN_RCV, VIRTIO_VSOCK_SHUTDOWN_SEND, VIRTIO_VSOCK_TRANS_DEV_ID,
    VIRTIO_VSOCK_TYPE_SEQPACKET, VIRTIO_VSOCK_TYPE_STREAM, VIRTIO_VSOCK_VTD_DOMAIN_ID,
    VMADDR_CID_ANY, VMADDR_CID_HOST, VMADDR_CID_HYPERVISOR, VMADDR_CID_LOCAL, VSOCK_VQ_EVENT,
    VSOCK_VQ_RX, VSOCK_VQ_TX,
};
use rxnu_hal::sync::SeqLock;

#[test]
fn virtio_vsock_hdr_44b_roundtrip_and_spec_constants() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_VSOCK_MODERN_DEV_ID, 0x1053);
    assert_eq!(VIRTIO_VSOCK_TRANS_DEV_ID, 0x1012);
    assert_eq!(VIRTIO_VSOCK_VTD_DOMAIN_ID, 15);
    assert_eq!(VIRTIO_VSOCK_IOVA_BASE, 0x0000_0000_3800_0000);
    assert_eq!(VSOCK_VQ_RX, 0);
    assert_eq!(VSOCK_VQ_TX, 1);
    assert_eq!(VSOCK_VQ_EVENT, 2);
    assert_eq!(QUEUE_SIZE, 8);
    assert_eq!(RX_SLOTS, 4);
    assert_eq!(TX_SLOTS, 4);
    assert_eq!(EVENT_SLOTS, 2);
    assert_eq!(VIRTIO_VSOCK_DEFAULT_GUEST_CID, 3);
    assert_eq!(VMADDR_CID_ANY, 0xFFFF_FFFF);
    assert_eq!(VMADDR_CID_HYPERVISOR, 0);
    assert_eq!(VMADDR_CID_LOCAL, 1);
    assert_eq!(VMADDR_CID_HOST, 2);
    assert_eq!(AF_VSOCK_DARWIN, 40);
    assert_eq!(IOCTL_VM_SOCKETS_GET_LOCAL_CID, 0x7B9);
    assert_eq!(VIRTIO_VSOCK_HDR_LEN, 44);
    assert_eq!(VIRTIO_VSOCK_TYPE_STREAM, 1);
    assert_eq!(VIRTIO_VSOCK_TYPE_SEQPACKET, 2);
    assert_eq!(VIRTIO_VSOCK_OP_REQUEST, 1);
    assert_eq!(VIRTIO_VSOCK_OP_RESPONSE, 2);
    assert_eq!(VIRTIO_VSOCK_OP_RST, 3);
    assert_eq!(VIRTIO_VSOCK_OP_SHUTDOWN, 4);
    assert_eq!(VIRTIO_VSOCK_OP_RW, 5);
    assert_eq!(VIRTIO_VSOCK_OP_CREDIT_UPDATE, 6);
    assert_eq!(VIRTIO_VSOCK_OP_CREDIT_REQUEST, 7);

    let hdr = VirtioVsockHdr {
        src_cid: 0x0000_0001_0000_0003,
        dst_cid: 0x0000_0000_0000_0002,
        src_port: 49_152,
        dst_port: 9040,
        len: 19,
        type_: VIRTIO_VSOCK_TYPE_STREAM,
        op: VIRTIO_VSOCK_OP_RW,
        flags: VIRTIO_VSOCK_SHUTDOWN_RCV | VIRTIO_VSOCK_SHUTDOWN_SEND,
        buf_alloc: VIRTIO_VSOCK_DEFAULT_BUF_ALLOC,
        fwd_cnt: 4096,
    };
    let raw = hdr.encode_44b();
    assert_eq!(raw.len(), 44);
    assert_eq!(
        u64::from_le_bytes(raw[0..8].try_into().unwrap()),
        0x0000_0001_0000_0003
    );
    assert_eq!(u64::from_le_bytes(raw[8..16].try_into().unwrap()), 2);
    assert_eq!(u32::from_le_bytes(raw[16..20].try_into().unwrap()), 49_152);
    assert_eq!(u32::from_le_bytes(raw[20..24].try_into().unwrap()), 9040);
    assert_eq!(u32::from_le_bytes(raw[24..28].try_into().unwrap()), 19);
    assert_eq!(u16::from_le_bytes(raw[28..30].try_into().unwrap()), 1);
    assert_eq!(u16::from_le_bytes(raw[30..32].try_into().unwrap()), 5);
    assert_eq!(u32::from_le_bytes(raw[32..36].try_into().unwrap()), 3);
    assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 65_536);
    assert_eq!(u32::from_le_bytes(raw[40..44].try_into().unwrap()), 4096);

    assert_eq!(VirtioVsockHdr::decode_44b(&raw), Some(hdr));
    assert_eq!(VirtioVsockHdr::decode_44b(&raw[..43]), None);
    assert_eq!(VirtioVsockHdr::decode_44b(&[]), None);
}

#[test]
fn peer_free_credit_window_u32_wraparound_and_saturation() {
    let win = VIRTIO_VSOCK_DEFAULT_BUF_ALLOC;
    assert_eq!(peer_free_credit(win, 0, 0), 65_536);
    assert_eq!(peer_free_credit(win, 1024, 1024 + 19), 65_536 - 19);
    assert_eq!(peer_free_credit(win, 500, 500 + 65_536), 0);
    assert_eq!(peer_free_credit(win, 500, 500 + 80_000), 0);

    // Modular 32-bit wraparound across `u32::MAX`: `peer_fwd_cnt = u32::MAX - 19`, `tx_cnt = 20` -> 40 bytes in flight!
    let fwd_near_max: u32 = u32::MAX - 19;
    let tx_wrapped: u32 = fwd_near_max.wrapping_add(40);
    assert_eq!(tx_wrapped, 20);
    assert_eq!(peer_free_credit(win, fwd_near_max, tx_wrapped), 65_536 - 40);

    // Exact 1-byte crossing `u32::MAX -> 0`:
    assert_eq!(peer_free_credit(win, u32::MAX, 0), 65_535);

    // Once `peer_fwd_cnt` also wraps to `20`, full 64 KiB window is restored:
    assert_eq!(peer_free_credit(win, tx_wrapped, tx_wrapped), 65_536);
}

#[test]
fn four_slot_tx_rotation_and_seqlock_telemetry_snapshot() {
    for idx in 0u16..32 {
        assert_eq!(select_tx_slot_index(idx), (idx as usize) % 4);
    }
    assert_eq!(select_tx_slot_index(u16::MAX), 3);

    let sl = SeqLock::new(VirtioVsockTelemetrySnapshot::zeroed());
    assert_eq!(sl.sequence(), 0);
    let mut snap = sl.read();
    assert_eq!(snap.vtd_domain_id, VIRTIO_VSOCK_VTD_DOMAIN_ID);
    assert_eq!(snap.guest_cid, VIRTIO_VSOCK_DEFAULT_GUEST_CID);
    assert_eq!(snap.rx_slots, 4);
    assert_eq!(snap.tx_slots, 4);

    snap.vtd_iova_active = true;
    snap.seqpacket_offered = true;
    snap.tx_packets = 6;
    snap.rx_packets = 6;
    snap.tx_payload_bytes = 38;
    snap.rx_payload_bytes = 38;
    snap.tx_ring_rotations = 6;
    snap.rx_reposted = 6;
    snap.last_tx_slot = 1;
    snap.last_tx_op = VIRTIO_VSOCK_OP_RW;
    snap.last_rx_op = VIRTIO_VSOCK_OP_CREDIT_UPDATE;
    sl.write(snap);

    assert_eq!(sl.sequence(), 2);
    assert_eq!(sl.read(), snap);
}
