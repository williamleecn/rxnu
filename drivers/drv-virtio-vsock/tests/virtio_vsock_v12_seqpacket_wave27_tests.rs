//! Wave 27 Track 3 (Phase 163): VirtIO 1.2 vsock feature bits, SEQPACKET flags & 44B wire codec.

use drv_virtio_vsock::*;

#[test]
fn virtio_vsock_v12_features_cids_and_ops() {
    assert_eq!(VIRTIO_VSOCK_F_STREAM, 1 << 0);
    assert_eq!(VIRTIO_VSOCK_F_SEQPACKET, 1 << 1);

    assert_eq!(VMADDR_CID_ANY, 0xFFFF_FFFF);
    assert_eq!(VMADDR_CID_HYPERVISOR, 0);
    assert_eq!(VMADDR_CID_LOCAL, 1);
    assert_eq!(VMADDR_CID_HOST, 2);

    assert!(vsock_type_is_valid(VIRTIO_VSOCK_TYPE_STREAM));
    assert!(vsock_type_is_valid(VIRTIO_VSOCK_TYPE_SEQPACKET));
    assert!(!vsock_type_is_valid(0));

    assert!(!vsock_op_is_valid(VIRTIO_VSOCK_OP_INVALID));
    for op in VIRTIO_VSOCK_OP_REQUEST..=VIRTIO_VSOCK_OP_CREDIT_REQUEST {
        assert!(vsock_op_is_valid(op));
    }
    assert_eq!(VIRTIO_VSOCK_SHUTDOWN_RCV, 1);
    assert_eq!(VIRTIO_VSOCK_SHUTDOWN_SEND, 2);
}

#[test]
fn virtio_vsock_v12_hdr_wire_seqpacket_roundtrip() {
    let hdr = VirtioVsockHdrWire {
        src_cid: 3,
        dst_cid: VMADDR_CID_HOST as u64,
        src_port: 49152,
        dst_port: 9000,
        len: 128,
        type_: VIRTIO_VSOCK_TYPE_SEQPACKET,
        op: VIRTIO_VSOCK_OP_RW,
        flags: VIRTIO_VSOCK_SEQ_EOM | VIRTIO_VSOCK_SEQ_EOR,
        buf_alloc: VIRTIO_VSOCK_DEFAULT_BUF_ALLOC,
        fwd_cnt: 512,
    };
    let wire = hdr.encode();
    assert_eq!(wire.len(), 44);
    let decoded = VirtioVsockHdrWire::decode(&wire).expect("decode 44B vsock hdr");
    assert_eq!(decoded, hdr);
    assert!(decoded.is_seqpacket_eom());
    assert!(decoded.is_seqpacket_eor());
    assert_eq!(decoded.to_hdr().encode_44b(), wire);
    assert!(VirtioVsockHdrWire::decode(&wire[..43]).is_none());
}

#[test]
fn virtio_vsock_v12_event_codec_roundtrip() {
    let raw = encode_vsock_event(VIRTIO_VSOCK_EVENT_TRANSPORT_RESET);
    assert_eq!(raw.len(), 4);
    assert_eq!(
        decode_vsock_event(&raw),
        Some(VIRTIO_VSOCK_EVENT_TRANSPORT_RESET)
    );
    assert_eq!(decode_vsock_event(&raw[..3]), None);
}
