//! Wave 27 Track 3 (Phase 163): VirtIO 1.2 Block feature bits, discard & write_zeroes codecs.

use drv_virtio_blk::*;

#[test]
fn virtio_blk_v12_feature_bits_complete() {
    assert_eq!(VIRTIO_BLK_F_SIZE_MAX, 1 << 1);
    assert_eq!(VIRTIO_BLK_F_SEG_MAX, 1 << 2);
    assert_eq!(VIRTIO_BLK_F_GEOMETRY, 1 << 4);
    assert_eq!(VIRTIO_BLK_F_RO, 1 << 5);
    assert_eq!(VIRTIO_BLK_F_BLK_SIZE, 1 << 6);
    assert_eq!(VIRTIO_BLK_F_FLUSH, 1 << 9);
    assert_eq!(VIRTIO_BLK_F_TOPOLOGY, 1 << 10);
    assert_eq!(VIRTIO_BLK_F_CONFIG_WCE, 1 << 11);
    assert_eq!(VIRTIO_BLK_F_MQ, 1 << 12);
    assert_eq!(VIRTIO_BLK_F_DISCARD, 1 << 13);
    assert_eq!(VIRTIO_BLK_F_WRITE_ZEROES, 1 << 14);
    assert_eq!(VIRTIO_BLK_F_LIFETIME, 1 << 15);
    assert_eq!(VIRTIO_BLK_F_SECURE_ERASE, 1 << 16);
}

#[test]
fn virtio_blk_v12_request_types_and_status() {
    assert_eq!(VIRTIO_BLK_T_IN, 0);
    assert_eq!(VIRTIO_BLK_T_OUT, 1);
    assert_eq!(VIRTIO_BLK_T_FLUSH, 4);
    assert_eq!(VIRTIO_BLK_T_GET_ID, 8);
    assert_eq!(VIRTIO_BLK_T_GET_LIFETIME, 10);
    assert_eq!(VIRTIO_BLK_T_DISCARD, 11);
    assert_eq!(VIRTIO_BLK_T_WRITE_ZEROES, 13);
    assert_eq!(VIRTIO_BLK_T_SECURE_ERASE, 14);
    assert_eq!(VIRTIO_BLK_S_OK, 0);
    assert_eq!(VIRTIO_BLK_S_IOERR, 1);
    assert_eq!(VIRTIO_BLK_S_UNSUPP, 2);
    assert_eq!(VIRTIO_BLK_ID_BYTES, 20);
}

#[test]
fn virtio_blk_v12_req_header_wire_roundtrip() {
    let hdr = VirtioBlkReqHeaderWire {
        req_type: VIRTIO_BLK_T_DISCARD,
        reserved: 0,
        sector: 0x0123_4567_89AB_CDEF,
    };
    let wire = hdr.encode();
    assert_eq!(wire.len(), 16);
    assert_eq!(&wire[0..4], &VIRTIO_BLK_T_DISCARD.to_le_bytes());
    let decoded = VirtioBlkReqHeaderWire::decode(&wire).expect("decode 16B req hdr");
    assert_eq!(decoded, hdr);
    assert!(VirtioBlkReqHeaderWire::decode(&wire[..15]).is_none());
}

#[test]
fn virtio_blk_v12_discard_write_zeroes_wire_roundtrip() {
    let seg = VirtioBlkDiscardWriteZeroesWire {
        sector: 4096,
        num_sectors: 256,
        flags: VIRTIO_BLK_WRITE_ZEROES_FLAG_UNMAP,
    };
    let wire = seg.encode();
    assert_eq!(wire.len(), 16);
    let decoded = VirtioBlkDiscardWriteZeroesWire::decode(&wire).expect("decode 16B discard");
    assert_eq!(decoded, seg);
    assert!(decoded.unmap());
    assert!(VirtioBlkDiscardWriteZeroesWire::decode(&wire[..8]).is_none());
}
