use drv_virtio_blk::{
    decode_virtio_blk_outhdr, encode_virtio_blk_outhdr, parse_virtio_blk_serial_id,
    plan_sector_chunks, VIRTIO_BLK_ID_BYTES, VIRTIO_BLK_IOVA_BASE, VIRTIO_BLK_MAX_BATCH_SECTORS,
    VIRTIO_BLK_MODERN_DEV_ID, VIRTIO_BLK_T_FLUSH, VIRTIO_BLK_T_GET_ID, VIRTIO_BLK_T_IN,
    VIRTIO_BLK_T_OUT, VIRTIO_BLK_VTD_DOMAIN_ID, VIRTIO_VENDOR_ID,
};
use rxnu_storage::StorageError;

#[test]
fn virtio_blk_outhdr_encodes_and_zeros_sector_on_flush_and_get_id() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_BLK_MODERN_DEV_ID, 0x1042);
    assert_eq!(VIRTIO_BLK_VTD_DOMAIN_ID, 14);
    assert_eq!(VIRTIO_BLK_IOVA_BASE, 0x3700_0000);

    let rd = encode_virtio_blk_outhdr(VIRTIO_BLK_T_IN, 0, 0x1234_5678);
    assert_eq!(decode_virtio_blk_outhdr(&rd), (VIRTIO_BLK_T_IN, 0, 0x1234_5678));

    let wr = encode_virtio_blk_outhdr(VIRTIO_BLK_T_OUT, 3, 64);
    assert_eq!(decode_virtio_blk_outhdr(&wr), (VIRTIO_BLK_T_OUT, 3, 64));

    // VirtIO 1.2 §5.2.6.1: sector MUST be 0 for T_FLUSH and T_GET_ID
    let fl = encode_virtio_blk_outhdr(VIRTIO_BLK_T_FLUSH, 0, 9999);
    assert_eq!(decode_virtio_blk_outhdr(&fl), (VIRTIO_BLK_T_FLUSH, 0, 0));

    let gid = encode_virtio_blk_outhdr(VIRTIO_BLK_T_GET_ID, 0, 42);
    assert_eq!(decode_virtio_blk_outhdr(&gid), (VIRTIO_BLK_T_GET_ID, 0, 0));
}

#[test]
fn virtio_blk_serial_id_parser_trims_nul_and_padding() {
    let mut raw = [0u8; VIRTIO_BLK_ID_BYTES];
    raw[..14].copy_from_slice(b"RXNU-VBLK-1010");
    assert_eq!(parse_virtio_blk_serial_id(&raw), "RXNU-VBLK-1010");

    let padded = *b"QEMU-VBLK-SSD-01    ";
    assert_eq!(parse_virtio_blk_serial_id(&padded), "QEMU-VBLK-SSD-01");
}

#[test]
fn virtio_blk_sector_chunk_planner_enforces_alignment_bounds_and_64_sector_batches() {
    assert_eq!(
        plan_sector_chunks(0, 1024, 511, VIRTIO_BLK_MAX_BATCH_SECTORS),
        Err(StorageError::UnalignedBuffer)
    );
    assert_eq!(
        plan_sector_chunks(1020, 1024, 5 * 512, VIRTIO_BLK_MAX_BATCH_SECTORS),
        Err(StorageError::OutOfBounds)
    );
    assert_eq!(
        plan_sector_chunks(u64::MAX, 1024, 512, VIRTIO_BLK_MAX_BATCH_SECTORS),
        Err(StorageError::OutOfBounds)
    );
    assert_eq!(
        plan_sector_chunks(64, 1024, 0, VIRTIO_BLK_MAX_BATCH_SECTORS),
        Ok(vec![])
    );

    let chunks = plan_sector_chunks(64, 32768, 140 * 512, 64).expect("valid 140-sector plan");
    assert_eq!(
        chunks,
        vec![(64, 64 * 512), (128, 64 * 512), (192, 12 * 512)]
    );
}
