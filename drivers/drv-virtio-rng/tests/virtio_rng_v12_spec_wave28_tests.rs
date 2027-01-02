#![forbid(unsafe_code)]

use drv_virtio_rng::*;

#[test]
fn virtio_rng_v12_pci_and_device_ids() {
    assert_eq!(VIRTIO_VENDOR_ID, 0x1AF4);
    assert_eq!(VIRTIO_ID_RNG, 4);
    assert_eq!(VIRTIO_RNG_TRANSITIONAL_DEV_ID, 0x1005);
    assert_eq!(VIRTIO_RNG_MODERN_DEV_ID, 0x1044);
    assert_eq!(VIRTIO_RNG_VQ_REQUESTQ, 0);
}

#[test]
fn virtio_rng_v12_transport_features_and_status() {
    assert_eq!(VIRTIO_F_RING_INDIRECT_DESC, 28);
    assert_eq!(VIRTIO_F_RING_EVENT_IDX, 29);
    assert_eq!(VIRTIO_F_VERSION_1, 32);
    assert_eq!(VIRTIO_F_ACCESS_PLATFORM, 33);
    assert_eq!(VIRTIO_F_RING_PACKED, 34);
    assert_eq!(VIRTIO_F_IN_ORDER, 35);
    assert_eq!(VIRTIO_F_ORDER_PLATFORM, 36);
    assert_eq!(VIRTIO_F_SR_IOV, 37);
    assert_eq!(VIRTIO_F_NOTIFICATION_DATA, 38);
    assert_eq!(VIRTIO_F_NOTIF_CONFIG_DATA, 39);
    assert_eq!(VIRTIO_F_RING_RESET, 40);

    assert_eq!(VIRTIO_STATUS_ACKNOWLEDGE, 1);
    assert_eq!(VIRTIO_STATUS_DRIVER, 2);
    assert_eq!(VIRTIO_STATUS_DRIVER_OK, 4);
    assert_eq!(VIRTIO_STATUS_FEATURES_OK, 8);
    assert_eq!(VIRTIO_STATUS_DEVICE_NEEDS_RESET, 64);
    assert_eq!(VIRTIO_STATUS_FAILED, 128);
}

#[test]
fn virtio_rng_entropy_sample_repetition_checks() {
    assert!(!validate_rng_entropy_sample(&[]));
    assert!(!validate_rng_entropy_sample(&[0u8; 32]));
    assert!(!validate_rng_entropy_sample(&[0xFFu8; 32]));
    assert!(!validate_rng_entropy_sample(&[0x42u8; 16]));

    let mut stuck_run = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01, 0x02];
    stuck_run[4..12].fill(0x7A);
    assert!(!validate_rng_entropy_sample(&stuck_run));

    let good: [u8; 32] = [
        0x19, 0xA3, 0x7C, 0x04, 0xE2, 0x58, 0x91, 0x6B,
        0xD0, 0x2F, 0x47, 0xB8, 0x63, 0x1E, 0x9A, 0xC5,
        0x32, 0x8D, 0xF4, 0x0B, 0x5E, 0x71, 0xA6, 0x29,
        0xCC, 0x41, 0x83, 0x15, 0x9F, 0x62, 0x38, 0xE7,
    ];
    assert!(validate_rng_entropy_sample(&good));
    assert_eq!(rng_entropy_distinct_bytes(&good), 32);
}
