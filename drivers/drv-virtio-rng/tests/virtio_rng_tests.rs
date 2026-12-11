//! Host Unit Tests for `drv-virtio-rng` (`Stage M51` — `v9.1.0`).

use drv_virtio_rng::{
    validate_entropy_sample, VIRTIO_RNG_CHUNK_BYTES, VIRTIO_RNG_IOVA_BASE,
    VIRTIO_RNG_MODERN_DEV_ID, VIRTIO_RNG_PCI_MATCH_RULES, VIRTIO_RNG_TRANSITIONAL_DEV_ID,
    VIRTIO_RNG_VTD_DOMAIN_ID, VIRTIO_VENDOR_ID,
};
use rxnu_hal::csprng::{external_hw_entropy_stats, fill_csprng_bytes, mix_external_hw_entropy};

#[test]
fn test_virtio_rng_pci_match_rules_and_vtd_constants() {
    assert_eq!(VIRTIO_RNG_PCI_MATCH_RULES.len(), 2);
    assert_eq!(VIRTIO_RNG_PCI_MATCH_RULES[0].vendor_id, Some(VIRTIO_VENDOR_ID));
    assert_eq!(
        VIRTIO_RNG_PCI_MATCH_RULES[0].device_id,
        Some(VIRTIO_RNG_MODERN_DEV_ID)
    );
    assert_eq!(
        VIRTIO_RNG_PCI_MATCH_RULES[1].device_id,
        Some(VIRTIO_RNG_TRANSITIONAL_DEV_ID)
    );
    assert_eq!(VIRTIO_RNG_VTD_DOMAIN_ID, 12);
    assert_eq!(VIRTIO_RNG_IOVA_BASE, 0x3500_0000);
    assert_eq!(VIRTIO_RNG_CHUNK_BYTES, 64);
}

#[test]
fn test_entropy_sample_validation_and_csprng_external_mixing() {
    assert!(!validate_entropy_sample(&[]));
    assert!(!validate_entropy_sample(&[0u8; 32]));
    assert!(!validate_entropy_sample(&[0xAAu8; 64]));
    assert!(validate_entropy_sample(&[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0]));

    let (reseeds_before, bytes_before) = external_hw_entropy_stats();
    let seed = [
        0x52, 0x58, 0x4E, 0x55, 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7, 0x08, 0x19, 0x2A, 0x3B,
        0x4C, 0x5D, 0x6E, 0x7F, 0x80, 0x99, 0xAB, 0xCD, 0xEF, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x77, 0x88,
    ];
    mix_external_hw_entropy(&seed);
    let (reseeds_after, bytes_after) = external_hw_entropy_stats();
    assert!(reseeds_after >= reseeds_before + 1);
    assert!(bytes_after >= bytes_before + (seed.len() as u64));

    let mut out1 = [0u8; 64];
    let mut out2 = [0u8; 64];
    fill_csprng_bytes(&mut out1);
    fill_csprng_bytes(&mut out2);
    assert_ne!(out1, out2);
    assert!(validate_entropy_sample(&out1));
    assert!(validate_entropy_sample(&out2));
}
