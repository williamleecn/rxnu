#![forbid(unsafe_code)]

use drv_ivshmem_pci::consts::*;

#[test]
fn ivshmem_rev1_bar_and_register_constants() {
    assert_eq!(IVSHMEM_PCI_VENDOR_ID, 0x1AF4);
    assert_eq!(IVSHMEM_PCI_DEVICE_ID, 0x1110);
    assert_eq!(IVSHMEM_PCI_REVISION_ID, 0x01);
    assert_eq!(IVSHMEM_REG_INTRMASK, 0x00);
    assert_eq!(IVSHMEM_REG_INTRSTATUS, 0x04);
    assert_eq!(IVSHMEM_REG_IVPOSITION, 0x08);
    assert_eq!(IVSHMEM_REG_DOORBELL, 0x0C);
    assert_eq!(IVSHMEM_BAR1_INDEX, 1);
    assert_eq!(IVSHMEM_BAR2_INDEX, 2);
    assert_eq!(IVSHMEM_MSIX_TABLE_OFFSET, 0x0000);
    assert_eq!(IVSHMEM_MSIX_TABLE_ENTRY_BYTES, 16);
    assert_eq!(IVSHMEM_MSIX_PBA_OFFSET, 0x0800);
    assert_eq!(IVSHMEM_BAR1_MIN_BYTES, 4096);
}

#[test]
fn ivshmem_doorbell_encode_decode_roundtrip() {
    let pairs = [
        (0u16, 0u16),
        (1, 3),
        (0x0042, 0x00FF),
        (0xFFFF, 0x0000),
        (0x0000, 0xFFFF),
        (0x1234, 0x5678),
        (0xFFFF, 0xFFFF),
    ];
    for (peer_id, vector) in pairs {
        let word = encode_ivshmem_doorbell(peer_id, vector);
        assert_eq!(word, ((peer_id as u32) << 16) | (vector as u32));
        assert_eq!(decode_ivshmem_doorbell(word), (peer_id, vector));
    }
}

#[test]
fn ivshmem_doorbell_aliases_match_existing_codec() {
    let w1 = encode_ivshmem_doorbell(0x0007, 0x0002);
    let w2 = encode_doorbell_reg(0x0007, 0x0002);
    assert_eq!(w1, w2);
    assert_eq!(decode_ivshmem_doorbell(w1), decode_doorbell_reg(w2));
}
