#![forbid(unsafe_code)]

use drv_pci_edu::consts::*;

#[test]
fn pci_edu_register_map_and_flags() {
    assert_eq!(EDU_PCI_VENDOR_ID, 0x1234);
    assert_eq!(EDU_PCI_DEVICE_ID, 0x11E8);
    assert_eq!(EDU_REG_IDENT, 0x00);
    assert_eq!(EDU_REG_LIVENESS, 0x04);
    assert_eq!(EDU_REG_FACTORIAL, 0x08);
    assert_eq!(EDU_REG_STATUS, 0x20);
    assert_eq!(EDU_REG_INTR_STATUS, 0x24);
    assert_eq!(EDU_REG_INTR_RAISE, 0x60);
    assert_eq!(EDU_REG_INTR_ACK, 0x64);
    assert_eq!(EDU_REG_DMA_SRC, 0x80);
    assert_eq!(EDU_REG_DMA_DST, 0x88);
    assert_eq!(EDU_REG_DMA_CNT, 0x90);
    assert_eq!(EDU_REG_DMA_CMD, 0x98);
    assert_eq!(EDU_STATUS_COMPUTING, 0x01);
    assert_eq!(EDU_STATUS_IRQFACT, 0x80);
    assert_eq!(EDU_DMA_CMD_START, 0x01);
    assert_eq!(EDU_DMA_CMD_DIR_TO_DEV, 0x00);
    assert_eq!(EDU_DMA_CMD_DIR_FROM_DEV, 0x02);
    assert_eq!(EDU_DMA_CMD_IRQ, 0x04);
    assert_eq!(EDU_DMA_BUF_OFFSET, 0x40000);
    assert_eq!(EDU_DMA_BUF_SIZE, 4096);
}

#[test]
fn pci_edu_liveness_and_factorial_helpers() {
    assert_eq!(edu_liveness_expected(0xDEAD_BEEF), !0xDEAD_BEEF);
    assert_eq!(edu_liveness_expected(EDU_LIVENESS_PROBE_DEFAULT), 0x5AA5_F00F);
    assert_eq!(reference_factorial_u32(0), Some(1));
    assert_eq!(reference_factorial_u32(5), Some(120));
    assert_eq!(reference_factorial_u32(12), Some(479_001_600));
    assert_eq!(reference_factorial_u32(13), None);
}

#[test]
fn pci_edu_internal_dma_window_bounds_validation() {
    assert!(validate_edu_internal_dma_window(0x40000, 1));
    assert!(validate_edu_internal_dma_window(0x40000, 4096));
    assert!(validate_edu_internal_dma_window(0x40FFF, 1));
    assert!(!validate_edu_internal_dma_window(0x40000, 0));
    assert!(!validate_edu_internal_dma_window(0x3FFFF, 1));
    assert!(!validate_edu_internal_dma_window(0x40000, 4097));
    assert!(!validate_edu_internal_dma_window(0x40FFF, 2));
    assert!(!validate_edu_internal_dma_window(u64::MAX, 16));
}
