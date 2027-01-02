#![forbid(unsafe_code)]

use drv_i6300esb_wdog::consts::*;

#[test]
fn esb_pci_ids_regs_and_unlock_magic() {
    assert_eq!(ESB_PCI_VENDOR_ID, 0x8086);
    assert_eq!(ESB_PCI_DEVICE_ID, 0x25AB);
    assert_eq!(ESB_CONFIG_REG, 0x60);
    assert_eq!(ESB_LOCK_REG, 0x68);
    assert_eq!(ESB_TIMER1_REG, 0x00);
    assert_eq!(ESB_TIMER2_REG, 0x04);
    assert_eq!(ESB_GINTSR_REG, 0x08);
    assert_eq!(ESB_RELOAD_REG, 0x0C);
    assert_eq!(ESB_UNLOCK1, 0x0080);
    assert_eq!(ESB_UNLOCK2, 0x0086);
    assert_eq!(esb_unlock_mmio_sequence(), [(0x0C, 0x80), (0x0C, 0x86)]);
}

#[test]
fn esb_config_and_lock_bits() {
    assert_eq!(ESB_WDT_LOCK, 0x01);
    assert_eq!(ESB_WDT_ENABLE, 0x02);
    assert_eq!(ESB_WDT_ACT_MASK, 0x0003);
    assert_eq!(ESB_WDT_REBOOT, ESB_WDT_OUTPUT_EN);
    assert_eq!(ESB_WDT_TIMEOUT, 0x0200);
    assert_eq!(ESB_WDT_RELOAD, 0x0100);
}

#[test]
fn esb_seconds_to_preload_ticks_conversion() {
    assert_eq!(esb_seconds_to_preload_ticks(0), None);
    assert_eq!(esb_seconds_to_preload_ticks(1), Some(1_000));
    assert_eq!(esb_seconds_to_preload_ticks(30), Some(30_000));
    assert_eq!(esb_seconds_to_preload_ticks(1024), Some(1_024_000));
    assert_eq!(esb_seconds_to_preload_ticks(1025), None);

    assert_eq!(esb_seconds_to_preload_ticks_prescaled(1, true), Some(1_000));
    assert_eq!(esb_seconds_to_preload_ticks_prescaled(1, false), Some(1_000_000));
    assert_eq!(esb_seconds_to_preload_ticks_prescaled(2, false), None);
    assert_eq!(esb_seconds_to_preload_ticks_prescaled(0, true), None);
}
