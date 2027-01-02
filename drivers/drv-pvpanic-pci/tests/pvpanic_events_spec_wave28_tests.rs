#![forbid(unsafe_code)]

use drv_pvpanic_pci::consts::*;

#[test]
fn pvpanic_ids_and_event_bits() {
    assert_eq!(PVPANIC_PCI_VENDOR_ID, 0x1B36);
    assert_eq!(PVPANIC_PCI_DEV_ID, 0x0011);
    assert_eq!(PVPANIC_ACPI_HID, "QEMU0001");
    assert_eq!(PVPANIC_PANICKED, 1 << 0);
    assert_eq!(PVPANIC_CRASHLOADED, 1 << 1);
    assert_eq!(PVPANIC_SHUTDOWN, 1 << 2);
    assert_eq!(PVPANIC_EXTENDED_EVENTS_MASK, 0x07);
}

#[test]
fn pvpanic_negotiation_masks_unknown_bits() {
    let supported = PVPANIC_PANICKED | PVPANIC_CRASHLOADED;
    let requested = PVPANIC_PANICKED | PVPANIC_CRASHLOADED | PVPANIC_SHUTDOWN | 0xF0;
    assert_eq!(
        negotiate_pvpanic_events(supported, requested),
        PVPANIC_PANICKED | PVPANIC_CRASHLOADED
    );
    assert_eq!(
        negotiate_pvpanic_events(0xFF, 0xFF),
        PVPANIC_EXTENDED_EVENTS_MASK
    );
}

#[test]
fn pvpanic_nonfatal_negotiation_strips_panicked() {
    let both = PVPANIC_EXTENDED_EVENTS_MASK;
    assert_eq!(
        negotiate_nonfatal_pvpanic_events(both, both),
        PVPANIC_CRASHLOADED | PVPANIC_SHUTDOWN
    );
    assert_eq!(
        negotiate_nonfatal_pvpanic_events(PVPANIC_PANICKED, PVPANIC_PANICKED),
        0
    );
}
