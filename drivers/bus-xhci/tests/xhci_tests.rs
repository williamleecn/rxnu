//! Host integration tests for `bus-xhci` USB Configuration/SS Companion Descriptor parsing,
//! Device Context Index (`DCI`) mapping, and Link-TRB ring wrap-around (`tests/` only).

use bus_xhci::bulk::{parse_usb_config_descriptor, usb_ep_addr_to_dci, TrbRingCursor};
use bus_xhci::consts::{RING_TRBS, TRB_TYPE_LINK, XHCI_IOVA_BASE};

#[test]
fn xhci_dci_mapping_follows_spec_section_4_5_1() {
    assert_eq!(usb_ep_addr_to_dci(0x00), 1);
    assert_eq!(usb_ep_addr_to_dci(0x80), 1);
    assert_eq!(usb_ep_addr_to_dci(0x01), 2); // EP1 OUT -> DCI 2
    assert_eq!(usb_ep_addr_to_dci(0x81), 3); // EP1 IN  -> DCI 3
    assert_eq!(usb_ep_addr_to_dci(0x02), 4); // EP2 OUT -> DCI 4
    assert_eq!(usb_ep_addr_to_dci(0x82), 5); // EP2 IN  -> DCI 5
}

#[test]
fn xhci_parses_superspeed_mass_storage_bot_descriptors() {
    // Config (9B) + Interface 08/06/50 (9B) + Bulk IN 0x81 (7B) + SS Companion (6B)
    // + Bulk OUT 0x02 (7B) + SS Companion (6B) = 44 bytes
    let raw: [u8; 44] = [
        9, 2, 44, 0, 1, 1, 0, 0x80, 50, // Configuration #1
        9, 4, 0, 0, 2, 0x08, 0x06, 0x50, 0, // Interface 0: Mass Storage SCSI BOT
        7, 5, 0x81, 0x02, 0x00, 0x04, 0, // Endpoint 0x81 Bulk IN, 1024B
        6, 0x30, 15, 0, 0, 0, // SS Companion: bMaxBurst = 15
        7, 5, 0x02, 0x02, 0x00, 0x04, 0, // Endpoint 0x02 Bulk OUT, 1024B
        6, 0x30, 7, 0, 0, 0, // SS Companion: bMaxBurst = 7
    ];
    let parsed = parse_usb_config_descriptor(&raw).expect("valid USB 3.0 BOT config");
    assert_eq!(parsed.config_value, 1);
    assert_eq!(parsed.interface_num, 0);
    assert_eq!(parsed.interface_class, 0x08);
    assert_eq!(parsed.interface_subclass, 0x06);
    assert_eq!(parsed.interface_protocol, 0x50);
    assert_eq!(parsed.bulk_in_ep, 0x81);
    assert_eq!(parsed.bulk_in_max_pkt, 1024);
    assert_eq!(parsed.bulk_in_max_burst, 15);
    assert_eq!(parsed.bulk_out_ep, 0x02);
    assert_eq!(parsed.bulk_out_max_pkt, 1024);
    assert_eq!(parsed.bulk_out_max_burst, 7);
}

#[test]
fn xhci_trb_ring_cursor_emits_link_trb_and_toggles_cycle_across_wraps() {
    let ring_iova = XHCI_IOVA_BASE + 0x3_8000;
    let mut cur = TrbRingCursor::new(ring_iova);
    let mut link_count = 0usize;

    for step in 0..(63 * 4) {
        let (slot, pcs, link) = cur.next_slot_and_optional_link();
        let cycle_round = step / 63;
        let expected_pcs = if (cycle_round % 2) == 0 { 1 } else { 0 };
        assert_eq!(slot, step % 63);
        assert_eq!(pcs, expected_pcs);
        if (step % 63) == 62 {
            let (l_slot, l_param, l_ctrl) = link.expect("must emit Link TRB at slot 63");
            assert_eq!(l_slot, RING_TRBS - 1);
            assert_eq!(l_param, ring_iova);
            assert_eq!((l_ctrl >> 10) & 0x3F, TRB_TYPE_LINK);
            assert_ne!(l_ctrl & (1 << 1), 0, "Toggle Cycle (TC) bit must be set");
            assert_eq!(l_ctrl & 1, expected_pcs);
            link_count += 1;
        } else {
            assert!(link.is_none());
        }
    }
    assert_eq!(link_count, 4);
}
