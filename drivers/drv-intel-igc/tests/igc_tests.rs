//! Host integration tests for `drv-intel-igc` (`I225`/`I226` 2.5GbE) PCI match rules,
//! link-speed decoding, and Advanced TX Data Descriptor layout (`tests/` only).

use drv_intel_igc::consts::*;
use drv_intel_igc::{decode_igc_link_speed_mbps, encode_igc_adv_tx_desc, IGC_MATCH_RULES};

#[test]
fn igc_match_rules_cover_intel_i225_and_i226_2_5gbe_family() {
    assert_eq!(IGC_MATCH_RULES.len(), 7);
    let ids: Vec<u16> = IGC_MATCH_RULES.iter().filter_map(|r| r.device_id).collect();
    assert!(ids.contains(&IGC_DEV_ID_I225_LM));
    assert!(ids.contains(&IGC_DEV_ID_I225_V));
    assert!(ids.contains(&IGC_DEV_ID_I226_LM));
    assert!(ids.contains(&IGC_DEV_ID_I226_V));
}

#[test]
fn igc_status_decodes_2500mbps_and_legacy_speeds() {
    assert_eq!(decode_igc_link_speed_mbps(IGC_STATUS_SPEED_2500), 2500);
    assert_eq!(decode_igc_link_speed_mbps(2 << 6), 1000);
    assert_eq!(decode_igc_link_speed_mbps(1 << 6), 100);
    assert_eq!(decode_igc_link_speed_mbps(0), 10);
}

#[test]
fn igc_advanced_tx_descriptor_encodes_dext_dtyp_and_paylen() {
    let (addr, cmd_type_len, olinfo_status) = encode_igc_adv_tx_desc(IOVA_IGC_TX_BUF_PAGE, 1514);
    assert_eq!(addr, IOVA_IGC_TX_BUF_PAGE);
    assert_eq!(cmd_type_len & 0xFFFF, 1514);
    assert_ne!(cmd_type_len & IGC_ADVTXD_DCMD_DEXT, 0);
    assert_eq!(cmd_type_len & (0xF << 20), IGC_ADVTXD_DTYP_DATA);
    assert_ne!(cmd_type_len & IGC_ADVTXD_DCMD_EOP, 0);
    assert_ne!(cmd_type_len & IGC_ADVTXD_DCMD_IFCS, 0);
    assert_ne!(cmd_type_len & IGC_ADVTXD_DCMD_RS, 0);
    assert_eq!(olinfo_status >> 14, 1514);
}
