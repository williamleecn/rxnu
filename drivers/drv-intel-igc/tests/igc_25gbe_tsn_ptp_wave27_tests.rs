//! Wave 27 (Phase 164) host integration tests for `drv-intel-igc` 2.5GbE/TSN/PTP parity.

use drv_intel_igc::{
    igc_rx_ring_reg, is_supported_igc_25gbe_device, IGC_ADVTXD_DCMD_DEXT, IGC_ADVTXD_DCMD_TSE,
    IGC_ADVTXD_DTYP_CTXT, IGC_ADVTXD_DTYP_DATA, IGC_DEV_I225_I, IGC_DEV_I225_K, IGC_DEV_I225_LM,
    IGC_DEV_I225_V, IGC_DEV_I226_IT, IGC_DEV_I226_LM, IGC_DEV_I226_V, IGC_EEER, IGC_EEE_SU,
    IGC_EIAC, IGC_EIAM, IGC_EICR, IGC_EICS, IGC_EIMC, IGC_EIMS, IGC_EITR0, IGC_GPIE, IGC_IPCNFG,
    IGC_IVAR0, IGC_IVAR_MISC, IGC_MAX_QUEUES, IGC_PCS_LSTS, IGC_QBVCYCLET, IGC_QUEUE_STRIDE,
    IGC_RDBAH0, IGC_RDBAL0, IGC_RDH0, IGC_RDLEN0, IGC_RDT0, IGC_RXDCTL0, IGC_SRRCTL0,
    IGC_SYSTIMH, IGC_SYSTIML, IGC_TDBAH0, IGC_TDBAL0, IGC_TDH0, IGC_TDLEN0, IGC_TDT0, IGC_TIMINCA,
    IGC_TQAVCTRL, IGC_TSYNCRXCTL, IGC_TSYNCTXCTL, IGC_TXDCTL0,
};

#[test]
fn igc_25gbe_device_ids_and_helper_match_foxville_sdm() {
    let supported = [
        IGC_DEV_I225_LM,
        IGC_DEV_I225_V,
        IGC_DEV_I225_I,
        IGC_DEV_I225_K,
        IGC_DEV_I226_LM,
        IGC_DEV_I226_V,
        IGC_DEV_I226_IT,
    ];
    for id in supported {
        assert!(is_supported_igc_25gbe_device(id));
    }
    assert!(!is_supported_igc_25gbe_device(0x10D3));
    assert!(!is_supported_igc_25gbe_device(0x15B7));
    assert_eq!(IGC_DEV_I225_LM, 0x15F2);
    assert_eq!(IGC_DEV_I225_V, 0x15F3);
    assert_eq!(IGC_DEV_I226_V, 0x125C);
    assert_eq!(IGC_DEV_I226_IT, 0x125D);
}

#[test]
fn igc_extended_msix_interrupt_registers() {
    assert_eq!(IGC_GPIE, 0x01514);
    assert_eq!(IGC_EICS, 0x01520);
    assert_eq!(IGC_EIMS, 0x01524);
    assert_eq!(IGC_EIMC, 0x01528);
    assert_eq!(IGC_EIAC, 0x0152C);
    assert_eq!(IGC_EIAM, 0x01530);
    assert_eq!(IGC_EICR, 0x01580);
    assert_eq!(IGC_EITR0, 0x01680);
    assert_eq!(IGC_IVAR0, 0x01700);
    assert_eq!(IGC_IVAR_MISC, 0x01740);
}

#[test]
fn igc_multi_queue_ring_registers_and_stride() {
    assert_eq!(IGC_QUEUE_STRIDE, 0x40);
    assert_eq!(IGC_MAX_QUEUES, 4);
    assert_eq!(IGC_RDBAL0, 0x0C000);
    assert_eq!(IGC_RDBAH0, 0x0C004);
    assert_eq!(IGC_RDLEN0, 0x0C008);
    assert_eq!(IGC_SRRCTL0, 0x0C00C);
    assert_eq!(IGC_RDH0, 0x0C010);
    assert_eq!(IGC_RDT0, 0x0C018);
    assert_eq!(IGC_RXDCTL0, 0x0C028);
    assert_eq!(IGC_TDBAL0, 0x0E000);
    assert_eq!(IGC_TDBAH0, 0x0E004);
    assert_eq!(IGC_TDLEN0, 0x0E008);
    assert_eq!(IGC_TDH0, 0x0E010);
    assert_eq!(IGC_TDT0, 0x0E018);
    assert_eq!(IGC_TXDCTL0, 0x0E028);
}

#[test]
fn igc_rx_ring_reg_computes_bounds_checked_offsets() {
    assert_eq!(igc_rx_ring_reg(IGC_RDBAL0, 0), Some(0x0C000));
    assert_eq!(igc_rx_ring_reg(IGC_RDBAL0, 1), Some(0x0C040));
    assert_eq!(igc_rx_ring_reg(IGC_RDBAL0, 3), Some(0x0C0C0));
    assert_eq!(igc_rx_ring_reg(IGC_RDBAL0, 4), None);
    assert_eq!(igc_rx_ring_reg(IGC_RDT0, 2), Some(0x0C098));
    assert_eq!(igc_rx_ring_reg(usize::MAX, 1), None);
}

#[test]
fn igc_eee_ptp_and_tsn_registers() {
    assert_eq!(IGC_EEER, 0x00E30);
    assert_eq!(IGC_EEE_SU, 0x00E34);
    assert_eq!(IGC_IPCNFG, 0x00E38);
    assert_eq!(IGC_PCS_LSTS, 0x0420C);
    assert_eq!(IGC_SYSTIML, 0x0B600);
    assert_eq!(IGC_SYSTIMH, 0x0B604);
    assert_eq!(IGC_TIMINCA, 0x0B608);
    assert_eq!(IGC_TSYNCTXCTL, 0x0B614);
    assert_eq!(IGC_TSYNCRXCTL, 0x0B620);
    assert_eq!(IGC_TQAVCTRL, 0x03570);
    assert_eq!(IGC_QBVCYCLET, 0x0331C);
}

#[test]
fn igc_advanced_descriptor_type_and_tso_flags() {
    assert_eq!(IGC_ADVTXD_DTYP_CTXT, 0x0020_0000);
    assert_eq!(IGC_ADVTXD_DTYP_DATA, 0x0030_0000);
    assert_eq!(IGC_ADVTXD_DCMD_DEXT, 0x2000_0000);
    assert_eq!(IGC_ADVTXD_DCMD_TSE, 0x8000_0000);
    assert_ne!(IGC_ADVTXD_DTYP_CTXT, IGC_ADVTXD_DTYP_DATA);
}
