#![forbid(unsafe_code)]

use drv_intel_gpu::consts::*;

#[test]
fn intel_pch_gmbus_registers_and_flags() {
    assert_eq!(PCH_GMBUS0, 0x000C_5100);
    assert_eq!(PCH_GMBUS1, 0x000C_5104);
    assert_eq!(PCH_GMBUS2, 0x000C_5108);
    assert_eq!(PCH_GMBUS3, 0x000C_510C);
    assert_eq!(PCH_GMBUS4, 0x000C_5110);
    assert_eq!(PCH_GMBUS5, 0x000C_5120);
    assert_eq!(GMBUS_RATE_100KHZ, 0 << 8);
    assert_eq!(GMBUS_RATE_50KHZ, 1 << 8);
    assert_eq!(GMBUS_RATE_400KHZ, 2 << 8);
    assert_eq!(GMBUS_SW_RDY, 1 << 30);
    assert_eq!(GMBUS_HW_RDY, 1 << 11);
    assert_eq!(GMBUS_NAK, 1 << 10);
}

#[test]
fn intel_ddi_aux_and_dpcd_constants() {
    assert_eq!(DDI_AUX_CTL_A, 0x0006_4010);
    assert_eq!(DDI_AUX_DATA_A_0, 0x0006_4014);
    assert_eq!(DDI_AUX_STRIDE, 0x0100);
    assert_eq!(DDI_AUX_CTL_SEND_BUSY, 1 << 31);
    assert_eq!(DDI_AUX_CTL_DONE, 1 << 30);
    assert_eq!(DDI_AUX_CTL_INTERRUPT_ON_DONE, 1 << 29);
    assert_eq!(DDI_AUX_CTL_TIME_OUT_ERROR, 1 << 28);
    assert_eq!(DDI_AUX_CTL_RECEIVE_ERROR, 1 << 25);
    assert_eq!(DDI_AUX_CTL_MESSAGE_SIZE_SHIFT, 20);

    assert_eq!(DP_AUX_NATIVE_WRITE, 0x8);
    assert_eq!(DP_AUX_NATIVE_READ, 0x9);
    assert_eq!(DP_AUX_I2C_WRITE, 0x0);
    assert_eq!(DP_AUX_I2C_READ, 0x1);
    assert_eq!(DP_AUX_NATIVE_REPLY_ACK, 0x0);
    assert_eq!(DP_AUX_NATIVE_REPLY_NACK, 0x1);
    assert_eq!(DP_AUX_NATIVE_REPLY_DEFER, 0x2);
    assert_eq!(DP_LINK_BW_1_62, 0x06);
    assert_eq!(DP_LINK_BW_2_7, 0x0A);
    assert_eq!(DP_LINK_BW_5_4, 0x14);
    assert_eq!(DP_LINK_BW_8_1, 0x1E);
}

#[test]
fn intel_trans_ddi_modes_and_bpc() {
    assert_eq!(TRANS_DDI_MODE_HDMI, 0 << 24);
    assert_eq!(TRANS_DDI_MODE_DVI, 1 << 24);
    assert_eq!(TRANS_DDI_MODE_DP_SST, 2 << 24);
    assert_eq!(TRANS_DDI_MODE_DP_MST, 3 << 24);
    assert_eq!(TRANS_DDI_BPC_8, 0 << 20);
    assert_eq!(TRANS_DDI_BPC_10, 1 << 20);
    assert_eq!(TRANS_DDI_BPC_6, 2 << 20);
    assert_eq!(TRANS_DDI_BPC_12, 3 << 20);
}

#[test]
fn intel_universal_plane_formats_tiling_and_alpha() {
    assert_eq!(PLANE_CTL_FORMAT_YUV422, 0 << 24);
    assert_eq!(PLANE_CTL_FORMAT_NV12_YUV420, 1 << 24);
    assert_eq!(PLANE_CTL_FORMAT_XRGB2101010, 2 << 24);
    assert_eq!(PLANE_CTL_FORMAT_XRGB8888, 4 << 24);
    assert_eq!(PLANE_CTL_FORMAT_XRGB16161616F, 6 << 24);
    assert_eq!(PLANE_CTL_FORMAT_XBGR2101010, 8 << 24);
    assert_eq!(PLANE_CTL_FORMAT_XBGR8888, 12 << 24);

    assert_eq!(PLANE_CTL_TILED_LINEAR, 0);
    assert_eq!(PLANE_CTL_TILED_X, 1 << 10);
    assert_eq!(PLANE_CTL_TILED_Y, 4 << 10);
    assert_eq!(PLANE_CTL_TILED_YF, 5 << 10);

    assert_eq!(PLANE_CTL_ALPHA_DISABLE, 0 << 4);
    assert_eq!(PLANE_CTL_ALPHA_SW_PREMULTIPLY, 2 << 4);
    assert_eq!(PLANE_CTL_ALPHA_HW_PREMULTIPLY, 3 << 4);
}

#[test]
fn intel_gen8_ggtt_pte_encoding() {
    let ro_wb = encode_gen8_ggtt_pte(0x0000_0001_2345_6789, false, false);
    assert_eq!(ro_wb & GEN8_PTE_ADDR_4K_MASK, 0x0000_0001_2345_6000);
    assert_ne!(ro_wb & GEN8_PTE_PRESENT, 0);
    assert_eq!(ro_wb & GEN8_PTE_RW, 0);
    assert_eq!(ro_wb & GEN8_PTE_PAT_UC, GEN8_PTE_PAT_WB);

    let rw_wc = encode_gen8_ggtt_pte(0xFFFF_FFFF_ABCD_F001, true, true);
    assert_eq!(rw_wc & GEN8_PTE_ADDR_4K_MASK, 0x0000_7FFF_ABCD_F000);
    assert_ne!(rw_wc & GEN8_PTE_PRESENT, 0);
    assert_ne!(rw_wc & GEN8_PTE_RW, 0);
    assert_eq!(rw_wc & GEN8_PTE_PAT_UC, GEN8_PTE_PAT_WC);
}

#[test]
fn intel_trans_timing_encoding_and_validation() {
    assert_eq!(encode_intel_trans_timing(0, 100), None);
    assert_eq!(encode_intel_trans_timing(1920, 1919), None);
    assert_eq!(
        encode_intel_trans_timing(1920, 2200),
        Some((2199u32 << 16) | 1919u32)
    );
    assert_eq!(
        encode_intel_trans_timing(1080, 1125),
        Some((1124u32 << 16) | 1079u32)
    );
    assert_eq!(encode_intel_trans_timing(1, 1), Some(0));
}
