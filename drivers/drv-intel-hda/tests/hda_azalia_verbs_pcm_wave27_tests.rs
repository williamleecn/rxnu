#![forbid(unsafe_code)]

use drv_intel_hda::{
    decode_hda_pcm_format, encode_hda_corb_verb_12, encode_hda_pcm_format,
    AC_PAR_AMP_IN_CAP, AC_PAR_AMP_OUT_CAP, AC_PAR_AUDIO_FG_CAP, AC_PAR_CONNLIST_LEN,
    AC_PAR_POWER_STATE, AC_PAR_REV_ID, AC_PAR_STREAM, AC_PAR_SUBSYSTEM_ID,
    AC_PINCTL_HP_EN, AC_PINCTL_IN_EN, AC_PINCTL_OUT_EN, AC_VERB_GET_AMP_GAIN_MUTE,
    AC_VERB_GET_CONFIG_DEFAULT, AC_VERB_GET_CONNECT_LIST, AC_VERB_GET_CONNECT_SEL,
    AC_VERB_GET_CONV, AC_VERB_GET_PIN_SENSE, AC_VERB_GET_PIN_WIDGET_CONTROL,
    AC_VERB_GET_POWER_STATE, AC_VERB_GET_STREAM_FORMAT, AC_VERB_PARAMETERS,
    AC_VERB_SET_AMP_GAIN_MUTE, AC_VERB_SET_CHANNEL_STREAMID, AC_VERB_SET_CONNECT_SEL,
    AC_VERB_SET_EAPD_BTLENABLE, AC_VERB_SET_PIN_WIDGET_CONTROL, AC_VERB_SET_POWER_STATE,
    AC_VERB_SET_STREAM_FORMAT, AC_WID_AUD_IN, AC_WID_AUD_MIX, AC_WID_AUD_OUT, AC_WID_AUD_SEL,
    AC_WID_BEEP, AC_WID_PIN, AC_WID_POWER, AC_WID_VENDOR, AC_WID_VOL_KNB, HDA_REG_DPLBASE,
    HDA_REG_DPUBASE, HDA_REG_GSTS, HDA_REG_INPAY, HDA_REG_OUTPAY, HDA_REG_SSYNC,
    HDA_REG_WAKEEN, HDA_REG_WALCLK, HDA_SD_BDPL, HDA_SD_BDPU, HDA_SD_FIFOS,
};

#[test]
fn hda_controller_and_sd_register_offsets_match_azalia_1_0a() {
    assert_eq!(HDA_REG_OUTPAY, 0x04);
    assert_eq!(HDA_REG_INPAY, 0x06);
    assert_eq!(HDA_REG_WAKEEN, 0x0C);
    assert_eq!(HDA_REG_GSTS, 0x10);
    assert_eq!(HDA_REG_WALCLK, 0x30);
    assert_eq!(HDA_REG_SSYNC, 0x38);
    assert_eq!(HDA_REG_DPLBASE, 0x70);
    assert_eq!(HDA_REG_DPUBASE, 0x74);
    assert_eq!(HDA_SD_FIFOS, 0x10);
    assert_eq!(HDA_SD_BDPL, 0x18);
    assert_eq!(HDA_SD_BDPU, 0x1C);
}

#[test]
fn hda_codec_verbs_parameters_and_widgets_match_spec() {
    assert_eq!(AC_VERB_PARAMETERS, 0xF00);
    assert_eq!(AC_VERB_GET_CONNECT_SEL, 0xF01);
    assert_eq!(AC_VERB_SET_CONNECT_SEL, 0x701);
    assert_eq!(AC_VERB_GET_CONNECT_LIST, 0xF02);
    assert_eq!(AC_VERB_GET_POWER_STATE, 0xF05);
    assert_eq!(AC_VERB_SET_POWER_STATE, 0x705);
    assert_eq!(AC_VERB_GET_CONV, 0xF06);
    assert_eq!(AC_VERB_SET_CHANNEL_STREAMID, 0x706);
    assert_eq!(AC_VERB_GET_PIN_WIDGET_CONTROL, 0xF07);
    assert_eq!(AC_VERB_SET_PIN_WIDGET_CONTROL, 0x707);
    assert_eq!(AC_VERB_GET_PIN_SENSE, 0xF09);
    assert_eq!(AC_VERB_SET_EAPD_BTLENABLE, 0x70C);
    assert_eq!(AC_VERB_GET_CONFIG_DEFAULT, 0xF1C);
    assert_eq!(AC_VERB_GET_STREAM_FORMAT, 0xA);
    assert_eq!(AC_VERB_SET_STREAM_FORMAT, 0x2);
    assert_eq!(AC_VERB_GET_AMP_GAIN_MUTE, 0xB);
    assert_eq!(AC_VERB_SET_AMP_GAIN_MUTE, 0x3);

    assert_eq!(AC_PAR_SUBSYSTEM_ID, 0x01);
    assert_eq!(AC_PAR_REV_ID, 0x02);
    assert_eq!(AC_PAR_AUDIO_FG_CAP, 0x08);
    assert_eq!(AC_PAR_STREAM, 0x0B);
    assert_eq!(AC_PAR_AMP_IN_CAP, 0x0D);
    assert_eq!(AC_PAR_CONNLIST_LEN, 0x0E);
    assert_eq!(AC_PAR_POWER_STATE, 0x0F);
    assert_eq!(AC_PAR_AMP_OUT_CAP, 0x12);

    assert_eq!(AC_WID_AUD_OUT, 0x0);
    assert_eq!(AC_WID_AUD_IN, 0x1);
    assert_eq!(AC_WID_AUD_MIX, 0x2);
    assert_eq!(AC_WID_AUD_SEL, 0x3);
    assert_eq!(AC_WID_PIN, 0x4);
    assert_eq!(AC_WID_POWER, 0x5);
    assert_eq!(AC_WID_VOL_KNB, 0x6);
    assert_eq!(AC_WID_BEEP, 0x7);
    assert_eq!(AC_WID_VENDOR, 0xF);

    assert_eq!(AC_PINCTL_HP_EN, 0x80);
    assert_eq!(AC_PINCTL_OUT_EN, 0x40);
    assert_eq!(AC_PINCTL_IN_EN, 0x20);
}

#[test]
fn hda_corb_verb_12_encoding_packs_cad_nid_verb_and_payload() {
    const CMD: u32 = encode_hda_corb_verb_12(0x1, 0x12, AC_VERB_GET_PIN_WIDGET_CONTROL, 0x00);
    assert_eq!(CMD, (0x1 << 28) | (0x12 << 20) | (0xF07 << 8));

    let masked = encode_hda_corb_verb_12(0xFF, 0xFF, 0xFFFF, 0xAB);
    assert_eq!((masked >> 28) & 0x0F, 0x0F);
    assert_eq!((masked >> 20) & 0xFF, 0x7F);
    assert_eq!((masked >> 8) & 0x0FFF, 0x0FFF);
    assert_eq!(masked & 0xFF, 0xAB);
}

#[test]
fn hda_pcm_format_const_encoding_roundtrips_all_spec_rates() {
    const RATES: [u32; 6] = [44_100, 48_000, 88_200, 96_000, 176_400, 192_000];
    const BITS: [u8; 5] = [8, 16, 20, 24, 32];
    for rate in RATES {
        for bits in BITS {
            for ch in [1u8, 2, 8, 16] {
                let fmt = encode_hda_pcm_format(rate, bits, ch).expect("valid PCM format");
                assert_eq!(decode_hda_pcm_format(fmt), (rate, bits, ch));
            }
        }
    }
}

#[test]
fn hda_pcm_format_rejects_invalid_parameters() {
    assert_eq!(encode_hda_pcm_format(48_000, 16, 0), None);
    assert_eq!(encode_hda_pcm_format(48_000, 16, 17), None);
    assert_eq!(encode_hda_pcm_format(48_000, 12, 2), None);
    assert_eq!(encode_hda_pcm_format(123_456, 16, 2), None);
}
