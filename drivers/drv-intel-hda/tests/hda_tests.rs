//! Host unit & integration tests for `drv-intel-hda` (`Stage M53` — `v9.3.0`).
//! Complies strictly with Rule 1 (`100%` of tests in `<crate>/tests/*.rs`, `0` inline tests in `src/`).

use drv_intel_hda::{
    decode_hda_pcm_format, encode_hda_pcm_format, encode_hda_verb12, encode_hda_verb4_payload16,
    pack_bdl_entry_bytes, synthesize_stereo_s16le_test_tone, HdaIoAudioEngineService,
    AC_AMP_SET_OUTPUT_LR, AC_NODE_ROOT, AC_PAR_AUDIO_WIDGET_CAP, AC_PAR_VENDOR_ID,
    AC_VERB4_SET_AMP_GAIN_MUTE, AC_VERB4_SET_STREAM_FORMAT, AC_VERB_GET_PARAMETER,
    HDA_DEFAULT_FMT_48K_16B_STEREO, HDA_PCM_RING_BYTES, INTEL_HDA_IOVA_BASE,
    INTEL_HDA_VTD_DOMAIN_ID,
};
use rio_kit::ServiceInstance;
use rxnu_osserialize::{OsValue, PropMap};

#[test]
fn test_hda_verb12_and_verb4_payload16_encoding() {
    let root_vid = encode_hda_verb12(0, AC_NODE_ROOT, AC_VERB_GET_PARAMETER, AC_PAR_VENDOR_ID);
    assert_eq!(root_vid, 0x000F_0000);

    let wcap_nid2 = encode_hda_verb12(0, 2, AC_VERB_GET_PARAMETER, AC_PAR_AUDIO_WIDGET_CAP);
    assert_eq!(wcap_nid2, 0x002F_0009);

    let set_fmt = encode_hda_verb4_payload16(
        0,
        2,
        AC_VERB4_SET_STREAM_FORMAT,
        HDA_DEFAULT_FMT_48K_16B_STEREO,
    );
    assert_eq!(set_fmt, 0x0022_0011);

    let unmute_lr = encode_hda_verb4_payload16(
        1,
        3,
        AC_VERB4_SET_AMP_GAIN_MUTE,
        AC_AMP_SET_OUTPUT_LR | 0x004A,
    );
    assert_eq!(unmute_lr, 0x1033_B04A);
}

#[test]
fn test_hda_pcm_format_encode_decode_roundtrip() {
    let fmt_48k = encode_hda_pcm_format(48_000, 16, 2).expect("48kHz 16-bit stereo");
    assert_eq!(fmt_48k, HDA_DEFAULT_FMT_48K_16B_STEREO);
    assert_eq!(decode_hda_pcm_format(fmt_48k), (48_000, 16, 2));

    let fmt_44k = encode_hda_pcm_format(44_100, 16, 2).expect("44.1kHz 16-bit stereo");
    assert_eq!(decode_hda_pcm_format(fmt_44k), (44_100, 16, 2));

    let fmt_96k_24b = encode_hda_pcm_format(96_000, 24, 2).expect("96kHz 24-bit stereo");
    assert_eq!(decode_hda_pcm_format(fmt_96k_24b), (96_000, 24, 2));

    let fmt_mono_8b = encode_hda_pcm_format(16_000, 8, 1).expect("16kHz 8-bit mono");
    assert_eq!(decode_hda_pcm_format(fmt_mono_8b), (16_000, 8, 1));

    assert!(encode_hda_pcm_format(12_345, 16, 2).is_none());
    assert!(encode_hda_pcm_format(48_000, 12, 2).is_none());
    assert!(encode_hda_pcm_format(48_000, 16, 0).is_none());
}

#[test]
fn test_bdl_descriptor_layout_and_vtd_constants() {
    assert_eq!(INTEL_HDA_VTD_DOMAIN_ID, 13);
    assert_eq!(INTEL_HDA_IOVA_BASE, 0x3600_0000);
    assert_eq!(HDA_PCM_RING_BYTES, 16_384);

    let entry = pack_bdl_entry_bytes(INTEL_HDA_IOVA_BASE + 0x1000, 4096, true);
    let addr = u64::from_le_bytes(entry[0..8].try_into().unwrap());
    let len = u32::from_le_bytes(entry[8..12].try_into().unwrap());
    let flags = u32::from_le_bytes(entry[12..16].try_into().unwrap());
    assert_eq!(addr, 0x3600_1000);
    assert_eq!(len, 4096);
    assert_eq!(flags, 1);
}

#[test]
fn test_stereo_s16le_waveform_and_ioaudio_engine_properties() {
    let mut pcm = [0u8; 256];
    synthesize_stereo_s16le_test_tone(&mut pcm, 32, 16_000);
    let mut non_zero = false;
    for frame in pcm.chunks_exact(4) {
        let l = i16::from_le_bytes([frame[0], frame[1]]);
        let r = i16::from_le_bytes([frame[2], frame[3]]);
        assert_eq!(l, -r);
        if l != 0 {
            non_zero = true;
        }
    }
    assert!(non_zero);

    let eng = HdaIoAudioEngineService::new_synthetic(48_000, 2, 16);
    assert_eq!(eng.class_name(), "IOAudioEngine");
    let mut props = PropMap::new();
    eng.export_properties(&mut props);
    assert_eq!(props.get("IOAudioEngineState"), Some(&OsValue::u64(1)));
    assert_eq!(props.get("IOAudioSampleRate"), Some(&OsValue::u64(48_000)));
    assert_eq!(props.get("IOAudioStreamChannels"), Some(&OsValue::u64(2)));
    assert_eq!(props.get("IOAudioStreamBitDepth"), Some(&OsValue::u64(16)));
}
