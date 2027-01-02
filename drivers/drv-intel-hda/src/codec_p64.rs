#![forbid(unsafe_code)]

//! Intel HDA PCI match rules, CORB verb / stream format codecs, PCM test-tone generator,
//! `IntelHdaTelemetry`, and `HdaIoAudioEngineService` (`IOAudioEngine`).

use alloc::sync::Arc;
use bus_pcie::PciMatchRule;
use rio_kit::ServiceInstance;
use rxnu_osserialize::{OsValue, PropMap};

use crate::{consts::*, IntelHdaController};

pub static INTEL_HDA_PCI_MATCH_RULES: [PciMatchRule; 4] = [
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH9_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH6_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, ICH10_HDA_DEV_ID),
    PciMatchRule::vendor_device(INTEL_PCI_VENDOR_ID, PCH_CPT_HDA_DEV_ID),
];

/// Encodes a standard 12-bit HDA verb (`verb12` + 8-bit `param8`) for `(cad, nid)`.
#[inline]
pub const fn encode_hda_verb12(cad: u8, nid: u8, verb12: u16, param8: u8) -> u32 {
    (((cad & 0x0F) as u32) << 28)
        | (((nid & 0x7F) as u32) << 20)
        | (((verb12 & 0x0FFF) as u32) << 8)
        | (param8 as u32)
}

/// Encodes a 4-bit HDA verb (`verb4`, e.g., `0x2` `SET_STREAM_FORMAT` or `0x3` `SET_AMP_GAIN_MUTE`)
/// carrying a full 16-bit `payload16` for `(cad, nid)`.
#[inline]
pub const fn encode_hda_verb4_payload16(cad: u8, nid: u8, verb4: u8, payload16: u16) -> u32 {
    (((cad & 0x0F) as u32) << 28)
        | (((nid & 0x7F) as u32) << 20)
        | (((verb4 & 0x0F) as u32) << 16)
        | (payload16 as u32)
}

/// Encodes `(sample_rate_hz, bits_per_sample, channels)` into the 16-bit Intel HDA Stream Format word.
/// Supports `48000`, `44100`, `88200`, `96000`, `144000`, `176400`, `192000`, `24000`, `22050`,
/// `16000`, `12000`, `11025`, `8000` Hz, `8`/`16`/`20`/`24`/`32`-bit samples, and `1..=16` channels.
pub const fn encode_hda_pcm_format(sample_rate_hz: u32, bits_per_sample: u8, channels: u8) -> Option<u16> {
    if channels == 0 || channels > 16 {
        return None;
    }
    let (base_44k, mult, div): (u16, u16, u16) = match sample_rate_hz {
        48_000 => (0, 0, 0),
        96_000 => (0, 1, 0),
        144_000 => (0, 2, 0),
        192_000 => (0, 3, 0),
        24_000 => (0, 0, 1),
        16_000 => (0, 0, 2),
        12_000 => (0, 0, 3),
        8_000 => (0, 0, 5),
        44_100 => (HDA_FMT_BASE_44K, 0, 0),
        88_200 => (HDA_FMT_BASE_44K, 1, 0),
        176_400 => (HDA_FMT_BASE_44K, 3, 0),
        22_050 => (HDA_FMT_BASE_44K, 0, 1),
        11_025 => (HDA_FMT_BASE_44K, 0, 3),
        _ => return None,
    };
    let bits_field = match bits_per_sample {
        8 => HDA_FMT_BITS_8,
        16 => HDA_FMT_BITS_16,
        20 => HDA_FMT_BITS_20,
        24 => HDA_FMT_BITS_24,
        32 => HDA_FMT_BITS_32,
        _ => return None,
    };
    Some(base_44k | (mult << 11) | (div << 8) | bits_field | ((channels - 1) as u16))
}

/// Decodes a 16-bit Intel HDA Stream Format word back into `(sample_rate_hz, bits_per_sample, channels)`.
pub const fn decode_hda_pcm_format(fmt: u16) -> (u32, u8, u8) {
    let base = if (fmt & HDA_FMT_BASE_44K) != 0 {
        44_100u32
    } else {
        48_000u32
    };
    let mult = (((fmt >> 11) & 0x07) as u32) + 1;
    let div = (((fmt >> 8) & 0x07) as u32) + 1;
    let rate = (base * mult) / div;
    let bits = match (fmt >> 4) & 0x07 {
        0 => 8,
        1 => 16,
        2 => 20,
        3 => 24,
        _ => 32,
    };
    let ch = ((fmt & 0x0F) as u8) + 1;
    (rate, bits, ch)
}

/// Packs one 16-byte Intel HDA Buffer Descriptor List (`BDL`) entry (`address: u64, length: u32, ioc: u32`).
#[inline]
pub fn pack_bdl_entry_bytes(dma_addr: u64, length_bytes: u32, interrupt_on_completion: bool) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..8].copy_from_slice(&dma_addr.to_le_bytes());
    out[8..12].copy_from_slice(&length_bytes.to_le_bytes());
    let flags = u32::from(interrupt_on_completion);
    out[12..16].copy_from_slice(&flags.to_le_bytes());
    out
}

/// Synthesizes a clean deterministic integer triangle-wave stereo `S16_LE` PCM test tone
/// (`4` bytes per stereo frame: `[L_lo, L_hi, R_lo, R_hi]`) into `dst`.
pub fn synthesize_stereo_s16le_test_tone(dst: &mut [u8], period_frames: usize, amplitude: i16) {
    let p = period_frames.max(4);
    let half = p / 2;
    let amp = (amplitude.unsigned_abs().min(30_000)) as i32;
    let frames = dst.len() / 4;
    for idx in 0..frames {
        let phase = idx % p;
        let tri = if phase < half {
            -amp + ((2 * amp * (phase as i32)) / (half as i32))
        } else {
            amp - ((2 * amp * ((phase - half) as i32)) / (half as i32))
        };
        let l = (tri as i16).to_le_bytes();
        let r = ((-tri) as i16).to_le_bytes();
        let base = idx * 4;
        dst[base] = l[0];
        dst[base + 1] = l[1];
        dst[base + 2] = r[0];
        dst[base + 3] = r[1];
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelHdaTelemetry {
    pub vtd_domain_id: u16,
    pub vtd_iova_active: bool,
    pub vtd_iova_base: u64,
    pub gcap: u16,
    pub vmaj: u8,
    pub vmin: u8,
    pub codec_addr: u8,
    pub codec_vendor_id: u32,
    pub afg_nid: u8,
    pub dac_nid: u8,
    pub pin_nid: u8,
    pub sample_rate_hz: u32,
    pub bits_per_sample: u8,
    pub channels: u8,
    pub stream_format_reg: u16,
    pub verbs_completed: u64,
    pub pcm_writes: u64,
    pub dma_bytes_submitted: u64,
    pub last_hw_lpib: u32,
}

/// Darwin `IOAudioFamily` `IOAudioEngine` child service attached under `AppleHDAController`.
pub struct HdaIoAudioEngineService {
    ctrl: Option<Arc<IntelHdaController>>,
    fallback_rate_hz: u32,
    fallback_channels: u8,
    fallback_bits: u8,
}

impl HdaIoAudioEngineService {
    pub fn new(ctrl: Arc<IntelHdaController>) -> Arc<Self> {
        Arc::new(Self {
            ctrl: Some(ctrl),
            fallback_rate_hz: 48_000,
            fallback_channels: 2,
            fallback_bits: 16,
        })
    }

    /// Creates a host-testable `IOAudioEngine` instance without live PCIe MMIO hardware.
    pub fn new_synthetic(sample_rate_hz: u32, channels: u8, bits_per_sample: u8) -> Arc<Self> {
        Arc::new(Self {
            ctrl: None,
            fallback_rate_hz: sample_rate_hz,
            fallback_channels: channels,
            fallback_bits: bits_per_sample,
        })
    }
}

impl ServiceInstance for HdaIoAudioEngineService {
    fn class_name(&self) -> &'static str {
        "IOAudioEngine"
    }

    fn export_properties(&self, out: &mut PropMap) {
        out.insert("IOAudioEngineDescription", OsValue::string("Intel ICH9 HDA Duplex PCM"));
        out.insert("IOAudioEngineState", OsValue::u64(1));
        out.insert(
            "IOAudioEngineNumSampleFramesPerBuffer",
            OsValue::u64((HDA_PCM_RING_BYTES / 4) as u64),
        );
        if let Some(ref c) = self.ctrl {
            let t = c.telemetry();
            out.insert("IOAudioSampleRate", OsValue::u64(t.sample_rate_hz as u64));
            out.insert("IOAudioStreamChannels", OsValue::u64(t.channels as u64));
            out.insert("IOAudioStreamBitDepth", OsValue::u64(t.bits_per_sample as u64));
            out.insert("CodecVendorId", OsValue::u64(t.codec_vendor_id as u64));
            out.insert("DmaBytesPlayed", OsValue::u64(t.dma_bytes_submitted));
            out.insert("HardwareLpib", OsValue::u64(t.last_hw_lpib as u64));
            out.insert("VtdDomainId", OsValue::u64(t.vtd_domain_id as u64));
        } else {
            out.insert("IOAudioSampleRate", OsValue::u64(self.fallback_rate_hz as u64));
            out.insert("IOAudioStreamChannels", OsValue::u64(self.fallback_channels as u64));
            out.insert("IOAudioStreamBitDepth", OsValue::u64(self.fallback_bits as u64));
        }
    }
}
